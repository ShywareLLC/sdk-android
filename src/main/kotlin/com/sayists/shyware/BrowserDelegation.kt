package com.sayists.shyware

import java.math.BigInteger
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.SecureRandom
import java.security.interfaces.ECPrivateKey
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPrivateKeySpec
import java.security.spec.ECPublicKeySpec
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Sealing this phone's delegated enclave credential to a browser it approves
 * (relay web_session.go): the browser then attests its own ballot keys under
 * this phone's verification, until the approval ends, without a scan of its
 * own. Same wire format as the web SDK's browserDelegation.js:
 * base64url(ephemeral P-256 point || 12-byte nonce || AES-256-GCM ciphertext+tag),
 * key = HKDF-SHA256(ECDH x, salt = session id, info = "shyware-web-delegation-v1"),
 * aad = session id, plaintext = sorted-key JSON of the enclave's response.
 *
 * v2, post-quantum: the browser's key is X-Wing (MLKEM768-X25519). Its public
 * key comes through the relay (`browser_key_xwing`), and its SHA-256 commitment
 * from the browser's QR code, so the relay can't swap it. Credential:
 * base64url(0x02 || HPKE enc (1120) || ciphertext+tag), HPKE base mode with
 * X-Wing / HKDF-SHA256 / AES-256-GCM, info "shyware-web-delegation-v2",
 * aad = session id, same plaintext.
 */
object BrowserDelegation {
    const val INFO = "shyware-web-delegation-v1"
    const val INFO_V2 = "shyware-web-delegation-v2"
    private val b64 = Base64.getUrlEncoder().withoutPadding()

    /** base64url(SHA-256(raw X-Wing public key)): what a v2 QR code carries. */
    fun commitment(browserKeyXWing: String): String? = runCatching {
        b64.encodeToString(java.security.MessageDigest.getInstance("SHA-256").digest(Base64.getUrlDecoder().decode(browserKeyXWing)))
    }.getOrNull()

    /** Whether a v2 QR code's `commitment` names the relay's `browserKeyXWing`. */
    fun browserKeyMatches(browserKeyXWing: String, commitment: String): Boolean {
        val raw = runCatching { Base64.getUrlDecoder().decode(browserKeyXWing) }.getOrNull() ?: return false
        val mine = commitment(browserKeyXWing) ?: return false
        return raw.size == 1216 && java.security.MessageDigest.isEqual(mine.toByteArray(), commitment.toByteArray())
    }

    /** Seals `credential` to a v2 browser's X-Wing key (checked first against its commitment). */
    fun sealV2(browserKeyXWing: String, sessionId: String, credential: Map<String, String>): String {
        val raw = Base64.getUrlDecoder().decode(browserKeyXWing)
        require(raw.size == 1216) { "Malformed browser key" }
        val hpke = org.bouncycastle.crypto.hpke.HPKE(org.bouncycastle.crypto.hpke.HPKE.mode_base, org.bouncycastle.crypto.hpke.HPKE.kem_X_WING,
            org.bouncycastle.crypto.hpke.HPKE.kdf_HKDF_SHA256, org.bouncycastle.crypto.hpke.HPKE.aead_AES_GCM256)
        val context = hpke.setupBaseS(hpke.deserializePublicKey(raw), INFO_V2.toByteArray())
        val ciphertext = context.seal(sessionId.toByteArray(), plaintext(credential))
        return b64.encodeToString(byteArrayOf(2) + context.encapsulation + ciphertext)
    }

    private val p256: ECParameterSpec by lazy {
        val generator = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }
        (generator.generateKeyPair().public as ECPublicKey).params
    }

    /** The browser's P-256 key from `browser_key` (base64url uncompressed point), or null if malformed. */
    fun browserKey(encoded: String): ECPublicKey? = runCatching {
        val raw = Base64.getUrlDecoder().decode(encoded)
        require(raw.size == 65 && raw[0] == 4.toByte())
        val x = BigInteger(1, raw.copyOfRange(1, 33))
        val y = BigInteger(1, raw.copyOfRange(33, 65))
        // The JCA doesn't check the point is on the curve; an off-curve point leaks the ephemeral key.
        val p = (p256.curve.field as java.security.spec.ECFieldFp).p
        require(x < p && y < p && y.modPow(BigInteger.valueOf(2), p) == x.pow(3).add(p256.curve.a.multiply(x)).add(p256.curve.b).mod(p))
        val point = ECPoint(x, y)
        KeyFactory.getInstance("EC").generatePublic(ECPublicKeySpec(point, p256)) as ECPublicKey
    }.getOrNull()

    /** Seals `credential` (device_id, secret_hex, identity_key_hex, expires_at) to the browser's key. */
    fun seal(browserKey: String, sessionId: String, credential: Map<String, String>): String {
        val pair = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
        val nonce = ByteArray(12).also { SecureRandom().nextBytes(it) }
        return seal(browserKey, sessionId, credential, pair.private as ECPrivateKey, uncompressed(pair.public as ECPublicKey), nonce)
    }

    /** Deterministic form for the cross-platform vector; `ephemeralD` is the raw 32-byte scalar. */
    internal fun sealWith(browserKey: String, sessionId: String, credential: Map<String, String>, ephemeralD: ByteArray, ephemeralPublicRaw: ByteArray, nonce: ByteArray): String {
        val private = KeyFactory.getInstance("EC").generatePrivate(ECPrivateKeySpec(BigInteger(1, ephemeralD), p256)) as ECPrivateKey
        return seal(browserKey, sessionId, credential, private, ephemeralPublicRaw, nonce)
    }

    private fun seal(browserKey: String, sessionId: String, credential: Map<String, String>, ephemeral: ECPrivateKey, ephemeralRaw: ByteArray, nonce: ByteArray): String {
        val peer = browserKey(browserKey) ?: throw IllegalArgumentException("Malformed browser key")
        val shared = KeyAgreement.getInstance("ECDH").run { init(ephemeral); doPhase(peer, true); generateSecret() }
        val key = hkdf(shared, sessionId.toByteArray(), INFO.toByteArray(), 32)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding").apply {
            init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
            updateAAD(sessionId.toByteArray())
        }
        val sealed = cipher.doFinal(plaintext(credential))
        return b64.encodeToString(ephemeralRaw + nonce + sealed)
    }

    /** Sorted keys, no whitespace: the same bytes on every platform. */
    internal fun plaintext(credential: Map<String, String>): ByteArray =
        listOf("device_id", "expires_at", "identity_key_hex", "secret_hex").joinToString(",", "{", "}") { name ->
            val value = credential[name] ?: throw IllegalArgumentException("credential lacks $name")
            require(value.all { it in ' '..'~' && it != '"' && it != '\\' }) { "unexpected character in $name" }
            "\"$name\":\"$value\""
        }.toByteArray()

    /**
     * What the browser's QR code holds: `shyware-approve:v1:<session>.<code>.<browser_key>`, or
     * `shyware-approve:v2:<session>.<code>.<commitment>`, where `browserKey` is the commitment
     * (43 characters); [VoterClient.approveBrowser] takes either.
     */
    data class ApprovalQr(val sessionId: String, val code: String, val browserKey: String, val version: Int = 1)

    /** The browser's QR code, or null if `text` isn't one. The key (or its commitment) is taken from here, never from the relay. */
    fun parseQr(text: String): ApprovalQr? {
        val version = when {
            text.startsWith(QR_PREFIX) -> 1
            text.startsWith(QR_PREFIX_V2) -> 2
            else -> return null
        }
        val parts = text.substring(QR_PREFIX.length).split(".")
        if (parts.size != 3) return null
        val (sessionId, code, key) = parts
        if (!Regex("[A-Za-z0-9_-]{16,64}").matches(sessionId) || !Regex("\\d{2}").matches(code)) return null
        if (version == 1 && browserKey(key) == null) return null
        if (version == 2 && !Regex("[A-Za-z0-9_-]{43}").matches(key)) return null
        return ApprovalQr(sessionId, code, key, version)
    }

    /** The browser's proof it opened the credential: HMAC-SHA256(secret, "shyware-delegation-received-v1\n<session>"), hex. */
    fun receipt(secretHex: String, sessionId: String): String {
        val secret = secretHex.hexToBytes() ?: throw IllegalArgumentException("Malformed secret")
        return Mac.getInstance("HmacSHA256").run {
            init(SecretKeySpec(secret, "HmacSHA256"))
            doFinal("shyware-delegation-received-v1\n$sessionId".toByteArray()).toHex()
        }
    }

    private const val QR_PREFIX = "shyware-approve:v1:"
    private const val QR_PREFIX_V2 = "shyware-approve:v2:"

    private fun uncompressed(key: ECPublicKey): ByteArray {
        fun fixed(n: BigInteger) = n.toByteArray().let { if (it.size >= 32) it.copyOfRange(it.size - 32, it.size) else ByteArray(32 - it.size) + it }
        return byteArrayOf(4) + fixed(key.w.affineX) + fixed(key.w.affineY)
    }

    private fun hkdf(ikm: ByteArray, salt: ByteArray, info: ByteArray, length: Int): ByteArray {
        val prk = Mac.getInstance("HmacSHA256").run { init(SecretKeySpec(salt, "HmacSHA256")); doFinal(ikm) }
        val out = ByteArray(length)
        var previous = ByteArray(0)
        var filled = 0
        var counter = 1
        while (filled < length) {
            previous = Mac.getInstance("HmacSHA256").run {
                init(SecretKeySpec(prk, "HmacSHA256")); update(previous); update(info); update(counter.toByte()); doFinal()
            }
            val n = minOf(previous.size, length - filled)
            System.arraycopy(previous, 0, out, filled, n)
            filled += n; counter++
        }
        return out
    }
}
