package com.sayists.shyware

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.generators.HKDFBytesGenerator
import org.bouncycastle.crypto.kems.MLKEMExtractor
import org.bouncycastle.crypto.kems.MLKEMGenerator
import org.bouncycastle.crypto.params.HKDFParameters
import org.bouncycastle.crypto.params.MLKEMParameters
import org.bouncycastle.crypto.params.MLKEMPrivateKeyParameters
import org.bouncycastle.crypto.params.MLKEMPublicKeyParameters
import org.json.JSONObject
import java.nio.ByteBuffer
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * One of a person's devices hands keys to another of theirs (web
 * clients/utilities/deviceLink.js; relay adapters/server/deviceLinkRoutes.cjs).
 * For people with several devices, not for lost ones: the device with the
 * keys seals them to a key only the new device holds, through a relay that
 * can't open them. Both devices then hold the same keys, for good.
 *
 * The new device shows "shyware-link:1:<link_id>:<commitment>" as a QR code
 * ([create]); the device with the keys scans it, accepts the relay's key only
 * if it matches the commitment, and sends ([send]). Both show the same
 * six-digit confirmation. Wire format as the web SDK's (ML-KEM-768, HKDF-SHA256
 * with the link id as salt and info "shyware-device-link-v1", AES-256-GCM with
 * the link id as AAD).
 */
object DeviceLink {
    const val INFO = "shyware-device-link-v1"
    private const val KEM_PUBLIC = 1184
    private const val KEM_CT = 1088
    private val b64 = Base64.getUrlEncoder().withoutPadding()
    private val QR = Regex("^shyware-link:1:([A-Za-z0-9_-]{16,64}):([A-Za-z0-9_-]{43})$")
    private val jsonType = "application/json".toMediaType()

    data class Qr(val linkId: String, val commitment: String)
    data class Opened(val payload: JSONObject, val confirmation: String)
    data class Sealed(val sealed: String, val confirmation: String)

    fun commitment(publicKey: ByteArray): String = b64.encodeToString(MessageDigest.getInstance("SHA-256").digest(publicKey))
    fun qr(linkId: String, commitment: String) = "shyware-link:1:$linkId:$commitment"
    fun parseQr(text: String): Qr? = QR.matchEntire(text.trim())?.let { Qr(it.groupValues[1], it.groupValues[2]) }

    fun confirmation(sharedSecret: ByteArray): String {
        val d = MessageDigest.getInstance("SHA-256").digest("shyware-device-link-confirm-v1\u0000".toByteArray() + sharedSecret)
        return (ByteBuffer.wrap(d, 0, 4).int.toLong() and 0xffffffffL).rem(1_000_000).toString().padStart(6, '0')
    }

    private fun aesKey(sharedSecret: ByteArray, linkId: String): ByteArray {
        val out = ByteArray(32)
        HKDFBytesGenerator(SHA256Digest()).apply { init(HKDFParameters(sharedSecret, linkId.toByteArray(), INFO.toByteArray())) }.generateBytes(out, 0, 32)
        return out
    }

    /** Seals `payload` to a link key (raw ML-KEM-768 public key). */
    fun seal(linkKey: ByteArray, linkId: String, payload: JSONObject): Sealed {
        require(linkKey.size == KEM_PUBLIC) { "not a link key" }
        val enc = MLKEMGenerator(SecureRandom()).generateEncapsulated(MLKEMPublicKeyParameters(MLKEMParameters.ml_kem_768, linkKey))
        val nonce = ByteArray(12).also { SecureRandom().nextBytes(it) }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding").apply {
            init(Cipher.ENCRYPT_MODE, SecretKeySpec(aesKey(enc.secret, linkId), "AES"), GCMParameterSpec(128, nonce)); updateAAD(linkId.toByteArray())
        }
        return Sealed(b64.encodeToString(enc.encapsulation + nonce + cipher.doFinal(payload.toString().toByteArray())), confirmation(enc.secret))
    }

    /** Opens a sealed payload with the link's 64-byte ML-KEM seed. */
    fun open(kemSeed: ByteArray, linkId: String, sealed: String): Opened {
        val raw = Base64.getUrlDecoder().decode(sealed)
        require(raw.size >= KEM_CT + 12 + 16) { "not a sealed link" }
        val secret = MLKEMExtractor(MLKEMPrivateKeyParameters(MLKEMParameters.ml_kem_768, kemSeed.copyOf())).extractSecret(raw.copyOfRange(0, KEM_CT))
        val cipher = Cipher.getInstance("AES/GCM/NoPadding").apply {
            init(Cipher.DECRYPT_MODE, SecretKeySpec(aesKey(secret, linkId), "AES"), GCMParameterSpec(128, raw.copyOfRange(KEM_CT, KEM_CT + 12))); updateAAD(linkId.toByteArray())
        }
        return Opened(JSONObject(String(cipher.doFinal(raw.copyOfRange(KEM_CT + 12, raw.size)))), confirmation(secret))
    }

    /** The new device's link: show [qr], then [wait] for what the other device sends. */
    class Pending internal constructor(private val relay: Relay, val linkId: String, val qr: String, private val pickup: String, private val kemSeed: ByteArray) {
        suspend fun wait(intervalMs: Long = 1500): Opened {
            while (true) {
                val out = relay.call("/link/$linkId/pickup", JSONObject().put("pickup", pickup))
                val sealed = out.optString("sealed")
                if (sealed.isNotEmpty()) return open(kemSeed, linkId, sealed)
                delay(intervalMs)
            }
        }
    }

    /** `base`: where the consumer mounts deviceLinkRoutes (e.g. "https://oneway.wiki/api/notes"); `headers`: its sign-in. */
    class Relay(base: String, private val http: OkHttpClient = OkHttpClient(), private val headers: suspend () -> Map<String, String> = { emptyMap() }) {
        private val root = base.trimEnd('/')
        internal suspend fun call(path: String, body: JSONObject? = null): JSONObject = withContext(Dispatchers.IO) {
            val b = Request.Builder().url(root + path)
            headers().forEach { (k, v) -> b.header(k, v) }
            if (body != null) b.post(body.toString().toRequestBody(jsonType)) else b.get()
            http.newCall(b.build()).execute().use { r ->
                val out = runCatching { JSONObject(r.body?.string().orEmpty()) }.getOrNull() ?: JSONObject()
                if (!r.isSuccessful) throw refusal(r.code, out, "HTTP ${r.code}")
                out
            }
        }
    }

    /** The new device's half. */
    suspend fun create(relay: Relay): Pending {
        val seed = ByteArray(64).also { SecureRandom().nextBytes(it) }
        val pub = MLKEMPrivateKeyParameters(MLKEMParameters.ml_kem_768, seed.copyOf()).publicKey
        val out = relay.call("/link", JSONObject().put("link_key", b64.encodeToString(pub)))
        val id = out.optString("link_id"); val pickup = out.optString("pickup")
        require(Regex("^[A-Za-z0-9_-]{16,64}$").matches(id) && pickup.isNotEmpty()) { "unexpected link response" }
        return Pending(relay, id, qr(id, commitment(pub)), pickup, seed)
    }

    /** The device with the keys: seals `payload` to the device showing `qrText`. Returns the confirmation to show. */
    suspend fun send(relay: Relay, qrText: String, payload: JSONObject): String {
        val qr = parseQr(qrText) ?: throw IllegalArgumentException("not a device link code")
        val key = runCatching { Base64.getUrlDecoder().decode(relay.call("/link/${qr.linkId}").optString("link_key")) }.getOrNull()
        if (key?.size != KEM_PUBLIC || commitment(key) != qr.commitment) throw SecurityException("the relay's key is not the one on the other device's screen")
        val sealed = seal(key, qr.linkId, payload)
        relay.call("/link/${qr.linkId}/sealed", JSONObject().put("sealed", sealed.sealed))
        return sealed.confirmation
    }
}
