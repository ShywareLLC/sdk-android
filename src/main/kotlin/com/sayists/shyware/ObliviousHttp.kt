package com.sayists.shyware

import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.generators.HKDFBytesGenerator
import org.bouncycastle.crypto.hpke.HPKE
import org.bouncycastle.crypto.params.HKDFParameters
import java.io.ByteArrayOutputStream
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Oblivious HTTP (RFC 9458) with Binary HTTP (RFC 9292), as the iOS SDK's
 * ObliviousHTTP.swift. The edge proxy (Cloudflare) terminates TLS; sealing
 * each request to the service's pinned HPKE key means it relays ciphertext
 * only, and the response opens only with a key this request derived.
 *
 * Suites, by the KEM a key configuration names:
 *  - X-Wing (MLKEM768-X25519, 0x647a), HKDF-SHA256, AES-256-GCM: post-quantum,
 *    so a recording of today's traffic stays sealed against a future quantum
 *    computer.
 *  - DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-128-GCM: classical.
 * [preferredConfig] picks the first of a preference-ordered list (shyconfig
 * `identity.attestation_service_ohttp_key_configs_hex`) this code supports.
 */
object ObliviousHttp {
    class BadKeyConfig : Exception("Bad OHTTP key configuration")
    class MalformedResponse : Exception("Malformed OHTTP response")

    private val requestLabel = "message/bhttp request".toByteArray()
    private val responseLabel = "message/bhttp response".toByteArray()
    private const val NN = 12
    internal const val KEM_X25519: Short = 0x0020
    internal const val KEM_XWING: Short = 0x647a

    /** A key configuration this code can read (RFC 9458 §3). */
    internal class KeyConfig(val keyId: Byte, val kem: Short, val aead: Short, val publicKey: ByteArray) {
        /** The AEAD key length, which also sizes the exported response secret. */
        val nk get() = if (aead == HPKE.aead_AES_GCM256) 32 else 16
        val header get() = byteArrayOf(keyId, (kem.toInt() shr 8).toByte(), kem.toByte(), 0x00, 0x01, (aead.toInt() shr 8).toByte(), aead.toByte())
        fun hpke() = HPKE(HPKE.mode_base, if (kem == KEM_XWING) HPKE.kem_X_WING else HPKE.kem_X25519_SHA256, HPKE.kdf_HKDF_SHA256, aead)
    }

    private fun u16(bytes: ByteArray, at: Int) = ((bytes[at].toInt() and 0xff) shl 8) or (bytes[at + 1].toInt() and 0xff)

    /** Reads [config]; null if this code cannot seal to it. */
    internal fun keyConfig(config: ByteArray): KeyConfig? {
        if (config.size < 3) return null
        val (publicKeyLength, aead) = when (u16(config, 1).toShort()) {
            KEM_X25519 -> 32 to HPKE.aead_AES_GCM128
            KEM_XWING -> 1216 to HPKE.aead_AES_GCM256
            else -> return null
        }
        val listAt = 3 + publicKeyLength
        if (config.size < listAt + 2) return null
        val listLength = u16(config, listAt)
        if (listLength % 4 != 0 || config.size != listAt + 2 + listLength) return null
        val supported = (listAt + 2 until config.size step 4).any { u16(config, it) == 0x0001 && u16(config, it + 2) == aead.toInt() }
        if (!supported) return null
        return KeyConfig(config[0], u16(config, 1).toShort(), aead, config.copyOfRange(3, listAt))
    }

    /** The first of [configs] (most preferred first) this code can seal to. */
    fun preferredConfig(configs: List<ByteArray>): ByteArray? = configs.firstOrNull { keyConfig(it) != null }

    class Sealed internal constructor(val body: ByteArray, internal val enc: ByteArray, internal val secret: ByteArray, internal val nk: Int) {
        fun open(response: ByteArray): ByteArray = openResponse(response, enc, secret, nk)
    }

    /** Key ID, KEM, public key, then KDF/AEAD pairs (RFC 9458 §3). */
    fun seal(request: ByteArray, config: ByteArray): Sealed {
        val key = keyConfig(config) ?: throw BadKeyConfig()
        val hpke = key.hpke()
        val recipient = hpke.deserializePublicKey(key.publicKey)
        val context = hpke.setupBaseS(recipient, requestLabel + byteArrayOf(0) + key.header)
        val ciphertext = context.seal(ByteArray(0), request)
        val secret = context.export(responseLabel, key.nk)
        val enc = context.encapsulation
        return Sealed(key.header + enc + ciphertext, enc, secret, key.nk)
    }

    /** RFC 9458 §4.4: key and nonce from the exported secret, enc and the response nonce. */
    internal fun openResponse(response: ByteArray, enc: ByteArray, secret: ByteArray, nk: Int = 16): ByteArray {
        val nonceLength = maxOf(NN, nk)
        if (response.size < nonceLength + 16) throw MalformedResponse()
        val responseNonce = response.copyOfRange(0, nonceLength)
        val (key, nonce) = responseKeys(secret, enc, responseNonce, nk)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
        return cipher.doFinal(response, nonceLength, response.size - nonceLength)
    }

    internal fun responseKeys(secret: ByteArray, enc: ByteArray, responseNonce: ByteArray, nk: Int = 16): Pair<ByteArray, ByteArray> {
        fun expand(info: String, length: Int): ByteArray = ByteArray(length).also {
            HKDFBytesGenerator(SHA256Digest()).apply { init(HKDFParameters(secret, enc + responseNonce, info.toByteArray())) }
                .generateBytes(it, 0, length)
        }
        return expand("key", nk) to expand("nonce", NN)
    }
}

/** Binary HTTP (RFC 9292), known-length form. */
object BinaryHttp {
    data class Response(val status: Int, val headers: List<Pair<String, String>>, val body: ByteArray)
    class Truncated : Exception("Truncated Binary HTTP message")

    fun varint(value: Int): ByteArray = when {
        value < 0x40 -> byteArrayOf(value.toByte())
        value < 0x4000 -> byteArrayOf((0x40 or (value shr 8)).toByte(), (value and 0xff).toByte())
        else -> byteArrayOf((0x80 or (value ushr 24)).toByte(), (value ushr 16).toByte(), (value ushr 8).toByte(), value.toByte())
    }

    private fun prefixed(data: ByteArray) = varint(data.size) + data

    fun request(method: String, authority: String, path: String, headers: List<Pair<String, String>>, body: ByteArray, scheme: String = "https"): ByteArray {
        val fields = ByteArrayOutputStream().apply {
            headers.forEach { (name, value) -> write(prefixed(name.lowercase().toByteArray())); write(prefixed(value.toByteArray())) }
        }.toByteArray()
        return varint(0) + prefixed(method.toByteArray()) + prefixed(scheme.toByteArray()) + prefixed(authority.toByteArray()) +
            prefixed(path.toByteArray()) + prefixed(fields) + prefixed(body) + varint(0)
    }

    fun response(data: ByteArray): Response {
        val reader = Reader(data)
        if (reader.varint() != 1) throw IllegalArgumentException("Not a Binary HTTP response")
        var status = reader.varint()
        while (status in 100..199) { reader.bytes(); status = reader.varint() }
        val headers = mutableListOf<Pair<String, String>>()
        if (!reader.done) {
            val section = Reader(reader.bytes())
            while (!section.done) headers += String(section.bytes()) to String(section.bytes())
        }
        val body = if (reader.done) ByteArray(0) else reader.bytes()
        return Response(status, headers, body)
    }

    internal class Reader(private val data: ByteArray) {
        private var at = 0
        val done get() = at >= data.size
        fun varint(): Int {
            if (at >= data.size) throw Truncated()
            val length = 1 shl ((data[at].toInt() and 0xff) shr 6)
            if (at + length > data.size) throw Truncated()
            var value = (data[at].toInt() and 0x3f).toLong()
            for (i in 1 until length) value = (value shl 8) or (data[at + i].toLong() and 0xff)
            at += length
            return value.toInt()
        }
        fun bytes(): ByteArray {
            val count = varint()
            if (at + count > data.size) throw Truncated()
            return data.copyOfRange(at, at + count).also { at += count }
        }
    }
}
