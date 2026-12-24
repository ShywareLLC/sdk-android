package com.sayists.shyware

import java.security.MessageDigest

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONObject
import java.net.URL
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/** An enrolled device's credential with the enclave (never the Didit session). */
data class EnrolledDevice(val deviceId: String, val secretHex: String, val identityKeyHex: String)

class EnclaveHttpException(val status: Int, body: String) : Exception("Enclave HTTP $status: $body")

/**
 * The deployment's IDV attestation enclave, as the iOS SDK's
 * EnclaveAttestationClient. When the shyconfig pins an OHTTP key
 * configuration every call is sealed to it and posted to `/ohttp`, with no
 * plain fallback, so the edge proxy relays ciphertext only.
 */
class EnclaveClient(
    private val baseUrl: String,
    ohttpKeyConfigHex: String?,
    private val http: OkHttpClient,
    /** The enclave's key configurations in preference order; when set, the first supported wins over [ohttpKeyConfigHex]. */
    ohttpKeyConfigsHex: List<String>? = null,
) {
    // A malformed pin fails every call (BadKeyConfig) rather than going out plain.
    private val ohttpConfig: ByteArray? = if (!ohttpKeyConfigsHex.isNullOrEmpty()) {
        ObliviousHttp.preferredConfig(ohttpKeyConfigsHex.mapNotNull { it.hexToBytes() }) ?: ByteArray(0)
    } else ohttpKeyConfigHex?.let { it.hexToBytes() ?: ByteArray(0) }

    /** POST /device-secret/enroll, right after Didit approves this device's verification. */
    suspend fun enrollDeviceSecret(sessionId: String, userId: String, enrollmentSecretHex: String): EnrolledDevice {
        val out = post("/device-secret/enroll", mapOf("session_id" to sessionId, "user_id" to userId, "enrollment_secret" to enrollmentSecretHex))
        val device = EnrolledDevice(out.getString("device_id"), out.getString("secret_hex"), out.getString("identity_key_hex"))
        require(device.secretHex.hexToBytes()?.size == 32 && device.identityKeyHex.hexToBytes()?.size == 32) { "Enclave returned a malformed credential" }
        return device
    }

    /** POST /attest: the enclave's signature over this poll's ballot key, and the identity hash. */
    suspend fun attest(userId: String, device: EnrolledDevice, voterPubKeyHex: String, pollId: String, ledger: String? = null): Pair<ByteArray, String> =
        attestKey(userId, device, voterPubKeyHex, pollId, ledger).let { it.signature to it.identityHash }

    /** What /attest answers: [signaturePqBase64] is the enclave's ML-DSA-65 binding of a hybrid key, when one was sent. */
    class KeyAttestation(val signature: ByteArray, val identityHash: String, val signaturePqBase64: String?)

    /**
     * POST /attest for a key, hybrid when [voterPubKeyPqHex] (its ML-DSA-65
     * public key) is given: the MAC then covers that key's SHA-256 too, so it
     * can't be swapped on the way in.
     */
    suspend fun attestKey(userId: String, device: EnrolledDevice, voterPubKeyHex: String, pollId: String, ledger: String? = null, voterPubKeyPqHex: String? = null): KeyAttestation {
        val timestamp = timestamp()
        val pqLine = voterPubKeyPqHex?.let { listOf("pq:" + MessageDigest.getInstance("SHA-256").digest(it.hexToBytes() ?: error("voter_pub_key_pq must be hex")).toHex()) } ?: emptyList()
        val mac = mac(device.secretHex, listOf("shyware-ballot-key-request-v1", userId, device.deviceId, voterPubKeyHex, pollId, timestamp) + pqLine)
        val out = post("/attest", mapOf(
            "user_id" to userId, "device_id" to device.deviceId, "voter_pub_key" to voterPubKeyHex, "poll_id" to pollId,
            "timestamp" to timestamp, "mac" to mac, "identity_key" to device.identityKeyHex,
        ) + (ledger?.let { mapOf("ledger" to it) } ?: emptyMap()) + (voterPubKeyPqHex?.let { mapOf("voter_pub_key_pq" to it) } ?: emptyMap()))
        val signature = out.getString("idv_attestation_sig").hexToBytes() ?: throw IllegalStateException("Enclave returned a non-hex signature")
        return KeyAttestation(signature, out.getString("identity_hash"), out.optString("idv_attestation_sig_pq").takeIf { it.isNotEmpty() })
    }

    /**
     * POST /device-secret/delegate: a credential under this device's
     * verification for a browser it approves, ending at `expiresAt` (at most
     * an hour away). Returns the enclave's response fields for sealing.
     */
    suspend fun delegate(userId: String, device: EnrolledDevice, expiresAt: String): Map<String, String> {
        val timestamp = timestamp()
        val mac = mac(device.secretHex, listOf("shyware-device-delegate-request-v1", userId, device.deviceId, expiresAt, timestamp))
        val out = post("/device-secret/delegate", mapOf(
            "user_id" to userId, "device_id" to device.deviceId, "identity_key" to device.identityKeyHex,
            "expires_at" to expiresAt, "timestamp" to timestamp, "mac" to mac,
        ))
        return listOf("device_id", "secret_hex", "identity_key_hex", "expires_at").associateWith { out.getString(it) }
    }

    /** POST /participation-stamp: an "I voted" stamp naming neither account nor ballot; null if not counted. */
    suspend fun participationStamp(userId: String, device: EnrolledDevice, pollId: String): String? {
        val timestamp = timestamp()
        val mac = mac(device.secretHex, listOf("shyware-participation-stamp-request-v1", userId, device.deviceId, pollId, timestamp))
        return try {
            post("/participation-stamp", mapOf(
                "user_id" to userId, "device_id" to device.deviceId, "poll_id" to pollId,
                "timestamp" to timestamp, "mac" to mac, "identity_key" to device.identityKeyHex,
            )).getString("stamp")
        } catch (e: EnclaveHttpException) {
            if (e.status == 404) null else throw e
        }
    }

    private suspend fun post(path: String, body: Map<String, String>): JSONObject = withContext(Dispatchers.IO) {
        val bytes = JSONObject(body).toString().toByteArray()
        val target = URL(baseUrl.trimEnd('/') + path)
        val (status, response) = if (ohttpConfig != null) sealed(target, bytes, ohttpConfig) else plain(target, bytes)
        if (status !in 200..299) throw EnclaveHttpException(status, String(response))
        JSONObject(String(response))
    }

    private fun plain(target: URL, body: ByteArray): Pair<Int, ByteArray> {
        val request = Request.Builder().url(target).post(body.toRequestBody(JSON)).build()
        return http.newCall(request).execute().use { it.code to (it.body?.bytes() ?: ByteArray(0)) }
    }

    private fun sealed(target: URL, body: ByteArray, config: ByteArray): Pair<Int, ByteArray> {
        val authority = if (target.port == -1) target.host else "${target.host}:${target.port}"
        val message = BinaryHttp.request("POST", authority, target.path, listOf("content-type" to "application/json"), body)
        val sealed = ObliviousHttp.seal(message, config)
        val gateway = Request.Builder().url(baseUrl.trimEnd('/') + "/ohttp")
            .post(sealed.body.toRequestBody("message/ohttp-req".toMediaType())).build()
        val relayed = http.newCall(gateway).execute().use { response ->
            if (response.code != 200) throw EnclaveHttpException(response.code, "the OHTTP gateway refused the request")
            response.body?.bytes() ?: ByteArray(0)
        }
        val inner = BinaryHttp.response(sealed.open(relayed))
        return inner.status to inner.body
    }

    companion object {
        private val JSON = "application/json".toMediaType()

        /** Second-precision UTC ISO 8601, as the iOS SDK's ISO8601DateFormatter. */
        fun timestamp(now: Date = Date()): String =
            SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss'Z'", Locale.ROOT).apply { timeZone = TimeZone.getTimeZone("UTC") }.format(now)

        /** HMAC-SHA256 with the enrolled secret over the newline-joined fields. */
        fun mac(secretHex: String, fields: List<String>): String {
            val secret = secretHex.hexToBytes() ?: throw IllegalArgumentException("Malformed device secret")
            return Mac.getInstance("HmacSHA256").run {
                init(SecretKeySpec(secret, "HmacSHA256"))
                doFinal(fields.joinToString("\n").toByteArray()).toHex()
            }
        }
    }
}
