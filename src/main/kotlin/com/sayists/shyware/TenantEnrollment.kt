package com.sayists.shyware

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONArray
import org.json.JSONObject
import java.security.MessageDigest
import java.security.SecureRandom
import java.text.SimpleDateFormat
import java.util.Base64
import java.util.Date
import java.util.Locale
import java.util.TimeZone

// A device's enrollment on a community-ledger tenant: the Kotlin half of the
// web SDK's clients/enrollment, clients/credentialRecovery and
// clients/identusPresentation, and of iOS's TenantEnrollment.swift.
//
//   1. Didit: EnrollmentSecrets.commitment before the scan, your server opens
//      the Didit session, then enrollDeviceSecret trades the approved session
//      (once) for a DiditDevice. DiditDeviceStore keeps it.
//   2. attestScope: the enclave signs a device key for one scope
//      ("tenant/voting/<poll>", "tenant/store/<id>", "tenant/recovery/holder").
//   3. Credentials (identus tenants): CredentialRecoveryClient asks the
//      tenant's server for a membership credential offer, or revokes it.
//   4. Presenting it: requestPresentation / awaitPresentation; the person's
//      holder (sdk-android-identus, or a wallet app) answers the request.
//
// The enclave statement is the same everywhere:
//   idv_attestation_sig = ML-DSA-65_enclave( sha256(device_pub || signed_scope || identity_hash) )
// No UI here.

/** The Didit device credential the enclave enrolled for this device. */
data class DiditDevice(val userId: String, val deviceId: String, val secretHex: String, val identityKeyHex: String) {
    fun toJson(): String = JSONObject(mapOf("userId" to userId, "deviceId" to deviceId, "secretHex" to secretHex, "identityKeyHex" to identityKeyHex)).toString()

    companion object {
        fun fromJson(json: String): DiditDevice? = runCatching {
            JSONObject(json).run { DiditDevice(getString("userId"), getString("deviceId"), getString("secretHex"), getString("identityKeyHex")) }
        }.getOrNull()
    }
}

/** What the enclave signed for one device key and scope. */
data class ScopeAttestation(val identityHash: String, val signatureHex: String, val signedScope: String?, val weight: Int? = null) {
    /** Base64, as the chain takes it. */
    val signatureBase64: String get() = Base64.getEncoder().encodeToString(signatureHex.hexToBytes() ?: ByteArray(0))
}

/**
 * A refusal from the enclave or the tenant's server, with its machine-readable
 * code (device_not_enrolled, credential_not_yours, revoked, expired,
 * holder_mismatch, challenge_mismatch, not_verified, no_credential,
 * session_used, commitment_mismatch, timeout).
 */
class EnrollmentRefusal(val status: Int, val code: String?, message: String) : Exception(message)

/** A fresh ML-DSA-65 key for one scope (the same scheme as [VoterKey]). */
class ScopeKey internal constructor(internal val key: VoterKey) {
    val publicHex: String get() = key.publicKeyHex
    fun sign(message: ByteArray): ByteArray = key.sign(message)
}

object TenantEnrollment {
    /** The tenant's scope a membership credential is issued under. */
    fun recoveryScope(tenant: String) = "$tenant/recovery/holder"

    /** Millisecond UTC ISO 8601, as iOS's ISO8601DateFormatter with fractional seconds. */
    fun timestamp(now: Date = Date()): String =
        SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'", Locale.ROOT).apply { timeZone = TimeZone.getTimeZone("UTC") }.format(now)

    /**
     * The device's proof for one request: an HMAC with its credential over the
     * key and scope (`shyware-ballot-key-request-v1`), fresh at the enclave.
     */
    fun deviceProof(device: DiditDevice, devicePubHex: String, scope: String, now: Date = Date()): Map<String, String> {
        val timestamp = timestamp(now)
        val mac = EnclaveClient.mac(device.secretHex, listOf("shyware-ballot-key-request-v1", device.userId, device.deviceId, devicePubHex, scope, timestamp))
        return mapOf("user_id" to device.userId, "device_id" to device.deviceId, "timestamp" to timestamp, "mac" to mac, "identity_key" to device.identityKeyHex)
    }

    fun newDeviceKey(): ScopeKey = ScopeKey(VoterKey.random())
}

/**
 * The secret a device commits to before a Didit verification starts: only its
 * SHA-256 goes into the session, so nobody who learns the session id can
 * enroll with it. Kept in the app's [SecretStore], single use.
 */
class EnrollmentSecrets(private val store: SecretStore) {
    private fun key(userId: String) = "enrollment-secret:$userId"

    /** Creates (or reuses) this account's pending secret and returns its commitment, hex. */
    fun commitment(userId: String): String {
        val hex = store.get(key(userId)) ?: ByteArray(32).also { SecureRandom().nextBytes(it) }.toHex().also { store.put(key(userId), it) }
        return MessageDigest.getInstance("SHA-256").digest(hex.hexToBytes()!!).toHex()
    }

    fun secretHex(userId: String): String? = store.get(key(userId))
    fun clear(userId: String) = store.remove(key(userId))
}

/**
 * Keeps the Didit device credential in the app's [SecretStore]. With
 * [EncryptedSecretStore] under its default file name, [ShywareWipe.erase]
 * removes it with the rest of the SDK's secrets.
 */
class DiditDeviceStore(private val store: SecretStore) {
    private fun key(account: String) = "didit-device:$account"
    fun save(device: DiditDevice, account: String) = store.put(key(account), device.toJson())
    fun load(account: String): DiditDevice? = store.get(key(account))?.let(DiditDevice::fromJson)
    fun delete(account: String) = store.remove(key(account))
}

private val JSON_TYPE = "application/json".toMediaType()

internal suspend fun postJson(http: OkHttpClient, url: String, body: Map<String, Any>, headers: Map<String, String> = emptyMap()): Pair<Int, JSONObject> =
    withContext(Dispatchers.IO) {
        val request = Request.Builder().url(url).post(JSONObject(body).toString().toRequestBody(JSON_TYPE))
            .apply { headers.forEach { (k, v) -> header(k, v) } }.build()
        http.newCall(request).execute().use { response ->
            val text = response.body?.string().orEmpty()
            response.code to (runCatching { JSONObject(text) }.getOrNull() ?: JSONObject())
        }
    }

internal fun refusal(status: Int, out: JSONObject, fallback: String) =
    EnrollmentRefusal(status, out.optString("code").ifEmpty { null }, out.optString("error").ifEmpty { fallback })

/** One entry the enclave says is the holder's: its statement and signature, as a tenant server takes them. */
data class EntryOwnership(val submissionId: String, val statement: String, val signature: String) {
    /** {submission_id, statement, signature}, the JSON a tenant server's media or listing route takes. */
    fun toJson(): JSONObject = JSONObject().put("submission_id", submissionId).put("statement", statement).put("signature", signature)
}

/** A Didit session a consumer's server opened (the SDK's adapters/server/diditSession route). */
data class DiditSession(val sessionId: String, val userId: String, val url: String)

/**
 * The client half of the SDK's server route `POST /api/identity/didit-session`
 * {deviceCommitment, platform}: the signed-in person's one Didit verification,
 * bound to [EnrollmentSecrets.commitment]. `serverBase` is the consumer's own
 * server; `headers` carries its sign-in.
 */
class DiditSessionClient(
    serverBase: String,
    private val http: OkHttpClient = OkHttpClient(),
    private val headers: suspend () -> Map<String, String> = { emptyMap() },
) {
    private val url = serverBase.trimEnd('/') + "/api/identity/didit-session"

    suspend fun start(deviceCommitment: String, platform: String = "android"): DiditSession {
        val (status, out) = postJson(http, url, mapOf("deviceCommitment" to deviceCommitment, "platform" to platform), headers())
        if (status != 200 || out.optString("sessionId").isEmpty() || out.optString("url").isEmpty())
            throw refusal(status, out, "Verification couldn't start. Try again.")
        return DiditSession(out.getString("sessionId"), out.optString("userId"), out.getString("url"))
    }
}

/**
 * The enclave calls, for every config (Thumbprint's voter included). `gateBase` is e.g.
 * https://attest.thumbprint.us:8443. Every call is sealed with Oblivious HTTP ([EnclaveTransport]):
 * to `ohttpKeyConfigsHex` when given, to the shared enclave's pins on its host.
 */
class TenantEnrollmentClient(gateBase: String, http: OkHttpClient = OkHttpClient(), ohttpKeyConfigsHex: List<String>? = null) {
    private val base = gateBase.trimEnd('/')
    // Built on first use, so a pin this code can't use fails the call, never the app's start.
    private val http: OkHttpClient by lazy { EnclaveTransport.sealing(http, gateBase, ohttpKeyConfigsHex) }

    /**
     * Trades an approved Didit session, once, for this device's credential. `userId` is e.g. "bigglom:<uid>".
     * `idToken`: the account's sign-in ID token, required when the tenant's manifest names a sign-in
     * (auth.oidc); the enclave checks its subject is the account in `userId` (403 account_unproven).
     */
    suspend fun enrollDeviceSecret(sessionId: String, userId: String, enrollmentSecretHex: String, idToken: String? = null): DiditDevice {
        val body = mutableMapOf("session_id" to sessionId, "user_id" to userId, "enrollment_secret" to enrollmentSecretHex)
        if (!idToken.isNullOrEmpty()) body["id_token"] = idToken
        val out = post("/device-secret/enroll", body)
        val device = DiditDevice(userId, out.optString("device_id"), out.optString("secret_hex"), out.optString("identity_key_hex"))
        if (device.deviceId.isEmpty() || device.secretHex.hexToBytes()?.size != 32 || device.identityKeyHex.hexToBytes()?.size != 32) {
            throw EnrollmentRefusal(200, null, "unexpected enrollment response")
        }
        return device
    }

    /**
     * The enclave's statement for one device key and scope (Didit tenants, and the recovery scope on identus tenants).
     * streamNonce: required for a cam scope (one enrollment per stream, so a creator's streams aren't linkable), refused otherwise.
     */
    suspend fun attestScope(device: DiditDevice, devicePubHex: String, scope: String, ledger: String?, streamNonce: String? = null): ScopeAttestation {
        val proof = TenantEnrollment.deviceProof(device, devicePubHex, scope)
        val body = proof - "identity_key" + mapOf("voter_pub_key" to devicePubHex, "poll_id" to scope, "identity_key" to proof.getValue("identity_key")) +
            (ledger?.let { mapOf("ledger" to it) } ?: emptyMap()) + (streamNonce?.let { mapOf("stream_nonce" to it) } ?: emptyMap())
        return attestation(post("/attest", body))
    }

    /**
     * The enclave's statement, per entry, that it is this Didit holder's (POST /entry/owner), for entries
     * enrolled over their own id (cam streams, chat messages): a new phone finds its own with a fresh scan
     * and nothing stored. Up to 256 ids; entries not theirs are left out. Each statement is signed for
     * 5 minutes, for a tenant server to check (adapters/server/entryOwner).
     */
    suspend fun entryOwner(device: DiditDevice, devicePubHex: String, scope: String, ledger: String, submissionIds: List<String>): List<EntryOwnership> {
        checkIds(submissionIds)
        return owned(TenantEnrollment.deviceProof(device, devicePubHex, scope) + mapOf("voter_pub_key" to devicePubHex), scope, ledger, submissionIds)
    }

    /** The same, on sign-in tenants (identity.provider none, auth.oidc: store-family configs): proven with the account's ID token. */
    suspend fun entryOwner(idToken: String, scope: String, ledger: String, submissionIds: List<String>): List<EntryOwnership> {
        checkIds(submissionIds)
        return owned(mapOf("id_token" to idToken), scope, ledger, submissionIds)
    }

    /**
     * Enrolls one device key for one scope from the signed-in account (POST /enroll/oidc), on sign-in tenants.
     * messageNonce: a chat message's or cam stream's own public id, required for chat and cam scopes, refused otherwise.
     */
    suspend fun enrollWithAccount(idToken: String, devicePubHex: String, scope: String, ledger: String, messageNonce: String? = null): ScopeAttestation {
        val body = mapOf("ledger" to ledger, "scope" to scope, "device_pub_key" to devicePubHex, "id_token" to idToken) +
            (messageNonce?.let { mapOf("message_nonce" to it) } ?: emptyMap())
        val (status, out) = postJson(http, base + "/enroll/oidc", body)
        if (status !in 200..299) throw refusal(status, out, "enrollment refused")
        val hash = out.optString("identity_hash"); val sig = out.optString("idv_attestation_sig")
        if (!hash.matches(Regex("^[0-9a-f]{64}$")) || sig.isEmpty()) throw EnrollmentRefusal(200, null, "unexpected enrollment response")
        return ScopeAttestation(hash, sig, null, if (out.has("weight")) out.optInt("weight") else null)
    }

    private fun checkIds(ids: List<String>) {
        if (ids.isEmpty() || ids.size > 256 || ids.any { !Regex("^[0-9a-f]{64}$").matches(it) })
            throw EnrollmentRefusal(0, null, "submission ids must be 32 bytes of hex (at most 256)")
    }

    private suspend fun owned(proof: Map<String, Any>, scope: String, ledger: String, submissionIds: List<String>): List<EntryOwnership> {
        val body: Map<String, Any> = proof + mapOf("ledger" to ledger, "scope" to scope, "submission_ids" to JSONArray(submissionIds))
        val (status, out) = postJson(http, base + "/entry/owner", body)
        if (status !in 200..299) throw refusal(status, out, "Enclave HTTP $status")
        val arr = out.optJSONArray("owned") ?: JSONArray()
        return (0 until arr.length()).mapNotNull { i ->
            val o = arr.getJSONObject(i)
            val id = o.optString("submission_id"); val st = o.optString("statement"); val sig = o.optString("signature")
            if (id.isEmpty() || st.isEmpty() || sig.isEmpty()) null else EntryOwnership(id, st, sig)
        }
    }

    /** Asks the enclave for a proof request for one scope (identus tenants): presentation id and the holder's out-of-band request. */
    suspend fun requestPresentation(ledger: String, scope: String, devicePubHex: String): Pair<String, String> {
        val out = post("/identus/presentation-request", mapOf("ledger" to ledger, "scope" to scope, "voter_pub_key" to devicePubHex))
        val id = out.optString("presentation_id"); val url = out.optString("invitation_url")
        if (id.isEmpty() || url.isEmpty()) throw EnrollmentRefusal(200, null, "unexpected presentation request")
        return id to url
    }

    /** Checks once whether the holder's presentation was verified: null while pending. */
    suspend fun checkPresentation(ledger: String, scope: String, device: DiditDevice, devicePubHex: String, presentationId: String, grant: JSONObject? = null): ScopeAttestation? {
        val body: Map<String, Any> = TenantEnrollment.deviceProof(device, devicePubHex, scope) +
            mapOf("ledger" to ledger, "scope" to scope, "voter_pub_key" to devicePubHex, "presentation_id" to presentationId) +
            (grant?.let { mapOf("grant" to it) } ?: emptyMap())
        val (status, out) = postJson(http, base + "/identus/attest", body)
        if (status == 202) return null
        if (status !in 200..299) throw refusal(status, out, "Enclave HTTP $status")
        return attestation(out)
    }

    /** Polls [checkPresentation] until the holder answers (default every 2 s, up to 60 s). */
    suspend fun awaitPresentation(ledger: String, scope: String, device: DiditDevice, devicePubHex: String, presentationId: String,
                                  intervalMs: Long = 2000, timeoutMs: Long = 60000, grant: JSONObject? = null): ScopeAttestation {
        val deadline = System.currentTimeMillis() + timeoutMs
        while (true) {
            checkPresentation(ledger, scope, device, devicePubHex, presentationId, grant)?.let { return it }
            if (System.currentTimeMillis() + intervalMs > deadline) throw EnrollmentRefusal(0, "timeout", "The credential wasn't presented in time.")
            delay(intervalMs)
        }
    }

    private fun attestation(out: JSONObject): ScopeAttestation {
        val ih = out.optString("identity_hash"); val sig = out.optString("idv_attestation_sig")
        if (ih.isEmpty() || sig.hexToBytes() == null) throw EnrollmentRefusal(200, null, "unexpected attestation response")
        return ScopeAttestation(ih, sig, out.optString("signed_scope").ifEmpty { null }, if (out.has("weight")) out.optInt("weight") else null)
    }

    /**
     * The enclave's identity approval of a recovery update after an erase
     * (/recovery/tenant/authorize), proven with the Didit device credential for
     * the new key. Returns {payload, identity_signature}.
     */
    suspend fun authorizeRecovery(ledger: String, tenant: String, device: DiditDevice, data: JSONObject): JSONObject {
        val pollId = data.getString("scoping_id"); val pub = data.getString("voter_pub_key")
        val scope = TenantBallot.scope(tenant, pollId)
        val body: Map<String, Any> = TenantEnrollment.deviceProof(device, pub, scope) + mapOf("ledger" to ledger, "scope" to scope, "voter_pub_key" to pub, "data" to data)
        val (status, out) = postJson(http, base + "/recovery/tenant/authorize", body)
        if (status !in 200..299) throw refusal(status, out, "Enclave HTTP $status")
        return out
    }

    /**
     * The same approval for a two-list core (store, chat, cam) on a sign-in tenant, proven with the
     * account's ID token (web twoListClient recoverAndReplace). `data` is the replace or withdraw
     * envelope's data; the approval binds that exact write. Returns the approval for the RA's co-sign.
     */
    suspend fun authorizeTwoListRecovery(idToken: String, ledger: String, scope: String, op: String, devicePubHex: String, data: JSONObject): JSONObject {
        require(op == "replace" || op == "withdraw") { "recovery replaces or withdraws" }
        val body: Map<String, Any> = mapOf("ledger" to ledger, "scope" to scope, "op" to op, "voter_pub_key" to devicePubHex, "data" to data, "id_token" to idToken)
        val (status, out) = postJson(http, base + "/recovery/tenant/authorize", body)
        if (status !in 200..299) throw refusal(status, out, "Enclave HTTP $status")
        return out
    }

    /** POST /participation-stamp: an "I voted" stamp naming neither account nor ballot; null if not counted. */
    suspend fun participationStamp(device: DiditDevice, pollId: String): String? {
        val timestamp = TenantEnrollment.timestamp()
        val mac = EnclaveClient.mac(device.secretHex, listOf("shyware-participation-stamp-request-v1", device.userId, device.deviceId, pollId, timestamp))
        val (status, out) = postJson(http, base + "/participation-stamp", mapOf("user_id" to device.userId, "device_id" to device.deviceId,
            "poll_id" to pollId, "timestamp" to timestamp, "mac" to mac, "identity_key" to device.identityKeyHex))
        if (status == 404) return null
        if (status !in 200..299) throw refusal(status, out, "Enclave HTTP $status")
        return out.optString("stamp").ifEmpty { null }
    }

    /**
     * POST /device-secret/delegate: a credential under this device's verification for a browser it
     * approves, ending at `expiresAt` (at most an hour away). Returns the fields to seal to the browser.
     */
    suspend fun delegate(device: DiditDevice, expiresAt: String): Map<String, String> {
        val timestamp = TenantEnrollment.timestamp()
        val mac = EnclaveClient.mac(device.secretHex, listOf("shyware-device-delegate-request-v1", device.userId, device.deviceId, expiresAt, timestamp))
        val out = post("/device-secret/delegate", mapOf("user_id" to device.userId, "device_id" to device.deviceId,
            "identity_key" to device.identityKeyHex, "expires_at" to expiresAt, "timestamp" to timestamp, "mac" to mac))
        return listOf("device_id", "secret_hex", "identity_key_hex", "expires_at").associateWith { out.getString(it) }
    }

    private suspend fun post(path: String, body: Map<String, String>): JSONObject {
        val (status, out) = postJson(http, base + path, body)
        if (status !in 200..299) throw refusal(status, out, "Enclave HTTP $status")
        return out
    }
}

/**
 * The device's half of the tenant server's credential routes
 * (`mountCredentialRecovery`: `POST <prefix>/issue` and `<prefix>/revoke`).
 * Each request carries a fresh enclave statement for the recovery scope and
 * the device key's signature over `credential-<issue|revoke>:<scope>:<ms>:<nonce>`.
 *
 * @param apiBase the tenant's server, e.g. https://quorum.bigglom.com
 * @param headers e.g. the tenant's sign-in header, fetched per request
 */
class CredentialRecoveryClient(
    apiBase: String,
    private val prefix: String = "/api/credentials",
    private val http: OkHttpClient = OkHttpClient(),
    private val headers: suspend () -> Map<String, String> = { emptyMap() },
) {
    private val base = apiBase.trimEnd('/')

    data class Offer(val recordId: String, val invitationUrl: String?, val replaced: Boolean)

    suspend fun requestCredential(enclave: TenantEnrollmentClient, ledger: String, tenant: String, device: DiditDevice): Offer {
        val out = signedPost(enclave, ledger, tenant, device, "/issue", "issue")
        return Offer(out.optString("recordId"), out.optString("invitationUrl").ifEmpty { null }, out.optBoolean("replaced"))
    }

    /** Revokes the person's credential and drops the issuer's record. Call before a wipe. False when there was nothing to revoke. */
    suspend fun revokeCredential(enclave: TenantEnrollmentClient, ledger: String, tenant: String, device: DiditDevice): Boolean =
        signedPost(enclave, ledger, tenant, device, "/revoke", "revoke").optBoolean("revoked")

    private suspend fun signedPost(enclave: TenantEnrollmentClient, ledger: String, tenant: String, device: DiditDevice, path: String, verb: String): JSONObject {
        val scope = TenantEnrollment.recoveryScope(tenant)
        val key = TenantEnrollment.newDeviceKey()
        val attestation = enclave.attestScope(device, key.publicHex, scope, ledger)
        val timestamp = System.currentTimeMillis()
        val nonce = ByteArray(16).also { SecureRandom().nextBytes(it) }.toHex()
        val signature = key.sign("credential-$verb:$scope:$timestamp:$nonce".toByteArray())
        val (status, out) = postJson(http, base + prefix + path, mapOf(
            "device_pub_key" to key.publicHex, "identity_hash" to attestation.identityHash, "idv_attestation_sig" to attestation.signatureBase64,
            "timestamp" to timestamp, "nonce" to nonce, "device_sig" to Base64.getEncoder().encodeToString(signature),
        ), headers())
        if (status !in 200..299) throw refusal(status, out, "credential request failed (HTTP $status)")
        return out
    }
}
