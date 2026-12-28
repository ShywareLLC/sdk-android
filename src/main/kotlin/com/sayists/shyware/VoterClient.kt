package com.sayists.shyware

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONArray
import org.json.JSONObject
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import java.util.concurrent.ConcurrentHashMap

/** A ballot record as the ledger publishes it (GET /polls/{id}/votes). */
data class LedgerBallot(val ballotId: String, val choices: List<String>, val voterPubKeyHash: String, val superseded: Boolean)

/** A browser waiting for this app's approval. */
/** A browser waiting for approval; a v2 browser's X-Wing key is trusted only against its QR code's commitment. */
data class PendingBrowser(val sessionId: String, val createdAt: Long, val expiresAt: Long, val browserKeyXWing: String? = null)

/** What the relay granted a browser this phone approved. */
/** `credentialSent`: this phone's verification went with the approval (confirm with browserConfirmed). */
data class BrowserApproval(val writeOnly: Boolean, val approvedUntil: Long, val allowedActions: List<String>, val credentialSent: Boolean = false)

class RelayException(val status: Int, message: String) : Exception(message)

/**
 * The Android voter, as the iOS SDK's VotingClient: this device builds and
 * signs every ballot itself with a per-poll ML-DSA-65 key, the IDV enclave
 * attests only that public key, and the relay never sees a private
 * key. Each submission carries this device's presence verdict and a Play
 * Integrity token bound to the exact bytes sent; in a location-gated
 * deployment the relay decides the ballot's posture from them
 * (core api/server/posture_gate.go).
 *
 * Replaces VotingClient, whose cast endpoint built ballots on the server.
 */
class VoterClient(
    private val manifest: ShyConfig,
    private val http: OkHttpClient,
    store: SecretStore,
    private val userId: String,
    private val idToken: suspend () -> String?,
    /** RequestAttestation.header, or null where Play Integrity is unavailable. */
    private val attestation: (suspend (ByteArray) -> String)?,
    /** DevicePresence.assess, bound to the app's context. */
    private val presence: suspend (List<String>) -> DevicePresenceVerdict,
    private val scope: CoroutineScope,
    /**
     * A tenant on a shared ledger (e.g. "seda-haqq" on "community"): ballot
     * keys are attested for the scope "<tenant>/voting/<poll>" on that ledger,
     * the scope the tenant's relay checks. Null (Thumbprint's own ledger): the
     * poll id alone, as before. Defaults to what the manifest says
     * (deployment.ledger_tenancy "shared": app.id on its ledger).
     */
    tenant: String? = null,
    ledger: String? = null,
    /**
     * The account's OIDC ID token for device enrollment, required by the enclave when the
     * tenant's manifest names a sign-in (auth.oidc), e.g. the app's own sign-in idToken(). Null:
     * none is sent (Thumbprint's own ledger).
     */
    private val signInIdToken: (suspend () -> String?)? = null,
) {
    /** Explicit arguments win; otherwise the manifest says (ShyConfig.ledgerTenant). */
    private val tenant: String? = tenant ?: manifest.ledgerTenant()?.tenant
    private val ledger: String? = ledger ?: manifest.ledgerTenant()?.ledger
    /**
     * This account's poll keys: the shared [ScopeKeys] (core "voting"), write-only
     * by default, kept with the read cache on ([readCache], [setReadCache]).
     */
    private val keys = ScopeKeys(store, userId, "voting") { manifest.receipts?.localKeyPersistence == true }

    /**
     * The persistent read cache: whether this device keeps its keys (every
     * core of this account), so the app can show and change votes without the
     * reconciling authority. The person's choice, stored on the device;
     * without one, the manifest's receipts.local_key_persistence (default
     * off). The panic wipe ([ShywareWipe.erase]) removes the choice with
     * everything else.
     */
    val readCache: Boolean get() = keys.readCache

    /**
     * Turns the read cache on or off ([ScopeKeys.setReadCache]). Off is the
     * wipe; a vote cast before stays on the ledger, and finding it again goes
     * through the reconciled read ([findMyBallot]) after a fresh enclave
     * attestation.
     */
    fun setReadCache(enabled: Boolean) = keys.setReadCache(enabled)

    private fun keyFor(pollId: String): VoterKey = keys.keyFor(pollId)
    private fun existingKey(pollId: String): VoterKey? = keys.existing(pollId)
    private val secrets = store
    private val relay = (manifest.api.submitBaseUrl ?: manifest.api.baseUrl).trimEnd('/')
    private val enclave = manifest.identity.attestationServiceBaseUrl?.let {
        EnclaveClient(it, manifest.identity.attestationServiceOhttpKeyConfigHex, http, manifest.identity.attestationServiceOhttpKeyConfigsHex)
    }
    private val jsonType = "application/json".toMediaType()

    @Volatile private var presenceChallenge: String? = null
    @Volatile private var restrictedRegions: List<String> = manifest.receipts?.highRiskRegionBlocklist ?: emptyList()

    // MARK: - Cover traffic

    private val headersFor = ConcurrentHashMap<String, String>()
    private val cover: CoverTrafficAdapter? =
        if (manifest.deployment.submissionDispatch == "cover_traffic")
            CoverTrafficAdapter(manifest.deployment.coverTrafficRate ?: 10.0, scope) { bytes -> sendDispatch(bytes) }
        else null

    /** Start on foreground, signed in; stop on background or sign-out. */
    fun startCoverTraffic() { cover?.start() }
    fun stopCoverTraffic() { cover?.stop() }

    /**
     * A real dispatch carries the Play Integrity token computed when it was
     * queued, over the exact padded envelope the relay hashes. Decoys carry a
     * same-shaped placeholder: Play's quota can't attest ten decoys a minute,
     * and the relay discards decoys before checking anything. The edge proxy,
     * which terminates TLS, could tell the two apart; cover traffic was never
     * claimed to hide headers.
     */
    private suspend fun sendDispatch(bytes: ByteArray): ByteArray {
        val digest = sha256(bytes)
        val token = headersFor.remove(digest) ?: placeholderToken(digest)
        val response = postRaw("/dispatch", bytes, token)
        val result = JSONObject(String(response))
        applyChallenge(result)
        val status = result.optInt("status", 0)
        val body = result.optJSONObject("body") ?: JSONObject()
        if (status !in 200..299) throw RelayException(status, body.optString("error", "Dispatch rejected"))
        return body.toString().toByteArray()
    }

    private fun placeholderToken(digest: String): String {
        val filler = ByteArray(PLACEHOLDER_TOKEN_BYTES).also { SecureRandom().nextBytes(it) }
        return RequestAttestation.headerValue(Base64.getUrlEncoder().withoutPadding().encodeToString(filler), digest)
    }

    // MARK: - Posture and presence

    /** Refreshes the relay's presence challenge and restricted regions. */
    suspend fun refreshPosture(): JSONObject? = withContext(Dispatchers.IO) {
        val path = manifest.deployment.postureEndpoint ?: "/api/v1/posture"
        runCatching { JSONObject(String(get(path))) }.getOrNull()?.also { applyChallenge(it) }
    }

    private fun applyChallenge(response: JSONObject) {
        response.optString("presence_challenge").takeIf { it.isNotEmpty() }?.let { presenceChallenge = it }
        response.optJSONArray("restricted_regions")?.let { list -> restrictedRegions = List(list.length()) { list.getString(it) } }
    }

    /** This device's verdict, whatever it says; null when the relay issued no challenge. */
    private suspend fun presenceBody(): Map<String, Any>? {
        if (presenceChallenge == null) refreshPosture()
        val challenge = presenceChallenge ?: return null
        return presence(restrictedRegions).body(challenge)
    }

    // MARK: - Enrollment

    fun isEnrolled(): Boolean = device() != null

    /** Enrolls this device after Didit approves a verification started on it. */
    suspend fun enroll(diditSessionId: String, enrollmentSecretHex: String) {
        if (device() != null) return
        val client = enclave ?: throw IllegalStateException("This deployment has no attestation service")
        val enrolled = client.enrollDeviceSecret(diditSessionId, userId, enrollmentSecretHex, signInIdToken?.invoke())
        secrets.put(deviceKey(), JSONObject(mapOf("device_id" to enrolled.deviceId, "secret_hex" to enrolled.secretHex, "identity_key_hex" to enrolled.identityKeyHex)).toString())
        // The member registry (zk polls), registered at the scan; a failure
        // here is retried by the first zk cast.
        if (tenant == null) runCatching { ensureMembership() }
    }

    private fun deviceKey() = "device-secret:$userId"

    private fun device(): EnrolledDevice? = secrets.get(deviceKey())?.let {
        runCatching { JSONObject(it).run { EnrolledDevice(getString("device_id"), getString("secret_hex"), getString("identity_key_hex")) } }.getOrNull()
    }

    // MARK: - Member registry (zk polls; core domain/state/membership.go)

    private fun membershipKey() = "membership-secret:$userId"

    /** The registry as the chain publishes it: commitments in order, members' identity hashes. */
    private suspend fun registry(): Pair<List<String>, Set<String>> {
        val o = JSONObject(String(get("/membership")))
        fun list(k: String) = o.optJSONArray(k)?.let { a -> List(a.length()) { a.getString(it) } } ?: emptyList()
        return list("leaves") to list("members").toSet()
    }

    /**
     * Registers this device's membership commitment (Thumbprint's own ledger):
     * a 32-byte secret made here and never sent, its commitment published in
     * the registry through the gate. A member whose registration is on the
     * ledger under another secret (a lost phone) replaces it; the relay, as
     * reconciling authority, approves the replacement for the same enrolled
     * identity. Returns true once this device's commitment is on the ledger;
     * false while a registration it just sent waits for the next release. A
     * member holds one commitment: a person registered from another device
     * gets [MembershipElsewhere] unless [replace] (the person's choice to move
     * it here; the other device stops proving).
     */
    suspend fun ensureMembership(replace: Boolean = false): Boolean {
        check(tenant == null) { "A tenant's members register through its server (twoListRoutes core membership)" }
        val client = enclave ?: throw IllegalStateException("This deployment has no attestation service")
        val device = device() ?: throw IllegalStateException("This device isn't enrolled; verify your identity on it first")
        val secret = secrets.get(membershipKey()) ?: Membership.newSecret().also { secrets.put(membershipKey(), it) }
        val (leaves, members) = registry()
        if (Membership.commitment(secret) in leaves) return true
        val key = VoterKey.random()
        val a = client.attestKey(userId, device, key.publicKeyHex, Membership.THUMBPRINT_SCOPE, ledger)
        val op = if (a.identityHash in members) "replace" else "register"
        if (op == "replace" && !replace) throw MembershipElsewhere()
        val (hash, height) = beacon()
        val envelope = Membership.registration(op, secret, key, ScopeAttestation(a.identityHash, a.signature.toHex(), Membership.THUMBPRINT_SCOPE), TenantBallot.Beacon(hash, height))
        val bytes = envelope.toString().toByteArray()
        postRaw("/membership/register", bytes, attestation?.invoke(bytes))
        return false
    }

    /** Whether `pollId` is a zk poll (its casts prove membership). */
    private suspend fun isZkPoll(pollId: String): Boolean =
        runCatching { JSONObject(String(get("/polls/$pollId"))).let { it.optJSONObject("poll") ?: it }.optBoolean("zk", false) }.getOrDefault(false)

    /** A zk cast's proof for this key and nonce, or MembershipPending while the registration waits. */
    private suspend fun membershipProof(pollId: String, key: VoterKey, nonce: String): Membership.Proof {
        val secret = secrets.get(membershipKey())
        if (secret != null) {
            val (leaves, _) = registry()
            if (Membership.commitment(secret) in leaves) return Membership.prove(secret, leaves, null, pollId, key.publicKeyHex, nonce)
        }
        ensureMembership()
        throw MembershipPending()
    }

    /** This device's registration was sent and is not on the ledger yet; cast again shortly. */
    class MembershipPending : IllegalStateException("Your membership is being registered on the ledger; try again in a minute")

    /** This person's membership is registered from another device; ensureMembership(replace = true) moves it here. */
    class MembershipElsewhere : IllegalStateException("Your membership is on another device; move it to this one to vote in this poll here")

    // MARK: - Ballots

    private suspend fun beacon(): Pair<String, Long> {
        val status = JSONObject(String(get("/health"))).getJSONObject("result").getJSONObject("sync_info")
        // CometBFT serializes block hashes upper-case; the chain compares lower-case.
        return status.getString("latest_block_hash").lowercase() to status.getString("latest_block_height").toLong()
    }

    private suspend fun attested(pollId: String, key: VoterKey, data: JSONObject) {
        val client = enclave ?: return
        val device = device() ?: throw IllegalStateException("This device isn't enrolled; verify your identity on it first")
        val a = client.attestKey(userId, device, key.publicKeyHex, tenant?.let { "$it/voting/$pollId" } ?: pollId, ledger)
        data.put("idv_attestation_sig", Base64.getEncoder().encodeToString(a.signature))
        data.put("identity_hash", a.identityHash)
    }

    /** Builds this device's signed cast for `pollId` (TxTypeBallotCast). */
    suspend fun buildCast(pollId: String, choice: String): Pair<String, String> {
        val key = keyFor(pollId)
        val nonce = randomHex()
        val (hash, height) = beacon()
        val data = JSONObject()
            .put("scoping_id", pollId).put("choices", JSONArray(listOf(choice))).put("submission_nonce", nonce)
            .put("beacon_block_hash", hash).put("beacon_block_height", height).put("timestamp", System.currentTimeMillis() / 1000)
            .put("voter_pub_key", key.publicKeyHex)
            .put("voter_sig", Base64.getEncoder().encodeToString(key.sign(BallotSigMessage.cast(nonce, pollId, listOf(choice)))))
        if (tenant == null && isZkPoll(pollId)) data.put("membership", membershipProof(pollId, key, nonce).json())
        attested(pollId, key, data)
        return JSONObject().put("type", 2).put("signature", "AQ==").put("data", data).toString() to deriveBallotId(hash, nonce)
    }

    /**
     * Casts `choice`. Returns true when the relay took it write-only (this
     * device was inside a restricted region, tunnelling, unplaced, or not
     * certified), in which case nothing can show it back later.
     */
    suspend fun cast(pollId: String, choice: String): Boolean {
        val hadKey = keys.isStored(pollId)
        val (tx, _) = buildCast(pollId, choice)
        val body = JSONObject().put("tx", tx)
        presenceBody()?.let { body.put("device_presence", JSONObject(it)) }
        val response = submit("cast", "/ballots", body)
        val writeOnly = response.optBoolean("write_only", false)
        // Write-only, as on iOS (VotingClient.voterKey): the device must not
        // keep a key that finds this ballot on the public ledger, or a seized
        // phone shows the vote. A key from an earlier cast of this poll stays,
        // so a retry is still the same voter. Changing it later goes through
        // recovery (the enclave and the reconciling authority), from a phone
        // that passes the posture checks.
        if (writeOnly) keys.markWriteOnly(pollId, keepExisting = hadKey)
        return writeOnly
    }

    /**
     * Replaces (or, with no choice, withdraws) this account's ballot through
     * the reconciled path, where the relay finds it by identity. The same
     * per-poll key signs, so the chain sees the same voter.
     */
    suspend fun change(pollId: String, newChoice: String?) {
        val key = existingKey(pollId) ?: keyFor(pollId)
        val nonce = randomHex()
        val (hash, height) = beacon()
        val choices = listOfNotNull(newChoice)
        val body = JSONObject()
            .put("scoping_id", pollId).put("new_choices", JSONArray(choices)).put("new_submission_nonce", nonce)
            .put("beacon_block_hash", hash).put("beacon_block_height", height).put("timestamp", System.currentTimeMillis() / 1000)
            .put("voter_pub_key", key.publicKeyHex)
            .put("voter_sig", Base64.getEncoder().encodeToString(key.sign(BallotSigMessage.update(nonce, pollId, choices))))
        attested(pollId, key, body)
        presenceBody()?.let { body.put("device_presence", JSONObject(it)) }
        submit("update", "/ballots/update", body)
    }

    /**
     * Your current ballot. With a key kept on this device (the opt-in), found
     * by that key against the public records, asking no server whose it is.
     * Without one (write-only by default), the reconciled read: a fresh key
     * the enclave enrolls for this poll asks the reconciling authority which
     * ballot is this person's; it answers with the ballot id only, and the
     * choice is read here from the public records. Null after a write-only
     * cast, or when this person has no live ballot in the poll.
     */
    suspend fun findMyBallot(pollId: String): LedgerBallot? {
        if (keys.isWriteOnly(pollId)) return null
        existingKey(pollId)?.let { key -> ownBallot(votes(pollId), key.publicKeyHex, pollId)?.let { return it } }
        val id = reconciledRead(pollId) ?: return null
        return votes(pollId).firstOrNull { it.ballotId == id && !it.superseded }
    }

    /** POST /recovery/target: the RA's answer, a ballot id or null (core api/server/reconcile_read.go). */
    private suspend fun reconciledRead(pollId: String): String? {
        val client = enclave ?: return null
        val device = device() ?: throw IllegalStateException("This device isn't enrolled; verify your identity on it first")
        val key = keyFor(pollId)
        val scope = tenant?.let { "$it/voting/$pollId" } ?: pollId
        val (signature, identityHash) = client.attest(userId, device, key.publicKeyHex, scope, ledger)
        val timestamp = System.currentTimeMillis() / 1000
        val body = JSONObject()
            .put("poll_id", pollId).put("identity_hash", identityHash).put("voter_pub_key", key.publicKeyHex)
            .put("idv_attestation_sig", signature.toHex()).put("timestamp", timestamp)
            .put("device_sig", Base64.getEncoder().encodeToString(key.sign(reconcileReadMessage(scope, identityHash, timestamp))))
            .toString().toByteArray()
        return try {
            JSONObject(String(postRaw("/recovery/target", body, attestation?.invoke(body)))).optString("submission_id").ifEmpty { null }
        } catch (e: RelayException) {
            if (e.status == 404) null else throw e
        }
    }

    /**
     * The poll's public ballots. The relay passes the chain's /votes query
     * through: a map keyed by ballot id. A bare array or {"votes": [...]}
     * (older relays) is read too, as iOS's VotesResponse and the web's
     * pickOwnBallot do.
     */
    suspend fun votes(pollId: String): List<LedgerBallot> {
        val text = String(get("/polls/$pollId/votes")).trim()
        val records: List<JSONObject> = when {
            text.startsWith("[") -> JSONArray(text).let { a -> List(a.length()) { a.getJSONObject(it) } }
            else -> {
                val o = JSONObject(text)
                o.optJSONArray("votes")?.let { a -> List(a.length()) { a.getJSONObject(it) } }
                    ?: o.keys().asSequence().mapNotNull { o.optJSONObject(it) }.toList()
            }
        }
        return records.map { v ->
            val choices = v.optJSONArray("choices") ?: JSONArray()
            LedgerBallot(v.optString("ballot_id"), List(choices.length()) { choices.getString(it) }, v.optString("voter_pub_key_hash"), v.optBoolean("superseded"))
        }
    }

    /** An "I voted" stamp for `pollId`, or null if this account has no counted vote there. */
    suspend fun participationStamp(pollId: String): String? {
        val client = enclave ?: return null
        val device = device() ?: return null
        return client.participationStamp(userId, device, pollId)
    }

    private suspend fun submit(kind: String, path: String, body: JSONObject): JSONObject {
        val response = if (cover != null) {
            val element: JsonElement = Json.parseToJsonElement(body.toString())
            val envelope = CoverTrafficAdapter.encode(kind, element)
            val digest = sha256(envelope)
            attestation?.let { headersFor[digest] = it(envelope) }
            try { String(cover.submit(kind, element)) } finally { headersFor.remove(digest) }
        } else {
            val bytes = body.toString().toByteArray()
            String(postRaw(path, bytes, attestation?.invoke(bytes)))
        }
        val json = JSONObject(response)
        applyChallenge(json)
        json.optString("error").takeIf { it.isNotEmpty() }?.let { throw RelayException(0, it) }
        return json
    }

    // MARK: - Browsers this phone approves

    suspend fun pendingBrowsers(): List<PendingBrowser> {
        val list = JSONObject(String(postRaw("/web-sessions/pending", "{}".toByteArray(), null))).optJSONArray("sessions") ?: JSONArray()
        return List(list.length()) { i ->
            list.getJSONObject(i).run {
                PendingBrowser(getString("session_id"), getLong("created_at"), getLong("expires_at"),
                    optString("browser_key_xwing").takeIf { it.isNotEmpty() })
            }
        }
    }

    /**
     * Approves a browser with the code it shows. The approval carries this
     * device's attested presence verdict: outside the restricted regions the
     * browser may vote and change votes; inside, it may only vote, write-only.
     */
    suspend fun approveBrowser(sessionId: String, code: String, browserKey: String? = null): BrowserApproval {
        val body = JSONObject().put("session_id", sessionId).put("code", code)
        val delegated = delegatedCredential(sessionId, browserKey)
        delegated?.let { body.put("credential", it.first) }
        presenceBody()?.let { body.put("device_presence", JSONObject(it)) }
        val bytes = body.toString().toByteArray()
        val out = JSONObject(String(postRaw("/web-sessions/approve", bytes, attestation?.invoke(bytes))))
        val actions = out.optJSONArray("allowed_actions") ?: JSONArray()
        delegated?.let { sentSecrets[sessionId] = it.second }
        return BrowserApproval(out.optBoolean("write_only"), out.optLong("approved_until"), List(actions.length()) { actions.getString(it) }, delegated != null)
    }

    private val sentSecrets = java.util.concurrent.ConcurrentHashMap<String, String>()

    /**
     * Whether the browser approved as `sessionId` confirms it opened this
     * phone's verification: its receipt is an HMAC with the credential's
     * secret, which the relay never sees, so the relay can withhold it but
     * not fake it. Polls until `timeoutMs`; false means it didn't arrive.
     */
    suspend fun browserConfirmed(sessionId: String, timeoutMs: Long = 30_000): Boolean {
        val secret = sentSecrets[sessionId] ?: return false
        val expected = BrowserDelegation.receipt(secret, sessionId)
        val deadline = System.currentTimeMillis() + timeoutMs
        try {
            while (System.currentTimeMillis() < deadline) {
                val got = runCatching {
                    JSONObject(String(postRaw("/web-sessions/receipt", JSONObject().put("session_id", sessionId).toString().toByteArray(), null))).optString("receipt")
                }.getOrNull()
                if (got != null && got.length == expected.length && java.security.MessageDigest.isEqual(got.toByteArray(), expected.toByteArray())) return true
                kotlinx.coroutines.delay(2_000)
            }
            return false
        } finally {
            sentSecrets.remove(sessionId)
        }
    }

    /**
     * The browser borrows this phone's verification instead of scanning: a
     * credential from the enclave that ends with the approval, sealed to the
     * browser's key (BrowserDelegation). Null, and the browser verifies on its
     * own, when it sent no key or this phone isn't enrolled.
     */
    private suspend fun delegatedCredential(sessionId: String, browserKey: String?): Pair<String, String>? {
        if (browserKey == null) return null
        // v2: the QR code carried the X-Wing key's commitment; the key comes
        // from the relay and is used only if it matches.
        val xwingKey = if (browserKey.length == 43) {
            val key = runCatching { pendingBrowsers() }.getOrNull()?.firstOrNull { it.sessionId == sessionId }?.browserKeyXWing ?: return null
            if (!BrowserDelegation.browserKeyMatches(key, browserKey)) return null
            key
        } else {
            if (BrowserDelegation.browserKey(browserKey) == null) return null
            null
        }
        val device = device() ?: return null
        val client = enclave ?: return null
        return runCatching {
            val until = EnclaveClient.timestamp(java.util.Date(System.currentTimeMillis() + BROWSER_DELEGATION_MS))
            val credential = client.delegate(userId, device, until)
            val sealed = if (xwingKey != null) BrowserDelegation.sealV2(xwingKey, sessionId, credential) else BrowserDelegation.seal(browserKey, sessionId, credential)
            sealed to credential.getValue("secret_hex")
        }.getOrNull()
    }

    suspend fun denyBrowser(sessionId: String) {
        postRaw("/web-sessions/deny", JSONObject().put("session_id", sessionId).toString().toByteArray(), null)
    }

    // MARK: - HTTP

    private suspend fun get(path: String): ByteArray = withContext(Dispatchers.IO) {
        val request = Request.Builder().url(relay + path).get().apply { idToken()?.let { header("Authorization", "Bearer $it") } }.build()
        http.newCall(request).execute().use { response ->
            val bytes = response.body?.bytes() ?: ByteArray(0)
            if (!response.isSuccessful) throw RelayException(response.code, errorOf(bytes, response.code))
            bytes
        }
    }

    private suspend fun postRaw(path: String, body: ByteArray, attestToken: String?): ByteArray = withContext(Dispatchers.IO) {
        val request = Request.Builder().url(relay + path).post(body.toRequestBody(jsonType)).apply {
            idToken()?.let { header("Authorization", "Bearer $it") }
            if (attestToken != null) {
                header("X-Attest-Platform", RequestAttestation.PLATFORM)
                header("X-Attest-Token", attestToken)
            }
        }.build()
        http.newCall(request).execute().use { response ->
            val bytes = response.body?.bytes() ?: ByteArray(0)
            if (!response.isSuccessful) throw RelayException(response.code, errorOf(bytes, response.code))
            bytes
        }
    }

    private fun errorOf(bytes: ByteArray, status: Int): String =
        runCatching { JSONObject(String(bytes)).optString("error") }.getOrNull()?.takeIf { it.isNotEmpty() } ?: "HTTP $status"

    companion object {
        /** Typical standard Play Integrity token size, for decoy placeholders. */
        const val PLACEHOLDER_TOKEN_BYTES = 1100

        /** A browser's borrowed credential lasts as long as the relay's longest approval (an hour). */
        const val BROWSER_DELEGATION_MS = 60L * 60 * 1000

        /** What the fresh key signs for the reconciled read (the relay's ReconcileReadMessage). */
        fun reconcileReadMessage(scope: String, identityHash: String, timestamp: Long): ByteArray =
            "shyware-recovery-target:v1:$scope:$identityHash:$timestamp".toByteArray(Charsets.UTF_8)

        fun ownBallot(votes: List<LedgerBallot>, publicKeyHex: String, pollId: String): LedgerBallot? {
            val commitment = ballotOwnerCommitment(publicKeyHex, pollId)
            return votes.filter { it.voterPubKeyHash == commitment && !it.superseded }.singleOrNull()
        }

        private fun sha256(bytes: ByteArray) = MessageDigest.getInstance("SHA-256").digest(bytes).toHex()
        private fun randomHex() = ByteArray(32).also { SecureRandom().nextBytes(it) }.toHex()
    }
}
