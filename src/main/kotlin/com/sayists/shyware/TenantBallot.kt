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
import java.util.Base64

// A tenant's polls on a shared ledger (an organization's proposals): the
// Kotlin half of the web SDK's clients/tenantBallot. Callers only, no UI.
//
//   1. OrgClient.fetchGrant: the tenant's server (its authority) grants this
//      member a vote on the poll, with their admin-set weight.
//   2. TenantEnrollmentClient.requestPresentation / awaitPresentation(grant=):
//      the enclave enrolls this poll's key (VoterKeyStore) for the full scope
//      "tenant/voting/<poll>"; on a weighted poll it binds the weight.
//   3. TenantBallot.cast / change, then OrgClient.submitBallot: the server
//      queues the envelope; only the admission gate publishes it.
//
// Keep each poll's key: it owns the ballot. After an erase the ballot stays
// counted; recoverAndChange changes it with a new key, the enclave giving its
// identity approval and the tenant's reconciling authority its co-signature.

object TenantBallot {
    fun scope(tenant: String, pollId: String): String {
        require(Regex("^[a-z0-9][a-z0-9_-]{0,62}$").matches(tenant) && Regex("^[A-Za-z0-9._:-]{1,128}$").matches(pollId)) { "invalid tenant or poll id" }
        return "$tenant/voting/$pollId"
    }

    /** What the device signs to ask which of its person's ballots to recover. */
    fun recoveryTargetMessage(scope: String, identityHash: String, timestamp: Long) = "shyware-recovery-target:v1:$scope:$identityHash:$timestamp"

    /** sha256(beacon_hash || nonce), the ballot id. */
    fun submissionId(beaconHashHex: String, nonceHex: String): String =
        MessageDigest.getInstance("SHA-256").digest((beaconHashHex.hexToBytes() ?: ByteArray(0)) + (nonceHex.hexToBytes() ?: ByteArray(0))).toHex()

    data class Beacon(val hash: String, val height: Long)
    /** What a sealed ballot must keep with its poll key to reveal it once the poll is paused. */
    data class Sealed(val choices: List<String>, val salt: String, val commitment: String)
    data class Ballot(val envelope: JSONObject, val submissionId: String, val sealed: Sealed? = null)

    private fun nonce() = ByteArray(32).also { SecureRandom().nextBytes(it) }.toHex()
    private fun b64(bytes: ByteArray) = Base64.getEncoder().encodeToString(bytes)

    // msg: the device message the poll key signs.
    private fun base(pollId: String, key: VoterKey, enrollment: ScopeAttestation, beacon: Beacon, msg: ByteArray) = JSONObject().apply {
        val sig = key.sign(msg)
        put("scoping_id", pollId)
        put("voter_pub_key", key.publicKeyHex)
        put("identity_hash", enrollment.identityHash)
        put("idv_attestation_sig", enrollment.signatureHex)
        put("beacon_block_hash", beacon.hash.lowercase())
        put("beacon_block_height", beacon.height)
        put("voter_sig", b64(sig))
        enrollment.weight?.let { put("weight", it) }
    }

    // A sealed poll's commitment and salt for these choices (none for a withdrawal).
    private fun seal(pollId: String, choices: List<String>): Sealed? {
        if (choices.isEmpty()) return null
        val salt = nonce()
        return Sealed(choices.toList(), salt, BallotSigMessage.sealedCommitment(pollId, choices, salt))
    }

    /**
     * A new ballot (type 2). sealed: the poll is sealed; the envelope carries
     * only the commitment, and the result's [Ballot.sealed] must be kept with
     * the poll's key to [reveal] the ballot once the poll is paused.
     */
    /** membership: on a zk poll, the member's secret and the registry's leaves (and root); the cast proves membership for this key and nonce. */
    data class MembershipInput(val secretHex: String, val leaves: List<String>, val root: String? = null)

    fun cast(pollId: String, key: VoterKey, enrollment: ScopeAttestation, beacon: Beacon, choices: List<String>, sealed: Boolean = false,
             membership: MembershipInput? = null): Ballot {
        require(choices.isNotEmpty()) { "choices are required" }
        val n = nonce()
        val s = if (sealed) seal(pollId, choices) else null
        val msg = s?.let { BallotSigMessage.sealed(false, n, pollId, it.commitment) } ?: BallotSigMessage.cast(n, pollId, choices)
        val data = base(pollId, key, enrollment, beacon, msg)
            .put("submission_nonce", n).put("choices", JSONArray(if (sealed) emptyList() else choices))
        s?.let { data.put("commitment", it.commitment) }
        membership?.let { data.put("membership", Membership.prove(it.secretHex, it.leaves, it.root, pollId, key.publicKeyHex, n).json()) }
        return Ballot(JSONObject().put("type", 2).put("data", data), submissionId(beacon.hash.lowercase(), n), s)
    }

    /** An update (type 6) of oldSubmissionId; empty choices withdraw. recoveryAuthorization: the enclave's identity approval and the RA's co-signature, after an erase. */
    fun change(pollId: String, key: VoterKey, enrollment: ScopeAttestation, beacon: Beacon, choices: List<String>, oldSubmissionId: String,
               recoveryAuthorization: JSONObject? = null, sealed: Boolean = false): Ballot {
        val n = nonce()
        val s = if (sealed) seal(pollId, choices) else null
        val msg = s?.let { BallotSigMessage.sealed(true, n, pollId, it.commitment) } ?: BallotSigMessage.update(n, pollId, if (sealed) emptyList() else choices)
        val data = base(pollId, key, enrollment, beacon, msg)
            .put("old_submission_id", oldSubmissionId).put("new_submission_nonce", n).put("new_choices", JSONArray(if (sealed) emptyList() else choices))
        s?.let { data.put("commitment", it.commitment) }
        recoveryAuthorization?.let { data.put("recovery_authorization", it) }
        return Ballot(JSONObject().put("type", 6).put("data", data), submissionId(beacon.hash.lowercase(), n), s)
    }

    /**
     * Reveals a sealed ballot while its poll is paused (type 8), with the key,
     * choices and salt the cast kept. The ballot keeps its id; the beacon and
     * nonce only satisfy the queue's envelope shape.
     */
    fun reveal(pollId: String, key: VoterKey, beacon: Beacon, ballotId: String, sealed: Sealed): Ballot {
        require(Regex("^[0-9a-f]{64}$").matches(ballotId) && Regex("^[0-9a-f]{64}$").matches(sealed.salt) && sealed.choices.isNotEmpty()) {
            "a reveal needs the ballot id, its choices and its salt"
        }
        val sig = key.sign(BallotSigMessage.reveal(ballotId, pollId, sealed.choices, sealed.salt))
        val data = JSONObject().put("scoping_id", pollId).put("old_submission_id", ballotId).put("choices", JSONArray(sealed.choices))
            .put("salt", sealed.salt).put("voter_pub_key", key.publicKeyHex).put("voter_sig", b64(sig))
            .put("submission_nonce", nonce()).put("beacon_block_hash", beacon.hash.lowercase()).put("beacon_block_height", beacon.height)
        return Ballot(JSONObject().put("type", 8).put("data", data), ballotId)
    }

    /** The signed body for the server's POST <ledger>/recovery/target. */
    fun recoveryTargetRequest(tenant: String, pollId: String, key: VoterKey, enrollment: ScopeAttestation, now: Long = System.currentTimeMillis() / 1000): JSONObject {
        val sig = key.sign(recoveryTargetMessage(scope(tenant, pollId), enrollment.identityHash, now).toByteArray())
        return JSONObject().put("poll_id", pollId).put("identity_hash", enrollment.identityHash).put("voter_pub_key", key.publicKeyHex)
            .put("idv_attestation_sig", enrollment.signatureHex).put("timestamp", now).put("device_sig", b64(sig))
            .apply { enrollment.weight?.let { put("weight", it) } }
    }

    /**
     * After an erase: changes the person's ballot with this poll's new key.
     * enrollment is the new key's (a fresh presentation with a grant).
     * sealed: the ballot recommits under the new key, which then owns it;
     * keep the result's [Ballot.sealed] with that key to [reveal] it.
     */
    suspend fun recoverAndChange(org: OrgClient, enclave: TenantEnrollmentClient, ledger: String, tenant: String, device: DiditDevice,
                                 pollId: String, key: VoterKey, enrollment: ScopeAttestation, choices: List<String>, sealed: Boolean = false): Ballot {
        val target = org.recoveryTarget(recoveryTargetRequest(tenant, pollId, key, enrollment))
        val old = target.getString("old_submission_id")
        val draft = change(pollId, key, enrollment, org.beacon(), choices, old, sealed = sealed)
        val d = draft.envelope.getJSONObject("data")
        val approval = enclave.authorizeRecovery(ledger, tenant, device, JSONObject()
            .put("scoping_id", pollId).put("identity_hash", d.getString("identity_hash")).put("old_submission_id", old)
            .put("voter_pub_key", key.publicKeyHex).put("new_submission_nonce", d.getString("new_submission_nonce")).put("new_choices", d.getJSONArray("new_choices"))
            .apply { d.optString("commitment").takeIf { it.isNotEmpty() }?.let { put("commitment", it) } })
        val co = org.cosignRecovery(approval)
        val auth = JSONObject(approval.toString()).put("reconciliation_signature", co.getString("reconciliation_signature"))
        co.optString("chain_reconciliation_signature").takeIf { it.isNotEmpty() }?.let { auth.put("chain_reconciliation_signature", it) }
        d.put("recovery_authorization", auth)
        org.submitBallot(draft.envelope)
        return draft
    }

    enum class Outcome { CAST, CHANGED, RECOVERED }

    /** The poll's live ballots (a change leaves the old one superseded). */
    fun live(records: JSONObject): List<JSONObject> = records.optJSONArray("votes")?.let { a ->
        (0 until a.length()).map { a.getJSONObject(it) }.filter { !it.optBoolean("superseded") }
    } ?: emptyList()

    /** This key's live ballot in the poll's records, or null. */
    fun own(records: JSONObject, pollId: String, key: VoterKey): JSONObject? {
        val owner = ballotOwnerCommitment(key.publicKeyHex, pollId)
        return live(records).firstOrNull { it.optString("voter_pub_key_hash") == owner }
    }

    /**
     * The one vote step for every tenant poll: changes the ballot this key owns,
     * recovers the person's ballot when another key cast it (an erased or
     * write-only phone: the enclave approves, the reconciling authority
     * co-signs), or casts a first ballot. records are the poll's public records.
     */
    suspend fun vote(org: OrgClient, enclave: TenantEnrollmentClient, ledger: String, tenant: String, device: DiditDevice,
                     pollId: String, key: VoterKey, enrollment: ScopeAttestation, records: JSONObject, choices: List<String>,
                     sealed: Boolean = false): Pair<Ballot, Outcome> {
        val mine = own(records, pollId, key)
        val voters = records.optJSONArray("voters")?.let { a -> (0 until a.length()).map { a.getJSONObject(it) } } ?: emptyList()
        return when {
            mine != null -> change(pollId, key, enrollment, org.beacon(), choices, mine.getString("ballot_id"), sealed = sealed)
                .also { org.submitBallot(it.envelope) } to Outcome.CHANGED
            voters.any { it.optString("identity_hash") == enrollment.identityHash } ->
                recoverAndChange(org, enclave, ledger, tenant, device, pollId, key, enrollment, choices, sealed) to Outcome.RECOVERED
            else -> cast(pollId, key, enrollment, org.beacon(), choices, sealed).also { org.submitBallot(it.envelope) } to Outcome.CAST
        }
    }

    /** Waits (up to timeoutMs) until ballotId is live in records(); false if it never appears. */
    suspend fun released(ballotId: String, timeoutMs: Long = 120_000, intervalMs: Long = 4000, records: suspend () -> JSONObject): Boolean {
        val end = System.currentTimeMillis() + timeoutMs
        while (true) {
            if (live(records()).any { it.optString("ballot_id") == ballotId }) return true
            if (System.currentTimeMillis() + intervalMs > end) return false
            delay(intervalMs)
        }
    }
}

/**
 * The tenant server's org, proposal and ballot routes (web SDK orgRoles,
 * tenantGovernance and twoListRoutes core "voting").
 *
 * @param apiBase e.g. https://quorum.bigglom.com
 * @param headers the sign-in header, fetched per request
 */
class OrgClient(
    apiBase: String,
    private val prefix: String = "/api/orgs",
    private val ledgerPrefix: String = "/api/ledger/voting",
    private val http: OkHttpClient = OkHttpClient(),
    private val headers: suspend () -> Map<String, String> = { emptyMap() },
    writeOnly: suspend () -> Boolean = { false },
) {
    private val base = apiBase.trimEnd('/')
    private val jsonType = "application/json".toMediaType()
    /** Ballots go out through the one submitter: a dispatch of kind "voting". */
    val submitter = TwoListSubmitter(base + ledgerPrefix, "voting", http, headers, writeOnly)

    private suspend fun call(method: String, path: String, body: JSONObject? = null): String = withContext(Dispatchers.IO) {
        val b = Request.Builder().url(base + path)
        headers().forEach { (k, v) -> b.header(k, v) }
        val rb = body?.toString()?.toRequestBody(jsonType)
        when (method) {
            "GET" -> b.get(); "DELETE" -> b.delete(); "PATCH" -> b.patch(rb ?: "{}".toRequestBody(jsonType))
            else -> b.post(rb ?: "{}".toRequestBody(jsonType))
        }
        http.newCall(b.build()).execute().use { r ->
            val text = r.body?.string().orEmpty()
            if (!r.isSuccessful) {
                val out = runCatching { JSONObject(text) }.getOrNull() ?: JSONObject()
                throw refusal(r.code, out, "HTTP ${r.code}")
            }
            text
        }
    }
    private suspend fun obj(method: String, path: String, body: JSONObject? = null) = JSONObject(call(method, path, body))
    private fun id(s: String) = java.net.URLEncoder.encode(s, "UTF-8")

    suspend fun listOrgs(): JSONArray = JSONArray(call("GET", prefix))
    suspend fun createOrg(name: String, displayName: String? = null, preset: String? = null) =
        obj("POST", prefix, JSONObject().put("name", name).apply { displayName?.let { put("display_name", it) }; preset?.let { put("preset", it) } })
    suspend fun getOrg(orgId: String) = obj("GET", "$prefix/${id(orgId)}")
    suspend fun createInvite(orgId: String, role: String = "member", weight: Int? = null) =
        obj("POST", "$prefix/${id(orgId)}/invites", JSONObject().put("role", role).apply { weight?.let { put("weight", it) } })
    suspend fun peekInvite(token: String) = obj("GET", "$prefix/invites/${id(token)}")
    suspend fun acceptInvite(token: String, displayName: String? = null) =
        obj("POST", "$prefix/invites/${id(token)}/accept", JSONObject().apply { displayName?.let { put("display_name", it) } })
    suspend fun updateMember(orgId: String, memberId: String, role: String? = null, weight: Int? = null) =
        obj("PATCH", "$prefix/${id(orgId)}/members/${id(memberId)}", JSONObject().apply { role?.let { put("role", it) }; weight?.let { put("weight", it) } })
    suspend fun removeMember(orgId: String, memberId: String) = obj("DELETE", "$prefix/${id(orgId)}/members/${id(memberId)}")
    suspend fun leave(orgId: String) = obj("POST", "$prefix/${id(orgId)}/leave")
    suspend fun transferAuthorship(orgId: String, memberId: String) = obj("POST", "$prefix/${id(orgId)}/author", JSONObject().put("member_id", memberId))

    suspend fun listProposals(orgId: String): JSONArray = JSONArray(call("GET", "$prefix/${id(orgId)}/proposals"))
    suspend fun openProposal(orgId: String, question: String, options: List<String>, votingMethod: String = "plurality", durationSeconds: Long? = null) =
        obj("POST", "$prefix/${id(orgId)}/proposals", JSONObject().put("question", question).put("options", JSONArray(options)).put("voting_method", votingMethod)
            .apply { durationSeconds?.let { put("duration_seconds", it) } })
    /** Closes a proposal (an open-ended one, or a deadline one early); proposers may close. */
    suspend fun closeProposal(orgId: String, pollId: String) = obj("POST", "$prefix/${id(orgId)}/proposals/${id(pollId)}/close")
    /** Reopens a closed proposal; without a duration it runs until closed again. */
    suspend fun reopenProposal(orgId: String, pollId: String, durationSeconds: Long? = null) =
        obj("POST", "$prefix/${id(orgId)}/proposals/${id(pollId)}/reopen", JSONObject().apply { durationSeconds?.let { put("duration_seconds", it) } })
    /** Deletes the proposal and all its records, on the chain and off it. */
    suspend fun deleteProposal(orgId: String, pollId: String) = obj("DELETE", "$prefix/${id(orgId)}/proposals/${id(pollId)}")
    suspend fun records(orgId: String, pollId: String) = obj("GET", "$prefix/${id(orgId)}/proposals/${id(pollId)}/records")
    suspend fun fetchGrant(orgId: String, pollId: String, holderRef: String) =
        obj("POST", "$prefix/${id(orgId)}/proposals/${id(pollId)}/grant", JSONObject().put("holder_ref", holderRef))

    suspend fun beacon(): TenantBallot.Beacon = obj("GET", "$ledgerPrefix/beacon").let { TenantBallot.Beacon(it.getString("hash"), it.optString("height").toLong()) }
    suspend fun submitBallot(envelope: JSONObject): JSONObject =
        try { submitter.submit(envelope) } catch (e: TwoListRefusal) { throw refusal(e.status, e.body, "HTTP ${e.status}") }
    suspend fun recoveryTarget(body: JSONObject) = obj("POST", "$ledgerPrefix/recovery/target", body)
    suspend fun cosignRecovery(approval: JSONObject) = obj("POST", "$ledgerPrefix/recovery/cosign", approval)

    /** A poll's public records from the ledger routes (twoListRoutes core "voting"); none yet is empty. */
    suspend fun pollRecords(pollId: String): JSONObject {
        val out = try { obj("GET", "$ledgerPrefix/records/${id(pollId)}") }
            catch (e: EnrollmentRefusal) { if (e.status == 404) return JSONObject().put("votes", JSONArray()).put("voters", JSONArray()) else throw e }
        return out.optString("records").takeIf { it.isNotEmpty() }?.let(::JSONObject) ?: out
    }

    /** This key's ballot in the poll's public records, or null. */
    suspend fun ownBallot(orgId: String, pollId: String, voterPubHex: String): JSONObject? {
        val votes = records(orgId, pollId).getJSONObject("records").optJSONArray("votes") ?: return null
        val owner = ballotOwnerCommitment(voterPubHex, pollId)
        return (0 until votes.length()).map { votes.getJSONObject(it) }.firstOrNull { it.optString("voter_pub_key_hash") == owner }
    }
}
