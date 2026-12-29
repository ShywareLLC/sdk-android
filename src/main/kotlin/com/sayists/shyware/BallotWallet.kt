package com.sayists.shyware

import okhttp3.OkHttpClient
import org.json.JSONObject

/**
 * The tenant poll flow on a phone for a voting tenant of the community ledger
 * (the server mounts twoListRoutes core "voting" and the recovery routes):
 * Vau's sealed commitments, any tenant poll. Wiring only: Didit once
 * ([DiditConnect]), a key per poll ([ScopeKeys], write-only by default), the
 * enclave's attestation, and [TenantBallot.vote] over [OrgClient]'s ledger
 * routes, the same cast / change / recover step Big Glom uses.
 *
 * A phone without the poll's key (write-only, reinstalled, new) still changes
 * the person's ballot: [cast] recovers it. [recoveryRequest] is the signed
 * proof the tenant's server checks with its reconciling authority to answer
 * a read of the person's own entry. No sign-in header goes with a ballot.
 */
class BallotWallet(
    private val tenant: String,
    apiBase: String,
    gateBase: String,
    store: SecretStore,
    http: OkHttpClient,
    authHeaders: suspend () -> Map<String, String>,
    idToken: suspend () -> String,
    private val ledger: String = "community",
    account: String = "holder",
    prefix: String = "/api/ledger/voting",
) {
    private val gate = TenantEnrollmentClient(gateBase, http)
    val didit = DiditConnect(tenant, apiBase, gateBase, store, http, authHeaders, idToken, account)
    val keys = ScopeKeys(store, "$tenant:$account", "voting")
    val org = OrgClient(apiBase, ledgerPrefix = prefix, http = http)

    suspend fun connect(): DiditConnect.Step = didit.step()

    /** This poll's key (made on first use). */
    fun key(pollId: String): VoterKey = keys.keyFor(pollId)

    /** The poll's public records ({poll, votes, voters}). */
    suspend fun records(pollId: String): JSONObject = org.pollRecords(pollId)

    /** This key's live ballot, or null. */
    suspend fun ownBallot(pollId: String, key: VoterKey = key(pollId)): JSONObject? = TenantBallot.own(records(pollId), pollId, key)

    private suspend fun enroll(pollId: String): Pair<VoterKey, ScopeAttestation> {
        val device = didit.device ?: throw IllegalStateException("Connect first.")
        val key = key(pollId)
        return key to gate.attestScope(device, key.publicKeyHex, TenantBallot.scope(tenant, pollId), ledger)
    }

    /** Casts, changes, or recovers the person's ballot ([TenantBallot.vote]). Returns it with its seal on a sealed poll. */
    suspend fun cast(pollId: String, choices: List<String>, sealed: Boolean = false): Pair<TenantBallot.Ballot, TenantBallot.Outcome> {
        val (key, enrollment) = enroll(pollId)
        return TenantBallot.vote(org, gate, ledger, tenant, didit.device!!, pollId, key, enrollment, records(pollId), choices, sealed)
    }

    /** The signed recovery-target body for this poll ([TenantBallot.recoveryTargetRequest]) with this phone's enrolled key. */
    suspend fun recoveryRequest(pollId: String): JSONObject {
        val (key, enrollment) = enroll(pollId)
        return TenantBallot.recoveryTargetRequest(tenant, pollId, key, enrollment)
    }

    /** Waits (up to timeoutMs) until the ballot is in the public records; false if it never appears. */
    suspend fun released(pollId: String, ballotId: String, timeoutMs: Long = 120_000): Boolean =
        TenantBallot.released(ballotId, timeoutMs) { records(pollId) }
}
