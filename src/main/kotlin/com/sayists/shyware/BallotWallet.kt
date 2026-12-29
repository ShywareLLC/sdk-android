package com.sayists.shyware

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import okhttp3.OkHttpClient
import okhttp3.Request
import org.json.JSONArray
import org.json.JSONObject

/**
 * The one ballot flow on a phone for a voting tenant of the community ledger
 * (the server mounts twoListRoutes core "voting"): Big Glom's proposals, Vau's
 * sealed commitments, any tenant poll. The app declares only its tenant, its
 * server and its own copy; what a ballot means is the app's.
 *
 *   1. [connect]: Didit once on this phone ([DiditConnect]).
 *   2. [cast]: a key for this poll ([ScopeKeys], write-only by default), the
 *      enclave attests it for "<tenant>/voting/<poll>", the phone signs and
 *      sends the ballot through the one submitter. A second cast from the same
 *      key is a change of the live ballot. A sealed poll's ballot carries only
 *      its commitment; the result keeps the choice and salt.
 *   3. [released]: waits until the admission gate has published it.
 *   4. [ownBallot]: this key's live ballot in the poll's public records.
 * No sign-in header goes with a ballot: the enclave's attestation authorizes
 * it, and a session would tie an account to it.
 */
class BallotWallet(
    private val tenant: String,
    apiBase: String,
    gateBase: String,
    store: SecretStore,
    private val http: OkHttpClient,
    authHeaders: suspend () -> Map<String, String>,
    idToken: suspend () -> String,
    private val ledger: String = "community",
    account: String = "holder",
    prefix: String = "/api/ledger/voting",
) {
    private val root = apiBase.trimEnd('/') + prefix
    private val gate = TenantEnrollmentClient(gateBase, http)
    val didit = DiditConnect(tenant, apiBase, gateBase, store, http, authHeaders, idToken, account)
    val keys = ScopeKeys(store, "$tenant:$account", "voting")
    val submitter = TwoListSubmitter(root, "voting", http)

    suspend fun connect(): DiditConnect.Step = didit.step()

    /** This poll's key (made on first use). */
    fun key(pollId: String): VoterKey = keys.keyFor(pollId)

    suspend fun beacon(): TenantBallot.Beacon = submitter.beacon().let { TenantBallot.Beacon(it.getString("hash"), it.optString("height").toLong()) }

    /** The poll's public records ({poll, votes, voters}). */
    suspend fun records(pollId: String): JSONObject = withContext(Dispatchers.IO) {
        val req = Request.Builder().url("$root/records/${java.net.URLEncoder.encode(pollId, "UTF-8")}").get().build()
        http.newCall(req).execute().use { r ->
            val body = JSONObject(r.body?.string().orEmpty().ifEmpty { "{}" })
            if (r.code == 404) return@withContext JSONObject().put("votes", JSONArray()).put("voters", JSONArray())
            if (!r.isSuccessful) throw TwoListRefusal(r.code, body)
            body.optString("records").takeIf { it.isNotEmpty() }?.let(::JSONObject) ?: body
        }
    }

    private fun live(records: JSONObject): List<JSONObject> = records.optJSONArray("votes")?.let { a ->
        (0 until a.length()).map { a.getJSONObject(it) }.filter { !it.optBoolean("superseded") }
    } ?: emptyList()

    /** This key's live ballot, or null. */
    suspend fun ownBallot(pollId: String, key: VoterKey = key(pollId)): JSONObject? {
        val owner = ballotOwnerCommitment(key.publicKeyHex, pollId)
        return live(records(pollId)).firstOrNull { it.optString("voter_pub_key_hash") == owner }
    }

    /** Casts, or changes this key's live ballot. Returns the ballot (with its seal on a sealed poll). */
    suspend fun cast(pollId: String, choices: List<String>, sealed: Boolean = false): TenantBallot.Ballot {
        val device = didit.device ?: throw IllegalStateException("Connect first.")
        val key = key(pollId)
        val enrollment = gate.attestScope(device, key.publicKeyHex, TenantBallot.scope(tenant, pollId), ledger)
        val beacon = beacon()
        val old = ownBallot(pollId, key)?.optString("ballot_id")
        val ballot = if (old.isNullOrEmpty()) TenantBallot.cast(pollId, key, enrollment, beacon, choices, sealed)
            else TenantBallot.change(pollId, key, enrollment, beacon, choices, old, sealed = sealed)
        submitter.submit(ballot.envelope)
        return ballot
    }

    /** Waits (up to timeoutMs) until the ballot is in the public records; false if it never appears. */
    suspend fun released(pollId: String, ballotId: String, timeoutMs: Long = 120_000): Boolean {
        val end = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < end) {
            if (live(records(pollId)).any { it.optString("ballot_id") == ballotId }) return true
            delay(4000)
        }
        return false
    }
}
