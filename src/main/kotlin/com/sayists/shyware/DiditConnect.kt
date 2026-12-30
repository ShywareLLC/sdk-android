package com.sayists.shyware

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.OkHttpClient
import org.json.JSONObject

/**
 * Didit once on this phone, for any tenant whose manifest names Didit: the
 * server starts a session bound to a secret only this phone holds, the person
 * verifies, and the enclave enrolls this phone's device credential. Every core
 * (notes, voting, ...) then attests its own keys with that credential.
 * NotesWallet and BallotWallet both start here.
 */
class DiditConnect(
    tenant: String,
    apiBase: String,
    gateBase: String,
    private val store: SecretStore,
    http: OkHttpClient,
    private val authHeaders: suspend () -> Map<String, String>,
    private val idToken: suspend () -> String,
    private val account: String = "holder",
    /** The enclave's OHTTP pins (shyconfig identity.attestation_service_ohttp_key_configs_hex); the shared enclave's by default. */
    ohttpKeyConfigsHex: List<String>? = null,
    /**
     * Opens the Didit session for a device commitment. Default: the SDK's server route
     * (`POST <apiBase>/api/identity/didit-session`); a consumer with its own route passes it here.
     */
    startSession: (suspend (deviceCommitment: String) -> DiditSession)? = null,
) {
    private val gate = TenantEnrollmentClient(gateBase, http, ohttpKeyConfigsHex)
    private val start: suspend (String) -> DiditSession = startSession
        ?: DiditSessionClient(apiBase.trimEnd('/'), http) { authHeaders() }.let { client -> { commitment -> client.start(commitment) } }
    private val secrets = EnrollmentSecrets(store)
    private val devices = DiditDeviceStore(store)
    // Per account: a session opened by one account is never finished by another on the same phone.
    private val pendingKey = "$tenant-didit-pending:$account"

    sealed class Step {
        /** Open this page (Didit's verification) and ask again when the person returns. */
        data class Page(val url: String, val notice: String) : Step()
        /** Nothing to open yet; tell the person and let them try again. */
        data class Waiting(val notice: String) : Step()
        /** This phone's device credential. */
        data class Ready(val device: DiditDevice) : Step()
    }

    val verified: Boolean get() = devices.load(account) != null
    val verificationPending: Boolean get() = pending() != null
    val device: DiditDevice? get() = devices.load(account)
    /** The open Didit session's page, so the person can finish on another device (one with a camera). */
    val pendingVerificationUrl: String? get() = pending()?.optString("url")?.ifEmpty { null }

    /** {sessionId, userId, url}; an older "sessionId:userId" entry reads without a url. */
    private fun pending(): JSONObject? {
        val raw = store.get(pendingKey) ?: return null
        return runCatching { JSONObject(raw) }.getOrNull()
            ?: raw.split(":").takeIf { it.size == 2 }?.let { JSONObject().put("sessionId", it[0]).put("userId", it[1]) }
    }

    /** Opens a Didit session bound to a secret only this phone holds; returns the page to visit. */
    suspend fun startVerification(): String = withContext(Dispatchers.IO) {
        val session = start(secrets.commitment(account))
        store.put(pendingKey, JSONObject().put("sessionId", session.sessionId).put("userId", session.userId).put("url", session.url).toString())
        session.url
    }

    /** After Didit approves, trades the session (once) for this phone's device credential; false while Didit hasn't approved. */
    suspend fun finishVerification(): Boolean = withContext(Dispatchers.IO) {
        val p = pending() ?: throw IllegalStateException("Start a verification first.")
        val secret = secrets.secretHex(account) ?: run { forget(); throw IllegalStateException("Start verification again.") }
        val device = try {
            gate.enrollDeviceSecret(p.getString("sessionId"), p.getString("userId"), secret, idToken())
        } catch (e: EnrollmentRefusal) {
            if (e.status == 403 && e.code == null) return@withContext false
            if (e.code in setOf("declined", "session_used", "commitment_mismatch")) forget()
            throw e
        }
        devices.save(device, account)
        forget()
        true
    }

    /** Drops an open session and its secret (a wipe erases the device credential with the SDK's stores). */
    fun forget() { store.remove(pendingKey); secrets.clear(account) }

    /** The next step toward this phone's device credential, for a one-button flow. Call only once signed in. */
    suspend fun step(): Step {
        device?.let { return Step.Ready(it) }
        if (!verificationPending) return Step.Page(startVerification(), "Finish verifying with Didit, then tap Connect.")
        if (!finishVerification()) return Step.Waiting("Didit hasn't approved this verification yet. Finish it, then tap Connect.")
        return Step.Ready(device!!)
    }
}
