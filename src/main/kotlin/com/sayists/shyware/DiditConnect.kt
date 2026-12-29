package com.sayists.shyware

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.OkHttpClient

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
) {
    private val gate = TenantEnrollmentClient(gateBase, http)
    private val didit = DiditSessionClient(apiBase.trimEnd('/'), http) { authHeaders() }
    private val secrets = EnrollmentSecrets(store)
    private val devices = DiditDeviceStore(store)
    private val pendingKey = "$tenant-didit-pending"

    sealed class Step {
        /** Open this page (Didit's verification) and ask again when the person returns. */
        data class Page(val url: String, val notice: String) : Step()
        /** Nothing to open yet; tell the person and let them try again. */
        data class Waiting(val notice: String) : Step()
        /** This phone's device credential. */
        data class Ready(val device: DiditDevice) : Step()
    }

    val verified: Boolean get() = devices.load(account) != null
    val verificationPending: Boolean get() = store.get(pendingKey) != null
    val device: DiditDevice? get() = devices.load(account)

    /** The next step toward this phone's device credential. Call only once signed in. */
    suspend fun step(): Step = withContext(Dispatchers.IO) {
        devices.load(account)?.let { return@withContext Step.Ready(it) }
        val pending = store.get(pendingKey)?.split(":")?.takeIf { it.size == 2 }
        if (pending == null) {
            val session = didit.start(secrets.commitment(account))
            store.put(pendingKey, "${session.sessionId}:${session.userId}")
            return@withContext Step.Page(session.url, "Finish verifying with Didit, then tap Connect.")
        }
        val secret = secrets.secretHex(account) ?: run { store.remove(pendingKey); throw IllegalStateException("Start verification again.") }
        val device = try {
            gate.enrollDeviceSecret(pending[0], pending[1], secret, idToken())
        } catch (e: EnrollmentRefusal) {
            if (e.status == 403 && e.code == null) return@withContext Step.Waiting("Didit hasn't approved this verification yet. Finish it, then tap Connect.")
            if (e.code in setOf("declined", "session_used", "commitment_mismatch")) { store.remove(pendingKey); secrets.clear(account) }
            throw e
        }
        devices.save(device, account)
        store.remove(pendingKey); secrets.clear(account)
        Step.Ready(device)
    }
}
