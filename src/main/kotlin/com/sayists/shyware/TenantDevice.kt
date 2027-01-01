package com.sayists.shyware

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.OkHttpClient
import okhttp3.Request
import org.json.JSONObject

/**
 * This phone as a registered device of one tenant, for every app whose manifest
 * names it (store, chat, cam: Keybox, Theoretical, Informant, Scytale, Pass). The
 * notes wallets register their own person-bound leaf ([NotesWallet]); Thumbprint's
 * [VoterClient] its own. The iOS twin is TenantDevice.swift.
 *
 *   register()    at sign-in: the phone's secret (a re-issuable credential in the
 *                 app's [SecretStore]) and its leaf, then the registration through
 *                 the consumer's `<membersBase>/dispatch`, request-attested
 *                 ([attestation], Play Integrity). A leaf that was published and
 *                 left the registry is suspended: it is never registered again.
 *   attestation   for every [TwoListSubmitter] of this tenant (pass `device = this`).
 *   pendingBrowsers / approveBrowser / denyBrowser
 *                 a browser of the same account asks to register its own leaf; the
 *                 phone shows its code and leaf, and approves naming that leaf.
 *
 * Play Integrity has no per-device key, so the enclave has no key to bind to the
 * leaf (iOS binds its App Attest key first). A ledger that takes only bound keys
 * refuses these registrations until it verifies Play Integrity for the tenant.
 *
 * The identity check is the config's: the sign-in's ID token by default; a Didit
 * tenant passes [enroll].
 */
class TenantDevice(
    val tenant: String,
    apiBase: String,
    gateBase: String,
    private val store: SecretStore,
    private val idToken: suspend () -> String,
    /** Request attestation over the exact bytes sent (e.g. `RequestAttestation(context, n)::header`). */
    val attestation: (suspend (ByteArray) -> String)? = null,
    private val enroll: (suspend (scope: String, devicePubHex: String) -> ScopeAttestation)? = null,
    val ledger: String = "community",
    membersPrefix: String = "/api/members",
    ohttpKeyConfigsHex: List<String>? = null,
    private val http: OkHttpClient = OkHttpClient(),
) {
    class Failure(message: String) : Exception(message)

    /** The consumer's member registry mount (SDK mountMembers), e.g. https://keybox.fyi/api/members. */
    val membersBase = apiBase.trimEnd('/') + membersPrefix
    private val gate = TenantEnrollmentClient(gateBase, http, ohttpKeyConfigsHex)
    private val secrets = NotesDeviceStore(store)
    private val slot get() = "$tenant/device"
    /** The registration: attested, no sign-in (the enrollment carries the identity). */
    private val members = TwoListSubmitter(membersBase, "membership", http, attestation = attestation)
    /** The account's web sessions: behind the sign-in. */
    private val sessions = TwoListSubmitter(membersBase, "membership", http, headers = { mapOf("Authorization" to "Bearer ${idToken()}") }, attestation = attestation)

    /** This phone's leaf (made once; a lost secret is replaced by registering again). */
    fun leaf(): String = Membership.commitment(secrets.secretFor(slot))

    private suspend fun get(path: String): JSONObject = withContext(Dispatchers.IO) {
        http.newCall(Request.Builder().url(membersBase + path).build()).execute().use { r ->
            val body = runCatching { JSONObject(r.body?.string().orEmpty()) }.getOrNull() ?: JSONObject()
            if (!r.isSuccessful) throw TwoListRefusal(r.code, body)
            body
        }
    }

    /** Whether the registry lists this phone's leaf now (suspended leaves leave it). */
    suspend fun isRegistered(): Boolean {
        val leaves = get("/registry").optJSONArray("leaves") ?: org.json.JSONArray()
        val c = leaf()
        return (0 until leaves.length()).any { leaves.getString(it) == c }
    }

    /** Registers this phone once. Call at sign-in; it returns at once when registered. */
    suspend fun register(): String {
        val secret = secrets.secretFor(slot)
        val c = Membership.commitment(secret)
        val published = "$tenant-device-published:$c"
        if (isRegistered()) { store.put(published, "1"); return c }
        if (store.get(published) != null) throw Failure("This phone is suspended. Reinstate it from Devices.")
        if (attestation == null) throw Failure("This app can't prove it is genuine (Play Integrity), so it can't write here.")
        val key = TenantEnrollment.newDeviceKey()
        val scope = Membership.registrationScope(c, tenant)
        val enrollment = enroll?.invoke(scope, key.publicHex) ?: gate.enrollWithAccount(idToken(), key.publicHex, scope, ledger)
        val b = get("/beacon")
        val height = b.optString("height").toLongOrNull() ?: b.optLong("height")
        val envelope = Membership.registration(secret, key, enrollment, TenantBallot.Beacon(b.getString("hash"), height))
        members.submit(envelope)
        return c
    }

    // MARK: - Browsers of this account

    /** Browsers signed in to this account that wait for this phone (each shows its code and leaf). */
    suspend fun pendingBrowsers(): List<PendingBrowser> = sessions.pendingBrowsers()

    /** Approves a waiting browser with the code it shows; the approval names its leaf. */
    suspend fun approveBrowser(browser: PendingBrowser, code: String, assess: suspend (List<String>) -> DevicePresenceVerdict): BrowserApproval =
        sessions.approveBrowser(browser.sessionId, code, browser.commitment, assess)

    suspend fun denyBrowser(browser: PendingBrowser) = sessions.denyBrowser(browser.sessionId)
}
