package com.sayists.shyware

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONArray
import org.json.JSONObject

/**
 * The one wire-notes flow on a phone, for every notes tenant (Oneway's
 * stablecoin, Vaults' silo, ...). The app passes its sign-in (the headers and
 * ID token of its own user pool) and declares only what is its own: tenant,
 * server, asset, copy.
 *
 *   1. [connect]: Didit once on this phone (bound to a secret only the phone
 *      holds), then the person's wire key from two halves, the enclave's and
 *      the tenant's reconciling authority's, over Oblivious HTTP. The key is
 *      kept in memory only: every launch, and every device of the person,
 *      derives the same one, so there is one receive address and one balance
 *      per person. This phone registers its own leaf in the tenant's member
 *      registry ([NotesDeviceStore] keeps the leaf's secret).
 *   2. [pay]: the person's notes pay a receive address, change back to their
 *      own, with one transfer proof made here (nullifiers and roots, never the
 *      notes spent).
 *   3. [redeem]: the server records a burn issuance (the tenant's own terms
 *      go in `terms`), this phone pays it, the server co-signs.
 *   4. [mine]: balance and history are found and opened on the device (every
 *      amount is hidden on the ledger).
 *   5. Devices: [suspendThisDevice], [suspendOtherDevices], [resumeThisDevice]
 *      (registry tx 17, signed by the enclave, forwarded by the server).
 *      Nothing earlier changes; a suspended device just can't send.
 */
class NotesWallet(
    private val tenant: String,
    apiBase: String,
    private val gateBase: String,
    private val store: SecretStore,
    ohttpKeyConfigsHex: List<String>,
    private val http: OkHttpClient,
    private val authHeaders: suspend () -> Map<String, String>,
    private val idToken: suspend () -> String,
    private val ledger: String = "community",
    private val account: String = "holder",
    private val prefix: String = "/api/notes",
) {
    private val api = apiBase.trimEnd('/')
    private val gate = TenantEnrollmentClient(gateBase, http)
    private val didit = DiditSessionClient(api, http) { authHeaders() }
    private val secrets = EnrollmentSecrets(store)
    private val devices = DiditDeviceStore(store)
    private val noteDevice = NotesDeviceStore(store)
    val notes = NotesClient(api, prefix, http = http) { runCatching { authHeaders() }.getOrDefault(emptyMap()) }
    /** Calls to the enclave sealed with Oblivious HTTP (/notes/wire is served only that way). */
    private val sealed = http.newBuilder().addInterceptor(ObliviousHttpInterceptor(
        setOf(gateBase.substringAfter("://").substringBefore(':').substringBefore('/')),
        ohttpKeyConfigsHex.map { h -> h.hexToBytes() ?: throw IllegalArgumentException("bad OHTTP key config") },
        gateBase.trimEnd('/') + "/ohttp",
    )).build()
    private val pendingKey = "$tenant-didit-pending"

    @Volatile private var keys: WireKeys? = null
    /** This phone's leaf was published once and is gone from the registry: it can't send until resumed. */
    @Volatile var suspended: Boolean = false
        private set

    /** What [connect] needs next. */
    sealed class Step {
        /** Open this page (Didit's verification) and call [connect] again when the person returns. */
        data class Page(val url: String, val notice: String) : Step()
        /** Nothing to open yet; tell the person and let them try again. */
        data class Waiting(val notice: String) : Step()
        object Connected : Step()
    }

    val verified: Boolean get() = devices.load(account) != null
    val verificationPending: Boolean get() = store.get(pendingKey) != null
    /** The receive address payers paste, once this launch has derived the keys. */
    val address: JSONObject? get() = keys?.let { k -> noteDevice.address(tenant)?.takeIf { it.matches(k) } }
    val addressId: String? get() = address?.let(Notes::addressId)

    private fun JSONObject.matches(k: WireKeys) = optString("spend_point") == k.spendPointHex && optString("kem_pub") == k.kemPubHex

    /** The next step toward a receive address. Call only once signed in. */
    suspend fun connect(): Step = withContext(Dispatchers.IO) {
        var device = devices.load(account)
        if (device == null) {
            val pending = store.get(pendingKey)?.split(":")?.takeIf { it.size == 2 }
            if (pending == null) {
                val session = didit.start(secrets.commitment(account))
                store.put(pendingKey, "${session.sessionId}:${session.userId}")
                return@withContext Step.Page(session.url, "Finish verifying with Didit, then tap Connect.")
            }
            val secret = secrets.secretHex(account) ?: run { store.remove(pendingKey); throw IllegalStateException("Start verification again.") }
            device = try {
                gate.enrollDeviceSecret(pending[0], pending[1], secret, idToken())
            } catch (e: EnrollmentRefusal) {
                if (e.status == 403 && e.code == null) return@withContext Step.Waiting("Didit hasn't approved this verification yet. Finish it, then tap Connect.")
                if (e.code in setOf("declined", "session_used", "commitment_mismatch")) { store.remove(pendingKey); secrets.clear(account) }
                throw e
            }
            devices.save(device, account)
            store.remove(pendingKey); secrets.clear(account)
        }
        val k = keys ?: run {
            val probe = TenantEnrollment.newDeviceKey()
            val proof: Map<String, Any> = TenantEnrollment.deviceProof(device, probe.publicHex, "$tenant/notes/wire") + mapOf("voter_pub_key" to probe.publicHex)
            notes.fetchWireKey(gateBase, ledger, tenant, proof, sealed)
        }
        register(device, k)
        if (noteDevice.address(tenant)?.matches(k) != true) {
            val enrollment = gate.attestScope(device, k.addressPubHex, Notes.receiveScope(tenant), ledger)
            noteDevice.saveAddress(tenant, notes.requestReceiveAddress(gateBase, ledger, tenant, k, enrollment))
        }
        keys = k
        Step.Connected
    }

    /** This phone's leaf, sent once; the gate publishes it with its next release. */
    private suspend fun register(device: DiditDevice, k: WireKeys) {
        val leaf = Notes.deviceLeaf(noteDevice.secretFor(tenant), k)
        val published = "$tenant-registry-published:$leaf"
        if (leaf in notes.registry()) { store.put(published, "1"); suspended = false; return }
        if (store.get(published) != null) { suspended = true; return }
        val key = TenantEnrollment.newDeviceKey()
        val enrollment = gate.attestScope(device, key.publicHex, Membership.registrationScope(leaf, tenant), ledger)
        val b = notes.beacon()
        val envelope = Membership.registration(noteDevice.secretFor(tenant), key, enrollment, TenantBallot.Beacon(b.hash, b.height), k.spendPointHex)
        post("/api/members/submit", envelope, "Registration refused")
    }

    private fun connected(): Triple<WireKeys, String, JSONObject> {
        val k = keys ?: throw IllegalStateException("Connect first.")
        val secret = noteDevice.existing(tenant) ?: throw IllegalStateException("Connect first.")
        val own = noteDevice.address(tenant)?.takeIf { it.matches(k) } ?: throw IllegalStateException("Connect first.")
        return Triple(k, secret, own)
    }

    private fun thisLeaf(): String = connected().let { (k, secret) -> Notes.deviceLeaf(secret, k) }

    private fun suspensionProof(device: DiditDevice): Map<String, Any> {
        val probe = TenantEnrollment.newDeviceKey()
        return TenantEnrollment.deviceProof(device, probe.publicHex, "$tenant/membership/registry") + mapOf("voter_pub_key" to probe.publicHex)
    }

    private fun device(): DiditDevice = devices.load(account) ?: throw IllegalStateException("Connect first.")

    /** Stops this phone sending until it is resumed. Its notes and past payments are unchanged. */
    suspend fun suspendThisDevice() = withContext(Dispatchers.IO) {
        DeviceSuspension.suspend(gateBase, sealed, "$api/api/members/suspend", http, ledger, tenant, suspend = listOf(thisLeaf()), proof = suspensionProof(device()))
        suspended = true
    }

    /** Stops every other device of the person sending; this phone keeps working. Returns how many. */
    suspend fun suspendOtherDevices(): Int = withContext(Dispatchers.IO) {
        try {
            DeviceSuspension.suspend(gateBase, sealed, "$api/api/members/suspend", http, ledger, tenant, keep = listOf(thisLeaf()), proof = suspensionProof(device())).suspended.size
        } catch (e: DeviceSuspension.NotOwner) { 0 }
    }

    /** Registers this phone again with a new leaf (a new device secret); it can send once the gate publishes it. */
    suspend fun resumeThisDevice() = withContext(Dispatchers.IO) {
        val k = keys ?: throw IllegalStateException("Connect first.")
        noteDevice.forget(tenant)
        suspended = false
        register(device(), k)
    }

    /** The person's unspent notes of the asset, found on the device. Empty before [connect]. */
    suspend fun mine(assetId: String): List<Notes.Owned> = keys?.let { notes.mine(assetId, it).first } ?: emptyList()

    /** Pays `amount` of the asset to a pasted receive address (change back to the person's own). */
    suspend fun pay(assetId: String, recipientAddress: String, amount: Long): Notes.Envelope {
        val payee = runCatching { JSONObject(recipientAddress.trim()) }.getOrNull()?.takeIf { it.has("kem_pub") }
            ?: throw IllegalArgumentException("Paste the recipient's whole receive address.")
        return spend(assetId) { mine, own -> Notes.planPayment(mine, amount, payee, own) }.also { notes.submit(it.envelope) }
    }

    /**
     * Redeems `amount`: the server records a burn issuance on the tenant's
     * own `terms` (Vaults: warehouse and SKU), this phone pays the burn, the
     * server co-signs and queues it. Returns the server's redemption record.
     */
    suspend fun redeem(assetId: String, amount: Long, terms: Map<String, Any> = emptyMap()): JSONObject {
        val opened = post("$prefix/redemptions", JSONObject(terms + mapOf("amount" to amount)), "Redemption refused", auth = true)
        val issuance = opened.optString("issuance_id").takeIf { it.length == 64 } ?: throw IllegalStateException("The server opened no burn.")
        val pay = spend(assetId, issuance, amount) { mine, own -> Notes.planRedemption(mine, amount, own) }
        return post("$prefix/redeem", JSONObject().put("envelope", pay.envelope), "Redemption refused", auth = true).also { r ->
            opened.keys().forEach { if (!r.has(it)) r.put(it, opened.get(it)) }
        }
    }

    private suspend fun spend(assetId: String, burn: String? = null, burnAmount: Long = 0,
                              plan: (List<Notes.Owned>, JSONObject) -> Pair<List<Notes.Owned>, List<Notes.Paid>>): Notes.Envelope {
        val (k, secret, own) = connected()
        if (suspended) throw IllegalStateException("This phone is suspended. Resume it to send again.")
        val (mine, tree) = notes.mine(assetId, k)
        val (inputs, outputs) = plan(mine, own)
        return try {
            Notes.buildPay(assetId, notes.beacon(), k, secret, notes.registry(), tree, inputs, outputs, burn, burnAmount)
        } catch (e: Notes.NotRegistered) {
            throw IllegalStateException("This phone's registration hasn't been published yet, or it was suspended. Try again in a minute.")
        }
    }

    /** The asset's public record: name, decimals, supply (from the ledger alone). */
    suspend fun supply(assetId: String): JSONObject = get("/api/supply/${java.net.URLEncoder.encode(assetId, "UTF-8")}", "Supply unavailable")

    /** A public read of the tenant's server (no sign-in), as an object. */
    suspend fun get(path: String, fallback: String): JSONObject = JSONObject(getText(path, fallback).ifEmpty { "{}" })

    /** A public read of the tenant's server (no sign-in), as an array. */
    suspend fun getArray(path: String, fallback: String): JSONArray = JSONArray(getText(path, fallback).ifEmpty { "[]" })

    private suspend fun getText(path: String, fallback: String): String = withContext(Dispatchers.IO) {
        exec(Request.Builder().url(api + path).get(), fallback, auth = false)
    }

    private suspend fun post(path: String, body: JSONObject, fallback: String, auth: Boolean = false): JSONObject = withContext(Dispatchers.IO) {
        JSONObject(exec(Request.Builder().url(api + path).post(body.toString().toRequestBody("application/json".toMediaType())), fallback, auth).ifEmpty { "{}" })
    }

    private suspend fun exec(b: Request.Builder, fallback: String, auth: Boolean): String {
        if (auth) authHeaders().forEach { (k, v) -> b.header(k, v) }
        return http.newCall(b.build()).execute().use { r ->
            val text = r.body.string()
            if (!r.isSuccessful) throw IllegalStateException(runCatching { JSONObject(text).optString("error") }.getOrNull()?.ifEmpty { null } ?: fallback)
            text
        }
    }
}
