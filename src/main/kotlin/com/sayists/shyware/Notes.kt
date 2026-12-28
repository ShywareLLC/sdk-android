package com.sayists.shyware

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.bouncycastle.crypto.kems.MLKEMExtractor
import org.bouncycastle.crypto.kems.MLKEMGenerator
import org.bouncycastle.crypto.params.MLKEMParameters
import org.bouncycastle.crypto.params.MLKEMPrivateKeyParameters
import org.bouncycastle.crypto.params.MLKEMPublicKeyParameters
import org.json.JSONArray
import org.json.JSONObject
import java.nio.ByteBuffer
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64

// Wire notes (core domain/state/shynotes; the gate's half is the IDV
// enclave's notesPublication.cjs; web: clients/utilities/notesClient.js).
// Money as two lists: each note is a List 1 entry {amount, kem_ct} under a
// one-time owner commitment; List 2 holds one holder hash per note that only
// the gate can derive. Payer initiated: the payee's reusable receive address
// (an ML-KEM-768 receive key, an ML-DSA-65 device key and a spend point,
// attested by the enclave) lets any payer write a note only the payee can find
// and spend. A note's owner is Poseidon2(spend point || tag); spending proves
// knowledge of the spend secret and tag in zero knowledge (zk/membership
// notes.rs), checked by the chain, which never sees a spend key or point.

/**
 * A payee's receive keys: an ML-DSA-65 spend key (32-byte seed) and an
 * ML-KEM-768 receive key (64-byte seed, d || z). The seeds are the private
 * keys; [ReceiveKeyStore] keeps them. Same seeds, same keys on web and iOS.
 */
class ReceiveKeys internal constructor(private val spendSeed: ByteArray, private val kemSeed: ByteArray) {
    init {
        require(spendSeed.size == 32) { "an ML-DSA-65 seed is 32 bytes" }
        require(kemSeed.size == 64) { "an ML-KEM-768 seed is 64 bytes" }
    }

    internal companion object {
        fun random() = ReceiveKeys(ByteArray(32).also { SecureRandom().nextBytes(it) }, ByteArray(64).also { SecureRandom().nextBytes(it) })
    }

    private val spend = VoterKey(spendSeed)
    private val kem = MLKEMPrivateKeyParameters(MLKEMParameters.ml_kem_768, kemSeed.copyOf())

    /** The device key (1952 bytes, hex): what the receive scope enrolls. */
    val spendPubHex: String get() = spend.publicKeyHex
    /** The spend secret (never leaves the device) and its public spend point. */
    internal val spendSecret: ByteArray = MessageDigest.getInstance("SHA-256").digest("shynotes-spend-secret-v1\u0000".toByteArray() + spendSeed)
    val spendPointHex: String = (MembershipNative.notePoint(spendSecret) ?: error("spend point")).toHex()
    /** The receive key (1184 bytes, hex). */
    val kemPubHex: String = kem.publicKey.toHex()

    fun sign(message: ByteArray): ByteArray = spend.sign(message)
    /** The shared secret for a note's ciphertext (a wrong key gives a wrong secret, never an error). */
    fun decapsulate(cipherText: ByteArray): ByteArray = MLKEMExtractor(kem).extractSecret(cipherText)

    internal fun seedsHex(): String = spendSeed.toHex() + ":" + kemSeed.toHex()
}

/** Receive keys per tenant, in the app's [SecretStore]: one address's keys, reused for every payment. */
class ReceiveKeyStore(private val store: SecretStore) {
    private fun key(tenant: String) = "notes-receive-keys:$tenant"

    fun keysFor(tenant: String): ReceiveKeys = existing(tenant) ?: ReceiveKeys.random().also { store.put(key(tenant), it.seedsHex()) }
    fun existing(tenant: String): ReceiveKeys? = store.get(key(tenant))?.split(":")?.takeIf { it.size == 2 }?.let { (s, k) ->
        val spend = s.hexToBytes(); val kem = k.hexToBytes()
        if (spend?.size == 32 && kem?.size == 64) ReceiveKeys(spend, kem) else null
    }
    /** Forgets the keys; notes still held under them become unspendable. */
    fun forget(tenant: String) = store.remove(key(tenant))

    /** The receive address for these keys, kept with them (it is public). */
    fun saveAddress(tenant: String, address: JSONObject) = store.put("notes-address:$tenant", address.toString())
    fun address(tenant: String): JSONObject? = store.get("notes-address:$tenant")?.let { runCatching { JSONObject(it) }.getOrNull() }
}

object Notes {
    const val KEM_CIPHERTEXT_BYTES = 1088
    private val HEX32 = Regex("^[0-9a-f]{64}$")
    private val ASSET = Regex("^[a-z0-9][a-z0-9._-]{0,63}$")

    data class Beacon(val hash: String, val height: Long)
    data class Envelope(val envelope: JSONObject, val noteIds: List<String>)
    /**
     * A note these keys can spend: the published note and its tag. On a
     * committed asset, [opened] is the amount read from the masked amount and
     * checked against the commitment, and [blind] its opening.
     */
    data class Owned(val note: JSONObject, val tag: String, val opened: Long? = null, val blind: String? = null) {
        val amount: Long get() = opened ?: note.getJSONObject("payload").getLong("amount")
    }
    /** The blind and amount mask payer and payee derive from a committed note's KEM shared secret. */
    data class AmountKeys(val blind: String, val mask: ByteArray)
    /** An [Owned] note with the keys and address that own it, ready to spend. */
    data class Spendable(val owned: Owned, val keys: ReceiveKeys, val address: JSONObject)

    fun receiveScope(tenant: String) = "$tenant/notes/receive"
    const val MAX_INPUTS = 8
    fun addressRequestMessage(tenant: String, kemPubHex: String, spendPointHex: String) = "shynotes-address-request-v2:$tenant:$kemPubHex:$spendPointHex"

    private fun sha256(bytes: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(bytes)
    private fun sha256Hex(s: String) = sha256(s.toByteArray()).toHex()
    private fun randomHex() = ByteArray(32).also { SecureRandom().nextBytes(it) }.toHex()

    fun addressId(a: JSONObject): String =
        sha256Hex("shynotes-address-v2\u0000${a.getString("tenant")}\u0000${a.getString("kem_pub")}\u0000${a.getString("spend_pub")}\u0000${a.getString("spend_point")}\u0000${a.getString("holder")}")

    /** A note's owner: Poseidon2(spend point || tag), as the chain's spend proof sees it. */
    fun noteOwner(spendPointHex: String, tagHex: String): String {
        val p = spendPointHex.hexToBytes(); val t = tagHex.hexToBytes()
        require(p?.size == 32 && t?.size == 32) { "a spend point and a tag are 32 bytes" }
        return (MembershipNative.noteOwner(p, t) ?: throw IllegalArgumentException("invalid spend point")).toHex()
    }
    fun tagFromSecret(secret: ByteArray) = sha256("shynotes-tag-v1\u0000".toByteArray() + secret).toHex()
    fun noteId(beaconHex: String, nonceHex: String, index: Int): String =
        sha256(beaconHex.hexToBytes()!! + nonceHex.hexToBytes()!! + ByteBuffer.allocate(4).putInt(index).array()).toHex()

    /** What a transfer fixes about its outputs (core shynotes.OutputsHash; the chain recomputes it). */
    fun outputsHash(outputs: JSONArray): String = sha256Hex((0 until outputs.length()).joinToString("\n") { i ->
        val o = outputs.getJSONObject(i)
        val k = sha256Hex(o.getString("kem_ct"))
        if (o.has("commitment")) "${o.getString("owner_hash")}:${o.getString("commitment")}:${o.getString("amount_ct")}:$k"
        else "${o.getString("owner_hash")}:${o.getLong("amount")}:$k"
    })

    /** A committed asset's note commitment (core shynotes.AmountCommitment). */
    fun amountCommitment(assetId: String, amount: Long, blindHex: String) = sha256Hex("shynotes-amount-v1\u0000$assetId\u0000$amount\u0000$blindHex")

    fun amountKeys(secret: ByteArray) = AmountKeys(
        sha256("shynotes-blind-v1\u0000".toByteArray() + secret).toHex(),
        sha256("shynotes-amount-mask-v1\u0000".toByteArray() + secret).copyOf(8))

    internal fun maskAmount(amount: Long, mask: ByteArray): String {
        val b = ByteBuffer.allocate(8).putLong(amount).array()
        for (i in 0 until 8) b[i] = (b[i].toInt() xor mask[i].toInt()).toByte()
        return Base64.getEncoder().encodeToString(b)
    }

    internal fun unmaskAmount(amountCt: String, mask: ByteArray): Long? {
        val b = runCatching { Base64.getDecoder().decode(amountCt) }.getOrNull()?.takeIf { it.size == 8 } ?: return null
        for (i in 0 until 8) b[i] = (b[i].toInt() xor mask[i].toInt()).toByte()
        return ByteBuffer.wrap(b).long.takeIf { it >= 1 }
    }

    private fun inputIds(d: JSONObject) =
        d.optJSONArray("inputs")?.let { a -> (0 until a.length()).joinToString(",") { a.getJSONObject(it).getString("note_id") } }.orEmpty()

    /** The 32 bytes a payment's spend proof is bound to (core shynotes.PayMessage). */
    fun payMessage(envelope: JSONObject): ByteArray {
        val d = envelope.getJSONObject("data")
        return sha256(("shynotes-pay-v2\u0000${d.getString("scoping_id")}\u0000${d.getString("submission_nonce")}\u0000" +
            "${d.getString("beacon_block_hash")}\u0000${d.optString("burn")}\u0000${inputIds(d)}\u0000${outputsHash(d.getJSONArray("outputs"))}").toByteArray())
    }

    /** The 32 bytes the tenant authority signs on a mint or a burning payment (to the gate). */
    fun message(tenant: String, envelope: JSONObject): ByteArray {
        val op = envelope.getString("op"); val d = envelope.getJSONObject("data")
        val issuance = if (op == "mint") d.optString("issuance_id") else d.optString("burn")
        return sha256(("shynotes-$op-authority-v2\u0000$tenant\u0000${d.getString("scoping_id")}\u0000${d.getString("submission_nonce")}\u0000" +
            "${d.getString("beacon_block_hash")}\u0000$issuance\u0000${inputIds(d)}\u0000${outputsHash(d.getJSONArray("outputs"))}").toByteArray())
    }

    /**
     * One output paying `amount` to `address` (the payer's half; the tag goes
     * to the gate, never the ledger). committedAsset: the asset is committed;
     * the output also carries the commitment and masked amount the ledger
     * keeps, and the blind only the gate sees.
     */
    fun payTo(address: JSONObject, amount: Long, committedAsset: String? = null): JSONObject {
        require(amount >= 1) { "an amount is a positive integer in the asset's smallest unit" }
        val kemPub = address.getString("kem_pub").hexToBytes()
        require(kemPub?.size == 1184 && address.getString("spend_pub").length == 3904 && HEX32.matches(address.optString("spend_point"))) { "not a receive address" }
        val sealed = MLKEMGenerator(SecureRandom()).generateEncapsulated(MLKEMPublicKeyParameters(MLKEMParameters.ml_kem_768, kemPub))
        val tag = tagFromSecret(sealed.secret)
        val out = JSONObject().put("amount", amount).put("kem_ct", Base64.getEncoder().encodeToString(sealed.encapsulation))
            .put("owner_hash", noteOwner(address.getString("spend_point"), tag)).put("tag", tag).put("address", address)
        if (committedAsset == null) return out
        require(ASSET.matches(committedAsset)) { "a committed output names its asset" }
        val k = amountKeys(sealed.secret)
        return out.put("blind", k.blind).put("commitment", amountCommitment(committedAsset, amount, k.blind)).put("amount_ct", maskAmount(amount, k.mask))
    }

    /** The notes in an asset's records these keys can spend (one decapsulation each, all on the device). */
    fun findMine(records: JSONObject, keys: ReceiveKeys): List<Owned> {
        val notes = records.optJSONArray("submissions") ?: return emptyList()
        return (0 until notes.length()).mapNotNull { i ->
            val note = notes.getJSONObject(i)
            val ct = runCatching { Base64.getDecoder().decode(note.getJSONObject("payload").getString("kem_ct")) }.getOrNull()
            if (ct?.size != KEM_CIPHERTEXT_BYTES) return@mapNotNull null
            val secret = keys.decapsulate(ct)
            val tag = tagFromSecret(secret)
            if (note.optString("owner_hash") != noteOwner(keys.spendPointHex, tag)) return@mapNotNull null
            val payload = note.getJSONObject("payload")
            if (!payload.has("commitment")) return@mapNotNull Owned(note, tag)
            // A committed note: open it; one whose opening doesn't match can't be spent.
            val assetId = records.optJSONObject("period")?.optString("period_id").orEmpty()
            val k = amountKeys(secret)
            val amount = unmaskAmount(payload.optString("amount_ct"), k.mask) ?: return@mapNotNull null
            if (amountCommitment(assetId, amount, k.blind) != payload.getString("commitment")) null else Owned(note, tag, amount, k.blind)
        }
    }

    private fun base(assetId: String, beacon: Beacon): JSONObject {
        require(ASSET.matches(assetId)) { "invalid asset id" }
        val hash = beacon.hash.lowercase()
        require(HEX32.matches(hash)) { "a beacon hash is 32 bytes of hex" }
        return JSONObject().put("scoping_id", assetId).put("submission_nonce", randomHex())
            .put("beacon_block_hash", hash).put("beacon_block_height", beacon.height)
    }

    /** What a device signs to ask the RA which of its person's notes to recover. */
    fun recoveryTargetMessage(tenant: String, assetId: String, identityHash: String, timestamp: Long) =
        "shyware-recovery-target:v1:$tenant/notes/$assetId:$identityHash:$timestamp"

    /**
     * A recovery of a lost phone's notes (op "recover"): `inputs` (live note
     * ids the RA named) into one note for `address` (this device's new one).
     * The caller adds data.recovery_authorization once the enclave and the RA
     * approve it ([NotesClient.recoverNotes]).
     */
    fun buildRecover(assetId: String, beacon: Beacon, inputs: List<String>, amount: Long, address: JSONObject): Envelope {
        require(inputs.isNotEmpty() && inputs.size <= 32 && inputs.all { HEX32.matches(it) }) { "a recovery moves 1 to 32 notes" }
        val d = base(assetId, beacon).put("inputs", JSONArray(inputs)).put("outputs", JSONArray(listOf(payTo(address, amount))))
        return withIds(JSONObject().put("op", "recover").put("data", d))
    }

    private fun withIds(envelope: JSONObject): Envelope {
        val d = envelope.getJSONObject("data")
        return Envelope(envelope, (0 until d.getJSONArray("outputs").length()).map { noteId(d.getString("beacon_block_hash"), d.getString("submission_nonce"), it) })
    }

    /**
     * A payment: spends `spend` (1 to 8 notes, one spend proof), pays `outputs`
     * (from [payTo]); `burn` names a pending burn issuance (then [signAsAuthority]).
     */
    @Suppress("UNUSED_PARAMETER")
    fun buildPay(tenant: String, assetId: String, beacon: Beacon, spend: List<Spendable>, outputs: List<JSONObject>, burn: String? = null): Envelope {
        require(spend.isNotEmpty()) { "a payment spends at least one note" }
        require(spend.size <= MAX_INPUTS) { "a payment spends at most 8 notes; pay yourself first to combine them" }
        val d = base(assetId, beacon)
            .put("inputs", JSONArray(spend.map { s ->
                JSONObject().put("note_id", s.owned.note.getString("submission_id")).put("tag", s.owned.tag).put("address", s.address)
                    .apply { s.owned.blind?.let { put("amount", s.owned.amount).put("blind", it) } }
            }))
            .put("outputs", JSONArray(outputs))
        if (burn != null) { require(HEX32.matches(burn)) { "burn is a pending issuance id" }; d.put("burn", burn) }
        val envelope = JSONObject().put("op", "pay").put("data", d)
        val secrets = spend.fold(ByteArray(0)) { a, s -> a + s.keys.spendSecret }
        val tags = spend.fold(ByteArray(0)) { a, s -> a + s.owned.tag.hexToBytes()!! }
        val seed = ByteArray(32).also { SecureRandom().nextBytes(it) }
        val proof = MembershipNative.proveSpend(secrets, tags, payMessage(envelope), seed) ?: throw IllegalStateException("invalid spend")
        d.put("proof", Base64.getEncoder().encodeToString(proof))
        return withIds(envelope)
    }

    /** A pending mint issuance placed into outputs; `sign` is a tenant authority key's ML-DSA-65 signer. */
    fun buildMint(tenant: String, assetId: String, beacon: Beacon, issuanceId: String, outputs: List<JSONObject>, sign: (ByteArray) -> ByteArray): Envelope {
        require(HEX32.matches(issuanceId)) { "issuanceId is a pending issuance id" }
        require(outputs.isNotEmpty()) { "a mint places its issuance into at least one note" }
        val envelope = JSONObject().put("op", "mint").put("data", base(assetId, beacon).put("issuance_id", issuanceId).put("outputs", JSONArray(outputs)))
        return signAsAuthority(tenant, envelope, sign)
    }

    /** The tenant authority's signature on a mint or a burning payment. */
    fun signAsAuthority(tenant: String, envelope: JSONObject, sign: (ByteArray) -> ByteArray): Envelope {
        envelope.getJSONObject("data").put("authority_sig", Base64.getEncoder().encodeToString(sign(message(tenant, envelope))))
        return withIds(envelope)
    }

    /**
     * Picks notes (largest first) to pay `amount` to `payee`, with change to
     * `changeAddress`. On a committed asset pass committedAsset. A committed
     * redemption burns whole notes: pay yourself the exact amount first, then
     * burn that note once it is on the ledger.
     */
    fun planPayment(mine: List<Spendable>, amount: Long, payee: JSONObject, changeAddress: JSONObject,
                    committedAsset: String? = null): Pair<List<Spendable>, List<JSONObject>> {
        require(amount >= 1) { "an amount is a positive integer" }
        val spend = mutableListOf<Spendable>(); var total = 0L
        for (m in mine.sortedByDescending { it.owned.amount }) { if (total >= amount || spend.size == MAX_INPUTS) break; spend += m; total += m.owned.amount }
        if (total < amount) throw IllegalStateException(
            if (mine.sumOf { it.owned.amount } >= amount) "more than 8 notes needed: pay yourself first to combine them" else "insufficient funds")
        return spend to listOfNotNull(payTo(payee, amount, committedAsset),
            if (total > amount) payTo(changeAddress, total - amount, committedAsset) else null)
    }
}

/**
 * The enclave's /notes/address and the consumer server's notes routes
 * (twoListRoutes core "notes": beacon, assets, records, issuances, submit).
 */
class NotesClient(
    apiBase: String,
    private val prefix: String = "/api/notes",
    private val http: OkHttpClient = OkHttpClient(),
    private val headers: suspend () -> Map<String, String> = { emptyMap() },
) {
    private val base = apiBase.trimEnd('/')
    private val jsonType = "application/json".toMediaType()

    /** A reusable receive address; `enrollment` is a [ScopeAttestation] for [Notes.receiveScope] and keys.spendPubHex. */
    suspend fun requestReceiveAddress(gateBase: String, ledger: String, tenant: String, keys: ReceiveKeys, enrollment: ScopeAttestation): JSONObject {
        val proof = Base64.getEncoder().encodeToString(keys.sign(Notes.addressRequestMessage(tenant, keys.kemPubHex, keys.spendPointHex).toByteArray()))
        val sig = Base64.getEncoder().encodeToString(enrollment.signatureHex.hexToBytes() ?: throw EnrollmentRefusal(0, null, "invalid enrollment"))
        val (status, out) = postJson(http, gateBase.trimEnd('/') + "/notes/address", mapOf("ledger" to ledger, "tenant" to tenant,
            "kem_pub" to keys.kemPubHex, "spend_pub" to keys.spendPubHex, "spend_point" to keys.spendPointHex, "identity_hash" to enrollment.identityHash, "idv_attestation_sig" to sig, "proof" to proof))
        if (status !in 200..299) throw refusal(status, out, "Enclave HTTP $status")
        if (out.optString("spend_pub") != keys.spendPubHex || out.optString("spend_point") != keys.spendPointHex || out.optString("kem_pub") != keys.kemPubHex) throw EnrollmentRefusal(status, null, "unexpected address response")
        return out
    }

    private suspend fun call(path: String, body: JSONObject? = null): String = withContext(Dispatchers.IO) {
        val b = Request.Builder().url(base + prefix + path)
        headers().forEach { (k, v) -> b.header(k, v) }
        if (body != null) b.post(body.toString().toRequestBody(jsonType)) else b.get()
        http.newCall(b.build()).execute().use { r ->
            val text = r.body?.string().orEmpty()
            if (!r.isSuccessful) throw refusal(r.code, runCatching { JSONObject(text) }.getOrNull() ?: JSONObject(), "HTTP ${r.code}")
            text
        }
    }
    private fun id(s: String) = java.net.URLEncoder.encode(s, "UTF-8")

    suspend fun beacon(): Notes.Beacon = JSONObject(call("/beacon")).let { Notes.Beacon(it.getString("hash"), it.optString("height").toLong()) }
    suspend fun assets(): JSONArray = JSONArray(call("/assets"))
    /** The asset's records ({period, submissions, participants}). */
    suspend fun records(assetId: String): JSONObject = JSONObject(call("/records/${id(assetId)}")).let { out ->
        out.opt("records").let { if (it is String) JSONObject(it) else it as JSONObject }
    }
    suspend fun issuances(assetId: String): JSONArray = JSONArray(call("/issuances/${id(assetId)}"))
    suspend fun submit(envelope: JSONObject): JSONObject = JSONObject(call("/submit", envelope))
    /** This device's notes of an asset. */
    suspend fun mine(assetId: String, keys: ReceiveKeys): List<Notes.Owned> = Notes.findMine(records(assetId), keys)

    /**
     * Registers a receive address with the tenant's reconciling authority
     * (mounted at this prefix), so notes paid to it can be recovered after a
     * lost phone. Call once per address, with the enrollment it was issued from.
     */
    suspend fun registerAddress(address: JSONObject, enrollment: ScopeAttestation): JSONObject =
        JSONObject(call("/recovery/address", JSONObject().put("address", address).put("identity_hash", enrollment.identityHash).put("idv_attestation_sig", enrollment.signatureBase64)))

    data class Recovered(val noteIds: List<String>, val inputs: List<String>, val amount: Long)

    /**
     * After a lost phone: moves the person's notes of `assetId` to `address`
     * (this device's, issued from `enrollment` for the same identity). The RA
     * names the notes by id, the enclave approves the exact move after the
     * Didit credential proves the person, the RA co-signs, and the gate and
     * the chain check both. Public assets only. Null when nothing is linked.
     */
    suspend fun recoverNotes(gateBase: String, ledger: String, tenant: String, assetId: String, device: DiditDevice,
                             keys: ReceiveKeys, address: JSONObject, enrollment: ScopeAttestation): Recovered? {
        require(address.optString("spend_pub") == keys.spendPubHex) { "the address isn't these keys'" }
        val ts = System.currentTimeMillis() / 1000
        val sig = Base64.getEncoder().encodeToString(keys.sign(Notes.recoveryTargetMessage(tenant, assetId, enrollment.identityHash, ts).toByteArray()))
        val target = try {
            JSONObject(call("/recovery/target", JSONObject().put("scoping_id", assetId).put("identity_hash", enrollment.identityHash)
                .put("device_pub_key", keys.spendPubHex).put("idv_attestation_sig", enrollment.signatureBase64).put("timestamp", ts).put("device_sig", sig)))
        } catch (e: EnrollmentRefusal) { if (e.status == 404) return null else throw e }
        val recs = records(assetId)
        val notes = recs.optJSONArray("submissions") ?: JSONArray()
        val live = (0 until notes.length()).map { notes.getJSONObject(it) }.associateBy { it.getString("submission_id") }
        // Notes this phone already holds stay where they are (a person's other phones aren't lost).
        val held = Notes.findMine(recs, keys).map { it.note.getString("submission_id") }.toSet()
        val ids = target.optJSONArray("note_ids") ?: JSONArray()
        val inputs = (0 until ids.length()).map { ids.getString(it) }.filter { it in live && it !in held }.take(32)
        if (inputs.isEmpty()) return null
        val amount = inputs.sumOf { live.getValue(it).getJSONObject("payload").optLong("amount", -1) }
        require(inputs.all { live.getValue(it).getJSONObject("payload").has("amount") }) { "only a public asset's notes can be recovered" }
        val built = Notes.buildRecover(assetId, beacon(), inputs, amount, address)
        val d = built.envelope.getJSONObject("data")
        val scope = "$tenant/notes/$assetId"
        val approvalData = JSONObject().put("scoping_id", assetId).put("identity_hash", enrollment.identityHash).put("inputs", JSONArray(inputs))
            .put("submission_nonce", d.getString("submission_nonce")).put("beacon_block_hash", d.getString("beacon_block_hash"))
            .put("outputs_hash", Notes.outputsHash(d.getJSONArray("outputs")))
        val (status, approval) = postJson(http, gateBase.trimEnd('/') + "/recovery/tenant/authorize",
            TenantEnrollment.deviceProof(device, keys.spendPubHex, scope) + mapOf("ledger" to ledger, "scope" to scope, "op" to "recover", "voter_pub_key" to keys.spendPubHex, "data" to approvalData))
        if (status !in 200..299) throw refusal(status, approval, "Enclave HTTP $status")
        val co = JSONObject(call("/recovery/cosign", approval))
        d.put("recovery_authorization", JSONObject(approval.toString()).put("reconciliation_signature", co.getString("reconciliation_signature"))
            .put("chain_reconciliation_signature", co.getString("chain_reconciliation_signature")))
        submit(built.envelope)
        return Recovered(built.noteIds, inputs, amount)
    }
}
