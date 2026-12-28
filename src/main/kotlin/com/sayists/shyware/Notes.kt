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
// Money as two lists: each note is a List 1 entry {commitment, amount_ct,
// kem_ct} under a one-time owner commitment; List 2 holds one holder hash per
// note that only the gate can derive. Every amount is hidden: commitment =
// Poseidon2(amount limbs, blind), amount_ct the amount masked, both from the
// KEM shared secret, so only payer and payee read it. Payer initiated: the
// payee's reusable receive address (an ML-KEM-768 receive key, an ML-DSA-65
// device key and a spend point, attested by the enclave) lets any payer write
// a note only the payee can find and spend. One zero-knowledge transfer proof
// per payment (zk/membership notes.rs) shows the payer holds every input's
// spend secret and tag and that inputs = outputs + burn; the chain checks it
// and sees no spend key, address or amount. Mint and burn amounts are public,
// so supply is. A person's devices share one set of receive keys
// ([DeviceLink], [Notes.linkPayload]); there is no recovery path for notes.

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
    internal val spendSeedHex: String get() = spendSeed.toHex()
    internal val kemSeedHex: String get() = kemSeed.toHex()
}

/** Receive keys per tenant, in the app's [SecretStore]: one address's keys, reused for every payment. */
class ReceiveKeyStore(private val store: SecretStore) {
    private fun key(tenant: String) = "notes-receive-keys:$tenant"

    fun keysFor(tenant: String): ReceiveKeys = existing(tenant) ?: ReceiveKeys.random().also { store.put(key(tenant), it.seedsHex()) }
    fun existing(tenant: String): ReceiveKeys? = store.get(key(tenant))?.split(":")?.takeIf { it.size == 2 }?.let { (s, k) ->
        val spend = s.hexToBytes(); val kem = k.hexToBytes()
        if (spend?.size == 32 && kem?.size == 64) ReceiveKeys(spend, kem) else null
    }
    /** Keeps keys and their address another of the person's devices sent ([Notes.fromLink]). */
    fun adopt(tenant: String, keys: ReceiveKeys, address: JSONObject) {
        store.put(key(tenant), keys.seedsHex())
        saveAddress(tenant, address)
    }
    /** Forgets the keys; notes still held under them become unspendable unless another device holds them. */
    fun forget(tenant: String) = store.remove(key(tenant))

    /** The receive address for these keys, kept with them (it is public). */
    fun saveAddress(tenant: String, address: JSONObject) = store.put("notes-address:$tenant", address.toString())
    fun address(tenant: String): JSONObject? = store.get("notes-address:$tenant")?.let { runCatching { JSONObject(it) }.getOrNull() }
}

object Notes {
    const val KEM_CIPHERTEXT_BYTES = 1088
    /** The largest amount one note holds (the transfer circuit's range). */
    const val MAX_AMOUNT = (1L shl 48) - 1
    const val MAX_INPUTS = 8
    const val MAX_OUTPUTS = 8
    private val HEX32 = Regex("^[0-9a-f]{64}$")
    private val ASSET = Regex("^[a-z0-9][a-z0-9._-]{0,63}$")

    data class Beacon(val hash: String, val height: Long)
    data class Envelope(val envelope: JSONObject, val noteIds: List<String>)
    /** A note these keys can spend: the published note, its tag, and its opening (amount, blind). */
    data class Owned(val note: JSONObject, val tag: String, val amount: Long, val blind: String)
    /** The blind and amount mask payer and payee derive from a note's KEM shared secret. */
    data class AmountKeys(val blind: String, val mask: ByteArray)
    /** An [Owned] note with the keys and address that own it, ready to spend. */
    data class Spendable(val owned: Owned, val keys: ReceiveKeys, val address: JSONObject)
    /** One output: [output] goes in the envelope; the opening ([amount], [blind]) stays with the payer to prove with. */
    data class Paid(val output: JSONObject, val amount: Long, val blind: String)

    fun receiveScope(tenant: String) = "$tenant/notes/receive"
    fun addressRequestMessage(tenant: String, kemPubHex: String, spendPointHex: String) = "shynotes-address-request-v2:$tenant:$kemPubHex:$spendPointHex"

    private fun sha256(bytes: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(bytes)
    private fun sha256Hex(s: String) = sha256(s.toByteArray()).toHex()
    private fun randomHex() = ByteArray(32).also { SecureRandom().nextBytes(it) }.toHex()

    fun addressId(a: JSONObject): String =
        sha256Hex("shynotes-address-v2\u0000${a.getString("tenant")}\u0000${a.getString("kem_pub")}\u0000${a.getString("spend_pub")}\u0000${a.getString("spend_point")}\u0000${a.getString("holder")}")

    /** A note's owner: Poseidon2(spend point || tag), as the chain's transfer proof sees it. */
    fun noteOwner(spendPointHex: String, tagHex: String): String {
        val p = spendPointHex.hexToBytes(); val t = tagHex.hexToBytes()
        require(p?.size == 32 && t?.size == 32) { "a spend point and a tag are 32 bytes" }
        return (MembershipNative.noteOwner(p, t) ?: throw IllegalArgumentException("invalid spend point")).toHex()
    }
    /** A note's value commitment (core zkmembership.NoteValue). */
    fun noteValue(amount: Long, blindHex: String): String {
        val b = blindHex.hexToBytes()
        require(amount in 0..MAX_AMOUNT && b?.size == 32) { "an amount is 0 to 2^48-1 and a blind 32 bytes" }
        return (MembershipNative.noteValue(amount, b) ?: throw IllegalArgumentException("invalid amount")).toHex()
    }
    fun tagFromSecret(secret: ByteArray) = sha256("shynotes-tag-v1\u0000".toByteArray() + secret).toHex()
    fun noteId(beaconHex: String, nonceHex: String, index: Int): String =
        sha256(beaconHex.hexToBytes()!! + nonceHex.hexToBytes()!! + ByteBuffer.allocate(4).putInt(index).array()).toHex()

    /** What a transfer fixes about its outputs (core shynotes.OutputsHash; the chain recomputes it). */
    fun outputsHash(outputs: JSONArray): String = sha256Hex((0 until outputs.length()).joinToString("\n") { i ->
        val o = outputs.getJSONObject(i)
        "${o.getString("owner_hash")}:${o.getString("commitment")}:${o.getString("amount_ct")}:${sha256Hex(o.getString("kem_ct"))}"
    })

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
        return ByteBuffer.wrap(b).long.takeIf { it in 0..MAX_AMOUNT }
    }

    private fun inputIds(d: JSONObject) =
        d.optJSONArray("inputs")?.let { a -> (0 until a.length()).joinToString(",") { a.getJSONObject(it).getString("note_id") } }.orEmpty()

    private fun bound(prefix: String, tenant: String?, envelope: JSONObject): ByteArray {
        val op = envelope.getString("op"); val d = envelope.getJSONObject("data")
        val issuance = if (op == "mint") d.optString("issuance_id") else d.optString("burn")
        val t = if (tenant != null) "$tenant\u0000" else ""
        return sha256(("shynotes-$op-$prefix\u0000$t${d.getString("scoping_id")}\u0000${d.getString("submission_nonce")}\u0000" +
            "${d.getString("beacon_block_hash")}\u0000$issuance\u0000${inputIds(d)}\u0000${outputsHash(d.getJSONArray("outputs"))}").toByteArray())
    }
    /** The 32 bytes a transfer's proof is bound to (core shynotes.TransferMessage). */
    fun transferMessage(envelope: JSONObject): ByteArray = bound("v3", null, envelope)
    /** The 32 bytes the tenant authority signs on a mint or a burning payment (to the gate). */
    fun message(tenant: String, envelope: JSONObject): ByteArray = bound("authority-v3", tenant, envelope)

    /** One output paying `amount` to `address` (the tag goes to the gate, never the ledger). */
    fun payTo(address: JSONObject, amount: Long): Paid {
        require(amount in 0..MAX_AMOUNT) { "an amount is an integer from 0 to 2^48-1 in the asset's smallest unit" }
        val kemPub = address.getString("kem_pub").hexToBytes()
        require(kemPub?.size == 1184 && address.getString("spend_pub").length == 3904 && HEX32.matches(address.optString("spend_point"))) { "not a receive address" }
        val sealed = MLKEMGenerator(SecureRandom()).generateEncapsulated(MLKEMPublicKeyParameters(MLKEMParameters.ml_kem_768, kemPub))
        val tag = tagFromSecret(sealed.secret)
        val k = amountKeys(sealed.secret)
        val out = JSONObject().put("commitment", noteValue(amount, k.blind)).put("amount_ct", maskAmount(amount, k.mask))
            .put("kem_ct", Base64.getEncoder().encodeToString(sealed.encapsulation))
            .put("owner_hash", noteOwner(address.getString("spend_point"), tag)).put("tag", tag).put("address", address)
        return Paid(out, amount, k.blind)
    }

    /** The notes in an asset's records these keys can spend, opened (one decapsulation each, all on the device). */
    fun findMine(records: JSONObject, keys: ReceiveKeys): List<Owned> {
        val notes = records.optJSONArray("submissions") ?: return emptyList()
        return (0 until notes.length()).mapNotNull { i ->
            val note = notes.getJSONObject(i)
            val payload = note.optJSONObject("payload") ?: return@mapNotNull null
            val ct = runCatching { Base64.getDecoder().decode(payload.getString("kem_ct")) }.getOrNull()
            if (ct?.size != KEM_CIPHERTEXT_BYTES || !HEX32.matches(payload.optString("commitment"))) return@mapNotNull null
            val secret = keys.decapsulate(ct)
            val tag = tagFromSecret(secret)
            if (note.optString("owner_hash") != noteOwner(keys.spendPointHex, tag)) return@mapNotNull null
            // A note whose masked amount doesn't open its commitment can't be spent: skipped.
            val k = amountKeys(secret)
            val amount = unmaskAmount(payload.optString("amount_ct"), k.mask) ?: return@mapNotNull null
            if (noteValue(amount, k.blind) != payload.getString("commitment")) null else Owned(note, tag, amount, k.blind)
        }
    }

    private fun base(assetId: String, beacon: Beacon): JSONObject {
        require(ASSET.matches(assetId)) { "invalid asset id" }
        val hash = beacon.hash.lowercase()
        require(HEX32.matches(hash)) { "a beacon hash is 32 bytes of hex" }
        return JSONObject().put("scoping_id", assetId).put("submission_nonce", randomHex())
            .put("beacon_block_hash", hash).put("beacon_block_height", beacon.height)
    }

    private fun withIds(envelope: JSONObject): Envelope {
        val d = envelope.getJSONObject("data")
        return Envelope(envelope, (0 until d.getJSONArray("outputs").length()).map { noteId(d.getString("beacon_block_hash"), d.getString("submission_nonce"), it) })
    }

    private fun u64(v: Long) = ByteBuffer.allocate(8).order(java.nio.ByteOrder.LITTLE_ENDIAN).putLong(v).array()
    private fun prove(inputs: List<Spendable>, outputs: List<Paid>, mint: Long, burn: Long, msg: ByteArray): String {
        val ins = inputs.fold(ByteArray(0)) { a, s -> a + s.keys.spendSecret + s.owned.tag.hexToBytes()!! + u64(s.owned.amount) + s.owned.blind.hexToBytes()!! }
        val outs = outputs.fold(ByteArray(0)) { a, p -> a + u64(p.amount) + p.blind.hexToBytes()!! }
        val seed = ByteArray(32).also { SecureRandom().nextBytes(it) }
        val proof = MembershipNative.proveTransfer(ins, outs, mint, burn, msg, seed) ?: throw IllegalStateException("these notes don't balance")
        return Base64.getEncoder().encodeToString(proof)
    }

    /**
     * A payment: spends `spend` (1 to 8 notes), pays `outputs` (from [payTo],
     * 1 to 8) with one transfer proof; `burn` names a pending burn issuance of
     * `burnAmount` (then [signAsAuthority]).
     */
    fun buildPay(assetId: String, beacon: Beacon, spend: List<Spendable>, outputs: List<Paid>, burn: String? = null, burnAmount: Long = 0): Envelope {
        require(spend.size in 1..MAX_INPUTS) { "a payment spends 1 to 8 notes; pay yourself first to combine them" }
        require(outputs.size in 1..MAX_OUTPUTS) { "a payment makes 1 to 8 notes" }
        val d = base(assetId, beacon)
            .put("inputs", JSONArray(spend.map { s -> JSONObject().put("note_id", s.owned.note.getString("submission_id")).put("tag", s.owned.tag).put("address", s.address) }))
            .put("outputs", JSONArray(outputs.map { it.output }))
        if (burn != null) { require(HEX32.matches(burn) && burnAmount >= 1) { "burn is a pending issuance id and burnAmount its amount" }; d.put("burn", burn) }
        else require(burnAmount == 0L) { "burnAmount needs its burn issuance" }
        val envelope = JSONObject().put("op", "pay").put("data", d)
        d.put("proof", prove(spend, outputs, 0, burnAmount, transferMessage(envelope)))
        return withIds(envelope)
    }

    /** A pending mint issuance placed into outputs (totalling it), proven; `sign` is a tenant authority key's ML-DSA-65 signer. */
    fun buildMint(tenant: String, assetId: String, beacon: Beacon, issuanceId: String, outputs: List<Paid>, sign: (ByteArray) -> ByteArray): Envelope {
        require(HEX32.matches(issuanceId)) { "issuanceId is a pending issuance id" }
        require(outputs.size in 1..MAX_OUTPUTS) { "a mint places its issuance into 1 to 8 notes" }
        val d = base(assetId, beacon).put("issuance_id", issuanceId).put("outputs", JSONArray(outputs.map { it.output }))
        val envelope = JSONObject().put("op", "mint").put("data", d)
        d.put("proof", prove(emptyList(), outputs, outputs.sumOf { it.amount }, 0, transferMessage(envelope)))
        return signAsAuthority(tenant, envelope, sign)
    }

    /** The tenant authority's signature on a mint or a burning payment. */
    fun signAsAuthority(tenant: String, envelope: JSONObject, sign: (ByteArray) -> ByteArray): Envelope {
        envelope.getJSONObject("data").put("authority_sig", Base64.getEncoder().encodeToString(sign(message(tenant, envelope))))
        return withIds(envelope)
    }

    private fun pick(mine: List<Spendable>, amount: Long): Pair<List<Spendable>, Long> {
        val spend = mutableListOf<Spendable>(); var total = 0L
        for (m in mine.sortedByDescending { it.owned.amount }) { if (total >= amount || spend.size == MAX_INPUTS) break; spend += m; total += m.owned.amount }
        if (total < amount) throw IllegalStateException(
            if (mine.sumOf { it.owned.amount } >= amount) "more than 8 notes needed: pay yourself first to combine them" else "insufficient funds")
        return spend to total
    }

    /** Picks notes (largest first) to pay `amount` to `payee`, with change to `changeAddress`. */
    fun planPayment(mine: List<Spendable>, amount: Long, payee: JSONObject, changeAddress: JSONObject): Pair<List<Spendable>, List<Paid>> {
        require(amount >= 1) { "an amount is a positive integer" }
        val (spend, total) = pick(mine, amount)
        return spend to listOfNotNull(payTo(payee, amount), if (total > amount) payTo(changeAddress, total - amount) else null)
    }

    /** Picks notes to burn `amount` (a redemption): the change, a zero note when nothing is left. Pass burnAmount = amount to [buildPay]. */
    fun planRedemption(mine: List<Spendable>, amount: Long, changeAddress: JSONObject): Pair<List<Spendable>, List<Paid>> {
        require(amount >= 1) { "an amount is a positive integer" }
        val (spend, total) = pick(mine, amount)
        return spend to listOf(payTo(changeAddress, total - amount))
    }

    /** What one device sends another of the same person's ([DeviceLink.send]): the receive seeds and their address. */
    fun linkPayload(tenant: String, keys: ReceiveKeys, address: JSONObject): JSONObject {
        require(address.optString("tenant") == tenant && address.optString("spend_pub") == keys.spendPubHex && address.optString("kem_pub") == keys.kemPubHex) { "the address isn't these keys'" }
        return JSONObject().put("kind", "shynotes-keys-v1").put("tenant", tenant).put("spend_seed", keys.spendSeedHex).put("kem_seed", keys.kemSeedHex).put("address", address)
    }

    /** The new device's half: the keys and address from a link payload, checked against each other. */
    fun fromLink(payload: JSONObject, tenant: String): Pair<ReceiveKeys, JSONObject> {
        require(payload.optString("kind") == "shynotes-keys-v1" && payload.optString("tenant") == tenant) { "not this app's notes keys" }
        val spend = payload.optString("spend_seed").hexToBytes(); val kem = payload.optString("kem_seed").hexToBytes()
        require(spend?.size == 32 && kem?.size == 64) { "not this app's notes keys" }
        val keys = ReceiveKeys(spend, kem)
        val a = payload.getJSONObject("address")
        require(a.optString("tenant") == tenant && a.optString("spend_pub") == keys.spendPubHex && a.optString("kem_pub") == keys.kemPubHex && a.optString("spend_point") == keys.spendPointHex) { "the address isn't these keys'" }
        return keys to a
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
}
