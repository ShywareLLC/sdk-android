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
// kem_ct} under a one-time owner; List 2 holds one holder hash per note that
// only the gate can derive; both lists only grow. Every amount is hidden.
//
// A person's wire key W comes from two halves, the enclave's and the
// reconciling authority's, each released on the tenant's identity check
// (sign-in, or Didit where the config asks for it) and never stored
// ([NotesClient.fetchWireKey]). From W ([WireKeys]): the spend point, the
// ML-KEM-768 receive key and the address key, the same on every device of the
// person: one address, one balance. Each device keeps its own registered
// secret ([NotesDeviceStore], a credential: lost, a new one is registered) and
// registers deviceLeaf(d, P) in the tenant's member registry
// ([Membership.registration] with pointHex). One zero-knowledge transfer proof
// per payment (zk/membership notes.rs v4) shows a registered device of the
// person who owns every input spends them under the chain's note tree and
// that inputs + mint = outputs + burn; the chain sees nullifiers and roots,
// never which note was spent: no spend graph. Residual: the enclave and the
// RA together can derive W (as voting's recovery, T25).

/**
 * Everything a device needs from the person's wire key W (32 bytes). Keep it
 * in memory; derive it again after the next sign-in. Same W, same keys on web
 * and iOS.
 */
class WireKeys(private val wireKey: ByteArray) {
    init { require(wireKey.size == 32) { "a wire key is 32 bytes" } }

    private val kem = MLKEMPrivateKeyParameters(MLKEMParameters.ml_kem_768,
        MessageDigest.getInstance("SHA-512").digest("shynotes-receive-kem-v1\u0000".toByteArray() + wireKey))
    private val addressKey = VoterKey(MessageDigest.getInstance("SHA-256").digest("shynotes-address-key-v1\u0000".toByteArray() + wireKey))

    internal val wireKeyBytes: ByteArray get() = wireKey.copyOf()
    /** The person's spend point Poseidon2(W || 3), what the address publishes. */
    val spendPointHex: String = (MembershipNative.notePoint(wireKey) ?: error("spend point")).toHex()
    /** The receive key (1184 bytes, hex). */
    val kemPubHex: String = kem.publicKey.toHex()
    /** The key that asks for the address (1952 bytes, hex): what the receive scope enrolls. */
    val addressPubHex: String get() = addressKey.publicKeyHex

    fun signAddressRequest(message: ByteArray): ByteArray = addressKey.sign(message)
    /** The shared secret for a note's ciphertext (a wrong key gives a wrong secret, never an error). */
    fun decapsulate(cipherText: ByteArray): ByteArray = MLKEMExtractor(kem).extractSecret(cipherText)
    internal fun nullifier(tagHex: String): String = (MembershipNative.noteNullifier(wireKey, tagHex.hexToBytes()!!) ?: error("nullifier")).toHex()
}

/**
 * This device's registered secret per tenant, in the app's [SecretStore] (a
 * credential: if it is lost, register a new one; the old leaf can be
 * suspended), and the person's receive address (public).
 */
class NotesDeviceStore(private val store: SecretStore) {
    private fun key(tenant: String) = "notes-device-secret:$tenant"

    fun secretFor(tenant: String): String = store.get(key(tenant))?.takeIf { it.hexToBytes()?.size == 32 }
        ?: ByteArray(32).also { SecureRandom().nextBytes(it) }.toHex().also { store.put(key(tenant), it) }
    fun existing(tenant: String): String? = store.get(key(tenant))?.takeIf { it.hexToBytes()?.size == 32 }
    fun forget(tenant: String) = store.remove(key(tenant))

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
    /** A note the person can spend: the published note, its tag, its opening (amount, blind), its place in the note tree and its nullifier. */
    data class Owned(val note: JSONObject, val tag: String, val amount: Long, val blind: String, val index: Int, val nullifier: String)
    /** The blind and amount mask payer and payee derive from a note's KEM shared secret. */
    data class AmountKeys(val blind: String, val mask: ByteArray)
    /** One output: [output] goes in the envelope; the opening ([amount], [blind]) stays with the payer to prove with. */
    data class Paid(val output: JSONObject, val amount: Long, val blind: String)

    fun receiveScope(tenant: String) = "$tenant/notes/receive"
    fun addressRequestMessage(tenant: String, kemPubHex: String, spendPointHex: String) = "shynotes-address-request-v4:$tenant:$kemPubHex:$spendPointHex"

    private fun sha256(bytes: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(bytes)
    private fun sha256Hex(s: String) = sha256(s.toByteArray()).toHex()
    private fun randomHex() = ByteArray(32).also { SecureRandom().nextBytes(it) }.toHex()

    fun addressId(a: JSONObject): String =
        sha256Hex("shynotes-address-v4\u0000${a.getString("tenant")}\u0000${a.getString("kem_pub")}\u0000${a.getString("spend_point")}\u0000${a.getString("holder")}")

    /** W = sha256("shynotes-wire-key-v1\0" || enclave half || RA half). */
    fun wireKeyFromHalves(enclaveHalfHex: String, raHalfHex: String): ByteArray {
        val e = enclaveHalfHex.hexToBytes(); val r = raHalfHex.hexToBytes()
        require(e?.size == 32 && r?.size == 32) { "each half is 32 bytes" }
        return sha256("shynotes-wire-key-v1\u0000".toByteArray() + e + r)
    }
    /** This device's registry leaf for the person: Poseidon2(d || 1 || 1 || P). */
    fun deviceLeaf(deviceSecretHex: String, keys: WireKeys): String {
        val d = deviceSecretHex.hexToBytes()
        require(d?.size == 32) { "a device secret is 32 bytes" }
        return (MembershipNative.deviceLeaf(d, keys.spendPointHex.hexToBytes()!!) ?: error("device leaf")).toHex()
    }
    /** A note's leaf in the chain's note tree: Poseidon2(owner || value). */
    fun noteLeaf(ownerHex: String, valueHex: String): String =
        (MembershipNative.noteLeaf(ownerHex.hexToBytes()!!, valueHex.hexToBytes()!!) ?: throw IllegalArgumentException("invalid note")).toHex()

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

    private fun nullifiersOf(d: JSONObject) =
        d.optJSONArray("nullifiers")?.let { a -> (0 until a.length()).joinToString(",") { a.getString(it) } }.orEmpty()

    /** The 32 bytes a transfer's proof is bound to (core shynotes.TransferMessage v4). */
    fun transferMessage(envelope: JSONObject): ByteArray {
        val op = envelope.getString("op"); val d = envelope.getJSONObject("data")
        val issuance = if (op == "mint") d.optString("issuance_id") else d.optString("burn")
        return sha256(("shynotes-$op-v4\u0000${d.getString("scoping_id")}\u0000${d.getString("submission_nonce")}\u0000${d.getString("beacon_block_hash")}\u0000" +
            "$issuance\u0000${nullifiersOf(d)}\u0000${d.optString("notes_root")}\u0000${d.optString("registry_root")}\u0000${outputsHash(d.getJSONArray("outputs"))}").toByteArray())
    }
    /** The 32 bytes the tenant authority signs on a mint or a burning payment (to the gate). */
    fun message(tenant: String, envelope: JSONObject): ByteArray {
        val op = envelope.getString("op"); val d = envelope.getJSONObject("data")
        val issuance = if (op == "mint") d.optString("issuance_id") else d.optString("burn")
        return sha256(("shynotes-$op-authority-v4\u0000$tenant\u0000${d.getString("scoping_id")}\u0000${d.getString("submission_nonce")}\u0000${d.getString("beacon_block_hash")}\u0000" +
            "$issuance\u0000${nullifiersOf(d)}\u0000${outputsHash(d.getJSONArray("outputs"))}").toByteArray())
    }

    /** One output paying `amount` to `address` (the tag goes to the gate, never the ledger). */
    fun payTo(address: JSONObject, amount: Long): Paid {
        require(amount in 0..MAX_AMOUNT) { "an amount is an integer from 0 to 2^48-1 in the asset's smallest unit" }
        val kemPub = address.getString("kem_pub").hexToBytes()
        require(kemPub?.size == 1184 && HEX32.matches(address.optString("spend_point"))) { "not a receive address" }
        val sealed = MLKEMGenerator(SecureRandom()).generateEncapsulated(MLKEMPublicKeyParameters(MLKEMParameters.ml_kem_768, kemPub))
        val tag = tagFromSecret(sealed.secret)
        val k = amountKeys(sealed.secret)
        val out = JSONObject().put("commitment", noteValue(amount, k.blind)).put("amount_ct", maskAmount(amount, k.mask))
            .put("kem_ct", Base64.getEncoder().encodeToString(sealed.encapsulation))
            .put("owner_hash", noteOwner(address.getString("spend_point"), tag)).put("tag", tag).put("address", address)
        return Paid(out, amount, k.blind)
    }

    /**
     * The person's unspent notes of an asset, opened (one decapsulation each,
     * all on the device). tree: the note tree's leaves (/tree/<asset>);
     * spent: the spent nullifiers (/nullifiers/<asset>).
     */
    fun findMine(records: JSONObject, keys: WireKeys, tree: List<String>, spent: Set<String>): List<Owned> {
        val notes = records.optJSONArray("submissions") ?: return emptyList()
        val at = tree.withIndex().associate { (i, l) -> l to i }
        return (0 until notes.length()).mapNotNull { i ->
            val note = notes.getJSONObject(i)
            val payload = note.optJSONObject("payload") ?: return@mapNotNull null
            val ct = runCatching { Base64.getDecoder().decode(payload.getString("kem_ct")) }.getOrNull()
            if (ct?.size != KEM_CIPHERTEXT_BYTES || !HEX32.matches(payload.optString("commitment"))) return@mapNotNull null
            val secret = keys.decapsulate(ct)
            val tag = tagFromSecret(secret)
            if (note.optString("owner_hash") != noteOwner(keys.spendPointHex, tag)) return@mapNotNull null
            val nullifier = keys.nullifier(tag)
            if (nullifier in spent) return@mapNotNull null
            val index = at[noteLeaf(note.getString("owner_hash"), payload.getString("commitment"))] ?: return@mapNotNull null
            // A note whose masked amount doesn't open its commitment can't be spent: skipped.
            val k = amountKeys(secret)
            val amount = unmaskAmount(payload.optString("amount_ct"), k.mask) ?: return@mapNotNull null
            if (noteValue(amount, k.blind) != payload.getString("commitment")) null else Owned(note, tag, amount, k.blind, index, nullifier)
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
    private fun u32(v: Int) = ByteBuffer.allocate(4).order(java.nio.ByteOrder.LITTLE_ENDIAN).putInt(v).array()
    private fun flat(leaves: List<String>) = leaves.fold(ByteArray(0)) { a, l -> a + (l.hexToBytes()?.takeIf { it.size == 32 } ?: throw IllegalArgumentException("a leaf is 32 bytes")) }
    private val ZERO = ByteArray(32)

    private class Spender(val wireKey: ByteArray, val device: ByteArray, val registry: List<String>, val registryIndex: Int, val notes: List<String>)
    private fun prove(spender: Spender?, inputs: List<Owned>, outputs: List<Paid>, mint: Long, burn: Long, msg: ByteArray): String {
        val ins = inputs.fold(ByteArray(0)) { a, s -> a + s.tag.hexToBytes()!! + u64(s.amount) + s.blind.hexToBytes()!! + u32(s.index) }
        val outs = outputs.fold(ByteArray(0)) { a, p -> a + u64(p.amount) + p.blind.hexToBytes()!! }
        val seed = ByteArray(32).also { SecureRandom().nextBytes(it) }
        val proof = MembershipNative.proveTransfer(spender?.wireKey ?: ZERO, spender?.device ?: ZERO, flat(spender?.registry.orEmpty()), spender?.registryIndex ?: 0,
            flat(spender?.notes.orEmpty()), ins, outs, mint, burn, msg, seed)
            ?: throw IllegalStateException("no proof: a device not registered for this person, notes not theirs, or values that don't balance")
        return Base64.getEncoder().encodeToString(proof)
    }

    /** Thrown when this device's leaf isn't in the registry (never registered, or suspended). */
    class NotRegistered : IllegalStateException("this device isn't registered (or was suspended)")

    /**
     * A payment: this device (deviceSecretHex, registered in `registry`'s
     * leaves) spends `spend` (1 to 8 of the person's notes, from [findMine]
     * against `tree`) and pays `outputs` (from [payTo], 1 to 8) with one
     * transfer proof; `burn` names a pending burn issuance of `burnAmount`
     * (then [signAsAuthority]). The envelope names nullifiers and roots,
     * never the notes spent.
     */
    fun buildPay(assetId: String, beacon: Beacon, keys: WireKeys, deviceSecretHex: String, registry: List<String>, tree: List<String>,
                 spend: List<Owned>, outputs: List<Paid>, burn: String? = null, burnAmount: Long = 0): Envelope {
        require(spend.size in 1..MAX_INPUTS) { "a payment spends 1 to 8 notes; pay yourself first to combine them" }
        require(outputs.size in 1..MAX_OUTPUTS) { "a payment makes 1 to 8 notes" }
        val index = registry.indexOf(deviceLeaf(deviceSecretHex, keys))
        if (index < 0) throw NotRegistered()
        val d = base(assetId, beacon)
            .put("nullifiers", JSONArray(spend.map { it.nullifier }))
            .put("notes_root", Membership.root(tree)).put("registry_root", Membership.root(registry))
            .put("outputs", JSONArray(outputs.map { it.output }))
        if (burn != null) { require(HEX32.matches(burn) && burnAmount >= 1) { "burn is a pending issuance id and burnAmount its amount" }; d.put("burn", burn) }
        else require(burnAmount == 0L) { "burnAmount needs its burn issuance" }
        val envelope = JSONObject().put("op", "pay").put("data", d)
        d.put("proof", prove(Spender(keys.wireKeyBytes, deviceSecretHex.hexToBytes()!!, registry, index, tree), spend, outputs, 0, burnAmount, transferMessage(envelope)))
        return withIds(envelope)
    }

    /** A pending mint issuance placed into outputs (totalling it), proven; `sign` is a tenant authority key's ML-DSA-65 signer. */
    fun buildMint(tenant: String, assetId: String, beacon: Beacon, issuanceId: String, outputs: List<Paid>, sign: (ByteArray) -> ByteArray): Envelope {
        require(HEX32.matches(issuanceId)) { "issuanceId is a pending issuance id" }
        require(outputs.size in 1..MAX_OUTPUTS) { "a mint places its issuance into 1 to 8 notes" }
        val d = base(assetId, beacon).put("issuance_id", issuanceId).put("outputs", JSONArray(outputs.map { it.output }))
        val envelope = JSONObject().put("op", "mint").put("data", d)
        d.put("proof", prove(null, emptyList(), outputs, outputs.sumOf { it.amount }, 0, transferMessage(envelope)))
        return signAsAuthority(tenant, envelope, sign)
    }

    /** The tenant authority's signature on a mint or a burning payment. */
    fun signAsAuthority(tenant: String, envelope: JSONObject, sign: (ByteArray) -> ByteArray): Envelope {
        envelope.getJSONObject("data").put("authority_sig", Base64.getEncoder().encodeToString(sign(message(tenant, envelope))))
        return withIds(envelope)
    }

    private fun pick(mine: List<Owned>, amount: Long): Pair<List<Owned>, Long> {
        val spend = mutableListOf<Owned>(); var total = 0L
        for (m in mine.sortedByDescending { it.amount }) { if (total >= amount || spend.size == MAX_INPUTS) break; spend += m; total += m.amount }
        if (total < amount) throw IllegalStateException(
            if (mine.sumOf { it.amount } >= amount) "more than 8 notes needed: pay yourself first to combine them" else "insufficient funds")
        return spend to total
    }

    /** Picks notes (largest first) to pay `amount` to `payee`, with change to `changeAddress`. */
    fun planPayment(mine: List<Owned>, amount: Long, payee: JSONObject, changeAddress: JSONObject): Pair<List<Owned>, List<Paid>> {
        require(amount >= 1) { "an amount is a positive integer" }
        val (spend, total) = pick(mine, amount)
        return spend to listOfNotNull(payTo(payee, amount), if (total > amount) payTo(changeAddress, total - amount) else null)
    }

    /** Picks notes to burn `amount` (a redemption): the change, a zero note when nothing is left. Pass burnAmount = amount to [buildPay]. */
    fun planRedemption(mine: List<Owned>, amount: Long, changeAddress: JSONObject): Pair<List<Owned>, List<Paid>> {
        require(amount >= 1) { "an amount is a positive integer" }
        val (spend, total) = pick(mine, amount)
        return spend to listOf(payTo(changeAddress, total - amount))
    }

    internal const val RA_SEAL = "shynotes-wire-ra-seal-v1\u0000"
    internal fun raAad(tenant: String, person: String) = "shynotes-wire-ra-half-v1\u0000$tenant\u0000$person".toByteArray()

    /** Opens the RA's half sealed to a one-time ML-KEM-768 key (64-byte seed). */
    internal fun openRaHalf(sealed: JSONObject, oneTimeSeed: ByteArray, tenant: String, person: String): String {
        val dec = Base64.getDecoder()
        val ct = dec.decode(sealed.optString("kem_ct")); val iv = dec.decode(sealed.optString("iv")); val box = dec.decode(sealed.optString("ct"))
        require(ct.size == KEM_CIPHERTEXT_BYTES && iv.size == 12 && box.size == 48) { "unexpected RA response" }
        val ss = MLKEMExtractor(MLKEMPrivateKeyParameters(MLKEMParameters.ml_kem_768, oneTimeSeed)).extractSecret(ct)
        val c = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding")
        c.init(javax.crypto.Cipher.DECRYPT_MODE, javax.crypto.spec.SecretKeySpec(sha256(RA_SEAL.toByteArray() + ss), "AES"), javax.crypto.spec.GCMParameterSpec(128, iv))
        c.updateAAD(raAad(tenant, person))
        return runCatching { c.doFinal(box) }.getOrElse { throw IllegalStateException("the RA's half didn't open: not sealed to this device") }.toHex()
    }
}

/**
 * The enclave's /notes/wire and /notes/address, and the consumer server's
 * notes routes (twoListRoutes core "notes": beacon, assets, records, tree,
 * nullifiers, issuances, registry, submit; reconcilingAuthority wire-half).
 */
class NotesClient(
    apiBase: String,
    private val prefix: String = "/api/notes",
    private val http: OkHttpClient = OkHttpClient(),
    writeOnly: suspend () -> Boolean = { false },
    // Last, so a trailing lambda stays the headers (NotesClient(api, http = http) { ... }).
    private val headers: suspend () -> Map<String, String> = { emptyMap() },
) {
    private val base = apiBase.trimEnd('/')
    private val jsonType = "application/json".toMediaType()
    /** Payments go out through the one submitter: a dispatch of kind "notes". */
    val submitter = TwoListSubmitter(base + prefix, "notes", http, headers, writeOnly)

    /**
     * The person's wire keys from the two halves. enclaveHttp must seal
     * gateBase's requests with Oblivious HTTP ([ObliviousHttpInterceptor]):
     * the enclave serves /notes/wire only that way. proof: the tenant's
     * identity source for "<tenant>/notes/wire" (id_token on sign-in tenants,
     * a Didit device proof on Didit tenants).
     */
    suspend fun fetchWireKey(gateBase: String, ledger: String, tenant: String, proof: Map<String, Any>, enclaveHttp: OkHttpClient): WireKeys {
        val seed = ByteArray(64).also { SecureRandom().nextBytes(it) }
        val kemPub = MLKEMPrivateKeyParameters(MLKEMParameters.ml_kem_768, seed).publicKey.toHex()
        val (status, out) = postJson(enclaveHttp, gateBase.trimEnd('/') + "/notes/wire", proof + mapOf("ledger" to ledger, "tenant" to tenant, "kem_pub" to kemPub))
        if (status !in 200..299) throw refusal(status, out, "Enclave HTTP $status")
        val half = out.optString("half"); val ticket = out.optJSONObject("ticket") ?: JSONObject()
        if (half.hexToBytes()?.size != 32 || ticket.optString("tenant") != tenant || ticket.optString("kem_pub") != kemPub || ticket.optString("person").hexToBytes()?.size != 32)
            throw EnrollmentRefusal(status, null, "unexpected wire key response")
        val sealed = JSONObject(call("/wire-half", JSONObject().put("ticket", ticket)))
        return WireKeys(Notes.wireKeyFromHalves(half, Notes.openRaHalf(sealed, seed, tenant, ticket.getString("person"))))
    }

    /** The person's receive address; `enrollment` is a [ScopeAttestation] for [Notes.receiveScope] and keys.addressPubHex. */
    suspend fun requestReceiveAddress(gateBase: String, ledger: String, tenant: String, keys: WireKeys, enrollment: ScopeAttestation): JSONObject {
        val proof = Base64.getEncoder().encodeToString(keys.signAddressRequest(Notes.addressRequestMessage(tenant, keys.kemPubHex, keys.spendPointHex).toByteArray()))
        val sig = Base64.getEncoder().encodeToString(enrollment.signatureHex.hexToBytes() ?: throw EnrollmentRefusal(0, null, "invalid enrollment"))
        val (status, out) = postJson(http, gateBase.trimEnd('/') + "/notes/address", mapOf("ledger" to ledger, "tenant" to tenant,
            "kem_pub" to keys.kemPubHex, "spend_pub" to keys.addressPubHex, "spend_point" to keys.spendPointHex, "identity_hash" to enrollment.identityHash, "idv_attestation_sig" to sig, "proof" to proof))
        if (status !in 200..299) throw refusal(status, out, "Enclave HTTP $status")
        if (out.optString("spend_point") != keys.spendPointHex || out.optString("kem_pub") != keys.kemPubHex) throw EnrollmentRefusal(status, null, "unexpected address response")
        return out
    }

    private suspend fun call(path: String, body: JSONObject? = null): String = withContext(Dispatchers.IO) {
        val b = Request.Builder().url(base + prefix + path)
        if (path != "/wire-half") headers().forEach { (k, v) -> b.header(k, v) } // the RA half asks for no sign-in
        if (body != null) b.post(body.toString().toRequestBody(jsonType)) else b.get()
        http.newCall(b.build()).execute().use { r ->
            val text = r.body?.string().orEmpty()
            if (!r.isSuccessful) throw refusal(r.code, runCatching { JSONObject(text) }.getOrNull() ?: JSONObject(), "HTTP ${r.code}")
            text
        }
    }
    private fun id(s: String) = java.net.URLEncoder.encode(s, "UTF-8")
    private fun strings(a: JSONArray) = (0 until a.length()).map { a.getString(it) }

    suspend fun beacon(): Notes.Beacon = JSONObject(call("/beacon")).let { Notes.Beacon(it.getString("hash"), it.optString("height").toLong()) }
    suspend fun assets(): JSONArray = JSONArray(call("/assets"))
    /** The asset's records ({period, submissions, participants}). */
    suspend fun records(assetId: String): JSONObject = JSONObject(call("/records/${id(assetId)}")).let { out ->
        out.opt("records").let { if (it is String) JSONObject(it) else it as JSONObject }
    }
    /** The note tree's leaves. */
    suspend fun tree(assetId: String): List<String> = strings(JSONObject(call("/tree/${id(assetId)}")).getJSONArray("leaves"))
    /** Spent nullifiers. */
    suspend fun nullifiers(assetId: String): Set<String> = strings(JSONArray(call("/nullifiers/${id(assetId)}"))).toSet()
    /** The tenant's member registry leaves. */
    suspend fun registry(): List<String> = strings(JSONObject(call("/registry")).getJSONArray("leaves"))
    suspend fun issuances(assetId: String): JSONArray = JSONArray(call("/issuances/${id(assetId)}"))
    suspend fun submit(envelope: JSONObject): JSONObject =
        try { submitter.submit(envelope) } catch (e: TwoListRefusal) { throw refusal(e.status, e.body, "HTTP ${e.status}") }
    /** The person's unspent notes of an asset, with the tree they were found in (pass it to [Notes.buildPay]). */
    suspend fun mine(assetId: String, keys: WireKeys): Pair<List<Notes.Owned>, List<String>> {
        val tree = tree(assetId)
        return Notes.findMine(records(assetId), keys, tree, nullifiers(assetId)) to tree
    }
}
