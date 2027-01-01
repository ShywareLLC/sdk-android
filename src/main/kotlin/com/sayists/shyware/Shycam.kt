package com.sayists.shyware

import kotlinx.coroutines.Dispatchers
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

/**
 * Video integrity on the shycam core (core domain/state/shycam), byte-compatible
 * with the web SDK's clients/shycam and sdk-ios Shycam. A stream or upload is a
 * chain of records on the ledger, each one batch of segment hashes as a Merkle
 * root; the video stays with whoever hosts it, and anyone holding it can check
 * it against the ledger ([ShycamCrypto.verifyRecords], [ShycamCrypto.verifySegments]).
 *
 * A channel's source is fixed when the tenant opens it:
 *   creator  -- this device hashes its original segments. [CamClient.register]
 *               makes a fresh ML-DSA-65 stream key, enrolled for this one stream
 *               (an identity hash over a fresh stream nonce, so a creator's
 *               streams aren't linkable) and queued for the admission gate; the
 *               stream key then signs every record.
 *   provider -- a named service (a streaming provider such as Mux) hashes what it
 *               delivers and signs with the key named in the channel (server side:
 *               @shyware/sdk adapters/server/tenantCam).
 *
 * Records go straight to the chain (protocol shycam, tx 3). Keep the stream
 * key's seed while the stream runs; drop it when the stream ends.
 */
object ShycamCrypto {
    const val MAX_BATCH = 4096
    val KINDS = setOf("live", "upload")
    val SOURCES = setOf("creator", "provider")
    private val hex32 = Regex("^[0-9a-f]{64}$")
    val channelPattern = Regex("^[a-z0-9][a-z0-9._-]{0,63}$")
    private val tenantPattern = Regex("^[a-z0-9][a-z0-9_-]{0,62}$")

    private fun sha256(vararg parts: ByteArray): ByteArray =
        MessageDigest.getInstance("SHA-256").run { parts.forEach { update(it) }; digest() }

    /** SHA-256 of one segment's bytes (hex). */
    fun segmentHash(bytes: ByteArray): String = sha256(bytes).toHex()

    /** The Merkle root of a batch (core SegmentRoot): domain-separated leaves and nodes, split at the largest power of two below n. */
    fun segmentRoot(hashesHex: List<String>): String {
        require(hashesHex.isNotEmpty()) { "a batch has at least one segment" }
        require(hashesHex.all { hex32.matches(it) }) { "segment hashes are 32 bytes of lowercase hex" }
        val leaf = "shycam-leaf-v1\u0000".toByteArray(); val node = "shycam-node-v1\u0000".toByteArray()
        fun root(list: List<String>): ByteArray {
            if (list.size == 1) return sha256(leaf, list[0].hexToBytes()!!)
            var k = 1
            while (k * 2 < list.size) k *= 2
            return sha256(node, root(list.subList(0, k)), root(list.subList(k, list.size)))
        }
        return root(hashesHex).toHex()
    }

    /** A ledger record (core Record). */
    data class Record(
        val channelId: String, val streamId: String, val seq: Long, val prev: String = "", val root: String,
        val first: Long, val count: Int, val startMs: Long, val endMs: Long, val final: Boolean = false, val hash: String = "",
    ) {
        companion object {
            fun from(o: JSONObject) = Record(o.getString("channel_id"), o.getString("stream_id"), o.getLong("seq"), o.optString("prev"),
                o.getString("root"), o.optLong("first"), o.getInt("count"), o.optLong("start_ms"), o.optLong("end_ms"), o.optBoolean("final"), o.optString("hash"))
        }
    }

    /** A record's hash (the next record's prev), as core RecordHash: its JSON in the core's field order, recorded_at 0, hash "". */
    fun recordHash(r: Record): String {
        val json = buildString {
            append("""{"channel_id":"${r.channelId}","stream_id":"${r.streamId}","seq":${r.seq},""")
            if (r.prev.isNotEmpty()) append(""""prev":"${r.prev}",""")
            append(""""root":"${r.root}","first":${r.first},"count":${r.count},"start_ms":${r.startMs},"end_ms":${r.endMs},""")
            if (r.final) append(""""final":true,""")
            append(""""recorded_at":0,"hash":""}""")
        }
        return sha256("shycam-record-v1\u0000".toByteArray(), json.toByteArray()).toHex()
    }

    /** What the stream key (or provider) signs: bound to the chain and the tenant. dataJson must be compact (as [RecordSigner] makes it). */
    fun appendMessage(chainId: String, tenant: String, dataJson: String): ByteArray =
        "shycam-append-v1:$chainId:$tenant:${sha256(dataJson.toByteArray()).toHex()}".toByteArray()

    /** A stream's head on the ledger (/stream), to resume. */
    data class Head(val records: Long, val head: String, val segments: Long, val endMs: Long, val final: Boolean, val kind: String?) {
        companion object {
            fun from(o: JSONObject) = Head(o.optLong("records"), o.optString("head"), o.optLong("segments"), o.optLong("end_ms"),
                o.optBoolean("final"), o.optString("kind").ifEmpty { null })
        }
    }

    /**
     * One signed record: tx is {type: 3, signature, data}; hash is the record's.
     * dataJson is the exact data that was signed (org.json reorders keys, so
     * send [txJson], which carries it verbatim).
     */
    data class Signed(val tx: JSONObject, val hash: String, val dataJson: String) {
        val txJson: String get() = """{"type":3,"signature":"${tx.getString("signature")}","data":$dataJson}"""
    }

    /**
     * Builds and signs one stream's records, keeping its chain (seq, prev, first
     * segment). source "creator" puts the key in the first record, "provider"
     * names the stream's kind there.
     */
    class RecordSigner(
        private val chainId: String, private val tenant: String, private val channelId: String, private val streamId: String,
        private val key: VoterKey, private val source: String = "creator", private val kind: String = "live", head: Head? = null,
    ) {
        init {
            require(chainId.isNotEmpty() && tenantPattern.matches(tenant) && channelPattern.matches(channelId) && hex32.matches(streamId)) {
                "chainId, tenant, channelId and streamId are required"
            }
            require(source in SOURCES && kind in KINDS) { "a source and a kind are required" }
        }
        var seq = head?.records ?: 0L; private set
        var head = head?.head.orEmpty(); private set
        private var first = head?.segments ?: 0L
        private var lastEnd = head?.endMs ?: 0L
        private var ended = head?.final ?: false

        fun next(segmentHashes: List<String>, startMs: Long, endMs: Long, final: Boolean = false): Signed {
            check(!ended) { "the stream has ended" }
            require(segmentHashes.size in 1..MAX_BATCH) { "a record covers 1 to $MAX_BATCH segments" }
            require(endMs >= startMs && (seq == 0L || startMs >= lastEnd)) { "a record starts no earlier than the last ended, and ends no earlier than it starts" }
            require(kind != "upload" || final) { "an upload is one final record" }
            val root = segmentRoot(segmentHashes)
            val data = buildString {
                append("""{"channel_id":"$channelId","stream_id":"$streamId","seq":$seq,""")
                if (head.isNotEmpty()) append(""""prev":"$head",""")
                append(""""root":"$root","count":${segmentHashes.size},"start_ms":$startMs,"end_ms":$endMs""")
                if (final) append(""","final":true""")
                if (seq == 0L && source == "provider") append(""","kind":"$kind"""")
                if (seq == 0L && source == "creator") append(""","key":"${key.publicKeyHex}"""")
                append("}")
            }
            val signature = Base64.getEncoder().encodeToString(key.sign(appendMessage(chainId, tenant, data)))
            val hash = recordHash(Record(channelId, streamId, seq, head, root, first, segmentHashes.size, startMs, endMs, final))
            seq += 1; head = hash; first += segmentHashes.size; lastEnd = endMs; ended = final
            return Signed(JSONObject().put("type", 3).put("signature", signature).put("data", JSONObject(data)), hash, data)
        }
    }

    data class Verified(val ok: Boolean, val reason: String? = null, val records: Int = 0, val segments: Long = 0,
                        val endMs: Long? = null, val final: Boolean = false, val gaps: List<Pair<Long, Long>> = emptyList())

    /** Checks a stream's records (from seq 0, or after a trusted record): hashes, links, seq and first. Gaps are quiet spells over gapMs. */
    fun verifyRecords(records: List<Record>, gapMs: Long = 30_000, after: Record? = null): Verified {
        if (records.isEmpty()) return Verified(false, "no records")
        var prev = after?.hash.orEmpty()
        var seq = after?.let { it.seq + 1 } ?: records[0].seq
        var first = after?.let { it.first + it.count } ?: records[0].first
        var endMs: Long? = after?.endMs
        if (after == null && seq != 0L) return Verified(false, "records must start at seq 0 or follow a trusted record")
        val gaps = mutableListOf<Pair<Long, Long>>()
        for (r in records) {
            if (r.seq != seq || r.prev != prev || r.first != first) return Verified(false, "the chain breaks at seq ${r.seq}")
            if (recordHash(r) != r.hash) return Verified(false, "record ${r.seq}'s hash is not its own")
            endMs?.let { if (r.startMs - it > gapMs) gaps += it to r.startMs }
            prev = r.hash; seq += 1; first += r.count; endMs = r.endMs
        }
        return Verified(true, null, records.size, first, endMs, records.last().final, gaps)
    }

    /** Checks segment hashes starting at index `from` against every record they fully cover; mismatch is the first differing record's seq. */
    data class SegmentCheck(val ok: Boolean, val checked: Int, val mismatch: Long? = null)

    fun verifySegments(records: List<Record>, segmentHashes: List<String>, from: Long = 0): SegmentCheck {
        var checked = 0
        for (r in records) {
            val start = r.first - from; val end = start + r.count
            if (start < 0 || end > segmentHashes.size) continue
            if (segmentRoot(segmentHashes.subList(start.toInt(), end.toInt())) != r.root) return SegmentCheck(false, checked, r.seq)
            checked += 1
        }
        return SegmentCheck(checked > 0, checked)
    }

    /** The stream registration a creator's device queues for the gate (two-list op "submit", core cam). */
    fun registration(tenant: String, channelId: String, key: VoterKey, enrollment: ScopeAttestation, beacon: TenantBallot.Beacon,
                     kind: String, nonceHex: String = ByteArray(32).also { SecureRandom().nextBytes(it) }.toHex()): MessengerCrypto.Envelope {
        require(channelPattern.matches(channelId) && kind in KINDS) { "a channel id and a kind are required" }
        val payloadJson = """{"stream_key":"${sha256(key.publicKeyHex.hexToBytes()!!).toHex()}","kind":"$kind"}"""
        val beaconHash = beacon.hash.lowercase()
        val sig = key.sign(MessengerCrypto.deviceMessage("submit", nonceHex, "$tenant/cam/$channelId", payloadJson).toByteArray())
        val data = JSONObject()
            .put("scoping_id", channelId)
            .put("device_pub_key", key.publicKeyHex)
            .put("identity_hash", enrollment.identityHash)
            .put("idv_attestation_sig", enrollment.signatureHex)
            .put("submission_nonce", nonceHex)
            .put("beacon_block_hash", beaconHash)
            .put("beacon_block_height", beacon.height)
            .put("device_sig", Base64.getEncoder().encodeToString(sig))
            .put("payload_json", payloadJson)
        return MessengerCrypto.Envelope(JSONObject().put("op", "submit").put("data", data), TenantBallot.submissionId(beaconHash, nonceHex))
    }
}

class CamException(val status: Int, message: String) : Exception(message)

/**
 * A creator channel's device side, through the consumer's server (twoListRoutes
 * core "cam" at apiBase, e.g. https://pass.contact/api/cam). enroll(scope,
 * devicePubHex, streamNonce) returns the enclave's enrollment for one stream:
 * TenantEnrollment.attestScope(..., streamNonce = ...) on Didit tenants, where
 * streamNonce is the stream's own public id. keys: this account's cam keys
 * ([ScopeKeys] core "cam"), one per stream, scope "<channel>/<streamId>":
 * write-only by default, kept with the read cache, as every core's.
 * Ownership never needs the key: a fresh Didit scan or sign-in proves it
 * (POST /entry/owner).
 */
class CamClient(
    private val tenant: String,
    private val chainId: String,
    apiBase: String,
    private val enroll: suspend (scope: String, devicePubHex: String, streamNonce: String) -> ScopeAttestation,
    private val keys: ScopeKeys,
    private val http: OkHttpClient = OkHttpClient(),
    writeOnly: suspend () -> Boolean = { false },
    /** This phone as a registered device of the tenant: signs every write, registers before the first. */
    device: TenantDevice? = null,
) {
    private val root = apiBase.trimEnd('/')
    private val jsonType = "application/json".toMediaType()
    /** Stream registrations go out through the one submitter: a dispatch of kind "cam". */
    val submitter = TwoListSubmitter(root, "cam", http, writeOnly = writeOnly, device = device)

    /** A registered stream: nothing to keep but its id. */
    data class Registered(val streamId: String, val kind: String)
    private suspend fun call(path: String, body: String? = null): String = withContext(Dispatchers.IO) {
        val req = Request.Builder().url(root + path).apply { if (body != null) post(body.toRequestBody(jsonType)) }.build()
        http.newCall(req).execute().use { res ->
            val text = res.body?.string().orEmpty()
            val err = runCatching { JSONObject(text) }.getOrNull()
            if (!res.isSuccessful || err?.optBoolean("ok", true) == false) throw CamException(res.code, err?.optString("error")?.ifEmpty { null } ?: "HTTP ${res.code}")
            text
        }
    }

    private fun enc(s: String) = java.net.URLEncoder.encode(s, "UTF-8")

    suspend fun channel(channelId: String) = JSONObject(call("/channel/${enc(channelId)}"))
    suspend fun stream(channelId: String, streamId: String) = ShycamCrypto.Head.from(JSONObject(call("/stream/${enc(channelId)}/$streamId")))

    /** At most 500 records from seq `from`. */
    suspend fun records(channelId: String, streamId: String, from: Long = 0): List<ShycamCrypto.Record> {
        val text = call("/segments/${enc(channelId)}/$streamId/$from").trim()
        val arr = if (text.startsWith("[")) JSONArray(text) else JSONObject(text).optJSONArray("records") ?: JSONArray()
        return (0 until arr.length()).map { ShycamCrypto.Record.from(arr.getJSONObject(it)) }
    }

    /** Every stream registered in a channel (the public List 1 ids), for a new device to ask the enclave which are its own (TenantEnrollmentClient.entryOwner). */
    suspend fun streamIds(channelId: String): List<String> {
        val o = JSONObject(call("/records/${enc(channelId)}"))
        val records = o.optString("records").takeIf { it.startsWith("{") }?.let(::JSONObject) ?: o.optJSONObject("records") ?: JSONObject()
        val subs = records.optJSONArray("submissions") ?: JSONArray()
        return (0 until subs.length()).mapNotNull { subs.getJSONObject(it).optString("submission_id").ifEmpty { null } }
    }

    /** Registers a new stream in a creator channel: this device's cam key for it, enrolled for the stream's own id, queued for the gate. */
    suspend fun register(channelId: String, kind: String = "live"): Registered {
        require(ShycamCrypto.channelPattern.matches(channelId) && kind in ShycamCrypto.KINDS) { "a channel id and a kind are required" }
        val b = JSONObject(call("/beacon"))
        val beacon = TenantBallot.Beacon(b.getString("hash"), b.optLong("height"))
        val nonce = ByteArray(32).also { SecureRandom().nextBytes(it) }.toHex()
        val streamId = TenantBallot.submissionId(beacon.hash.lowercase(), nonce)
        val key = keys.keyFor("$channelId/$streamId")
        val enrollment = enroll("$tenant/cam/$channelId", key.publicKeyHex, streamId)
        val env = ShycamCrypto.registration(tenant, channelId, key, enrollment, beacon, kind, nonce)
        val out = try { submitter.submit(env.envelope) } catch (e: TwoListRefusal) {
            throw CamException(e.status, e.body.optString("error").ifEmpty { "HTTP ${e.status}" })
        }
        if (!out.optBoolean("ok", true)) throw CamException(422, out.optString("error").ifEmpty { "refused" })
        return Registered(env.submissionId, kind)
    }

    /** A record signer for a registered stream, with this device's key for it, resuming from the ledger's head if it has one. */
    suspend fun writer(channelId: String, streamId: String, kind: String = "live"): ShycamCrypto.RecordSigner {
        val head = runCatching { stream(channelId, streamId) }.getOrNull()
        val key = keys.existing("$channelId/$streamId") ?: throw IllegalStateException("this device holds no key for that stream")
        return ShycamCrypto.RecordSigner(chainId, tenant, channelId, streamId, key, "creator", head?.kind ?: kind, head)
    }

    /** Sends one signed record to the chain, its data byte for byte as signed. */
    suspend fun append(record: ShycamCrypto.Signed) { call("/append", record.txJson) }

    /**
     * Sends a record signed earlier (its [ShycamCrypto.Signed.txJson], kept in place of the key): an
     * upload's one final record can be signed at registration and appended whenever the gate has
     * published the stream, from a later app launch.
     */
    suspend fun append(txJson: String) { call("/append", txJson) }
}

