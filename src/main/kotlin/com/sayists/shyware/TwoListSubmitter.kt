package com.sayists.shyware

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.Json
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONObject
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import java.util.concurrent.ConcurrentHashMap

/** A two-list ledger route's refusal: the HTTP (or dispatch frame) status and the route's {error, code, reason}. */
class TwoListRefusal(val status: Int, val body: JSONObject) :
    Exception(body.optString("error").ifEmpty { "HTTP $status" }) {
    val code: String? get() = body.optString("code").ifEmpty { null }
    val reason: String? get() = body.optString("reason").ifEmpty { null }
}

/**
 * The one submitter (web createTwoListClient): every core's write goes out
 * the same way, so a real write looks like cover traffic.
 *
 *   submit(envelope)  a fixed-size dispatch (128 KiB, octet-stream) of kind
 *                     `core` to "$ledgerBase/dispatch"; the reply frame
 *                     {status, body} is unwrapped. A server without the
 *                     route (404, 405, 415, or a reply that is not a frame)
 *                     gets "$ledgerBase/submit" from then on: an unprocessed
 *                     dispatch wrote nothing, and a nonce is accepted once.
 *                     With cover traffic running, the write takes the next slot.
 *   presence()        the ledger API's frame for this request's network.
 *   writeOnly         true sends X-Shyware-Posture: write_only. The RA still
 *                     keeps the linkage, so the entry is recoverable from a
 *                     safe country.
 *
 * Cores: "voting", "store", "chat", "cam", "notes". Thumbprint's relay sends
 * two kinds through the same submitter ("cast" to /ballots, "update" to
 * /ballots/update: [paths]), each dispatch request-attested over its exact
 * bytes ([attestation]; decoys carry a same-shaped placeholder), and reads
 * its presence challenge off every reply ([onReply]).
 */
class TwoListSubmitter(
    ledgerBase: String,
    val core: String,
    private val http: OkHttpClient = OkHttpClient(),
    private val headers: suspend () -> Map<String, String> = { emptyMap() },
    private val writeOnly: suspend () -> Boolean = { false },
    dispatch: Boolean = true,
    /** Every kind this submitter sends, with the path a plain submit takes. Default: [core] to /submit. */
    paths: Map<String, String> = emptyMap(),
    /** Request attestation (Play Integrity) over the exact bytes sent, as an X-Attest-Token value. */
    attestation: (suspend (ByteArray) -> String)? = null,
    /** Sees every reply body, framed or plain. */
    private val onReply: (JSONObject) -> Unit = {},
    /**
     * This phone as a registered device of the tenant ([TenantDevice]): its attestation
     * signs every write, and the phone registers before its first write.
     */
    private val device: TenantDevice? = null,
) {
    private val attestation: (suspend (ByteArray) -> String)? = attestation ?: device?.attestation
    @Volatile private var registered = false
    private val root = ledgerBase.trimEnd('/')
    private val jsonType = "application/json".toMediaType()
    private val octets = "application/octet-stream".toMediaType()
    private val paths: Map<String, String> = paths.ifEmpty { mapOf(core to "/submit") }
    private val kinds: Set<String> = this.paths.keys
    @Volatile private var dispatchRoute = dispatch
    @Volatile private var cover: CoverTrafficAdapter? = null
    // Tokens for real writes queued behind cover traffic, by the SHA-256 of their padded envelope.
    private val tokens = ConcurrentHashMap<String, String>()

    init {
        require((kinds + core).all { Regex("^[a-z][a-z0-9_-]{0,31}$").matches(it) && it != "dummy" }) { "Invalid core" }
        require(core in kinds) { "The core must be one of the kinds" }
    }

    private suspend fun headersFor(extra: Map<String, String>): Map<String, String> =
        extra + headers() + (if (writeOnly()) mapOf("X-Shyware-Posture" to "write_only") else emptyMap())

    private fun attestHeaders(token: String?): Map<String, String> =
        if (token == null) emptyMap() else mapOf("X-Attest-Platform" to RequestAttestation.PLATFORM, "X-Attest-Token" to token)

    private suspend fun call(path: String, body: JSONObject? = null): JSONObject {
        val bytes = body?.toString()?.toByteArray(Charsets.UTF_8)
        val h = headersFor(attestHeaders(bytes?.let { b -> attestation?.invoke(b) }))
        return withContext(Dispatchers.IO) {
            val b = Request.Builder().url(root + path)
            h.forEach { (k, v) -> b.header(k, v) }
            if (bytes != null) b.post(bytes.toRequestBody(jsonType)) else b.get()
            http.newCall(b.build()).execute().use { r ->
                val text = r.body?.string().orEmpty()
                val out = runCatching { JSONObject(text) }.getOrNull() ?: JSONObject()
                onReply(out)
                if (!r.isSuccessful) throw TwoListRefusal(r.code, out)
                out
            }
        }
    }

    /** One dispatch on the wire: the frame {status, body}, or null when this server has no dispatch route. */
    private suspend fun sendDispatch(bytes: ByteArray, token: String?): JSONObject? {
        val h = headersFor(mapOf("Content-Type" to "application/octet-stream") + attestHeaders(token))
        return withContext(Dispatchers.IO) {
            val b = Request.Builder().url("$root/dispatch").post(bytes.toRequestBody(octets))
            h.forEach { (k, v) -> b.header(k, v) }
            http.newCall(b.build()).execute().use { r ->
                if (r.code in setOf(404, 405, 415)) return@use null
                val frame = runCatching { JSONObject(r.body?.string().orEmpty()) }.getOrNull()
                frame?.takeIf { it.opt("status") is Number }?.also(onReply)
            }
        }
    }

    private fun unwrap(frame: JSONObject?): JSONObject {
        val status = (frame?.opt("status") as? Number)?.toInt() ?: throw TwoListRefusal(502, JSONObject().put("error", "Not a dispatch reply"))
        val body = frame.optJSONObject("body") ?: JSONObject()
        onReply(body)
        if (status >= 300) throw TwoListRefusal(status, body)
        return body
    }

    private fun element(envelope: JSONObject) = Json.parseToJsonElement(envelope.toString())

    /** A decoy's token: the same shape as a real one, bound to nothing (the relay drops decoys unchecked). */
    private fun placeholder(digest: String): String {
        val filler = ByteArray(PLACEHOLDER_TOKEN_BYTES).also { SecureRandom().nextBytes(it) }
        return RequestAttestation.headerValue(Base64.getUrlEncoder().withoutPadding().encodeToString(filler), digest)
    }

    suspend fun submit(envelope: JSONObject, kind: String = core): JSONObject {
        val path = paths[kind] ?: throw IllegalArgumentException("Invalid dispatch kind")
        // A write counts only from a registered device: register once, before the first.
        if (device != null && !registered) { device.register(); registered = true }
        cover?.let { c ->
            val bytes = CoverTrafficAdapter.encode(kind, element(envelope), kinds)
            val digest = sha256(bytes)
            attestation?.let { tokens[digest] = it(bytes) }
            return try { unwrap(JSONObject(String(c.submit(kind, element(envelope)), Charsets.UTF_8))) } finally { tokens.remove(digest) }
        }
        if (dispatchRoute) {
            val bytes = CoverTrafficAdapter.encode(kind, element(envelope), kinds)
            val frame = sendDispatch(bytes, attestation?.invoke(bytes))
            if (frame != null) return unwrap(frame)
            dispatchRoute = false // an older server: plain submits from now on
        }
        return call(path, envelope)
    }

    suspend fun beacon(): JSONObject = call("/beacon")
    suspend fun presence(): JSONObject = call("/presence")

    /** Starts cover traffic in a foreground session scope: one dispatch per slot (a real write, or a dummy). */
    fun startCoverTraffic(scope: CoroutineScope, ratePerMinute: Double = 6.0) = synchronized(this) {
        if (cover != null) return@synchronized
        cover = CoverTrafficAdapter(ratePerMinute, scope, kinds) { bytes ->
            val digest = sha256(bytes)
            val token = tokens.remove(digest) ?: attestation?.let { placeholder(digest) }
            val frame = sendDispatch(bytes, token) ?: throw TwoListRefusal(404, JSONObject().put("error", "This server has no dispatch route"))
            frame.toString().toByteArray(Charsets.UTF_8)
        }.also { it.start() }
    }

    fun stopCoverTraffic() = synchronized(this) { cover?.stop(); cover = null }

    // MARK: - Approving a browser (core api/guard/websession.go, every tenant)

    /**
     * Browsers signed in to this account that wait for this app's approval (their
     * codes are shown only in the browser). A tenant whose manifest names its app
     * takes a browser's write only under such an approval.
     */
    suspend fun pendingBrowsers(): List<PendingBrowser> {
        val list = call("/web-sessions/pending", JSONObject()).optJSONArray("sessions") ?: org.json.JSONArray()
        return List(list.length()) { i ->
            list.getJSONObject(i).run {
                PendingBrowser(getString("session_id"), getLong("created_at"), getLong("expires_at"), optString("browser_key_xwing").takeIf { it.isNotEmpty() },
                    optString("commitment").takeIf { it.isNotEmpty() })
            }
        }
    }

    /**
     * Approves a waiting browser with the code it shows. The request carries this
     * phone's request attestation over its exact bytes and its presence verdict
     * ([assess], e.g. `{ DevicePresence.assess(context, it) }`) against the ledger's
     * challenge, whatever it says: the relay decides what the approval grants
     * (outside the restricted regions the browser may read back what it writes;
     * inside one, tunnelling or unplaced, it may only write). Throws
     * [IllegalStateException] (nothing sent) when the ledger issued no challenge.
     * [commitment]: the pending browser's leaf when it registers as a device
     * ([PendingBrowser.commitment]); the ledger approves that leaf only.
     */
    suspend fun approveBrowser(sessionId: String, code: String, commitment: String? = null, assess: suspend (List<String>) -> DevicePresenceVerdict): BrowserApproval {
        val frame = presence()
        val challenge = frame.optString("presence_challenge").ifEmpty { throw IllegalStateException("This network wasn't assessed; try again on another network.") }
        val regionsJson = frame.optJSONArray("restricted_regions") ?: org.json.JSONArray()
        val regions = List(regionsJson.length()) { regionsJson.getString(it) }
        val body = JSONObject().put("session_id", sessionId).put("code", code).put("device_presence", JSONObject(assess(regions).body(challenge)))
        if (commitment != null) body.put("commitment", commitment)
        val bytes = body.toString().toByteArray(Charsets.UTF_8)
        // The exact bytes the attestation signs: octet-stream, forwarded untouched by the consumer's server.
        val h = headersFor(mapOf("Content-Type" to "application/octet-stream") + attestHeaders(attestation?.invoke(bytes)))
        val out = withContext(Dispatchers.IO) {
            val b = Request.Builder().url("$root/web-sessions/approve").post(bytes.toRequestBody(octets))
            h.forEach { (k, v) -> b.header(k, v) }
            http.newCall(b.build()).execute().use { r ->
                val o = runCatching { JSONObject(r.body?.string().orEmpty()) }.getOrNull() ?: JSONObject()
                if (!r.isSuccessful) throw TwoListRefusal(r.code, o)
                o
            }
        }
        val actions = out.optJSONArray("allowed_actions") ?: org.json.JSONArray()
        return BrowserApproval(out.optBoolean("write_only", true), out.optLong("approved_until"), List(actions.length()) { actions.getString(it) }, false)
    }

    /** Refuses a waiting browser. */
    suspend fun denyBrowser(sessionId: String) {
        call("/web-sessions/deny", JSONObject().put("session_id", sessionId))
    }

    companion object {
        /** Typical standard Play Integrity token size, for decoy placeholders. */
        const val PLACEHOLDER_TOKEN_BYTES = 1100
        private fun sha256(bytes: ByteArray) = MessageDigest.getInstance("SHA-256").digest(bytes).toHex()
    }
}
