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
 * Cores: "voting", "store", "chat", "cam", "notes".
 */
class TwoListSubmitter(
    ledgerBase: String,
    val core: String,
    private val http: OkHttpClient = OkHttpClient(),
    private val headers: suspend () -> Map<String, String> = { emptyMap() },
    private val writeOnly: suspend () -> Boolean = { false },
    dispatch: Boolean = true,
) {
    private val root = ledgerBase.trimEnd('/')
    private val jsonType = "application/json".toMediaType()
    private val octets = "application/octet-stream".toMediaType()
    @Volatile private var dispatchRoute = dispatch
    @Volatile private var cover: CoverTrafficAdapter? = null

    init { require(Regex("^[a-z][a-z0-9_-]{0,31}$").matches(core) && core != "dummy") { "Invalid core" } }

    private suspend fun headersFor(extra: Map<String, String>): Map<String, String> =
        extra + headers() + (if (writeOnly()) mapOf("X-Shyware-Posture" to "write_only") else emptyMap())

    private suspend fun call(path: String, body: JSONObject? = null): JSONObject {
        val h = headersFor(emptyMap())
        return withContext(Dispatchers.IO) {
            val b = Request.Builder().url(root + path)
            h.forEach { (k, v) -> b.header(k, v) }
            if (body != null) b.post(body.toString().toRequestBody(jsonType)) else b.get()
            http.newCall(b.build()).execute().use { r ->
                val text = r.body?.string().orEmpty()
                val out = runCatching { JSONObject(text) }.getOrNull() ?: JSONObject()
                if (!r.isSuccessful) throw TwoListRefusal(r.code, out)
                out
            }
        }
    }

    /** One dispatch on the wire: the frame {status, body}, or null when this server has no dispatch route. */
    private suspend fun sendDispatch(bytes: ByteArray): JSONObject? {
        val h = headersFor(mapOf("Content-Type" to "application/octet-stream"))
        return withContext(Dispatchers.IO) {
            val b = Request.Builder().url("$root/dispatch").post(bytes.toRequestBody(octets))
            h.forEach { (k, v) -> b.header(k, v) }
            http.newCall(b.build()).execute().use { r ->
                if (r.code in setOf(404, 405, 415)) return@use null
                val frame = runCatching { JSONObject(r.body?.string().orEmpty()) }.getOrNull()
                frame?.takeIf { it.opt("status") is Number }
            }
        }
    }

    private fun unwrap(frame: JSONObject?): JSONObject {
        val status = (frame?.opt("status") as? Number)?.toInt() ?: throw TwoListRefusal(502, JSONObject().put("error", "Not a dispatch reply"))
        val body = frame.optJSONObject("body") ?: JSONObject()
        if (status >= 300) throw TwoListRefusal(status, body)
        return body
    }

    private fun element(envelope: JSONObject) = Json.parseToJsonElement(envelope.toString())

    suspend fun submit(envelope: JSONObject): JSONObject {
        cover?.let { return unwrap(JSONObject(String(it.submit(core, element(envelope)), Charsets.UTF_8))) }
        if (dispatchRoute) {
            val frame = sendDispatch(CoverTrafficAdapter.encode(core, element(envelope), setOf(core)))
            if (frame != null) return unwrap(frame)
            dispatchRoute = false // an older server: plain submits from now on
        }
        return call("/submit", envelope)
    }

    suspend fun beacon(): JSONObject = call("/beacon")
    suspend fun presence(): JSONObject = call("/presence")

    /** Starts cover traffic in a foreground session scope: one dispatch per slot (a real write, or a dummy). */
    fun startCoverTraffic(scope: CoroutineScope, ratePerMinute: Double = 6.0) = synchronized(this) {
        if (cover != null) return@synchronized
        cover = CoverTrafficAdapter(ratePerMinute, scope, setOf(core)) { bytes ->
            val frame = sendDispatch(bytes) ?: throw TwoListRefusal(404, JSONObject().put("error", "This server has no dispatch route"))
            frame.toString().toByteArray(Charsets.UTF_8)
        }.also { it.start() }
    }

    fun stopCoverTraffic() = synchronized(this) { cover?.stop(); cover = null }
}
