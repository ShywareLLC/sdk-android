package com.sayists.shyware

import okhttp3.Headers
import okhttp3.Interceptor
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.Protocol
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.Response
import okhttp3.ResponseBody.Companion.toResponseBody
import okio.Buffer
import java.io.IOException

/**
 * Seals a deployment's own calls with Oblivious HTTP (RFC 9458), as the iOS
 * apps' ObliviousURLProtocol does: a TLS-terminating edge (Cloudflare) relays
 * ciphertext, and only the deployment's gateway opens it. Add it to the app's
 * OkHttpClient as an application interceptor.
 *
 * - [hosts]: the hosts whose calls are sealed (the server, the voting relay).
 * - [configs]: the gateway's pinned key configurations, most preferred first
 *   (X-Wing, post-quantum, then X25519); requests are sealed to the first this
 *   code supports.
 * - [gateway]: the gateway's URL, e.g. https://vote.example/ohttp.
 * - [unsealedPaths]: paths on those hosts served by someone else (edge
 *   Workers), sent as they are.
 *
 * Calls whose Authorization is an "Edge …" capability are sent as they are:
 * they go to an edge Worker and never carry the sign-in token. A gateway that
 * doesn't answer 200 is an error, never a plain retry.
 */
class ObliviousHttpInterceptor(
    private val hosts: Set<String>,
    configs: List<ByteArray>,
    private val gateway: String,
    private val unsealedPaths: List<String> = emptyList(),
) : Interceptor {
    private val config: ByteArray = ObliviousHttp.preferredConfig(configs) ?: throw ObliviousHttp.BadKeyConfig()
    private val gatewayPath = gateway.substringAfter("://").substringAfter('/', "").let { "/$it" }

    /** Whether `request` is sealed. */
    fun seals(request: Request): Boolean {
        val url = request.url
        if (!url.isHttps || url.host !in hosts || url.encodedPath == gatewayPath) return false
        if (request.header("Authorization")?.startsWith("Edge ") == true) return false
        return unsealedPaths.none { url.encodedPath.startsWith(it) }
    }

    override fun intercept(chain: Interceptor.Chain): Response {
        val request = chain.request()
        if (!seals(request)) return chain.proceed(request)
        val body = request.body?.let { Buffer().also(it::writeTo).readByteArray() } ?: ByteArray(0)
        val headers = request.headers.filter { (name, _) -> name.lowercase() !in DROPPED }.toMutableList()
        request.body?.contentType()?.let { type ->
            if (headers.none { it.first.equals("content-type", ignoreCase = true) }) headers += "content-type" to type.toString()
        }
        val url = request.url
        val target = url.encodedPath + (url.encodedQuery?.let { "?$it" } ?: "")
        val authority = if (url.port == 443) url.host else "${url.host}:${url.port}"
        val sealed = ObliviousHttp.seal(BinaryHttp.request(request.method, authority, target, headers, body), config)
        val outer = Request.Builder().url(gateway).post(sealed.body.toRequestBody(REQUEST_TYPE)).build()
        val relayed = chain.proceed(outer)
        val bytes = relayed.use { response ->
            if (response.code != 200) throw IOException("The Oblivious HTTP gateway refused the request (${response.code})")
            response.body?.bytes() ?: ByteArray(0)
        }
        val inner = BinaryHttp.response(sealed.open(bytes))
        val innerHeaders = Headers.Builder().apply {
            inner.headers.forEach { (name, value) -> if (name.lowercase() !in DROPPED) addUnsafeNonAscii(name, value) }
        }.build()
        return Response.Builder()
            .request(request)
            .protocol(Protocol.HTTP_1_1)
            .code(inner.status)
            .message("")
            .headers(innerHeaders)
            .body(inner.body.toResponseBody(innerHeaders["content-type"]?.let { runCatching { it.toMediaType() }.getOrNull() }))
            .build()
    }

    private companion object {
        val REQUEST_TYPE = "message/ohttp-req".toMediaType()
        // Transport headers, which belong to the outer request only.
        val DROPPED = setOf("host", "connection", "keep-alive", "transfer-encoding", "upgrade", "te", "trailer",
            "proxy-authorization", "proxy-connection", "content-length", "accept-encoding", "content-encoding")
    }
}
