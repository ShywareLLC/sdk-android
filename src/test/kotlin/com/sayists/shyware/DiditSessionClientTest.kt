package com.sayists.shyware

import kotlinx.coroutines.test.runTest
import okhttp3.Interceptor
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Protocol
import okhttp3.Response
import okhttp3.ResponseBody.Companion.toResponseBody
import okio.Buffer
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.fail
import org.junit.Test

class DiditSessionClientTest {
    private var sent: JSONObject? = null
    private var auth: String? = null
    private var reply = 200 to """{"sessionId":"s1","userId":"oneway:u1","url":"https://verify.didit.me/s1"}"""

    private val http = OkHttpClient.Builder().addInterceptor(Interceptor { chain ->
        val req = chain.request()
        assertEquals("https://oneway.wiki/api/identity/didit-session", req.url.toString())
        sent = JSONObject(Buffer().also { req.body!!.writeTo(it) }.readUtf8())
        auth = req.header("Authorization")
        Response.Builder().request(req).protocol(Protocol.HTTP_1_1).code(reply.first).message("x")
            .body(reply.second.toResponseBody("application/json".toMediaType())).build()
    }).build()

    @Test
    fun startsTheSessionBoundToTheCommitment() = runTest {
        val s = DiditSessionClient("https://oneway.wiki/", http) { mapOf("Authorization" to "Bearer t") }.start("ab".repeat(32))
        assertEquals(DiditSession("s1", "oneway:u1", "https://verify.didit.me/s1"), s)
        assertEquals("ab".repeat(32), sent!!.getString("deviceCommitment"))
        assertEquals("android", sent!!.getString("platform"))
        assertEquals("Bearer t", auth)
    }

    @Test
    fun aRefusalCarriesTheServersError() = runTest {
        reply = 401 to """{"error":"Authorization required"}"""
        try {
            DiditSessionClient("https://oneway.wiki", http).start("00")
            fail("expected a refusal")
        } catch (e: EnrollmentRefusal) {
            assertEquals(401, e.status)
            assertEquals("Authorization required", e.message)
        }
    }
}
