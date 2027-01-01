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
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

class TwoListSubmitterTest {
    private data class Sent(val path: String, val type: String?, val bytes: ByteArray, val posture: String?)

    /** A fake ledger route: /dispatch answers per `dispatch`, /submit echoes {ok}. */
    private fun server(sent: MutableList<Sent>, dispatch: (JSONObject) -> Pair<Int, String>) = OkHttpClient.Builder().addInterceptor(Interceptor { chain ->
        val req = chain.request()
        val bytes = req.body?.let { b -> Buffer().also { b.writeTo(it) }.readByteArray() } ?: ByteArray(0)
        sent += Sent(req.url.encodedPath, req.body?.contentType()?.toString(), bytes, req.header("X-Shyware-Posture"))
        val (code, text) = when {
            req.url.encodedPath.endsWith("/dispatch") -> dispatch(JSONObject(String(bytes, Charsets.UTF_8).trimEnd()))
            req.url.encodedPath.endsWith("/submit") -> 200 to """{"ok":true,"via":"submit"}"""
            req.url.encodedPath.endsWith("/presence") -> 200 to """{"location_assessed":true,"recovery_location_allowed":true,"presence_challenge":"ch1","restricted_regions":["IR"]}"""
            req.url.encodedPath.endsWith("/web-sessions/pending") -> 200 to """{"sessions":[{"session_id":"s1","created_at":1,"expires_at":301,"commitment":"ab12cd34ef"}]}"""
            req.url.encodedPath.endsWith("/web-sessions/approve") -> 200 to """{"state":"approved","approved_until":9999999999,"write_only":false,"allowed_actions":["submit","recover"]}"""
            req.url.encodedPath.endsWith("/web-sessions/deny") -> 200 to """{"state":"denied"}"""
            else -> 404 to "{}"
        }
        Response.Builder().request(req).protocol(Protocol.HTTP_1_1).code(code).message("x")
            .body(text.toResponseBody("application/json".toMediaType())).build()
    }).build()

    private val envelope = JSONObject().put("op", "submit").put("data", JSONObject().put("submission_nonce", "ab".repeat(32)))

    @Test
    fun aWriteIsOneFixedSizeDispatchOfItsCore() = runTest {
        val sent = mutableListOf<Sent>()
        var seen: JSONObject? = null
        val http = server(sent) { d -> seen = d; 200 to """{"status":200,"body":{"ok":true,"submission_id":"s1"}}""" }
        val out = TwoListSubmitter("https://x.example/api/ledger/chat/", "chat", http, writeOnly = { true }).submit(envelope)
        assertEquals("s1", out.getString("submission_id"))
        assertEquals(1, sent.size)
        assertEquals("/api/ledger/chat/dispatch", sent[0].path)
        assertEquals(131072, sent[0].bytes.size)
        assertTrue(sent[0].type!!.startsWith("application/octet-stream"))
        assertEquals("write_only", sent[0].posture)
        assertEquals("chat", seen!!.getString("kind"))
        assertEquals(1, seen!!.getInt("version"))
        assertEquals("submit", seen!!.getJSONObject("body").getString("op"))
    }

    @Test
    fun anApprovalIsTheExactBytesWithThisPhonesPresenceVerdict() = runTest {
        val sent = mutableListOf<Sent>()
        val s = TwoListSubmitter("https://x.example/api/ledger", "store", server(sent) { 404 to "{}" })
        val pending = s.pendingBrowsers()
        assertEquals(listOf("s1"), pending.map { it.sessionId })
        assertEquals("ab12 cd34", pending[0].commitmentLabel)
        var asked: List<String>? = null
        val approval = s.approveBrowser("s1", "42", pending[0].commitment) { regions -> asked = regions; DevicePresenceVerdict.of(false, "DE", regions) }
        assertEquals(listOf("IR"), asked)
        assertEquals(false, approval.writeOnly)
        assertEquals(listOf("submit", "recover"), approval.allowedActions)
        val last = sent.last()
        assertEquals("/api/ledger/web-sessions/approve", last.path)
        assertTrue(last.type!!.startsWith("application/octet-stream"))
        val body = JSONObject(String(last.bytes, Charsets.UTF_8))
        assertEquals("42", body.getString("code"))
        assertEquals("ab12cd34ef", body.getString("commitment"))
        assertEquals("ch1", body.getJSONObject("device_presence").getString("challenge"))
        s.denyBrowser("s1")
        assertEquals("/api/ledger/web-sessions/deny", sent.last().path)
    }

    @Test
    fun aRefusedFrameThrowsItsStatusAndCode() = runTest {
        val http = server(mutableListOf()) { 200 to """{"status":409,"body":{"error":"nonce used","code":"replay"}}""" }
        try {
            TwoListSubmitter("https://x.example/api/notes", "notes", http).submit(envelope)
            fail("expected a refusal")
        } catch (e: TwoListRefusal) {
            assertEquals(409, e.status)
            assertEquals("replay", e.code)
        }
    }

    @Test
    fun aServerWithoutDispatchGetsSubmitFromThenOn() = runTest {
        val sent = mutableListOf<Sent>()
        val http = server(sent) { 404 to "{}" }
        val s = TwoListSubmitter("https://x.example/cam", "cam", http)
        assertEquals("submit", s.submit(envelope).getString("via"))
        assertEquals("submit", s.submit(envelope).getString("via"))
        assertEquals(listOf("/cam/dispatch", "/cam/submit", "/cam/submit"), sent.map { it.path })
        assertNull(sent[1].posture)
    }

    @Test
    fun aReplyThatIsNotAFrameFallsBack() = runTest {
        val sent = mutableListOf<Sent>()
        val http = server(sent) { 200 to """{"ok":true}""" }
        assertEquals("submit", TwoListSubmitter("https://x.example/l", "voting", http).submit(envelope).getString("via"))
        assertEquals(listOf("/l/dispatch", "/l/submit"), sent.map { it.path })
    }

    @Test
    fun presenceAndCoreChecks() = runTest {
        val http = server(mutableListOf()) { 404 to "{}" }
        assertTrue(TwoListSubmitter("https://x.example/l", "store", http).presence().getBoolean("recovery_location_allowed"))
        try { TwoListSubmitter("https://x.example/l", "dummy", http); fail("dummy is not a core") } catch (_: IllegalArgumentException) {}
        try { CoverTrafficAdapter.encode("chat", kotlinx.serialization.json.Json.parseToJsonElement("{}")); fail("chat is not a Thumbprint kind") } catch (_: IllegalArgumentException) {}
    }
}
