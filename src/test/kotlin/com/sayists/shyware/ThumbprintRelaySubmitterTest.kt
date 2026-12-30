package com.sayists.shyware

import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.Json
import okhttp3.Interceptor
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Protocol
import okhttp3.Request
import okhttp3.Response
import okhttp3.ResponseBody.Companion.toResponseBody
import okio.Buffer
import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.MessageDigest

/** Thumbprint's relay through the one submitter: kinds cast/update, attested dispatches, the presence challenge off replies. */
class ThumbprintRelaySubmitterTest {
    private class Seen(val path: String, val bytes: ByteArray, val token: String?, val auth: String?)

    private fun relay(seen: MutableList<Seen>, dispatchRoute: Boolean) = OkHttpClient.Builder().addInterceptor(Interceptor { chain ->
        val req: Request = chain.request()
        val bytes = req.body?.let { b -> Buffer().also { b.writeTo(it) }.readByteArray() } ?: ByteArray(0)
        seen += Seen(req.url.encodedPath, bytes, req.header("X-Attest-Token"), req.header("Authorization"))
        val (code, text) = when (req.url.encodedPath) {
            "/dispatch" -> if (dispatchRoute) 200 to """{"status":200,"body":{"ballot_id":"b1","presence_challenge":"c-frame"}}""" else 404 to "{}"
            "/ballots" -> 200 to """{"ballot_id":"b2","presence_challenge":"c-plain"}"""
            "/ballots/update" -> 200 to """{"ok":true}"""
            else -> 404 to "{}"
        }
        Response.Builder().request(req).protocol(Protocol.HTTP_1_1).code(code).message("x")
            .body(text.toResponseBody("application/json".toMediaType())).build()
    }).build()

    private val tx = JSONObject().put("type", 2).put("signature", "AQ==").put("data", JSONObject().put("poll_id", "p1"))
    private fun digest(b: ByteArray) = MessageDigest.getInstance("SHA-256").digest(b).toHex()
    private val attest: suspend (ByteArray) -> String = { bytes -> "token-over-" + digest(bytes) }

    private fun submitter(seen: MutableList<Seen>, dispatch: Boolean, replies: MutableList<JSONObject>) = TwoListSubmitter(
        "https://vote.test", "cast", relay(seen, dispatch), headers = { mapOf("Authorization" to "Bearer t") }, dispatch = dispatch,
        paths = mapOf("cast" to "/ballots", "update" to "/ballots/update"), attestation = attest, onReply = { replies += it })

    @Test
    fun aCastIsOneAttestedDispatchOfTheSameBytesVoterClientSentBefore() = runTest {
        val seen = mutableListOf<Seen>(); val replies = mutableListOf<JSONObject>()
        val out = submitter(seen, true, replies).submit(tx, "cast")
        assertEquals("b1", out.getString("ballot_id"))
        val sent = seen.single()
        assertEquals("/dispatch", sent.path)
        // Byte-identical to VoterClient's old envelope: CoverTrafficAdapter.encode with the default kinds.
        assertArrayEquals(CoverTrafficAdapter.encode("cast", Json.parseToJsonElement(tx.toString())), sent.bytes)
        assertEquals(131072, sent.bytes.size)
        assertEquals("token-over-" + digest(sent.bytes), sent.token)
        assertEquals("Bearer t", sent.auth)
        assertTrue(replies.any { it.optString("presence_challenge") == "c-frame" })
    }

    @Test
    fun withoutCoverTrafficEachKindGoesPlainToItsPathAttestedOverTheBody() = runTest {
        val seen = mutableListOf<Seen>(); val replies = mutableListOf<JSONObject>()
        val s = submitter(seen, false, replies)
        assertEquals("b2", s.submit(tx, "cast").getString("ballot_id"))
        s.submit(tx, "update")
        assertEquals(listOf("/ballots", "/ballots/update"), seen.map { it.path })
        assertEquals("token-over-" + digest(tx.toString().toByteArray()), seen[0].token)
        assertTrue(replies.any { it.optString("presence_challenge") == "c-plain" })
    }

    @Test
    fun anUnknownKindIsRefusedBeforeAnythingIsSent() = runTest {
        val seen = mutableListOf<Seen>()
        assertTrue(runCatching { submitter(seen, true, mutableListOf()).submit(tx, "store") }.exceptionOrNull() is IllegalArgumentException)
        assertTrue(seen.isEmpty())
    }
}
