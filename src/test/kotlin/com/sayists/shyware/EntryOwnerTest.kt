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
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

class EntryOwnerTest {
    private var sent: JSONObject? = null
    private var url: String? = null
    private val id = "ab".repeat(32)
    private val http = OkHttpClient.Builder().addInterceptor(Interceptor { chain ->
        val req = chain.request()
        url = req.url.toString()
        sent = JSONObject(Buffer().also { req.body!!.writeTo(it) }.readUtf8())
        Response.Builder().request(req).protocol(Protocol.HTTP_1_1).code(200).message("ok")
            .body("""{"owned":[{"submission_id":"$id","statement":"{}","signature":"ee"}]}""".toResponseBody("application/json".toMediaType())).build()
    }).build()
    private val device = DiditDevice("mux-com:u1", "d1", "11".repeat(32), "22".repeat(32))

    @Test
    fun asksForTheBatchWithTheDeviceProofAndReadsTheOwned() = runTest {
        val pub = "cd".repeat(1952)
        val owned = TenantEnrollmentClient("https://gate.test", http).entryOwner(device, pub, "mux-com/cam/originals", "community", listOf(id, "01".repeat(32)))
        assertEquals(listOf(EntryOwnership(id, "{}", "ee")), owned)
        assertEquals("https://gate.test/entry/owner", url)
        assertEquals(2, sent!!.getJSONArray("submission_ids").length())
        assertEquals("mux-com/cam/originals", sent!!.getString("scope"))
        assertEquals(pub, sent!!.getString("voter_pub_key"))
        assertTrue(sent!!.getString("mac").isNotEmpty())
        assertEquals(id, owned.first().toJson().getString("submission_id"))
    }

    @Test
    fun signInOwnershipSendsOnlyTheIdToken() = runTest {
        val owned = TenantEnrollmentClient("https://gate.test", http).entryOwner("a.b.c", "mux-com/cam/originals", "community", listOf(id))
        assertEquals(listOf(id), owned.map { it.submissionId })
        assertEquals("a.b.c", sent!!.getString("id_token"))
        assertTrue(!sent!!.has("mac") && !sent!!.has("voter_pub_key"))
    }

    @Test
    fun refusesBadIdsBeforeAsking() = runTest {
        try {
            TenantEnrollmentClient("https://gate.test", http).entryOwner(device, "00", "s", "community", listOf("nothex"))
            fail("expected a refusal")
        } catch (_: EnrollmentRefusal) {}
    }
}
