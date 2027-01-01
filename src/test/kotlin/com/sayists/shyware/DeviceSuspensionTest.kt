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
import org.junit.Assert.assertThrows
import org.junit.Test

class DeviceSuspensionTest {
    private val leaf = "ab".repeat(32)
    private val sent = mutableListOf<Pair<String, String>>()
    private var enclaveCode = 200

    private fun client(reply: (String) -> Pair<Int, String>) = OkHttpClient.Builder().addInterceptor(Interceptor { chain ->
        val req = chain.request()
        val body = Buffer().also { req.body!!.writeTo(it) }.readUtf8()
        sent += req.url.toString() to body
        val (code, text) = reply(req.url.toString())
        Response.Builder().request(req).protocol(Protocol.HTTP_1_1).code(code).message("x").body(text.toResponseBody("application/json".toMediaType())).build()
    }).build()

    private val tx = """{"type":17,"data":{"tenant":"oneway-wiki","commitments":["$leaf"]},"signature":"c2ln"}"""

    @Test
    fun asksTheEnclaveThenPostsItsTxUnchanged() = runTest {
        val enclave = client { (if (enclaveCode == 200) 200 else enclaveCode) to tx }
        val server = client { 200 to """{"ok":true,"height":"68"}""" }
        val r = DeviceSuspension.suspend("https://gate.test/", enclave, "https://oneway.wiki/api/members/suspend", server, "community", "oneway-wiki",
            keep = listOf("cd".repeat(32)), proof = mapOf("user_id" to "u", "voter_pub_key" to "77"))
        assertEquals(listOf(leaf), r.suspended)
        assertEquals("68", r.height)
        assertEquals("https://gate.test/membership/suspend", sent[0].first)
        val asked = JSONObject(sent[0].second)
        assertEquals("oneway-wiki", asked.getString("tenant")); assertEquals("u", asked.getString("user_id"))
        assertEquals("cd".repeat(32), asked.getJSONArray("keep").getString(0)); assertEquals(false, asked.has("suspend"))
        assertEquals("https://oneway.wiki/api/members/suspend", sent[1].first)
        assertEquals(tx, sent[1].second)
    }

    @Test
    fun refusesBadRequestsAndOthersLeaves() = runTest {
        assertThrows(IllegalArgumentException::class.java) { DeviceSuspension.request("community", "t", listOf(leaf), listOf(leaf), emptyMap()) }
        assertThrows(IllegalArgumentException::class.java) { DeviceSuspension.request("community", "t", emptyList(), null, emptyMap()) }
        assertThrows(IllegalArgumentException::class.java) { DeviceSuspension.request("community", "t", listOf("xyz"), null, emptyMap()) }
        val enclave = client { 404 to """{"error":"None of these registrations are yours","code":"not_owner"}""" }
        var thrown: Throwable? = null
        try { DeviceSuspension.suspend("https://gate.test", enclave, "https://x/suspend", enclave, "community", "t", suspend = listOf(leaf), proof = emptyMap()) } catch (e: Throwable) { thrown = e }
        assertEquals(DeviceSuspension.NotOwner::class, thrown!!::class)
        assertEquals(1, sent.size)
    }

    @Test fun reinstatementBytesAreTheGatesSortedOrderWhateverTheParserDid() {
        val leaf = "ab".repeat(32)
        val signed = "{\"commitments\":[\"$leaf\"],\"contract\":\"shyware-membership-reinstate-v1\",\"expected_root\":\"$leaf\"}"
        val shuffled = org.json.JSONObject().put("expected_root", leaf).put("contract", "shyware-membership-reinstate-v1").put("commitments", org.json.JSONArray(listOf(leaf)))
        org.junit.Assert.assertEquals(signed, DeviceSuspension.reinstatementBytes(shuffled))
        org.junit.Assert.assertThrows(IllegalArgumentException::class.java) { DeviceSuspension.reinstatementBytes(org.json.JSONObject(signed).put("person", "x")) }
        val body = DeviceSuspension.request("community", "oneway-wiki", listOf(leaf), null, emptyMap(), "reinstate")
        org.junit.Assert.assertTrue(body.has("reinstate") && !body.has("suspend"))
    }
}
