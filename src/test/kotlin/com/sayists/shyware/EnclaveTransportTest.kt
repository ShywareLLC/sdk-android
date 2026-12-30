package com.sayists.shyware

import kotlinx.coroutines.test.runTest
import okhttp3.Interceptor
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Protocol
import okhttp3.Request
import okhttp3.Response
import okhttp3.ResponseBody.Companion.toResponseBody
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class EnclaveTransportTest {
    private val seen = mutableListOf<Request>()
    // Records what leaves the phone and answers like a gateway that refuses (the test only looks at the outer request).
    private val http = OkHttpClient.Builder().addInterceptor(Interceptor { chain ->
        seen += chain.request()
        Response.Builder().request(chain.request()).protocol(Protocol.HTTP_1_1).code(503).message("")
            .body("".toResponseBody("text/plain".toMediaType())).build()
    }).build()

    @Test
    fun sharedEnclaveCallsLeaveSealedWithNoPinsGiven() = runTest {
        val client = TenantEnrollmentClient("https://attest.thumbprint.us:8443", http)
        runCatching { client.enrollWithAccount("a.b.c", "cd".repeat(1952), "keybox/store/vault-1", "community") }
        val outer = seen.single()
        assertEquals("https://attest.thumbprint.us:8443/ohttp", outer.url.toString())
        assertEquals("message/ohttp-req", outer.body!!.contentType().toString())
        // The ID token and scope are inside the ciphertext, not in the outer request.
        assertNull(outer.header("Authorization"))
        assertTrue(outer.url.encodedPath == "/ohttp")
    }

    @Test
    fun pinsAreTheCallersThenTheSharedEnclavesThenNone() {
        assertEquals(listOf("01"), EnclaveTransport.pins("https://gate.example", listOf("01")))
        assertEquals(EnclaveTransport.SHARED_OHTTP_KEY_CONFIGS_HEX, EnclaveTransport.pins("https://attest.thumbprint.us:8443"))
        assertEquals(EnclaveTransport.SHARED_OHTTP_KEY_CONFIGS_HEX, EnclaveTransport.pins("https://attest.thumbprint.us:8443", emptyList()))
        assertNull(EnclaveTransport.pins("https://gate.test"))
    }

    @Test
    fun anUnusablePinFailsTheCallNotTheConstructor() = runTest {
        val client = TenantEnrollmentClient("https://gate.example", http, listOf("zz"))
        assertTrue(runCatching { client.enrollWithAccount("a.b.c", "cd", "s", "community") }.exceptionOrNull() is ObliviousHttp.BadKeyConfig)
        assertTrue(seen.isEmpty())
    }

    /** SHYWARE_LIVE=1: the shared enclave opens a sealed tenant call and answers inside the ciphertext. */
    @Test
    fun liveSharedEnclaveAnswersSealed() = runTest {
        org.junit.Assume.assumeTrue(System.getenv("SHYWARE_LIVE") == "1")
        val outer = mutableListOf<String>()
        val live = OkHttpClient.Builder().addInterceptor(Interceptor { chain -> outer += chain.request().url.encodedPath; chain.proceed(chain.request()) }).build()
        val refusal = runCatching {
            TenantEnrollmentClient("https://attest.thumbprint.us:8443", live).enrollWithAccount("not.a.token", "cd".repeat(1952), "keybox/store/vault-1", "community")
        }.exceptionOrNull() as? EnrollmentRefusal
        println("live sealed refusal: status=${refusal?.status} code=${refusal?.code} outer=$outer")
        assertEquals(listOf("/ohttp"), outer)
        assertTrue(refusal != null && refusal.status in 400..499)
    }
}
