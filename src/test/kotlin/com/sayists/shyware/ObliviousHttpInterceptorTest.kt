package com.sayists.shyware

import okhttp3.Interceptor
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Protocol
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.Response
import okhttp3.ResponseBody.Companion.toResponseBody
import okio.Buffer
import org.bouncycastle.crypto.hpke.HPKE
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.IOException
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/** The interceptor against a gateway written here to RFC 9458 (X-Wing, AES-256-GCM). */
class ObliviousHttpInterceptorTest {
    private val hpke = HPKE(HPKE.mode_base, HPKE.kem_X_WING, HPKE.kdf_HKDF_SHA256, HPKE.aead_AES_GCM256)
    private val keyPair = hpke.generatePrivateKey()
    private val config = byteArrayOf(0x02, 0x64, 0x7a) + hpke.serializePublicKey(keyPair.public) + byteArrayOf(0x00, 0x04, 0x00, 0x01, 0x00, 0x02)
    private val gatewayUrl = "https://vote.example/ohttp"

    private data class Inner(val method: String, val authority: String, val path: String, val headers: List<Pair<String, String>>, val body: String)

    private var seen: Inner? = null
    private var plainCalls = 0

    /** Opens the sealed request, records it, answers 201 with a JSON body. */
    private val gateway = Interceptor { chain ->
        val request = chain.request()
        if (request.url.toString() != gatewayUrl) { plainCalls++; return@Interceptor reply(request, 200, "plain".toByteArray(), "text/plain") }
        assertEquals("message/ohttp-req", request.body!!.contentType().toString())
        val sealed = Buffer().also(request.body!!::writeTo).readByteArray()
        val enc = sealed.copyOfRange(7, 1127)
        val context = hpke.setupBaseR(enc, keyPair, "message/bhttp request".toByteArray() + byteArrayOf(0) + sealed.copyOfRange(0, 7))
        val reader = BinaryHttp.Reader(context.open(ByteArray(0), sealed.copyOfRange(1127, sealed.size)))
        assertEquals(0, reader.varint())
        val method = String(reader.bytes()); reader.bytes()
        val authority = String(reader.bytes()); val path = String(reader.bytes())
        val fields = BinaryHttp.Reader(reader.bytes())
        val headers = mutableListOf<Pair<String, String>>()
        while (!fields.done) headers += String(fields.bytes()) to String(fields.bytes())
        seen = Inner(method, authority, path, headers, String(reader.bytes()))

        val inner = BinaryHttp.varint(1) + BinaryHttp.varint(201) +
            field(listOf("content-type" to "application/json", "x-answer" to "42")) + field("{\"ok\":true}".toByteArray()) + BinaryHttp.varint(0)
        val secret = context.export("message/bhttp response".toByteArray(), 32)
        val nonce = ByteArray(32).also(SecureRandom()::nextBytes)
        val (key, iv) = ObliviousHttp.responseKeys(secret, enc, nonce, 32)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, iv)) }
        reply(request, 200, nonce + cipher.doFinal(inner), "message/ohttp-res")
    }

    private fun field(data: ByteArray) = BinaryHttp.varint(data.size) + data
    private fun field(headers: List<Pair<String, String>>) =
        field(headers.fold(ByteArray(0)) { all, (n, v) -> all + field(n.toByteArray()) + field(v.toByteArray()) })

    private fun reply(request: Request, code: Int, body: ByteArray, type: String) = Response.Builder()
        .request(request).protocol(Protocol.HTTP_1_1).code(code).message("")
        .body(body.toResponseBody(type.toMediaType())).build()

    private val sealing = ObliviousHttpInterceptor(setOf("vote.example", "relay.example"), listOf(config), gatewayUrl, listOf("/api/edge/"))
    private val client = OkHttpClient.Builder().addInterceptor(sealing).addInterceptor(gateway).build()

    @Test fun aCallToTheServerIsSealedAndItsAnswerOpened() {
        val request = Request.Builder().url("https://vote.example/api/vote?poll=7")
            .header("Authorization", "Bearer token")
            .post("{\"choice\":1}".toRequestBody("application/json".toMediaType())).build()
        client.newCall(request).execute().use { response ->
            assertEquals(201, response.code)
            assertEquals("42", response.header("x-answer"))
            assertEquals("{\"ok\":true}", response.body!!.string())
        }
        val inner = seen!!
        assertEquals("POST", inner.method)
        assertEquals("vote.example", inner.authority)
        assertEquals("/api/vote?poll=7", inner.path)
        assertEquals("{\"choice\":1}", inner.body)
        assertTrue(inner.headers.contains("authorization" to "Bearer token"))
        assertTrue(inner.headers.any { it.first == "content-type" && it.second.startsWith("application/json") })
        assertEquals(0, plainCalls)
    }

    @Test fun edgeCallsOtherHostsAndTheGatewayItselfGoAsTheyAre() {
        fun plain(url: String, auth: String? = null): Boolean {
            val builder = Request.Builder().url(url)
            if (auth != null) builder.header("Authorization", auth)
            return !sealing.seals(builder.build())
        }
        assertTrue(plain("https://vote.example/api/edge/history"))
        assertTrue(plain("https://vote.example/api/me", "Edge abc"))
        assertTrue(plain("https://elsewhere.example/api/me"))
        assertTrue(plain("http://vote.example/api/me"))
        assertTrue(plain(gatewayUrl))
        assertFalse(plain("https://relay.example/v1/polls"))
        client.newCall(Request.Builder().url("https://elsewhere.example/").build()).execute().use { assertEquals("plain", it.body!!.string()) }
        assertNull(seen)
    }

    @Test fun aGatewayThatRefusesIsAnErrorNotAPlainRetry() {
        val refusing = OkHttpClient.Builder().addInterceptor(sealing)
            .addInterceptor { chain -> plainCalls++; reply(chain.request(), 502, ByteArray(0), "text/plain") }.build()
        assertThrows(IOException::class.java) { refusing.newCall(Request.Builder().url("https://vote.example/api/me").build()).execute() }
        assertEquals(1, plainCalls)
    }
}
