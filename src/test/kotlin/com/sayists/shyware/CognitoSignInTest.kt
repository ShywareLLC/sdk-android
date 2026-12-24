package com.sayists.shyware

import kotlinx.coroutines.test.runTest
import okhttp3.Interceptor
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Protocol
import okhttp3.Response
import okhttp3.ResponseBody.Companion.toResponseBody
import okio.Buffer
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.net.URLDecoder
import java.security.MessageDigest
import java.util.Base64

class CognitoSignInTest {
    private val config = CognitoConfig("seda.auth.example", "client-1", "sedahaqq://auth")
    private val forms = mutableListOf<Map<String, String>>()
    private var expiresIn = 3600

    /** A fake Cognito token endpoint: records each form, answers a token whose sub is "person-1". */
    private val http = OkHttpClient.Builder().addInterceptor(Interceptor { chain ->
        val buffer = Buffer().also { chain.request().body!!.writeTo(it) }
        forms += parse(buffer.readUtf8())
        val payload = Base64.getUrlEncoder().withoutPadding().encodeToString("""{"sub":"person-1"}""".toByteArray())
        val body = """{"access_token":"h.$payload.s${forms.size}","refresh_token":"r","expires_in":$expiresIn}"""
        Response.Builder().request(chain.request()).protocol(Protocol.HTTP_1_1).code(200).message("OK")
            .body(body.toResponseBody("application/json".toMediaType())).build()
    }).build()

    private fun parse(q: String) = q.split("&").filter { it.contains('=') }.associate {
        val (k, v) = it.split("=", limit = 2); URLDecoder.decode(k, "UTF-8") to URLDecoder.decode(v, "UTF-8")
    }

    @Test fun authorizeUrlCarriesPkceAndCompleteExchangesTheCode() = runTest {
        val store = MemorySecretStore()
        val signIn = CognitoSignIn(config, store, http)
        val url = signIn.authorizeUrl()
        assertTrue(url.startsWith("https://seda.auth.example/oauth2/authorize?"))
        val q = parse(url.substringAfter('?'))
        assertEquals("S256", q["code_challenge_method"])
        assertEquals("sedahaqq://auth", q["redirect_uri"])
        signIn.complete("sedahaqq://auth?code=abc&state=${q["state"]}")
        val form = forms.single()
        assertEquals("authorization_code", form["grant_type"])
        assertEquals("abc", form["code"])
        // The verifier sent is the one the challenge was made from.
        val challenge = Base64.getUrlEncoder().withoutPadding().encodeToString(MessageDigest.getInstance("SHA-256").digest(form["code_verifier"]!!.toByteArray()))
        assertEquals(q["code_challenge"], challenge)
        assertTrue(signIn.isSignedIn.value)
        assertEquals("person-1", signIn.subject())
    }

    @Test fun aRedirectWithTheWrongStateIsRefused() = runTest {
        val signIn = CognitoSignIn(config, MemorySecretStore(), http)
        signIn.authorizeUrl()
        try { signIn.complete("sedahaqq://auth?code=abc&state=forged"); fail() } catch (e: SignInException) {
            assertTrue(e.message!!.contains("state"))
        }
        assertTrue(forms.isEmpty())
        assertFalse(signIn.isSignedIn.value)
    }

    @Test fun anExpiringTokenIsRefreshedAndSignOutForgetsIt() = runTest {
        expiresIn = 30 // under the one-minute margin: the next use refreshes
        val store = MemorySecretStore()
        val signIn = CognitoSignIn(config, store, http)
        val q = parse(signIn.authorizeUrl().substringAfter('?'))
        signIn.complete("sedahaqq://auth?code=abc&state=${q["state"]}")
        val refreshed = signIn.accessToken()
        assertEquals("refresh_token", forms.last()["grant_type"])
        assertTrue(refreshed.endsWith(".s2"))
        signIn.signOut()
        assertFalse(signIn.isSignedIn.value)
        assertNull(signIn.subject())
    }
}
