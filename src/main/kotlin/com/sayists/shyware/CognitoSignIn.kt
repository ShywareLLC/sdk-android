package com.sayists.shyware

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import okhttp3.FormBody
import okhttp3.OkHttpClient
import okhttp3.Request
import org.json.JSONObject
import java.net.URLDecoder
import java.net.URLEncoder
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64

/** A consumer's Cognito pool: its hosted sign-in domain, public app client and the app's redirect. */
data class CognitoConfig(
    /** e.g. "sedahaqq.auth.us-east-2.amazoncognito.com" */
    val domain: String,
    val clientId: String,
    /** e.g. "sedahaqq://auth"; registered as a callback URL on the app client. */
    val redirectUri: String,
    val scopes: String = "openid email",
)

class SignInException(message: String) : Exception(message)

/**
 * Sign-in through a consumer's own Cognito hosted UI with PKCE: the person
 * signs in on Cognito's page (the app opens [authorizeUrl] in a Custom Tab),
 * never in the app. Tokens live in the app's secret store, which the panic
 * wipe erases; the consumer's server takes the access token as a Bearer token.
 *
 * Pure JVM: the app opens the page and hands the redirect back to [complete].
 */
class CognitoSignIn(
    private val config: CognitoConfig,
    private val store: SecretStore,
    private val http: OkHttpClient = OkHttpClient(),
    private val now: () -> Long = System::currentTimeMillis,
) {
    private val _isSignedIn = MutableStateFlow(store.get(ACCESS) != null)
    val isSignedIn: StateFlow<Boolean> = _isSignedIn
    /** Why the last sign-in redirect failed, for the screen to show; null once shown. */
    val lastError = MutableStateFlow<String?>(null)
    private val refreshing = Mutex()

    /** The hosted sign-in page for a new attempt; its redirect comes back to [complete]. */
    fun authorizeUrl(): String {
        val verifier = random(32)
        val state = random(16)
        store.put(VERIFIER, verifier)
        store.put(STATE, state)
        val challenge = Base64.getUrlEncoder().withoutPadding()
            .encodeToString(MessageDigest.getInstance("SHA-256").digest(verifier.toByteArray()))
        val query = listOf(
            "response_type" to "code",
            "client_id" to config.clientId,
            "redirect_uri" to config.redirectUri,
            "scope" to config.scopes,
            "state" to state,
            "code_challenge" to challenge,
            "code_challenge_method" to "S256",
        ).joinToString("&") { (k, v) -> "$k=${URLEncoder.encode(v, "UTF-8").replace("+", "%20")}" }
        return "https://${config.domain}/oauth2/authorize?$query"
    }

    /** Handles the redirect, e.g. "sedahaqq://auth?code=...&state=...". */
    suspend fun complete(redirect: String) {
        val params = queryOf(redirect)
        val expected = store.get(STATE)
        val verifier = store.get(VERIFIER)
        store.remove(STATE); store.remove(VERIFIER)
        params["error"]?.let { throw SignInException("Sign-in failed ($it).") }
        if (expected == null || params["state"] != expected || verifier == null) throw SignInException("Sign-in failed (state mismatch).")
        val code = params["code"] ?: throw SignInException("Sign-in failed (no code).")
        exchange(FormBody.Builder().add("grant_type", "authorization_code").add("client_id", config.clientId)
            .add("code", code).add("redirect_uri", config.redirectUri).add("code_verifier", verifier).build())
    }

    /** A current access token, refreshed if it is about to expire. */
    suspend fun accessToken(): String = refreshing.withLock {
        val access = store.get(ACCESS) ?: throw SignInException("Sign in first.")
        val expiresAt = store.get(EXPIRES)?.toLongOrNull() ?: 0
        if (expiresAt - now() > 60_000) return access
        val refresh = store.get(REFRESH) ?: run { signOut(); throw SignInException("Sign in again.") }
        try {
            exchange(FormBody.Builder().add("grant_type", "refresh_token").add("client_id", config.clientId).add("refresh_token", refresh).build())
        } catch (e: SignInException) {
            signOut(); throw SignInException("Sign in again.")
        }
        store.get(ACCESS)!!
    }

    /**
     * A current OIDC ID token (aud = this app client), refreshed with the access token. The
     * enclave takes it, never the access token, as proof of the account at device enrollment.
     */
    suspend fun idToken(): String {
        accessToken()
        return store.get(ID) ?: throw SignInException("Sign in again.")
    }

    /** The account's stable id (the token's `sub`), or null when signed out. */
    fun subject(): String? {
        val access = store.get(ACCESS) ?: return null
        val payload = access.split(".").getOrNull(1) ?: return null
        return runCatching { JSONObject(String(Base64.getUrlDecoder().decode(payload))).optString("sub").ifEmpty { null } }.getOrNull()
    }

    suspend fun authHeaders(): Map<String, String> = mapOf("Authorization" to "Bearer ${accessToken()}")

    fun signOut() {
        listOf(ACCESS, ID, REFRESH, EXPIRES, STATE, VERIFIER).forEach(store::remove)
        _isSignedIn.value = false
    }

    private suspend fun exchange(form: FormBody) = withContext(Dispatchers.IO) {
        val request = Request.Builder().url("https://${config.domain}/oauth2/token").post(form).build()
        val (status, body) = http.newCall(request).execute().use { it.code to it.body.string() }
        val json = runCatching { JSONObject(body) }.getOrNull() ?: JSONObject()
        if (status != 200) throw SignInException("Sign-in failed (${json.optString("error").ifEmpty { "HTTP $status" }}).")
        val access = json.optString("access_token").ifEmpty { throw SignInException("Sign-in failed (no token).") }
        store.put(ACCESS, access)
        json.optString("id_token").takeIf { it.isNotEmpty() }?.let { store.put(ID, it) }
        json.optString("refresh_token").takeIf { it.isNotEmpty() }?.let { store.put(REFRESH, it) }
        store.put(EXPIRES, (now() + json.optLong("expires_in", 3600) * 1000).toString())
        _isSignedIn.value = true
    }

    private fun random(bytes: Int): String =
        Base64.getUrlEncoder().withoutPadding().encodeToString(ByteArray(bytes).also { SecureRandom().nextBytes(it) })

    private fun queryOf(url: String): Map<String, String> =
        url.substringAfter('?', "").substringBefore('#').split("&").filter { it.contains('=') }.associate {
            val (k, v) = it.split("=", limit = 2)
            URLDecoder.decode(k, "UTF-8") to URLDecoder.decode(v, "UTF-8")
        }

    private companion object {
        // Big Glom's original key names, so an existing sign-in survives the move to the SDK.
        const val ACCESS = "cognito.access"
        const val ID = "cognito.id"
        const val REFRESH = "cognito.refresh"
        const val EXPIRES = "cognito.expires"
        const val STATE = "cognito.state"
        const val VERIFIER = "cognito.verifier"
    }
}
