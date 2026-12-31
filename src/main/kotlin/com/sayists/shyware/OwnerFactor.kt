package com.sayists.shyware

import android.app.Activity
import android.app.Application
import android.content.Context
import android.os.Bundle
import androidx.credentials.CreateCredentialResponse
import androidx.credentials.CreatePublicKeyCredentialRequest
import androidx.credentials.CreatePublicKeyCredentialResponse
import androidx.credentials.CredentialManager
import androidx.credentials.GetCredentialRequest
import androidx.credentials.GetPublicKeyCredentialOption
import androidx.credentials.PublicKeyCredential
import androidx.credentials.exceptions.CreateCredentialCancellationException
import androidx.credentials.exceptions.GetCredentialCancellationException
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.generators.HKDFBytesGenerator
import org.bouncycastle.crypto.params.HKDFParameters
import org.json.JSONArray
import org.json.JSONObject
import java.lang.ref.WeakReference
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * The passkey factor of an account's owner key (web clients/ownerFactor, iOS OwnerFactor.swift).
 *
 * The split key ([SplitKey]) is the enclave's half and the RA's half, so an enclave and an RA that
 * collude hold it. The owner factor adds a third part no operator component has: a random 32 bytes F
 * made on the account's first device, kept by the RA only as wraps, one per passkey, each sealed under
 * that passkey's PRF output (WebAuthn's prf extension). Synced passkeys (Google Password Manager,
 * iCloud Keychain) give the same PRF output on every device and in the browser for the same relying
 * party, so a vault sealed on the web opens on the phone and back.
 *
 *   prf       = PRF(passkey, salt = SHA-256("shyware-owner-factor-v1"))
 *   wrap key  = HKDF-SHA256(prf, info "shyware-owner-factor-wrap-v1\0" tenant "\0" person "\0" cred)
 *   wrap      = base64(iv(12) || AES-256-GCM(F))
 *   owner key = sha256("shyware-owner-key-v1\0" || split key || F)
 *
 * The app's signing certificate must be listed in https://<rpId>/.well-known/assetlinks.json
 * (delegate_permission/common.get_login_creds) so its passkeys are the website's.
 */
object OwnerFactor {
    private const val OWNER_KEY_LABEL = "shyware-owner-key-v1\u0000"

    /** The PRF salt every owner-factor passkey is asked with. */
    val salt: ByteArray get() = MessageDigest.getInstance("SHA-256").digest("shyware-owner-factor-v1".toByteArray())

    /** One wrap the RA keeps: the passkey's credential id (base64url) and F sealed under its PRF. */
    data class Wrap(val cred: String, val wrap: String)
    data class Context(val tenant: String, val person: String, val cred: String)

    /** sha256("shyware-owner-key-v1\0" || split key || F). */
    fun ownerKey(splitKey: ByteArray, factor: ByteArray): ByteArray {
        require(splitKey.size == 32 && factor.size == 32) { "the split key and the factor are 32 bytes" }
        return MessageDigest.getInstance("SHA-256").digest(OWNER_KEY_LABEL.toByteArray() + splitKey + factor)
    }

    private fun wrapKey(prf: ByteArray, c: Context): ByteArray {
        require(prf.size >= 32) { "the passkey secret is 32 bytes" }
        val g = HKDFBytesGenerator(SHA256Digest())
        g.init(HKDFParameters(prf, ByteArray(0), "shyware-owner-factor-wrap-v1\u0000${c.tenant}\u0000${c.person}\u0000${c.cred}".toByteArray()))
        return ByteArray(32).also { g.generateBytes(it, 0, 32) }
    }
    private fun aad(c: Context) = "shyware-owner-factor-v1\u0000${c.tenant}\u0000${c.person}\u0000${c.cred}".toByteArray()

    /** F sealed under one passkey's PRF output. */
    fun wrap(prf: ByteArray, c: Context, factor: ByteArray): String {
        require(factor.size == 32) { "the factor is 32 bytes" }
        val iv = ByteArray(12).also { SecureRandom().nextBytes(it) }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(wrapKey(prf, c), "AES"), GCMParameterSpec(128, iv))
        cipher.updateAAD(aad(c))
        return Base64.getEncoder().encodeToString(iv + cipher.doFinal(factor))
    }

    /** F from a wrap, or [OwnerFactorException] "factor_unopenable". */
    fun unwrap(prf: ByteArray, c: Context, wrap: String): ByteArray = runCatching {
        val b = Base64.getDecoder().decode(wrap)
        require(b.size == 12 + 32 + 16)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(wrapKey(prf, c), "AES"), GCMParameterSpec(128, b, 0, 12))
        cipher.updateAAD(aad(c))
        cipher.doFinal(b, 12, b.size - 12)
    }.getOrElse { throw OwnerFactorException("factor_unopenable", "This passkey doesn't open this account's key") }

    /** The wraps in an RA's /wire-half answer. */
    internal fun wrapsIn(out: JSONObject): List<Wrap> {
        val a = out.optJSONArray("factor_wraps") ?: return emptyList()
        return (0 until a.length()).mapNotNull { i -> a.optJSONObject(i)?.let { w -> Wrap(w.optString("cred"), w.optString("wrap")).takeIf { it.cred.isNotEmpty() && it.wrap.isNotEmpty() } } }
    }

    internal fun b64url(b: ByteArray): String = Base64.getUrlEncoder().withoutPadding().encodeToString(b)
}

class OwnerFactorException(val code: String, message: String) : Exception(message)

/** What the owner factor needs from a passkey provider (the platform's, or a software one in tests). */
interface PasskeyPrf {
    /** Signs in with one of [allow] (base64url credential ids): the credential used and its PRF output for [salt]. */
    suspend fun assert(allow: List<String>, salt: ByteArray): Pair<String, ByteArray>
    /** Makes a new passkey: its id and, where the platform answers at creation, its PRF output. */
    suspend fun register(salt: ByteArray): Pair<String, ByteArray?>
}

/** The passkey factor source (web passkeyFactor). One passkey prompt per unlock; F stays in memory until forget(). */
class PasskeyFactor(private val passkeys: PasskeyPrf) {
    private class Unlocked(val factor: ByteArray, val tenant: String, val person: String, var add: (suspend (OwnerFactor.Wrap) -> Unit)?)
    private var unlocked: Unlocked? = null
    private val lock = Mutex()

    /**
     * F for (tenant, person): opens one of [wraps] with a passkey, or, when the person has none, makes F
     * and stores its first wrap through [add].
     */
    suspend fun unlock(tenant: String, person: String, wraps: List<OwnerFactor.Wrap>, add: (suspend (OwnerFactor.Wrap) -> Unit)?): ByteArray = lock.withLock {
        unlocked?.takeIf { it.tenant == tenant && it.person == person }?.let { u ->
            if (add != null) u.add = add // a fresh ticket's, for addPasskey()
            return@withLock u.factor
        }
        val factor: ByteArray
        if (wraps.isNotEmpty()) {
            val (cred, prf) = passkeys.assert(wraps.map { it.cred }, OwnerFactor.salt)
            val w = wraps.firstOrNull { it.cred == cred } ?: throw OwnerFactorException("factor_unopenable", "This passkey doesn't open this account's key")
            factor = OwnerFactor.unwrap(prf, OwnerFactor.Context(tenant, person, cred), w.wrap)
        } else {
            add ?: throw OwnerFactorException("no_add", "unlock: add is required to set up the first passkey")
            val (cred, prf) = newPasskey()
            factor = ByteArray(32).also { SecureRandom().nextBytes(it) }
            add(OwnerFactor.Wrap(cred, OwnerFactor.wrap(prf, OwnerFactor.Context(tenant, person, cred), factor)))
        }
        unlocked = Unlocked(factor, tenant, person, add)
        factor
    }

    /** Another passkey (another ecosystem's) for the unlocked F; its credential id. */
    suspend fun addPasskey(): String = lock.withLock {
        val u = unlocked ?: throw OwnerFactorException("locked", "Unlock with a passkey you already use first")
        val add = u.add ?: throw OwnerFactorException("no_add", "This key source can't add passkeys")
        val (cred, prf) = newPasskey()
        add(OwnerFactor.Wrap(cred, OwnerFactor.wrap(prf, OwnerFactor.Context(u.tenant, u.person, cred), u.factor)))
        cred
    }

    suspend fun forget() = lock.withLock { unlocked = null }

    private suspend fun newPasskey(): Pair<String, ByteArray> {
        val (cred, prf) = passkeys.register(OwnerFactor.salt)
        // Some platforms answer the PRF only on a sign-in with the new passkey.
        return if (prf != null) cred to prf else passkeys.assert(listOf(cred), OwnerFactor.salt)
    }

    companion object {
        /** The platform's passkeys (Credential Manager) for [rpId]; [activity] gives the current activity for the prompt. */
        fun platform(rpId: String, rpName: String = rpId, activity: () -> Activity) = PasskeyFactor(PlatformPasskeys(rpId, rpName, activity))

        /** The platform's passkeys for [rpId], prompting over whichever of the app's activities is in front. */
        fun platform(rpId: String, rpName: String, context: Context): PasskeyFactor {
            FrontActivity.install(context)
            return platform(rpId, rpName) { FrontActivity.current() }
        }
    }
}

/** The platform's passkeys through Credential Manager, with the WebAuthn prf extension. */
class PlatformPasskeys(private val rpId: String, private val rpName: String = rpId, private val activity: () -> Activity) : PasskeyPrf {
    private val random = SecureRandom()
    private fun rand(n: Int) = ByteArray(n).also { random.nextBytes(it) }
    private fun prfExt(salt: ByteArray) = JSONObject().put("prf", JSONObject().put("eval", JSONObject().put("first", OwnerFactor.b64url(salt))))
    private fun unsupported() = OwnerFactorException("prf_unsupported", "This passkey can't hold your key here (no PRF support)")

    override suspend fun assert(allow: List<String>, salt: ByteArray): Pair<String, ByteArray> {
        val request = JSONObject().put("challenge", OwnerFactor.b64url(rand(32))).put("rpId", rpId).put("userVerification", "required")
            .put("allowCredentials", JSONArray(allow.map { JSONObject().put("type", "public-key").put("id", it) }))
            .put("extensions", prfExt(salt))
        val a = activity()
        val result = try {
            CredentialManager.create(a).getCredential(a, GetCredentialRequest(listOf(GetPublicKeyCredentialOption(request.toString()))))
        } catch (_: GetCredentialCancellationException) { throw OwnerFactorException("passkey_cancelled", "The passkey was not used") }
        val cred = result.credential as? PublicKeyCredential ?: throw unsupported()
        val json = JSONObject(cred.authenticationResponseJson)
        val first = json.optJSONObject("clientExtensionResults")?.optJSONObject("prf")?.optJSONObject("results")?.optString("first").orEmpty()
        if (first.isEmpty()) throw unsupported()
        return json.optString("rawId").ifEmpty { json.getString("id") } to Base64.getUrlDecoder().decode(first)
    }

    override suspend fun register(salt: ByteArray): Pair<String, ByteArray?> {
        val user = OwnerFactor.b64url(rand(16))
        val request = JSONObject().put("challenge", OwnerFactor.b64url(rand(32)))
            .put("rp", JSONObject().put("id", rpId).put("name", rpName))
            .put("user", JSONObject().put("id", user).put("name", "$rpName key").put("displayName", "$rpName key"))
            .put("pubKeyCredParams", JSONArray(listOf(JSONObject().put("type", "public-key").put("alg", -7), JSONObject().put("type", "public-key").put("alg", -257))))
            .put("authenticatorSelection", JSONObject().put("residentKey", "required").put("userVerification", "required"))
            .put("extensions", prfExt(salt))
        val a = activity()
        val response: CreateCredentialResponse = try {
            CredentialManager.create(a).createCredential(a, CreatePublicKeyCredentialRequest(request.toString()))
        } catch (_: CreateCredentialCancellationException) { throw OwnerFactorException("passkey_cancelled", "No passkey was made") }
        val json = JSONObject((response as? CreatePublicKeyCredentialResponse)?.registrationResponseJson ?: throw unsupported())
        val prf = json.optJSONObject("clientExtensionResults")?.optJSONObject("prf")
        if (prf?.has("enabled") == true && !prf.optBoolean("enabled")) throw unsupported()
        val first = prf?.optJSONObject("results")?.optString("first").orEmpty()
        return json.optString("rawId").ifEmpty { json.getString("id") } to first.ifEmpty { null }?.let { Base64.getUrlDecoder().decode(it) }
    }
}

/** The app's activity in front, for the passkey prompt (registered once per process). */
internal object FrontActivity : Application.ActivityLifecycleCallbacks {
    @Volatile private var front: WeakReference<Activity>? = null
    private var installed = false

    fun install(context: Context) = synchronized(this) {
        if (context is Activity) front = WeakReference(context)
        if (!installed) { (context.applicationContext as? Application)?.registerActivityLifecycleCallbacks(this); installed = true }
    }

    fun current(): Activity = front?.get()?.takeUnless { it.isFinishing || it.isDestroyed }
        ?: throw OwnerFactorException("no_activity", "Open the app to use your passkey")

    override fun onActivityResumed(activity: Activity) { front = WeakReference(activity) }
    override fun onActivityDestroyed(activity: Activity) { if (front?.get() === activity) front = null }
    override fun onActivityCreated(activity: Activity, savedInstanceState: Bundle?) {}
    override fun onActivityStarted(activity: Activity) {}
    override fun onActivityPaused(activity: Activity) {}
    override fun onActivityStopped(activity: Activity) {}
    override fun onActivitySaveInstanceState(activity: Activity, outState: Bundle) {}
}
