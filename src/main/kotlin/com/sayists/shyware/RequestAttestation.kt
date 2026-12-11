package com.sayists.shyware

import android.content.Context
import com.google.android.play.core.integrity.IntegrityManagerFactory
import com.google.android.play.core.integrity.StandardIntegrityManager
import com.google.android.play.core.integrity.StandardIntegrityManager.PrepareIntegrityTokenRequest
import com.google.android.play.core.integrity.StandardIntegrityManager.StandardIntegrityTokenProvider
import com.google.android.play.core.integrity.StandardIntegrityManager.StandardIntegrityTokenRequest
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.suspendCancellableCoroutine
import java.security.MessageDigest
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException

/**
 * Attests one request body with a standard Play Integrity token, the
 * Android counterpart of the iOS App Attest assertion.
 *
 * The token's requestHash is the SHA-256 of exactly the bytes sent, so the
 * verdict (and anything inside the body, such as `device_presence`) is bound
 * to that request. The relay checks the hash against the body and decodes
 * the token with Google (core services/attest PlayIntegrityVerifier).
 *
 * Header: `X-Attest-Platform: android`, `X-Attest-Token: android:<token>:<hash hex>`.
 * Nothing here decides trust: the device never learns its own verdict.
 */
class RequestAttestation(context: Context, private val cloudProjectNumber: Long) {
    private val manager: StandardIntegrityManager = IntegrityManagerFactory.createStandard(context.applicationContext)
    private val mutex = Mutex()
    private var provider: StandardIntegrityTokenProvider? = null

    /** The X-Attest-Token value for `body`. */
    suspend fun header(body: ByteArray): String {
        val hash = sha256Hex(body)
        val token = try {
            request(provider(), hash)
        } catch (first: Exception) {
            // A provider can expire; prepare a fresh one and try once more.
            mutex.withLock { provider = null }
            request(provider(), hash)
        }
        return headerValue(token, hash)
    }

    private suspend fun provider(): StandardIntegrityTokenProvider = mutex.withLock {
        provider ?: suspendCancellableCoroutine<StandardIntegrityTokenProvider> { cont ->
            manager.prepareIntegrityToken(PrepareIntegrityTokenRequest.builder().setCloudProjectNumber(cloudProjectNumber).build())
                .addOnSuccessListener { cont.resume(it) }
                .addOnFailureListener { cont.resumeWithException(it) }
        }.also { provider = it }
    }

    private suspend fun request(provider: StandardIntegrityTokenProvider, hash: String): String =
        suspendCancellableCoroutine { cont ->
            provider.request(StandardIntegrityTokenRequest.builder().setRequestHash(hash).build())
                .addOnSuccessListener { cont.resume(it.token()) }
                .addOnFailureListener { cont.resumeWithException(it) }
        }

    companion object {
        const val PLATFORM = "android"

        fun sha256Hex(body: ByteArray): String =
            MessageDigest.getInstance("SHA-256").digest(body).joinToString("") { "%02x".format(it) }

        fun headerValue(token: String, hash: String): String = "$PLATFORM:$token:$hash"
    }
}
