package com.sayists.shyware

import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * The enclave's request helpers. The calls themselves are [TenantEnrollmentClient]'s (one client for
 * every config, Thumbprint's voter included), sealed with Oblivious HTTP by [EnclaveTransport].
 */
object EnclaveClient {
    /** Second-precision UTC ISO 8601, as the iOS SDK's ISO8601DateFormatter. */
    fun timestamp(now: Date = Date()): String =
        SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss'Z'", Locale.ROOT).apply { timeZone = TimeZone.getTimeZone("UTC") }.format(now)

    /** HMAC-SHA256 with the enrolled secret over the newline-joined fields. */
    fun mac(secretHex: String, fields: List<String>): String {
        val secret = secretHex.hexToBytes() ?: throw IllegalArgumentException("Malformed device secret")
        return Mac.getInstance("HmacSHA256").run {
            init(SecretKeySpec(secret, "HmacSHA256"))
            doFinal(fields.joinToString("\n").toByteArray()).toHex()
        }
    }
}
