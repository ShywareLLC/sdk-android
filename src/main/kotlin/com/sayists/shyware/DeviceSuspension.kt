package com.sayists.shyware

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONArray
import org.json.JSONObject

/**
 * A person suspends their own devices in a tenant's member registry (core
 * protocol/registry Suspend, tx 17), the twin of the web SDK's
 * membership.suspendDevices. `suspend`: the leaves to suspend; `keep`: suspend
 * every leaf of the person except these (e.g. all but this device). `proof`:
 * the tenant's identity source for "<tenant>/membership/registry" (an
 * id_token on sign-in tenants, [TenantEnrollment.deviceProof] plus
 * voter_pub_key on Didit tenants). Only the enclave can tell which leaves are
 * the person's; it signs the tx, which goes to `txUrl` (a consumer server's
 * twoListRoutes core membership POST <prefix>/suspend, which forwards it).
 *
 * Nothing earlier changes: past payments, notes and releases stay; the
 * devices can't prove under any later registry root. Registering a device
 * again (a new leaf) resumes it.
 */
object DeviceSuspension {
    data class Result(val suspended: List<String>, val height: String?)
    class NotOwner : IllegalStateException("none of these registrations are yours")

    private val hex32 = Regex("^[0-9a-f]{64}$")
    private val json = "application/json".toMediaType()

    /** The enclave request body (exactly one of suspend / keep). */
    fun request(ledger: String, tenant: String, suspend: List<String>?, keep: List<String>?, proof: Map<String, Any>): JSONObject {
        require((suspend == null) != (keep == null)) { "name the devices to suspend, or the ones to keep" }
        val list = suspend ?: keep!!
        require(list.all { hex32.matches(it) } && (suspend == null || list.isNotEmpty())) { "commitments are 32 bytes of hex" }
        val body = JSONObject()
        proof.forEach { (k, v) -> body.put(k, v) }
        body.put("ledger", ledger).put("tenant", tenant).put(if (suspend != null) "suspend" else "keep", JSONArray(list))
        return body
    }

    /**
     * enclaveHttp must reach gateBase (sealed with [ObliviousHttpInterceptor]
     * where the app seals its enclave calls); http posts the signed tx to txUrl.
     */
    suspend fun suspend(gateBase: String, enclaveHttp: OkHttpClient, txUrl: String, http: OkHttpClient, ledger: String, tenant: String,
                        suspend: List<String>? = null, keep: List<String>? = null, proof: Map<String, Any>): Result = withContext(Dispatchers.IO) {
        val body = request(ledger, tenant, suspend, keep, proof)
        val signed = enclaveHttp.newCall(Request.Builder().url(gateBase.trimEnd('/') + "/membership/suspend").post(body.toString().toRequestBody(json)).build()).execute().use { r ->
            val text = r.body.string()
            if (r.code == 404) throw NotOwner()
            if (!r.isSuccessful) throw IllegalStateException(runCatching { JSONObject(text).optString("error") }.getOrNull()?.ifEmpty { null } ?: "the enclave refused the suspension")
            text
        }
        val tx = JSONObject(signed)
        if (tx.optInt("type") != 17) throw IllegalStateException("the enclave returned an unexpected transaction")
        val posted = http.newCall(Request.Builder().url(txUrl).post(signed.toRequestBody(json)).build()).execute().use { r ->
            val text = r.body.string()
            val o = runCatching { JSONObject(text) }.getOrDefault(JSONObject())
            if (!r.isSuccessful || o.optBoolean("ok", true) == false) throw IllegalStateException(o.optString("error").ifEmpty { "the ledger refused the suspension" })
            o
        }
        val c = tx.getJSONObject("data").getJSONArray("commitments")
        Result((0 until c.length()).map { c.getString(it) }, posted.optString("height").ifEmpty { null })
    }
}
