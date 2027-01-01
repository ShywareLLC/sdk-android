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
 * devices stay registered and can't prove under any later registry root until
 * [reinstate]d (tx 19): the enclave signs after the identity check (a fresh
 * Didit scan on Didit tenants), the tenant RA co-signs once (`raUrl`, the
 * server's <prefix>/membership-reinstate), and the tx goes to `txUrl`
 * (twoListRoutes POST <prefix>/reinstate). The relay's device memory is the
 * other trigger on iOS (a tripped App Attest key bound to its leaf).
 */
object DeviceSuspension {
    data class Result(val suspended: List<String>, val height: String?)
    class NotOwner : IllegalStateException("none of these registrations are yours")
    /** A Didit tenant's reinstatement needs a fresh scan first (the enclave's 428). */
    class FreshScanRequired : IllegalStateException("verify with Didit on this phone again first")

    private val hex32 = Regex("^[0-9a-f]{64}$")
    private val json = "application/json".toMediaType()

    /** The enclave request body (exactly one of suspend / keep). */
    fun request(ledger: String, tenant: String, suspend: List<String>?, keep: List<String>?, proof: Map<String, Any>, verb: String = "suspend"): JSONObject {
        require((suspend == null) != (keep == null)) { "name the devices to $verb, or the ones to keep" }
        val list = suspend ?: keep!!
        require(list.all { hex32.matches(it) } && (suspend == null || list.isNotEmpty())) { "commitments are 32 bytes of hex" }
        val body = JSONObject()
        proof.forEach { (k, v) -> body.put(k, v) }
        body.put("ledger", ledger).put("tenant", tenant).put(if (suspend != null) verb else "keep", JSONArray(list))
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

    /**
     * The reinstatement's exact bytes as the gate signed them: its keys in sorted order
     * (commitments, contract, expected_root), hex strings only.
     */
    fun reinstatementBytes(r: JSONObject): String {
        val c = r.getJSONArray("commitments")
        val list = (0 until c.length()).map { c.getString(it) }
        val contract = r.getString("contract")
        val root = r.getString("expected_root")
        require(r.length() == 3 && list.isNotEmpty() && list.all { hex32.matches(it) } && hex32.matches(root) && contract == "shyware-membership-reinstate-v1") { "not a reinstatement" }
        return "{\"commitments\":[" + list.joinToString(",") { "\"$it\"" } + "],\"contract\":\"$contract\",\"expected_root\":\"$root\"}"
    }

    private fun post(http: OkHttpClient, url: String, body: String, what: String): JSONObject =
        http.newCall(Request.Builder().url(url).post(body.toRequestBody(json)).build()).execute().use { r ->
            val o = runCatching { JSONObject(r.body.string()) }.getOrDefault(JSONObject())
            if (!r.isSuccessful || o.optBoolean("ok", true) == false) throw IllegalStateException(o.optString("error").ifEmpty { "the $what was refused" })
            o
        }

    /** Reinstates the person's suspended devices (tx 19), whoever or whatever suspended them. */
    suspend fun reinstate(gateBase: String, enclaveHttp: OkHttpClient, raUrl: String, txUrl: String, http: OkHttpClient, ledger: String, tenant: String,
                          reinstate: List<String>? = null, keep: List<String>? = null, proof: Map<String, Any>): Result = withContext(Dispatchers.IO) {
        val body = request(ledger, tenant, reinstate, keep, proof, "reinstate")
        val gate = enclaveHttp.newCall(Request.Builder().url(gateBase.trimEnd('/') + "/membership/reinstate").post(body.toString().toRequestBody(json)).build()).execute().use { r ->
            val text = r.body.string()
            if (r.code == 404) throw NotOwner()
            if (r.code == 428) throw FreshScanRequired()
            if (!r.isSuccessful) throw IllegalStateException(runCatching { JSONObject(text).optString("error") }.getOrNull()?.ifEmpty { null } ?: "the enclave refused the reinstatement")
            JSONObject(text)
        }
        val bytes = reinstatementBytes(gate.getJSONObject("reinstatement"))
        val signature = gate.getString("signature")
        val ra = post(http, raUrl, "{\"reinstatement\":$bytes,\"signature\":${JSONObject.quote(signature)}}", "reinstatement")
        val raSig = ra.optString("reconciliation_signature").ifEmpty { throw IllegalStateException("the reconciling authority refused") }
        val posted = post(http, txUrl, "{\"type\":19,\"data\":{\"reinstatement\":$bytes,\"reconciliation_signature\":${JSONObject.quote(raSig)}},\"signature\":${JSONObject.quote(signature)}}", "reinstatement")
        val c = gate.getJSONObject("reinstatement").getJSONArray("commitments")
        Result((0 until c.length()).map { c.getString(it) }, posted.optString("height").ifEmpty { null })
    }
}
