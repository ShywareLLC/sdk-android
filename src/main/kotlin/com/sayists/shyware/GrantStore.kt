package com.sayists.shyware

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONArray
import org.json.JSONObject
import java.util.Base64

class GrantStoreException(val status: Int, val code: String?, message: String) : Exception(message)

/**
 * The client of a grant store (web clients/grants createGrantStore, server adapters/server/grants.cjs
 * mountGrantStore; iOS GrantStore.swift): one sealed item per account, granted by owner-signed
 * grants to addresses in the store's key directory. Nothing is stored here: the owner's key and a
 * grantee's directory keys come from the account's split key ([SplitKey.keyFor]).
 *
 *   owner:   publish(ownerKey, entry) -> grantAll(ownerKey, purpose) -> grants() / revoke / erase()
 *   grantee: register(keys) once, then access(keys) -> the entries granted and released, plus held
 *
 * keys = [SealedVault.recipientKeys] of the grantee's own split key.
 */
class GrantStore(
    base: String,
    val scope: String,
    private val http: OkHttpClient = OkHttpClient(),
    private val headers: suspend () -> Map<String, String> = { emptyMap() },
) {
    class Grantee(val address: String, val kemPubHex: String, val label: String?)
    class Grant(val id: String, val grantee: String, val label: String?, val purpose: String, val createdAt: String?, val reads: Int)
    class Opened(val grant: JSONObject, val entry: JSONObject)
    class Access(val items: List<Opened>, val held: Int)

    private val base = base.trimEnd('/')
    private val lock = Mutex()
    private var mine: SealedVault.Companion.OwnItem? = null
    private val jsonType = "application/json".toMediaType()

    /** The account's own item, opened, or null. */
    suspend fun item(ownerKey: ByteArray): SealedVault.Companion.OwnItem? = lock.withLock { ownItem(ownerKey).also { mine = it } }

    /** Seals entry as the account's item, keeping the item (and so its grants) when one opens. */
    suspend fun publish(ownerKey: ByteArray, entry: JSONObject): SealedVault.Companion.OwnItem = lock.withLock {
        val it = (mine ?: ownItem(ownerKey))?.item ?: SealedVault.newItem()
        call("PUT", "/item", JSONObject().put("sealed", SealedVault.sealItem(ownerKey, scope, it, entry)))
        SealedVault.Companion.OwnItem(it, entry).also { mine = it }
    }

    /** The addresses this account may grant to. */
    suspend fun grantees(): List<Grantee> = call("GET", "/keys").optJSONArray("grantees").objects().mapNotNull { g ->
        val a = g.optString("address"); val k = g.optString("kem_pub")
        if (a.isEmpty() || k.isEmpty()) null else Grantee(a, k, g.optString("label").ifEmpty { null })
    }

    suspend fun grant(ownerKey: ByteArray, to: Grantee, purpose: String): JSONObject {
        val it = lock.withLock { mine ?: ownItem(ownerKey) } ?: throw GrantStoreException(0, "no_item", "Publish the item first")
        return call("POST", "/grants", JSONObject().put("grant", SealedVault.makeGrant(ownerKey, scope, it.item, to.kemPubHex, purpose)))
    }

    /** Grants the item to every listed grantee (the server answers `already` for a live one). */
    suspend fun grantAll(ownerKey: ByteArray, purpose: String): List<JSONObject> =
        grantees().map { g -> grant(ownerKey, g, purpose).put("address", g.address).apply { g.label?.let { put("label", it) } } }

    suspend fun grants(): List<Grant> = call("GET", "/grants").optJSONArray("grants").objects().mapNotNull { g ->
        val id = g.optString("grant_id").ifEmpty { return@mapNotNull null }
        Grant(id, g.optString("grantee"), g.optString("label").ifEmpty { null }, g.optString("purpose"),
            g.optString("created_at").ifEmpty { null }, g.optInt("reads"))
    }

    suspend fun revoke(ownerKey: ByteArray, grantId: String): JSONObject {
        val ts = SealedVault.now()
        val sig = SealedVault.grantSigner(ownerKey).sign(SealedVault.revokeMessage(scope, grantId, ts))
        return call("POST", "/grants/revoke", JSONObject().put("grant_id", grantId).put("timestamp", ts).put("signature", b64(sig)))
    }

    /** Revokes every live grant, then drops the item. */
    suspend fun erase(): JSONObject { lock.withLock { mine = null }; return call("DELETE", "/item") }

    /** Publishes the grantee's directory key here, signed by its directory owner key. */
    suspend fun register(keys: SealedVault.Companion.RecipientKeys): JSONObject {
        val ts = SealedVault.now()
        val sig = keys.owner.sign(SealedVault.directoryMessage(scope, keys.kem.kemPubHex, keys.ownerPubHex, ts))
        return call("POST", "/keys", JSONObject().put("kem_pub", keys.kem.kemPubHex).put("owner_pub", keys.ownerPubHex).put("timestamp", ts).put("signature", b64(sig)))
    }

    /** What was granted to this account and released, opened with its keys; held = granted, not yet released. */
    suspend fun access(keys: SealedVault.Companion.RecipientKeys): Access {
        val ts = SealedVault.now()
        val sig = keys.owner.sign(SealedVault.accessMessage(scope, keys.address, ts))
        val out = call("POST", "/access", JSONObject().put("address", keys.address).put("timestamp", ts).put("signature", b64(sig)))
        val items = out.optJSONArray("items").objects().mapNotNull { row ->
            val grant = row.optJSONObject("grant") ?: return@mapNotNull null
            val sealed = row.optString("sealed")
            val o = SealedVault.itemOf(sealed) ?: return@mapNotNull null
            if (o.optString("item_id") != grant.optString("item_id")) return@mapNotNull null
            runCatching { Opened(grant, SealedVault.openVault(SealedVault.openGrant(keys.kem, grant), SealedVault.itemScope(scope), o.getString("ct"))) }.getOrNull()
        }
        return Access(items, out.optInt("held"))
    }

    // -- internals --

    private suspend fun ownItem(ownerKey: ByteArray): SealedVault.Companion.OwnItem? {
        val sealed = call("GET", "/item").optJSONObject("item")?.optString("sealed").orEmpty()
        if (sealed.isEmpty()) return null
        return runCatching { SealedVault.openOwnItem(ownerKey, scope, sealed) }.getOrNull()
    }

    private fun b64(b: ByteArray) = Base64.getEncoder().encodeToString(b)
    private fun JSONArray?.objects(): List<JSONObject> = if (this == null) emptyList() else (0 until length()).mapNotNull { optJSONObject(it) }

    private suspend fun call(method: String, path: String, body: JSONObject? = null): JSONObject {
        val h = headers()
        return withContext(Dispatchers.IO) {
            val req = Request.Builder().url(base + path).apply {
                h.forEach { (k, v) -> header(k, v) }
                when (method) {
                    "GET" -> get()
                    "DELETE" -> if (body != null) delete(body.toString().toRequestBody(jsonType)) else delete()
                    else -> method(method, (body ?: JSONObject()).toString().toRequestBody(jsonType))
                }
            }.build()
            http.newCall(req).execute().use { r ->
                val out = runCatching { JSONObject(r.body?.string().orEmpty()) }.getOrNull() ?: JSONObject()
                if (r.code !in 200..299) throw GrantStoreException(r.code, out.optString("code").ifEmpty { null }, out.optString("error").ifEmpty { "HTTP ${r.code}" })
                out
            }
        }
    }
}
