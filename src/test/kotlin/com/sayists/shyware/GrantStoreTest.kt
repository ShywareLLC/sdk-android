package com.sayists.shyware

import kotlinx.coroutines.test.runTest
import okhttp3.Interceptor
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Protocol
import okhttp3.Response
import okhttp3.ResponseBody.Companion.toResponseBody
import okio.Buffer
import org.bouncycastle.crypto.params.MLDSAParameters
import org.bouncycastle.crypto.params.MLDSAPublicKeyParameters
import org.bouncycastle.crypto.signers.MLDSASigner
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.MessageDigest
import java.util.Base64

class GrantStoreTest {
    private fun hex(b: ByteArray) = b.joinToString("") { "%02x".format(it) }
    private fun unhex(s: String) = ByteArray(s.length / 2) { s.substring(2 * it, 2 * it + 2).toInt(16).toByte() }
    private fun valid(pubHex: String, sig: String, msg: ByteArray) = MLDSASigner().run {
        init(false, MLDSAPublicKeyParameters(MLDSAParameters.ml_dsa_65, unhex(pubHex))); update(msg, 0, msg.size); verifySignature(Base64.getDecoder().decode(sig))
    }

    /** Web vectors (clients/sealedVault recipientKeys, clients/grants directoryMessage). */
    @Test
    fun recipientKeysAndDirectoryMessageMatchWeb() {
        val k = SealedVault.recipientKeys(ByteArray(32) { 7 })
        assertEquals("9fed2ee260edfe9b890a87b0cf86045829edc0e36afc3a0ea77e8aa0c59f7728", k.address)
        assertEquals("a82a043f00438a7a76bbd0a29bc88ffa5035b2cfc2eebeca8d51d2e69d714c82", hex(MessageDigest.getInstance("SHA-256").digest(unhex(k.ownerPubHex))))
        assertEquals("58cd5e760e2f1f50fed8f004af6058d825c8dda996f0f78e875a6cf3a0754815",
            hex(SealedVault.directoryMessage("thumbprint/solicitations", "ab", "cd", 1700000000)))
    }

    /** An in-memory grant store (adapters/server/grants.cjs routes); callers told apart by the bearer. */
    private class Fake {
        val items = mutableMapOf<String, String>()
        val keys = mutableListOf<Triple<String, String, String>>() // uid, address, kem
        val grants = mutableListOf<Pair<String, JSONObject>>()     // owner, grant
        var released = true
        var reads = 0
    }

    private fun client(fake: Fake, uid: String, valid: (String, String, ByteArray) -> Boolean): OkHttpClient = OkHttpClient.Builder().addInterceptor(Interceptor { chain ->
        val req = chain.request()
        val body = req.body?.let { Buffer().also { b -> it.writeTo(b) }.readUtf8() }?.let { runCatching { JSONObject(it) }.getOrNull() } ?: JSONObject()
        val scope = "test/solicitations"
        val (code, out) = when (req.method to req.url.encodedPath.removePrefix("/api/s")) {
            "GET" to "/item" -> 200 to JSONObject().put("item", fake.items[uid]?.let { JSONObject().put("sealed", it) } ?: JSONObject.NULL)
            "PUT" to "/item" -> { fake.items[uid] = body.getString("sealed"); 200 to JSONObject().put("ok", true) }
            "DELETE" to "/item" -> { fake.grants.removeAll { it.first == uid }; fake.items.remove(uid); 200 to JSONObject().put("ok", true) }
            "POST" to "/keys" -> {
                val kem = body.getString("kem_pub"); val owner = body.getString("owner_pub")
                if (!valid(owner, body.getString("signature"), SealedVault.directoryMessage(scope, kem, owner, body.getLong("timestamp")))) 403 to JSONObject()
                else { fake.keys += Triple(uid, SealedVault.addressOf(kem), kem); 200 to JSONObject().put("ok", true) }
            }
            "GET" to "/keys" -> 200 to JSONObject().put("grantees", JSONArray(fake.keys.filter { it.first != uid }.map { JSONObject().put("address", it.second).put("kem_pub", it.third).put("label", "Campaign") }))
            "POST" to "/grants" -> {
                val g = body.getJSONObject("grant")
                val have = fake.grants.firstOrNull { it.second.getString("item_id") == g.getString("item_id") && it.second.getString("grantee") == g.getString("grantee") }
                when {
                    !valid(g.getString("signer"), g.getString("sig"), SealedVault.grantMessage(g)) -> 403 to JSONObject()
                    have != null -> 200 to JSONObject().put("ok", true).put("grant_id", have.second.getString("grant_id")).put("already", true)
                    else -> { fake.grants += uid to g; 200 to JSONObject().put("ok", true).put("grant_id", g.getString("grant_id")) }
                }
            }
            "GET" to "/grants" -> 200 to JSONObject().put("grants", JSONArray(fake.grants.filter { it.first == uid }.map {
                JSONObject().put("grant_id", it.second.getString("grant_id")).put("grantee", it.second.getString("grantee")).put("label", "Campaign").put("purpose", it.second.getString("purpose")).put("reads", fake.reads) }))
            "POST" to "/grants/revoke" -> { fake.grants.removeAll { it.second.getString("grant_id") == body.getString("grant_id") }; 200 to JSONObject().put("ok", true) }
            "POST" to "/access" -> {
                val mine = fake.grants.filter { it.second.getString("grantee") == body.getString("address") }
                if (!fake.released) 200 to JSONObject().put("items", JSONArray()).put("held", mine.size)
                else { fake.reads += mine.size; 200 to JSONObject().put("items", JSONArray(mine.map { JSONObject().put("grant", it.second).put("sealed", fake.items[it.first]) })).put("held", 0) }
            }
            else -> 404 to JSONObject()
        }
        Response.Builder().request(req).protocol(Protocol.HTTP_1_1).code(code).message("x")
            .body(out.toString().toResponseBody("application/json".toMediaType())).build()
    }).build()

    @Test
    fun ownerGrantsAndGranteeOpens() = runTest {
        val fake = Fake()
        val ownerKey = ByteArray(32) { 1 }
        val campaign = SealedVault.recipientKeys(ByteArray(32) { 2 })
        fun store(uid: String) = GrantStore("https://example.invalid/api/s", "test/solicitations", client(fake, uid, ::valid)) { mapOf("Authorization" to "Bearer $uid") }
        val seller = store("seller"); val buyer = store("campaign")

        buyer.register(campaign)
        val first = seller.publish(ownerKey, JSONObject().put("v", 1).put("email", "a@example.invalid"))
        val granted = seller.grantAll(ownerKey, "solicitation")
        assertEquals(1, granted.size); assertFalse(granted[0].optBoolean("already"))
        assertTrue(seller.grantAll(ownerKey, "solicitation")[0].optBoolean("already"))
        assertFalse(fake.items["seller"]!!.contains("a@example.invalid"))

        fake.released = false
        buyer.access(campaign).let { assertEquals(0, it.items.size); assertEquals(1, it.held) }
        fake.released = true
        assertEquals("a@example.invalid", buyer.access(campaign).items.single().entry.getString("email"))

        val again = seller.publish(ownerKey, JSONObject().put("v", 1).put("email", "b@example.invalid"))
        assertEquals(first.item.id, again.item.id)
        assertEquals("b@example.invalid", buyer.access(campaign).items.single().entry.getString("email"))
        assertEquals("b@example.invalid", store("seller").item(ownerKey)?.entry?.getString("email"))

        val mine = seller.grants()
        assertEquals(1, mine.size); assertEquals(2, mine[0].reads)
        seller.revoke(ownerKey, mine[0].id)
        assertEquals(0, buyer.access(campaign).items.size)

        seller.grantAll(ownerKey, "solicitation")
        seller.erase()
        assertNull(fake.items["seller"]); assertTrue(fake.grants.isEmpty())
    }

    @Test
    fun diditProofCoversAFreshKey() {
        val p = SplitKey.diditProof(DiditDevice("u", "d", "11".repeat(32), "22".repeat(32)), "thumbprint/store/solicitations/seal")
        assertEquals(3904, (p["voter_pub_key"] as String).length)
        assertEquals("u", p["user_id"]); assertEquals(64, (p["mac"] as String).length)
    }
}
