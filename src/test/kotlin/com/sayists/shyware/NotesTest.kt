package com.sayists.shyware

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.MessageDigest
import java.util.Base64

class NotesTest {
    private fun sha(b: ByteArray) = MessageDigest.getInstance("SHA-256").digest(b).toHex()
    private val beacon = Notes.Beacon("AB".repeat(32), 41)

    // An address as the enclave issues it (its signature is the gate's to check).
    private fun address(keys: ReceiveKeys) = JSONObject().put("tenant", "oneway").put("kem_pub", keys.kemPubHex)
        .put("spend_pub", keys.spendPubHex).put("holder", "aG9sZGVy").put("sig", "c2ln")

    private fun published(output: JSONObject, id: String) = JSONObject().put("submission_id", id)
        .put("payload", JSONObject().put("amount", output.getLong("amount")).put("kem_ct", output.getString("kem_ct")))
        .put("owner_hash", output.getString("owner_hash"))

    @Test fun vectorsMatchWebAndIOS() {
        val keys = ReceiveKeys(ByteArray(32) { 7 }, ByteArray(64) { 7 })
        assertTrue(sha(keys.spendPubHex.hexToBytes()!!).startsWith("d3a1e51e"))
        assertEquals("c12e9e39db6758fc2ba63a638785b04f8efe3d7df23ba09803b4e39ba2fbc707", sha(keys.kemPubHex.hexToBytes()!!))
        assertEquals(sha("shynotes-owner-v1:aa:bb".toByteArray()), Notes.noteOwner("aa", "bb"))
        assertEquals(sha(ByteArray(32) { 0x11 } + ByteArray(32) { 0x22 } + byteArrayOf(0, 0, 0, 1)), Notes.noteId("11".repeat(32), "22".repeat(32), 1))
        // The same envelope's signed bytes as web's notesMessage.
        val a = JSONObject().put("tenant", "oneway").put("kem_pub", "ab".repeat(1184)).put("spend_pub", "cd".repeat(1952)).put("holder", "aG9sZGVy").put("sig", "x")
        val env = JSONObject().put("op", "pay").put("data", JSONObject().put("scoping_id", "usd").put("submission_nonce", "22".repeat(32))
            .put("beacon_block_hash", "11".repeat(32)).put("inputs", JSONArray().put(JSONObject().put("note_id", "01".repeat(32))))
            .put("outputs", JSONArray().put(JSONObject().put("amount", 5).put("kem_ct", "Y3Q=").put("owner_hash", "ee".repeat(32)).put("address", a)))
            .put("burn", "0b".repeat(32)))
        assertEquals("3fbd19ca1402e22a3db87d07d554aab218fa31f98bcfd658635f18a3a65a3050", Notes.message("oneway", env).toHex())
    }

    @Test fun aPayeeFindsWhatItWasPaidAndNoOneElseDoes() {
        val alice = ReceiveKeys.random(); val bob = ReceiveKeys.random()
        val toAlice = Notes.payTo(address(alice), 25); val toBob = Notes.payTo(address(bob), 5)
        val records = JSONObject().put("submissions", JSONArray().put(published(toAlice, "01".repeat(32))).put(published(toBob, "02".repeat(32))))
        val mine = Notes.findMine(records, alice)
        assertEquals(1, mine.size)
        assertEquals(toAlice.getString("tag"), mine[0].tag)
        assertEquals(5L, Notes.findMine(records, bob)[0].amount)
        assertFalse(records.toString().contains(alice.spendPubHex))
    }

    @Test fun payPlansChangeAndEverySpendKeySigns() {
        val alice = ReceiveKeys.random(); val bob = ReceiveKeys.random()
        val a = Notes.payTo(address(alice), 60); val b = Notes.payTo(address(alice), 30)
        val records = JSONObject().put("submissions", JSONArray().put(published(a, "01".repeat(32))).put(published(b, "02".repeat(32))))
        val mine = Notes.findMine(records, alice).map { Notes.Spendable(it, alice, address(alice)) }
        val (spend, outputs) = Notes.planPayment(mine, 70, address(bob), address(alice))
        assertEquals(2, spend.size)
        assertEquals(listOf(70L, 20L), outputs.map { it.getLong("amount") })
        val pay = Notes.buildPay("oneway", "usd", beacon, spend, outputs)
        val d = pay.envelope.getJSONObject("data")
        assertEquals("ab".repeat(32), d.getString("beacon_block_hash"))
        assertEquals(Notes.noteId(d.getString("beacon_block_hash"), d.getString("submission_nonce"), 1), pay.noteIds[1])
        val m = Notes.message("oneway", pay.envelope)
        assertTrue(mldsaVerifies(alice.spendPubHex, m, d.getJSONArray("signatures").getString(1)))
        assertEquals(1088, Base64.getDecoder().decode(d.getJSONArray("outputs").getJSONObject(0).getString("kem_ct")).size)
        assertTrue(runCatching { Notes.planPayment(mine, 91, address(bob), address(alice)) }.isFailure)
    }

    @Test fun mintAndBurnCarryTheAuthoritySignature() {
        val alice = ReceiveKeys.random()
        val authority = TenantEnrollment.newDeviceKey()
        val mint = Notes.buildMint("oneway", "usd", beacon, "0a".repeat(32), listOf(Notes.payTo(address(alice), 100)), authority::sign)
        assertTrue(mldsaVerifies(authority.publicHex, Notes.message("oneway", mint.envelope), mint.envelope.getJSONObject("data").getString("authority_sig")))
        val out = mint.envelope.getJSONObject("data").getJSONArray("outputs").getJSONObject(0)
        val owned = Notes.findMine(JSONObject().put("submissions", JSONArray().put(published(out, "03".repeat(32)))), alice).single()
        val burn = Notes.buildPay("oneway", "usd", beacon, listOf(Notes.Spendable(owned, alice, address(alice))), listOf(Notes.payTo(address(alice), 40)), burn = "0b".repeat(32))
        Notes.signAsAuthority("oneway", burn.envelope, authority::sign)
        val d = burn.envelope.getJSONObject("data"); val m = Notes.message("oneway", burn.envelope)
        assertTrue(mldsaVerifies(authority.publicHex, m, d.getString("authority_sig")))
        assertTrue(mldsaVerifies(alice.spendPubHex, m, d.getJSONArray("signatures").getString(0)))
    }

    @Test fun receiveKeysPersistPerTenant() {
        val store = ReceiveKeyStore(MemorySecretStore())
        val k = store.keysFor("oneway")
        assertEquals(k.kemPubHex, store.keysFor("oneway").kemPubHex)
        assertEquals(k.spendPubHex, store.existing("oneway")!!.spendPubHex)
        assertFalse(k.spendPubHex == store.keysFor("vaults").spendPubHex)
    }
}
