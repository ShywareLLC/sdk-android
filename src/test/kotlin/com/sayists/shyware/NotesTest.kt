package com.sayists.shyware

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.MessageDigest
import java.util.Base64

class NotesTest {
    private fun sha(b: ByteArray) = MessageDigest.getInstance("SHA-256").digest(b).toHex()
    private fun h(s: String) = sha(s.toByteArray())
    private val beacon = Notes.Beacon("AB".repeat(32), 41)

    // An address as the enclave issues it (its signature is the gate's to check).
    private fun address(keys: ReceiveKeys) = JSONObject().put("tenant", "oneway").put("kem_pub", keys.kemPubHex)
        .put("spend_pub", keys.spendPubHex).put("spend_point", keys.spendPointHex).put("holder", "aG9sZGVy").put("sig", "c2ln")

    // A note on the ledger as the gate publishes it: commitment, masked amount, KEM ciphertext; no amount.
    private fun published(paid: Notes.Paid, id: String) = JSONObject().put("submission_id", id)
        .put("payload", JSONObject().put("commitment", paid.output.getString("commitment")).put("amount_ct", paid.output.getString("amount_ct")).put("kem_ct", paid.output.getString("kem_ct")))
        .put("owner_hash", paid.output.getString("owner_hash"))
    private fun records(vararg notes: JSONObject) = JSONObject().put("submissions", JSONArray(notes.toList()))

    @Test fun vectorsMatchWebIOSAndCore() {
        val keys = ReceiveKeys(ByteArray(32) { 7 }, ByteArray(64) { 7 })
        assertTrue(sha(keys.spendPubHex.hexToBytes()!!).startsWith("d3a1e51e"))
        assertEquals("c12e9e39db6758fc2ba63a638785b04f8efe3d7df23ba09803b4e39ba2fbc707", sha(keys.kemPubHex.hexToBytes()!!))
        val point = MembershipNative.notePoint(ByteArray(32) { 7 })!!.toHex()
        assertEquals("cb4c62575402824c8212726f02a3f26119ce001f54211a5fd9dd4c0b5cbcb04b", point)
        assertEquals("d6b1372c8724b91ff4f3ce172fdf90233961d45bae92e8646a618a17dbe9f41c", Notes.noteOwner(point, "09".repeat(32)))
        assertEquals("d55b4479d0c8d4742eba2a160a95216f8c179405ce37ba1bfeaab0672d08115e", Notes.noteValue(1234, "07".repeat(32)))
        assertEquals(sha("shynotes-spend-secret-v1\u0000".toByteArray() + ByteArray(32) { 7 }), keys.spendSecret.toHex())
        assertEquals("58a8cf0cb97d7b305556134fb8e0aec038f16e15e570b6da635f6ffd0b0ae44b", Notes.noteId(h("b"), h("n"), 1))
        val k = Notes.amountKeys(ByteArray(32) { 7 })
        assertEquals("24c54656130607a65485e8e80bacc660204853047fdeaae1bd0f86429d66a7b8", k.blind)
        assertEquals("zIR6ewxby7M=", Notes.maskAmount(30, k.mask))
        assertEquals(30L, Notes.unmaskAmount("zIR6ewxby7M=", k.mask))
        // core shynotes TestTransferVectors, and web's notesMessage.
        val note = JSONObject().put("owner_hash", h("o")).put("commitment", h("v")).put("amount_ct", Base64.getEncoder().encodeToString(ByteArray(8)))
            .put("kem_ct", Base64.getEncoder().encodeToString(ByteArray(1088)))
        assertEquals("1d7ce44a828e5e39d630eb64b3752f858f96e3506f40f6928a287f29ae4ca877", Notes.outputsHash(JSONArray().put(note)))
        val env = JSONObject().put("op", "pay").put("data", JSONObject().put("scoping_id", "usd").put("submission_nonce", h("n")).put("beacon_block_hash", h("b"))
            .put("inputs", JSONArray().put(JSONObject().put("note_id", h("i")))).put("outputs", JSONArray().put(note)))
        assertEquals("266d496c59c76bcd1b08b0cd8b2d224cf6a493c4bbf4fcfd72a2e676afb2a1dd", Notes.transferMessage(env).toHex())
        env.getJSONObject("data").put("burn", h("burn"))
        assertEquals("b4969809fdf9f3550ae48b1d55ea89454ce4f98cc0e9b9d22b562c69f1dcc8d3", Notes.transferMessage(env).toHex())
        assertEquals("caef34eefeeffb18f5cfe14d5c48236f566310122cca18dc5e5acdc6c0661d1d", Notes.message("oneway", env).toHex())
    }

    @Test fun aPayeeFindsWhatItWasPaidReadsItsAmountAndNoOneElseDoes() {
        val alice = ReceiveKeys.random(); val bob = ReceiveKeys.random()
        val toAlice = Notes.payTo(address(alice), 25); val toBob = Notes.payTo(address(bob), 5)
        val r = records(published(toAlice, "01".repeat(32)), published(toBob, "02".repeat(32)))
        val mine = Notes.findMine(r, alice)
        assertEquals(1, mine.size)
        assertEquals(toAlice.output.getString("tag"), mine[0].tag)
        assertEquals(25L, mine[0].amount)
        assertEquals(toAlice.blind, mine[0].blind)
        assertEquals(5L, Notes.findMine(r, bob)[0].amount)
        assertFalse(r.toString().contains(alice.spendPubHex) || r.toString().contains(alice.spendPointHex) || r.toString().contains("\"amount\""))
        // A forged masked amount doesn't open its commitment: skipped, it can't be spent.
        val forged = JSONObject(r.toString()); forged.getJSONArray("submissions").getJSONObject(0).getJSONObject("payload").put("amount_ct", "AAAAAAAAAAE=")
        assertTrue(Notes.findMine(forged, alice).isEmpty())
    }

    private fun ins(spend: List<Notes.Spendable>) = spend.fold(ByteArray(0) to ByteArray(0)) { (o, v), s ->
        (o + s.owned.note.getString("owner_hash").hexToBytes()!!) to (v + s.owned.note.getJSONObject("payload").getString("commitment").hexToBytes()!!)
    }
    private fun outs(env: JSONObject) = env.getJSONObject("data").getJSONArray("outputs").let { a ->
        (0 until a.length()).fold(ByteArray(0)) { acc, i -> acc + a.getJSONObject(i).getString("commitment").hexToBytes()!! }
    }

    @Test fun payPlansChangeAndOneTransferProofCoversItAll() {
        val alice = ReceiveKeys.random(); val bob = ReceiveKeys.random()
        val r = records(published(Notes.payTo(address(alice), 60), "01".repeat(32)), published(Notes.payTo(address(alice), 30), "02".repeat(32)))
        val mine = Notes.findMine(r, alice).map { Notes.Spendable(it, alice, address(alice)) }
        val (spend, outputs) = Notes.planPayment(mine, 70, address(bob), address(alice))
        assertEquals(2, spend.size)
        assertEquals(listOf(70L, 20L), outputs.map { it.amount })
        val pay = Notes.buildPay("usd", beacon, spend, outputs)
        val d = pay.envelope.getJSONObject("data")
        assertEquals("ab".repeat(32), d.getString("beacon_block_hash"))
        assertEquals(Notes.noteId(d.getString("beacon_block_hash"), d.getString("submission_nonce"), 1), pay.noteIds[1])
        assertFalse(pay.envelope.toString().contains("\"amount\"") || pay.envelope.toString().contains("\"blind\""))
        val proof = Base64.getDecoder().decode(d.getString("proof"))
        val (owners, values) = ins(spend)
        val msg = Notes.transferMessage(pay.envelope)
        assertTrue(MembershipNative.verifyTransfer(proof, owners, values, outs(pay.envelope), 0, 0, msg))
        assertFalse(MembershipNative.verifyTransfer(proof, owners, values, outs(pay.envelope), 0, 1, msg))
        val (o1, v1) = ins(spend.take(1))
        assertFalse(MembershipNative.verifyTransfer(proof, o1, v1, outs(pay.envelope), 0, 0, msg))
        assertThrows(IllegalStateException::class.java) { Notes.buildPay("usd", beacon, spend, listOf(Notes.payTo(address(bob), 91))) }
        assertTrue(runCatching { Notes.planPayment(mine, 91, address(bob), address(alice)) }.isFailure)
    }

    @Test fun mintProvesItsTotalAndARedemptionBurnsWithTheAuthority() {
        val alice = ReceiveKeys.random()
        val authority = TenantEnrollment.newDeviceKey()
        val minted = listOf(Notes.payTo(address(alice), 60), Notes.payTo(address(alice), 40))
        val mint = Notes.buildMint("oneway", "usd", beacon, "0a".repeat(32), minted, authority::sign)
        val md = mint.envelope.getJSONObject("data")
        assertTrue(mldsaVerifies(authority.publicHex, Notes.message("oneway", mint.envelope), md.getString("authority_sig")))
        val mproof = Base64.getDecoder().decode(md.getString("proof"))
        assertTrue(MembershipNative.verifyTransfer(mproof, ByteArray(0), ByteArray(0), outs(mint.envelope), 100, 0, Notes.transferMessage(mint.envelope)))
        assertFalse(MembershipNative.verifyTransfer(mproof, ByteArray(0), ByteArray(0), outs(mint.envelope), 101, 0, Notes.transferMessage(mint.envelope)))
        val mine = Notes.findMine(records(published(minted[0], "03".repeat(32)), published(minted[1], "04".repeat(32))), alice).map { Notes.Spendable(it, alice, address(alice)) }
        val (spend, outputs) = Notes.planRedemption(mine, 100, address(alice))
        assertEquals(listOf(0L), outputs.map { it.amount })
        val burn = Notes.buildPay("usd", beacon, spend, outputs, burn = "0b".repeat(32), burnAmount = 100)
        Notes.signAsAuthority("oneway", burn.envelope, authority::sign)
        val d = burn.envelope.getJSONObject("data")
        assertTrue(mldsaVerifies(authority.publicHex, Notes.message("oneway", burn.envelope), d.getString("authority_sig")))
        val (owners, values) = ins(spend)
        assertTrue(MembershipNative.verifyTransfer(Base64.getDecoder().decode(d.getString("proof")), owners, values, outs(burn.envelope), 0, 100, Notes.transferMessage(burn.envelope)))
    }

    @Test fun receiveKeysPersistPerTenantAndALinkedDeviceAdoptsThem() {
        val store = ReceiveKeyStore(MemorySecretStore())
        val k = store.keysFor("oneway")
        assertEquals(k.kemPubHex, store.keysFor("oneway").kemPubHex)
        assertFalse(k.spendPubHex == store.keysFor("vaults").spendPubHex)
        // The phone's keys and address, sealed to a laptop and opened there.
        val payload = Notes.linkPayload("oneway", k, address(k))
        val (laptopKeys, laptopAddress) = Notes.fromLink(JSONObject(payload.toString()), "oneway")
        val laptop = ReceiveKeyStore(MemorySecretStore()).apply { adopt("oneway", laptopKeys, laptopAddress) }
        assertEquals(k.spendPointHex, laptop.existing("oneway")!!.spendPointHex)
        assertEquals(address(k).toString(), laptop.address("oneway")!!.toString())
        val r = records(published(Notes.payTo(address(k), 12), "01".repeat(32)))
        assertEquals(listOf(12L), Notes.findMine(r, laptop.existing("oneway")!!).map { it.amount })
        assertThrows(IllegalArgumentException::class.java) { Notes.fromLink(payload, "vaults") }
    }

    @Test fun deviceLinkOpensTheWebSealedVectorAndRoundTrips() {
        val opened = DeviceLink.open(ByteArray(64) { 7 }, "AAAAAAAAAAAAAAAAAAAAAA", WEB_LINK_VECTOR)
        assertEquals("vector", opened.payload.getString("kind"))
        assertEquals(1, opened.payload.getInt("n"))
        assertEquals("773633", opened.confirmation)
        val pub = ReceiveKeys(ByteArray(32) { 1 }, ByteArray(64) { 9 }).kemPubHex.hexToBytes()!!
        val sealed = DeviceLink.seal(pub, "BBBBBBBBBBBBBBBBBBBBBB", JSONObject().put("x", 1))
        val back = DeviceLink.open(ByteArray(64) { 9 }, "BBBBBBBBBBBBBBBBBBBBBB", sealed.sealed)
        assertEquals(1, back.payload.getInt("x")); assertEquals(sealed.confirmation, back.confirmation)
        assertTrue(runCatching { DeviceLink.open(ByteArray(64) { 9 }, "CCCCCCCCCCCCCCCCCCCCCC", sealed.sealed) }.isFailure)
        val qr = DeviceLink.qr("AAAAAAAAAAAAAAAAAAAAAA", DeviceLink.commitment(pub))
        assertEquals(DeviceLink.commitment(pub), DeviceLink.parseQr(qr)!!.commitment)
    }

    private companion object {
        // Sealed by the web SDK (test/device-link.test.mjs LINK_VECTOR) to the ML-KEM-768 key from seed 07*64.
        const val WEB_LINK_VECTOR = "camO4obzcYZWhvNTzGQP9lr7w6xSs_T4rqZ8mzl-7pyGirXfCkIqn_7mYmMxb6oQVL5MZeYmSfhnXsutHQLZVurEtW9YLwL5wxVjIoCHvHBOIilNJbqbN_sil44rKE-OkY483-9-KHBQXr4GsNR-d65qoO8-uW789ZJq-ctdjH_sr5ElIdLmDP50idOIj-BO50IHVNnblk-g-2xcHCxOYUK85PsDV9Ki23OYJhsqKLHTg8JP7vvUoKlyIrtjLTitk4jLbiTmaG7MHCReTO4d14PKQR4PF8-1ld7T-vxQ8jLcxPQ2YQXIX-5s7pF5hf07kRCC8SFeWLSLlXJEj2QRUSruMwKArnRMenP1dQA_Ciecqu0Rtr0VfNryJYKomMkYTsCJO6VnLiF4tAR8FLW6A2dHL0DXo3f16-v98huJm4gKLH3xe-OVw8CE7nVLTWEuWj66LI-jdl7WvRmoSfcqpjeXMcJVcMuYGxv9ZzUnp8P2YjhMBI1BkIvclkbvUhlvn6NPSAbGlVhJJ2nfx0NMnlNr1JEN5jUt6fxM_P0IaqhxzLp5ogN3kXoIx7uzTDlnmjcLQjdDaIMBN-zxbEmEcZZUeW9vmeDZukVz9IYN6r0bEJjNznTG5Ua4B1V8zZb9sPnZr9yU9P-0rQUuU3pTCgwGH8fcrgqAQLmJ9UVW4rR9jj-WmTXEkvLjAS9Yi0meiXLMIQpTZO8a4L7rR3EGGxictLv2Oykpbx7kd9maqgAbL1S7gpi5gL4TL2pg1ppTPIikDImzliiA5huagSdUdWlIbLq_GjtBQXs3pxSTvg9YqOFE1l_jG23YGb3TQTJm0ZWxp9LOUcnPOVFvfzzDqcPk4pWp7LdvAS2RXeopZXe1zUlw1j730FT4MYKabsWoICmXt33hsZQKJmc0xpcc8kZqtSgPw4s7qheT9YeyEhCR47XN6AolVPA63bj9xzKNNLYkIS1sNqSNapAAHTp2nUwR0aSbSzFCFA7ZQeJWWD02Ye2xkZyAPnuBu4mx2w3z9cfaJCAV2P_UuUaXGFZ5pVxgC284TPKlIo6TJE5pjcBv9LjJHWA0QJ8eOQNCXQVG-I5W0O0xY8PsCSeJ0oUI9-u1D0UTdGg9SDtdD4KvDGPSq8rfMC_64B-bWQlnY7GfXj315pJO2vimjyR85xkWHi5O9GObeMC19RtweZH3q91GaWZP2m_OWC7Cuv7yfmtv2pcxX-QkLkarKsUo6CksSFmPHYL7eEqI1GoNYZYGyNdew0-fi5L8ESiGucs5Z4grqCBJmHhEDj91uYswyMAgyYrhe8W98OoLMJ1A52mZXVay60WO_qZ7UAEv8DNpMF5_dwvNSq9ky6TcMdlkOhfK43aI5zbQIKnS6hV-AJ4q1I8e24kims29OwmjUNRh8Sh4jTMQ_NwtVf_3D0FOpGt-XHUR8NHpFGqzTjaKZoUrUj_-BJkoaXDX0ogykkcl-RbIdth3jlJ_aC1dTlqIWWwzhROoRBbFvlj1Tcujc0jKOElKk9M"
    }
}
