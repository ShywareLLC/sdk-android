package com.sayists.shyware

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64

class NotesTest {
    private fun sha(b: ByteArray) = MessageDigest.getInstance("SHA-256").digest(b).toHex()
    private fun h(s: String) = sha(s.toByteArray())
    private fun random32() = ByteArray(32).also { SecureRandom().nextBytes(it) }
    private val beacon = Notes.Beacon("AB".repeat(32), 41)

    // An address as the enclave issues it (its signature is the gate's to check).
    private fun address(keys: WireKeys) = JSONObject().put("tenant", "oneway").put("kem_pub", keys.kemPubHex)
        .put("spend_point", keys.spendPointHex).put("holder", "aG9sZGVy").put("sig", "c2ln")

    // The chain: append-only records, the note tree (transfer then output order), spent nullifiers, the registry.
    private class Chain { val notes = JSONArray(); val tree = mutableListOf<String>(); val spent = mutableSetOf<String>(); val registry = mutableListOf<String>() }
    private fun publish(c: Chain, env: Notes.Envelope) {
        val outs = env.envelope.getJSONObject("data").getJSONArray("outputs")
        for (i in 0 until outs.length()) {
            val o = outs.getJSONObject(i)
            c.notes.put(JSONObject().put("submission_id", env.noteIds[i]).put("owner_hash", o.getString("owner_hash"))
                .put("payload", JSONObject().put("commitment", o.getString("commitment")).put("amount_ct", o.getString("amount_ct")).put("kem_ct", o.getString("kem_ct"))))
            c.tree += Notes.noteLeaf(o.getString("owner_hash"), o.getString("commitment"))
        }
        env.envelope.getJSONObject("data").optJSONArray("nullifiers")?.let { a -> for (i in 0 until a.length()) c.spent += a.getString(i) }
    }
    private fun records(c: Chain) = JSONObject().put("submissions", c.notes)
    private val authority = VoterKey(random32())
    private fun mint(c: Chain, to: WireKeys, vararg amounts: Long) =
        Notes.buildMint("oneway", "usd", beacon, random32().toHex(), amounts.map { Notes.payTo(address(to), it) }) { authority.sign(it) }.also { publish(c, it) }
    private fun register(c: Chain, keys: WireKeys): String = random32().toHex().also { c.registry += Notes.deviceLeaf(it, keys) }
    private fun outs(env: JSONObject) = env.getJSONObject("data").getJSONArray("outputs").let { a ->
        (0 until a.length()).fold(ByteArray(0)) { acc, i -> acc + a.getJSONObject(i).getString("commitment").hexToBytes()!! }
    }
    private fun nfs(env: JSONObject) = env.getJSONObject("data").optJSONArray("nullifiers")?.let { a -> (0 until a.length()).fold(ByteArray(0)) { acc, i -> acc + a.getString(i).hexToBytes()!! } } ?: ByteArray(0)
    private fun verify(env: JSONObject, mint: Long = 0, burn: Long = 0, registryRoot: String? = null): Boolean {
        val d = env.getJSONObject("data")
        val zero = ByteArray(32)
        return MembershipNative.verifyTransfer(Base64.getDecoder().decode(d.getString("proof")), nfs(env), d.optString("notes_root").hexToBytes() ?: zero,
            (registryRoot ?: d.optString("registry_root")).hexToBytes() ?: zero, outs(env), mint, burn, Notes.transferMessage(env))
    }

    @Test fun vectorsMatchWebIOSAndCore() {
        assertEquals(sha("shynotes-wire-key-v1\u0000".toByteArray() + ByteArray(32) { 7 } + ByteArray(32) { 9 }), Notes.wireKeyFromHalves("07".repeat(32), "09".repeat(32)).toHex())
        val keys = WireKeys(ByteArray(32) { 7 })
        assertEquals("cb4c62575402824c8212726f02a3f26119ce001f54211a5fd9dd4c0b5cbcb04b", keys.spendPointHex)
        assertTrue(sha(keys.kemPubHex.hexToBytes()!!).startsWith("8d71ce49d35933e2"))
        assertTrue(sha(keys.addressPubHex.hexToBytes()!!).startsWith("a876cb503fad37df"))
        assertEquals("d6b1372c8724b91ff4f3ce172fdf90233961d45bae92e8646a618a17dbe9f41c", Notes.noteOwner(keys.spendPointHex, "09".repeat(32)))
        assertEquals("6ea3e36dbd037243e56a5228093be91e9712ce5cc74ee2617c02345aa3a78354", keys.nullifier("09".repeat(32)))
        assertEquals("daedea52df36556e5663b238ae34b1123b026f30e449f94740debb0c8ad82574", Notes.deviceLeaf("08".repeat(32), keys))
        assertEquals("d55b4479d0c8d4742eba2a160a95216f8c179405ce37ba1bfeaab0672d08115e", Notes.noteValue(1234, "07".repeat(32)))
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
            .put("nullifiers", JSONArray().put(h("i"))).put("notes_root", h("nr")).put("registry_root", h("rr")).put("outputs", JSONArray().put(note)))
        assertEquals("812fc2f2f9efc67a310d7d37e5964294a398729435913abcf1cc2eafec69b6b2", Notes.transferMessage(env).toHex())
        env.getJSONObject("data").put("burn", h("burn"))
        assertEquals("283073591680888b05e42dfa14d566c7e0b6429509ccbbda831d7155f9fcfb69", Notes.transferMessage(env).toHex())
        assertEquals("f02d84b46e8ec5b8302a0c08fea3541ef739595892e58175b6600089b81e908d", Notes.message("oneway", env).toHex())
        // The RA's half, sealed on the web to the one-time key from seed 07*64.
        val sealed = JSONObject("""{"kem_ct": "xk2W5MPBJShMFKVNn9YURVK26ZohmFoUfd7dEPNINT9o/g/bf+soNnFl3Fr7uT2ifDpZ4DUrebbyfwHgUhr9yHEKkK4QyeLW9qGILM+KCBlfFD02OAFRerybUQUTIbcHUEr0XIJeh4wfSRl7vz4a4dgDZCyzatR5iMbwLvWrx62V4D5xQSfys2LZz7U3fUKeJhf8PUnrvJXJNERq5YBdW49sdWXWzB5mKmd7LetBvm+GFgoWNqAE7T8IT30fW0MXdk+7Zz4SQ4g9JsmFTAWqCua+hc/QaYhfYCN9CrKJpQgbdZx6jijUeW2ymHDatDQsuiLjwXEKsPfBIQLSVzRruefiHzomPJbbxxFCGIK6EEjNjgdsRvDVRBDZz0JbJRGBhaDkukBuXlAqmcxExvb5eJqXDnzplolHGktRYcPDbnbE1x2I2N/D3zbYE9zxeZFawvr3LGn3dQKyrc6jVjV9J6KK2TCHjc2OyninAPicYhPRjDLkMP/OJD5JYXoxyaLJuIClA+VRpj6UnqkBWI6cFeBTDfLhq4JHPL6hBoLhYr+8Nyqdfs9p1vbkoIlDr2Or8mlE7Vzcf5e1NTL1wDXFsFHhwar2MW9jv2T5E2sjwp7/PVZNSOBxKH0IGx0dtO4+fI1iN36BUNlaxUiabgDVxKB1b1wMoZsBhWhcKRFIZGoF2JksSvs6GzyaQgyKuCFTs7fqmxhpeT/ku+jvYB6n7VgYamguVFmnIh/V5a6K1WLbtSl8ZNmHAP9/dO6f2lN7zIZYSOZhSe4UqHxhxK0iqD+5L/XjKnpfbgD+aYS2D074JFLoCfgsCjXsJR+ZbJfZfksiI0VSMRS3/DzO9IqYCmCXKIeRxOkLK0ScKmrUz75ANa7R0bPeTftUyLED0syVtKx1B/xA3rglxCSiC47IVzDEobgvi0lNJsxymRUMZ1iLXU0D6DW3d9IpZKPMZr8pxJxPHjDe8cpzQ2E7vL2BtWpooPmO5JRi9f00SRkM9ZIMmoij2uXiqTdQ58rEVCzuTGW3zB0QUFrVqqdls2YIipXrgglmIvkqxAPm3TaDrBApXKsQLrdJsI8d7CRJ9mL+1rrPUpLP8ZoZBcF+s87hKprGwpeazpeLicVm7SyGW50VmzHJCK+dg958chNeTvpgP9YF0+izNHYkW8s+8I+X9q2LA24whs6GWQQvzJ6L7P437pY+y20/6x3eRrN2QC+QtcDK5+umXcgP4VVRdBe7t6dRL+fj6EEpWiDKdWRqVNSNnaMYo2yfr9JNZtwYlQ3ytDF5ZFFClw7W4hnUSaWaNKYWwvlnGBpe+dmjwG9FKW346xbN3LfSLV/CUOdzzLz/al5TEmPe/euHIu+2zGV9rYQFoqb9boQVCs9QUpGUP/LO5LJmQjtgcZA102Rle3RRqKR+07E0Y4RSgDG/5ZgncKUHCaavn43UgyFsVkaEeho=", "iv": "AwMDAwMDAwMDAwMD", "ct": "QTQqzaJhpyGGTZhFv+tPl5OM3k0jghW+7hYYwkVSTHkI2t2SKfoCIuHPVZYVqnH9"}""")
        assertEquals("09".repeat(32), SplitKey.openRaHalf(sealed, ByteArray(64) { 7 }, "oneway", "0c".repeat(32)))
        assertThrows(IllegalStateException::class.java) { SplitKey.openRaHalf(sealed, ByteArray(64) { 7 }, "oneway", "0d".repeat(32)) }
    }

    @Test fun aPayeeFindsWhatItWasPaidSpentNotesDropOutNoOneElseReadsIt() {
        val c = Chain()
        val alice = WireKeys(random32()); val bob = WireKeys(random32())
        mint(c, alice, 25); mint(c, bob, 5)
        val mine = Notes.findMine(records(c), alice, c.tree, c.spent)
        assertEquals(listOf(25L to 0), mine.map { it.amount to it.index })
        assertEquals(5L, Notes.findMine(records(c), bob, c.tree, c.spent)[0].amount)
        assertFalse(records(c).toString().contains(alice.spendPointHex) || records(c).toString().contains("\"amount\""))
        assertTrue(Notes.findMine(records(c), alice, c.tree, setOf(mine[0].nullifier)).isEmpty())
        // The same wire key on another device: the same address and notes.
        val laptop = WireKeys(alice.wireKeyBytes)
        assertEquals(alice.kemPubHex, laptop.kemPubHex)
        assertEquals(Notes.addressId(address(alice)), Notes.addressId(address(laptop)))
        assertEquals(listOf(25L), Notes.findMine(records(c), laptop, c.tree, c.spent).map { it.amount })
        // A forged masked amount doesn't open its commitment: skipped, it can't be spent.
        val forged = JSONObject(records(c).toString()); forged.getJSONArray("submissions").getJSONObject(0).getJSONObject("payload").put("amount_ct", "AAAAAAAAAAE=")
        assertTrue(Notes.findMine(forged, alice, c.tree, c.spent).isEmpty())
    }

    @Test fun payNamesNullifiersAndRootsAnyRegisteredDeviceOfThePersonSpends() {
        val c = Chain()
        val alice = WireKeys(random32()); val bob = WireKeys(random32())
        val phone = register(c, alice); val laptop = register(c, alice); val bobPhone = register(c, bob)
        mint(c, alice, 60, 30)
        val mine = Notes.findMine(records(c), alice, c.tree, c.spent)
        val (spend, outputs) = Notes.planPayment(mine, 70, address(bob), address(alice))
        assertEquals(listOf(70L, 20L), outputs.map { it.amount })
        assertThrows(IllegalStateException::class.java) { Notes.planPayment(mine, 91, address(bob), address(alice)) }
        val paid = Notes.buildPay("usd", beacon, alice, phone, c.registry, c.tree, spend, outputs)
        val d = paid.envelope.getJSONObject("data")
        assertEquals(Membership.root(c.tree), d.getString("notes_root"))
        assertEquals(Membership.root(c.registry), d.getString("registry_root"))
        val json = paid.envelope.toString()
        for (leak in mine.map { it.note.getString("submission_id") } + mine.map { it.note.getString("owner_hash") } + listOf(phone, "\"amount\"", "\"inputs\"")) assertFalse(leak, json.contains(leak))
        assertTrue(verify(paid.envelope))
        assertFalse("bound to the registry root", verify(paid.envelope, registryRoot = h("other")))
        assertFalse("bound to the burn", verify(paid.envelope, burn = 1))
        // The laptop spends the same notes; bob's phone can't; an unregistered device can't at all.
        assertTrue(verify(Notes.buildPay("usd", beacon, alice, laptop, c.registry, c.tree, spend, outputs).envelope))
        assertThrows(IllegalStateException::class.java) { Notes.buildPay("usd", beacon, bob, bobPhone, c.registry, c.tree, spend, outputs) }
        assertThrows(Notes.NotRegistered::class.java) { Notes.buildPay("usd", beacon, alice, random32().toHex(), c.registry, c.tree, spend, outputs) }
        // Value from nothing has no proof.
        assertThrows(IllegalStateException::class.java) { Notes.buildPay("usd", beacon, alice, phone, c.registry, c.tree, spend, listOf(Notes.payTo(address(bob), 91))) }
        // Published: the change is spendable, the spent notes are gone.
        publish(c, paid)
        assertEquals(listOf(20L), Notes.findMine(records(c), alice, c.tree, c.spent).map { it.amount })
        assertEquals(listOf(70L), Notes.findMine(records(c), bob, c.tree, c.spent).map { it.amount })
    }

    @Test fun mintProvesItsPublicTotalAndABurnIsCoSigned() {
        val c = Chain()
        val alice = WireKeys(random32())
        val phone = register(c, alice)
        val minted = mint(c, alice, 60, 40)
        assertFalse(minted.envelope.getJSONObject("data").has("nullifiers"))
        assertTrue(mldsaVerifies(authority.publicKeyHex, Notes.message("oneway", minted.envelope), minted.envelope.getJSONObject("data").getString("authority_sig")))
        assertTrue(verify(minted.envelope, mint = 100))
        assertFalse(verify(minted.envelope, mint = 101))
        val (spend, outputs) = Notes.planRedemption(Notes.findMine(records(c), alice, c.tree, c.spent), 100, address(alice))
        assertEquals(listOf(0L), outputs.map { it.amount })
        val burn = Notes.buildPay("usd", beacon, alice, phone, c.registry, c.tree, spend, outputs, burn = "0b".repeat(32), burnAmount = 100)
        Notes.signAsAuthority("oneway", burn.envelope) { authority.sign(it) }
        assertTrue(verify(burn.envelope, burn = 100))
    }

    @Test fun aWireTenantRegistersTheDeviceLeafBoundToThePerson() {
        val alice = WireKeys(random32())
        val d = random32().toHex()
        val key = VoterKey(random32())
        val reg = Membership.registration(d, key, ScopeAttestation(h("x"), "ab".repeat(16), null), TenantBallot.Beacon("ab".repeat(32), 41), pointHex = alice.spendPointHex)
        assertEquals(Notes.deviceLeaf(d, alice), reg.getJSONObject("data").getString("commitment"))
        assertNotEquals(Membership.commitment(d), reg.getJSONObject("data").getString("commitment"))
    }
}
