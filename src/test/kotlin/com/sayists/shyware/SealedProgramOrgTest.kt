package com.sayists.shyware

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class SealedProgramOrgTest {
    private fun hex(b: ByteArray) = b.joinToString("") { "%02x".format(it) }

    @Test fun sealedTermsMessageMatchesWeb() {
        val m = SealedProgram.sealedTermsMessage("yard", "shylots-yard", "l1", "c".repeat(64), "SEALED", "ab".repeat(16))
        assertEquals("eadd114ad7f8adcbcb85eb3ee8c14eaed01526e9b3f959667ab380c6d4be7ec2", hex(m))
        assertEquals("shylots-yard/yard/l1/terms", SealedProgram.termsScope("shylots-yard", "yard", "l1"))
    }

    @Test fun termsSealedToAnOrgOpenWithTheOrgKeyAndTheOwnerKey() {
        val owner = ByteArray(32) { 7 }
        val org = SealedVault.recipientKeys(ByteArray(32) { 5 })
        val scope = SealedProgram.termsScope("shylots-yard", "yard", "l1")
        val entry = JSONObject().put("terms", JSONObject().put("choice", "bid").put("amount_cents", 500)).put("salt", "d".repeat(64))
        val item = SealedVault.newItem()
        val sealed = SealedVault.sealItem(owner, scope, item, entry)
        val grant = SealedVault.makeGrant(owner, scope, item, org.kem.kemPubHex, "yard terms")
        assertEquals(org.address, grant.getString("grantee"))
        assertTrue(!String(java.util.Base64.getDecoder().decode(sealed)).contains("amount_cents"))
        val key = SealedVault.openGrant(org.kem, grant)
        assertEquals(500, SealedVault.openVault(key, SealedVault.itemScope(scope), JSONObject(String(java.util.Base64.getDecoder().decode(sealed))).getString("ct")).getJSONObject("terms").getInt("amount_cents"))
        assertEquals("bid", SealedVault.openOwnItem(owner, scope, sealed).entry.getJSONObject("terms").getString("choice"))
    }
}
