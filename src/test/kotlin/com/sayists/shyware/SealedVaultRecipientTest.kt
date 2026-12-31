package com.sayists.shyware

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** Grants (one sealed copy, delegated access), against vectors and fixtures from web @shyware/sdk 0.13.89 (clients/grants). */
class SealedVaultRecipientTest {
    private fun bytes(hex: String) = ByteArray(hex.length / 2) { hex.substring(2 * it, 2 * it + 2).toInt(16).toByte() }
    private val scope = "informant-stream/store/desk-1"
    private val fixture = JSONObject(javaClass.classLoader!!.getResource("grant-fixture.json")!!.readText())
    private val desk = SealedVault.Companion.MailKeys(bytes(fixture.getString("desk_kem_seed")))

    @Test fun signerAndAddressMatchWeb() {
        assertTrue(SealedVault.grantSigner(bytes("07".repeat(32))).publicKeyHex.startsWith("45cf2c071d6897a6a82ee375d308692a"))
        assertEquals("741ea7c4105c229caceca4e7ae0776ef00cd6b75327e91236f87e7f45855c1af", SealedVault.addressOf(desk.kemPubHex))
    }

    @Test fun messagesMatchWeb() {
        val g = JSONObject().put("grant_id", "00".repeat(16)).put("scope", scope).put("item_id", "01".repeat(32)).put("grantee", SealedVault.addressOf(desk.kemPubHex))
            .put("purpose", "recipient").put("issued_at", 1767139200L).put("wrap", "d3JhcA==")
        fun hex(b: ByteArray) = b.joinToString("") { "%02x".format(it) }
        assertEquals("7a5227dcc1b8fafb9971a243e44467ac2a59d072198f5f324d622c730f30f7ae", hex(SealedVault.grantMessage(g)))
        assertEquals("533a8e2bbd608cf6cb986648684288d981b6c6b90bb04aa3e51a7caa1ee2db5c", hex(SealedVault.accessMessage(scope, SealedVault.addressOf(desk.kemPubHex), 1767139200L)))
        assertEquals("642f0dfbced4f30170b1d26edd124e2c852cac8a5f3ea30c6fb92b836eb4a088", hex(SealedVault.revokeMessage(scope, "00".repeat(16), 1767139200L)))
        assertEquals("25590c2fcee91f62b95b1064fcb3ca3f1f7f782e2c85f8f97c45ca71dd81ff6a", hex(SealedVault.answerMessage(scope, "01".repeat(32), "c2VhbGVk", 1767139200L)))
    }

    @Test fun opensAWebItemAsOwnerAndAsGrantee() {
        val own = SealedVault.openOwnItem(bytes("07".repeat(32)), scope, fixture.getString("sealed"))
        assertEquals("01".repeat(32), own.item.id)
        assertEquals("web report", own.entry.getJSONArray("thread").getJSONObject(0).getString("text"))
        val grant = fixture.getJSONObject("grant")
        assertTrue(SealedVault.grantSigner(bytes("07".repeat(32))).publicKeyHex == grant.getString("signer"))
        val key = SealedVault.openGrant(desk, grant)
        assertTrue(key.contentEquals(own.item.key))
        val answer = SealedVault.openVault(key, SealedVault.answerScope(scope, own.item.id), fixture.getString("answer"))
        assertEquals("web answer", answer.getString("text"))
    }

    @Test fun aPhoneItemAndGrantOpenTheSameWay() {
        val owner = bytes("0b".repeat(32))
        val item = SealedVault.newItem()
        val sealed = SealedVault.sealItem(owner, scope, item, JSONObject().put("text", "phone report"))
        val outer = SealedVault.itemOf(sealed)!!
        assertEquals(setOf("v", "item_id", "signer", "ct", "key"), outer.keys().asSequence().toSet())
        assertEquals("phone report", SealedVault.openOwnItem(owner, scope, sealed).entry.getString("text"))
        val g = SealedVault.makeGrant(owner, scope, item, desk.kemPubHex, "recipient")
        assertEquals(SealedVault.addressOf(desk.kemPubHex), g.getString("grantee"))
        assertTrue(SealedVault.openGrant(desk, g).contentEquals(item.key))
        val other = SealedVault.Companion.MailKeys(ByteArray(64) { 9 })
        assertFalse(runCatching { SealedVault.openGrant(other, g) }.isSuccess)
    }
}
