package com.sayists.shyware

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** Vectors from @shyware/sdk (adapters/server/sealedVault.cjs, clients/utilities/ballotRules.js canonical). */
class SealedVaultTest {
    private fun hex(b: ByteArray) = b.joinToString("") { "%02x".format(it) }

    private val vault = JSONObject()
        .put("sessions", JSONArray())
        .put("history", JSONArray().put(JSONObject().put("url", "https://duckduckgo.com/?q=caf%C3%A9")
            .put("title", "café \"quoted\" \\ /slash\n").put("query", "café").put("at", 1798636000123L)))
        .put("details", JSONObject().put("name", "Zoë").put("email", "z@example.com"))
        .put("bookmarks", JSONArray().put(JSONObject().put("url", "https://example.org").put("title", "Ex").put("at", 1798636000124L)))
        .put("b", true).put("n", JSONObject.NULL)

    @Test fun canonicalMatchesTheWeb() {
        assertEquals("{\"b\":true,\"bookmarks\":[{\"at\":1798636000124,\"title\":\"Ex\",\"url\":\"https://example.org\"}]," +
            "\"details\":{\"email\":\"z@example.com\",\"name\":\"Zoë\"},\"history\":[{\"at\":1798636000123,\"query\":\"café\"," +
            "\"title\":\"café \\\"quoted\\\" \\\\ /slash\\n\",\"url\":\"https://duckduckgo.com/?q=caf%C3%A9\"}],\"n\":null,\"sessions\":[]}",
            SealedProgram.canonicalValue(vault))
    }

    @Test fun sealMessageMatchesTheServer() {
        assertEquals("1985b22a53027380165c10a1b9630bd499a2249a3f86a7c5deab4480c9a8fb96",
            hex(SealedVault.sealMessage("browser", "shybrowser-demo", "vault-1", 1798636000, vault, "ab".repeat(32))))
        assertEquals("697eca714db102b5b0fd2032bb9733a4e23d0d7d1ff6988c1bc7a8f17414fc27",
            hex(SealedVault.sealMessage("browser", "shybrowser-demo", "vault-1", 1798636000, vault, null)))
    }

    @Test fun ownerHashAndKeyMessageMatch() {
        assertEquals("ab30a2e553678b711c93329e50efe885783905f78420829fa95adb49d9cadc6b", SealedVault.ownerHash("cd".repeat(16), "shybrowser-demo/store/vault-1"))
        assertEquals("browser-vault-open-v1:shybrowser-demo:vault-1:1798636000", SealedVault.keyMessage("browser", "open", "shybrowser-demo", "vault-1", 1798636000))
    }

    @Test fun flatCanonicalStillRefusesNesting() {
        assertTrue(runCatching { SealedProgram.canonical(mapOf("a" to listOf(1))) }.isFailure)
        assertEquals("{\"a\":1,\"b\":\"x\"}", SealedProgram.canonical(mapOf("b" to "x", "a" to 1)))
    }

    @Test fun storeReplaceEnvelopeNamesTheOldEntry() {
        val key = VoterKey.random()
        val enrollment = ScopeAttestation("ee".repeat(32), "sig", null, null)
        val beacon = TenantBallot.Beacon("AA".repeat(32), 7)
        val env = MessengerCrypto.twoListEnvelope("replace", "shybrowser-demo/store/vault-1", "vault-1", key, enrollment, beacon,
            payloadJson = "{\"content_commitment\":\"${"12".repeat(32)}\"}", oldSubmissionId = "34".repeat(32))
        val data = env.envelope.getJSONObject("data")
        assertEquals("replace", env.envelope.getString("op"))
        assertEquals("34".repeat(32), data.getString("old_submission_id"))
        assertEquals("aa".repeat(32), data.getString("beacon_block_hash"))
        assertFalse(data.has("recovery_authorization"))
        assertTrue(runCatching { MessengerCrypto.twoListEnvelope("replace", "s", "v", key, enrollment, beacon, payloadJson = "{}") }.isFailure)
        assertTrue(runCatching { MessengerCrypto.envelope("replace", "t", "c", key, enrollment, beacon, payloadJson = "{}", oldSubmissionId = "34".repeat(32)) }.isFailure)
    }
}
