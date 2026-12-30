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
        assertEquals("3e640833de1d8e6a38c4d3f9a58ab7d3d7cc027df50b4ba98f2ead1a610b5cc2",
            hex(SealedVault.sealMessage("browser", "shybrowser-demo", "vault-1", 1798636000, "cd".repeat(32), "ab".repeat(32))))
        assertEquals("0e5614f4b0c4a0fa7ea1a24f77ab8784bf346a83d7bdc7a44de684137cd71d71",
            hex(SealedVault.sealMessage("browser", "shybrowser-demo", "vault-1", 1798636000, "cd".repeat(32), null)))
    }

    @Test fun splitSealKeyOpensWhatTheWebSealed() {
        val key = SplitKey.keyFromHalves(SplitKey.STORE_SEAL_LABEL, SplitKey.Halves("07".repeat(32), "09".repeat(32)))
        assertEquals("aec6399a8e2549a48d5b803ba70d1a49dfe9142d2c88497ab6c39abc2a563bee", hex(key))
        assertEquals("shybrowser-demo/store/vault-1/seal", SplitKey.storeSealScope("shybrowser-demo", "vault-1"))
        val web = "ElxqaYDr/6q5XEqpYZhjR4Ln0Pu9dsOztbgWBsS4sAG8w7CuQ7ojcZItatX0D16fVLddJw8stA=="
        assertEquals("be9d56389a0567fe5b32b6621281bd02bf6dd8340073055151904a27c6d46c06", SealedVault.commitmentOfSealed(web))
        val opened = SealedVault.openVault(key, "shybrowser-demo/store/vault-1", web)
        assertEquals("Zoë", opened.getString("name"))
        assertEquals("x", opened.getJSONArray("n").getString(1))
        // Bound to the key and the scope; a phone-sealed vault opens again.
        assertTrue(runCatching { SealedVault.openVault(ByteArray(32), "shybrowser-demo/store/vault-1", web) }.isFailure)
        assertTrue(runCatching { SealedVault.openVault(key, "shybrowser-demo/store/other", web) }.isFailure)
        val again = SealedVault.sealVault(key, "shybrowser-demo/store/vault-1", vault)
        assertEquals(SealedProgram.canonicalValue(vault), SealedProgram.canonicalValue(SealedVault.openVault(key, "shybrowser-demo/store/vault-1", again)))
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
