package com.sayists.shyware

import org.junit.Assert.assertEquals
import org.junit.Test

/** Vectors from the web SDK's adapters/server/sealedProgram termsMessage / mineMessage. */
class SealedProgramTest {
    private fun hex(b: ByteArray) = b.joinToString("") { "%02x".format(it) }

    @Test fun vauTermsMatchTheServer() {
        val m = SealedProgram.termsMessage("vau", "vau-money", "p1", "b".repeat(64),
            mapOf("tranche" to "senior", "amount_cents" to 300000L, "mandate_ref" to null))
        assertEquals("b6f76286ef4ae5915385de68f345670e9ed853d4be1feb586263a0d4bafe9fc7", hex(m))
    }

    @Test fun yardTermsMatchTheServer() {
        val m = SealedProgram.termsMessage("yard", "shylots-yard", "l1", "c".repeat(64),
            mapOf("choice" to "bid", "amount_cents" to 64000, "hold_ref" to "hold \"x\"\n"))
        assertEquals("159e7a4149ad69f5ff72a51122611a3c952ca5ab696314094d8b1ad5cd1e3830", hex(m))
    }

    @Test fun bookTermsMatchTheServer() {
        val m = SealedProgram.termsMessage("book", "book-com", "e1", "d".repeat(64),
            mapOf("choice" to "home:back", "odds_x100" to 250, "stake_cents" to 1200L, "funding_ref" to null))
        assertEquals("f1eb3cf91ff0dd8b1623d447c4655c20759a909f48f21ce4c197610d1554aa9b", hex(m))
    }

    @Test fun mineMessageIsTheServers() {
        assertEquals("yard-mine-v1:shylots-yard:l1:1700000000", SealedProgram.mineMessage("yard", "shylots-yard", "l1", 1700000000))
    }
}
