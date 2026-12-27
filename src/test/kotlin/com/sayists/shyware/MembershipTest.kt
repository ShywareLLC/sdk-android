package com.sayists.shyware

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.assertThrows
import org.junit.Test

// Runs the macOS build of the prover (src/test/jniLibs, `make android` in core zk/membership).
class MembershipTest {
    @Test fun hashesAreTheChains() {
        assertEquals("6d0101331c05483ff041c34d3585cb4b85ba374a193add249a06de21548a7475", Membership.commitment("01".repeat(32)))
        assertEquals("f736db73797906612df2c03e6b2f776447487048d41af8093c36ee719daac86c", Membership.tag("01".repeat(32), "poll-1"))
    }

    @Test fun aMemberProvesACastAndNothingElseVerifies() {
        val mine = Membership.newSecret()
        val leaves = listOf(Membership.commitment(Membership.newSecret()), Membership.commitment(mine), Membership.commitment(Membership.newSecret()))
        val root = Membership.root(leaves)
        val pub = "ab".repeat(1952); val nonce = "cd".repeat(32)
        val p = Membership.prove(mine, leaves, root, "p1", pub, nonce)
        assertEquals(root, p.root)
        assertTrue(Membership.verify(p, "p1", pub, nonce))
        assertFalse(Membership.verify(p, "p2", pub, nonce))
        assertFalse(Membership.verify(p, "p1", pub, "ef".repeat(32)))
        assertThrows(Membership.NotRegistered::class.java) { Membership.prove(Membership.newSecret(), leaves, root, "p1", pub, nonce) }
    }
}
