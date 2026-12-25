package com.sayists.shyware

import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import java.io.File

/**
 * Live, opt-in: SCYTALE_LIVE_DIR names a directory with alice.idtoken and
 * bob.idtoken (two shychat accounts). Alice opens a conversation, Bob joins,
 * both send from this client, both read; the conversation id is written to
 * conversation.txt there so the web SDK can read the same messages.
 */
class MessengerLiveTest {
    @Test fun twoAccountsConverseOnTheLedger() = runBlocking {
        val dir = System.getenv("SCYTALE_LIVE_DIR")?.let(::File)
        assumeTrue("SCYTALE_LIVE_DIR not set", dir?.isDirectory == true)
        val base = System.getenv("SCYTALE_BASE") ?: "https://scytale.fyi"
        fun client(who: String): Messenger {
            val token = File(dir, "$who.idtoken").readText().trim()
            return Messenger("shychat", "community", "https://attest.thumbprint.us:8443", "$base/api/messenger",
                idToken = { token }, headers = { mapOf("Authorization" to "Bearer $token") })
        }
        val alice = client("alice")
        val bob = client("bob")
        val c = alice.createConversation("android live")
        bob.join(alice.invite(c.id))
        assertEquals("android live", bob.titleOf(bob.listConversations().first { it.id == c.id }))
        val a = alice.send(c.id, "from android alice", "alice")
        val b = bob.send(c.id, "from android bob", "bob", keep = true)
        var read = emptyList<ChatMessage>()
        repeat(36) { if (read.size < 2) { delay(5000); read = alice.read(c.id) } }
        assertEquals(listOf(a.submissionId, b.submissionId).toSet(), read.map { it.submissionId }.toSet())
        assertEquals(setOf("from android alice", "from android bob"), bob.read(c.id).map { it.text }.toSet())
        bob.unsend(c.id, b.kept!!)
        repeat(36) { if (read.size > 1) { delay(5000); read = alice.read(c.id) } }
        assertEquals(listOf("from android alice"), read.map { it.text })
        File(dir, "conversation.txt").writeText(c.id)
        assertTrue(true)
    }
}
