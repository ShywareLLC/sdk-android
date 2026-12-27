package com.sayists.shyware

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ScopeKeysTest {
    @Test fun writeOnlyByDefaultThenKeptWithTheReadCache() {
        val store = MemorySecretStore()
        val cam = ScopeKeys(store, "u", "cam")
        val k = cam.keyFor("ch/1")
        assertEquals(k.publicKeyHex, cam.keyFor("ch/1").publicKeyHex)
        assertTrue("write-only: nothing stored", store.keys().isEmpty())
        cam.setReadCache(true)
        assertEquals("the session key is kept", "scope-key:u:cam:ch/1", store.keys().single { it.startsWith("scope-key") })
        assertEquals(k.publicKeyHex, ScopeKeys(store, "u", "cam").keyFor("ch/1").publicKeyHex)
        assertEquals(listOf("ch/1"), cam.scopes())
    }

    @Test fun votingKeepsThumbprintsStorageNamesAndTheWipeCoversEveryCore() {
        val store = MemorySecretStore()
        val legacy = VoterKeyStore(store, "u").keyFor("POLL")
        val voting = ScopeKeys(store, "u")
        assertEquals("a phone that voted before keeps its key", legacy.publicKeyHex, voting.keyFor("POLL").publicKeyHex)
        voting.setReadCache(true)
        val notes = ScopeKeys(store, "u", "notes")
        notes.keyFor("t/notes/receive")
        assertTrue(store.keys().contains("scope-key:u:notes:t/notes/receive"))
        val other = ScopeKeys(store, "v", "cam").also { it.keyFor("x") }
        notes.setReadCache(false)
        assertTrue("every core of the account is wiped", store.keys().none { it.startsWith("voter-key:u:") || it.startsWith("scope-key:u:") })
        assertNull(voting.existing("POLL"))
        assertNull(notes.existing("t/notes/receive"))
        assertFalse(voting.readCache)
        assertTrue("another account's in-memory key stays", other.existing("x") != null)
    }

    @Test fun aWriteOnlyScopeIsNeverKeptAndCoresNeverShareAKey() {
        val store = MemorySecretStore()
        val voting = ScopeKeys(store, "u") { true }
        val k = voting.keyFor("P")
        assertTrue(voting.isStored("P"))
        voting.markWriteOnly("P", keepExisting = false)
        assertFalse(voting.isStored("P"))
        assertTrue(voting.isWriteOnly("P"))
        val k2 = voting.keyFor("P")
        assertFalse("still not kept", voting.isStored("P"))
        assertNotEquals(k.publicKeyHex, k2.publicKeyHex)
        assertNotEquals(ScopeKeys(store, "u", "cam").keyFor("S").publicKeyHex, ScopeKeys(store, "u", "chat").keyFor("S").publicKeyHex)
    }
}
