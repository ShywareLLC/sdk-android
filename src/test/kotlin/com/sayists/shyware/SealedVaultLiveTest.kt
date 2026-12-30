package com.sayists.shyware

import kotlinx.coroutines.runBlocking
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import java.io.File

/**
 * Live, opt-in: SEALED_VAULT_LIVE_DIR names a directory with alice.idtoken and bob.idtoken (two
 * accounts in Theoretical's pool). Alice saves a vault from one run's key, a second run's key takes
 * the entry over by sign-in and opens the same vault, the first key then reads nothing, and Bob
 * finds no vault. The vault is left saved and its marker written to marker.txt there, so the web
 * SDK can open it (interop), then erase it.
 */
class SealedVaultLiveTest {
    @Test fun aSecondRunTakesTheVaultOverBySignIn() = runBlocking {
        val dir = System.getenv("SEALED_VAULT_LIVE_DIR")?.let(::File)
        assumeTrue("SEALED_VAULT_LIVE_DIR not set", dir?.isDirectory == true)
        val base = System.getenv("SEALED_VAULT_BASE") ?: "https://search.theoretical.click"
        fun vault(who: String): SealedVault {
            val token = File(dir, "$who.idtoken").readText().trim()
            return SealedVault("shybrowser-demo", "vault-1", "browser", base, idToken = { token })
        }
        val marker = "android-" + System.currentTimeMillis()
        val v = JSONObject()
            .put("history", JSONArray().put(JSONObject().put("url", "https://duckduckgo.com/?q=$marker").put("title", marker).put("query", marker).put("at", System.currentTimeMillis())))
            .put("bookmarks", JSONArray()).put("details", JSONObject().put("name", "Zoë Test")).put("sessions", JSONArray())

        val first = vault("alice")
        first.load() // takes any earlier entry over, so the save below replaces it
        val commitment = first.save(v)
        assertTrue(Regex("^[0-9a-f]{64}$").matches(commitment))

        val second = vault("alice")
        val opened = second.load()
        assertEquals(marker, opened?.getJSONArray("history")?.getJSONObject(0)?.getString("title"))
        assertEquals("Zoë Test", opened?.getJSONObject("details")?.getString("name"))
        assertNull("the first run's key no longer owns the entry", first.peek())

        assertNull("another account finds no vault", vault("bob").load())

        File(dir, "marker.txt").writeText(marker)
    }
}
