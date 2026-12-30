package com.sayists.shyware

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.MessageDigest
import java.util.Base64

/** The recipient class, against vectors from web @shyware/sdk 0.13.87 (sealedVaultClient). */
class SealedVaultRecipientTest {
    private fun bytes(hex: String) = ByteArray(hex.length / 2) { hex.substring(2 * it, 2 * it + 2).toInt(16).toByte() }
    private val scope = "informant-stream/store/desk-1"

    @Test fun replyKeyAndTagMatchWeb() {
        val r = SealedVault.replyKeys(bytes("07".repeat(32)))
        assertEquals("662c8f3d9d2650099011ed381fdcc02dcfa98ef56d8684e89f999a74f751c6e6", r.tag)
        assertTrue(r.keys.kemPubHex.startsWith("4ad1a7bb58702dd88f809589137090bd"))
    }

    @Test fun deskKeyDerivationMatchesWeb() {
        val seed = MessageDigest.getInstance("SHA-512").digest("shyware-store-recipient-kem-v1\u0000".toByteArray() + bytes("0a".repeat(32)))
        assertTrue(SealedVault.Companion.MailKeys(seed).kemPubHex.startsWith("d4e701bda2082f44233b9146be60b0bb"))
    }

    @Test fun opensAReplyTheWebSealed() {
        val r = SealedVault.replyKeys(bytes("07".repeat(32)))
        val m = SealedVault.openMail(r.keys, SealedVault.replyScope(scope, r.tag), JSONObject("{\"v\":\"shymail-v1\",\"kem_ct\":\"Tvk73tMhmPioscGjzCM60d8dlEBS1WgqL8V4Exqr6OeZ0JF+lmDOadxqE3euFIGvoHlScLAvYh9+HUldJYa971AdRzIEO9ySAHplQppe5G131OUr8YMDYoc66Ygy6CqNZ5nfJuwbKjS7KjwKu//mOKY+9ET09nMO8Neh/g5gHBBBR6xXIroG4K0A4LaIaac9fOUNKPjpBlklW3FIdQuwUX2fOLk1TAkfOpvK9xLftXO4I/vIFkdo81XCZ86CHW/CDuX5/4/ZExsXAXROtbRggWIxZxdV/h7AJL6ekuNdKIvdEycTVtlgcpGag799gC6voDHiLHLOrOYbc04YIe/s/qVa2aIoT18g9oUCI0b5HTjDepYFBCoTXaZwzhLAOkWddTvHisErXFxMxxMgY9a1L1x8pHqR9GEOTfiFGHdwl4I7GJ5PEd9mMTl+WtSQ9hOJ4NgLc2tRC1hx64DRd25UZdXGKf1X8tnHSUvJ7zUyy9ajxfEB3lM7895cOGEfTWw8RZ0+lYDLwoqMoLNhzekfSf4UrGkf9PgXFFSFteBF5tYbsXFVrFgnygPktY5nkyi1UVE6MT0hhNbZ4yQW1AatBGfzqkNijWrs9yg2o0S1hl8qd/eKVDKYzr/rR8G+ymXie72b/n1Dygn4LLFKxKBGEaMG3tBBOcH088AxjgVkdQQcAjEuLvlVwOFlPCpXkTq6oMgsxpqmRFqCZAvb6snANmVAl5N5NThQ4oPB9U3TYEfjF6W0A2jm3HWCGyKlUbUyc8KjYfhc2+3aO/qSL5r73vc9RAXFzJvkSaCJuludre9WCykuLlgsBNDW5OEW5Go6mPLiUht6F3swa0KrOkcTgBljiG8XMOUorkSRtKvMRqVFfQfr2I1U6iIcfry/HvE2Om/G6XMpvyQt7d+VgpeiDThyzpIEYxRKOmH+VKm2UwPQJaE5i3U6Tc/Fgbn3j6CibQUciPXWN7Q4G7EafjUN3DpGYxCGev4NXI3rDRvfQdOGLZ2Z/eiRFUDdKNUuJCgfGxVjn46GGjoqMWX4sFZajTZLEalygjcheFyDgVsN0K6oBTp3+LEQrbvH9Traj9fAQbJZ9jUF8rF6XzuaTNwkajIhYJR8j8vdZ0MWugz1WaKuyGk/rfx6/BgmeJaoMJeQZnxhyIRMUUvE1Lfq6I5AUv5KeCwHFXZR1bv05tb9tj/qazln4ambaah/tnIs43M1ZNfubLySxwp/LDzt06TRudEdbIYK31AOzNGc8bu/ifSH/pSLTAnvb7tfBkBvjeLRd53KytXVmxKVLKv5vCCAITfb+Nmu7PGbW6rg30IYpgjcz8DHWZaezGJbknbT7btaj/kbuf/4uhBD2Bou3jy3fzRJpQTrejp0p7migIBNVI0SIsi/QjSAyvVKDNafjn1F2DOHiyrNn4JhjvsoZqg+l6csGzG7tKZw04hMKpUbcv8=\",\"iv\":\"KCuLgbrryZ7IUtI2\",\"ct\":\"RCeaHpQPJZLu34z1omYZefUVE852N4lzAbERtn5K0r9vTlBi9pGfF+AoB0q0JIz7pW5EfPeqorj570M3LMVQGebZ7yEWOHlW2Nva40acH7ygEVetkPP0TVzA+ak=\"}"))!!
        assertEquals("Thank you. We looked at the dock.", m.getString("text"))
        assertNull(SealedVault.openMail(r.keys, SealedVault.replyScope(scope, "00".repeat(32)), JSONObject("{\"v\":\"shymail-v1\",\"kem_ct\":\"Tvk73tMhmPioscGjzCM60d8dlEBS1WgqL8V4Exqr6OeZ0JF+lmDOadxqE3euFIGvoHlScLAvYh9+HUldJYa971AdRzIEO9ySAHplQppe5G131OUr8YMDYoc66Ygy6CqNZ5nfJuwbKjS7KjwKu//mOKY+9ET09nMO8Neh/g5gHBBBR6xXIroG4K0A4LaIaac9fOUNKPjpBlklW3FIdQuwUX2fOLk1TAkfOpvK9xLftXO4I/vIFkdo81XCZ86CHW/CDuX5/4/ZExsXAXROtbRggWIxZxdV/h7AJL6ekuNdKIvdEycTVtlgcpGag799gC6voDHiLHLOrOYbc04YIe/s/qVa2aIoT18g9oUCI0b5HTjDepYFBCoTXaZwzhLAOkWddTvHisErXFxMxxMgY9a1L1x8pHqR9GEOTfiFGHdwl4I7GJ5PEd9mMTl+WtSQ9hOJ4NgLc2tRC1hx64DRd25UZdXGKf1X8tnHSUvJ7zUyy9ajxfEB3lM7895cOGEfTWw8RZ0+lYDLwoqMoLNhzekfSf4UrGkf9PgXFFSFteBF5tYbsXFVrFgnygPktY5nkyi1UVE6MT0hhNbZ4yQW1AatBGfzqkNijWrs9yg2o0S1hl8qd/eKVDKYzr/rR8G+ymXie72b/n1Dygn4LLFKxKBGEaMG3tBBOcH088AxjgVkdQQcAjEuLvlVwOFlPCpXkTq6oMgsxpqmRFqCZAvb6snANmVAl5N5NThQ4oPB9U3TYEfjF6W0A2jm3HWCGyKlUbUyc8KjYfhc2+3aO/qSL5r73vc9RAXFzJvkSaCJuludre9WCykuLlgsBNDW5OEW5Go6mPLiUht6F3swa0KrOkcTgBljiG8XMOUorkSRtKvMRqVFfQfr2I1U6iIcfry/HvE2Om/G6XMpvyQt7d+VgpeiDThyzpIEYxRKOmH+VKm2UwPQJaE5i3U6Tc/Fgbn3j6CibQUciPXWN7Q4G7EafjUN3DpGYxCGev4NXI3rDRvfQdOGLZ2Z/eiRFUDdKNUuJCgfGxVjn46GGjoqMWX4sFZajTZLEalygjcheFyDgVsN0K6oBTp3+LEQrbvH9Traj9fAQbJZ9jUF8rF6XzuaTNwkajIhYJR8j8vdZ0MWugz1WaKuyGk/rfx6/BgmeJaoMJeQZnxhyIRMUUvE1Lfq6I5AUv5KeCwHFXZR1bv05tb9tj/qazln4ambaah/tnIs43M1ZNfubLySxwp/LDzt06TRudEdbIYK31AOzNGc8bu/ifSH/pSLTAnvb7tfBkBvjeLRd53KytXVmxKVLKv5vCCAITfb+Nmu7PGbW6rg30IYpgjcz8DHWZaezGJbknbT7btaj/kbuf/4uhBD2Bou3jy3fzRJpQTrejp0p7migIBNVI0SIsi/QjSAyvVKDNafjn1F2DOHiyrNn4JhjvsoZqg+l6csGzG7tKZw04hMKpUbcv8=\",\"iv\":\"KCuLgbrryZ7IUtI2\",\"ct\":\"RCeaHpQPJZLu34z1omYZefUVE852N4lzAbERtn5K0r9vTlBi9pGfF+AoB0q0JIz7pW5EfPeqorj570M3LMVQGebZ7yEWOHlW2Nva40acH7ygEVetkPP0TVzA+ak=\"}")))
        assertNull(SealedVault.openMail(SealedVault.replyKeys(bytes("09".repeat(32))).keys, SealedVault.replyScope(scope, r.tag), JSONObject("{\"v\":\"shymail-v1\",\"kem_ct\":\"Tvk73tMhmPioscGjzCM60d8dlEBS1WgqL8V4Exqr6OeZ0JF+lmDOadxqE3euFIGvoHlScLAvYh9+HUldJYa971AdRzIEO9ySAHplQppe5G131OUr8YMDYoc66Ygy6CqNZ5nfJuwbKjS7KjwKu//mOKY+9ET09nMO8Neh/g5gHBBBR6xXIroG4K0A4LaIaac9fOUNKPjpBlklW3FIdQuwUX2fOLk1TAkfOpvK9xLftXO4I/vIFkdo81XCZ86CHW/CDuX5/4/ZExsXAXROtbRggWIxZxdV/h7AJL6ekuNdKIvdEycTVtlgcpGag799gC6voDHiLHLOrOYbc04YIe/s/qVa2aIoT18g9oUCI0b5HTjDepYFBCoTXaZwzhLAOkWddTvHisErXFxMxxMgY9a1L1x8pHqR9GEOTfiFGHdwl4I7GJ5PEd9mMTl+WtSQ9hOJ4NgLc2tRC1hx64DRd25UZdXGKf1X8tnHSUvJ7zUyy9ajxfEB3lM7895cOGEfTWw8RZ0+lYDLwoqMoLNhzekfSf4UrGkf9PgXFFSFteBF5tYbsXFVrFgnygPktY5nkyi1UVE6MT0hhNbZ4yQW1AatBGfzqkNijWrs9yg2o0S1hl8qd/eKVDKYzr/rR8G+ymXie72b/n1Dygn4LLFKxKBGEaMG3tBBOcH088AxjgVkdQQcAjEuLvlVwOFlPCpXkTq6oMgsxpqmRFqCZAvb6snANmVAl5N5NThQ4oPB9U3TYEfjF6W0A2jm3HWCGyKlUbUyc8KjYfhc2+3aO/qSL5r73vc9RAXFzJvkSaCJuludre9WCykuLlgsBNDW5OEW5Go6mPLiUht6F3swa0KrOkcTgBljiG8XMOUorkSRtKvMRqVFfQfr2I1U6iIcfry/HvE2Om/G6XMpvyQt7d+VgpeiDThyzpIEYxRKOmH+VKm2UwPQJaE5i3U6Tc/Fgbn3j6CibQUciPXWN7Q4G7EafjUN3DpGYxCGev4NXI3rDRvfQdOGLZ2Z/eiRFUDdKNUuJCgfGxVjn46GGjoqMWX4sFZajTZLEalygjcheFyDgVsN0K6oBTp3+LEQrbvH9Traj9fAQbJZ9jUF8rF6XzuaTNwkajIhYJR8j8vdZ0MWugz1WaKuyGk/rfx6/BgmeJaoMJeQZnxhyIRMUUvE1Lfq6I5AUv5KeCwHFXZR1bv05tb9tj/qazln4ambaah/tnIs43M1ZNfubLySxwp/LDzt06TRudEdbIYK31AOzNGc8bu/ifSH/pSLTAnvb7tfBkBvjeLRd53KytXVmxKVLKv5vCCAITfb+Nmu7PGbW6rg30IYpgjcz8DHWZaezGJbknbT7btaj/kbuf/4uhBD2Bou3jy3fzRJpQTrejp0p7migIBNVI0SIsi/QjSAyvVKDNafjn1F2DOHiyrNn4JhjvsoZqg+l6csGzG7tKZw04hMKpUbcv8=\",\"iv\":\"KCuLgbrryZ7IUtI2\",\"ct\":\"RCeaHpQPJZLu34z1omYZefUVE852N4lzAbERtn5K0r9vTlBi9pGfF+AoB0q0JIz7pW5EfPeqorj570M3LMVQGebZ7yEWOHlW2Nva40acH7ygEVetkPP0TVzA+ak=\"}")))
    }

    @Test fun anEntrySealedHereOpensForTheDeskAndTheAccount() {
        val seed = MessageDigest.getInstance("SHA-512").digest("shyware-store-recipient-kem-v1\u0000".toByteArray() + bytes("0a".repeat(32)))
        val desk = SealedVault.Companion.MailKeys(seed)
        val mine = bytes("0b".repeat(32))
        val entry = JSONObject().put("text", "report one").put("category", "grievance")
            .put("thread", JSONArray().put(JSONObject().put("text", "report one").put("at", "t")))
        val blob = SealedVault.sealForRecipient(mine, desk.kemPubHex, scope, entry)
        val packed = JSONObject(String(Base64.getDecoder().decode(blob)))
        assertEquals(SealedVault.RECIPIENT_CONTRACT, packed.getString("v"))
        val opened = SealedVault.openMail(desk, scope, packed.getJSONObject("to"))!!
        assertEquals("report one", opened.getString("text"))
        assertEquals(SealedVault.replyKeys(mine).keys.kemPubHex, opened.getString("reply_kem_pub"))
        assertEquals("grievance", SealedVault.openVault(mine, scope, packed.getString("self")).getString("category"))
        // A reply sealed here opens with the reporter's reply key, as the web desk's does.
        val r = SealedVault.replyKeys(mine)
        val reply = SealedVault.sealMail(r.keys.kemPubHex, SealedVault.replyScope(scope, r.tag), JSONObject().put("text", "seen").put("at", "t"))
        assertEquals("seen", SealedVault.openMail(r.keys, SealedVault.replyScope(scope, r.tag), reply)!!.getString("text"))
    }
}
