package com.sayists.shyware

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import java.util.Base64

class BrowserDelegationTest {
    // The web SDK's vector (sdk/test/browser-delegation.test.mjs): the same
    // ephemeral key and nonce must seal to exactly the same bytes.
    private val browserKey = "BPwdZNPxhZ_HFR1GQE8cRwQJG3zEpcK9929F6QAvXbBlLLfPmWTBwxlLVL-otPvOahFQlxQiPqKCHnDvfl1ARtg"
    private val expected = "BBi1B6tOfl1JxFUfl5TmEKdbPQI4q0nb_KHeSx0qn6ODzLGrPGO3h2kMJc27oP4SWjVga2ETdeMoslauHsS6b-cBAQEBAQEBAQEBAQEp530Rw6Bnq05WK_lpMc_71pK_r3w1Ta2JWVKaad9n9jbPWv1Qz87U36pDvg2CejlvKUUiQzuLzf_Pdt_7MOti-70g7c_soLUnqv3tE0U4_qoTUI3zI8DaRKGmmir3FomzU-xPEOdntCFnXxwFxZUWSkHfxpTFw2ncUyk5BrWBgW_Kqgucy30vvR5WGt4Gg5hoS2beQIzSDumvpOuKl4m5hc8vE5ZWzcFg1TPjiMhR6ef8gO3FZUbLgYrDFJaDcZsVsUcICYM5qv8aEg43eOwojW2ZIMwSwO9RoYYZmkK1LF5Br1jJSS8yll4WldGktaahSisZz-1CDvcCEdVWE1XOBxtuz75ojvnzdHHZNtw38gA9"
    private val credential = mapOf(
        "device_id" to "0b1c2d3e-4f50-4617-8899-aabbccddeeff", "secret_hex" to "11".repeat(32),
        "identity_key_hex" to "22".repeat(32), "expires_at" to "2026-12-11T12:00:00.000Z",
    )

    @Test fun sealsExactlyAsTheWebSdk() {
        val ephemeralPublic = Base64.getUrlDecoder().decode(expected).copyOfRange(0, 65)
        val sealed = BrowserDelegation.sealWith(
            browserKey, "sess-1", credential,
            Base64.getUrlDecoder().decode("7Zl4b0Yy7S0b8m2l1k0q9a8v6c5x4z3w2e1r0t9y8u4"),
            ephemeralPublic, ByteArray(12) { 1 },
        )
        assertEquals(expected, sealed)
    }

    @Test fun refusesAMalformedBrowserKey() {
        assertNull(BrowserDelegation.browserKey("not-a-key"))
        assertNull(BrowserDelegation.browserKey(Base64.getUrlEncoder().withoutPadding().encodeToString(ByteArray(65) { 4 })))
    }

    @Test fun receiptMatchesTheWebSdk() {
        assertEquals("0c46c427c740e98de90992ea62364caf2855955959ac0c4cd4c0e2edfd149878", BrowserDelegation.receipt("11".repeat(32), "sess-1"))
    }

    @Test fun parsesOnlyTheBrowsersQr() {
        val qr = BrowserDelegation.parseQr("shyware-approve:v1:AbCdEfGhIjKlMnOpQrStUv.42.$browserKey")
        assertEquals("42", qr?.code)
        assertEquals(browserKey, qr?.browserKey)
        assertNull(BrowserDelegation.parseQr("https://example.com"))
        assertNull(BrowserDelegation.parseQr("shyware-approve:v1:AbCdEfGhIjKlMnOpQrStUv.42.not-a-key"))
    }
}
