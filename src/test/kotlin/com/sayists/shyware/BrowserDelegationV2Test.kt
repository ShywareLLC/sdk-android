package com.sayists.shyware

import org.bouncycastle.crypto.hpke.HPKE
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Base64

/** v2 browser delegation (X-Wing), against the web SDK's vector (test/browser-delegation.test.mjs VECTOR_V2). */
class BrowserDelegationV2Test {
    private val seed = "q4CW0dNTU1cf788tPZ0WNn07ydntkclAV6QnSlOW5EU"
    private val publicKey = "SUUhXcsxxPhiTwxUyyyxPhTFJPwXluyIMxIrq8VKQtHOiFnFhXPO_yMdhrOtc9eferV6fuJfiSMwJ8uVXYuQH4mTYOcJQ5KdSpoUKNy_ctCR2ohSeiZg3nGApLdvcIQ8-uyh4sPE6cFKfDm2O8qLR_cH9jZEXZtXPFN5fxRC8uWeIMDMVoazMFIB4yxzjzgt2GEJOny1b8yg2kmUmlRv06XIw5gGolqBGhca-xSnYPWyH7I8z3bIgCOAKsy5k8sGDRikJPeW7yHKFKK7LaVfp2YUsImNqee08pZT9WV_-iOj85Ca2ooRhPhmg6aF6WI_rZgtgfS1p2kUGInIjxmGq8DBQWHEGeclD-DMEVZ824FFx2PLHEdBxfppl0SpRJKQCXZDwmaQEHiCy5S-d4UgRXixa-tlHMgobgoz2bSSCah_cNaLRgsTNfpIJBWg-dOZJppUw4SdyVOzcWWuVAuoIQqJfHZL-fY93cghWqtftzG3ZsRmLziP_Ltgfrhbwhsz-4qgs0uYozKjh1u2VGOahQXE4mfJXXKzRwhpgotya3XBEtVIe6yg38WRWiHOpSSSKpaHXjZZ2QXIxQhSTGNg6PM9AHEVn4sacSoXAVAN_8QdcTui45e88oKv6zkCt1WklnmYADwriUZmMOFuesMba-VsE2xCfngIUFXIcCaYDmMPQGWwcPaxRYQ-tuwqANVLx4NgQbl3QbuC5HUlVmtz7KZFmVIdwMpNVbKtwXfPtGUT33KedIF7Ckp9aQRnXbFG5St3AoMYsgGqzzkZ0maKo9hUADaYx3qnj4QgApU_9STFwcmaoYy7SZdGmxPE75EPSih3rLRsoIAvrLvFAgqNWDkoFbF8jjR59txbl5h9hFnGJ2w4jWFzlLSBEcUjvOFob6pQq-ZuKOHIGAh9QOI55fst6aqYiZBK9oW0ria4DuhtWrLMtghX3PjI5UWmXZozyTAx0kmY9hE7HYkcZhKwxoB0LRsVDmeeMKkDmArC0jhMJ5Zxjkiw9yuPVAUOLDutOsGXkapjqPVFMWdI3jQTy5QavHqfmUIBA4NkkuEYDfN1gfjEm1h4QWBcjfI7x5QaLvIhIXd7Aqew0jOBVUa5y1cbL8QLHboJyBgVAzlC7XqRbqIUzZBCUGVkbluwVXrE1imO8Qh6X7icYDyGKIAeCBTDgni7RKI9LDNoa3XFDnJTL9QRJLylcZB7FZSh1qQf_SI96-i6fCiLRccLw8xLUKqJCRQlx9NUv-t4iTdshIQCD-t-ClYHNRoHDge4vQvQpVKFECIZMlM1AxoWkqE95aA90RByjJcjnDtWXbIti7YfNbsazmqw6byIq4BVW6U8VqPL65KcgNR5m1FCkxAUZPtyGHuXfAtM19I9F1Qc0MUwoGYf-MQD6CUJ41cmQehBkiMBM5os_EsFH0RJGrVbOdsZEyMp5dCdMRy-0jRexanKJ-SODmRCcIGuqDV5pLHL74gI0lZRwKXFDLUQ1ddLMVx9fHd4ZZaLOrFBvMU4TeUJGMtSl_ZfJ7wCsMJIsKulynE79loNu4Y6S02s359G9GBFvAfPa0LTVx9jSj9zHGUAt5PigsJJrnRdJ63-PShmvveSSaECwozZC-fdXmh3cQ"
    private val commitment = "hZoDeoNL2JPh4kac-qd-Hx1IgiTaM0AaY4S4aN27EDY"
    private val credential = mapOf("device_id" to "0b1c2d3e-4f50-4617-8899-aabbccddeeff", "secret_hex" to "11".repeat(32),
        "identity_key_hex" to "22".repeat(32), "expires_at" to "2026-12-11T12:00:00.000Z")
    private val decode = Base64.getUrlDecoder()

    @Test fun theCommitmentMatchesTheWebSdks() {
        assertEquals(commitment, BrowserDelegation.commitment(publicKey))
        assertTrue(BrowserDelegation.browserKeyMatches(publicKey, commitment))
        assertFalse(BrowserDelegation.browserKeyMatches(publicKey, "A" + commitment.drop(1)))
    }

    @Test fun aSealedCredentialOpensOnlyWithTheBrowsersKeyForItsSession() {
        val sealed = BrowserDelegation.sealV2(publicKey, "sess-1", credential)
        System.getenv("PRINT_VECTOR")?.let { java.io.File(it).writeText(sealed) }
        val bytes = decode.decode(sealed)
        assertEquals(2.toByte(), bytes[0])
        assertTrue(sealed.length < 4096)
        val hpke = HPKE(HPKE.mode_base, HPKE.kem_X_WING, HPKE.kdf_HKDF_SHA256, HPKE.aead_AES_GCM256)
        val pair = hpke.deserializePrivateKey(decode.decode(seed), decode.decode(publicKey))
        val open = { session: String ->
            hpke.setupBaseR(bytes.copyOfRange(1, 1121), pair, "shyware-web-delegation-v2".toByteArray())
                .open(session.toByteArray(), bytes.copyOfRange(1121, bytes.size))
        }
        assertArrayEquals(BrowserDelegation.plaintext(credential), open("sess-1"))
        assertThrows(Exception::class.java) { open("sess-2") }
    }

    @Test fun aV2QrCodeParses() {
        val qr = BrowserDelegation.parseQr("shyware-approve:v2:AbCdEfGhIjKlMnOpQrStUv.07.$commitment")
        assertEquals(2, qr?.version)
        assertEquals(commitment, qr?.browserKey)
        assertNull(BrowserDelegation.parseQr("shyware-approve:v2:AbCdEfGhIjKlMnOpQrStUv.07.short"))
        assertNull(BrowserDelegation.parseQr("shyware-approve:v3:AbCdEfGhIjKlMnOpQrStUv.07.$commitment"))
    }
}
