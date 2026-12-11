package com.sayists.shyware

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class PresenceAndAttestationTest {
    private val restricted = listOf("CU", "IR", "KP")

    @Test fun verdictInsideARestrictedRegion() {
        val v = DevicePresenceVerdict.of(vpnActive = false, country = "ir", restrictedRegions = restricted)
        assertTrue(v.locationKnown); assertTrue(v.inRestrictedRegion); assertFalse(v.vpnActive)
    }

    @Test fun verdictOutside() {
        val v = DevicePresenceVerdict.of(false, "US", restricted)
        assertTrue(v.locationKnown); assertFalse(v.inRestrictedRegion)
    }

    @Test fun unplacedDeviceIsUnknownNotRestricted() {
        val v = DevicePresenceVerdict.of(true, null, restricted)
        assertFalse(v.locationKnown); assertFalse(v.inRestrictedRegion); assertTrue(v.vpnActive)
    }

    @Test fun bodyMatchesTheRelayField() {
        val body = DevicePresenceVerdict(false, true, false).body("p1.1.abc")
        assertEquals(mapOf("challenge" to "p1.1.abc", "vpn_active" to false, "location_known" to true, "in_restricted_region" to false), body)
    }

    @Test fun headerBindsTheBodyHash() {
        val hash = RequestAttestation.sha256Hex("{}".toByteArray())
        assertEquals("44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a", hash)
        assertEquals("android:tok:$hash", RequestAttestation.headerValue("tok", hash))
    }
}
