package com.sayists.shyware

import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ShywareWipeTest {
    @Test
    fun stepsRunInOrderAndAFailureNeverStopsTheRest() = runTest {
        val ran = mutableListOf<String>()
        val report = ShywareWipe.runSteps(listOf(
            ShywareWipe.Step("revoke") { ran += "revoke"; throw IllegalStateException("offline") },
            ShywareWipe.Step("receipts") { ran += "receipts" },
            ShywareWipe.Step("sign-out") { ran += "sign-out" },
        ))
        assertEquals(listOf("revoke", "receipts", "sign-out"), ran)
        assertFalse(report.ok)
        assertEquals("offline", report.outcome("revoke")?.error)
        assertTrue(report.outcome("receipts")!!.ok)
        assertTrue(report.outcome("sign-out")!!.ok)
    }
}
