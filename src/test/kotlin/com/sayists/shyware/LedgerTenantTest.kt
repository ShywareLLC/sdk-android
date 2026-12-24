package com.sayists.shyware

import java.io.File
import kotlinx.serialization.json.Json
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

/** The same rule as the web SDK's tenancy.js: a shared-ledger deployment is app.id on its ledger. */
class LedgerTenantTest {
    private val json = Json { ignoreUnknownKeys = true }
    private fun manifest(path: String) = json.decodeFromString<ShyConfig>(File(path).readText())
    private val repo = generateSequence(File("").absoluteFile) { it.parentFile }.first { File(it, "Consumers").isDirectory }

    @Test fun sedaHaqqIsATenantOnTheCommunityLedger() {
        assertEquals(LedgerTenant("seda-haqq", "community"), manifest("$repo/Consumers/SEDA_HAQQ/shyconfig.json").ledgerTenant())
    }

    @Test fun parseReadsTheManifestAndIgnoresFieldsTheSdkDoesNotModel() {
        val seda = ShyConfig.parse(File("$repo/Consumers/SEDA_HAQQ/shyconfig.json").readText())
        assertEquals("https://relay.sedahaqq.com", seda.api.baseUrl)
        assertEquals(LedgerTenant("seda-haqq", "community"), seda.ledgerTenant())
    }

    @Test fun thumbprintsOwnChainHasNoTenant() {
        assertNull(manifest("$repo/Consumers/POP-U-LIST/mobile/android/app/src/main/assets/shyconfig.json").ledgerTenant())
    }
}
