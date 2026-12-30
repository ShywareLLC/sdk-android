package com.sayists.shyware

import org.junit.Assert.assertThrows
import org.junit.Test

class UnsignedManifestTest {
    private fun config(contract: String, flows: List<String>) = ShyConfig(
        contractVersion = contract,
        app = AppConfig("unsigned-test"),
        api = ApiConfig("https://example.test"),
        identity = IdentityConfig("didit", "attested"),
        signing = SigningConfig(false, "none"),
        anonLayer = AnonLayerConfig(true, flows),
        deployment = DeploymentConfig("coercion_resistant", RuntimeFallbacks()),
        wire = WireConfig(), custody = CustodyConfig(), contracts = ContractsConfig(),
        governance = GovernanceConfig(), execution = ExecutionConfig(),
    )

    @Test fun unsignedDomainsStillEnforceStructuralConfiguration() {
        val cases: List<Pair<ShyConfig, (ShyConfig) -> Unit>> = listOf(
            config("shyvoting-v1", listOf("poll_read", "ballot_build", "ballot_submit", "receipt_verify")) to ::assertVotingManifest,
        )
        for ((manifest, validate) in cases) {
            validate(manifest)
            validate(manifest.copy(signing = SigningConfig(false, "software")))
            assertThrows(IllegalArgumentException::class.java) {
                validate(manifest.copy(anonLayer = manifest.anonLayer.copy(blackBoxRequired = false)))
            }
        }
        val voting = cases.first().first
        assertThrows(IllegalArgumentException::class.java) { assertVotingManifest(voting.copy(identity = IdentityConfig("none", "none"))) }
        assertThrows(IllegalArgumentException::class.java) { assertVotingManifest(voting.copy(anonLayer = AnonLayerConfig(true, emptyList()))) }
    }
}
