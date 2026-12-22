package com.sayists.shyware

import kotlinx.serialization.json.Json
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Test

/** Manifests decode when optional sections and fields are absent (iOS: ShyConfigSchemaOptionalTests). */
class ShyConfigOptionalFieldsTest {
    private val json = Json { ignoreUnknownKeys = true }

    // bigglom's manifest as published: identity names only a provider (no mode), no receipts.
    private val bigglom = """{"${"$"}schema": "../../ShywareLLC/core/schema/shyconfig.schema.json", "contract_version": "shyshares-v1", "app": {"id": "bigglom", "name": "bigglom", "product_type": "shyshares", "chain_id": "j9gsoplz7dt3"}, "domains": {"public": {"splash": "bigglom.com"}, "private": {"console": "quorum.bigglom.com"}}, "api": {"base_url": "/api", "auth_scheme": "none"}, "identity": {"provider": "identus", "issuer_pubkey_hex": "8896f36b70f6c41530d96bc5f80fc4f49a8f6b8ff72f7004563ba5986db32cba", "issuer_did": "did:prism:42bae00d730597e3241dbb94d46ab8f15bc99cc58b77cf26bae3be64bd5265c5"}, "anon_layer": {"sdk_id": "shyware-web-v1", "black_box_required": true, "required_flows": ["organization_read", "membership_snapshot_read", "proposal_create", "weighted_ballot_submit", "tally_read", "action_queue_read", "action_dispatch"]}, "signing": {"required": true, "backend": "aws_kms", "validator_key_id": "REDACTED", "tally_key_id": "REDACTED"}, "deployment": {"deployment_tier": "community", "ledger_tenancy": "shared", "service_hosting": "shyware_hosted", "default_posture": "recoverable", "runtime_fallbacks": {"write_only_on_missing_play_integrity": false, "write_only_on_hostile_network": false, "write_only_on_untrusted_device_attestation": false}, "submission_dispatch": "cover_traffic", "cover_traffic_rate": 10}, "governance": {"poll_create_authority": "any_holder", "authority_keys": ["REDACTED_BOARD_PUBKEY_HEX"], "membership_sources": ["token_balance", "delegation", "allowlist"], "proposal_classes": ["payout", "parameter_change", "role_change", "delegate_change", "arbitrary_execution"], "weighting_mode": "delegated_stake_snapshot", "privacy_mode": "direction_and_weight_unlinkable", "transfer_layer": "shywire", "eligibility": {"asset_id": "BIGGLOM", "min_balance": 1}, "vote_weight": "token_quantity"}, "execution": {"default_mode": "internal_queue", "adapters": ["internal_queue", "shywire", "byodao"], "canonical_queue": true}}"""

    @Test fun bigglomsManifestDecodes() {
        val config = json.decodeFromString<ShyConfig>(bigglom)
        assertEquals("identus", config.identity.provider)
        assertEquals("", config.identity.mode)
        assertNotNull(config.identity.issuerDid)
        assertNotNull(config.governance)
    }
}
