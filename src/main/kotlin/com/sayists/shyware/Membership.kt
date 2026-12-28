package com.sayists.shyware

import org.json.JSONObject
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64

/**
 * The member registry and zk polls (web clients/utilities/membership.js; core
 * domain/state/membership.go). After its IDV scan each device makes a 32-byte
 * secret that never leaves it and registers the commitment H(secret || 1 || 1),
 * its empty vote, with a key the enclave attested for that registration's own
 * scope ([registrationScope]), so a person's registrations share no identity
 * hash. A zk poll's cast proves, in zero knowledge (hash-based, post-quantum,
 * no trusted setup), that it comes from some registered commitment, with that
 * commitment's one tag for the poll. The enclave never sees the secret, so it
 * can't cast as the device. Every device a person uses registers; one vote per
 * person per poll is the poll's own rule. The prover is the chain's own
 * verifier crate (core zk/membership), over JNI.
 */
internal object MembershipNative {
    init { System.loadLibrary("shyware_membership") }
    @JvmStatic external fun commitment(secret: ByteArray, weight: Int): ByteArray?
    @JvmStatic external fun tag(secret: ByteArray, poll: ByteArray): ByteArray?
    @JvmStatic external fun root(leaves: ByteArray): ByteArray?
    @JvmStatic external fun prove(secret: ByteArray, weight: Int, leaves: ByteArray, index: Int, poll: ByteArray, msg: ByteArray, seed: ByteArray): ByteArray?
    @JvmStatic external fun verify(proof: ByteArray, root: ByteArray, tag: ByteArray, poll: ByteArray, weight: Int, msg: ByteArray): Boolean
    // Note transfers (zk/membership notes.rs v4): an input is tag32 | amount u64 LE | blind32 | index u32 LE,
    // an output amount u64 LE | blind32, concatenated; registry and note-tree leaves 32 bytes each.
    @JvmStatic external fun notePoint(wireKey: ByteArray): ByteArray?
    @JvmStatic external fun noteOwner(point: ByteArray, tag: ByteArray): ByteArray?
    @JvmStatic external fun noteValue(amount: Long, blind: ByteArray): ByteArray?
    @JvmStatic external fun noteNullifier(wireKey: ByteArray, tag: ByteArray): ByteArray?
    @JvmStatic external fun noteLeaf(owner: ByteArray, value: ByteArray): ByteArray?
    @JvmStatic external fun deviceLeaf(secret: ByteArray, point: ByteArray): ByteArray?
    @JvmStatic external fun proveTransfer(wireKey: ByteArray, device: ByteArray, registry: ByteArray, regIndex: Int, notes: ByteArray,
                                          inputs: ByteArray, outputs: ByteArray, mint: Long, burn: Long, msg: ByteArray, seed: ByteArray): ByteArray?
    @JvmStatic external fun verifyTransfer(proof: ByteArray, nullifiers: ByteArray, notesRoot: ByteArray, registryRoot: ByteArray, outs: ByteArray,
                                           mint: Long, burn: Long, msg: ByteArray): Boolean
}

object Membership {
    /** Every registered commitment's weight (zk polls are unweighted). */
    const val WEIGHT = 1
    /** The scope one registration is attested for: Thumbprint's chain without a tenant, "<tenant>/membership/<commitment>" with one. */
    fun registrationScope(commitment: String, tenant: String? = null): String {
        b32(commitment)
        return tenant?.let { "$it/membership/$commitment" } ?: "~membership:$commitment"
    }

    data class Proof(val root: String, val tag: String, val proofBase64: String) {
        fun json(): JSONObject = JSONObject().put("root", root).put("tag", tag).put("proof", proofBase64)
    }

    class NotRegistered : IllegalStateException("this device's commitment is not registered (yet)")

    private fun b32(hex: String) = requireNotNull(hex.takeIf { it.length == 64 }?.hexToBytes()) { "a 32-byte hex value" }
    private fun flat(leaves: List<String>) = leaves.fold(ByteArray(0)) { acc, l -> acc + b32(l) }
    private fun random32() = ByteArray(32).also { SecureRandom().nextBytes(it) }

    /** A fresh secret (hex). Keep it with the device's credentials; never send it. */
    fun newSecret(): String = random32().toHex()

    fun commitment(secretHex: String): String = requireNotNull(MembershipNative.commitment(b32(secretHex), WEIGHT)).toHex()
    fun tag(secretHex: String, pollId: String): String = requireNotNull(MembershipNative.tag(b32(secretHex), pollId.toByteArray())).toHex()
    fun root(leaves: List<String>): String = requireNotNull(MembershipNative.root(flat(leaves)) ) { "invalid leaves" }.toHex()

    /** What a zk cast's proof binds: the poll, the ballot key and its nonce. */
    fun ballotMessage(pollId: String, voterPubHex: String, nonceHex: String): ByteArray =
        MessageDigest.getInstance("SHA-256").digest("shyware-membership-ballot-v1\u0000$pollId\u0000$voterPubHex\u0000$nonceHex".toByteArray())

    /** What the device signs to register its commitment (op "register"). */
    fun registrationMessage(op: String, nonceHex: String, commitment: String) = "membership-$op:$nonceHex:$commitment".toByteArray()

    /** The proof for one zk cast, from every registry leaf (so the device never names its own). */
    fun prove(secretHex: String, leaves: List<String>, expectedRoot: String?, pollId: String, voterPubHex: String, nonceHex: String): Proof {
        val index = leaves.indexOf(commitment(secretHex))
        if (index < 0) throw NotRegistered()
        val r = root(leaves)
        check(expectedRoot == null || expectedRoot == r) { "the registry changed while reading it; read it again" }
        val proof = MembershipNative.prove(b32(secretHex), WEIGHT, flat(leaves), index, pollId.toByteArray(), ballotMessage(pollId, voterPubHex, nonceHex), random32())
            ?: throw NotRegistered()
        return Proof(r, tag(secretHex, pollId), Base64.getEncoder().encodeToString(proof))
    }

    fun verify(p: Proof, pollId: String, voterPubHex: String, nonceHex: String): Boolean =
        MembershipNative.verify(Base64.getDecoder().decode(p.proofBase64), b32(p.root), b32(p.tag), pollId.toByteArray(), WEIGHT, ballotMessage(pollId, voterPubHex, nonceHex))

    /**
     * A registration envelope {op: "register", data}. key/enrollment: a key the
     * enclave attested for [registrationScope] of this secret's commitment.
     * pointHex: on a wire tenant, the person's spend point ([WireKeys]): the
     * leaf registered is then deviceLeaf(secret, point), bound to the person.
     */
    /** As below, with an app's key from [TenantEnrollment.newDeviceKey]. */
    fun registration(secretHex: String, key: ScopeKey, enrollment: ScopeAttestation, beacon: TenantBallot.Beacon, pointHex: String? = null): JSONObject =
        registration(secretHex, key.key, enrollment, beacon, pointHex)

    fun registration(secretHex: String, key: VoterKey, enrollment: ScopeAttestation, beacon: TenantBallot.Beacon, pointHex: String? = null): JSONObject {
        val op = "register"
        val c = if (pointHex != null) requireNotNull(MembershipNative.deviceLeaf(b32(secretHex), b32(pointHex))) { "invalid spend point" }.toHex() else commitment(secretHex)
        val n = random32().toHex()
        val sig = key.sign(registrationMessage(op, n, c))
        return JSONObject().put("op", op).put("data", JSONObject()
            .put("scoping_id", "registry").put("commitment", c).put("voter_pub_key", key.publicKeyHex)
            .put("voter_sig", Base64.getEncoder().encodeToString(sig))
            .put("identity_hash", enrollment.identityHash).put("idv_attestation_sig", enrollment.signatureHex)
            .put("submission_nonce", n).put("beacon_block_hash", beacon.hash.lowercase()).put("beacon_block_height", beacon.height))
    }
}
