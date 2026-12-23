package com.sayists.shyware

import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.generators.HKDFBytesGenerator
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.crypto.params.HKDFParameters
import org.bouncycastle.crypto.params.MLDSAParameters
import org.bouncycastle.crypto.params.MLDSAPrivateKeyParameters
import org.bouncycastle.crypto.signers.Ed25519Signer
import org.bouncycastle.crypto.signers.MLDSASigner
import java.security.MessageDigest
import java.security.SecureRandom

/**
 * The bytes a voter's per-poll key signs. Must match the chain's
 * ballotrules (ShywareLLC/core protocol/ballotrules) and the iOS SDK's
 * BallotSigMessage exactly: the count, then each choice as its UTF-8 byte
 * length and the choice, joined by "|" ("2|3:yes|2:no"; a withdrawal is "0").
 */
object BallotSigMessage {
    fun encodeChoices(choices: List<String>): String =
        (listOf(choices.size.toString()) + choices.map { "${it.toByteArray(Charsets.UTF_8).size}:$it" }).joinToString("|")

    fun cast(nonce: String, pollId: String, choices: List<String>): ByteArray =
        "$nonce:$pollId:${encodeChoices(choices)}".toByteArray(Charsets.UTF_8)

    fun update(nonce: String, pollId: String, choices: List<String>): ByteArray =
        "update:$nonce:$pollId:${encodeChoices(choices)}".toByteArray(Charsets.UTF_8)
}

/** Where secrets rest on the device ([EncryptedSecretStore] in apps; [MemorySecretStore] in tests). */
interface SecretStore {
    fun get(key: String): String?
    fun put(key: String, value: String)
    fun remove(key: String)
    fun keys(): Set<String>
}

class MemorySecretStore : SecretStore {
    private val values = mutableMapOf<String, String>()
    override fun get(key: String) = synchronized(values) { values[key] }
    override fun put(key: String, value: String) = synchronized(values) { values[key] = value }
    override fun remove(key: String) { synchronized(values) { values.remove(key) } }
    override fun keys() = synchronized(values) { values.keys.toSet() }
}

/**
 * A voter's Ed25519 key for one poll: generated on this device, kept here,
 * reused for every cast and change of that poll (a different key would be a
 * different voter to the chain), never sent anywhere. The IDV enclave
 * attests only its public half, so it can't forge a ballot.
 */
class VoterKey internal constructor(private val privateKey: Ed25519PrivateKeyParameters) {
    internal companion object {
        /** A fresh key kept only in memory (write-only, the default). */
        fun random() = VoterKey(Ed25519PrivateKeyParameters(SecureRandom()))
    }

    val publicKeyHex: String = privateKey.generatePublicKey().encoded.toHex()

    internal fun seedHex(): String = privateKey.encoded.toHex()

    fun sign(message: ByteArray): ByteArray = Ed25519Signer().run {
        init(true, privateKey)
        update(message, 0, message.size)
        generateSignature()
    }

    /** The ML-DSA-65 half of this hybrid key (see [VoterPqKey]). */
    val pq: VoterPqKey by lazy { VoterPqKey.fromEd25519Seed(privateKey.encoded) }
}

/**
 * The ML-DSA-65 (FIPS 204) half of a hybrid voter key: its seed is
 * HKDF-SHA256(Ed25519 seed, info "shyware-voter-mldsa65-v1"), the same on
 * web and iOS. A quantum adversary holding the Ed25519 public key recovers
 * its secret scalar (SHA-512 of the seed), never the seed, so this half
 * stays out of reach. Nothing extra is stored.
 */
class VoterPqKey private constructor(private val privateKey: MLDSAPrivateKeyParameters) {
    companion object {
        const val SEED_INFO = "shyware-voter-mldsa65-v1"

        fun fromEd25519Seed(edSeed: ByteArray): VoterPqKey {
            require(edSeed.size == 32) { "seed must be 32 bytes" }
            val seed = ByteArray(32)
            HKDFBytesGenerator(SHA256Digest()).apply { init(HKDFParameters(edSeed, null, SEED_INFO.toByteArray(Charsets.UTF_8))) }.generateBytes(seed, 0, 32)
            return VoterPqKey(MLDSAPrivateKeyParameters(MLDSAParameters.ml_dsa_65, seed)).also { seed.fill(0) }
        }
    }

    /** Raw FIPS 204 public key (1952 bytes), hex: voter_pub_key_pq. */
    val publicKeyHex: String = privateKey.publicKeyParameters.encoded.toHex()

    /** Pure ML-DSA-65, empty context, over the same bytes the Ed25519 half signs. */
    fun sign(message: ByteArray): ByteArray = MLDSASigner().run {
        init(true, privateKey)
        update(message, 0, message.size)
        generateSignature()
    }
}

class VoterKeyStore(private val store: SecretStore, private val scope: String) {
    private fun key(pollId: String) = "voter-key:$scope:$pollId"

    /** This poll's key, created on first use. */
    fun keyFor(pollId: String): VoterKey {
        val existing = existing(pollId)
        if (existing != null) return existing
        val seed = ByteArray(32).also { SecureRandom().nextBytes(it) }
        store.put(key(pollId), seed.toHex())
        return VoterKey(Ed25519PrivateKeyParameters(seed, 0))
    }

    /** This poll's key, only if this device already made one. */
    fun existing(pollId: String): VoterKey? =
        store.get(key(pollId))?.hexToBytes()?.takeIf { it.size == 32 }?.let { VoterKey(Ed25519PrivateKeyParameters(it, 0)) }

    fun pollIds(): List<String> = store.keys().filter { it.startsWith("voter-key:$scope:") }.map { it.removePrefix("voter-key:$scope:") }

    fun forget(pollId: String) = store.remove(key(pollId))

    /** Keeps a key made in memory (the read cache turned on mid-session). */
    fun store(pollId: String, voterKey: VoterKey) = store.put(key(pollId), voterKey.seedHex())
}

/**
 * Ballot ownership: each ballot record carries
 * sha256("partition-migration-auth:" + voter_pub_key + ":" + poll). Only
 * the device holding the key can recompute it, so finding your own ballot
 * needs no server to say which is yours.
 */
fun ballotOwnerCommitment(publicKeyHex: String, pollId: String): String =
    MessageDigest.getInstance("SHA-256").digest("partition-migration-auth:$publicKeyHex:$pollId".toByteArray(Charsets.UTF_8)).toHex()

internal fun ByteArray.toHex(): String = joinToString("") { "%02x".format(it) }

internal fun String.hexToBytes(): ByteArray? {
    if (length % 2 != 0 || any { it !in "0123456789abcdefABCDEF" }) return null
    return ByteArray(length / 2) { substring(it * 2, it * 2 + 2).toInt(16).toByte() }
}
