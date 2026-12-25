package com.sayists.shyware

import org.bouncycastle.crypto.params.MLDSAParameters
import org.bouncycastle.crypto.params.MLDSAPrivateKeyParameters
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

    /**
     * A sealed poll's ballot commitment (core ballotrules.SealedCommitment):
     * sha256("shyvoting-sealed-v1\0" + poll + "\0" + encoded choices + "\0" + salt), hex.
     */
    fun sealedCommitment(pollId: String, choices: List<String>, saltHex: String): String =
        MessageDigest.getInstance("SHA-256").digest("shyvoting-sealed-v1\u0000$pollId\u0000${encodeChoices(choices)}\u0000$saltHex".toByteArray(Charsets.UTF_8)).toHex()

    /** A sealed cast or change: the commitment stands for the choices. */
    fun sealed(update: Boolean, nonce: String, pollId: String, commitment: String): ByteArray =
        "${if (update) "update:" else ""}$nonce:$pollId:sealed:$commitment".toByteArray(Charsets.UTF_8)

    /** Reveals a sealed ballot while its poll is paused. */
    fun reveal(ballotId: String, pollId: String, choices: List<String>, saltHex: String): ByteArray =
        "reveal:$ballotId:$pollId:${encodeChoices(choices)}:$saltHex".toByteArray(Charsets.UTF_8)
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
 * A voter's ML-DSA-65 (FIPS 204) key for one poll: generated on this device,
 * kept here as its 32-byte seed, reused for every cast and change of that
 * poll (a different key would be a different voter to the chain), never sent
 * anywhere. The IDV enclave attests only its public key, so it can't forge a
 * ballot. The same seed gives the same key on web, iOS and core.
 */
class VoterKey internal constructor(private val seed: ByteArray) {
    init { require(seed.size == 32) { "an ML-DSA-65 seed is 32 bytes" } }

    internal companion object {
        /** A fresh key kept only in memory (write-only, the default). */
        fun random() = VoterKey(ByteArray(32).also { SecureRandom().nextBytes(it) })
        /** The key a kept seed (seedHex) rebuilds. */
        fun fromSeedHex(seedHex: String) = VoterKey(requireNotNull(seedHex.hexToBytes()) { "seed must be hex" })
    }

    private val privateKey = MLDSAPrivateKeyParameters(MLDSAParameters.ml_dsa_65, seed.copyOf())

    /** Raw FIPS 204 public key (1952 bytes), hex: voter_pub_key. */
    val publicKeyHex: String = privateKey.publicKeyParameters.encoded.toHex()

    internal fun seedHex(): String = seed.toHex()

    /** Pure ML-DSA-65, empty context (3309 bytes). */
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
        return VoterKey(seed)
    }

    /** This poll's key, only if this device already made one. */
    fun existing(pollId: String): VoterKey? =
        store.get(key(pollId))?.hexToBytes()?.takeIf { it.size == 32 }?.let { VoterKey(it) }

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
