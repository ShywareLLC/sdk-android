package com.sayists.shyware

import java.util.Collections
import java.util.WeakHashMap
import java.util.concurrent.ConcurrentHashMap

/**
 * Every core's device keys, one program: Thumbprint's voter keys, generalized.
 * A core declares only its name and what a scope is (a poll, a stream, a
 * note address); keeping, write-only and the wipe are the same for all.
 *
 * - One ML-DSA-65 key per scope, the same every time it is asked for, so a
 *   retry or a later change signs as the entry's own key.
 * - Write-only is the default: a key lives in memory for this process and is
 *   never written to the device, so a seized phone holds nothing that finds an
 *   entry on the public ledger. The read cache ([readCache], [setReadCache]),
 *   one switch per account across every core, keeps keys on the device.
 * - A key already on the device (an earlier write) is still used, so a retry
 *   is the same writer.
 * - A lost key is a lost credential, not lost data: recovery (a Didit scan, the
 *   enclave and the reconciling authority) authorizes a new key to replace the
 *   entry.
 *
 * Storage names: voting keeps Thumbprint's "voter-key:<owner>:<poll>", so a
 * phone that voted before finds the same keys; every other core
 * "scope-key:<owner>:<core>:<scope>".
 */
class ScopeKeys(
    private val store: SecretStore,
    private val owner: String,
    val core: String = "voting",
    /** The read cache without the person's choice: the manifest's receipts.local_key_persistence. */
    private val persistByDefault: () -> Boolean = { false },
) {
    private val prefix = if (core == "voting") "voter-key:$owner:" else "scope-key:$owner:$core:"
    private val readCacheFlag = "read-cache:$owner"
    private val session: ConcurrentHashMap<String, VoterKey> = synchronized(sessions) { sessions.getOrPut(store) { ConcurrentHashMap() } }
    private val writeOnly: MutableSet<String> = synchronized(writeOnlyScopes) { writeOnlyScopes.getOrPut(store) { ConcurrentHashMap.newKeySet() } }

    private fun name(scope: String) = prefix + scope
    private fun stored(scope: String): VoterKey? =
        store.get(name(scope))?.hexToBytes()?.takeIf { it.size == 32 }?.let { VoterKey(it) }

    /** Whether this device keeps its keys: the person's choice, else the manifest's default. */
    val readCache: Boolean
        get() = when (store.get(readCacheFlag)) {
            "on" -> true
            "off" -> false
            else -> persistByDefault()
        }

    /**
     * On: this process's keys (except write-only scopes) and every later key
     * are kept on the device, for every core of this account. Off is the wipe:
     * every key this account holds, stored or in memory, in every core, is
     * erased, and the device is write-only again. Entries stay on the ledger;
     * finding them again goes through the reconciled read.
     */
    fun setReadCache(enabled: Boolean) {
        val owned = listOf("voter-key:$owner:", "scope-key:$owner:")
        if (enabled) {
            store.put(readCacheFlag, "on")
            session.forEach { (n, key) -> if (owned.any { n.startsWith(it) } && n !in writeOnly) store.put(n, key.seedHex()) }
        } else {
            store.put(readCacheFlag, "off")
            store.keys().filter { k -> owned.any { k.startsWith(it) } }.forEach { store.remove(it) }
            session.keys.filter { k -> owned.any { k.startsWith(it) } }.forEach { session.remove(it) }
        }
    }

    /** This scope's key, made on first use: kept when the read cache is on, else in memory. */
    fun keyFor(scope: String): VoterKey {
        stored(scope)?.let { return it }
        val n = name(scope)
        if (readCache && n !in writeOnly) {
            val key = session.remove(n) ?: VoterKey.random()
            store.put(n, key.seedHex())
            return key
        }
        return session.getOrPut(n) { VoterKey.random() }
    }

    /** This scope's key, only if this device has one (kept, or in memory). */
    fun existing(scope: String): VoterKey? = stored(scope) ?: session[name(scope)]

    /** Whether this scope's key is kept on the device. */
    fun isStored(scope: String): Boolean = stored(scope) != null

    /** The scopes this device keeps keys for. */
    fun scopes(): List<String> = store.keys().filter { it.startsWith(prefix) }.map { it.removePrefix(prefix) }

    /**
     * The relay took a write as write-only: the device must not keep a key
     * that finds it. A key kept from an earlier write stays (`keepExisting`),
     * so a retry is still the same writer; a change later goes through
     * recovery from a device that passes the posture checks.
     */
    fun markWriteOnly(scope: String, keepExisting: Boolean) {
        writeOnly.add(name(scope))
        if (!keepExisting) store.remove(name(scope))
    }

    fun isWriteOnly(scope: String): Boolean = name(scope) in writeOnly

    fun forget(scope: String) {
        store.remove(name(scope))
        session.remove(name(scope))
    }

    private companion object {
        /** In-memory keys and write-only scopes, per secret store, shared by every core's instance. */
        val sessions: MutableMap<SecretStore, ConcurrentHashMap<String, VoterKey>> = Collections.synchronizedMap(WeakHashMap())
        val writeOnlyScopes: MutableMap<SecretStore, MutableSet<String>> = Collections.synchronizedMap(WeakHashMap())
    }
}
