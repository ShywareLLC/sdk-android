package com.sayists.shyware

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONArray
import org.json.JSONObject
import java.net.URLEncoder
import java.security.MessageDigest
import java.util.Base64

/**
 * The phone side of @shyware/sdk adapters/server/sealedVault (web clients/sealedVault): one
 * account's sealed vault in a store bucket, on a sign-in config.
 *
 * No key is stored. Each run of the app makes a fresh device key in memory and enrolls it from the
 * sign-in (POST /enroll/oidc). A key that holds no entry yet takes the account's entry over through
 * the shared recovery (the RA names it by id only, the enclave approves from the ID token, the RA
 * co-signs), keeping the commitment it names, and then opens the vault. Every save seals the vault
 * on the phone under the store's default sealer, a key split between the enclave and the server's
 * RA ([SplitKey], scope "<tenant>/store/<bucket>/seal"; fetched after sign-in, kept in memory), so
 * neither alone reads a vault; the server keeps the ciphertext and the entry names its commitment.
 * The ledger sees a commitment, never the vault, the account or the key's owner.
 *
 *   val vault = SealedVault("shybrowser-demo", "vault-1", "browser", "https://search.theoretical.click", idToken = { auth.idToken() })
 *   vault.load()   -> the vault, or null (nothing saved yet)
 *   vault.save(v)  -> the new content commitment
 *   vault.erase()  -> drops the vault and withdraws the entry
 *
 * The recipient class (recipient = true; the server mounts sealedVault's recipient): the entry is
 * one sealed item (web clients/grants) under its own item key. The account reaches that key by a
 * wrap under its split key; the recipient (an address in the ledger's key directory) by a grant
 * this phone signs. One copy; [replies] opens the recipient's answers, sealed under the same item
 * key. Same bytes as web.
 */
class SealedVault(
    val tenant: String,
    val bucket: String,
    val domain: String,
    apiBase: String,
    private val idToken: suspend () -> String?,
    private val items: String = "vault",
    gateBase: String = "https://attest.thumbprint.us:8443",
    private val ledger: String = "community",
    private val http: OkHttpClient = OkHttpClient(),
    /** The enclave's pinned OHTTP key configurations (default: the shared enclave's). */
    ohttpKeyConfigsHex: List<String>? = null,
    private val publishTries: Int = 20,
    private val waitMs: Long = 1500,
    /** The recipient class: entries are sealed to the recipient's key (Informant's desk). */
    private val recipient: Boolean = false,
    /**
     * The owner factor ([PasskeyFactor.platform] for the site's apex), as on the web: the key becomes
     * sha256(label || split key || F), F wrapped per passkey at the RA, so an enclave and an RA together
     * still can't read the vault. A vault sealed before the factor opens with the split key once and is
     * re-sealed with the factor.
     */
    private val factor: PasskeyFactor? = null,
    /** This phone as a registered device of the tenant: signs every write, registers before the first. */
    device: TenantDevice? = null,
) {
    val scope = "$tenant/store/$bucket"
    private val root = apiBase.trimEnd('/') + "/api"
    private val enclave = TenantEnrollmentClient(gateBase, http, ohttpKeyConfigsHex)
    private val gate = gateBase
    private val enclaveHttp by lazy { EnclaveTransport.sealing(http, gateBase, ohttpKeyConfigsHex) }
    private var sealKey: ByteArray? = null
    private var splitOnly: ByteArray? = null
    private var resealed = false
    private val submitter = TwoListSubmitter("$root/ledger", "store", http, device = device)
    private val lock = Mutex()
    private val jsonType = "application/json".toMediaType()

    private class Device(val key: VoterKey, val enrollment: ScopeAttestation)
    private var device: Device? = null
    private var owns = false
    private var item: Item? = null

    /** The account's vault, or null when it has saved nothing yet. */
    suspend fun load(): JSONObject? {
        recipientNotice = null
        var commitment: String? = null
        val v = lock.withLock {
            commitment = takeOver() ?: return@withLock null
            opened(call("open", signed("open")))
        }
        if (v != null && resealed) { resealed = false; save(v); return v } // now under the owner factor (and granted)
        val c = commitment
        if (recipient && v != null && c != null) recipientNotice = lock.withLock { if (item == null) null else regrant(c) }
        return v
    }

    /** Recipient class, after load() (web recipientNotice); null when the recipient's grant was already current. */
    enum class RecipientNotice {
        /** The recipient changed its key since the last save; this load granted the entry to the new key. */
        RESHARED,
        /** That grant couldn't be made: the recipient can't read the entry until the account saves it again. */
        SAVE_AGAIN,
    }
    @Volatile var recipientNotice: RecipientNotice? = null
        private set

    private suspend fun regrant(commitment: String): RecipientNotice? =
        try { if (grantRecipient(commitment)) null else RecipientNotice.RESHARED } catch (e: Exception) { RecipientNotice.SAVE_AGAIN }

    /** Adds another passkey (another ecosystem's) for this account's owner factor; its credential id. */
    suspend fun addPasskey(): String {
        val f = factor ?: throw SealedVaultException(0, null, "This vault has no owner factor")
        lock.withLock { keyOf() } // unlocks, with a fresh ticket for the new wrap
        return f.addPasskey()
    }

    /** The vault this run's key owns now, without taking anything over (null: this key holds no entry). */
    suspend fun peek(): JSONObject? = lock.withLock {
        try { opened(call("open", signed("open"))) }
        catch (e: SealedVaultException) { if (e.code == "no_entry") null else throw e }
    }

    /** Seals and saves the vault; returns its content commitment. */
    suspend fun save(vault: JSONObject): String = lock.withLock {
        val d = enrolled()
        val previous = if (owns) commitmentOf(ownEntry(d)) else takeOver()
        val sealed = sealedFor(vault, previous)
        val ts = now()
        val sig = d.key.sign(sealMessage(domain, tenant, bucket, ts, commitmentOfSealed(sealed), previous))
        val body = JSONObject().put("sealed", sealed).put("device_pub_key", d.key.publicKeyHex)
            .put("identity_hash", d.enrollment.identityHash).put("idv_attestation_sig", d.enrollment.signatureHex)
            .put("timestamp", ts).put("signature", b64(sig))
        previous?.let { body.put("replaces", it) }
        val commitment = call("seal", body).getString("content_commitment")
        val own = ownEntry(d)
        val env = MessengerCrypto.twoListEnvelope(if (own != null) "replace" else "submit", scope, bucket, d.key, d.enrollment, beacon(),
            payloadJson = payloadJson(commitment), oldSubmissionId = own?.optString("submission_id"))
        submitter.submit(env.envelope)
        published(d, env.submissionId)
        owns = true
        if (recipient) grantRecipient(commitment)
        commitment
    }

    /** Drops the vault and withdraws the account's entry; false when there was nothing to erase. */
    suspend fun erase(): Boolean = lock.withLock {
        if (takeOver() == null && !owns) return@withLock false
        val d = enrolled()
        call("erase", signed("erase"))
        item = null
        ownEntry(d)?.let { own ->
            val env = MessengerCrypto.twoListEnvelope("withdraw", scope, bucket, d.key, d.enrollment, beacon(), oldSubmissionId = own.getString("submission_id"))
            submitter.submit(env.envelope)
            published(d, null)
        }
        owns = false
        true
    }

    /** One of the recipient's answers, opened on this phone. */
    data class Reply(val id: String, val text: String, val at: String)

    /** The recipient's answers to this account (recipient class), opened here. */
    suspend fun replies(): List<Reply> = lock.withLock {
        check(recipient) { "replies are for the recipient class" }
        val it = item ?: run {
            takeOver() ?: return@withLock emptyList()
            opened(call("open", signed("open")))
            item
        } ?: return@withLock emptyList()
        val list = get("$root/$items/answers/${it.id}").optJSONArray("answers") ?: JSONArray()
        (0 until list.length()).mapNotNull { i ->
            val r = list.getJSONObject(i)
            runCatching { openVault(it.key, answerScope(scope, it.id), r.optString("sealed")) }.getOrNull()
                ?.takeIf { m -> m.opt("text") is String }
                ?.let { m -> Reply(r.optString("id"), m.getString("text"), m.optString("at").ifEmpty { r.optString("at") }) }
        }
    }

    /** Forgets this run's key (sign-out). */
    suspend fun forget() { lock.withLock { device = null; owns = false; sealKey = null; splitOnly = null; item = null }; factor?.forget() }

    // -- internals --

    /** The account's seal key from the enclave's half and the RA's (and the owner factor, when set). */
    private suspend fun keyOf(): ByteArray = sealKey ?: SplitKey.ownerKeys(enclaveHttp, gate, "$root/ledger/wire-half", ledger, tenant,
        SplitKey.storeSealScope(tenant, bucket), mapOf("id_token" to token()), factor) { url, body -> post(url, body) }
        .also { k -> splitOnly = if (k.key.contentEquals(k.splitKey)) null else k.splitKey }.key.also { sealKey = it }

    private suspend fun opened(out: JSONObject): JSONObject? = out.optString("sealed").ifEmpty { null }?.let { sealed ->
        val key = keyOf()
        try { openWith(key, sealed) } catch (e: SealedVaultException) {
            // Sealed before the owner factor: opens with the split key alone, and the next save re-seals it.
            val old = splitOnly
            if (e.code != "not_openable" || old == null) throw e
            openWith(old, sealed).also { resealed = true }
        }
    }

    private fun openWith(key: ByteArray, sealed: String): JSONObject {
        if (!recipient) return openVault(key, scope, sealed)
        val own = openOwnItem(key, scope, sealed)
        item = own.item
        return own.entry
    }

    private suspend fun recipientKem(): String {
        val kemPub = get("$root/$items/recipient").optString("kem_pub")
        if (!Regex("^[0-9a-f]{2368}$").matches(kemPub)) throw SealedVaultException(404, "no_recipient", "The recipient has no key yet")
        return kemPub
    }

    private suspend fun sealedFor(vault: JSONObject, previous: String?): String {
        if (!recipient) return sealVault(keyOf(), scope, vault)
        recipientKem()
        val it = item ?: run { if (previous != null) opened(call("open", signed("open"))); item } ?: newItem().also { item = it }
        return sealItem(keyOf(), scope, it, vault)
    }

    /** Grants the recipient this thread (the server keeps one live grant per item and grantee). */
    private suspend fun grantRecipient(commitment: String): Boolean {
        val grant = makeGrant(keyOf(), scope, item!!, recipientKem(), GRANT_PURPOSE)
        return call("grants", JSONObject().put("grant", grant).put("content_commitment", commitment)).optBoolean("already")
    }

    private suspend fun token(): String = idToken() ?: throw SealedVaultException(401, "signed_out", "Sign in first.")

    private suspend fun enrolled(): Device = device ?: run {
        val key = VoterKey.random()
        Device(key, enclave.enrollWithAccount(token(), key.publicKeyHex, scope, ledger)).also { device = it }
    }

    /** Makes this run's key the owner of the account's entry, if it has one; returns its commitment or null. */
    private suspend fun takeOver(): String? {
        val d = enrolled()
        ownEntry(d)?.let { owns = true; return commitmentOf(it) }
        return try {
            val ts = now()
            val targetSig = d.key.sign(recoveryTargetMessage(scope, d.enrollment.identityHash, ts).toByteArray())
            val target = post("$root/ledger/recovery/target", JSONObject().put("scoping_id", bucket).put("identity_hash", d.enrollment.identityHash)
                .put("device_pub_key", d.key.publicKeyHex).put("idv_attestation_sig", d.enrollment.signatureHex)
                .put("timestamp", ts).put("device_sig", b64(targetSig)))
            val oldId = target.optString("old_submission_id").ifEmpty { return null }
            val kept = commitmentOf(submissions().firstOrNull { it.optString("submission_id") == oldId }) ?: return null
            val env = MessengerCrypto.twoListEnvelope("replace", scope, bucket, d.key, d.enrollment, beacon(),
                payloadJson = payloadJson(kept), oldSubmissionId = oldId)
            val data = env.envelope.getJSONObject("data")
            val approval = enclave.authorizeTwoListRecovery(token(), ledger, scope, "replace", d.key.publicKeyHex, data)
            val co = post("$root/ledger/recovery/cosign", approval)
            val auth = JSONObject(approval.toString()).put("reconciliation_signature", co.get("reconciliation_signature"))
            co.opt("chain_reconciliation_signature")?.takeIf { it != JSONObject.NULL }?.let { auth.put("chain_reconciliation_signature", it) }
            data.put("recovery_authorization", auth)
            submitter.submit(env.envelope)
            published(d, env.submissionId)
            owns = true
            kept
        } catch (e: SealedVaultException) {
            if (e.status == 404) null else throw e // nothing saved by this account yet
        } catch (e: EnrollmentRefusal) {
            if (e.status == 404) null else throw e
        }
    }

    private suspend fun signed(op: String): JSONObject {
        val d = enrolled()
        val ts = now()
        return JSONObject().put("device_pub_key", d.key.publicKeyHex).put("timestamp", ts)
            .put("signature", b64(d.key.sign(keyMessage(domain, op, tenant, bucket, ts).toByteArray())))
    }

    private suspend fun beacon(): TenantBallot.Beacon = submitter.beacon().let { TenantBallot.Beacon(it.getString("hash"), it.optLong("height")) }

    private suspend fun submissions(): List<JSONObject> {
        val out = get("$root/ledger/records/${URLEncoder.encode(bucket, "UTF-8")}")
        val records = when (val r = out.opt("records")) { is String -> JSONObject(r); is JSONObject -> r; else -> JSONObject() }
        val subs = records.optJSONArray("submissions") ?: JSONArray()
        return (0 until subs.length()).mapNotNull { subs.optJSONObject(it) }
    }

    private suspend fun ownEntry(d: Device): JSONObject? {
        val owner = ownerHash(d.key.publicKeyHex, scope)
        return submissions().firstOrNull { it.optString("owner_hash") == owner }
    }

    /** Waits until the gate has published this key's write (or, with null, its withdrawal). */
    private suspend fun published(d: Device, submissionId: String?) {
        repeat(publishTries) {
            delay(waitMs)
            val own = ownEntry(d)
            if (if (submissionId == null) own == null else own?.optString("submission_id") == submissionId) return
        }
        throw SealedVaultException(504, "not_published", "The ledger has not published this yet")
    }

    private suspend fun call(path: String, body: JSONObject) = post("$root/$items/$path", body)

    private suspend fun post(url: String, body: JSONObject): JSONObject = send(Request.Builder().url(url).post(body.toString().toRequestBody(jsonType)).build())
    private suspend fun get(url: String): JSONObject = send(Request.Builder().url(url).get().build())

    private suspend fun send(request: Request): JSONObject = withContext(Dispatchers.IO) {
        http.newCall(request).execute().use { res ->
            val out = runCatching { JSONObject(res.body?.string().orEmpty()) }.getOrDefault(JSONObject())
            if (!res.isSuccessful) throw SealedVaultException(res.code, out.optString("code").ifEmpty { null }, out.optString("error").ifEmpty { "HTTP ${res.code}" })
            out
        }
    }

    companion object {
        fun now() = System.currentTimeMillis() / 1000
        private fun b64(bytes: ByteArray) = Base64.getEncoder().encodeToString(bytes)
        private fun sha256(s: String) = MessageDigest.getInstance("SHA-256").digest(s.toByteArray(Charsets.UTF_8))

        private fun payloadJson(commitment: String) = "{\"content_commitment\":${SealedProgram.jsString(commitment)}}"

        private fun commitmentOf(entry: JSONObject?): String? {
            val p = when (val v = entry?.opt("payload")) { is JSONObject -> v; is String -> runCatching { JSONObject(v) }.getOrNull(); else -> null }
            return p?.optString("content_commitment")?.takeIf { Regex("^[0-9a-f]{64}$").matches(it) }
        }

        /** sealedVault.sealMessage: SHA-256 of the seal statement (it names the sealed vault's commitment), which the key signs. */
        fun sealMessage(domain: String, tenant: String, bucket: String, timestamp: Long, commitment: String, replaces: String?): ByteArray =
            sha256("$domain-vault-seal-v2\u0000$tenant\u0000$bucket\u0000$timestamp\u0000${replaces ?: ""}\u0000$commitment")

        /** sealedVault.commitmentOfSealed: sha256 of the sealed text, the commitment the entry names. */
        fun commitmentOfSealed(sealed: String): String = sha256(sealed).joinToString("") { "%02x".format(it) }

        /** AES-256-GCM under the seal key: base64(iv(12) || ciphertext || tag), bound to the vault's scope (web sealVault). */
        fun sealVault(key: ByteArray, scope: String, vault: JSONObject): String {
            val iv = ByteArray(12).also { java.security.SecureRandom().nextBytes(it) }
            val c = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding")
            c.init(javax.crypto.Cipher.ENCRYPT_MODE, javax.crypto.spec.SecretKeySpec(key, "AES"), javax.crypto.spec.GCMParameterSpec(128, iv))
            c.updateAAD("vault:$scope".toByteArray())
            return b64(iv + c.doFinal(SealedProgram.canonicalValue(vault).toByteArray(Charsets.UTF_8)))
        }

        fun openVault(key: ByteArray, scope: String, sealed: String): JSONObject {
            val b = Base64.getDecoder().decode(sealed)
            if (b.size < 28) throw SealedVaultException(0, "not_openable", "not a sealed vault")
            val c = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding")
            c.init(javax.crypto.Cipher.DECRYPT_MODE, javax.crypto.spec.SecretKeySpec(key, "AES"), javax.crypto.spec.GCMParameterSpec(128, b, 0, 12))
            c.updateAAD("vault:$scope".toByteArray())
            val plain = runCatching { c.doFinal(b, 12, b.size - 12) }.getOrElse { throw SealedVaultException(0, "not_openable", "This vault was not sealed under this account's key") }
            return JSONObject(String(plain, Charsets.UTF_8))
        }

        const val ITEM_CONTRACT = "shystore-item-v1"
        const val GRANT_CONTRACT = "shyware-grant-v1"
        const val MAIL_CONTRACT = "shymail-v1"
        private const val GRANT_PURPOSE = "recipient"

        /** An ML-KEM-768 key from its 64-byte seed (d || z), as web mailKeysFromSeed. */
        class MailKeys(seed: ByteArray) {
            init { require(seed.size == 64) { "an ML-KEM-768 seed is 64 bytes" } }
            private val kem = org.bouncycastle.crypto.params.MLKEMPrivateKeyParameters(org.bouncycastle.crypto.params.MLKEMParameters.ml_kem_768, seed)
            val kemPubHex: String = kem.publicKey.joinToString("") { "%02x".format(it) }
            fun decapsulate(cipherText: ByteArray): ByteArray = org.bouncycastle.crypto.kems.MLKEMExtractor(kem).extractSecret(cipherText)
        }
        /** A sealed item's id and key (web grants newItem). */
        class Item(val id: String, val key: ByteArray)
        class OwnItem(val item: Item, val entry: JSONObject)

        private fun sha512(label: String, key: ByteArray) = MessageDigest.getInstance("SHA-512").digest(label.toByteArray(Charsets.UTF_8) + key)
        private fun hex(b: ByteArray) = b.joinToString("") { "%02x".format(it) }
        private fun unhex(s: String) = ByteArray(s.length / 2) { s.substring(2 * it, 2 * it + 2).toInt(16).toByte() }

        private fun sha256Hex(b: ByteArray) = hex(MessageDigest.getInstance("SHA-256").digest(b))
        private fun randomBytes(n: Int) = ByteArray(n).also { java.security.SecureRandom().nextBytes(it) }

        /** web grants.grantSigner: the owner's grant-signing key, from its own key. */
        fun grantSigner(ownerKey: ByteArray): VoterKey = VoterKey.fromSeedHex(hex(sha512("shyware-grant-signer-v1\u0000", ownerKey).copyOf(32)))
        /** web grants.addressOf: sha256 of the ML-KEM-768 public key, hex. */
        fun addressOf(kemPubHex: String) = sha256Hex(unhex(kemPubHex))
        fun itemScope(scope: String) = "$scope/item"
        fun itemKeyScope(scope: String, itemId: String) = "$scope/item-key/$itemId"
        fun grantScope(scope: String, itemId: String) = "$scope/grant/$itemId"
        fun answerScope(scope: String, itemId: String) = "$scope/answer/$itemId"
        fun newItem() = Item(hex(randomBytes(32)), randomBytes(32))

        /** web grants.sealItem: the entry sealed once, its key wrapped for the owner, the signer named. */
        fun sealItem(ownerKey: ByteArray, scope: String, item: Item, entry: JSONObject): String {
            val body = JSONObject().put("v", ITEM_CONTRACT).put("item_id", item.id).put("signer", grantSigner(ownerKey).publicKeyHex)
                .put("ct", sealVault(item.key, itemScope(scope), entry))
                .put("key", sealVault(ownerKey, itemKeyScope(scope, item.id), JSONObject().put("item_key", hex(item.key))))
            return b64(body.toString().toByteArray(Charsets.UTF_8))
        }
        /** web grants.itemOf: the item's outer fields, or null. */
        fun itemOf(sealed: String): JSONObject? = runCatching { JSONObject(String(Base64.getDecoder().decode(sealed), Charsets.UTF_8)) }.getOrNull()
            ?.takeIf { it.optString("v") == ITEM_CONTRACT && Regex("^[0-9a-f]{64}$").matches(it.optString("item_id")) }
        /** web grants.openOwnItem. */
        fun openOwnItem(ownerKey: ByteArray, scope: String, sealed: String): OwnItem {
            val o = itemOf(sealed) ?: throw SealedVaultException(0, "not_openable", "This entry is not a sealed item")
            val id = o.getString("item_id")
            val key = unhex(openVault(ownerKey, itemKeyScope(scope, id), o.getString("key")).getString("item_key"))
            return OwnItem(Item(id, key), openVault(key, itemScope(scope), o.getString("ct")))
        }

        /** web grants.grantMessage: the bytes a grant's signature covers. */
        fun grantMessage(g: JSONObject): ByteArray = sha256(listOf(GRANT_CONTRACT, g.getString("grant_id"), g.getString("scope"), g.getString("item_id"),
            g.getString("grantee"), g.getString("purpose"), g.getLong("issued_at").toString(), sha256Hex(g.getString("wrap").toByteArray(Charsets.UTF_8))).joinToString("\u0000"))
        /** web grants.makeGrant: the item granted to the holder of granteeKemPubHex. */
        fun makeGrant(ownerKey: ByteArray, scope: String, item: Item, granteeKemPubHex: String, purpose: String, issuedAt: Long = now()): JSONObject {
            val signer = grantSigner(ownerKey)
            val wrap = b64(sealMail(granteeKemPubHex, grantScope(scope, item.id), JSONObject().put("text", hex(item.key))).toString().toByteArray(Charsets.UTF_8))
            val g = JSONObject().put("v", GRANT_CONTRACT).put("grant_id", hex(randomBytes(16))).put("scope", scope).put("item_id", item.id)
                .put("grantee", addressOf(granteeKemPubHex)).put("purpose", purpose.take(80)).put("issued_at", issuedAt).put("wrap", wrap).put("signer", signer.publicKeyHex)
            return g.put("sig", b64(signer.sign(grantMessage(g))))
        }
        /** web grants.openGrant: the item key, with the grantee's directory keys. */
        fun openGrant(keys: MailKeys, g: JSONObject): ByteArray {
            val payload = runCatching { JSONObject(String(Base64.getDecoder().decode(g.getString("wrap")), Charsets.UTF_8)) }.getOrNull()
            val m = payload?.let { openMail(keys, grantScope(g.getString("scope"), g.getString("item_id")), it) }
            val k = m?.optString("text").orEmpty()
            if (!Regex("^[0-9a-f]{64}$").matches(k)) throw SealedVaultException(0, "not_openable", "This grant was not sealed to this key")
            return unhex(k)
        }
        /** web grants.directoryMessage: what a grantee's directory owner key signs to publish its key. */
        fun directoryMessage(scope: String, kemPubHex: String, ownerPubHex: String, timestamp: Long) =
            sha256("shyware-grant-directory-v1\u0000$scope\u0000$kemPubHex\u0000$ownerPubHex\u0000$timestamp")
        /**
         * A grantee's directory keys from its own key (web sealedVault recipientKeys): the ML-KEM-768 key
         * grants are sealed to, the ML-DSA-65 key that signs directory and access requests, the address.
         */
        class RecipientKeys(val kem: MailKeys, val owner: VoterKey) {
            val ownerPubHex: String get() = owner.publicKeyHex
            val address: String get() = addressOf(kem.kemPubHex)
        }
        fun recipientKeys(sealKey: ByteArray) = RecipientKeys(MailKeys(sha512("shyware-store-recipient-kem-v1\u0000", sealKey)),
            VoterKey.fromSeedHex(hex(sha512("shyware-store-recipient-owner-v1\u0000", sealKey).copyOf(32))))
        fun revokeMessage(scope: String, grantId: String, timestamp: Long) = sha256("shyware-grant-revoke-v1\u0000$scope\u0000$grantId\u0000$timestamp")
        fun accessMessage(scope: String, address: String, timestamp: Long) = sha256("shyware-grant-access-v1\u0000$scope\u0000$address\u0000$timestamp")
        fun answerMessage(scope: String, itemId: String, sealed: String, timestamp: Long) =
            sha256("shyware-grant-answer-v1\u0000$scope\u0000$itemId\u0000${sha256Hex(sealed.toByteArray(Charsets.UTF_8))}\u0000$timestamp")

        private fun mailKey(secret: ByteArray, scope: String): javax.crypto.spec.SecretKeySpec {
            val out = ByteArray(32)
            org.bouncycastle.crypto.generators.HKDFBytesGenerator(org.bouncycastle.crypto.digests.SHA256Digest()).apply {
                init(org.bouncycastle.crypto.params.HKDFParameters(secret, ByteArray(0), "shymail-key-v1\u0000$scope".toByteArray(Charsets.UTF_8)))
            }.generateBytes(out, 0, 32)
            return javax.crypto.spec.SecretKeySpec(out, "AES")
        }

        /** web sealMail: a fresh encapsulation to the key, AES-256-GCM under HKDF of the secret, bound to the scope. */
        fun sealMail(kemPubHex: String, scope: String, message: JSONObject): JSONObject {
            val sealed = org.bouncycastle.crypto.kems.MLKEMGenerator(java.security.SecureRandom())
                .generateEncapsulated(org.bouncycastle.crypto.params.MLKEMPublicKeyParameters(org.bouncycastle.crypto.params.MLKEMParameters.ml_kem_768, unhex(kemPubHex)))
            val iv = ByteArray(12).also { java.security.SecureRandom().nextBytes(it) }
            val c = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding")
            c.init(javax.crypto.Cipher.ENCRYPT_MODE, mailKey(sealed.secret, scope), javax.crypto.spec.GCMParameterSpec(128, iv))
            c.updateAAD(scope.toByteArray(Charsets.UTF_8))
            val ct = c.doFinal(message.toString().toByteArray(Charsets.UTF_8))
            return JSONObject().put("v", MAIL_CONTRACT).put("kem_ct", b64(sealed.encapsulation)).put("iv", b64(iv)).put("ct", b64(ct))
        }

        /** web openMail: the message, or null when it isn't for these keys. */
        fun openMail(keys: MailKeys, scope: String, payload: JSONObject): JSONObject? = runCatching {
            if (payload.optString("v") != MAIL_CONTRACT) return null
            val d = Base64.getDecoder()
            val c = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding")
            c.init(javax.crypto.Cipher.DECRYPT_MODE, mailKey(keys.decapsulate(d.decode(payload.getString("kem_ct"))), scope),
                javax.crypto.spec.GCMParameterSpec(128, d.decode(payload.getString("iv"))))
            c.updateAAD(scope.toByteArray(Charsets.UTF_8))
            JSONObject(String(c.doFinal(d.decode(payload.getString("ct"))), Charsets.UTF_8)).takeIf { it.opt("text") is String }
        }.getOrNull()

        /** sealedVault.keyMessage: what the key signs to open or erase. */
        fun keyMessage(domain: String, op: String, tenant: String, bucket: String, timestamp: Long) = "$domain-vault-$op-v1:$tenant:$bucket:$timestamp"

        /** twoListClient.ownerHash: the owner_hash on the key's List 1 entry. */
        fun ownerHash(devicePubHex: String, scope: String): String =
            sha256("two-list-owner:$devicePubHex:$scope").joinToString("") { "%02x".format(it) }

        /** twoListClient.recoveryTargetMessage. */
        fun recoveryTargetMessage(scope: String, identityHash: String, timestamp: Long) = "shyware-recovery-target:v1:$scope:$identityHash:$timestamp"
    }
}

class SealedVaultException(val status: Int, val code: String?, message: String) : Exception(message)
