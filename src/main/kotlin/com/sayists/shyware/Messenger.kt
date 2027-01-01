package com.sayists.shyware

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONObject
import java.net.URLEncoder
import java.security.MessageDigest
import java.security.SecureRandom
import java.time.Instant
import java.util.Base64
import java.util.concurrent.ConcurrentHashMap
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * The device side of a messenger on the shychat core, byte-compatible with the
 * web SDK's clients/messenger (the server side is @shyware/sdk
 * adapters/server/tenantChat).
 *
 * A conversation is a mailbox on the ledger, opened by the tenant authority.
 * Each message is its own List 1 record: a fresh ML-DSA-65 key and a fresh
 * 32-byte message nonce, enrolled for the signed-in account by the enclave
 * (/enroll/oidc) with an identity hash over the nonce, so the ledger can't tell
 * which messages share a sender. The payload is sealed on the device
 * (AES-256-GCM under the conversation key, AAD = the scope string); the
 * sender's name and clock travel inside the ciphertext.
 *
 * Write-only by default: [send] drops the message key. keep = true returns the
 * seed and enrollment for [unsend].
 */
object MessengerCrypto {
    const val CONTRACT = "shychat-message-v1"
    private val rng = SecureRandom()

    fun scope(tenant: String, conversationId: String) = "$tenant/chat/$conversationId"

    data class Message(val text: String, val from: String, val at: String)

    /** Seals {text, from, at} (or {text} for a title) under a 32-byte key; returns {v, iv, ct}. */
    fun seal(key: ByteArray, scope: String, message: JSONObject): JSONObject {
        require(key.size == 32) { "A conversation key is 32 bytes" }
        val iv = ByteArray(12).also { rng.nextBytes(it) }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, iv))
        cipher.updateAAD(scope.toByteArray())
        val ct = cipher.doFinal(message.toString().toByteArray())
        val b64 = Base64.getEncoder()
        return JSONObject().put("v", CONTRACT).put("iv", b64.encodeToString(iv)).put("ct", b64.encodeToString(ct))
    }

    /** Opens a sealed payload, or null when it isn't this conversation's. */
    fun open(key: ByteArray, scope: String, payload: JSONObject?): JSONObject? {
        if (payload == null || payload.optString("v") != CONTRACT) return null
        return runCatching {
            val d = Base64.getDecoder()
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, d.decode(payload.getString("iv"))))
            cipher.updateAAD(scope.toByteArray())
            JSONObject(String(cipher.doFinal(d.decode(payload.getString("ct"))))).takeIf { it.opt("text") is String }
        }.getOrNull()
    }

    private fun sha256Hex(bytes: ByteArray) = MessageDigest.getInstance("SHA-256").digest(bytes).toHex()

    /** What the device signs for one write (web twoListClient deviceMessage). */
    fun deviceMessage(op: String, nonceHex: String, scope: String, payloadJson: String?) =
        "$op:$nonceHex:$scope:${payloadJson?.let { sha256Hex(it.toByteArray()) } ?: ""}"

    data class Envelope(val envelope: JSONObject, val submissionId: String)

    /** One chat write: op "submit" (with payloadJson) or "withdraw" (with oldSubmissionId). */
    fun envelope(op: String, tenant: String, conversationId: String, key: VoterKey, enrollment: ScopeAttestation,
                 beacon: TenantBallot.Beacon, payloadJson: String? = null, oldSubmissionId: String? = null,
                 nonceHex: String = ByteArray(32).also { rng.nextBytes(it) }.toHex()): Envelope {
        require(op == "submit" || op == "withdraw") { "op must be submit or withdraw" }
        return twoListEnvelope(op, scope(tenant, conversationId), conversationId, key, enrollment, beacon, payloadJson, oldSubmissionId, nonceHex)
    }

    /**
     * One write to any two-list core (web twoListClient buildEnvelope): op "submit" (payloadJson),
     * "replace" (payloadJson + oldSubmissionId) or "withdraw" (oldSubmissionId). scope is
     * "<tenant>/<core>/<scopingId>".
     */
    fun twoListEnvelope(op: String, scope: String, scopingId: String, key: VoterKey, enrollment: ScopeAttestation,
                        beacon: TenantBallot.Beacon, payloadJson: String? = null, oldSubmissionId: String? = null,
                        nonceHex: String = ByteArray(32).also { rng.nextBytes(it) }.toHex()): Envelope {
        require(op == "submit" || op == "replace" || op == "withdraw") { "op must be submit, replace or withdraw" }
        require((op == "withdraw") == (payloadJson == null)) { "submit and replace carry a payload, withdraw none" }
        require(op == "submit" || oldSubmissionId?.matches(Regex("^[0-9a-f]{64}$")) == true) { "$op needs oldSubmissionId" }
        val nonce = nonceHex
        val beaconHash = beacon.hash.lowercase()
        val sig = key.sign(deviceMessage(op, nonce, scope, payloadJson).toByteArray())
        val data = JSONObject()
            .put("scoping_id", scopingId)
            .put("device_pub_key", key.publicKeyHex)
            .put("identity_hash", enrollment.identityHash)
            .put("idv_attestation_sig", enrollment.signatureHex)
            .put("submission_nonce", nonce)
            .put("beacon_block_hash", beaconHash)
            .put("beacon_block_height", beacon.height)
            .put("device_sig", Base64.getEncoder().encodeToString(sig))
        payloadJson?.let { data.put("payload_json", it) }
        if (op != "submit") data.put("old_submission_id", oldSubmissionId)
        return Envelope(JSONObject().put("op", op).put("data", data), TenantBallot.submissionId(beaconHash, nonce))
    }
}

/** A message this device sent and chose to keep (send(keep = true)), for [Messenger.unsend]. */
data class KeptMessage(val submissionId: String, val seedHex: String, val enrollment: ScopeAttestation)

data class Conversation(val id: String, val titleSealed: JSONObject?, val createdAt: String?)

data class ChatMessage(val submissionId: String, val text: String, val from: String, val at: String)

class MessengerException(val status: Int, val code: String?, message: String) : Exception(message)

/**
 * Messenger(tenant, ledger, gateBase, apiBase, idToken, headers)
 *   tenant    the tenant on the shared ledger (shyconfig app.id)
 *   ledger    the ledger's name at the enclave ("community")
 *   gateBase  the enclave's URL
 *   apiBase   the consumer server's messenger prefix, e.g. https://scytale.fyi/api/messenger;
 *             its ledger routes are at "$apiBase/ledger" and get no account headers
 *   idToken   the signed-in account's OIDC ID token (auth.oidc)
 *   headers   the consumer server's auth headers (conversations, keys)
 */
class Messenger(
    private val tenant: String,
    private val ledger: String,
    gateBase: String,
    apiBase: String,
    private val idToken: suspend () -> String,
    private val headers: suspend () -> Map<String, String>,
    private val http: OkHttpClient = OkHttpClient(),
    writeOnly: suspend () -> Boolean = { false },
    /** This phone as a registered device of the tenant: signs every write, registers before the first. */
    device: TenantDevice? = null,
) {
    private val gate = gateBase.trimEnd('/')
    private val root = apiBase.trimEnd('/')
    /** Messages go out through the one submitter: a dispatch of kind "chat" (the ledger routes take no account headers). */
    val submitter = TwoListSubmitter("$root/ledger", "chat", http, writeOnly = writeOnly, device = device)
    private suspend fun submitEntry(envelope: JSONObject) = try { submitter.submit(envelope) } catch (e: TwoListRefusal) {
        throw MessengerException(e.status, e.code, e.body.optString("error").ifEmpty { "HTTP ${e.status}" })
    }
    private val keys = ConcurrentHashMap<String, ByteArray>()
    private val jsonType = "application/json".toMediaType()
    private val idPattern = Regex("^[A-Za-z0-9._:-]{1,128}$")

    private fun checkId(id: String) = id.also { require(idPattern.matches(it)) { "Invalid conversation id" } }
    private fun enc(s: String) = URLEncoder.encode(s, "UTF-8")

    private suspend fun call(method: String, url: String, body: JSONObject? = null, auth: Boolean = true): JSONObject {
        val extra = if (auth) headers() else emptyMap()
        return withContext(Dispatchers.IO) {
            val builder = Request.Builder().url(url)
            extra.forEach { (k, v) -> builder.header(k, v) }
            builder.method(method, body?.toString()?.toRequestBody(jsonType))
            http.newCall(builder.build()).execute().use { res ->
                val text = res.body?.string().orEmpty()
                val out = runCatching { JSONObject(text) }.getOrNull() ?: JSONObject()
                if (!res.isSuccessful) throw MessengerException(res.code, out.optString("code").ifEmpty { null }, out.optString("error").ifEmpty { "HTTP ${res.code}" })
                out
            }
        }
    }

    private suspend fun keyOf(id: String): ByteArray = keys[checkId(id)]
        ?: Base64.getDecoder().decode(call("GET", "$root/conversations/${enc(id)}/key").getString("key")).also {
            require(it.size == 32) { "A conversation key is 32 bytes" }
            keys[id] = it
        }

    private fun conversationOf(o: JSONObject) = Conversation(o.getString("id"), o.optJSONObject("title_sealed"), o.optString("created_at").ifEmpty { null })

    /** The conversations this account is a member of. */
    suspend fun listConversations(): List<Conversation> {
        val arr = call("GET", "$root/conversations").optJSONArray("conversations") ?: return emptyList()
        return (0 until arr.length()).map { conversationOf(arr.getJSONObject(it)) }
    }

    /** Opens a conversation with this account as its first member. */
    suspend fun createConversation(title: String? = null): Conversation {
        val c = conversationOf(call("POST", "$root/conversations", JSONObject()).getJSONObject("conversation"))
        if (!title.isNullOrBlank()) setTitle(c.id, title)
        return c
    }

    /** A member's invite code (anyone holding it can join). */
    suspend fun invite(id: String): String = call("POST", "$root/conversations/${enc(checkId(id))}/invite", JSONObject()).getString("code")

    suspend fun join(code: String): Conversation = conversationOf(call("POST", "$root/conversations/join", JSONObject().put("code", code)).getJSONObject("conversation"))

    /** Leaves; the server forgets this account's membership. Its messages stay. */
    suspend fun leave(id: String) {
        call("POST", "$root/conversations/${enc(checkId(id))}/leave", JSONObject())
        keys.remove(id)
    }

    /** The title, sealed under the conversation key. */
    suspend fun setTitle(id: String, title: String) {
        val sealed = MessengerCrypto.seal(keyOf(id), MessengerCrypto.scope(tenant, id) + "#title", JSONObject().put("text", title.take(200)))
        call("PUT", "$root/conversations/${enc(id)}/title", JSONObject().put("title_sealed", sealed))
    }

    suspend fun titleOf(c: Conversation): String? =
        c.titleSealed?.let { MessengerCrypto.open(keyOf(c.id), MessengerCrypto.scope(tenant, c.id) + "#title", it)?.optString("text") }

    private suspend fun beacon(): TenantBallot.Beacon =
        call("GET", "$root/ledger/beacon", auth = false).let { TenantBallot.Beacon(it.getString("hash"), it.optString("height").toLong()) }

    private suspend fun enroll(id: String, key: VoterKey, nonce: String): ScopeAttestation =
        TenantEnrollmentClient(gate, http).enrollWithAccount(idToken(), key.publicKeyHex, MessengerCrypto.scope(tenant, id), ledger, nonce)

    data class Sent(val submissionId: String, val at: String, val kept: KeptMessage? = null)

    /** Sends one message: fresh key and nonce, enrolled, sealed, signed and queued for the gate. */
    suspend fun send(conversationId: String, text: String, from: String = "", keep: Boolean = false): Sent {
        checkId(conversationId)
        require(text.isNotBlank() && text.toByteArray().size <= 16 * 1024) { "A message is 1 to 16 KiB of text" }
        val convKey = keyOf(conversationId)
        val device = VoterKey.random()
        // The message is enrolled for its own public id, so the same sign-in
        // recomputes its identity on any device (POST /entry/owner).
        val b = beacon()
        val nonce = ByteArray(32).also { SecureRandom().nextBytes(it) }.toHex()
        val enrollment = enroll(conversationId, device, TenantBallot.submissionId(b.hash.lowercase(), nonce))
        val at = Instant.now().toString()
        val scope = MessengerCrypto.scope(tenant, conversationId)
        val payload = MessengerCrypto.seal(convKey, scope, JSONObject().put("text", text).put("from", from.take(80)).put("at", at))
        val env = MessengerCrypto.envelope("submit", tenant, conversationId, device, enrollment, b, payloadJson = payload.toString(), nonceHex = nonce)
        submitEntry(env.envelope)
        return Sent(env.submissionId, at, if (keep) KeptMessage(env.submissionId, device.seedHex(), enrollment) else null)
    }

    /** Withdraws a message this device kept the key for. */
    suspend fun unsend(conversationId: String, kept: KeptMessage) {
        val env = MessengerCrypto.envelope("withdraw", tenant, checkId(conversationId), VoterKey.fromSeedHex(kept.seedHex), kept.enrollment,
            beacon(), oldSubmissionId = kept.submissionId)
        submitEntry(env.envelope)
    }

    /** The conversation's published messages, opened, by the sender's clock. */
    suspend fun read(conversationId: String): List<ChatMessage> {
        val key = keyOf(conversationId)
        val scope = MessengerCrypto.scope(tenant, conversationId)
        val out = call("GET", "$root/ledger/records/${enc(conversationId)}", auth = false)
        val records = when (val r = out.opt("records")) { is String -> JSONObject(r); is JSONObject -> r; else -> return emptyList() }
        val subs = records.optJSONArray("submissions") ?: return emptyList()
        return (0 until subs.length()).mapNotNull { i ->
            val s = subs.getJSONObject(i)
            val payload = s.optJSONObject("payload") ?: s.optString("payload_json").takeIf { it.isNotEmpty() }?.let { runCatching { JSONObject(it) }.getOrNull() }
            MessengerCrypto.open(key, scope, payload)?.let { m ->
                ChatMessage(s.getString("submission_id"), m.getString("text"), m.optString("from"), m.optString("at"))
            }
        }.sortedWith(compareBy({ it.at }, { it.submissionId }))
    }
}
