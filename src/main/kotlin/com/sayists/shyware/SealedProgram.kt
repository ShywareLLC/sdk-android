package com.sayists.shyware

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONArray
import org.json.JSONObject
import java.security.MessageDigest
import java.util.Base64

/**
 * The phone half of a sealed commitment program (the web SDK's
 * adapters/server/sealedProgram): Vau's contracts, Yard's lots. Wiring only,
 * over [BallotWallet]: a sealed ballot per person per item, then the terms
 * behind it signed by the same key and posted to `/api/<items>/:id/terms`;
 * the person's own read by the key, or (no key on this phone) through the
 * reconciling authority. A config declares only its domain ("vau", "yard"),
 * its route noun ("contracts", "lots") and its terms fields.
 *
 * `sealed = false` is the server's public mode (Book's order book): the ballot's
 * choice is in the clear on the chain and the terms are checked against it, so
 * no salt is sent.
 *
 * No sign-in header goes with terms or reads: the ballot key authorizes them.
 *
 * An item whose recipient is an org (the server's recipient "org": a Vau lender, a Yard seller)
 * gets its terms sealed here, once, under this account's own key ([ownerKey]: the split key from
 * sign-in or Didit, nothing stored), and granted to the org's address; the platform keeps
 * ciphertext. [recipient] says who can open an item, for the screen to show before committing;
 * [mine] opens the terms and the org's answers on this phone.
 */
class SealedProgram(
    private val domain: String,
    private val items: String,
    private val tenant: String,
    private val apiBase: String,
    val wallet: BallotWallet,
    private val http: OkHttpClient,
    private val sealed: Boolean = true,
    private val ownerKey: (suspend () -> ByteArray)? = null,
) {
    class Refused(message: String, val status: Int, val code: String?) : Exception(message)

    /**
     * Commits (or changes the commitment) to `choice` with `terms` (the config's fields, flat:
     * strings, whole numbers, booleans or null; `choice` is among them under the config's own key).
     * Casts / changes / recovers the sealed ballot, waits for the ledger to publish it, then
     * hands the operator the terms signed by the ballot's key. Returns the server's answer.
     */
    suspend fun commit(itemId: String, choice: String, terms: Map<String, Any?>): JSONObject {
        if (!wallet.didit.verified) throw IllegalStateException("Verify with Didit on this phone first.")
        val (ballot, _) = wallet.cast(itemId, listOf(choice), sealed = sealed)
        if (!wallet.released(itemId, ballot.submissionId)) throw IllegalStateException("The ledger hasn't published it yet. Try again shortly.")
        val key = wallet.key(itemId)
        val sig = key.sign(termsMessage(domain, tenant, itemId, ballot.submissionId, terms))
        val rcpt = recipient(itemId)
        if (rcpt.optString("kind") == "org") {
            val owner = (ownerKey ?: throw IllegalStateException("This item's terms are sealed to an org: give SealedProgram an ownerKey.")).invoke()
            val kemPub = rcpt.optString("kem_pub").ifEmpty { throw IllegalStateException("This org has no recipient key yet.") }
            val scope = termsScope(tenant, domain, itemId)
            val proof = JSONObject().put("voter_pub_key", key.publicKeyHex).put("signature", Base64.getEncoder().encodeToString(sig))
            val entry = JSONObject().put("terms", JSONObject(terms.mapValues { it.value ?: JSONObject.NULL })).put("salt", ballot.sealed!!.salt).put("proof", proof)
            val item = SealedVault.newItem()
            val sealedItem = SealedVault.sealItem(owner, scope, item, entry)
            val grant = SealedVault.makeGrant(owner, scope, item, kemPub, "$domain terms")
            val outer = key.sign(sealedTermsMessage(domain, tenant, itemId, ballot.submissionId, sealedItem, grant.getString("grant_id")))
            return post("/api/$items/${enc(itemId)}/terms", JSONObject().put("voter_pub_key", key.publicKeyHex).put("ballot_id", ballot.submissionId)
                .put("sealed", sealedItem).put("grant", grant).put("signature", Base64.getEncoder().encodeToString(outer)))
        }
        val body = JSONObject().put("voter_pub_key", key.publicKeyHex).put("ballot_id", ballot.submissionId)
        if (sealed) body.put("salt", ballot.sealed!!.salt)
        for ((k, v) in terms) body.put(k, v ?: JSONObject.NULL)
        body.put("signature", Base64.getEncoder().encodeToString(sig))
        return post("/api/$items/${enc(itemId)}/terms", body)
    }

    /**
     * The person's own entry: with this item's key when this phone holds it; otherwise (write-only,
     * reinstalled, new phone) through the reconciling authority, which needs Didit on this phone and a
     * safe country. Null when there is none (or no way to ask).
     */
    suspend fun mine(itemId: String): JSONObject? = runCatching { mineRaw(itemId)?.let { openedMine(itemId, it) } }.getOrNull()

    /** Who can open this item's terms: {kind: "org", org_id, name, address, operator_is_recipient} or {kind: "operator"}. */
    suspend fun recipient(itemId: String): JSONObject = get("/api/$items/${enc(itemId)}").optJSONObject("recipient") ?: JSONObject().put("kind", "operator")

    // An org item's reply carries the sealed terms and the org's answers: open both with this account's key.
    private suspend fun openedMine(itemId: String, out: JSONObject): JSONObject {
        val sealedItem = out.optString("sealed").ifEmpty { return out }
        val owner = ownerKey?.invoke() ?: return out
        val scope = termsScope(tenant, domain, itemId)
        val own = SealedVault.openOwnItem(owner, scope, sealedItem)
        val answers = JSONArray()
        val list = out.optJSONArray("answers") ?: JSONArray()
        for (i in 0 until list.length()) {
            val a = list.optJSONObject(i) ?: continue
            runCatching { SealedVault.openVault(own.item.key, SealedVault.answerScope(scope, own.item.id), a.optString("sealed")) }.getOrNull()
                ?.let { answers.put(it.put("created_at", a.opt("created_at"))) }
        }
        return JSONObject(out.toString()).apply { remove("sealed"); put("terms", own.entry.optJSONObject("terms")); put("answers", answers) }
    }

    private suspend fun mineRaw(itemId: String): JSONObject? = run {
        val key = wallet.keys.existing(itemId)
        if (key != null) {
            val ts = System.currentTimeMillis() / 1000
            val sig = key.sign(mineMessage(domain, tenant, itemId, ts).toByteArray(Charsets.UTF_8))
            post("/api/$items/${enc(itemId)}/mine", JSONObject().put("voter_pub_key", key.publicKeyHex).put("timestamp", ts)
                .put("signature", Base64.getEncoder().encodeToString(sig)))
        } else if (wallet.didit.verified) {
            post("/api/$items/${enc(itemId)}/mine/recovered", wallet.recoveryRequest(itemId))
        } else null
    }

    /** A request signed by this item's ballot key over `message(timestamp)` (Yard's disputes). Null without the key. */
    suspend fun signedByKey(itemId: String, path: String, message: (Long) -> String, fields: Map<String, Any?>): JSONObject? {
        val key = wallet.keys.existing(itemId) ?: return null
        val ts = System.currentTimeMillis() / 1000
        val sig = key.sign(message(ts).toByteArray(Charsets.UTF_8))
        val body = JSONObject().put("voter_pub_key", key.publicKeyHex).put("timestamp", ts).put("signature", Base64.getEncoder().encodeToString(sig))
        for ((k, v) in fields) body.put(k, v ?: JSONObject.NULL)
        return post(path, body)
    }

    private fun enc(s: String) = java.net.URLEncoder.encode(s, "UTF-8")

    private suspend fun get(path: String): JSONObject = send(Request.Builder().url(apiBase + path).get().build())
    private suspend fun post(path: String, body: JSONObject): JSONObject =
        send(Request.Builder().url(apiBase + path).post(body.toString().toRequestBody("application/json".toMediaType())).build())
    private suspend fun send(req: Request): JSONObject = withContext(Dispatchers.IO) {
        http.newCall(req).execute().use { r ->
            val text = r.body?.string().orEmpty()
            val json = runCatching { JSONObject(text) }.getOrElse { JSONObject() }
            if (!r.isSuccessful) throw Refused(json.optString("error").ifEmpty { "HTTP ${r.code}" }, r.code, json.optString("code").ifEmpty { null })
            json
        }
    }

    companion object {
        /** JSON.stringify of a string, as JavaScript writes it. */
        fun jsString(s: String): String = buildString {
            append('"')
            for (c in s) when {
                c == '"' -> append("\\\"")
                c == '\\' -> append("\\\\")
                c == '\b' -> append("\\b")
                c == '\u000C' -> append("\\f")
                c == '\n' -> append("\\n")
                c == '\r' -> append("\\r")
                c == '\t' -> append("\\t")
                c < ' ' -> append("\\u%04x".format(c.code))
                else -> append(c)
            }
            append('"')
        }

        /** ballotRules.canonical of flat terms: sorted keys; strings, whole numbers, booleans, null. */
        fun canonical(terms: Map<String, Any?>): String {
            require(terms.values.all { it == null || it is String || it is Int || it is Long || it is Boolean }) { "terms hold strings, whole numbers, booleans or null" }
            return canonicalValue(terms)
        }

        /**
         * ballotRules.canonical of any JSON value: objects with keys sorted as JavaScript sorts them
         * (UTF-16 code units, which is String's order), arrays in order, strings as JSON.stringify
         * writes them, whole numbers, booleans and null. Maps, lists, JSONObject and JSONArray.
         */
        fun canonicalValue(value: Any?): String = when (value) {
            null, JSONObject.NULL -> "null"
            is String -> jsString(value)
            is Int, is Long, is Short, is Byte -> value.toString()
            is Boolean -> value.toString()
            is JSONObject -> canonicalValue(value.keys().asSequence().associateWith { value.opt(it) })
            is JSONArray -> canonicalValue((0 until value.length()).map { value.opt(it) })
            is Map<*, *> -> value.keys.map { requireNotNull(it as? String) { "object keys are strings" } }.sorted()
                .joinToString(",", "{", "}") { k -> jsString(k) + ":" + canonicalValue(value[k]) }
            is List<*> -> value.joinToString(",", "[", "]") { canonicalValue(it) }
            else -> throw IllegalArgumentException("canonical JSON holds objects, arrays, strings, whole numbers, booleans or null")
        }

        /** sealedProgram.termsMessage: what the ballot key signs to hand over its terms. */
        fun termsMessage(domain: String, tenant: String, pollId: String, ballotId: String, terms: Map<String, Any?>): ByteArray =
            MessageDigest.getInstance("SHA-256").digest("$domain-commitment-terms-v1\u0000$tenant\u0000$pollId\u0000$ballotId\u0000${canonical(terms)}".toByteArray(Charsets.UTF_8))

        /** sealedProgram.termsScope: an org item's terms scope (item seal and grant). */
        fun termsScope(tenant: String, domain: String, pollId: String) = "$tenant/$domain/$pollId/terms"

        /** sealedProgram.sealedTermsMessage: what the ballot key signs over the sealed terms and their grant. */
        fun sealedTermsMessage(domain: String, tenant: String, pollId: String, ballotId: String, sealed: String, grantId: String): ByteArray {
            val sha = MessageDigest.getInstance("SHA-256")
            val itemHash = sha.digest(sealed.toByteArray(Charsets.UTF_8)).joinToString("") { "%02x".format(it) }
            return MessageDigest.getInstance("SHA-256").digest("$domain-sealed-terms-v1\u0000$tenant\u0000$pollId\u0000$ballotId\u0000$itemHash\u0000$grantId".toByteArray(Charsets.UTF_8))
        }

        /** sealedProgram.mineMessage: what the ballot key signs to read its own entry back. */
        fun mineMessage(domain: String, tenant: String, pollId: String, timestamp: Long) = "$domain-mine-v1:$tenant:$pollId:$timestamp"
    }
}
