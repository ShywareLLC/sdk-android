package com.sayists.shyware

import okhttp3.OkHttpClient
import org.bouncycastle.crypto.kems.MLKEMExtractor
import org.bouncycastle.crypto.params.MLKEMParameters
import org.bouncycastle.crypto.params.MLKEMPrivateKeyParameters
import org.json.JSONObject
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64

/**
 * A key split between the IDV enclave and the tenant's reconciling authority, so neither alone
 * holds it, re-derived on any device from the config's identity check (web clients/utilities/splitKey.js).
 *
 *  1. The enclave (POST /split-key, Oblivious HTTP only) answers its half and a five-minute ticket
 *     naming the person by a pseudonym it keys per scope, for a one-time ML-KEM-768 key made here.
 *  2. The RA (its server's /wire-half, no sign-in) checks the ticket and returns its half sealed to
 *     that one-time key.
 *  3. key = sha256(label || enclave half || RA half).
 *  4. With a passkey factor ([OwnerFactor]): owner key = sha256("shyware-owner-key-v1\0" || key || F).
 *
 * Scopes: "<tenant>/notes/wire" (a person's wire key, [NotesClient]) and
 * "<tenant>/store/<bucket>/seal" (a store's default sealer, [SealedVault]).
 */
object SplitKey {
    const val STORE_SEAL_LABEL = "shyware-store-seal-key-v1\u0000"
    private const val RA_SEAL = "shynotes-wire-ra-seal-v1\u0000"
    private const val KEM_CIPHERTEXT_BYTES = 1088

    fun storeSealScope(tenant: String, bucket: String) = "$tenant/store/$bucket/seal"

    /** Both halves, the enclave's ticket (it names the person's pseudonym) and the owner-factor wraps the RA keeps. */
    class Halves(val enclaveHalfHex: String, val raHalfHex: String, val ticket: JSONObject = JSONObject(), val factorWraps: List<OwnerFactor.Wrap> = emptyList())

    /** The owner key and the split key it extends (web ownerKeysFor). */
    class OwnerKeys(val key: ByteArray, val splitKey: ByteArray)

    /**
     * The owner key for [scope]: the split key, plus the passkey factor when [factor] is given. post sends a
     * JSON body to the RA ([raHalfUrl] for the half, [raHalfUrl]/factor to add a wrap).
     */
    suspend fun ownerKeys(enclaveHttp: OkHttpClient, gateBase: String, raHalfUrl: String, ledger: String, tenant: String, scope: String,
                          proof: Map<String, Any>, factor: PasskeyFactor?, label: String = STORE_SEAL_LABEL,
                          post: suspend (String, JSONObject) -> JSONObject): OwnerKeys {
        val halves = fetchHalves(enclaveHttp, gateBase, ledger, tenant, scope, proof) { ticket -> post(raHalfUrl, JSONObject().put("ticket", ticket)) }
        val split = keyFromHalves(label, halves)
        factor ?: return OwnerKeys(split, split)
        val f = factor.unlock(tenant, halves.ticket.getString("person"), halves.factorWraps) { w ->
            post("$raHalfUrl/factor", JSONObject().put("ticket", JSONObject(halves.ticket.toString())).put("cred", w.cred).put("wrap", w.wrap))
        }
        return OwnerKeys(OwnerFactor.ownerKey(split, f), split)
    }

    /** sha256(label || enclave half || RA half). */
    fun keyFromHalves(label: String, h: Halves): ByteArray {
        val e = h.enclaveHalfHex.hexToBytes(); val r = h.raHalfHex.hexToBytes()
        require(e?.size == 32 && r?.size == 32) { "each half is 32 bytes" }
        return MessageDigest.getInstance("SHA-256").digest(label.toByteArray() + e + r)
    }

    /**
     * Both halves for [scope]. [enclaveHttp] must seal gateBase's requests ([EnclaveTransport.sealing]).
     * proof: the tenant's identity source for the scope (id_token on sign-in tenants, a Didit
     * device proof on Didit tenants). raHalf posts the ticket to the tenant's RA.
     */
    suspend fun fetchHalves(enclaveHttp: OkHttpClient, gateBase: String, ledger: String, tenant: String, scope: String,
                            proof: Map<String, Any>, raHalf: suspend (JSONObject) -> JSONObject): Halves {
        val seed = ByteArray(64).also { SecureRandom().nextBytes(it) }
        val kemPub = MLKEMPrivateKeyParameters(MLKEMParameters.ml_kem_768, seed).publicKey.toHex()
        val (status, out) = postJson(enclaveHttp, gateBase.trimEnd('/') + "/split-key", proof + mapOf("ledger" to ledger, "tenant" to tenant, "scope" to scope, "kem_pub" to kemPub))
        if (status !in 200..299) throw refusal(status, out, "Enclave HTTP $status")
        val half = out.optString("half"); val ticket = out.optJSONObject("ticket") ?: JSONObject()
        if (half.hexToBytes()?.size != 32 || ticket.optString("tenant") != tenant || ticket.optString("kem_pub") != kemPub || ticket.optString("person").hexToBytes()?.size != 32)
            throw EnrollmentRefusal(status, null, "unexpected split key response")
        val sealed = raHalf(ticket)
        return Halves(half, openRaHalf(sealed, seed, tenant, ticket.getString("person")), ticket, OwnerFactor.wrapsIn(sealed))
    }

    /**
     * The key for [scope], its RA half fetched from [raHalfUrl] (a consumer's mountWireHalfRoute, no
     * sign-in), as web splitKeyFor; with [factor], the owner key (split key + passkey part). [enclaveHttp] must seal gateBase's requests ([EnclaveTransport.sealing]).
     */
    suspend fun keyFor(enclaveHttp: OkHttpClient, http: OkHttpClient, gateBase: String, raHalfUrl: String, ledger: String, tenant: String,
                       scope: String, proof: Map<String, Any>, label: String = STORE_SEAL_LABEL, factor: PasskeyFactor? = null): ByteArray =
        ownerKeys(enclaveHttp, gateBase, raHalfUrl, ledger, tenant, scope, proof, factor, label) { url, body ->
            val (status, out) = postJson(http, url, body.keys().asSequence().associateWith { body.get(it) })
            if (status !in 200..299) throw refusal(status, out, "RA HTTP $status")
            out
        }.key

    /** A Didit tenant's proof for one split-key request: this device's credential over a fresh ML-DSA-65 key (kept nowhere) and the scope. */
    fun diditProof(device: DiditDevice, scope: String): Map<String, Any> {
        val pub = TenantEnrollment.newDeviceKey().publicHex
        return TenantEnrollment.deviceProof(device, pub, scope) + mapOf("voter_pub_key" to pub)
    }

    /** Opens the RA's half sealed to a one-time ML-KEM-768 key (64-byte seed). */
    internal fun openRaHalf(sealed: JSONObject, oneTimeSeed: ByteArray, tenant: String, person: String): String {
        val dec = Base64.getDecoder()
        val ct = dec.decode(sealed.optString("kem_ct")); val iv = dec.decode(sealed.optString("iv")); val box = dec.decode(sealed.optString("ct"))
        require(ct.size == KEM_CIPHERTEXT_BYTES && iv.size == 12 && box.size == 48) { "unexpected RA response" }
        val ss = MLKEMExtractor(MLKEMPrivateKeyParameters(MLKEMParameters.ml_kem_768, oneTimeSeed)).extractSecret(ct)
        val c = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding")
        c.init(javax.crypto.Cipher.DECRYPT_MODE, javax.crypto.spec.SecretKeySpec(MessageDigest.getInstance("SHA-256").digest(RA_SEAL.toByteArray() + ss), "AES"), javax.crypto.spec.GCMParameterSpec(128, iv))
        c.updateAAD("shynotes-wire-ra-half-v1\u0000$tenant\u0000$person".toByteArray())
        return runCatching { c.doFinal(box) }.getOrElse { throw IllegalStateException("the RA's half didn't open: not sealed to this device") }.toHex()
    }
}
