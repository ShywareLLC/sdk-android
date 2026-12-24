package com.sayists.shyware

import org.bouncycastle.crypto.params.MLDSAParameters
import org.bouncycastle.crypto.params.MLDSAPublicKeyParameters
import org.bouncycastle.crypto.signers.MLDSASigner
import java.util.Base64

/** Whether sig is pubHex's pure ML-DSA-65 signature of message (what core's pqsig checks). */
internal fun mldsaVerifies(pubHex: String, message: ByteArray, sig: ByteArray): Boolean = MLDSASigner().run {
    init(false, MLDSAPublicKeyParameters(MLDSAParameters.ml_dsa_65, pubHex.hexToBytes()!!))
    update(message, 0, message.size)
    verifySignature(sig)
}

internal fun mldsaVerifies(pubHex: String, message: ByteArray, sigBase64: String): Boolean =
    mldsaVerifies(pubHex, message, Base64.getDecoder().decode(sigBase64))
