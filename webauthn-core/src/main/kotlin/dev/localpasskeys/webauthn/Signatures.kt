package dev.localpasskeys.webauthn

import java.security.PublicKey
import java.security.Signature

object Signatures {
    /** Verifies a WebAuthn signature: DER ECDSA, PKCS#1 v1.5, PSS with a 32-byte salt, or pure ML-DSA with an empty context. */
    fun verify(alg: CoseAlgorithm, key: PublicKey, data: ByteArray, signature: ByteArray): Boolean = try {
        val s = Signature.getInstance(alg.jcaSignature, Crypto.bc)
        s.initVerify(key)
        s.update(data)
        s.verify(signature)
    } catch (e: java.security.SignatureException) {
        false
    } catch (e: java.security.InvalidKeyException) {
        throw WebAuthnException("key does not fit " + alg.coseName, e)
    }
}
