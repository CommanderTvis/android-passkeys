package dev.localpasskeys.provider

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import android.util.Log
import dev.localpasskeys.webauthn.CoseAlgorithm
import dev.localpasskeys.webauthn.CredentialKind
import dev.localpasskeys.webauthn.SecurityLevel
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.ProviderException
import java.security.PublicKey
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.security.spec.RSAKeyGenParameterSpec

class GeneratedKey(val alias: String, val publicKey: PublicKey, val chain: List<ByteArray>, val level: SecurityLevel)

class KeyPlacementException(message: String, cause: Throwable? = null) : Exception(message, cause)

/**
 * Private keys live only in Android Keystore. Placement: on a phone with StrongBox, classic keys go to StrongBox
 * with no fallback, and ML-DSA keys try StrongBox and fall back to the TEE; on a phone without StrongBox every key
 * goes to the TEE. A key that ends up in software is deleted and refused.
 */
object KeyVault {
    private const val TAG = "LocalPasskeys"
    private const val KEYSTORE = "AndroidKeyStore"

    private fun keyStore() = KeyStore.getInstance(KEYSTORE).apply { load(null) }

    fun levelOf(key: PrivateKey): SecurityLevel? {
        val info = KeyFactory.getInstance(key.algorithm, KEYSTORE).getKeySpec(key, KeyInfo::class.java)
        return when (info.securityLevel) {
            KeyProperties.SECURITY_LEVEL_STRONGBOX -> SecurityLevel.STRONGBOX
            KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT -> SecurityLevel.TRUSTED_ENVIRONMENT
            KeyProperties.SECURITY_LEVEL_SOFTWARE -> SecurityLevel.SOFTWARE
            else -> null
        }
    }

    private fun generatorName(alg: CoseAlgorithm) = when (alg) {
        CoseAlgorithm.ES256, CoseAlgorithm.ESP256 -> KeyProperties.KEY_ALGORITHM_EC
        CoseAlgorithm.RS256, CoseAlgorithm.PS256 -> KeyProperties.KEY_ALGORITHM_RSA
        CoseAlgorithm.ML_DSA_65 -> KeyProperties.KEY_ALGORITHM_ML_DSA_65
        CoseAlgorithm.ML_DSA_87 -> KeyProperties.KEY_ALGORITHM_ML_DSA_87
    }

    /** Keystore's Signature name for each algorithm. */
    fun signatureName(alg: CoseAlgorithm) = when (alg) {
        CoseAlgorithm.ES256, CoseAlgorithm.ESP256 -> "SHA256withECDSA"
        CoseAlgorithm.RS256 -> "SHA256withRSA"
        CoseAlgorithm.PS256 -> "SHA256withRSA/PSS"
        CoseAlgorithm.ML_DSA_65 -> KeyProperties.KEY_ALGORITHM_ML_DSA_65
        CoseAlgorithm.ML_DSA_87 -> KeyProperties.KEY_ALGORITHM_ML_DSA_87
    }

    private fun spec(alias: String, alg: CoseAlgorithm, challenge: ByteArray, strongBox: Boolean, requireAuth: Boolean): KeyGenParameterSpec {
        val b = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
            .setAttestationChallenge(challenge)
            .setIsStrongBoxBacked(strongBox)
        when (alg) {
            CoseAlgorithm.ES256, CoseAlgorithm.ESP256 ->
                b.setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1")).setDigests(KeyProperties.DIGEST_SHA256)
            CoseAlgorithm.RS256 ->
                b.setAlgorithmParameterSpec(RSAKeyGenParameterSpec(2048, RSAKeyGenParameterSpec.F4))
                    .setDigests(KeyProperties.DIGEST_SHA256).setSignaturePaddings(KeyProperties.SIGNATURE_PADDING_RSA_PKCS1)
            CoseAlgorithm.PS256 ->
                b.setAlgorithmParameterSpec(RSAKeyGenParameterSpec(2048, RSAKeyGenParameterSpec.F4))
                    .setDigests(KeyProperties.DIGEST_SHA256).setSignaturePaddings(KeyProperties.SIGNATURE_PADDING_RSA_PSS)
            CoseAlgorithm.ML_DSA_65, CoseAlgorithm.ML_DSA_87 -> Unit
        }
        if (requireAuth) {
            // Every signature needs a fresh strong biometric or the device credential, through a CryptoObject.
            b.setUserAuthenticationRequired(true)
                .setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL)
                .setInvalidatedByBiometricEnrollment(true)
        }
        return b.build()
    }

    private fun generateAt(alias: String, alg: CoseAlgorithm, challenge: ByteArray, strongBox: Boolean, requireAuth: Boolean): GeneratedKey {
        delete(alias)
        val kpg = KeyPairGenerator.getInstance(generatorName(alg), KEYSTORE)
        kpg.initialize(spec(alias, alg, challenge, strongBox, requireAuth))
        val kp = kpg.generateKeyPair()
        val level = levelOf(kp.private)
        if (level != SecurityLevel.TRUSTED_ENVIRONMENT && level != SecurityLevel.STRONGBOX) {
            delete(alias)
            throw KeyPlacementException(alg.coseName + " key landed in " + (level?.label ?: "unknown storage") + "; refused")
        }
        val chain = keyStore().getCertificateChain(alias)?.map { it.encoded }
            ?: throw KeyPlacementException("Keystore returned no attestation chain")
        return GeneratedKey(alias, kp.public, chain, level)
    }

    fun generate(alias: String, alg: CoseAlgorithm, challenge: ByteArray, hardware: HardwareStatus, requireAuth: Boolean = true): GeneratedKey {
        if (!hardware.hasStrongBox) return generateAt(alias, alg, challenge, strongBox = false, requireAuth)
        if (alg.kind == CredentialKind.CLASSIC) {
            // A phone with StrongBox keeps classic keys there; a refusal is an error, never a retry in the TEE.
            return try {
                generateAt(alias, alg, challenge, strongBox = true, requireAuth)
            } catch (e: StrongBoxUnavailableException) {
                throw KeyPlacementException("StrongBox refused the " + alg.coseName + " key", e)
            }
        }
        return try {
            generateAt(alias, alg, challenge, strongBox = true, requireAuth)
        } catch (e: StrongBoxUnavailableException) {
            Log.i(TAG, alg.coseName + " not in StrongBox, using the TEE")
            generateAt(alias, alg, challenge, strongBox = false, requireAuth)
        } catch (e: ProviderException) {
            // The Pixel 8's StrongBox accepts the request and fails it inside KeyMint (measured 2026-12-03).
            Log.i(TAG, alg.coseName + " failed in StrongBox (" + e.message + "), using the TEE")
            generateAt(alias, alg, challenge, strongBox = false, requireAuth)
        }
    }

    fun privateKey(alias: String): PrivateKey =
        keyStore().getKey(alias, null) as? PrivateKey ?: throw KeyPlacementException("key " + alias + " is gone")

    /** A Signature initialised for signing; with per-use auth it only works inside a BiometricPrompt CryptoObject. */
    fun signer(alias: String, alg: CoseAlgorithm): Signature =
        Signature.getInstance(signatureName(alg)).apply { initSign(privateKey(alias)) }

    fun delete(alias: String) {
        val ks = keyStore()
        if (ks.containsAlias(alias)) ks.deleteEntry(alias)
    }
}
