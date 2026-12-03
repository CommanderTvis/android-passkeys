package dev.localpasskeys.webauthn

import org.bouncycastle.jce.provider.BouncyCastleProvider
import java.math.BigInteger
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.PublicKey
import java.security.interfaces.ECPublicKey
import java.security.interfaces.RSAPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
import java.security.spec.RSAPublicKeySpec
import java.security.spec.X509EncodedKeySpec

/** One Bouncy Castle instance, never registered globally, so it cannot clash with a platform provider. */
object Crypto {
    val bc = BouncyCastleProvider()
}

/** A credential public key in COSE_Key form. The kind of the credential follows from the key alone. */
sealed class CoseKey(val alg: CoseAlgorithm) {
    val kind: CredentialKind get() = alg.kind

    abstract fun toCbor(): Cbor.Map
    abstract fun toPublicKey(): PublicKey

    fun encode(): ByteArray = Cbor.encode(toCbor())

    /** EC2 on P-256 (crv 1), for ES256 and ESP256. */
    class Ec2(alg: CoseAlgorithm, val x: ByteArray, val y: ByteArray) : CoseKey(alg) {
        init {
            check(alg.kty == CoseKty.EC2) { "algorithm " + alg.coseName + " is not an EC2 algorithm" }
            check(x.size == 32 && y.size == 32) { "P-256 coordinates must be 32 bytes" }
        }

        override fun toCbor() = Cbor.map(1 to Cbor.Int(CoseKty.EC2), 3 to Cbor.Int(alg.id), -1 to Cbor.Int(1), -2 to Cbor.Bytes(x), -3 to Cbor.Bytes(y))

        override fun toPublicKey(): PublicKey {
            val point = ECPoint(BigInteger(1, x), BigInteger(1, y))
            return KeyFactory.getInstance("EC").generatePublic(ECPublicKeySpec(point, p256))
        }
    }

    class Rsa(alg: CoseAlgorithm, val n: ByteArray, val e: ByteArray) : CoseKey(alg) {
        init {
            check(alg.kty == CoseKty.RSA) { "algorithm " + alg.coseName + " is not an RSA algorithm" }
            check(n.size >= 256) { "RSA modulus shorter than 2048 bits" }
        }

        override fun toCbor() = Cbor.map(1 to Cbor.Int(CoseKty.RSA), 3 to Cbor.Int(alg.id), -1 to Cbor.Bytes(n), -2 to Cbor.Bytes(e))

        override fun toPublicKey(): PublicKey =
            KeyFactory.getInstance("RSA").generatePublic(RSAPublicKeySpec(BigInteger(1, n), BigInteger(1, e)))
    }

    /** AKP (kty 7) carrying a raw ML-DSA public key in label -1 (RFC 9964). */
    class Akp(alg: CoseAlgorithm, val pub: ByteArray) : CoseKey(alg) {
        init {
            check(alg.kty == CoseKty.AKP) { "algorithm " + alg.coseName + " is not an AKP algorithm" }
            check(pub.size == mlDsaPublicKeySize(alg)) { alg.coseName + " public key must be " + mlDsaPublicKeySize(alg) + " bytes, got " + pub.size }
        }

        override fun toCbor() = Cbor.map(1 to Cbor.Int(CoseKty.AKP), 3 to Cbor.Int(alg.id), -1 to Cbor.Bytes(pub))

        override fun toPublicKey(): PublicKey =
            KeyFactory.getInstance("ML-DSA", Crypto.bc).generatePublic(X509EncodedKeySpec(spki()))

        /** SubjectPublicKeyInfo: SEQUENCE { SEQUENCE { OID }, BIT STRING (0 unused bits, raw key) }. */
        fun spki(): ByteArray {
            val algId = Der.encode(Der.SEQUENCE, Der.oid(mlDsaOid(alg)))
            val bits = Der.encode(Der.BIT_STRING, byteArrayOf(0) + pub)
            return Der.encode(Der.SEQUENCE, algId + bits)
        }
    }

    companion object {
        private val p256: ECParameterSpec by lazy {
            AlgorithmParameters.getInstance("EC").apply { init(ECGenParameterSpec("secp256r1")) }
                .getParameterSpec(ECParameterSpec::class.java)
        }

        fun mlDsaOid(alg: CoseAlgorithm) = when (alg) {
            CoseAlgorithm.ML_DSA_65 -> "2.16.840.1.101.3.4.3.18"
            CoseAlgorithm.ML_DSA_87 -> "2.16.840.1.101.3.4.3.19"
            else -> throw WebAuthnException(alg.coseName + " is not ML-DSA")
        }

        fun mlDsaPublicKeySize(alg: CoseAlgorithm) = when (alg) {
            CoseAlgorithm.ML_DSA_65 -> 1952
            CoseAlgorithm.ML_DSA_87 -> 2592
            else -> throw WebAuthnException(alg.coseName + " is not ML-DSA")
        }

        /**
         * Reads a COSE_Key and classifies it. EC2, RSA and AKP keys with a supported algorithm are accepted;
         * anything else (unknown kty, unknown alg, kty and alg that disagree, other curves) is rejected.
         */
        fun decode(m: Cbor.Map): CoseKey {
            val kty = m[1].asLong("COSE kty")
            val algId = m[3].asLong("COSE alg")
            val alg = CoseAlgorithm.of(algId) ?: throw WebAuthnException("unsupported COSE alg " + algId)
            check(alg.kty == kty) { "COSE kty " + kty + " does not match alg " + alg.coseName }
            return when (kty) {
                CoseKty.EC2 -> {
                    check(m[-1].asLong("COSE crv") == 1L) { "only P-256 (crv 1) is supported" }
                    Ec2(alg, m[-2].asBytes("COSE x"), m[-3].asBytes("COSE y"))
                }
                CoseKty.RSA -> Rsa(alg, m[-1].asBytes("COSE n"), m[-2].asBytes("COSE e"))
                CoseKty.AKP -> Akp(alg, m[-1].asBytes("COSE pub"))
                else -> throw WebAuthnException("unsupported COSE kty " + kty)
            }
        }

        fun decode(bytes: ByteArray): CoseKey = decode(Cbor.decode(bytes).asMap("COSE key"))

        /** Builds the COSE form of a public key that Android Keystore (or a test) generated. */
        fun fromPublicKey(alg: CoseAlgorithm, key: PublicKey): CoseKey = when (alg.kty) {
            CoseKty.EC2 -> {
                val ec = key as? ECPublicKey ?: throw WebAuthnException("expected an EC key for " + alg.coseName)
                Ec2(alg, unsigned(ec.w.affineX, 32), unsigned(ec.w.affineY, 32))
            }
            CoseKty.RSA -> {
                val rsa = key as? RSAPublicKey ?: throw WebAuthnException("expected an RSA key for " + alg.coseName)
                Rsa(alg, unsigned(rsa.modulus, (rsa.modulus.bitLength() + 7) / 8), unsigned(rsa.publicExponent, (rsa.publicExponent.bitLength() + 7) / 8))
            }
            CoseKty.AKP -> Akp(alg, rawFromSpki(key.encoded, mlDsaOid(alg)))
            else -> throw WebAuthnException("unsupported kty")
        }

        /** The BIT STRING contents of an SPKI, after checking its algorithm OID. */
        fun rawFromSpki(spki: ByteArray, expectedOid: String): ByteArray {
            val seq = Der.parse(spki).children()
            check(seq.size == 2) { "malformed SubjectPublicKeyInfo" }
            val algOid = seq[0].children().firstOrNull() ?: throw WebAuthnException("SPKI without algorithm")
            check(Der.encode(algOid.tag, algOid.content).contentEquals(Der.oid(expectedOid))) { "SPKI algorithm is not " + expectedOid }
            val bits = seq[1].content
            check(seq[1].tag == Der.BIT_STRING && bits.isNotEmpty() && bits[0].toInt() == 0) { "malformed SPKI bit string" }
            return bits.copyOfRange(1, bits.size)
        }

        private fun unsigned(v: BigInteger, size: Int): ByteArray {
            val b = v.toByteArray()
            return when {
                b.size == size -> b
                b.size == size + 1 && b[0].toInt() == 0 -> b.copyOfRange(1, b.size)
                b.size < size -> ByteArray(size - b.size) + b
                else -> throw WebAuthnException("integer does not fit " + size + " bytes")
            }
        }
    }
}
