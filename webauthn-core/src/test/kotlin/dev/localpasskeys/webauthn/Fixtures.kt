package dev.localpasskeys.webauthn

import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.PrivateKey
import java.security.Signature
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.util.Base64
import java.util.Date

/** A stand-in for Google's attestation root, so tests can issue Android-style attestation chains. */
class TestAuthority {
    val keyPair: KeyPair = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
    val root: X509Certificate = issue(X500Name("CN=Test Attestation Root"), keyPair.public, null)
    val trust = AttestationTrust(listOf(root.publicKey))

    fun rootPem(): String = "-----BEGIN CERTIFICATE-----\n" + Base64.getMimeEncoder(64, "\n".toByteArray()).encodeToString(root.encoded) + "\n-----END CERTIFICATE-----\n"

    fun issue(subject: X500Name, publicKey: java.security.PublicKey, keyDescription: ByteArray?): X509Certificate {
        val b = JcaX509v3CertificateBuilder(
            X500Name("CN=Test Attestation Root"), BigInteger.valueOf(System.nanoTime()),
            Date(0), Date(4102444800000), subject, publicKey,
        )
        if (keyDescription != null) b.addExtension(ASN1ObjectIdentifier(KeyDescription.OID), false, keyDescription)
        val signer = JcaContentSignerBuilder("SHA256withECDSA").build(keyPair.private)
        return JcaX509CertificateConverter().getCertificate(b.build(signer))
    }

    companion object {
        private fun highTag(n: Int, content: ByteArray): ByteArray {
            // [n] EXPLICIT, constructed, context class, high-tag-number form (n < 16384)
            val out = ByteArrayOutputStream()
            out.write(0xBF)
            out.write(0x80 or (n shr 7))
            out.write(n and 0x7f)
            val len = Der.encode(0, content)
            out.write(len, 1, len.size - 1)
            return out.toByteArray()
        }

        fun keyDescription(
            level: SecurityLevel,
            challenge: ByteArray,
            origin: Long = 0,
            purposes: List<Long> = listOf(2),
            allApplications: Boolean = false,
            attestationLevel: SecurityLevel = level,
        ): ByteArray {
            fun int(v: Long) = Der.encode(Der.INTEGER, BigInteger.valueOf(v).toByteArray())
            fun enum(v: Long) = Der.encode(Der.ENUMERATED, BigInteger.valueOf(v).toByteArray())
            val purpose = Der.encode(0xA1, Der.encode(Der.SET, purposes.fold(ByteArray(0)) { acc, p -> acc + int(p) }))
            val hw = purpose + highTag(702, int(origin)) + (if (allApplications) highTag(600, Der.encode(Der.NULL, ByteArray(0))) else ByteArray(0))
            return Der.encode(
                Der.SEQUENCE,
                int(300) + enum(attestationLevel.value) + int(300) + enum(level.value) +
                    Der.encode(Der.OCTET_STRING, challenge) + Der.encode(Der.OCTET_STRING, ByteArray(0)) +
                    Der.encode(Der.SEQUENCE, ByteArray(0)) + Der.encode(Der.SEQUENCE, hw),
            )
        }
    }
}

/** A software stand-in for a Keystore key of one algorithm. */
class TestKey(val alg: CoseAlgorithm) {
    val keyPair: KeyPair = when (alg) {
        CoseAlgorithm.ES256, CoseAlgorithm.ESP256 ->
            KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
        CoseAlgorithm.RS256, CoseAlgorithm.PS256 ->
            KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()
        CoseAlgorithm.ML_DSA_65 -> KeyPairGenerator.getInstance("ML-DSA-65", Crypto.bc).generateKeyPair()
        CoseAlgorithm.ML_DSA_87 -> KeyPairGenerator.getInstance("ML-DSA-87", Crypto.bc).generateKeyPair()
    }
    val cose: CoseKey = CoseKey.fromPublicKey(alg, keyPair.public)

    fun sign(data: ByteArray): ByteArray = sign(keyPair.private, alg, data)

    companion object {
        fun sign(key: PrivateKey, alg: CoseAlgorithm, data: ByteArray): ByteArray {
            val s = Signature.getInstance(alg.jcaSignature, Crypto.bc)
            s.initSign(key)
            s.update(data)
            return s.sign()
        }
    }
}

/** Everything a scenario needs, with knobs to break one thing at a time. */
class Scenario(
    val authority: TestAuthority,
    val rpId: String = "commandertvis.github.io",
    val origin: String = "https://commandertvis.github.io",
) {
    val policy get() = RelyingPartyPolicy(rpId, setOf(origin), authority.trust)
    val rp get() = RelyingParty(policy)

    class Registration(
        val json: String,
        val challenge: ByteArray,
        val key: TestKey,
        val credentialId: ByteArray,
    )

    fun register(
        alg: CoseAlgorithm,
        challenge: ByteArray = ByteArray(32) { it.toByte() },
        level: SecurityLevel = if (alg.kind == CredentialKind.CLASSIC) SecurityLevel.STRONGBOX else SecurityLevel.TRUSTED_ENVIRONMENT,
        flags: Int = Authenticator.FLAGS,
        kindOverride: CredentialKind? = null,
        clientOrigin: String = origin,
        clientRpId: String = rpId,
        keyDescriptionChallenge: ByteArray? = null,
        keyOrigin: Long = 0,
        tamperSignature: Boolean = false,
        key: TestKey = TestKey(alg),
    ): Registration {
        val kind = kindOverride ?: alg.kind
        val credId = byteArrayOf(kind.credentialIdPrefix) + ByteArray(32) { (it * 7).toByte() }
        val clientData = ClientData.build(ClientData.CREATE, challenge, clientOrigin)
        val cdh = sha256(clientData)
        val ad = AuthenticatorData.build(clientRpId, flags, 0, AttestedCredential(kind.aaguid, credId, key.cose))
        var sig = key.sign(ad.raw + cdh)
        if (tamperSignature) sig = sig.copyOf().also { it[it.size / 2] = (it[it.size / 2].toInt() xor 0x01).toByte() }
        val leaf = authority.issue(
            X500Name("CN=Android Keystore Key"), key.keyPair.public,
            TestAuthority.keyDescription(level, keyDescriptionChallenge ?: cdh, origin = keyOrigin),
        )
        val att = AttestationObject(ad, alg.id, sig, listOf(leaf.encoded, authority.root.encoded))
        return Registration(Authenticator.registrationResponse(credId, att, clientData, key.cose), challenge, key, credId)
    }

    fun assert(
        reg: Registration,
        signCount: Long,
        challenge: ByteArray = ByteArray(32) { (100 + it).toByte() },
        flags: Int = Authenticator.FLAGS,
        clientOrigin: String = origin,
    ): String {
        val clientData = ClientData.build(ClientData.GET, challenge, clientOrigin)
        val ad = AuthenticatorData.build(rpId, flags, signCount, null)
        val sig = reg.key.sign(ad.raw + sha256(clientData))
        return Authenticator.assertionResponse(reg.credentialId, clientData, ad, sig, "user-1".toByteArray())
    }
}
