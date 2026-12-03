package dev.localpasskeys.webauthn

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonPrimitive
import java.io.ByteArrayInputStream
import java.security.PublicKey
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate

/** Where Keystore says a key lives. Values are those of the attestation's SecurityLevel enumeration. */
enum class SecurityLevel(val value: Long) {
    SOFTWARE(0), TRUSTED_ENVIRONMENT(1), STRONGBOX(2);

    val label: String get() = when (this) {
        SOFTWARE -> "Software"
        TRUSTED_ENVIRONMENT -> "TEE"
        STRONGBOX -> "StrongBox"
    }

    companion object {
        fun of(v: Long) = entries.firstOrNull { it.value == v } ?: throw WebAuthnException("unknown security level " + v)
    }
}

/** The fields of Android's KeyDescription extension (OID 1.3.6.1.4.1.11129.2.1.17) this system checks. */
class KeyDescription(
    val attestationSecurityLevel: SecurityLevel,
    val keyMintSecurityLevel: SecurityLevel,
    val attestationChallenge: ByteArray,
    /** Purposes from the hardware-enforced list; 2 is SIGN. */
    val hardwarePurposes: Set<Long>,
    /** KM_ORIGIN from the hardware-enforced list; 0 is GENERATED. Null when absent. */
    val hardwareOrigin: Long?,
    val allApplications: Boolean,
) {
    companion object {
        const val OID = "1.3.6.1.4.1.11129.2.1.17"
        private const val TAG_PURPOSE = 0xA1
        private val TAG_ALL_APPLICATIONS = highTag(600)
        private val TAG_ORIGIN = highTag(702)

        private fun highTag(n: Int) = (0xBF shl 24) or n

        fun parse(cert: X509Certificate): KeyDescription {
            val ext = cert.getExtensionValue(OID) ?: throw WebAuthnException("attestation certificate has no KeyDescription")
            val seq = Der.parse(Der.parse(ext).content).children()
            check(seq.size >= 8) { "KeyDescription has too few fields" }
            val hw = seq[7].children()
            val sw = seq[6].children()
            fun field(list: List<Der>, tag: Int) = list.firstOrNull { it.tag == tag }
            val purposes = field(hw, TAG_PURPOSE)?.children()?.firstOrNull()?.children()?.map { it.intValue() }?.toSet() ?: emptySet()
            val origin = field(hw, TAG_ORIGIN)?.children()?.firstOrNull()?.intValue()
            val allApps = field(hw, TAG_ALL_APPLICATIONS) != null || field(sw, TAG_ALL_APPLICATIONS) != null
            return KeyDescription(
                attestationSecurityLevel = SecurityLevel.of(seq[1].intValue()),
                keyMintSecurityLevel = SecurityLevel.of(seq[3].intValue()),
                attestationChallenge = seq[4].content,
                hardwarePurposes = purposes,
                hardwareOrigin = origin,
                allApplications = allApps,
            )
        }
    }
}

/** Trust anchors for Android key attestation. */
class AttestationTrust(val roots: List<PublicKey>) {
    companion object {
        /** Google's hardware attestation roots, downloaded from https://android.googleapis.com/attestation/root. */
        val google: AttestationTrust by lazy {
            val text = AttestationTrust::class.java.getResourceAsStream("/google-attestation-roots.json")
                ?.readBytes()?.toString(Charsets.UTF_8) ?: throw IllegalStateException("google-attestation-roots.json missing")
            AttestationTrust(Json.parseToJsonElement(text).jsonArray.map { pem(it.jsonPrimitive.content).publicKey })
        }

        fun pem(text: String): X509Certificate =
            CertificateFactory.getInstance("X.509").generateCertificate(ByteArrayInputStream(text.toByteArray())) as X509Certificate

        fun der(bytes: ByteArray): X509Certificate =
            CertificateFactory.getInstance("X.509").generateCertificate(ByteArrayInputStream(bytes)) as X509Certificate
    }

    /** Checks each certificate's signature against the next one's key, and the last against a root. */
    fun verifyChain(chain: List<X509Certificate>) {
        check(chain.isNotEmpty()) { "empty attestation chain" }
        for (i in 0 until chain.size - 1) {
            try {
                chain[i].verify(chain[i + 1].publicKey, Crypto.bc)
            } catch (e: Exception) {
                throw WebAuthnException("attestation certificate " + i + " is not signed by certificate " + (i + 1), e)
            }
        }
        val top = chain.last()
        val anchored = roots.any { root ->
            root.encoded.contentEquals(top.publicKey.encoded) || runCatching { top.verify(root, Crypto.bc) }.isSuccess
        }
        check(anchored) { "attestation chain does not end at a trusted root" }
    }
}
