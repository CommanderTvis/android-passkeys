package dev.localpasskeys.webauthn

import java.util.UUID

/** The two kinds of credential. Every credential is exactly one kind, fixed at creation. */
enum class CredentialKind(
    /** First byte of every credential ID of this kind. */
    val credentialIdPrefix: Byte,
    /** The AAGUID the provider writes for this kind. */
    val aaguid: UUID,
    val label: String,
) {
    CLASSIC(0x01, UUID.fromString("d5fba311-0327-445f-be72-a1a4c792b2a8"), "Classic"),
    POST_QUANTUM(0x02, UUID.fromString("e43e7119-8fa9-4a1b-b5ce-f9aa6b67ba11"), "Post-quantum");

    companion object {
        fun ofCredentialId(id: ByteArray): CredentialKind? = entries.firstOrNull { id.isNotEmpty() && id[0] == it.credentialIdPrefix }
        fun ofAaguid(aaguid: UUID): CredentialKind? = entries.firstOrNull { it.aaguid == aaguid }
    }
}

/** COSE key types (IANA, RFC 9053 and RFC 9964). */
object CoseKty {
    const val OKP = 1L
    const val EC2 = 2L
    const val RSA = 3L
    const val AKP = 7L
}

/**
 * The COSE algorithms this system offers, with codepoints checked against the IANA COSE registry on 2026-12-03
 * (ML-DSA from RFC 9964, ESP256 from RFC 9864).
 */
enum class CoseAlgorithm(
    val id: Long,
    val coseName: String,
    val kind: CredentialKind,
    val kty: Long,
    /** JCA signature name for verification (Bouncy Castle provider). */
    val jcaSignature: String,
) {
    ES256(-7, "ES256", CredentialKind.CLASSIC, CoseKty.EC2, "SHA256withECDSA"),
    ESP256(-9, "ESP256", CredentialKind.CLASSIC, CoseKty.EC2, "SHA256withECDSA"),
    PS256(-37, "PS256", CredentialKind.CLASSIC, CoseKty.RSA, "SHA256withRSAandMGF1"),
    RS256(-257, "RS256", CredentialKind.CLASSIC, CoseKty.RSA, "SHA256withRSA"),
    ML_DSA_65(-49, "ML-DSA-65", CredentialKind.POST_QUANTUM, CoseKty.AKP, "ML-DSA"),
    ML_DSA_87(-50, "ML-DSA-87", CredentialKind.POST_QUANTUM, CoseKty.AKP, "ML-DSA");

    companion object {
        fun of(id: Long): CoseAlgorithm? = entries.firstOrNull { it.id == id }

        /**
         * The provider's rule: walk the site's list in its order and take the first algorithm this device offers.
         * Returns null when nothing matches (the ceremony then fails with NotSupportedError).
         */
        fun choose(requested: List<Long>, offered: Set<CoseAlgorithm>): CoseAlgorithm? =
            requested.firstNotNullOfOrNull { id -> of(id)?.takeIf { it in offered } }
    }
}
