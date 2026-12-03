package dev.localpasskeys.webauthn

import java.security.SecureRandom

/** The bytes an authenticator produces. The provider app supplies keys and signatures from Keystore. */
object Authenticator {
    private val random = SecureRandom()

    /** One kind byte followed by 32 random bytes. */
    fun newCredentialId(kind: CredentialKind): ByteArray = byteArrayOf(kind.credentialIdPrefix) + ByteArray(32).also(random::nextBytes)

    /** Flags every credential of this provider carries: UP and UV set, BE and BS clear. */
    const val FLAGS = Flags.UP or Flags.UV

    fun registrationAuthData(rpId: String, credentialId: ByteArray, key: CoseKey): AuthenticatorData =
        AuthenticatorData.build(rpId, FLAGS, 0, AttestedCredential(key.kind.aaguid, credentialId, key))

    fun assertionAuthData(rpId: String, signCount: Long): AuthenticatorData = AuthenticatorData.build(rpId, FLAGS, signCount, null)

    /**
     * Registration response JSON. When a browser supplied clientDataHash, it substitutes its own clientDataJSON,
     * so [clientDataJson] may be a placeholder in that case.
     */
    fun registrationResponse(credentialId: ByteArray, attestation: AttestationObject, clientDataJson: ByteArray, key: CoseKey): String {
        val spki = when (key) {
            is CoseKey.Akp -> key.spki()
            else -> key.toPublicKey().encoded
        }
        val r = RegistrationResponse(
            id = Base64Url.encode(credentialId),
            rawId = Base64Url.encode(credentialId),
            authenticatorAttachment = "platform",
            response = AttestationResponseJson(
                clientDataJSON = Base64Url.encode(clientDataJson),
                attestationObject = Base64Url.encode(attestation.encode()),
                transports = listOf("internal", "hybrid"),
                authenticatorData = Base64Url.encode(attestation.authData.raw),
                publicKey = Base64Url.encode(spki),
                publicKeyAlgorithm = key.alg.id,
            ),
        )
        return WebAuthnJson.json.encodeToString(RegistrationResponse.serializer(), r)
    }

    fun assertionResponse(credentialId: ByteArray, clientDataJson: ByteArray, authData: AuthenticatorData, signature: ByteArray, userHandle: ByteArray?): String {
        val r = AuthenticationResponse(
            id = Base64Url.encode(credentialId),
            rawId = Base64Url.encode(credentialId),
            authenticatorAttachment = "platform",
            response = AssertionResponseJson(
                clientDataJSON = Base64Url.encode(clientDataJson),
                authenticatorData = Base64Url.encode(authData.raw),
                signature = Base64Url.encode(signature),
                userHandle = userHandle?.let(Base64Url::encode),
            ),
        )
        return WebAuthnJson.json.encodeToString(AuthenticationResponse.serializer(), r)
    }
}
