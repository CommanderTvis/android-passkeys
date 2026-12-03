package dev.localpasskeys.webauthn

import java.util.UUID

/** What a verifier enforces. */
class RelyingPartyPolicy(
    val rpId: String,
    /** Allowed clientDataJSON origins: the https origin and the android:apk-key-hash origin of the native verifier. */
    val origins: Set<String>,
    val trust: AttestationTrust = AttestationTrust.google,
    /** Software keys are never accepted; StrongBox and TEE are, for either kind. */
    val acceptedSecurityLevels: Set<SecurityLevel> = setOf(SecurityLevel.TRUSTED_ENVIRONMENT, SecurityLevel.STRONGBOX),
)

/** A registration that passed every check. Stored by the verifier; nothing here is secret. */
data class RegisteredCredential(
    val credentialId: ByteArray,
    val publicKeyCose: ByteArray,
    val alg: CoseAlgorithm,
    val kind: CredentialKind,
    val securityLevel: SecurityLevel,
    val aaguid: UUID,
    val signCount: Long,
) {
    override fun equals(other: Any?) = other is RegisteredCredential && other.credentialId.contentEquals(credentialId)
    override fun hashCode() = credentialId.contentHashCode()
}

data class AssertionResult(val credentialId: ByteArray, val kind: CredentialKind, val newSignCount: Long, val userHandle: ByteArray?) {
    override fun equals(other: Any?) = other is AssertionResult && other.credentialId.contentEquals(credentialId) && other.newSignCount == newSignCount
    override fun hashCode() = credentialId.contentHashCode()
}

/** The verification half of a relying party, run on the client because this system has no backend. */
class RelyingParty(val policy: RelyingPartyPolicy) {

    /**
     * Verifies a registration. [requestedAlgs] is the pubKeyCredParams list the ceremony sent; [expectedKind], when
     * set, is the kind the ceremony asked for (a post-quantum-only request must not come back classic).
     */
    fun verifyRegistration(
        responseJson: String,
        expectedChallenge: ByteArray,
        requestedAlgs: List<Long>,
        expectedKind: CredentialKind? = null,
    ): RegisteredCredential {
        val resp = try {
            WebAuthnJson.json.decodeFromString(RegistrationResponse.serializer(), responseJson)
        } catch (e: Exception) {
            throw WebAuthnException("malformed registration response", e)
        }
        check(resp.type == "public-key") { "credential type is not public-key" }
        val clientDataBytes = Base64Url.decode(resp.response.clientDataJSON)
        val clientDataHash = checkClientData(clientDataBytes, ClientData.CREATE, expectedChallenge)

        val att = AttestationObject.decode(Base64Url.decode(resp.response.attestationObject))
        val ad = att.authData
        checkAuthData(ad)
        val cred = ad.attested ?: throw WebAuthnException("registration without attested credential data")
        check(Base64Url.decode(resp.rawId).contentEquals(cred.credentialId)) { "rawId does not match the credential ID in authData" }
        check(Base64Url.decode(resp.id).contentEquals(cred.credentialId)) { "id does not match the credential ID in authData" }

        val key = cred.publicKey
        check(key.alg.id in requestedAlgs) { key.alg.coseName + " was not among the requested algorithms" }

        // The kind comes from the COSE key alone; the other channels must agree with it.
        val kind = key.kind
        check(CredentialKind.ofCredentialId(cred.credentialId) == kind) { "credential ID prefix disagrees with the COSE key (" + kind.label + ")" }
        check(CredentialKind.ofAaguid(cred.aaguid) == kind) { "AAGUID disagrees with the COSE key (" + kind.label + ")" }
        if (expectedKind != null) check(kind == expectedKind) { "expected a " + expectedKind.label + " credential, got " + kind.label }

        // android-key attestation (WebAuthn §8.4).
        check(att.alg == key.alg.id) { "attStmt alg " + att.alg + " differs from the credential's " + key.alg.coseName }
        val certs = att.certificates
        val leafKey = certs[0].publicKey
        val leafMatches = when (key) {
            is CoseKey.Akp -> runCatching { CoseKey.rawFromSpki(leafKey.encoded, CoseKey.mlDsaOid(key.alg)).contentEquals(key.pub) }.getOrDefault(false)
            else -> leafKey.encoded.contentEquals(key.toPublicKey().encoded)
        }
        check(leafMatches) { "attestation certificate key differs from the credential public key" }
        check(Signatures.verify(key.alg, key.toPublicKey(), ad.raw + clientDataHash, att.signature)) { "attestation signature does not verify" }

        val desc = KeyDescription.parse(certs[0])
        check(constantTimeEquals(desc.attestationChallenge, clientDataHash)) { "attestationChallenge is not the clientDataHash" }
        check(!desc.allApplications) { "key is usable by all applications" }
        check(desc.hardwareOrigin == 0L) { "key was not generated in Keystore (origin " + desc.hardwareOrigin + ")" }
        check(2L in desc.hardwarePurposes) { "key is not a hardware-enforced signing key" }
        check(desc.keyMintSecurityLevel == desc.attestationSecurityLevel) { "attestation and KeyMint security levels differ" }
        check(desc.keyMintSecurityLevel in policy.acceptedSecurityLevels) { "key lives in " + desc.keyMintSecurityLevel.label + ", which this verifier does not accept" }
        policy.trust.verifyChain(certs)

        return RegisteredCredential(cred.credentialId, key.encode(), key.alg, kind, desc.keyMintSecurityLevel, cred.aaguid, ad.signCount)
    }

    /** Verifies an assertion against a stored credential. [requiredKind] enforces a step-up such as "post-quantum only". */
    fun verifyAssertion(
        responseJson: String,
        expectedChallenge: ByteArray,
        stored: RegisteredCredential,
        requiredKind: CredentialKind? = null,
    ): AssertionResult {
        val resp = try {
            WebAuthnJson.json.decodeFromString(AuthenticationResponse.serializer(), responseJson)
        } catch (e: Exception) {
            throw WebAuthnException("malformed authentication response", e)
        }
        check(resp.type == "public-key") { "credential type is not public-key" }
        check(Base64Url.decode(resp.rawId).contentEquals(stored.credentialId)) { "assertion is for a different credential" }
        if (requiredKind != null) check(stored.kind == requiredKind) { "this step requires a " + requiredKind.label + " credential, got " + stored.kind.label }

        val clientDataHash = checkClientData(Base64Url.decode(resp.response.clientDataJSON), ClientData.GET, expectedChallenge)
        val ad = AuthenticatorData.parse(Base64Url.decode(resp.response.authenticatorData))
        checkAuthData(ad)
        check(ad.attested == null) { "assertion carries attested credential data" }

        val key = CoseKey.decode(stored.publicKeyCose)
        check(Signatures.verify(key.alg, key.toPublicKey(), ad.raw + clientDataHash, Base64Url.decode(resp.response.signature))) { "assertion signature does not verify" }
        if (ad.signCount != 0L || stored.signCount != 0L) {
            check(ad.signCount > stored.signCount) { "sign count did not increase (" + ad.signCount + " after " + stored.signCount + "): possible cloned key" }
        }
        return AssertionResult(stored.credentialId, key.kind, ad.signCount, resp.response.userHandle?.let(Base64Url::decode))
    }

    private fun checkClientData(bytes: ByteArray, type: String, expectedChallenge: ByteArray): ByteArray {
        val cd = ClientData.parse(bytes)
        check(cd.type == type) { "clientData type is " + cd.type + ", expected " + type }
        check(constantTimeEquals(Base64Url.decode(cd.challenge), expectedChallenge)) { "challenge mismatch" }
        check(cd.origin in policy.origins) { "origin " + cd.origin + " is not allowed" }
        check(!cd.crossOrigin) { "cross-origin ceremonies are not accepted" }
        return sha256(bytes)
    }

    private fun checkAuthData(ad: AuthenticatorData) {
        check(constantTimeEquals(ad.rpIdHash, sha256(policy.rpId.toByteArray(Charsets.UTF_8)))) { "rpIdHash is not SHA-256 of " + policy.rpId }
        check(ad.has(Flags.UP)) { "user presence flag not set" }
        check(ad.has(Flags.UV)) { "user verification flag not set" }
        check(!ad.has(Flags.BE)) { "credential is backup-eligible (BE=1); only device-bound credentials are accepted" }
        check(!ad.has(Flags.BS)) { "credential is backed up (BS=1)" }
    }
}
