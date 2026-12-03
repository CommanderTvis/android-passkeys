package dev.localpasskeys.webauthn

import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject

/** WebAuthn Level 3 JSON forms (PublicKeyCredential*OptionsJSON and the response JSON types). */
object WebAuthnJson {
    val json = Json { ignoreUnknownKeys = true; explicitNulls = false; encodeDefaults = true }
}

@Serializable data class RpEntity(val id: String? = null, val name: String)
@Serializable data class UserEntity(val id: String, val name: String, val displayName: String)
@Serializable data class PubKeyCredParam(val type: String = "public-key", val alg: Long)
@Serializable data class CredentialDescriptor(val type: String = "public-key", val id: String, val transports: List<String>? = null)
@Serializable data class AuthenticatorSelection(
    val authenticatorAttachment: String? = null,
    val residentKey: String? = null,
    val requireResidentKey: Boolean? = null,
    val userVerification: String? = null,
)

@Serializable data class CreationOptions(
    val rp: RpEntity,
    val user: UserEntity,
    val challenge: String,
    val pubKeyCredParams: List<PubKeyCredParam>,
    val timeout: Long? = null,
    val excludeCredentials: List<CredentialDescriptor> = emptyList(),
    val authenticatorSelection: AuthenticatorSelection? = null,
    val attestation: String? = null,
    val hints: List<String>? = null,
    val extensions: JsonObject? = null,
)

@Serializable data class RequestOptions(
    val challenge: String,
    val timeout: Long? = null,
    val rpId: String? = null,
    val allowCredentials: List<CredentialDescriptor> = emptyList(),
    val userVerification: String? = null,
    val hints: List<String>? = null,
    val extensions: JsonObject? = null,
)

@Serializable data class AttestationResponseJson(
    val clientDataJSON: String,
    val attestationObject: String,
    val transports: List<String>? = null,
    val authenticatorData: String? = null,
    val publicKey: String? = null,
    val publicKeyAlgorithm: Long? = null,
)

@Serializable data class RegistrationResponse(
    val id: String,
    val rawId: String,
    val type: String = "public-key",
    val authenticatorAttachment: String? = null,
    val response: AttestationResponseJson,
    val clientExtensionResults: JsonObject = JsonObject(emptyMap()),
)

@Serializable data class AssertionResponseJson(
    val clientDataJSON: String,
    val authenticatorData: String,
    val signature: String,
    val userHandle: String? = null,
)

@Serializable data class AuthenticationResponse(
    val id: String,
    val rawId: String,
    val type: String = "public-key",
    val authenticatorAttachment: String? = null,
    val response: AssertionResponseJson,
    val clientExtensionResults: JsonObject = JsonObject(emptyMap()),
)
