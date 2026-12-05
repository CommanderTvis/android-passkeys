package dev.localpasskeys.provider

import android.content.Intent
import android.os.Bundle
import android.util.Log
import androidx.credentials.CreatePublicKeyCredentialRequest
import androidx.credentials.CreatePublicKeyCredentialResponse
import androidx.credentials.exceptions.CreateCredentialCancellationException
import androidx.credentials.exceptions.CreateCredentialException
import androidx.credentials.exceptions.CreateCredentialUnknownException
import androidx.credentials.exceptions.domerrors.InvalidStateError
import androidx.credentials.exceptions.domerrors.NotAllowedError
import androidx.credentials.exceptions.domerrors.SecurityError
import androidx.credentials.exceptions.publickeycredential.CreatePublicKeyCredentialDomException
import androidx.credentials.provider.PendingIntentHandler
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.lifecycleScope
import dev.localpasskeys.webauthn.AttestationObject
import dev.localpasskeys.webauthn.Authenticator
import dev.localpasskeys.webauthn.Base64Url
import dev.localpasskeys.webauthn.ClientData
import dev.localpasskeys.webauthn.CoseAlgorithm
import dev.localpasskeys.webauthn.CoseKey
import dev.localpasskeys.webauthn.CreationOptions
import dev.localpasskeys.webauthn.WebAuthnJson
import dev.localpasskeys.webauthn.sha256
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** Creates one credential: verify the caller, generate the key in hardware, sign the attestation behind BiometricPrompt. */
class CreatePasskeyActivity : FragmentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        lifecycleScope.launch {
            val result = Intent()
            try {
                val json = create()
                PendingIntentHandler.setCreateCredentialResponse(result, CreatePublicKeyCredentialResponse(json))
            } catch (e: CreateCredentialException) {
                PendingIntentHandler.setCreateCredentialException(result, e)
            } catch (e: UserCancelled) {
                PendingIntentHandler.setCreateCredentialException(result, CreateCredentialCancellationException(e.message))
            } catch (e: CallerRejected) {
                Log.w(PasskeyProviderService.TAG, "caller rejected", e)
                PendingIntentHandler.setCreateCredentialException(result, CreatePublicKeyCredentialDomException(SecurityError(), e.message))
            } catch (e: Exception) {
                Log.e(PasskeyProviderService.TAG, "create failed", e)
                PendingIntentHandler.setCreateCredentialException(result, CreateCredentialUnknownException(e.message))
            }
            setResult(RESULT_OK, result)
            finish()
        }
    }

    private suspend fun create(): String {
        val request = PendingIntentHandler.retrieveProviderCreateCredentialRequest(intent)
            ?: throw CreateCredentialUnknownException("no create request")
        val call = request.callingRequest as? CreatePublicKeyCredentialRequest
            ?: throw CreateCredentialUnknownException("not a public key credential request")
        if (intent.getBooleanExtra(EXTRA_EXCLUDED, false)) {
            throw CreatePublicKeyCredentialDomException(InvalidStateError(), "a credential in excludeCredentials is on this device")
        }
        val alg = CoseAlgorithm.of(intent.getLongExtra(EXTRA_ALG, 0)) ?: throw CreateCredentialUnknownException("no algorithm chosen")
        val options = WebAuthnJson.json.decodeFromString(CreationOptions.serializer(), call.requestJson)
        val rpId = options.rp.id ?: throw CreatePublicKeyCredentialDomException(SecurityError(), "rp.id is required")
        val caller = CallerVerifier(this).verify(request.callingAppInfo, rpId)
        debugLog("create request from " + request.callingAppInfo.packageName + " origin=" + caller.origin + " clientDataHash=" + (call.clientDataHash != null), call.requestJson)

        // A browser hashes its own clientDataJSON; for an app the provider writes it, with the app's origin.
        val clientDataJson: ByteArray
        val clientDataHash: ByteArray
        val supplied = call.clientDataHash
        if (supplied != null) {
            clientDataJson = "{}".toByteArray()
            clientDataHash = supplied
        } else {
            clientDataJson = ClientData.build(ClientData.CREATE, Base64Url.decode(options.challenge), caller.origin)
            clientDataHash = sha256(clientDataJson)
        }

        val hardware = Hardware.status(this)
        val kind = alg.kind
        val credentialId = Authenticator.newCredentialId(kind)
        val alias = "lp-" + Base64Url.encode(credentialId)
        val key = withContext(Dispatchers.IO) { KeyVault.generate(alias, alg, clientDataHash, hardware) }
        try {
            val cose = CoseKey.fromPublicKey(alg, key.publicKey)
            val authData = Authenticator.registrationAuthData(rpId, credentialId, cose)
            val sig = signWithUserVerification(
                title = "Create a passkey for " + rpId,
                subtitle = label(alg, key.level),
                signature = KeyVault.signer(alias, alg),
                data = authData.raw + clientDataHash,
            )
            // The key is still signed over behind BiometricPrompt, which is what makes the UV flag true; the
            // statement is dropped when the relying party asked for no attestation. A hybrid request arrives from
            // Play services as CTAP, which has no conveyance preference: the desktop client applies it, so the
            // statement always goes back (CTAP 2.1 §6.1, WebAuthn §5.4.7).
            val attested = AttestationObject(authData, alg.id, sig, key.chain)
            val wantsAttestation = options.attestation == "direct" || options.attestation == "enterprise" ||
                isHybridBridge(request.callingAppInfo.packageName, supplied != null, options.attestation)
            val attestation = if (wantsAttestation) attested else attested.anonymized()

            val dao = CredentialDatabase.get(this).credentials()
            withContext(Dispatchers.IO) {
                // A new discoverable credential replaces any existing one for the same rpId and user handle.
                dao.forUser(rpId, options.user.id).forEach { dao.forget(it) }
                dao.upsert(
                    CredentialEntity(
                        credentialId = Base64Url.encode(credentialId),
                        rpId = rpId,
                        userHandle = options.user.id,
                        userName = options.user.name,
                        userDisplayName = options.user.displayName,
                        kind = kind,
                        alg = alg,
                        securityLevel = key.level,
                        keyAlias = alias,
                        signCount = 0,
                        createdAt = System.currentTimeMillis(),
                        lastUsedAt = null,
                    ),
                )
            }
            return Authenticator.registrationResponse(credentialId, attestation, clientDataJson, cose).also { debugLog("create response", it) }
        } catch (e: Exception) {
            KeyVault.delete(alias)
            if (e is UserCancelled) throw e
            if (e is android.security.keystore.UserNotAuthenticatedException) throw CreatePublicKeyCredentialDomException(NotAllowedError(), e.message)
            throw e
        }
    }

    companion object {
        const val EXTRA_ALG = "dev.localpasskeys.provider.ALG"
        const val EXTRA_EXCLUDED = "dev.localpasskeys.provider.EXCLUDED"

        /**
         * Play services' hybrid authenticator forwards a desktop's CTAP makeCredential: it supplies the client's
         * clientDataHash and has no attestation preference to pass on, so the field is absent.
         */
        fun isHybridBridge(callerPackage: String, clientDataHashSupplied: Boolean, attestation: String?): Boolean =
            callerPackage == "com.google.android.gms" && clientDataHashSupplied && attestation == null
    }
}
