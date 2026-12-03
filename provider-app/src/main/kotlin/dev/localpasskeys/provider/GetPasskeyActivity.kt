package dev.localpasskeys.provider

import android.content.Intent
import android.os.Bundle
import android.util.Log
import androidx.credentials.GetCredentialResponse
import androidx.credentials.GetPublicKeyCredentialOption
import androidx.credentials.PublicKeyCredential
import androidx.credentials.exceptions.GetCredentialCancellationException
import androidx.credentials.exceptions.GetCredentialException
import androidx.credentials.exceptions.GetCredentialUnknownException
import androidx.credentials.exceptions.domerrors.SecurityError
import androidx.credentials.exceptions.publickeycredential.GetPublicKeyCredentialDomException
import androidx.credentials.provider.PendingIntentHandler
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.lifecycleScope
import dev.localpasskeys.webauthn.Authenticator
import dev.localpasskeys.webauthn.Base64Url
import dev.localpasskeys.webauthn.ClientData
import dev.localpasskeys.webauthn.RequestOptions
import dev.localpasskeys.webauthn.WebAuthnJson
import dev.localpasskeys.webauthn.sha256
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** Signs one assertion with the chosen credential, behind BiometricPrompt. */
class GetPasskeyActivity : FragmentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        lifecycleScope.launch {
            val result = Intent()
            try {
                PendingIntentHandler.setGetCredentialResponse(result, GetCredentialResponse(PublicKeyCredential(get())))
            } catch (e: GetCredentialException) {
                PendingIntentHandler.setGetCredentialException(result, e)
            } catch (e: UserCancelled) {
                PendingIntentHandler.setGetCredentialException(result, GetCredentialCancellationException(e.message))
            } catch (e: CallerRejected) {
                Log.w(PasskeyProviderService.TAG, "caller rejected", e)
                PendingIntentHandler.setGetCredentialException(result, GetPublicKeyCredentialDomException(SecurityError(), e.message))
            } catch (e: Exception) {
                Log.e(PasskeyProviderService.TAG, "get failed", e)
                PendingIntentHandler.setGetCredentialException(result, GetCredentialUnknownException(e.message))
            }
            setResult(RESULT_OK, result)
            finish()
        }
    }

    private suspend fun get(): String {
        val request = PendingIntentHandler.retrieveProviderGetCredentialRequest(intent)
            ?: throw GetCredentialUnknownException("no get request")
        val id = intent.getStringExtra(EXTRA_CREDENTIAL_ID) ?: throw GetCredentialUnknownException("no credential chosen")
        val dao = CredentialDatabase.get(this).credentials()
        val c = withContext(Dispatchers.IO) { dao.byId(id) } ?: throw GetCredentialUnknownException("credential no longer exists")
        val option = request.credentialOptions.filterIsInstance<GetPublicKeyCredentialOption>().firstOrNull {
            WebAuthnJson.json.decodeFromString(RequestOptions.serializer(), it.requestJson).rpId == c.rpId
        } ?: throw GetCredentialUnknownException("no public key option for " + c.rpId)
        val options = WebAuthnJson.json.decodeFromString(RequestOptions.serializer(), option.requestJson)
        val caller = CallerVerifier(this).verify(request.callingAppInfo, c.rpId)

        val clientDataJson: ByteArray
        val clientDataHash: ByteArray
        val supplied = option.clientDataHash
        if (supplied != null) {
            clientDataJson = "{}".toByteArray()
            clientDataHash = supplied
        } else {
            clientDataJson = ClientData.build(ClientData.GET, Base64Url.decode(options.challenge), caller.origin)
            clientDataHash = sha256(clientDataJson)
        }

        val signCount = c.signCount + 1
        val authData = Authenticator.assertionAuthData(c.rpId, signCount)
        val sig = signWithUserVerification(
            title = "Sign in to " + c.rpId,
            subtitle = c.userName + " · " + label(c.alg, c.securityLevel),
            signature = KeyVault.signer(c.keyAlias, c.alg),
            data = authData.raw + clientDataHash,
        )
        withContext(Dispatchers.IO) { dao.upsert(c.copy(signCount = signCount, lastUsedAt = System.currentTimeMillis())) }
        return Authenticator.assertionResponse(Base64Url.decode(c.credentialId), clientDataJson, authData, sig, Base64Url.decode(c.userHandle))
    }

    companion object {
        const val EXTRA_CREDENTIAL_ID = "dev.localpasskeys.provider.CREDENTIAL_ID"
    }
}
