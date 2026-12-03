package dev.localpasskeys.provider

import androidx.biometric.BiometricManager.Authenticators.BIOMETRIC_STRONG
import androidx.biometric.BiometricManager.Authenticators.DEVICE_CREDENTIAL
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import kotlinx.coroutines.suspendCancellableCoroutine
import java.security.Signature
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException

class UserCancelled : Exception("cancelled by the user")

/** Unlocks [signature] with a strong biometric or the device credential, then signs [data] inside the prompt's grant. */
suspend fun FragmentActivity.signWithUserVerification(title: String, subtitle: String, signature: Signature, data: ByteArray): ByteArray =
    suspendCancellableCoroutine { cont ->
        val prompt = BiometricPrompt(this, ContextCompat.getMainExecutor(this), object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                val s = result.cryptoObject?.signature
                if (s == null) {
                    cont.resumeWithException(IllegalStateException("BiometricPrompt returned no signature"))
                    return
                }
                try {
                    s.update(data)
                    cont.resume(s.sign())
                } catch (e: Exception) {
                    cont.resumeWithException(e)
                }
            }

            override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                if (cont.isActive) {
                    cont.resumeWithException(
                        if (errorCode == BiometricPrompt.ERROR_USER_CANCELED || errorCode == BiometricPrompt.ERROR_NEGATIVE_BUTTON || errorCode == BiometricPrompt.ERROR_CANCELED) UserCancelled()
                        else IllegalStateException(errString.toString()),
                    )
                }
            }
        })
        val info = BiometricPrompt.PromptInfo.Builder()
            .setTitle(title)
            .setSubtitle(subtitle)
            .setAllowedAuthenticators(BIOMETRIC_STRONG or DEVICE_CREDENTIAL)
            .build()
        prompt.authenticate(info, BiometricPrompt.CryptoObject(signature))
        cont.invokeOnCancellation { prompt.cancelAuthentication() }
    }
