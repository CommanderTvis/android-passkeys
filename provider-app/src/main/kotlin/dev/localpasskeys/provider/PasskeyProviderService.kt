package dev.localpasskeys.provider

import android.app.PendingIntent
import android.content.Intent
import android.os.CancellationSignal
import android.os.OutcomeReceiver
import android.util.Log
import androidx.credentials.exceptions.ClearCredentialException
import androidx.credentials.exceptions.CreateCredentialException
import androidx.credentials.exceptions.CreateCredentialUnknownException
import androidx.credentials.exceptions.GetCredentialException
import androidx.credentials.exceptions.GetCredentialUnknownException
import androidx.credentials.provider.BeginCreateCredentialRequest
import androidx.credentials.provider.BeginCreateCredentialResponse
import androidx.credentials.provider.BeginCreatePublicKeyCredentialRequest
import androidx.credentials.provider.BeginGetCredentialRequest
import androidx.credentials.provider.BeginGetCredentialResponse
import androidx.credentials.provider.BeginGetPublicKeyCredentialOption
import androidx.credentials.provider.CreateEntry
import androidx.credentials.provider.CredentialProviderService
import androidx.credentials.provider.ProviderClearCredentialStateRequest
import androidx.credentials.provider.PublicKeyCredentialEntry
import dev.localpasskeys.webauthn.CoseAlgorithm
import dev.localpasskeys.webauthn.CreationOptions
import dev.localpasskeys.webauthn.CredentialKind
import dev.localpasskeys.webauthn.RequestOptions
import dev.localpasskeys.webauthn.WebAuthnJson
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import java.time.Instant
import java.util.concurrent.atomic.AtomicInteger

/**
 * The begin phase: decide what to offer, cheaply. Caller verification, key generation and signing happen in the
 * activities after the user picks an entry.
 */
class PasskeyProviderService : CredentialProviderService() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val requestCodes = AtomicInteger(1)

    override fun onDestroy() {
        scope.cancel()
        super.onDestroy()
    }

    override fun onBeginCreateCredentialRequest(
        request: BeginCreateCredentialRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<BeginCreateCredentialResponse, CreateCredentialException>,
    ) {
        val req = request as? BeginCreatePublicKeyCredentialRequest ?: return callback.onResult(BeginCreateCredentialResponse())
        scope.launch {
            try {
                callback.onResult(beginCreate(req))
            } catch (e: Exception) {
                Log.w(TAG, "begin create failed", e)
                callback.onError(CreateCredentialUnknownException(e.message))
            }
        }
    }

    private suspend fun beginCreate(req: BeginCreatePublicKeyCredentialRequest): BeginCreateCredentialResponse {
        val hardware = Hardware.status(this)
        if (!hardware.enabled) return BeginCreateCredentialResponse()
        val options = WebAuthnJson.json.decodeFromString(CreationOptions.serializer(), req.requestJson)
        val requested = options.pubKeyCredParams.filter { it.type == "public-key" }.map { it.alg }
        // No entry when nothing matches: the ceremony then fails with NotSupportedError.
        val alg = CoseAlgorithm.choose(requested, hardware.offered) ?: return BeginCreateCredentialResponse()
        val level = hardware.levelFor(alg) ?: return BeginCreateCredentialResponse()
        val rpId = options.rp.id ?: return BeginCreateCredentialResponse()

        val dao = CredentialDatabase.get(this).credentials()
        val excludedIds = options.excludeCredentials.map { it.id }.toSet()
        val excluded = dao.forRp(rpId).any { it.credentialId in excludedIds }
        // The site put a post-quantum algorithm first and this phone cannot hold one: say so on the entry.
        val fellBack = requested.firstNotNullOfOrNull { CoseAlgorithm.of(it) }?.kind == CredentialKind.POST_QUANTUM && alg.kind == CredentialKind.CLASSIC

        val intent = Intent(this, CreatePasskeyActivity::class.java)
            .putExtra(CreatePasskeyActivity.EXTRA_ALG, alg.id)
            .putExtra(CreatePasskeyActivity.EXTRA_EXCLUDED, excluded)
        val pi = PendingIntent.getActivity(this, requestCodes.getAndIncrement(), intent, PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        val description = if (excluded) "Already registered on this device" else label(alg, level) + (if (fellBack) FALLBACK_NOTE else "")
        val entry = CreateEntry.Builder(options.user.name, pi)
            .setDescription(description)
            .setIcon(kindIcon(this, alg.kind))
            .setPublicKeyCredentialCount(dao.forRp(rpId).size)
            .build()
        return BeginCreateCredentialResponse.Builder().addCreateEntry(entry).build()
    }

    override fun onBeginGetCredentialRequest(
        request: BeginGetCredentialRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<BeginGetCredentialResponse, GetCredentialException>,
    ) {
        scope.launch {
            try {
                callback.onResult(beginGet(request))
            } catch (e: Exception) {
                Log.w(TAG, "begin get failed", e)
                callback.onError(GetCredentialUnknownException(e.message))
            }
        }
    }

    private suspend fun beginGet(request: BeginGetCredentialRequest): BeginGetCredentialResponse {
        if (!Hardware.status(this).enabled) return BeginGetCredentialResponse()
        val dao = CredentialDatabase.get(this).credentials()
        val out = BeginGetCredentialResponse.Builder()
        for (option in request.beginGetCredentialOptions) {
            if (option !is BeginGetPublicKeyCredentialOption) continue
            val options = WebAuthnJson.json.decodeFromString(RequestOptions.serializer(), option.requestJson)
            val rpId = options.rpId ?: continue
            val allowed = options.allowCredentials.map { it.id }.toSet()
            for (c in dao.forRp(rpId)) {
                if (allowed.isNotEmpty() && c.credentialId !in allowed) continue
                val intent = Intent(this, GetPasskeyActivity::class.java).putExtra(GetPasskeyActivity.EXTRA_CREDENTIAL_ID, c.credentialId)
                val pi = PendingIntent.getActivity(this, requestCodes.getAndIncrement(), intent, PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
                val entry = PublicKeyCredentialEntry.Builder(this, c.userName, pi, option)
                    .setDisplayName(label(c.alg, c.securityLevel))
                    .setIcon(kindIcon(this, c.kind))
                    .apply { c.lastUsedAt?.let { setLastUsedTime(Instant.ofEpochMilli(it)) } }
                    .build()
                out.addCredentialEntry(entry)
            }
        }
        return out.build()
    }

    override fun onClearCredentialStateRequest(
        request: ProviderClearCredentialStateRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<Void?, ClearCredentialException>,
    ) {
        callback.onResult(null)
    }

    companion object {
        const val TAG = "LocalPasskeys"
    }
}
