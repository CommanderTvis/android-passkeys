package dev.localpasskeys.verifier

import android.app.Activity
import android.content.Context
import android.content.pm.PackageManager
import androidx.credentials.CreatePublicKeyCredentialRequest
import androidx.credentials.CreatePublicKeyCredentialResponse
import androidx.credentials.CredentialManager
import androidx.credentials.GetCredentialRequest
import androidx.credentials.GetPublicKeyCredentialOption
import androidx.credentials.PublicKeyCredential
import dev.localpasskeys.webauthn.AuthenticatorSelection
import dev.localpasskeys.webauthn.AuthenticationResponse
import dev.localpasskeys.webauthn.Base64Url
import dev.localpasskeys.webauthn.CoseAlgorithm
import dev.localpasskeys.webauthn.CreationOptions
import dev.localpasskeys.webauthn.CredentialDescriptor
import dev.localpasskeys.webauthn.CredentialKind
import dev.localpasskeys.webauthn.PubKeyCredParam
import dev.localpasskeys.webauthn.RelyingParty
import dev.localpasskeys.webauthn.RelyingPartyPolicy
import dev.localpasskeys.webauthn.RequestOptions
import dev.localpasskeys.webauthn.RpEntity
import dev.localpasskeys.webauthn.UserEntity
import dev.localpasskeys.webauthn.WebAuthnJson
import dev.localpasskeys.webauthn.sha256
import java.security.SecureRandom

val CLASSIC_ALGS = listOf(CoseAlgorithm.ES256, CoseAlgorithm.ESP256, CoseAlgorithm.PS256, CoseAlgorithm.RS256).map { it.id }
val PQ_ALGS = listOf(CoseAlgorithm.ML_DSA_65, CoseAlgorithm.ML_DSA_87).map { it.id }

/** The relying party, in-process: challenges, ceremonies through Credential Manager, verification, local storage. */
class Ceremonies(private val context: Context) {
    private val dao = VerifierDatabase.get(context).dao()
    private val random = SecureRandom()
    private val rpId = BuildConfig.RP_ID

    /** This app's own origin as a provider writes it into clientDataJSON. */
    val appOrigin: String by lazy {
        val info = context.packageManager.getPackageInfo(context.packageName, PackageManager.GET_SIGNING_CERTIFICATES)
        val cert = info.signingInfo!!.apkContentsSigners.first().toByteArray()
        "android:apk-key-hash:" + Base64Url.encode(sha256(cert))
    }

    private val rp by lazy { RelyingParty(RelyingPartyPolicy(rpId, setOf("https://$rpId", appOrigin))) }

    private fun randomBytes(n: Int) = ByteArray(n).also(random::nextBytes)

    private suspend fun account(name: String): AccountEntity {
        require(name.isNotBlank()) { "enter an account name first" }
        dao.account(name)?.let { return it }
        val a = AccountEntity(name, Base64Url.encode(randomBytes(16)), Base64Url.encode(randomBytes(16)))
        dao.upsertAccount(a)
        return a
    }

    /** Registers one credential and returns a line for the log. */
    suspend fun register(activity: Activity, name: String, algs: List<Long>, expectedKind: CredentialKind?): String {
        val acct = account(name)
        val handleKind = expectedKind ?: CoseAlgorithm.of(algs.first())!!.kind
        val existing = dao.credentialsNow(acct.name)
        val challenge = randomBytes(32)
        val options = CreationOptions(
            rp = RpEntity(rpId, "Local passkeys verifier"),
            user = UserEntity(acct.handle(handleKind), acct.name, acct.name + " (" + handleKind.label + ")"),
            challenge = Base64Url.encode(challenge),
            pubKeyCredParams = algs.map { PubKeyCredParam(alg = it) },
            // Only same-kind credentials: listing the other kind would make a compliant provider refuse.
            excludeCredentials = existing.filter { it.kind == handleKind }.map { CredentialDescriptor(id = it.credentialId) },
            authenticatorSelection = AuthenticatorSelection(residentKey = "required", userVerification = "required"),
            attestation = "direct",
            timeout = 120_000,
        )
        val request = CreatePublicKeyCredentialRequest(WebAuthnJson.json.encodeToString(CreationOptions.serializer(), options))
        val response = CredentialManager.create(context).createCredential(activity, request) as CreatePublicKeyCredentialResponse
        val r = rp.verifyRegistration(response.registrationResponseJson, challenge, algs, expectedKind)
        dao.upsert(
            RegisteredEntity(
                credentialId = Base64Url.encode(r.credentialId), account = acct.name, kind = r.kind, alg = r.alg,
                securityLevel = r.securityLevel, publicKeyCose = Base64Url.encode(r.publicKeyCose), signCount = r.signCount,
                createdAt = System.currentTimeMillis(), lastUsedAt = null,
            ),
        )
        val fellBack = expectedKind == null && CoseAlgorithm.of(algs.first())?.kind != r.kind
        return "registered " + r.kind.label + " · " + r.alg.coseName + " · " + r.securityLevel.label + if (fellBack) " (post-quantum unavailable on that device)" else ""
    }

    suspend fun signIn(activity: Activity, name: String, requiredKind: CredentialKind?): String {
        val acct = account(name)
        val creds = dao.credentialsNow(acct.name).filter { requiredKind == null || it.kind == requiredKind }
        require(creds.isNotEmpty()) { if (requiredKind != null) "no " + requiredKind.label + " credential for this account" else "no credential for this account" }
        val challenge = randomBytes(32)
        val options = RequestOptions(
            challenge = Base64Url.encode(challenge),
            rpId = rpId,
            allowCredentials = creds.map { CredentialDescriptor(id = it.credentialId) },
            userVerification = "required",
            timeout = 120_000,
        )
        val option = GetPublicKeyCredentialOption(WebAuthnJson.json.encodeToString(RequestOptions.serializer(), options))
        val credential = CredentialManager.create(context).getCredential(activity, GetCredentialRequest(listOf(option))).credential as PublicKeyCredential
        val json = credential.authenticationResponseJson
        val id = WebAuthnJson.json.decodeFromString(AuthenticationResponse.serializer(), json).rawId
        val stored = creds.firstOrNull { it.credentialId == id } ?: error("unknown credential " + id)
        val registered = dev.localpasskeys.webauthn.RegisteredCredential(
            Base64Url.decode(stored.credentialId), Base64Url.decode(stored.publicKeyCose), stored.alg, stored.kind,
            stored.securityLevel, stored.kind.aaguid, stored.signCount,
        )
        val r = rp.verifyAssertion(json, challenge, registered, requiredKind)
        dao.upsert(stored.copy(signCount = r.newSignCount, lastUsedAt = System.currentTimeMillis()))
        return (if (requiredKind != null) "post-quantum step-up passed" else "signed in") + " with " + r.kind.label + " · " + stored.alg.coseName + " · " + stored.securityLevel.label
    }

    fun credentials(name: String) = dao.credentials(name)

    suspend fun forget(id: String) = dao.delete(id)
}
