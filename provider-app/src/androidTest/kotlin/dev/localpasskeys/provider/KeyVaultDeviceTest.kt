package dev.localpasskeys.provider

import android.os.Build
import android.util.Log
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import dev.localpasskeys.webauthn.AttestationObject
import dev.localpasskeys.webauthn.Base64Url
import dev.localpasskeys.webauthn.AttestationTrust
import dev.localpasskeys.webauthn.Authenticator
import dev.localpasskeys.webauthn.ClientData
import dev.localpasskeys.webauthn.CoseAlgorithm
import dev.localpasskeys.webauthn.CoseKey
import dev.localpasskeys.webauthn.CredentialKind
import dev.localpasskeys.webauthn.RelyingParty
import dev.localpasskeys.webauthn.RelyingPartyPolicy
import dev.localpasskeys.webauthn.SecurityLevel
import dev.localpasskeys.webauthn.sha256
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Real Keystore keys, real attestation, the shared verifier. Keys here are generated without per-use
 * authentication so the test runs unattended; the BiometricPrompt path is covered by the manual checklist.
 * On a physical phone the chain must end at Google's root; the emulator's software KeyMint has its own root.
 */
@RunWith(AndroidJUnit4::class)
class KeyVaultDeviceTest {
    private val context = InstrumentationRegistry.getInstrumentation().targetContext
    private val hardware = Hardware.status(context)
    private val rpId = "commandertvis.github.io"
    private val origin = "android:apk-key-hash:test"
    private val isEmulator = Build.HARDWARE == "ranchu" || Build.FINGERPRINT.contains("generic")

    @Test
    fun providerIsEnabledOnPhonesWithHardwareKeystore() {
        Log.i(TAG, "hardware: " + hardware)
        if (!isEmulator) assertTrue("no hardware-backed Keystore", hardware.enabled)
    }

    @Test
    fun everyOfferedAlgorithmRegistersAndAssertsWhereThePlacementRuleSays() {
        assertTrue("nothing offered", hardware.offered.isNotEmpty())
        for (alg in CoseAlgorithm.entries) {
            if (alg !in hardware.offered) {
                Log.i(TAG, alg.coseName + ": not offered on this phone")
                continue
            }
            val challenge = ByteArray(32) { (it + alg.id).toByte() }
            val clientData = ClientData.build(ClientData.CREATE, challenge, origin)
            val cdh = sha256(clientData)
            val credentialId = Authenticator.newCredentialId(alg.kind)
            val alias = "test-" + alg.coseName
            val key = KeyVault.generate(alias, alg, cdh, hardware, requireAuth = false)
            try {
                assertEquals(alg.coseName + " placement", hardware.levelFor(alg), key.level)
                val cose = CoseKey.fromPublicKey(alg, key.publicKey)
                val authData = Authenticator.registrationAuthData(rpId, credentialId, cose)
                val sig = KeyVault.signer(alias, alg).run { update(authData.raw + cdh); sign() }
                val json = Authenticator.registrationResponse(credentialId, AttestationObject(authData, alg.id, sig, key.chain), clientData, cose)

                val trust = if (isEmulator) AttestationTrust(listOf(AttestationTrust.der(key.chain.last()).publicKey)) else AttestationTrust.google
                val rp = RelyingParty(RelyingPartyPolicy(rpId, setOf(origin), trust))
                val registered = rp.verifyRegistration(json, challenge, listOf(alg.id))
                assertEquals(alg.kind, registered.kind)
                assertEquals(key.level, registered.securityLevel)
                if (alg.kind == CredentialKind.CLASSIC && hardware.hasStrongBox) assertEquals(SecurityLevel.STRONGBOX, registered.securityLevel)

                val getChallenge = ByteArray(32) { (it * 3).toByte() }
                val getClientData = ClientData.build(ClientData.GET, getChallenge, origin)
                val ad = Authenticator.assertionAuthData(rpId, 1)
                val asig = KeyVault.signer(alias, alg).run { update(ad.raw + sha256(getClientData)); sign() }
                val assertion = Authenticator.assertionResponse(credentialId, getClientData, ad, asig, "user".toByteArray())
                val result = rp.verifyAssertion(assertion, getChallenge, registered)
                assertEquals(1L, result.newSignCount)

                emitFixture(alg.coseName + ".registration.json", json)
                emitFixture(alg.coseName + ".assertion.json", assertion)
                emitFixture(alg.coseName + ".challenges.json", challengesJson(challenge, getChallenge))
                Log.i(TAG, alg.coseName + ": " + key.level.label + ", chain " + key.chain.size + ", signature " + sig.size + " B: verified")
            } finally {
                KeyVault.delete(alias)
            }
        }
    }

    /** The real create path: per-use auth-bound keys. Generation needs no prompt; signing without one must fail. */
    @Test
    fun authBoundKeysGenerateWhereThePlacementRuleSaysAndRefuseToSignWithoutAPrompt() {
        for (alg in hardware.offered) {
            val alias = "test-auth-" + alg.coseName
            val challenge = ByteArray(32) { 7 }
            val key = KeyVault.generate(alias, alg, challenge, hardware, requireAuth = true)
            try {
                assertEquals(alg.coseName + " placement", hardware.levelFor(alg), key.level)
                val desc = dev.localpasskeys.webauthn.KeyDescription.parse(AttestationTrust.der(key.chain.first()))
                assertTrue(desc.attestationChallenge.contentEquals(challenge))
                assertEquals(key.level, desc.keyMintSecurityLevel)
                val refused = runCatching { KeyVault.signer(alias, alg).run { update(ByteArray(8)); sign() } }.exceptionOrNull()
                assertTrue(alg.coseName + " signed without user authentication", refused != null)
                Log.i(TAG, alg.coseName + " auth-bound: " + key.level.label + ", unprompted sign refused with " + refused!!.javaClass.simpleName)
            } finally {
                KeyVault.delete(alias)
            }
        }
    }

    private fun challengesJson(create: ByteArray, get: ByteArray): String = kotlinx.serialization.json.buildJsonObject {
        put("create", kotlinx.serialization.json.JsonPrimitive(Base64Url.encode(create)))
        put("get", kotlinx.serialization.json.JsonPrimitive(Base64Url.encode(get)))
        put("origin", kotlinx.serialization.json.JsonPrimitive(origin))
        put("rpId", kotlinx.serialization.json.JsonPrimitive(rpId))
    }.toString()

    /** The test APK is uninstalled after the run, so fixtures leave the phone through logcat, in chunks. */
    private fun emitFixture(name: String, text: String) {
        val chunks = text.chunked(3000)
        chunks.forEachIndexed { i, c -> Log.i(FIXTURE_TAG, name + " " + (i + 1) + "/" + chunks.size + " " + c) }
    }

    companion object {
        const val TAG = "LocalPasskeysTest"
        const val FIXTURE_TAG = "LocalPasskeysFixture"
    }
}
