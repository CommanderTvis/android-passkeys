package dev.localpasskeys.webauthn

import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import org.junit.jupiter.api.Test
import java.io.File

/**
 * Writes every case below as JSON for web-verifier, after checking each against this library first, so the two
 * implementations are held to the same verdicts.
 */
class VectorsTest {
    private val authority = TestAuthority()
    private val s = Scenario(authority)
    private val algs = CoseAlgorithm.entries.map { it.id }
    private val getChallenge = ByteArray(32) { (100 + it).toByte() }
    private val cases = ArrayList<JsonObject>()

    private fun registration(name: String, r: Scenario.Registration, requested: List<Long> = algs, expectedKind: CredentialKind? = null, reject: String? = null) {
        val result = runCatching { s.rp.verifyRegistration(r.json, r.challenge, requested, expectedKind) }
        check(result.isSuccess == (reject == null)) { name + ": expected " + (reject ?: "success") + ", got " + result }
        if (reject != null) check(result.exceptionOrNull()!!.message!!.contains(reject, true)) { name + ": " + result.exceptionOrNull()!!.message }
        cases += buildJsonObject {
            put("name", name)
            put("ceremony", "registration")
            put("response", r.json)
            put("challenge", Base64Url.encode(r.challenge))
            put("requestedAlgs", JsonArray(requested.map { JsonPrimitive(it) }))
            expectedKind?.let { put("expectedKind", it.name) }
            put("expect", buildJsonObject {
                put("ok", reject == null)
                result.getOrNull()?.let {
                    put("kind", it.kind.name)
                    put("alg", it.alg.id)
                    put("securityLevel", it.securityLevel.name)
                }
                reject?.let { put("reason", it) }
            })
        }
    }

    private fun assertion(name: String, r: Scenario.Registration, json: String, storedSignCount: Long, requiredKind: CredentialKind? = null, reject: String? = null) {
        val stored = s.rp.verifyRegistration(r.json, r.challenge, algs).copy(signCount = storedSignCount)
        val result = runCatching { s.rp.verifyAssertion(json, getChallenge, stored, requiredKind) }
        check(result.isSuccess == (reject == null)) { name + ": expected " + (reject ?: "success") + ", got " + result }
        cases += buildJsonObject {
            put("name", name)
            put("ceremony", "assertion")
            put("response", json)
            put("challenge", Base64Url.encode(getChallenge))
            put("stored", buildJsonObject {
                put("credentialId", Base64Url.encode(stored.credentialId))
                put("publicKeyCose", Base64Url.encode(stored.publicKeyCose))
                put("signCount", stored.signCount)
                put("kind", stored.kind.name)
            })
            requiredKind?.let { put("requiredKind", it.name) }
            put("expect", buildJsonObject {
                put("ok", reject == null)
                result.getOrNull()?.let { put("newSignCount", it.newSignCount); put("kind", it.kind.name) }
                reject?.let { put("reason", it) }
            })
        }
    }

    @Test
    fun `write vectors`() {
        for (alg in CoseAlgorithm.entries) {
            val r = s.register(alg)
            registration("register " + alg.coseName, r)
            assertion("assert " + alg.coseName, r, s.assert(r, 1), 0)
        }
        val ml65 = s.register(CoseAlgorithm.ML_DSA_65)
        val es = s.register(CoseAlgorithm.ES256)
        registration("TEE classic key is accepted", s.register(CoseAlgorithm.ES256, level = SecurityLevel.TRUSTED_ENVIRONMENT))
        registration("software key is rejected", s.register(CoseAlgorithm.ES256, level = SecurityLevel.SOFTWARE), reject = "Software")
        registration("BE=1 is rejected", s.register(CoseAlgorithm.ES256, flags = Authenticator.FLAGS or Flags.BE), reject = "BE=1")
        registration("BS=1 is rejected", s.register(CoseAlgorithm.ML_DSA_65, flags = Authenticator.FLAGS or Flags.BS), reject = "BS=1")
        registration("missing UV is rejected", s.register(CoseAlgorithm.ES256, flags = Flags.UP), reject = "user verification")
        registration("classic key with PQ credential ID is rejected", s.register(CoseAlgorithm.ES256, kindOverride = CredentialKind.POST_QUANTUM), reject = "disagrees")
        registration("PQ key with classic credential ID is rejected", s.register(CoseAlgorithm.ML_DSA_65, kindOverride = CredentialKind.CLASSIC), reject = "disagrees")
        registration("PQ-only ceremony answered classic is rejected", es, expectedKind = CredentialKind.POST_QUANTUM, reject = "expected a Post-quantum")
        registration("unrequested algorithm is rejected", ml65, requested = listOf(-7), reject = "not among")
        registration("wrong origin is rejected", s.register(CoseAlgorithm.ML_DSA_65, clientOrigin = "https://evil.example"), reject = "origin")
        registration("wrong rpId is rejected", s.register(CoseAlgorithm.ML_DSA_87, clientRpId = "evil.example"), reject = "rpIdHash")
        registration("wrong attestationChallenge is rejected", s.register(CoseAlgorithm.ML_DSA_65, keyDescriptionChallenge = ByteArray(32)), reject = "attestationChallenge")
        registration("imported key is rejected", s.register(CoseAlgorithm.ES256, keyOrigin = 2), reject = "not generated")
        registration("tampered ML-DSA signature is rejected", s.register(CoseAlgorithm.ML_DSA_65, tamperSignature = true), reject = "signature")
        registration("foreign attestation root is rejected", Scenario(TestAuthority()).register(CoseAlgorithm.ES256), reject = "trusted root")
        assertion("PQ step-up accepts PQ", ml65, s.assert(ml65, 3), 2, CredentialKind.POST_QUANTUM)
        assertion("PQ step-up refuses classic", es, s.assert(es, 1), 0, CredentialKind.POST_QUANTUM, reject = "requires a Post-quantum")
        assertion("non-increasing sign count is rejected", ml65, s.assert(ml65, 5), 5, reject = "sign count")
        assertion("BE=1 assertion is rejected", es, s.assert(es, 1, flags = Authenticator.FLAGS or Flags.BE), 0, reject = "BE=1")
        assertion("wrong origin assertion is rejected", es, s.assert(es, 1, clientOrigin = "https://evil.example"), 0, reject = "origin")

        val doc = buildJsonObject {
            put("rpId", s.rpId)
            put("origin", s.origin)
            put("trustRootPem", authority.rootPem())
            put("cases", JsonArray(cases))
        }
        System.getProperty("vectors.out")?.let { File(it).apply { parentFile.mkdirs() }.writeText(doc.toString()) }
    }
}
