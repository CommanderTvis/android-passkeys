package dev.localpasskeys.webauthn

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.EnumSource

class RelyingPartyTest {
    private val authority = TestAuthority()
    private val s = Scenario(authority)
    private val allAlgs = CoseAlgorithm.entries.map { it.id }
    private val getChallenge = ByteArray(32) { (100 + it).toByte() }

    private fun rejects(reason: String, block: () -> Unit) {
        val e = assertThrows<WebAuthnException>(block)
        check(e.message!!.contains(reason, ignoreCase = true)) { "expected '" + reason + "' in: " + e.message }
    }

    private fun reg(r: Scenario.Registration, algs: List<Long> = allAlgs, kind: CredentialKind? = null) =
        s.rp.verifyRegistration(r.json, r.challenge, algs, kind)

    @ParameterizedTest
    @EnumSource(CoseAlgorithm::class)
    fun `registration and two assertions verify for every algorithm, and the kind comes from the key`(alg: CoseAlgorithm) {
        val r = s.register(alg)
        val cred = reg(r)
        assertEquals(alg, cred.alg)
        assertEquals(alg.kind, cred.kind)
        val first = s.rp.verifyAssertion(s.assert(r, 1), getChallenge, cred)
        assertEquals(1, first.newSignCount)
        val second = s.rp.verifyAssertion(s.assert(r, 2), getChallenge, cred.copy(signCount = 1))
        assertEquals(alg.kind, second.kind)
    }

    @Test
    fun `backup-eligible and backed-up credentials are rejected`() {
        rejects("BE=1") { reg(s.register(CoseAlgorithm.ES256, flags = Authenticator.FLAGS or Flags.BE)) }
        rejects("BS=1") { reg(s.register(CoseAlgorithm.ES256, flags = Authenticator.FLAGS or Flags.BS)) }
    }

    @Test
    fun `missing user verification is rejected`() {
        rejects("user verification") { reg(s.register(CoseAlgorithm.ES256, flags = Flags.UP)) }
    }

    @Test
    fun `a credential ID or AAGUID that claims the other kind is rejected`() {
        rejects("disagrees") { reg(s.register(CoseAlgorithm.ES256, kindOverride = CredentialKind.POST_QUANTUM)) }
        rejects("disagrees") { reg(s.register(CoseAlgorithm.ML_DSA_65, kindOverride = CredentialKind.CLASSIC)) }
    }

    @Test
    fun `a post-quantum ceremony that comes back classic is rejected`() {
        rejects("expected a Post-quantum") { reg(s.register(CoseAlgorithm.ES256), kind = CredentialKind.POST_QUANTUM) }
    }

    @Test
    fun `an algorithm the ceremony did not request is rejected`() {
        rejects("not among") { reg(s.register(CoseAlgorithm.ML_DSA_87), algs = listOf(-49, -7)) }
    }

    @Test
    fun `software keys are rejected, TEE and StrongBox keys are accepted`() {
        rejects("Software") { reg(s.register(CoseAlgorithm.ES256, level = SecurityLevel.SOFTWARE)) }
        assertEquals(SecurityLevel.TRUSTED_ENVIRONMENT, reg(s.register(CoseAlgorithm.ES256, level = SecurityLevel.TRUSTED_ENVIRONMENT)).securityLevel)
        assertEquals(SecurityLevel.STRONGBOX, reg(s.register(CoseAlgorithm.ML_DSA_65, level = SecurityLevel.STRONGBOX)).securityLevel)
    }

    @Test
    fun `wrong challenge, origin, rpId, attestation challenge, key origin or signature is rejected`() {
        val ok = s.register(CoseAlgorithm.ML_DSA_65)
        rejects("challenge mismatch") { s.rp.verifyRegistration(ok.json, ByteArray(32), allAlgs) }
        rejects("origin") { reg(s.register(CoseAlgorithm.ML_DSA_65, clientOrigin = "https://evil.example")) }
        rejects("rpIdHash") { reg(s.register(CoseAlgorithm.ML_DSA_65, clientRpId = "evil.example")) }
        rejects("attestationChallenge") { reg(s.register(CoseAlgorithm.ML_DSA_65, keyDescriptionChallenge = ByteArray(32))) }
        rejects("not generated") { reg(s.register(CoseAlgorithm.ML_DSA_65, keyOrigin = 2)) }
        rejects("signature") { reg(s.register(CoseAlgorithm.ML_DSA_65, tamperSignature = true)) }
    }

    @Test
    fun `a chain from another root is rejected`() {
        val r = Scenario(TestAuthority()).register(CoseAlgorithm.ES256)
        rejects("trusted root") { reg(r) }
    }

    @Test
    fun `the post-quantum step-up refuses a classic credential`() {
        val r = s.register(CoseAlgorithm.ES256)
        rejects("requires a Post-quantum") { s.rp.verifyAssertion(s.assert(r, 1), getChallenge, reg(r), CredentialKind.POST_QUANTUM) }
    }

    @Test
    fun `a sign count that does not increase is rejected`() {
        val r = s.register(CoseAlgorithm.ML_DSA_65)
        rejects("sign count") { s.rp.verifyAssertion(s.assert(r, 5), getChallenge, reg(r).copy(signCount = 5)) }
    }
}
