package dev.localpasskeys.webauthn

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.EnumSource
import java.io.File

/** Real output of the provider's key path on a Pixel 8 (Android 17), checked against Google's attestation roots. */
class PixelFixturesTest {
    private val dir = File("../fixtures/pixel8")

    @ParameterizedTest
    @EnumSource(CoseAlgorithm::class)
    fun `a real Pixel 8 registration and assertion verify against Google's roots`(alg: CoseAlgorithm) {
        val ch = Json.parseToJsonElement(File(dir, alg.coseName + ".challenges.json").readText()).jsonObject
        val rp = RelyingParty(RelyingPartyPolicy(ch["rpId"]!!.jsonPrimitive.content, setOf(ch["origin"]!!.jsonPrimitive.content)))
        val reg = rp.verifyRegistration(File(dir, alg.coseName + ".registration.json").readText(), Base64Url.decode(ch["create"]!!.jsonPrimitive.content), listOf(alg.id))
        assertEquals(alg.kind, reg.kind)
        val expectedLevel = if (alg.kind == CredentialKind.CLASSIC) SecurityLevel.STRONGBOX else SecurityLevel.TRUSTED_ENVIRONMENT
        assertEquals(expectedLevel, reg.securityLevel)
        val a = rp.verifyAssertion(File(dir, alg.coseName + ".assertion.json").readText(), Base64Url.decode(ch["get"]!!.jsonPrimitive.content), reg)
        assertEquals(1L, a.newSignCount)
    }
}
