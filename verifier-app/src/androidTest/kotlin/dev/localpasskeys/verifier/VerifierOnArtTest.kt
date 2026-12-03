package dev.localpasskeys.verifier

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import dev.localpasskeys.webauthn.AttestationTrust
import dev.localpasskeys.webauthn.Base64Url
import dev.localpasskeys.webauthn.CoseAlgorithm
import dev.localpasskeys.webauthn.CoseKey
import dev.localpasskeys.webauthn.CredentialKind
import dev.localpasskeys.webauthn.RegisteredCredential
import dev.localpasskeys.webauthn.RelyingParty
import dev.localpasskeys.webauthn.RelyingPartyPolicy
import dev.localpasskeys.webauthn.SecurityLevel
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.long
import kotlinx.serialization.json.boolean
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/** The verifier as it runs inside the app: Bouncy Castle ML-DSA and Android's JCA on ART, not the laptop JVM. */
@RunWith(AndroidJUnit4::class)
class VerifierOnArtTest {
    private val assets = InstrumentationRegistry.getInstrumentation().context.assets
    private fun read(path: String) = assets.open(path).use { it.readBytes().toString(Charsets.UTF_8) }

    @Test
    fun sharedVectorsGiveTheSameVerdictsOnArt() {
        val doc = Json.parseToJsonElement(read("vectors.json")).jsonObject
        val trust = AttestationTrust(listOf(AttestationTrust.pem(doc["trustRootPem"]!!.jsonPrimitive.content).publicKey))
        val rp = RelyingParty(RelyingPartyPolicy(doc["rpId"]!!.jsonPrimitive.content, setOf(doc["origin"]!!.jsonPrimitive.content), trust))
        val cases = doc["cases"]!!.jsonArray.map { it.jsonObject }
        assertTrue(cases.size > 20)
        for (c in cases) {
            val name = c["name"]!!.jsonPrimitive.content
            val ok = c["expect"]!!.jsonObject["ok"]!!.jsonPrimitive.boolean
            val result = runCatching { run(rp, c) }
            assertEquals(name + ": " + result.exceptionOrNull(), ok, result.isSuccess)
        }
    }

    private fun run(rp: RelyingParty, c: JsonObject) {
        val challenge = Base64Url.decode(c["challenge"]!!.jsonPrimitive.content)
        val response = c["response"]!!.jsonPrimitive.content
        if (c["ceremony"]!!.jsonPrimitive.content == "registration") {
            val algs = c["requestedAlgs"]!!.jsonArray.map { it.jsonPrimitive.long }
            rp.verifyRegistration(response, challenge, algs, c["expectedKind"]?.jsonPrimitive?.content?.let(CredentialKind::valueOf))
        } else {
            val s = c["stored"]!!.jsonObject
            val cose = Base64Url.decode(s["publicKeyCose"]!!.jsonPrimitive.content)
            val key = CoseKey.decode(cose)
            val stored = RegisteredCredential(
                Base64Url.decode(s["credentialId"]!!.jsonPrimitive.content), cose, key.alg, key.kind,
                SecurityLevel.STRONGBOX, key.kind.aaguid, s["signCount"]!!.jsonPrimitive.long,
            )
            rp.verifyAssertion(response, challenge, stored, c["requiredKind"]?.jsonPrimitive?.content?.let(CredentialKind::valueOf))
        }
    }

    @Test
    fun realPixel8FixturesVerifyAgainstGoogleRootsOnArt() {
        for (alg in CoseAlgorithm.entries) {
            val ch = Json.parseToJsonElement(read("pixel8/" + alg.coseName + ".challenges.json")).jsonObject
            val rp = RelyingParty(RelyingPartyPolicy(ch["rpId"]!!.jsonPrimitive.content, setOf(ch["origin"]!!.jsonPrimitive.content)))
            val reg = rp.verifyRegistration(read("pixel8/" + alg.coseName + ".registration.json"), Base64Url.decode(ch["create"]!!.jsonPrimitive.content), listOf(alg.id))
            assertEquals(alg.kind, reg.kind)
            val a = rp.verifyAssertion(read("pixel8/" + alg.coseName + ".assertion.json"), Base64Url.decode(ch["get"]!!.jsonPrimitive.content), reg)
            assertEquals(1L, a.newSignCount)
        }
    }
}
