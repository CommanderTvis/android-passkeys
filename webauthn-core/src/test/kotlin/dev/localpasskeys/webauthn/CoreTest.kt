package dev.localpasskeys.webauthn

import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.EnumSource

class CborTest {
    @Test
    fun `map keys are written in CTAP2 canonical order`() {
        val m = Cbor.map("authData" to Cbor.Int(1), "fmt" to Cbor.Int(2), "attStmt" to Cbor.Int(3))
        val decoded = Cbor.decode(Cbor.encode(m)) as Cbor.Map
        assertEquals(listOf("fmt", "attStmt", "authData"), decoded.entries.keys.map { (it as Cbor.Text).value })
    }

    @Test
    fun `negative integers and long byte strings round-trip`() {
        val m = Cbor.map(1 to Cbor.Int(-257), -1 to Cbor.Bytes(ByteArray(2592) { it.toByte() }))
        val back = Cbor.decode(Cbor.encode(m)) as Cbor.Map
        assertEquals(-257L, (back[1] as Cbor.Int).value)
        assertEquals(2592, (back[-1] as Cbor.Bytes).value.size)
    }

    @Test
    fun `duplicate keys and trailing bytes are rejected`() {
        assertThrows<WebAuthnException> { Cbor.decode(byteArrayOf(0xa2.toByte(), 0x01, 0x01, 0x01, 0x02)) }
        assertThrows<WebAuthnException> { Cbor.decode(byteArrayOf(0x01, 0x02)) }
    }
}

class CoseKeyTest {
    @ParameterizedTest
    @EnumSource(CoseAlgorithm::class)
    fun `every offered algorithm round-trips through COSE and verifies`(alg: CoseAlgorithm) {
        val key = TestKey(alg)
        val back = CoseKey.decode(key.cose.encode())
        assertEquals(alg, back.alg)
        assertEquals(alg.kind, back.kind)
        val msg = "hello".toByteArray()
        assertTrue(Signatures.verify(alg, back.toPublicKey(), msg, key.sign(msg)))
    }

    @Test
    fun `ML-DSA keys are AKP with a raw public key of the parameter set's size`() {
        val k65 = TestKey(CoseAlgorithm.ML_DSA_65).cose as CoseKey.Akp
        val k87 = TestKey(CoseAlgorithm.ML_DSA_87).cose as CoseKey.Akp
        assertEquals(1952, k65.pub.size)
        assertEquals(2592, k87.pub.size)
        val m = Cbor.decode(k65.encode()) as Cbor.Map
        assertEquals(7L, (m[1] as Cbor.Int).value)
        assertEquals(-49L, (m[3] as Cbor.Int).value)
    }

    @Test
    fun `a key whose kty disagrees with its alg is rejected`() {
        val ec = TestKey(CoseAlgorithm.ES256).cose as CoseKey.Ec2
        val forged = Cbor.map(1 to Cbor.Int(CoseKty.AKP), 3 to Cbor.Int(-7), -1 to Cbor.Bytes(ec.x))
        assertThrows<WebAuthnException> { CoseKey.decode(forged) }
    }

    @Test
    fun `unsupported algorithms are rejected`() {
        val ed = Cbor.map(1 to Cbor.Int(CoseKty.OKP), 3 to Cbor.Int(-8), -1 to Cbor.Int(6), -2 to Cbor.Bytes(ByteArray(32)))
        assertThrows<WebAuthnException> { CoseKey.decode(ed) }
    }
}

class AlgorithmChoiceTest {
    private val all = CoseAlgorithm.entries.toSet()
    private val classicOnly = all.filter { it.kind == CredentialKind.CLASSIC }.toSet()

    @Test
    fun `the site's order decides`() {
        assertEquals(CoseAlgorithm.ES256, CoseAlgorithm.choose(listOf(-7, -49), all))
        assertEquals(CoseAlgorithm.ML_DSA_65, CoseAlgorithm.choose(listOf(-49, -7), all))
    }

    @Test
    fun `a mixed list falls back to classic where ML-DSA is unavailable, a PQ-only list fails`() {
        assertEquals(CoseAlgorithm.ES256, CoseAlgorithm.choose(listOf(-49, -7), classicOnly))
        assertNull(CoseAlgorithm.choose(listOf(-49, -50), classicOnly))
    }

    @Test
    fun `algorithms the provider does not offer are skipped`() {
        assertEquals(CoseAlgorithm.RS256, CoseAlgorithm.choose(listOf(-8, -35, -257), all))
        assertNull(CoseAlgorithm.choose(listOf(-8, -48), all))
    }
}

class AuthenticatorDataTest {
    @Test
    fun `the provider's flags are UP and UV with BE and BS clear`() {
        val key = TestKey(CoseAlgorithm.ML_DSA_87).cose
        val id = Authenticator.newCredentialId(CredentialKind.POST_QUANTUM)
        val ad = AuthenticatorData.parse(Authenticator.registrationAuthData("commandertvis.github.io", id, key).raw)
        assertTrue(ad.has(Flags.UP) && ad.has(Flags.UV) && ad.has(Flags.AT))
        assertTrue(!ad.has(Flags.BE) && !ad.has(Flags.BS))
        assertArrayEquals(id, ad.attested!!.credentialId)
        assertEquals(CredentialKind.POST_QUANTUM.aaguid, ad.attested.aaguid)
        assertEquals(33, id.size)
        assertEquals(CredentialKind.POST_QUANTUM, CredentialKind.ofCredentialId(id))
    }

    @org.junit.jupiter.api.Test
    fun anonymizedAttestationIsTheNoneFormatWithTheSameAuthData() {
        val authData = AuthenticatorData.parse(Authenticator.assertionAuthData("example.com", 1).raw)
        val full = AttestationObject(authData, CoseAlgorithm.ES256.id, byteArrayOf(1, 2, 3), listOf(byteArrayOf(4)))
        val m = Cbor.decode(full.anonymized().encode()).asMap("attestation object")
        org.junit.jupiter.api.Assertions.assertEquals("none", m["fmt"].asText("fmt"))
        org.junit.jupiter.api.Assertions.assertTrue(m["attStmt"].asMap("attStmt").entries.isEmpty())
        org.junit.jupiter.api.Assertions.assertArrayEquals(authData.raw, m["authData"].asBytes("authData"))
    }
}
