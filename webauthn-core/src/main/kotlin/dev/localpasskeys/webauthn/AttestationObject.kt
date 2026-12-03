package dev.localpasskeys.webauthn

import java.security.cert.X509Certificate

/**
 * An attestation object. The verifiers here accept only android-key. The provider writes android-key when the
 * relying party asks for attestation, and the "none" format (empty attStmt, AAGUID kept) when it asks for none,
 * as WebAuthn §5.4.7 has a client do, so relying parties that do not want attestation are not made to parse it.
 */
class AttestationObject(
    val authData: AuthenticatorData,
    val alg: Long,
    val signature: ByteArray,
    val x5c: List<ByteArray>,
) {
    val certificates: List<X509Certificate> by lazy { x5c.map(AttestationTrust::der) }

    fun encode(): ByteArray = Cbor.encode(
        if (x5c.isEmpty()) {
            Cbor.map("fmt" to Cbor.Text(NONE), "attStmt" to Cbor.map(), "authData" to Cbor.Bytes(authData.raw))
        } else {
            androidKey()
        },
    )

    /** The same credential with its attestation statement removed. */
    fun anonymized(): AttestationObject = AttestationObject(authData, alg, ByteArray(0), emptyList())

    private fun androidKey() = (
        Cbor.map(
            "fmt" to Cbor.Text(FORMAT),
            "attStmt" to Cbor.map(
                "alg" to Cbor.Int(alg),
                "sig" to Cbor.Bytes(signature),
                "x5c" to Cbor.Array(x5c.map { Cbor.Bytes(it) }),
            ),
            "authData" to Cbor.Bytes(authData.raw),
        )
    )

    companion object {
        const val FORMAT = "android-key"
        const val NONE = "none"

        fun decode(bytes: ByteArray): AttestationObject {
            val m = Cbor.decode(bytes).asMap("attestation object")
            val fmt = m["fmt"].asText("fmt")
            check(fmt == FORMAT) { "attestation format " + fmt + " is not accepted; only " + FORMAT }
            val st = m["attStmt"].asMap("attStmt")
            val x5c = (st["x5c"] as? Cbor.Array)?.items?.map { it.asBytes("x5c entry") } ?: throw WebAuthnException("x5c missing")
            check(x5c.isNotEmpty()) { "x5c is empty" }
            return AttestationObject(
                authData = AuthenticatorData.parse(m["authData"].asBytes("authData")),
                alg = st["alg"].asLong("attStmt alg"),
                signature = st["sig"].asBytes("attStmt sig"),
                x5c = x5c,
            )
        }
    }
}
