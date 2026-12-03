package dev.localpasskeys.webauthn

import java.nio.ByteBuffer
import java.util.UUID

object Flags {
    const val UP = 0x01
    const val UV = 0x04
    const val BE = 0x08
    const val BS = 0x10
    const val AT = 0x40
    const val ED = 0x80
}

class AttestedCredential(val aaguid: UUID, val credentialId: ByteArray, val publicKey: CoseKey)

/** WebAuthn authenticator data: rpIdHash, flags, signCount, and attested credential data when AT is set. */
class AuthenticatorData(
    val rpIdHash: ByteArray,
    val flags: Int,
    val signCount: Long,
    val attested: AttestedCredential?,
    /** The exact bytes, kept for signature checks. */
    val raw: ByteArray,
) {
    fun has(flag: Int) = flags and flag != 0

    companion object {
        fun build(rpId: String, flags: Int, signCount: Long, attested: AttestedCredential?): AuthenticatorData {
            val f = if (attested != null) flags or Flags.AT else flags and Flags.AT.inv()
            val head = ByteBuffer.allocate(37)
            head.put(sha256(rpId.toByteArray(Charsets.UTF_8)))
            head.put(f.toByte())
            head.putInt(signCount.toInt())
            var raw = head.array()
            if (attested != null) {
                val idLen = attested.credentialId.size
                check(idLen <= 1023) { "credential ID too long" }
                val acd = ByteBuffer.allocate(18)
                acd.put(uuidBytes(attested.aaguid))
                acd.putShort(idLen.toShort())
                raw += acd.array() + attested.credentialId + attested.publicKey.encode()
            }
            return parse(raw)
        }

        fun parse(raw: ByteArray): AuthenticatorData {
            check(raw.size >= 37) { "authenticator data shorter than 37 bytes" }
            val buf = ByteBuffer.wrap(raw)
            val rpIdHash = ByteArray(32).also { buf.get(it) }
            val flags = buf.get().toInt() and 0xff
            val signCount = buf.int.toLong() and 0xffffffffL
            var attested: AttestedCredential? = null
            if (flags and Flags.AT != 0) {
                check(raw.size >= 37 + 18) { "attested credential data truncated" }
                val aaguidBytes = ByteArray(16).also { buf.get(it) }
                val idLen = buf.short.toInt() and 0xffff
                check(idLen in 1..1023 && buf.remaining() >= idLen) { "invalid credential ID length" }
                val credId = ByteArray(idLen).also { buf.get(it) }
                val (keyCbor, used) = Cbor.decodePrefix(raw, buf.position())
                buf.position(buf.position() + used)
                attested = AttestedCredential(uuidOf(aaguidBytes), credId, CoseKey.decode(keyCbor.asMap("credential public key")))
            }
            if (flags and Flags.ED != 0) {
                val (_, used) = Cbor.decodePrefix(raw, buf.position())
                buf.position(buf.position() + used)
            }
            check(!buf.hasRemaining()) { "trailing bytes in authenticator data" }
            return AuthenticatorData(rpIdHash, flags, signCount, attested, raw)
        }

        fun uuidBytes(u: UUID): ByteArray =
            ByteBuffer.allocate(16).putLong(u.mostSignificantBits).putLong(u.leastSignificantBits).array()

        fun uuidOf(b: ByteArray): UUID {
            val bb = ByteBuffer.wrap(b)
            return UUID(bb.long, bb.long)
        }
    }
}
