package dev.localpasskeys.webauthn

import java.security.MessageDigest
import java.util.Base64

object Base64Url {
    private val enc = Base64.getUrlEncoder().withoutPadding()
    private val dec = Base64.getUrlDecoder()

    fun encode(b: ByteArray): String = enc.encodeToString(b)

    /** Accepts padded or unpadded base64url. */
    fun decode(s: String): ByteArray = try {
        dec.decode(s.trimEnd('='))
    } catch (e: IllegalArgumentException) {
        throw WebAuthnException("invalid base64url", e)
    }
}

fun sha256(vararg parts: ByteArray): ByteArray {
    val md = MessageDigest.getInstance("SHA-256")
    parts.forEach(md::update)
    return md.digest()
}

fun ByteArray.toHex(): String = joinToString("") { "%02x".format(it) }

fun String.hexToBytes(): ByteArray {
    val s = replace(":", "").replace(" ", "")
    require(s.length % 2 == 0) { "odd hex length" }
    return ByteArray(s.length / 2) { s.substring(it * 2, it * 2 + 2).toInt(16).toByte() }
}

internal fun constantTimeEquals(a: ByteArray, b: ByteArray): Boolean = MessageDigest.isEqual(a, b)
