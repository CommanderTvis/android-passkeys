package dev.localpasskeys.webauthn

import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json

@Serializable
data class ClientData(
    val type: String,
    val challenge: String,
    val origin: String,
    val crossOrigin: Boolean = false,
) {
    companion object {
        const val CREATE = "webauthn.create"
        const val GET = "webauthn.get"

        private val json = Json { ignoreUnknownKeys = true }

        /** Serializes in the member order WebAuthn's limited verification algorithm expects. */
        fun build(type: String, challenge: ByteArray, origin: String): ByteArray =
            ("{\"type\":" + quote(type) + ",\"challenge\":" + quote(Base64Url.encode(challenge)) +
                ",\"origin\":" + quote(origin) + ",\"crossOrigin\":false}").toByteArray(Charsets.UTF_8)

        fun parse(bytes: ByteArray): ClientData = try {
            json.decodeFromString(serializer(), String(bytes, Charsets.UTF_8))
        } catch (e: Exception) {
            throw WebAuthnException("malformed clientDataJSON", e)
        }

        private fun quote(s: String): String {
            val sb = StringBuilder("\"")
            for (c in s) {
                when {
                    c == '"' -> sb.append("\\\"")
                    c == '\\' -> sb.append("\\\\")
                    c < ' ' -> sb.append("\\u%04x".format(c.code))
                    else -> sb.append(c)
                }
            }
            return sb.append('"').toString()
        }
    }
}
