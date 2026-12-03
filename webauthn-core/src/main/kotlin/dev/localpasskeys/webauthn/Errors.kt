package dev.localpasskeys.webauthn

/** Any rejection: malformed input, a failed check, or a policy violation. The message says which. */
class WebAuthnException(message: String, cause: Throwable? = null) : Exception(message, cause)

internal fun check(condition: Boolean, message: () -> String) {
    if (!condition) throw WebAuthnException(message())
}
