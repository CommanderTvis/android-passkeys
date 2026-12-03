package dev.localpasskeys.provider

import android.content.Context
import android.graphics.drawable.Icon
import dev.localpasskeys.webauthn.CoseAlgorithm
import dev.localpasskeys.webauthn.CredentialKind
import dev.localpasskeys.webauthn.SecurityLevel

/** "Classic · ES256 · StrongBox", "Post-quantum · ML-DSA-65 · TEE": the kind, the algorithm and where the key lives. */
fun label(alg: CoseAlgorithm, level: SecurityLevel): String = alg.kind.label + " · " + alg.coseName + " · " + level.label

fun kindIcon(context: Context, kind: CredentialKind): Icon =
    Icon.createWithResource(context, if (kind == CredentialKind.POST_QUANTUM) R.drawable.ic_shield else R.drawable.ic_key)

const val FALLBACK_NOTE = " (post-quantum unavailable on this device)"
