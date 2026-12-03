package dev.localpasskeys.provider

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.util.Log
import dev.localpasskeys.webauthn.CoseAlgorithm
import dev.localpasskeys.webauthn.CredentialKind
import dev.localpasskeys.webauthn.SecurityLevel
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.spec.ECGenParameterSpec

/** What this phone's Keystore can do, measured once per OS build. */
data class HardwareStatus(
    val hasStrongBox: Boolean,
    /** Level of a probe key generated without StrongBox: TEE on real phones, software on phones with no TEE. */
    val baseLevel: SecurityLevel?,
    /** Where an ML-DSA key ends up, StrongBox tried first; null when neither StrongBox nor TEE generates one. */
    val mlDsaLevel: SecurityLevel?,
) {
    /** The provider disables itself only when the phone has no hardware-backed Keystore at all. */
    val enabled: Boolean get() = baseLevel == SecurityLevel.TRUSTED_ENVIRONMENT || baseLevel == SecurityLevel.STRONGBOX

    val classicLevel: SecurityLevel get() = if (hasStrongBox) SecurityLevel.STRONGBOX else SecurityLevel.TRUSTED_ENVIRONMENT

    fun levelFor(alg: CoseAlgorithm): SecurityLevel? = when (alg.kind) {
        CredentialKind.CLASSIC -> classicLevel
        CredentialKind.POST_QUANTUM -> mlDsaLevel
    }

    /** Same set on every phone: what StrongBox can hold for classic, ML-DSA where any hardware holds it. */
    val offered: Set<CoseAlgorithm>
        get() = if (!enabled) emptySet() else CoseAlgorithm.entries.filter { levelFor(it) != null }.toSet()
}

object Hardware {
    private const val TAG = "LocalPasskeys"
    private const val PREFS = "hardware"

    @Volatile private var cached: HardwareStatus? = null

    /** Single-flight: two concurrent probes would share aliases and delete each other's keys mid-measurement. */
    @Synchronized
    fun status(context: Context): HardwareStatus {
        cached?.let { return it }
        val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        if (prefs.getString("fingerprint", null) == Build.FINGERPRINT) {
            val s = HardwareStatus(
                hasStrongBox = prefs.getBoolean("strongbox", false),
                baseLevel = prefs.getString("base", null)?.let(SecurityLevel::valueOf),
                mlDsaLevel = prefs.getString("mldsa", null)?.let(SecurityLevel::valueOf),
            )
            cached = s
            return s
        }
        val s = probe(context)
        // A failed base probe may be transient; measure again next time rather than disabling until the next OS update.
        if (s.baseLevel == null) return s
        prefs.edit()
            .putString("fingerprint", Build.FINGERPRINT)
            .putBoolean("strongbox", s.hasStrongBox)
            .putString("base", s.baseLevel.name)
            .putString("mldsa", s.mlDsaLevel?.name)
            .apply()
        cached = s
        return s
    }

    private fun probe(context: Context): HardwareStatus {
        val hasStrongBox = context.packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)
        val base = runCatching {
            generateProbe("probe-ec", KeyProperties.KEY_ALGORITHM_EC, strongBox = false) {
                it.setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1")).setDigests(KeyProperties.DIGEST_SHA256)
            }
        }.onFailure { Log.w(TAG, "no hardware Keystore", it) }.getOrNull()
        var mlDsa: SecurityLevel? = null
        if (hasStrongBox) mlDsa = runCatching { generateProbe("probe-mldsa-sb", KeyProperties.KEY_ALGORITHM_ML_DSA_65, strongBox = true) { it } }.getOrNull()
        if (mlDsa == null) mlDsa = runCatching { generateProbe("probe-mldsa", KeyProperties.KEY_ALGORITHM_ML_DSA_65, strongBox = false) { it } }.getOrNull()
        if (mlDsa == SecurityLevel.SOFTWARE) mlDsa = null
        Log.i(TAG, "hardware: strongbox=" + hasStrongBox + " base=" + base + " mldsa=" + mlDsa)
        return HardwareStatus(hasStrongBox, base, mlDsa)
    }

    private fun generateProbe(alias: String, algorithm: String, strongBox: Boolean, configure: (KeyGenParameterSpec.Builder) -> KeyGenParameterSpec.Builder): SecurityLevel? {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        try {
            val kpg = KeyPairGenerator.getInstance(algorithm, "AndroidKeyStore")
            kpg.initialize(configure(KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN).setIsStrongBoxBacked(strongBox)).build())
            val kp = kpg.generateKeyPair()
            return KeyVault.levelOf(kp.private)
        } finally {
            if (ks.containsAlias(alias)) ks.deleteEntry(alias)
        }
    }
}
