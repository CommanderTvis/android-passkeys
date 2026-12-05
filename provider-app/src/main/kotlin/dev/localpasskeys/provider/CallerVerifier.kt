package dev.localpasskeys.provider

import android.content.Context
import android.net.Uri
import androidx.credentials.provider.CallingAppInfo
import dev.localpasskeys.webauthn.Base64Url
import dev.localpasskeys.webauthn.sha256
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import java.net.HttpURLConnection
import java.net.URL

class CallerRejected(message: String) : Exception(message)

/** Who is calling, as the origin that goes into clientDataJSON. */
data class Caller(val origin: String, val isBrowser: Boolean)

/**
 * The provider verifies the caller itself: a privileged browser (on Google's allowlist, bundled) supplies a web
 * origin that must match the rpId; any other app must be listed in the rpId's Digital Asset Links.
 */
class CallerVerifier(private val context: Context) {
    private companion object {
        /**
         * `get_login_creds` is the relation meant for credential sharing, but many sites (PayPal among them) declare
         * only `handle_all_urls`, and other passkey providers accept either.
         */
        val TRUSTED_RELATIONS = setOf(
            "delegate_permission/common.get_login_creds",
            "delegate_permission/common.handle_all_urls",
        )
    }

    private val allowlist: String by lazy {
        context.resources.openRawResource(R.raw.privileged_allowlist).use { it.readBytes().toString(Charsets.UTF_8) }
    }

    suspend fun verify(app: CallingAppInfo, rpId: String): Caller {
        if (app.isOriginPopulated()) {
            val origin = try {
                app.getOrigin(allowlist)
            } catch (e: IllegalArgumentException) {
                null
            } ?: throw CallerRejected(app.packageName + " supplied an origin but is not a privileged browser")
            val uri = Uri.parse(origin)
            val host = uri.host ?: throw CallerRejected("origin " + origin + " has no host")
            if (uri.scheme != "https") throw CallerRejected("origin " + origin + " is not https")
            if (host != rpId && !host.endsWith(".$rpId")) throw CallerRejected("rpId " + rpId + " is not valid for origin " + origin)
            return Caller(origin.trimEnd('/'), isBrowser = true)
        }
        val certHashes = signingCertHashes(app)
        if (!assetLinksAllow(rpId, app.packageName, certHashes)) {
            throw CallerRejected(app.packageName + " is not listed in https://" + rpId + "/.well-known/assetlinks.json")
        }
        return Caller("android:apk-key-hash:" + Base64Url.encode(certHashes.first()), isBrowser = false)
    }

    private fun signingCertHashes(app: CallingAppInfo): List<ByteArray> {
        val info = app.signingInfo
        val certs = if (info.hasMultipleSigners()) info.apkContentsSigners else info.signingCertificateHistory
        return certs.map { sha256(it.toByteArray()) }
    }

    private suspend fun assetLinksAllow(rpId: String, packageName: String, certHashes: List<ByteArray>): Boolean = withContext(Dispatchers.IO) {
        val conn = URL("https://$rpId/.well-known/assetlinks.json").openConnection() as HttpURLConnection
        conn.connectTimeout = 5000
        conn.readTimeout = 5000
        conn.instanceFollowRedirects = false
        try {
            if (conn.responseCode != 200) return@withContext false
            val body = conn.inputStream.use { it.readNBytes(256 * 1024) }.toString(Charsets.UTF_8)
            val wanted = certHashes.map { h -> h.joinToString(":") { "%02X".format(it) } }.toSet()
            (Json.parseToJsonElement(body) as? JsonArray ?: return@withContext false).any { entry ->
                val o = entry as? JsonObject ?: return@any false
                val relations = o["relation"]?.jsonArray?.map { it.jsonPrimitive.content } ?: emptyList()
                val target = o["target"]?.jsonObject ?: return@any false
                relations.any { it in TRUSTED_RELATIONS } &&
                    target["namespace"]?.jsonPrimitive?.content == "android_app" &&
                    target["package_name"]?.jsonPrimitive?.content == packageName &&
                    (target["sha256_cert_fingerprints"]?.jsonArray?.any { it.jsonPrimitive.content.uppercase() in wanted } ?: false)
            }
        } catch (e: Exception) {
            false
        } finally {
            conn.disconnect()
        }
    }
}
