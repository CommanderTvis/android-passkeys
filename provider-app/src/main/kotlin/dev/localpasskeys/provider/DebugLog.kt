package dev.localpasskeys.provider

import android.content.Context
import android.content.pm.ApplicationInfo
import android.util.Log

/** Debug builds only: WebAuthn JSON to logcat in chunks, for diagnosing what a relying party sent and got. Nothing in it is secret. */
fun Context.debugLog(title: String, json: String) {
    if (applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE == 0) return
    val chunks = json.chunked(3000)
    Log.d("LocalPasskeysWire", title + " (" + json.length + " chars)")
    chunks.forEachIndexed { i, c -> Log.d("LocalPasskeysWire", (i + 1).toString() + "/" + chunks.size + " " + c) }
}
