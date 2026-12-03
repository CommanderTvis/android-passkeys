package dev.localpasskeys.provider

import android.app.Application
import kotlin.concurrent.thread

class ProviderApplication : Application() {
    override fun onCreate() {
        super.onCreate()
        // Measure the Keystore once per OS build, off the main thread, before the first request needs it.
        thread(name = "hardware-probe") { Hardware.status(this) }
    }
}
