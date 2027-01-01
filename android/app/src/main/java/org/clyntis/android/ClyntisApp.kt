package org.clyntis.android

import android.app.Application
import android.content.Context
import android.content.SharedPreferences
import org.clyntis.android.core.NativeBridge
import org.clyntis.android.data.Diagnostics
import org.clyntis.android.data.Localization
import org.clyntis.android.data.ProfileStore
import java.io.File

class ClyntisApp : Application() {
    lateinit var prefs: SharedPreferences
        private set
    lateinit var rootDir: File
        private set
    lateinit var profileStore: ProfileStore
        private set
    lateinit var diagnostics: Diagnostics
        private set

    override fun onCreate() {
        super.onCreate()
        prefs = getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        rootDir = filesDir
        Localization.init(this, prefs)
        profileStore = ProfileStore(rootDir)
        diagnostics = Diagnostics(rootDir)
        runCatching { NativeBridge.nativeAbiVersion() }
            .onSuccess { ver -> diagnostics.logInfo("app", "native core ABI version=$ver") }
            .onFailure { err -> diagnostics.logError("app", "native core load failed: ${err.message}") }
    }

    companion object {
        const val PREFS_NAME = "clyntis_prefs"
        const val KEY_SELECTED_PROFILE = "selectedProfile"
        const val KEY_AUTO_RECONNECT = "autoReconnect"
        const val KEY_NODES_VIEW = "nodes-view"
    }
}
