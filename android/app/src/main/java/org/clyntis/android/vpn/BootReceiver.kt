package org.clyntis.android.vpn

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService
import org.clyntis.android.ClyntisApp

class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        val action = intent?.action ?: return
        if (action != Intent.ACTION_BOOT_COMPLETED && action != Intent.ACTION_MY_PACKAGE_REPLACED) {
            return
        }
        val prefs = context.getSharedPreferences(ClyntisApp.PREFS_NAME, Context.MODE_PRIVATE)
        if (!prefs.getBoolean(ClyntisApp.KEY_AUTO_RECONNECT, false)) {
            return
        }
        val profileId = prefs.getString(ClyntisApp.KEY_SELECTED_PROFILE, null) ?: return
        if (VpnService.prepare(context) != null) {
            return
        }
        ClyntisVpnService.start(context, profileId, source = "system (boot)")
    }
}
