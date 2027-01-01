package org.clyntis.android.vpn

import android.annotation.SuppressLint
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import org.clyntis.android.ClyntisApp
import org.clyntis.android.MainActivity

class ClyntisTileService : TileService() {
    private var scope: CoroutineScope? = null

    override fun onStartListening() {
        super.onStartListening()
        scope?.cancel()
        val s = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
        scope = s
        s.launch {
            TunnelController.state.collect { state ->
                updateTile(state)
            }
        }
    }

    override fun onStopListening() {
        scope?.cancel()
        scope = null
        super.onStopListening()
    }

    @SuppressLint("StartActivityAndCollapseDeprecated")
    override fun onClick() {
        super.onClick()
        val state = TunnelController.state.value
        if (state == VpnState.CONNECTED || state == VpnState.CONNECTING || state == VpnState.RECONNECTING) {
            ClyntisVpnService.stop(this)
            return
        }
        val prefs = getSharedPreferences(ClyntisApp.PREFS_NAME, Context.MODE_PRIVATE)
        val profileId = prefs.getString(ClyntisApp.KEY_SELECTED_PROFILE, null)
        if (profileId == null || VpnService.prepare(this) != null) {
            val intent = Intent(this, MainActivity::class.java).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                val pending = PendingIntent.getActivity(
                    this,
                    0,
                    intent,
                    PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
                )
                startActivityAndCollapse(pending)
            } else {
                @Suppress("DEPRECATION")
                startActivityAndCollapse(intent)
            }
            return
        }
        ClyntisVpnService.start(this, profileId, source = "tile")
    }

    private fun updateTile(state: VpnState) {
        val tile = qsTile ?: return
        tile.state = when (state) {
            VpnState.CONNECTED, VpnState.RECONNECTING -> Tile.STATE_ACTIVE
            VpnState.CONNECTING, VpnState.DISCONNECTING -> Tile.STATE_UNAVAILABLE
            VpnState.DISCONNECTED -> Tile.STATE_INACTIVE
        }
        tile.updateTile()
    }
}
