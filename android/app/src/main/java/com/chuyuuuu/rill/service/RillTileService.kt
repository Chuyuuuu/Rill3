package com.chuyuuuu.rill.service

import android.app.PendingIntent
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import com.chuyuuuu.rill.MainActivity
import com.chuyuuuu.rill.RillApplication

class RillTileService : TileService() {

    override fun onStartListening() {
        super.onStartListening()
        syncTileState()
    }

    override fun onClick() {
        super.onClick()
        if (RillVpnService.isRunning) {
            RillVpnService.stop(this)
            syncTileState(forceActive = false)
            return
        }

        val prepareIntent = VpnService.prepare(this)
        if (prepareIntent != null) {
            // VPN permission not yet granted — open MainActivity so user can authorize.
            val launch = Intent(this, MainActivity::class.java).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                putExtra(MainActivity.EXTRA_AUTO_CONNECT, true)
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                val pi = PendingIntent.getActivity(
                    this,
                    10,
                    launch,
                    PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
                )
                startActivityAndCollapse(pi)
            } else {
                @Suppress("DEPRECATION")
                startActivityAndCollapse(launch)
            }
            return
        }

        RillVpnService.start(this)
        syncTileState(forceActive = true)
    }

    private fun syncTileState(forceActive: Boolean? = null) {
        val tile = qsTile ?: return
        val active = forceActive ?: RillVpnService.isRunning
        val repo = (application as? RillApplication)?.repository
        val activeNode = repo?.status?.value?.activeNode?.ifBlank {
            repo.bundle.value.active
        }.orEmpty()

        tile.state = if (active) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
        tile.label = "Rill"
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            tile.subtitle = when {
                active && activeNode.isNotBlank() -> activeNode
                active -> "已连接"
                else -> "未连接"
            }
        }
        tile.updateTile()
    }

    companion object {
        fun requestSync(context: Context) {
            runCatching {
                requestListeningState(
                    context,
                    ComponentName(context, RillTileService::class.java),
                )
            }
        }
    }
}
