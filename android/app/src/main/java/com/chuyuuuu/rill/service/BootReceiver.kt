package com.chuyuuuu.rill.service

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService
import com.chuyuuuu.rill.data.PreferencesStore

class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        val action = intent?.action ?: return
        if (action != Intent.ACTION_BOOT_COMPLETED && action != Intent.ACTION_MY_PACKAGE_REPLACED) {
            return
        }
        val store = PreferencesStore(context)
        val settings = store.loadSettings()
        if (!settings.autoConnectOnBoot) return
        val bundle = store.loadBundle()
        if (bundle.nodes.isEmpty()) return
        // Only auto-start if VPN permission was already granted by user.
        if (VpnService.prepare(context) == null) {
            RillVpnService.start(context, bundle.active)
        }
    }
}
