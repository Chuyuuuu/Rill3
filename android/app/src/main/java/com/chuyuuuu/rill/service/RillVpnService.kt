package com.chuyuuuu.rill.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.LocalServerSocket
import android.net.LocalSocket
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.Process
import android.system.Os
import android.util.Log
import androidx.core.app.NotificationCompat
import com.chuyuuuu.rill.MainActivity
import com.chuyuuuu.rill.R
import com.chuyuuuu.rill.RillApplication
import com.chuyuuuu.rill.data.AppSettings
import com.chuyuuuu.rill.data.SplitTunnelMode
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap

class RillVpnService : VpnService() {

    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var tunPfd: ParcelFileDescriptor? = null
    private var pollJob: Job? = null
    private var networkCallback: ConnectivityManager.NetworkCallback? = null

    // Simultaneous Wi-Fi + Cellular 5G multihoming (TrafficSliver §8.5 unrooted Network.bindSocket).
    private val boundNetworks = ConcurrentHashMap<String, Network>()
    private var wifiRequestCb: ConnectivityManager.NetworkCallback? = null
    private var cellRequestCb: ConnectivityManager.NetworkCallback? = null
    private var bindServerSocket: LocalServerSocket? = null
    private var bindServerJob: Job? = null

    @Volatile
    private var activeNodeName: String = ""

    override fun onCreate() {
        super.onCreate()
        createNotificationChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                serviceScope.launch {
                    stopTunnel()
                    stopSelf()
                }
                return START_NOT_STICKY
            }
            ACTION_START, ACTION_SWITCH_NODE, null -> {
                val requestedNode = intent?.getStringExtra(EXTRA_NODE_NAME)
                val recreateTun = intent?.action != ACTION_SWITCH_NODE
                startForegroundWithNotification("正在连接 Rill/4...")
                serviceScope.launch {
                    startOrSwitchTunnel(requestedNode, recreateTun)
                }
                return START_STICKY
            }
            else -> return START_NOT_STICKY
        }
    }

    private suspend fun startOrSwitchTunnel(requestedNode: String?, recreateTun: Boolean) {
        val repo = (application as RillApplication).repository
        val bundle = repo.bundle.value
        val settings = repo.settings.value

        val nodeName = requestedNode?.takeIf { it in bundle.nodes }
            ?: bundle.active.takeIf { it in bundle.nodes }
            ?: bundle.sortedNames().firstOrNull()

        if (nodeName == null) {
            repo.postMessage("请先导入或添加一个 Rill 节点")
            stopTunnel()
            stopSelf()
            return
        }
        val cfg = bundle.nodes[nodeName] ?: return

        try {
            repo.setConnecting(true)
            startBindSocketServer()
            if (settings.enableMultihome) {
                registerMultihomeNetworks()
            } else {
                unregisterMultihomeNetworks()
            }
            val api = CoreProcessManager.ensureStarted(this)
            val directDns = CoreProcessManager.resolveSystemDnsServers(this)
                .split(",").firstOrNull().orEmpty().ifBlank { "223.5.5.5" }

            val activeIfaces = if (settings.enableMultihome) currentMultihomeTags() else emptyList()

            // Connect the Rill/4 session + optional local SOCKS5/HTTP listener.
            api.connect(nodeName, cfg, settings, directDns, activeIfaces)
            activeNodeName = nodeName

            // Recreate TUN interface on fresh start or settings change; keep alive on hitless node switch.
            if (recreateTun && tunPfd != null) {
                runCatching { api.detachTun() }
                runCatching { tunPfd?.close() }
                tunPfd = null
            }
            if (tunPfd == null) {
                val pfd = buildTunInterface(settings)
                    ?: throw IllegalStateException("系统未授予 VPN 权限或创建 TUN 失败")
                tunPfd = pfd
                val attached = CoreProcessManager.attachTunFd(pfd.fileDescriptor, settings.mtu)
                if (!attached) {
                    pfd.close()
                    tunPfd = null
                    throw IllegalStateException("移交 TUN 文件描述符到 Rill 内核失败")
                }
            }

            isRunning = true
            registerNetworkCallback()
            startStatusPolling()
            repo.refreshStatusNow()
            RillTileService.requestSync(this)
            updateNotification("已连接 · $nodeName", "等待流量...")
        } catch (e: Exception) {
            Log.e(TAG, "Failed to start Rill VPN", e)
            repo.postMessage("连接失败：${e.message ?: e.javaClass.simpleName}")
            stopTunnel()
            stopSelf()
        } finally {
            repo.setConnecting(false)
        }
    }

    private fun buildTunInterface(settings: AppSettings): ParcelFileDescriptor? {
        val builder = Builder()
            .setSession("Rill/4")
            .setMtu(settings.mtu)
            .addAddress("172.19.0.1", 30)
            .addRoute("0.0.0.0", 0)
            .addDnsServer("172.19.0.2")

        if (settings.enableIpv6) {
            builder
                .addAddress("fdfe:dcba:9876::1", 126)
                .addRoute("::", 0)
                .addDnsServer("fdfe:dcba:9876::2")
        }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            builder.setMetered(false)
        }

        // Prevent VPN routing loops: our own app UID (including librillcore.so) MUST bypass TUN.
        when (settings.splitMode) {
            SplitTunnelMode.OFF -> {
                runCatching { builder.addDisallowedApplication(packageName) }
            }
            SplitTunnelMode.BYPASS -> {
                runCatching { builder.addDisallowedApplication(packageName) }
                settings.splitPackages.forEach { pkg ->
                    if (pkg != packageName) {
                        runCatching { builder.addDisallowedApplication(pkg) }
                    }
                }
            }
            SplitTunnelMode.ONLY_PROXY -> {
                val allowed = settings.splitPackages.filter { it != packageName }
                if (allowed.isEmpty()) {
                    // Fallback to normal bypass-self if whitelist is empty.
                    runCatching { builder.addDisallowedApplication(packageName) }
                } else {
                    allowed.forEach { pkg ->
                        runCatching { builder.addAllowedApplication(pkg) }
                    }
                }
            }
        }

        val openIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        builder.setConfigureIntent(openIntent)
        return builder.establish()
    }

    private fun startStatusPolling() {
        pollJob?.cancel()
        pollJob = serviceScope.launch {
            val repo = (application as RillApplication).repository
            while (isActive && isRunning) {
                val st = repo.refreshStatusNow()
                if (st != null && st.connected) {
                    val rtt = if (st.avgRttMs > 0) st.avgRttMs else st.minRttMs
                    val rttPart = if (rtt > 0) " · ${rtt.toInt()} ms" else ""
                    val body = "↓ ${formatSpeed(st.downBps)}  ↑ ${formatSpeed(st.upBps)}$rttPart"
                    updateNotification("已连接 · ${st.activeNode.ifBlank { activeNodeName }}", body)
                }
                delay(1500)
            }
        }
    }

    private fun registerNetworkCallback() {
        unregisterNetworkCallback()
        val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return
        val req = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        var firstCallback = true
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                if (firstCallback) {
                    firstCallback = false
                    return
                }
                serviceScope.launch {
                    runCatching {
                        val dns = CoreProcessManager.resolveSystemDnsServers(this@RillVpnService)
                        CoreProcessManager.ensureStarted(this@RillVpnService).notifyNetworkChanged(dns)
                    }
                }
            }
        }
        runCatching {
            cm.registerNetworkCallback(req, cb)
            networkCallback = cb
        }
    }

    private fun unregisterNetworkCallback() {
        val cb = networkCallback ?: return
        networkCallback = null
        val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return
        runCatching { cm.unregisterNetworkCallback(cb) }
    }

    private fun startBindSocketServer() {
        if (bindServerSocket != null) return
        val name = CoreProcessManager.bindSocketName()
        val srv = runCatching { LocalServerSocket(name) }.getOrNull() ?: return
        bindServerSocket = srv
        bindServerJob = serviceScope.launch {
            while (isActive) {
                val client = runCatching { srv.accept() }.getOrNull() ?: break
                handleBindSocketClient(client)
            }
        }
    }

    private fun handleBindSocketClient(client: LocalSocket) {
        try {
            client.use { sock ->
                if (sock.peerCredentials.uid != Process.myUid()) {
                    sock.outputStream.write(0)
                    return
                }
                val inp = sock.inputStream
                val nameLen = inp.read()
                if (nameLen <= 0 || nameLen > 120) {
                    sock.outputStream.write(0)
                    return
                }
                val buf = ByteArray(nameLen)
                var off = 0
                while (off < nameLen) {
                    val r = inp.read(buf, off, nameLen - off)
                    if (r <= 0) {
                        sock.outputStream.write(0)
                        return
                    }
                    off += r
                }
                val tag = String(buf, Charsets.UTF_8)
                val fds = sock.ancillaryFileDescriptors
                if (fds.isNullOrEmpty()) {
                    sock.outputStream.write(0)
                    return
                }
                val fd = fds[0]
                var ok = false
                try {
                    val netObj = boundNetworks[tag]
                    if (netObj != null) {
                        netObj.bindSocket(fd)
                        ok = true
                    }
                } catch (e: Exception) {
                    Log.w(TAG, "bindSocket($tag) failed: ${e.message}")
                } finally {
                    for (f in fds) {
                        runCatching { Os.close(f) }
                    }
                }
                sock.outputStream.write(if (ok) 1 else 0)
                sock.outputStream.flush()
            }
        } catch (e: Exception) {
            Log.w(TAG, "bind socket client error: ${e.message}")
        }
    }

    private fun stopBindSocketServer() {
        bindServerJob?.cancel()
        bindServerJob = null
        runCatching { bindServerSocket?.close() }
        bindServerSocket = null
    }

    private fun currentMultihomeTags(): List<String> {
        val out = mutableListOf<String>()
        if (boundNetworks.containsKey("wifi")) out.add("wifi")
        if (boundNetworks.containsKey("cellular")) out.add("cellular")
        return out
    }

    private fun pushMultihomeUpdate() {
        if (!isRunning) return
        val tags = currentMultihomeTags()
        serviceScope.launch {
            runCatching {
                val dns = CoreProcessManager.resolveSystemDnsServers(this@RillVpnService)
                CoreProcessManager.ensureStarted(this@RillVpnService).updateMultihome(tags, dns)
            }
        }
    }

    private fun registerMultihomeNetworks() {
        unregisterMultihomeNetworks()
        val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return
        val bindTransport = { transport: Int, tag: String ->
            val req = NetworkRequest.Builder()
                .addTransportType(transport)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                .build()
            val cb = object : ConnectivityManager.NetworkCallback() {
                override fun onAvailable(network: Network) {
                    boundNetworks[tag] = network
                    cm.getLinkProperties(network)?.interfaceName?.takeIf { it.isNotBlank() }?.let {
                        boundNetworks[it] = network
                    }
                    pushMultihomeUpdate()
                }

                override fun onLost(network: Network) {
                    if (boundNetworks[tag] == network) {
                        boundNetworks.remove(tag)
                        pushMultihomeUpdate()
                    }
                }
            }
            runCatching { cm.requestNetwork(req, cb); cb }.getOrNull()
        }
        wifiRequestCb = bindTransport(NetworkCapabilities.TRANSPORT_WIFI, "wifi")
        cellRequestCb = bindTransport(NetworkCapabilities.TRANSPORT_CELLULAR, "cellular")
    }

    private fun unregisterMultihomeNetworks() {
        val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
        wifiRequestCb?.let { cb -> runCatching { cm?.unregisterNetworkCallback(cb) } }
        cellRequestCb?.let { cb -> runCatching { cm?.unregisterNetworkCallback(cb) } }
        wifiRequestCb = null
        cellRequestCb = null
        boundNetworks.clear()
    }

    private suspend fun stopTunnel() {
        isRunning = false
        pollJob?.cancel()
        pollJob = null
        unregisterNetworkCallback()
        unregisterMultihomeNetworks()
        stopBindSocketServer()
        runCatching {
            CoreProcessManager.ensureStarted(this).disconnect()
        }
        runCatching { tunPfd?.close() }
        tunPfd = null
        activeNodeName = ""
        val repo = (application as RillApplication).repository
        repo.markDisconnected()
        RillTileService.requestSync(this)
        stopForeground(STOP_FOREGROUND_REMOVE)
    }

    override fun onRevoke() {
        serviceScope.launch {
            stopTunnel()
            stopSelf()
        }
        super.onRevoke()
    }

    override fun onDestroy() {
        isRunning = false
        pollJob?.cancel()
        unregisterNetworkCallback()
        unregisterMultihomeNetworks()
        stopBindSocketServer()
        runCatching { tunPfd?.close() }
        tunPfd = null
        serviceScope.cancel()
        RillTileService.requestSync(this)
        super.onDestroy()
    }

    private fun createNotificationChannel() {
        val nm = getSystemService(NotificationManager::class.java) ?: return
        val ch = NotificationChannel(
            CHANNEL_ID,
            getString(R.string.vpn_channel_name),
            NotificationManager.IMPORTANCE_LOW,
        ).apply {
            description = getString(R.string.vpn_channel_desc)
            setShowBadge(false)
        }
        nm.createNotificationChannel(ch)
    }

    private fun buildNotification(title: String, text: String): Notification {
        val openIntent = PendingIntent.getActivity(
            this,
            1,
            Intent(this, MainActivity::class.java).apply {
                flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
            },
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val stopIntent = PendingIntent.getService(
            this,
            2,
            Intent(this, RillVpnService::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_rill_tile)
            .setContentTitle(title)
            .setContentText(text)
            .setContentIntent(openIntent)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .addAction(0, "断开", stopIntent)
            .build()
    }

    private fun startForegroundWithNotification(title: String) {
        val n = buildNotification(title, "Rill/4 多路加密隧道")
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(NOTIFICATION_ID, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(NOTIFICATION_ID, n)
        }
    }

    private fun updateNotification(title: String, text: String) {
        val nm = getSystemService(NotificationManager::class.java) ?: return
        nm.notify(NOTIFICATION_ID, buildNotification(title, text))
    }

    private fun formatSpeed(bps: Long): String {
        val v = bps.coerceAtLeast(0L).toDouble()
        return when {
            v >= 1_048_576.0 -> String.format(Locale.US, "%.1f MB/s", v / 1_048_576.0)
            v >= 1024.0 -> String.format(Locale.US, "%.1f KB/s", v / 1024.0)
            else -> "${bps.coerceAtLeast(0L)} B/s"
        }
    }

    companion object {
        private const val TAG = "RillVpnService"
        private const val CHANNEL_ID = "rill_vpn_channel"
        private const val NOTIFICATION_ID = 18780

        const val ACTION_START = "com.chuyuuuu.rill.action.START"
        const val ACTION_STOP = "com.chuyuuuu.rill.action.STOP"
        const val ACTION_SWITCH_NODE = "com.chuyuuuu.rill.action.SWITCH_NODE"
        const val EXTRA_NODE_NAME = "node_name"

        @Volatile
        var isRunning: Boolean = false
            private set

        fun start(context: Context, nodeName: String? = null) {
            val intent = Intent(context, RillVpnService::class.java).apply {
                action = ACTION_START
                if (!nodeName.isNullOrBlank()) putExtra(EXTRA_NODE_NAME, nodeName)
            }
            context.startForegroundService(intent)
        }

        fun switchNode(context: Context, nodeName: String) {
            val intent = Intent(context, RillVpnService::class.java).apply {
                action = ACTION_SWITCH_NODE
                putExtra(EXTRA_NODE_NAME, nodeName)
            }
            context.startForegroundService(intent)
        }

        fun stop(context: Context) {
            val intent = Intent(context, RillVpnService::class.java).setAction(ACTION_STOP)
            context.startService(intent)
        }
    }
}
