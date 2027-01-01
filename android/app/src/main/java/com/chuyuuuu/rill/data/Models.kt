package com.chuyuuuu.rill.data

import org.json.JSONArray
import org.json.JSONObject

data class EntryEndpointConfig(
    val server: String = "",
    val alternate: String = "",
    val reality: String = "",
    val sni: String = "",
    val masquePath: String = "",
    val iface: String = "",
) {
    fun toJson(): JSONObject = JSONObject().apply {
        if (server.isNotBlank()) put("server", server)
        if (alternate.isNotBlank()) put("alternate", alternate)
        if (reality.isNotBlank()) put("reality", reality)
        if (sni.isNotBlank()) put("sni", sni)
        if (masquePath.isNotBlank()) put("masque_path", masquePath)
        if (iface.isNotBlank()) put("interface", iface)
    }

    companion object {
        fun fromJson(obj: JSONObject): EntryEndpointConfig = EntryEndpointConfig(
            server = obj.optString("server", ""),
            alternate = obj.optString("alternate", ""),
            reality = obj.optString("reality", ""),
            sni = obj.optString("sni", ""),
            masquePath = obj.optString("masque_path", ""),
            iface = obj.optString("interface", ""),
        )
    }
}

data class NodeConfig(
    val server: String = "",
    val alternate: String = "",
    val reality: String = "",
    val entries: List<EntryEndpointConfig> = emptyList(),
    val tcpRail: String = "auto",
    val sni: String = "www.cloudflare.com",
    val masquePath: String = "",
    val caFile: String = "",
    val tlsInsecure: Boolean = false,
    val noRacing: Boolean = false,
    val clientKey: String = "",
    val serverPub: String = "",
    val psk: String = "",
    val portRange: String = "",
    val lanes: Int = 4,
    val initialMbps: Double = 0.0,
    val maxMbps: Double = 0.0,
    val targetMbps: Double = 0.0,
    val cipher: String = "auto",
    val cover: String = "reality",
    val stealth: String = "standard",
    val handshakeSplit: String = "auto",
    val elastic: Boolean = false,
    val fastOpen: Boolean = false,
    val strictOpen: Boolean = false,
    val rotate: String = "",
    val interfaces: List<String> = emptyList(),
) {
    fun displayEndpoint(): String = server
        .ifBlank { reality }
        .ifBlank { entries.firstOrNull()?.let { it.server.ifBlank { it.reality } }.orEmpty() }

    fun toJson(): JSONObject = JSONObject().apply {
        if (server.isNotBlank()) put("server", server)
        if (alternate.isNotBlank()) put("alternate", alternate)
        if (reality.isNotBlank()) put("reality", reality)
        if (entries.isNotEmpty()) {
            val arr = JSONArray()
            entries.forEach { arr.put(it.toJson()) }
            put("entries", arr)
        }
        if (tcpRail.isNotBlank() && tcpRail != "auto") put("tcp_rail", tcpRail)
        if (sni.isNotBlank()) put("sni", sni)
        if (masquePath.isNotBlank()) put("masque_path", masquePath)
        if (caFile.isNotBlank()) put("ca_file", caFile)
        if (tlsInsecure) put("tls_insecure", true)
        if (noRacing) put("no_racing", true)
        if (clientKey.isNotBlank()) put("client_key", clientKey)
        if (serverPub.isNotBlank()) put("server_pub", serverPub)
        if (psk.isNotBlank()) put("psk", psk)
        if (portRange.isNotBlank()) put("port_range", portRange)
        if (lanes > 0) put("lanes", lanes)
        if (initialMbps > 0.0) put("initial_mbps", initialMbps)
        if (maxMbps > 0.0) put("max_mbps", maxMbps)
        if (targetMbps > 0.0) put("target_mbps", targetMbps)
        if (cipher.isNotBlank() && cipher != "auto") put("cipher", cipher)
        if (cover.isNotBlank()) put("cover", cover)
        if (stealth.isNotBlank() && stealth != "standard") put("stealth", stealth)
        if (handshakeSplit.isNotBlank() && handshakeSplit != "auto") put("handshake_split", handshakeSplit)
        if (elastic) put("elastic", true)
        if (fastOpen) put("fast_open", true)
        if (strictOpen) put("strict_open", true)
        if (rotate.isNotBlank()) put("rotate", rotate)
        if (interfaces.isNotEmpty()) put("interfaces", JSONArray(interfaces))
    }

    companion object {
        fun fromJson(obj: JSONObject): NodeConfig {
            val entriesList = buildList {
                obj.optJSONArray("entries")?.let { arr ->
                    for (i in 0 until arr.length()) {
                        arr.optJSONObject(i)?.let { add(EntryEndpointConfig.fromJson(it)) }
                    }
                }
            }
            val ifacesList = buildList {
                obj.optJSONArray("interfaces")?.let { arr ->
                    for (i in 0 until arr.length()) {
                        val s = arr.optString(i).trim()
                        if (s.isNotBlank()) add(s)
                    }
                }
            }
            return NodeConfig(
                server = obj.optString("server", ""),
                alternate = obj.optString("alternate", ""),
                reality = obj.optString("reality", ""),
                entries = entriesList,
                tcpRail = obj.optString("tcp_rail", "auto").ifBlank { "auto" },
                sni = obj.optString("sni", "www.cloudflare.com").ifBlank { "www.cloudflare.com" },
                masquePath = obj.optString("masque_path", ""),
                caFile = obj.optString("ca_file", ""),
                tlsInsecure = obj.optBoolean("tls_insecure", false),
                noRacing = obj.optBoolean("no_racing", false),
                clientKey = obj.optString("client_key", ""),
                serverPub = obj.optString("server_pub", ""),
                psk = obj.optString("psk", ""),
                portRange = obj.optString("port_range", ""),
                lanes = obj.optInt("lanes", 4).let { if (it <= 0) 4 else it },
                initialMbps = obj.optDouble("initial_mbps", 0.0).takeIf { !it.isNaN() } ?: 0.0,
                maxMbps = obj.optDouble("max_mbps", 0.0).takeIf { !it.isNaN() } ?: 0.0,
                targetMbps = obj.optDouble("target_mbps", 0.0).takeIf { !it.isNaN() } ?: 0.0,
                cipher = obj.optString("cipher", "auto").ifBlank { "auto" },
                cover = obj.optString("cover", "reality").ifBlank { "reality" },
                stealth = obj.optString("stealth", "standard").ifBlank { "standard" },
                handshakeSplit = obj.optString("handshake_split", "auto").ifBlank { "auto" },
                elastic = obj.optBoolean("elastic", false),
                fastOpen = obj.optBoolean("fast_open", false),
                strictOpen = obj.optBoolean("strict_open", false),
                rotate = obj.optString("rotate", ""),
                interfaces = ifacesList,
            )
        }
    }
}

data class NodeBundle(
    val active: String = "",
    val nodes: Map<String, NodeConfig> = emptyMap(),
) {
    fun sortedNames(): List<String> = nodes.keys.sorted()

    fun activeConfig(): NodeConfig? = nodes[active] ?: sortedNames().firstOrNull()?.let { nodes[it] }

    fun toJson(): JSONObject = JSONObject().apply {
        put("active", active)
        val nObj = JSONObject()
        sortedNames().forEach { name ->
            nodes[name]?.let { nObj.put(name, it.toJson()) }
        }
        put("nodes", nObj)
    }

    companion object {
        fun fromJson(obj: JSONObject): NodeBundle {
            val map = linkedMapOf<String, NodeConfig>()
            val nodesObj = obj.optJSONObject("nodes")
            if (nodesObj != null) {
                val keys = nodesObj.keys()
                while (keys.hasNext()) {
                    val k = keys.next()
                    nodesObj.optJSONObject(k)?.let { map[k] = NodeConfig.fromJson(it) }
                }
            }
            var active = obj.optString("active", "")
            if (active !in map) {
                active = map.keys.sorted().firstOrNull().orEmpty()
            }
            return NodeBundle(active = active, nodes = map)
        }
    }
}

data class SubscriptionItem(
    val id: String,
    val name: String,
    val url: String,
    val salt: String = "",
    val nodeNames: List<String> = emptyList(),
    val lastUpdatedMs: Long = 0L,
    val lastError: String = "",
) {
    fun toJson(): JSONObject = JSONObject().apply {
        put("id", id)
        put("name", name)
        put("url", url)
        put("salt", salt)
        put("node_names", JSONArray(nodeNames))
        put("last_updated_ms", lastUpdatedMs)
        put("last_error", lastError)
    }

    companion object {
        fun fromJson(obj: JSONObject): SubscriptionItem {
            val arr = obj.optJSONArray("node_names")
            val names = buildList {
                if (arr != null) {
                    for (i in 0 until arr.length()) {
                        add(arr.optString(i))
                    }
                }
            }
            return SubscriptionItem(
                id = obj.optString("id", System.nanoTime().toString()),
                name = obj.optString("name", "订阅"),
                url = obj.optString("url", ""),
                salt = obj.optString("salt", ""),
                nodeNames = names,
                lastUpdatedMs = obj.optLong("last_updated_ms", 0L),
                lastError = obj.optString("last_error", ""),
            )
        }
    }
}

enum class RouteMode(val wireValue: String, val label: String, val desc: String) {
    RULE("rule", "规则模式", "按内置规则分流直连与代理流量"),
    DIRECT_LAN("bypass_lan", "局域网直连", "内网地址直连，其余流量走 Rill/4 隧道"),
    GLOBAL("global", "全局模式", "所有流量与 DNS 均经由 Rill/4 转发");

    companion object {
        fun fromWire(v: String): RouteMode = when (v) {
            "rule", "bypass_cn" -> RULE
            "bypass_lan", "direct_lan" -> DIRECT_LAN
            "global" -> GLOBAL
            else -> RULE
        }
    }
}

enum class SplitTunnelMode(val wireValue: String, val label: String, val desc: String) {
    OFF("off", "全部应用", "代理设备上的所有应用（自动排除 Rill 自身）"),
    BYPASS("bypass", "排除所选应用", "勾选的应用直连，其余应用走 Rill/4"),
    ONLY_PROXY("only_proxy", "仅代理所选应用", "只有勾选的应用走 Rill/4，其余直连");

    companion object {
        fun fromWire(v: String): SplitTunnelMode = entries.firstOrNull { it.wireValue == v } ?: OFF
    }
}

enum class ThemeMode(val wireValue: String, val label: String) {
    SYSTEM("system", "跟随系统"),
    LIGHT("light", "浅色"),
    DARK("dark", "深色");

    companion object {
        fun fromWire(v: String): ThemeMode = entries.firstOrNull { it.wireValue == v } ?: SYSTEM
    }
}

data class AppSettings(
    val routeMode: RouteMode = RouteMode.RULE,
    val remoteDns: String = "1.1.1.1:53",
    val enableIpv6: Boolean = true,
    val mtu: Int = 1400,
    val localProxyEnabled: Boolean = true,
    val localProxyPort: Int = 18780,
    val allowLan: Boolean = false,
    val splitMode: SplitTunnelMode = SplitTunnelMode.OFF,
    val splitPackages: Set<String> = emptySet(),
    val themeMode: ThemeMode = ThemeMode.SYSTEM,
    val dynamicColor: Boolean = true,
    val autoConnectOnBoot: Boolean = false,
    val enableMultihome: Boolean = false,
    val enableTcpFallback: Boolean = false,
    val ignoredUpdateTag: String = "",
) {
    fun listenAddress(): String {
        if (!localProxyEnabled) return "off"
        val host = if (allowLan) "0.0.0.0" else "127.0.0.1"
        val port = localProxyPort.coerceIn(1024, 65535)
        return "$host:$port"
    }

    fun toJson(): JSONObject = JSONObject().apply {
        put("route_mode", routeMode.wireValue)
        put("remote_dns", remoteDns)
        put("enable_ipv6", enableIpv6)
        put("mtu", mtu)
        put("local_proxy_enabled", localProxyEnabled)
        put("local_proxy_port", localProxyPort)
        put("allow_lan", allowLan)
        put("split_mode", splitMode.wireValue)
        put("split_packages", JSONArray(splitPackages.sorted()))
        put("theme_mode", themeMode.wireValue)
        put("dynamic_color", dynamicColor)
        put("auto_connect_on_boot", autoConnectOnBoot)
        if (enableMultihome) put("enable_multihome", true)
        if (enableTcpFallback) put("enable_tcp_fallback", true)
        if (ignoredUpdateTag.isNotBlank()) put("ignored_update_tag", ignoredUpdateTag)
    }

    companion object {
        fun fromJson(obj: JSONObject): AppSettings {
            val pkgs = linkedSetOf<String>()
            obj.optJSONArray("split_packages")?.let { arr ->
                for (i in 0 until arr.length()) {
                    val p = arr.optString(i)
                    if (p.isNotBlank()) pkgs.add(p)
                }
            }
            return AppSettings(
                routeMode = RouteMode.fromWire(obj.optString("route_mode", "rule")),
                remoteDns = obj.optString("remote_dns", "1.1.1.1:53").ifBlank { "1.1.1.1:53" },
                enableIpv6 = obj.optBoolean("enable_ipv6", true),
                mtu = obj.optInt("mtu", 1400).coerceIn(1280, 9000),
                localProxyEnabled = obj.optBoolean("local_proxy_enabled", true),
                localProxyPort = obj.optInt("local_proxy_port", 18780).coerceIn(1024, 65535),
                allowLan = obj.optBoolean("allow_lan", false),
                splitMode = SplitTunnelMode.fromWire(obj.optString("split_mode", "off")),
                splitPackages = pkgs,
                themeMode = ThemeMode.fromWire(obj.optString("theme_mode", "system")),
                dynamicColor = obj.optBoolean("dynamic_color", true),
                autoConnectOnBoot = obj.optBoolean("auto_connect_on_boot", false),
                enableMultihome = obj.optBoolean("enable_multihome", false),
                enableTcpFallback = obj.optBoolean("enable_tcp_fallback", false),
                ignoredUpdateTag = obj.optString("ignored_update_tag", ""),
            )
        }
    }
}

data class ProbeResult(
    val name: String,
    val ok: Boolean,
    val latencyMs: Long = 0,
    val egressIp: String = "",
    val error: String = "",
) {
    companion object {
        fun fromJson(obj: JSONObject): ProbeResult = ProbeResult(
            name = obj.optString("name", ""),
            ok = obj.optBoolean("ok", false),
            latencyMs = obj.optLong("latency_ms", 0L),
            egressIp = obj.optString("egress_ip", ""),
            error = obj.optString("error", ""),
        )
    }
}

data class LogLine(
    val time: String,
    val msg: String,
)

data class CoreStatus(
    val connected: Boolean = false,
    val tunActive: Boolean = false,
    val activeNode: String = "",
    val localListen: String = "",
    val routeMode: String = "rule",
    val downMbps: Double = 0.0,
    val upMbps: Double = 0.0,
    val downBps: Long = 0L,
    val upBps: Long = 0L,
    val totalRxBytes: Long = 0L,
    val totalTxBytes: Long = 0L,
    val uptimeSec: Long = 0L,
    val activeLanes: Int = 0,
    val v4Lanes: Int = 0,
    val v6Lanes: Int = 0,
    val tcpLanes: Int = 0,
    val activeStreams: Int = 0,
    val avgRttMs: Double = 0.0,
    val minRttMs: Double = 0.0,
    val lossPct: Double = 0.0,
    val wireTxBytes: Long = 0L,
    val wireRxBytes: Long = 0L,
    val cover: String = "",
    val logs: List<LogLine> = emptyList(),
) {
    companion object {
        fun fromJson(obj: JSONObject): CoreStatus {
            val tele = obj.optJSONObject("telemetry")
            val logsArr = obj.optJSONArray("logs")
            val logsList = buildList {
                if (logsArr != null) {
                    for (i in 0 until logsArr.length()) {
                        val e = logsArr.optJSONObject(i) ?: continue
                        add(LogLine(e.optString("time", ""), e.optString("msg", "")))
                    }
                }
            }
            val downMbps = obj.optDouble("down_mbps", 0.0).takeIf { !it.isNaN() } ?: 0.0
            val upMbps = obj.optDouble("up_mbps", 0.0).takeIf { !it.isNaN() } ?: 0.0
            val downBps = if (obj.has("down_bps")) obj.optLong("down_bps", 0L) else (downMbps * 125_000.0).toLong()
            val upBps = if (obj.has("up_bps")) obj.optLong("up_bps", 0L) else (upMbps * 125_000.0).toLong()
            val wireTx = tele?.optLong("wire_tx_bytes", 0L) ?: 0L
            val wireRx = tele?.optLong("wire_rx_bytes", 0L) ?: 0L
            val totalRx = if (obj.has("total_rx_bytes")) obj.optLong("total_rx_bytes", 0L) else wireRx
            val totalTx = if (obj.has("total_tx_bytes")) obj.optLong("total_tx_bytes", 0L) else wireTx
            return CoreStatus(
                connected = obj.optBoolean("connected", false),
                tunActive = obj.optBoolean("tun_active", false),
                activeNode = obj.optString("active_node", ""),
                localListen = obj.optString("local_listen", ""),
                routeMode = obj.optString("route_mode", "rule"),
                downMbps = downMbps,
                upMbps = upMbps,
                downBps = downBps,
                upBps = upBps,
                totalRxBytes = totalRx,
                totalTxBytes = totalTx,
                uptimeSec = obj.optLong("uptime_sec", 0L),
                activeLanes = tele?.optInt("active_lanes", 0) ?: 0,
                v4Lanes = tele?.optInt("v4_lanes", 0) ?: 0,
                v6Lanes = tele?.optInt("v6_lanes", 0) ?: 0,
                tcpLanes = tele?.optInt("tcp_lanes", 0) ?: 0,
                activeStreams = tele?.optInt("active_streams", 0) ?: 0,
                avgRttMs = tele?.optDouble("avg_rtt_ms", 0.0)?.takeIf { !it.isNaN() } ?: 0.0,
                minRttMs = tele?.optDouble("min_rtt_ms", 0.0)?.takeIf { !it.isNaN() } ?: 0.0,
                lossPct = tele?.optDouble("loss_pct", 0.0)?.takeIf { !it.isNaN() } ?: 0.0,
                wireTxBytes = wireTx,
                wireRxBytes = wireRx,
                cover = tele?.optString("cover", "") ?: "",
                logs = logsList,
            )
        }
    }
}

data class InstalledAppInfo(
    val packageName: String,
    val label: String,
    val isSystem: Boolean,
)

data class UpdateInfo(
    val currentVersion: String,
    val latestVersion: String,
    val hasUpdate: Boolean,
    val name: String = "",
    val notes: String = "",
    val releaseUrl: String = "",
    val downloadUrl: String = "",
    val assetName: String = "",
    val assetSize: Long = 0L,
    val publishedAt: String = "",
    val prerelease: Boolean = false,
) {
    companion object {
        fun fromJson(obj: JSONObject): UpdateInfo = UpdateInfo(
            currentVersion = obj.optString("current_version", ""),
            latestVersion = obj.optString("latest_version", ""),
            hasUpdate = obj.optBoolean("has_update", false),
            name = obj.optString("name", ""),
            notes = obj.optString("notes", ""),
            releaseUrl = obj.optString("release_url", ""),
            downloadUrl = obj.optString("download_url", ""),
            assetName = obj.optString("asset_name", ""),
            assetSize = obj.optLong("asset_size", 0L),
            publishedAt = obj.optString("published_at", ""),
            prerelease = obj.optBoolean("prerelease", false),
        )
    }
}
