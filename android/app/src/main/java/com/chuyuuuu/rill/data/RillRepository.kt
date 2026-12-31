package com.chuyuuuu.rill.data

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import com.chuyuuuu.rill.BuildConfig
import com.chuyuuuu.rill.service.CoreProcessManager
import com.chuyuuuu.rill.service.RillVpnService
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.util.UUID

class RillRepository(private val appContext: Context) {
    private val store = PreferencesStore(appContext)
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    private val _bundle = MutableStateFlow(store.loadBundle())
    val bundle: StateFlow<NodeBundle> = _bundle.asStateFlow()

    private val _subscriptions = MutableStateFlow(store.loadSubscriptions())
    val subscriptions: StateFlow<List<SubscriptionItem>> = _subscriptions.asStateFlow()

    private val _settings = MutableStateFlow(store.loadSettings())
    val settings: StateFlow<AppSettings> = _settings.asStateFlow()

    private val _status = MutableStateFlow(CoreStatus())
    val status: StateFlow<CoreStatus> = _status.asStateFlow()

    private val _connecting = MutableStateFlow(false)
    val connecting: StateFlow<Boolean> = _connecting.asStateFlow()

    private val _probes = MutableStateFlow<Map<String, ProbeResult>>(emptyMap())
    val probes: StateFlow<Map<String, ProbeResult>> = _probes.asStateFlow()

    private val _probingNodes = MutableStateFlow<Set<String>>(emptySet())
    val probingNodes: StateFlow<Set<String>> = _probingNodes.asStateFlow()

    private val _busyMessage = MutableStateFlow<String?>(null)
    val busyMessage: StateFlow<String?> = _busyMessage.asStateFlow()

    private val _availableUpdate = MutableStateFlow<UpdateInfo?>(null)
    val availableUpdate: StateFlow<UpdateInfo?> = _availableUpdate.asStateFlow()

    private val _checkingUpdate = MutableStateFlow(false)
    val checkingUpdate: StateFlow<Boolean> = _checkingUpdate.asStateFlow()

    private val _messages = MutableSharedFlow<String>(extraBufferCapacity = 8)
    val messages: SharedFlow<String> = _messages.asSharedFlow()

    fun postMessage(msg: String) {
        _messages.tryEmit(msg)
    }

    fun setConnecting(v: Boolean) {
        _connecting.value = v
    }

    fun markDisconnected() {
        _status.value = _status.value.copy(
            connected = false,
            tunActive = false,
            downMbps = 0.0,
            upMbps = 0.0,
            downBps = 0L,
            upBps = 0L,
            uptimeSec = 0L,
            activeLanes = 0,
            activeStreams = 0,
        )
    }

    suspend fun refreshStatusNow(includeLogs: Boolean = true): CoreStatus? {
        return runCatching {
            val api = CoreProcessManager.ensureStarted(appContext)
            val st = api.status(includeLogs)
            _status.value = st
            st
        }.getOrNull()
    }

    fun selectNode(name: String) {
        val cur = _bundle.value
        if (name !in cur.nodes) return
        val next = cur.copy(active = name)
        _bundle.value = next
        store.saveBundle(next)
        if (RillVpnService.isRunning) {
            RillVpnService.switchNode(appContext, name)
            postMessage("正在切换到 $name...")
        } else {
            postMessage("已选中节点：$name")
        }
    }

    fun saveNode(oldName: String?, newName: String, cfg: NodeConfig): Boolean {
        val cleanName = newName.trim()
        if (cleanName.isBlank()) {
            postMessage("节点名称不能为空")
            return false
        }
        if (cfg.server.isBlank() && cfg.reality.isBlank() && cfg.entries.none { it.server.isNotBlank() || it.reality.isNotBlank() }) {
            postMessage("请填写服务器地址、REALITY 地址或至少一个多入口节点")
            return false
        }
        val cur = _bundle.value
        val map = cur.nodes.toMutableMap()
        if (!oldName.isNullOrBlank() && oldName != cleanName) {
            map.remove(oldName)
        }
        map[cleanName] = cfg
        val nextActive = when {
            cur.active.isBlank() -> cleanName
            !oldName.isNullOrBlank() && cur.active == oldName -> cleanName
            else -> cur.active
        }
        val next = NodeBundle(active = nextActive, nodes = map)
        _bundle.value = next
        store.saveBundle(next)
        postMessage("已保存节点：$cleanName")
        if (RillVpnService.isRunning && nextActive == cleanName) {
            RillVpnService.switchNode(appContext, cleanName)
        }
        return true
    }

    fun deleteNode(name: String) {
        val cur = _bundle.value
        if (name !in cur.nodes) return
        val map = cur.nodes.toMutableMap()
        map.remove(name)
        val nextActive = if (cur.active == name) {
            map.keys.sorted().firstOrNull().orEmpty()
        } else {
            cur.active
        }
        val next = NodeBundle(active = nextActive, nodes = map)
        _bundle.value = next
        store.saveBundle(next)
        _probes.value = _probes.value - name
        postMessage("已删除节点：$name")
        if (RillVpnService.isRunning && cur.active == name) {
            if (nextActive.isNotBlank()) {
                RillVpnService.switchNode(appContext, nextActive)
            } else {
                RillVpnService.stop(appContext)
            }
        }
    }

    suspend fun importPayload(
        payload: String,
        customName: String = "",
        salt: String = "",
        saveAsSubscription: Boolean = false,
        subName: String = "",
    ): Result<Int> = withContext(Dispatchers.IO) {
        _busyMessage.value = "正在解析并导入..."
        try {
            val api = CoreProcessManager.ensureStarted(appContext)
            val parsed = api.importPayload(payload, customName, salt)
            if (parsed.nodes.isEmpty()) {
                return@withContext Result.failure(IllegalArgumentException("未解析到任何有效节点"))
            }
            val cur = _bundle.value
            val merged = cur.nodes.toMutableMap()
            merged.putAll(parsed.nodes)
            val nextActive = cur.active.takeIf { it in merged }
                ?: parsed.active.takeIf { it in merged }
                ?: merged.keys.sorted().firstOrNull().orEmpty()
            val nextBundle = NodeBundle(active = nextActive, nodes = merged)
            _bundle.value = nextBundle
            store.saveBundle(nextBundle)

            val trimmed = payload.trim()
            val isHttp = trimmed.startsWith("http://", ignoreCase = true) ||
                trimmed.startsWith("https://", ignoreCase = true)
            if (saveAsSubscription && isHttp) {
                val subs = _subscriptions.value.toMutableList()
                val existingIdx = subs.indexOfFirst { it.url == trimmed }
                val label = subName.trim().ifBlank { customName.trim().ifBlank { "订阅 ${subs.size + 1}" } }
                val item = SubscriptionItem(
                    id = if (existingIdx >= 0) subs[existingIdx].id else UUID.randomUUID().toString(),
                    name = label,
                    url = trimmed,
                    salt = salt.trim(),
                    nodeNames = parsed.nodes.keys.sorted(),
                    lastUpdatedMs = System.currentTimeMillis(),
                    lastError = "",
                )
                if (existingIdx >= 0) subs[existingIdx] = item else subs.add(item)
                _subscriptions.value = subs
                store.saveSubscriptions(subs)
            }

            postMessage("成功导入 ${parsed.nodes.size} 个节点")
            Result.success(parsed.nodes.size)
        } catch (e: Exception) {
            postMessage(e.message ?: "导入失败")
            Result.failure(e)
        } finally {
            _busyMessage.value = null
        }
    }

    suspend fun refreshSubscription(id: String): Result<Int> = withContext(Dispatchers.IO) {
        val subs = _subscriptions.value.toMutableList()
        val idx = subs.indexOfFirst { it.id == id }
        if (idx < 0) return@withContext Result.failure(IllegalArgumentException("订阅不存在"))
        val sub = subs[idx]
        _busyMessage.value = "正在更新订阅 ${sub.name}..."
        try {
            val api = CoreProcessManager.ensureStarted(appContext)
            val parsed = api.importPayload(sub.url, "", sub.salt)
            val cur = _bundle.value
            val merged = cur.nodes.toMutableMap()
            // Remove stale nodes that belonged exclusively to this subscription before re-adding.
            sub.nodeNames.forEach { oldKey ->
                if (oldKey !in parsed.nodes) merged.remove(oldKey)
            }
            merged.putAll(parsed.nodes)
            val nextActive = cur.active.takeIf { it in merged }
                ?: parsed.active.takeIf { it in merged }
                ?: merged.keys.sorted().firstOrNull().orEmpty()
            val nextBundle = NodeBundle(active = nextActive, nodes = merged)
            _bundle.value = nextBundle
            store.saveBundle(nextBundle)

            subs[idx] = sub.copy(
                nodeNames = parsed.nodes.keys.sorted(),
                lastUpdatedMs = System.currentTimeMillis(),
                lastError = "",
            )
            _subscriptions.value = subs
            store.saveSubscriptions(subs)
            postMessage("订阅「${sub.name}」已更新（${parsed.nodes.size} 个节点）")
            Result.success(parsed.nodes.size)
        } catch (e: Exception) {
            subs[idx] = sub.copy(lastError = e.message ?: "更新失败")
            _subscriptions.value = subs
            store.saveSubscriptions(subs)
            postMessage("订阅更新失败：${e.message}")
            Result.failure(e)
        } finally {
            _busyMessage.value = null
        }
    }

    suspend fun refreshAllSubscriptions() {
        val ids = _subscriptions.value.map { it.id }
        if (ids.isEmpty()) {
            postMessage("暂无已保存的订阅")
            return
        }
        var okCount = 0
        for (id in ids) {
            if (refreshSubscription(id).isSuccess) okCount++
        }
        postMessage("已完成订阅更新（$okCount/${ids.size} 成功）")
    }

    fun deleteSubscription(id: String, removeNodes: Boolean) {
        val subs = _subscriptions.value.toMutableList()
        val sub = subs.firstOrNull { it.id == id } ?: return
        subs.removeAll { it.id == id }
        _subscriptions.value = subs
        store.saveSubscriptions(subs)
        if (removeNodes && sub.nodeNames.isNotEmpty()) {
            val cur = _bundle.value
            val map = cur.nodes.toMutableMap()
            sub.nodeNames.forEach { map.remove(it) }
            val nextActive = cur.active.takeIf { it in map }
                ?: map.keys.sorted().firstOrNull().orEmpty()
            val next = NodeBundle(active = nextActive, nodes = map)
            _bundle.value = next
            store.saveBundle(next)
        }
        postMessage("已删除订阅：${sub.name}")
    }

    suspend fun exportNode(name: String): Result<Pair<String, String>> = withContext(Dispatchers.IO) {
        val cfg = _bundle.value.nodes[name]
            ?: return@withContext Result.failure(IllegalArgumentException("节点不存在"))
        runCatching {
            val api = CoreProcessManager.ensureStarted(appContext)
            api.exportNode(name, cfg)
        }
    }

    fun probeNode(name: String) {
        val cfg = _bundle.value.nodes[name] ?: return
        scope.launch {
            _probingNodes.value = _probingNodes.value + name
            try {
                val api = CoreProcessManager.ensureStarted(appContext)
                val res = api.probeNode(name, cfg)
                _probes.value = _probes.value + (name to res)
                if (res.ok) {
                    val ipPart = if (res.egressIp.isNotBlank()) " (${res.egressIp})" else ""
                    postMessage("$name：${res.latencyMs} ms$ipPart")
                } else {
                    postMessage("$name 测速失败：${res.error}")
                }
            } catch (e: Exception) {
                _probes.value = _probes.value + (name to ProbeResult(name, false, error = e.message.orEmpty()))
                postMessage("$name 测速失败：${e.message}")
            } finally {
                _probingNodes.value = _probingNodes.value - name
            }
        }
    }

    fun probeAll() {
        val nodes = _bundle.value.nodes
        if (nodes.isEmpty()) return
        scope.launch {
            _probingNodes.value = nodes.keys
            postMessage("正在测速 ${nodes.size} 个节点...")
            try {
                val api = CoreProcessManager.ensureStarted(appContext)
                val results = api.probeAll(nodes)
                _probes.value = _probes.value + results
                val ok = results.values.count { it.ok }
                postMessage("测速完成：$ok/${nodes.size} 可用")
            } catch (e: Exception) {
                postMessage("批量测速失败：${e.message}")
            } finally {
                _probingNodes.value = emptySet()
            }
        }
    }

    fun updateSettings(next: AppSettings, reconnectIfRunning: Boolean = false) {
        _settings.value = next
        store.saveSettings(next)
        if (reconnectIfRunning && RillVpnService.isRunning) {
            // Restart VPN so TUN routes/IPv6/split-tunnel take effect immediately.
            RillVpnService.stop(appContext)
            scope.launch {
                kotlinx.coroutines.delay(350)
                RillVpnService.start(appContext, _bundle.value.active)
            }
        }
    }

    fun clearLogs() {
        scope.launch {
            runCatching {
                CoreProcessManager.ensureStarted(appContext).clearLogs()
                refreshStatusNow(includeLogs = true)
            }
        }
    }

    fun checkForUpdate(manual: Boolean) {
        if (_checkingUpdate.value) return
        scope.launch {
            _checkingUpdate.value = true
            try {
                val curVer = "v${BuildConfig.VERSION_NAME}"
                val api = CoreProcessManager.ensureStarted(appContext)
                val info = api.checkUpdate(curVer)
                if (info.hasUpdate) {
                    val ignored = _settings.value.ignoredUpdateTag
                    if (manual || !info.latestVersion.equals(ignored, ignoreCase = true)) {
                        _availableUpdate.value = info
                    }
                } else if (manual) {
                    postMessage("当前已是最新版本 ($curVer)")
                }
            } catch (e: Exception) {
                if (manual) {
                    postMessage("检查更新失败：${e.message ?: "网络异常"}")
                }
            } finally {
                _checkingUpdate.value = false
            }
        }
    }

    fun dismissUpdateDialog() {
        _availableUpdate.value = null
    }

    fun ignoreUpdate(tag: String) {
        val clean = tag.trim()
        _availableUpdate.value = null
        if (clean.isNotBlank()) {
            updateSettings(_settings.value.copy(ignoredUpdateTag = clean), reconnectIfRunning = false)
            postMessage("已忽略版本 $clean")
        }
    }

    fun exportAllNodesJson(): String = _bundle.value.toJson().toString(2)

    suspend fun loadInstalledApps(): List<InstalledAppInfo> = withContext(Dispatchers.IO) {
        val pm = appContext.packageManager
        val apps = pm.getInstalledApplications(PackageManager.GET_META_DATA)
        apps.asSequence()
            .filter { it.packageName != appContext.packageName }
            .map { info ->
                InstalledAppInfo(
                    packageName = info.packageName,
                    label = pm.getApplicationLabel(info).toString().ifBlank { info.packageName },
                    isSystem = (info.flags and ApplicationInfo.FLAG_SYSTEM) != 0,
                )
            }
            .sortedWith(compareBy<InstalledAppInfo> { it.isSystem }.thenBy { it.label.lowercase() })
            .toList()
    }
}
