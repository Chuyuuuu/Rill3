package com.chuyuuuu.rill.ui

import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Description
import androidx.compose.material.icons.rounded.Language
import androidx.compose.material.icons.rounded.RssFeed
import androidx.compose.material.icons.rounded.Settings
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.unit.dp
import com.chuyuuuu.rill.data.NodeConfig
import com.chuyuuuu.rill.data.RillRepository
import com.chuyuuuu.rill.ui.theme.RillTheme
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import java.util.Locale

private enum class MainTab(val label: String, val icon: ImageVector) {
    PROXY("代理", Icons.Rounded.Language),
    SUBS("订阅", Icons.Rounded.RssFeed),
    LOGS("日志", Icons.Rounded.Description),
    SETTINGS("设置", Icons.Rounded.Settings),
}

@Composable
fun RillApp(
    repository: RillRepository,
    pendingImportPayload: String?,
    onConsumePendingImport: () -> Unit,
    onToggleVpn: () -> Unit,
    onLaunchQrScanner: () -> Unit,
    onLaunchJsonImportPicker: () -> Unit,
    onLaunchJsonExportPicker: () -> Unit,
    onOpenExternalUrl: (String) -> Unit,
) {
    val bundle by repository.bundle.collectAsState()
    val subscriptions by repository.subscriptions.collectAsState()
    val settings by repository.settings.collectAsState()
    val status by repository.status.collectAsState()
    val connecting by repository.connecting.collectAsState()
    val probes by repository.probes.collectAsState()
    val probingNodes by repository.probingNodes.collectAsState()
    val busyMsg by repository.busyMessage.collectAsState()
    val availableUpdate by repository.availableUpdate.collectAsState()
    val checkingUpdate by repository.checkingUpdate.collectAsState()

    var currentTab by remember { mutableStateOf(MainTab.PROXY) }
    var showSplitTunnel by remember { mutableStateOf(false) }
    var showImportDialog by remember { mutableStateOf(false) }
    var importDraft by remember { mutableStateOf("") }
    var editingNode by remember { mutableStateOf<Pair<String?, NodeConfig?>?>(null) }
    var exportData by remember { mutableStateOf<Triple<String, String, String>?>(null) }
    var deleteNodeName by remember { mutableStateOf<String?>(null) }

    val snackbarHostState = remember { SnackbarHostState() }
    val scope = rememberCoroutineScope()

    LaunchedEffect(Unit) {
        repository.messages.collect { msg ->
            snackbarHostState.showSnackbar(msg)
        }
    }

    LaunchedEffect(Unit) {
        delay(2000)
        repository.checkForUpdate(manual = false)
    }

    LaunchedEffect(pendingImportPayload) {
        if (!pendingImportPayload.isNullOrBlank()) {
            importDraft = pendingImportPayload
            showImportDialog = true
            onConsumePendingImport()
        }
    }

    RillTheme(
        themeMode = settings.themeMode,
        dynamicColor = settings.dynamicColor,
    ) {
        if (showSplitTunnel) {
            SplitTunnelScreen(
                settings = settings,
                loadApps = { repository.loadInstalledApps() },
                onUpdateSettings = { next, reconnect -> repository.updateSettings(next, reconnect) },
                onBack = { showSplitTunnel = false },
            )
        } else {
            Scaffold(
                snackbarHost = { SnackbarHost(snackbarHostState) },
                bottomBar = {
                    NavigationBar {
                        MainTab.entries.forEach { tab ->
                            NavigationBarItem(
                                selected = currentTab == tab,
                                onClick = { currentTab = tab },
                                icon = {
                                    androidx.compose.material3.Icon(
                                        tab.icon,
                                        contentDescription = tab.label,
                                    )
                                },
                                label = { Text(tab.label) },
                            )
                        }
                    }
                },
            ) { innerPadding ->
                Box(
                    modifier = Modifier
                        .fillMaxSize()
                        .padding(innerPadding),
                ) {
                    when (currentTab) {
                        MainTab.PROXY -> ProxyScreen(
                            bundle = bundle,
                            status = status,
                            connecting = connecting,
                            settings = settings,
                            probes = probes,
                            probingNodes = probingNodes,
                            onToggleConnect = onToggleVpn,
                            onSelectNode = { repository.selectNode(it) },
                            onProbeAll = { repository.probeAll() },
                            onProbeNode = { repository.probeNode(it) },
                            onOpenImport = {
                                importDraft = ""
                                showImportDialog = true
                            },
                            onScanQr = onLaunchQrScanner,
                            onAddNode = { editingNode = null to null },
                            onEditNode = { name, cfg -> editingNode = name to cfg },
                            onShareNode = { name ->
                                scope.launch {
                                    repository.exportNode(name).onSuccess { (uri, json) ->
                                        exportData = Triple(name, uri, json)
                                    }.onFailure {
                                        repository.postMessage("导出失败：${it.message}")
                                    }
                                }
                            },
                            onDeleteNode = { deleteNodeName = it },
                            onCopied = { repository.postMessage(it) },
                        )

                        MainTab.SUBS -> SubscriptionsScreen(
                            subscriptions = subscriptions,
                            busy = busyMsg != null,
                            onAddSubscription = { name, url, salt ->
                                scope.launch {
                                    repository.importPayload(
                                        payload = url,
                                        customName = name,
                                        salt = salt,
                                        saveAsSubscription = true,
                                        subName = name,
                                    )
                                }
                            },
                            onRefreshOne = { id ->
                                scope.launch { repository.refreshSubscription(id) }
                            },
                            onRefreshAll = {
                                scope.launch { repository.refreshAllSubscriptions() }
                            },
                            onDelete = { id, removeNodes ->
                                repository.deleteSubscription(id, removeNodes)
                            },
                        )

                        MainTab.LOGS -> LogsScreen(
                            logs = status.logs,
                            onClear = { repository.clearLogs() },
                            onCopied = { repository.postMessage(it) },
                        )

                        MainTab.SETTINGS -> SettingsScreen(
                            settings = settings,
                            checkingUpdate = checkingUpdate,
                            onUpdateSettings = { next, reconnect -> repository.updateSettings(next, reconnect) },
                            onOpenSplitTunnel = { showSplitTunnel = true },
                            onImportJsonFile = onLaunchJsonImportPicker,
                            onExportJsonFile = onLaunchJsonExportPicker,
                            onCheckUpdate = { repository.checkForUpdate(manual = true) },
                        )
                    }

                    if (busyMsg != null) {
                        LinearProgressIndicator(
                            modifier = Modifier
                                .align(Alignment.TopCenter)
                                .fillMaxWidth(),
                        )
                    }
                }
            }
        }

        if (showImportDialog) {
            ImportDialog(
                initialPayload = importDraft,
                onDismiss = { showImportDialog = false },
                onScanQr = {
                    showImportDialog = false
                    onLaunchQrScanner()
                },
                onPickJsonFile = {
                    showImportDialog = false
                    onLaunchJsonImportPicker()
                },
                onImport = { payload, customName, salt, saveAsSub ->
                    showImportDialog = false
                    scope.launch {
                        repository.importPayload(
                            payload = payload,
                            customName = customName,
                            salt = salt,
                            saveAsSubscription = saveAsSub,
                            subName = customName,
                        )
                    }
                },
            )
        }

        editingNode?.let { (oldName, cfg) ->
            NodeEditorDialog(
                oldName = oldName,
                initialConfig = cfg,
                onDismiss = { editingNode = null },
                onSave = { old, newName, newCfg ->
                    if (repository.saveNode(old, newName, newCfg)) {
                        editingNode = null
                    }
                },
            )
        }

        exportData?.let { (nodeName, uri, rawJson) ->
            ExportNodeDialog(
                nodeName = nodeName,
                uri = uri,
                rawJson = rawJson,
                onDismiss = { exportData = null },
                onCopied = { repository.postMessage(it) },
            )
        }

        deleteNodeName?.let { target ->
            AlertDialog(
                onDismissRequest = { deleteNodeName = null },
                title = { Text("删除节点「$target」？") },
                text = { Text("删除后将无法恢复，如需保留请先分享备份。") },
                confirmButton = {
                    TextButton(
                        onClick = {
                            deleteNodeName = null
                            repository.deleteNode(target)
                        },
                    ) {
                        Text("删除", color = MaterialTheme.colorScheme.error)
                    }
                },
                dismissButton = {
                    TextButton(onClick = { deleteNodeName = null }) { Text("取消") }
                },
            )
        }

        availableUpdate?.let { upd ->
            val sizeText = if (upd.assetSize > 0) {
                String.format(Locale.US, " (%.1f MB)", upd.assetSize / (1024.0 * 1024.0))
            } else {
                ""
            }
            AlertDialog(
                onDismissRequest = { repository.dismissUpdateDialog() },
                title = { Text("发现新版本 ${upd.latestVersion}") },
                text = {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .heightIn(max = 300.dp)
                            .verticalScroll(rememberScrollState()),
                    ) {
                        Text(
                            text = buildString {
                                append("当前 ${upd.currentVersion} → 最新 ${upd.latestVersion}")
                                if (upd.assetName.isNotBlank()) {
                                    append("\n安装包：${upd.assetName}$sizeText")
                                }
                            },
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                        if (upd.notes.isNotBlank()) {
                            Spacer(Modifier.height(10.dp))
                            Text(
                                text = upd.notes,
                                style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.onSurface,
                            )
                        }
                    }
                },
                confirmButton = {
                    Button(
                        onClick = {
                            val target = upd.downloadUrl.ifBlank { upd.releaseUrl }
                            repository.dismissUpdateDialog()
                            if (target.isNotBlank()) {
                                onOpenExternalUrl(target)
                            }
                        },
                    ) {
                        Text("GitHub 下载")
                    }
                },
                dismissButton = {
                    androidx.compose.foundation.layout.Row {
                        TextButton(onClick = { repository.ignoreUpdate(upd.latestVersion) }) {
                            Text("忽略此版本")
                        }
                        TextButton(onClick = { repository.dismissUpdateDialog() }) {
                            Text("稍后")
                        }
                    }
                },
            )
        }
    }
}
