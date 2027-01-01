package com.chuyuuuu.rill.ui

import android.os.Build
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.KeyboardArrowRight
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.chuyuuuu.rill.BuildConfig
import com.chuyuuuu.rill.data.AppSettings
import com.chuyuuuu.rill.data.RouteMode
import com.chuyuuuu.rill.data.SplitTunnelMode
import com.chuyuuuu.rill.data.ThemeMode

@Composable
fun SettingsScreen(
    settings: AppSettings,
    checkingUpdate: Boolean,
    onUpdateSettings: (AppSettings, Boolean) -> Unit,
    onOpenSplitTunnel: () -> Unit,
    onImportJsonFile: () -> Unit,
    onExportJsonFile: () -> Unit,
    onCheckUpdate: () -> Unit,
) {
    var showRouteDialog by remember { mutableStateOf(false) }
    var showDnsDialog by remember { mutableStateOf(false) }
    var showPortDialog by remember { mutableStateOf(false) }
    var showMtuDialog by remember { mutableStateOf(false) }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 14.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        item {
            Text(
                text = "设置",
                style = MaterialTheme.typography.headlineSmall,
                color = MaterialTheme.colorScheme.onSurface,
                modifier = Modifier.padding(horizontal = 4.dp),
            )
        }

        // Section 1: Routing & VPN
        item {
            SettingsGroup(title = "路由与隧道") {
                SettingsClickRow(
                    title = "分流模式",
                    subtitle = settings.routeMode.label,
                    onClick = { showRouteDialog = true },
                )
                GroupDivider()
                SettingsClickRow(
                    title = "远程 DNS",
                    subtitle = settings.remoteDns,
                    monoSubtitle = true,
                    onClick = { showDnsDialog = true },
                )
                GroupDivider()
                SettingsClickRow(
                    title = "分应用代理",
                    subtitle = when (settings.splitMode) {
                        SplitTunnelMode.OFF -> settings.splitMode.label
                        else -> "${settings.splitMode.label}（已选 ${settings.splitPackages.size} 个）"
                    },
                    onClick = onOpenSplitTunnel,
                )
                GroupDivider()
                SettingsSwitchRow(
                    title = "启用 IPv6 隧道",
                    subtitle = "在 TUN 接口同时路由 IPv6 与 IPv4 流量",
                    checked = settings.enableIpv6,
                    onCheckedChange = { onUpdateSettings(settings.copy(enableIpv6 = it), true) },
                )
                GroupDivider()
                SettingsSwitchRow(
                    title = "Wi-Fi + 5G 并发多宿主 (Multihoming)",
                    subtitle = "免 Root 通过 Network.bindSocket 同时在 Wi-Fi 与蜂窝网络分发加密车道，提升多路径冗余与隔离度",
                    checked = settings.enableMultihome,
                    onCheckedChange = { onUpdateSettings(settings.copy(enableMultihome = it), true) },
                )
                GroupDivider()
                SettingsSwitchRow(
                    title = "TCP 兜底 (HTTP/2 / REALITY)",
                    subtitle = if (settings.enableTcpFallback) {
                        "已开启：UDP 被封锁或持续劣化时自动尝试 TCP 兜底通道"
                    } else {
                        "已禁用（默认）：仅使用高速 UDP 多通道，避免弱网 TCP 队首阻塞拖慢速度"
                    },
                    checked = settings.enableTcpFallback,
                    onCheckedChange = { onUpdateSettings(settings.copy(enableTcpFallback = it), true) },
                )
                GroupDivider()
                SettingsClickRow(
                    title = "TUN MTU",
                    subtitle = "${settings.mtu} 字节",
                    onClick = { showMtuDialog = true },
                )
            }
        }

        // Section 2: Local mixed SOCKS5 + HTTP proxy
        item {
            SettingsGroup(title = "本地代理端口") {
                SettingsSwitchRow(
                    title = "开启本地混合代理 (SOCKS5 + HTTP)",
                    subtitle = if (settings.localProxyEnabled) {
                        "监听 ${settings.listenAddress()}，可供本机终端或其他 App 使用"
                    } else {
                        "仅使用系统 VPN 隧道，不监听本地 TCP 端口"
                    },
                    checked = settings.localProxyEnabled,
                    onCheckedChange = { onUpdateSettings(settings.copy(localProxyEnabled = it), true) },
                )
                if (settings.localProxyEnabled) {
                    GroupDivider()
                    SettingsClickRow(
                        title = "监听端口",
                        subtitle = settings.localProxyPort.toString(),
                        monoSubtitle = true,
                        onClick = { showPortDialog = true },
                    )
                    GroupDivider()
                    SettingsSwitchRow(
                        title = "允许局域网设备连接",
                        subtitle = "绑定 0.0.0.0 供同一 Wi-Fi 下其他设备共享代理",
                        checked = settings.allowLan,
                        onCheckedChange = { onUpdateSettings(settings.copy(allowLan = it), true) },
                    )
                }
            }
        }

        // Section 3: Appearance & System
        item {
            SettingsGroup(title = "外观与系统") {
                Column(modifier = Modifier.padding(horizontal = 16.dp, vertical = 12.dp)) {
                    Text(
                        text = "主题模式",
                        style = MaterialTheme.typography.bodyLarge,
                        color = MaterialTheme.colorScheme.onSurface,
                    )
                    Spacer(Modifier.height(8.dp))
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        ThemeMode.entries.forEach { mode ->
                            FilterChip(
                                selected = settings.themeMode == mode,
                                onClick = { onUpdateSettings(settings.copy(themeMode = mode), false) },
                                label = { Text(mode.label) },
                            )
                        }
                    }
                }
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                    GroupDivider()
                    SettingsSwitchRow(
                        title = "Material You 动态取色",
                        subtitle = "跟随系统壁纸主题色（关闭则使用 Rill 经典蓝）",
                        checked = settings.dynamicColor,
                        onCheckedChange = { onUpdateSettings(settings.copy(dynamicColor = it), false) },
                    )
                }
                GroupDivider()
                SettingsSwitchRow(
                    title = "开机自动连接",
                    subtitle = "设备重启后自动恢复上次使用的 Rill 节点（需已授予 VPN 权限）",
                    checked = settings.autoConnectOnBoot,
                    onCheckedChange = { onUpdateSettings(settings.copy(autoConnectOnBoot = it), false) },
                )
            }
        }

        // Section 4: Config Backup & About
        item {
            SettingsGroup(title = "配置备份与关于") {
                SettingsClickRow(
                    title = "从文件导入 JSON 配置",
                    subtitle = "与桌面端 Rill/4 nodes.json 格式完全互通",
                    onClick = onImportJsonFile,
                )
                GroupDivider()
                SettingsClickRow(
                    title = "导出全部节点为 JSON",
                    subtitle = "保存为独立备份文件供桌面端或其他设备导入",
                    onClick = onExportJsonFile,
                )
                GroupDivider()
                SettingsClickRow(
                    title = "检查更新",
                    subtitle = if (checkingUpdate) {
                        "正在从 GitHub Release 检查更新..."
                    } else {
                        "当前版本 v${BuildConfig.VERSION_NAME} · 点击扫描 GitHub Release"
                    },
                    onClick = onCheckUpdate,
                )
                GroupDivider()
                Column(modifier = Modifier.padding(horizontal = 16.dp, vertical = 12.dp)) {
                    Text(
                        text = "Rill/4 for Android",
                        style = MaterialTheme.typography.bodyLarge,
                        fontWeight = FontWeight.Medium,
                    )
                    Spacer(Modifier.height(2.dp))
                    Text(
                        text = "版本 ${BuildConfig.VERSION_NAME} · 纯 Go Rill/4 内核 + gVisor TUN · QUIC v1 / TLS 1.3 / ML-KEM-768",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
        }

        item { Spacer(Modifier.height(12.dp)) }
    }

    if (showRouteDialog) {
        AlertDialog(
            onDismissRequest = { showRouteDialog = false },
            title = { Text("选择分流模式") },
            text = {
                Column {
                    RouteMode.entries.forEach { mode ->
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable {
                                    showRouteDialog = false
                                    onUpdateSettings(settings.copy(routeMode = mode), true)
                                }
                                .padding(vertical = 8.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            RadioButton(
                                selected = settings.routeMode == mode,
                                onClick = {
                                    showRouteDialog = false
                                    onUpdateSettings(settings.copy(routeMode = mode), true)
                                },
                            )
                            Spacer(Modifier.width(8.dp))
                            Column {
                                Text(mode.label, style = MaterialTheme.typography.bodyLarge)
                                Text(
                                    mode.desc,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                        }
                    }
                }
            },
            confirmButton = {
                TextButton(onClick = { showRouteDialog = false }) { Text("关闭") }
            },
        )
    }

    if (showDnsDialog) {
        var dnsInput by remember { mutableStateOf(settings.remoteDns) }
        AlertDialog(
            onDismissRequest = { showDnsDialog = false },
            title = { Text("远程 DNS 服务器") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text(
                        "代理域名将通过 Rill/4 隧道向此 DNS 发起加密转发查询。",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        listOf("1.1.1.1:53", "8.8.8.8:53", "9.9.9.9:53").forEach { preset ->
                            FilterChip(
                                selected = dnsInput == preset,
                                onClick = { dnsInput = preset },
                                label = { Text(preset.substringBefore(":")) },
                            )
                        }
                    }
                    OutlinedTextField(
                        value = dnsInput,
                        onValueChange = { dnsInput = it },
                        label = { Text("DNS 地址 (IP:Port)") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                }
            },
            confirmButton = {
                Button(
                    onClick = {
                        val cleaned = dnsInput.trim().ifBlank { "1.1.1.1:53" }
                        showDnsDialog = false
                        onUpdateSettings(settings.copy(remoteDns = cleaned), true)
                    },
                ) { Text("保存") }
            },
            dismissButton = {
                TextButton(onClick = { showDnsDialog = false }) { Text("取消") }
            },
        )
    }

    if (showPortDialog) {
        var portText by remember { mutableStateOf(settings.localProxyPort.toString()) }
        AlertDialog(
            onDismissRequest = { showPortDialog = false },
            title = { Text("本地混合代理端口") },
            text = {
                OutlinedTextField(
                    value = portText,
                    onValueChange = { portText = it.filter { ch -> ch.isDigit() } },
                    label = { Text("端口号 (1024 - 65535)") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
            },
            confirmButton = {
                Button(
                    onClick = {
                        val p = portText.toIntOrNull()?.coerceIn(1024, 65535) ?: 18780
                        showPortDialog = false
                        onUpdateSettings(settings.copy(localProxyPort = p), true)
                    },
                ) { Text("保存") }
            },
            dismissButton = {
                TextButton(onClick = { showPortDialog = false }) { Text("取消") }
            },
        )
    }

    if (showMtuDialog) {
        var mtuText by remember { mutableStateOf(settings.mtu.toString()) }
        AlertDialog(
            onDismissRequest = { showMtuDialog = false },
            title = { Text("TUN 接口 MTU") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(
                        "默认 1400，若蜂窝网络出现分片可适当下调至 1280。",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    OutlinedTextField(
                        value = mtuText,
                        onValueChange = { mtuText = it.filter { ch -> ch.isDigit() } },
                        label = { Text("MTU (1280 - 9000)") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                }
            },
            confirmButton = {
                Button(
                    onClick = {
                        val m = mtuText.toIntOrNull()?.coerceIn(1280, 9000) ?: 1400
                        showMtuDialog = false
                        onUpdateSettings(settings.copy(mtu = m), true)
                    },
                ) { Text("保存") }
            },
            dismissButton = {
                TextButton(onClick = { showMtuDialog = false }) { Text("取消") }
            },
        )
    }
}

@Composable
private fun SettingsGroup(
    title: String,
    content: @Composable () -> Unit,
) {
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Text(
            text = title,
            style = MaterialTheme.typography.titleSmall,
            fontWeight = FontWeight.Medium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.padding(horizontal = 4.dp),
        )
        Surface(
            shape = RoundedCornerShape(22.dp),
            color = MaterialTheme.colorScheme.surfaceContainerLowest,
            tonalElevation = 1.dp,
            modifier = Modifier.fillMaxWidth(),
        ) {
            Column(modifier = Modifier.fillMaxWidth()) {
                content()
            }
        }
    }
}

@Composable
private fun GroupDivider() {
    HorizontalDivider(
        color = MaterialTheme.colorScheme.outlineVariant,
        thickness = 0.7.dp,
        modifier = Modifier.padding(horizontal = 16.dp),
    )
}

@Composable
private fun SettingsClickRow(
    title: String,
    subtitle: String,
    monoSubtitle: Boolean = false,
    onClick: () -> Unit,
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onClick)
            .padding(horizontal = 16.dp, vertical = 14.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween,
    ) {
        Column(modifier = Modifier.weight(1f)) {
            Text(text = title, style = MaterialTheme.typography.bodyLarge)
            Spacer(Modifier.height(2.dp))
            Text(
                text = subtitle,
                style = MaterialTheme.typography.bodySmall,
                fontFamily = if (monoSubtitle) FontFamily.Monospace else FontFamily.Default,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        Icon(
            Icons.AutoMirrored.Rounded.KeyboardArrowRight,
            contentDescription = null,
            tint = MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }
}

@Composable
private fun SettingsSwitchRow(
    title: String,
    subtitle: String,
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit,
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clickable { onCheckedChange(!checked) }
            .padding(horizontal = 16.dp, vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween,
    ) {
        Column(
            modifier = Modifier
                .weight(1f)
                .padding(end = 12.dp),
        ) {
            Text(text = title, style = MaterialTheme.typography.bodyLarge)
            Spacer(Modifier.height(2.dp))
            Text(
                text = subtitle,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        Switch(checked = checked, onCheckedChange = onCheckedChange)
    }
}
