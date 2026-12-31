package com.chuyuuuu.rill.ui

import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.DeleteOutline
import androidx.compose.material.icons.rounded.Download
import androidx.compose.material.icons.rounded.Edit
import androidx.compose.material.icons.rounded.QrCode2
import androidx.compose.material.icons.rounded.QrCodeScanner
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.Speed
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.luminance
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.chuyuuuu.rill.data.AppSettings
import com.chuyuuuu.rill.data.CoreStatus
import com.chuyuuuu.rill.data.NodeBundle
import com.chuyuuuu.rill.data.NodeConfig
import com.chuyuuuu.rill.data.ProbeResult
import com.chuyuuuu.rill.ui.theme.RillSuccessDark
import com.chuyuuuu.rill.ui.theme.RillSuccessLight
import com.chuyuuuu.rill.ui.theme.RillWarningDark
import com.chuyuuuu.rill.ui.theme.RillWarningLight
import java.util.Locale

@Composable
fun ProxyScreen(
    bundle: NodeBundle,
    status: CoreStatus,
    connecting: Boolean,
    settings: AppSettings,
    probes: Map<String, ProbeResult>,
    probingNodes: Set<String>,
    onToggleConnect: () -> Unit,
    onSelectNode: (String) -> Unit,
    onProbeAll: () -> Unit,
    onProbeNode: (String) -> Unit,
    onOpenImport: () -> Unit,
    onScanQr: () -> Unit,
    onAddNode: () -> Unit,
    onEditNode: (String, NodeConfig) -> Unit,
    onShareNode: (String) -> Unit,
    onDeleteNode: (String) -> Unit,
    onCopied: (String) -> Unit,
) {
    val clipboard = LocalClipboardManager.current
    val names = bundle.sortedNames()

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 14.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        item(key = "hero") {
            HeroConnectionCard(
                status = status,
                connecting = connecting,
                activeNode = status.activeNode.ifBlank { bundle.active },
                settings = settings,
                hasNodes = names.isNotEmpty(),
                onToggleConnect = onToggleConnect,
                onCopyAddr = { addr ->
                    clipboard.setText(AnnotatedString(addr))
                    onCopied("已复制代理地址：$addr")
                },
            )
        }

        item(key = "nodes_header") {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 4.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Text(
                    text = if (names.isEmpty()) "节点" else "节点 (${names.size})",
                    style = MaterialTheme.typography.titleSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    fontWeight = FontWeight.Medium,
                )
                Row(verticalAlignment = Alignment.CenterVertically) {
                    if (names.isNotEmpty()) {
                        TextButton(onClick = onProbeAll, enabled = probingNodes.isEmpty()) {
                            Text("测速")
                        }
                    }
                    TextButton(onClick = onScanQr) {
                        Icon(
                            Icons.Rounded.QrCodeScanner,
                            contentDescription = "扫码",
                            modifier = Modifier.size(16.dp),
                        )
                        Spacer(Modifier.width(4.dp))
                        Text("扫码")
                    }
                    TextButton(onClick = onOpenImport) {
                        Text("导入")
                    }
                    TextButton(onClick = onAddNode) {
                        Text("新建")
                    }
                }
            }
        }

        if (names.isEmpty()) {
            item(key = "empty") {
                Surface(
                    shape = RoundedCornerShape(24.dp),
                    color = MaterialTheme.colorScheme.surfaceContainerLowest,
                    tonalElevation = 1.dp,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(vertical = 36.dp, horizontal = 24.dp),
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.spacedBy(12.dp),
                    ) {
                        Text(
                            text = "还没有配置节点",
                            style = MaterialTheme.typography.bodyLarge,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                        Text(
                            text = "支持导入 rill:// 链接、HTTP(S) / RILLSUB1 加密订阅、JSON 配置或扫描二维码",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                        Spacer(Modifier.height(4.dp))
                        Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                            Button(onClick = onOpenImport) {
                                Icon(Icons.Rounded.Download, null, modifier = Modifier.size(18.dp))
                                Spacer(Modifier.width(6.dp))
                                Text("导入节点")
                            }
                            TextButton(onClick = onAddNode) {
                                Icon(Icons.Rounded.Add, null, modifier = Modifier.size(18.dp))
                                Spacer(Modifier.width(4.dp))
                                Text("手动新建")
                            }
                        }
                    }
                }
            }
        } else {
            item(key = "nodes_card") {
                Surface(
                    shape = RoundedCornerShape(24.dp),
                    color = MaterialTheme.colorScheme.surfaceContainerLowest,
                    tonalElevation = 1.dp,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(modifier = Modifier.fillMaxWidth()) {
                        names.forEachIndexed { idx, name ->
                            val cfg = bundle.nodes[name] ?: return@forEachIndexed
                            if (idx > 0) {
                                HorizontalDivider(
                                    color = MaterialTheme.colorScheme.outlineVariant,
                                    thickness = 0.7.dp,
                                )
                            }
                            NodeRow(
                                name = name,
                                config = cfg,
                                selected = name == bundle.active,
                                running = status.connected && name == status.activeNode,
                                probe = probes[name],
                                probing = name in probingNodes,
                                onSelect = { onSelectNode(name) },
                                onProbe = { onProbeNode(name) },
                                onShare = { onShareNode(name) },
                                onEdit = { onEditNode(name, cfg) },
                                onDelete = { onDeleteNode(name) },
                            )
                        }
                    }
                }
            }
        }

        item { Spacer(Modifier.height(12.dp)) }
    }
}

@Composable
private fun HeroConnectionCard(
    status: CoreStatus,
    connecting: Boolean,
    activeNode: String,
    settings: AppSettings,
    hasNodes: Boolean,
    onToggleConnect: () -> Unit,
    onCopyAddr: (String) -> Unit,
) {
    val isDark = MaterialTheme.colorScheme.background.luminance() < 0.5f
    val connected = status.connected

    val badgeBg by animateColorAsState(
        targetValue = if (connected) MaterialTheme.colorScheme.secondaryContainer
        else MaterialTheme.colorScheme.surfaceVariant,
        animationSpec = tween(220),
        label = "badgeBg",
    )
    val badgeFg by animateColorAsState(
        targetValue = if (connected) MaterialTheme.colorScheme.onSecondaryContainer
        else MaterialTheme.colorScheme.onSurfaceVariant,
        animationSpec = tween(220),
        label = "badgeFg",
    )
    val btnBg by animateColorAsState(
        targetValue = if (connected) MaterialTheme.colorScheme.errorContainer
        else MaterialTheme.colorScheme.primary,
        animationSpec = tween(220),
        label = "btnBg",
    )
    val btnFg by animateColorAsState(
        targetValue = if (connected) MaterialTheme.colorScheme.onErrorContainer
        else MaterialTheme.colorScheme.onPrimary,
        animationSpec = tween(220),
        label = "btnFg",
    )

    Surface(
        shape = RoundedCornerShape(24.dp),
        color = MaterialTheme.colorScheme.surfaceContainerLowest,
        tonalElevation = 1.dp,
        modifier = Modifier.fillMaxWidth(),
    ) {
        Column(modifier = Modifier.padding(20.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier.weight(1f),
                ) {
                    Box(
                        modifier = Modifier
                            .size(48.dp)
                            .clip(RoundedCornerShape(16.dp))
                            .background(badgeBg),
                        contentAlignment = Alignment.Center,
                    ) {
                        if (connecting) {
                            CircularProgressIndicator(
                                modifier = Modifier.size(22.dp),
                                strokeWidth = 2.4.dp,
                                color = MaterialTheme.colorScheme.primary,
                            )
                        } else {
                            Icon(
                                imageVector = if (connected) Icons.Rounded.Security else Icons.Rounded.Shield,
                                contentDescription = null,
                                tint = badgeFg,
                                modifier = Modifier.size(24.dp),
                            )
                        }
                    }
                    Spacer(Modifier.width(14.dp))
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = when {
                                connecting -> "正在连接..."
                                connected -> "已连接"
                                else -> "未连接"
                            },
                            style = MaterialTheme.typography.titleLarge,
                            fontWeight = FontWeight.Medium,
                            color = MaterialTheme.colorScheme.onSurface,
                        )
                        Spacer(Modifier.height(2.dp))
                        val subtitle = buildString {
                            append(activeNode.ifBlank { "未选择节点" })
                            if (connected && status.uptimeSec > 0) {
                                append(" · ")
                                append(formatUptime(status.uptimeSec))
                            }
                        }
                        Text(
                            text = subtitle,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                }

                Spacer(Modifier.width(12.dp))

                Button(
                    onClick = onToggleConnect,
                    enabled = !connecting && (connected || hasNodes),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = btnBg,
                        contentColor = btnFg,
                    ),
                    shape = CircleShape,
                    contentPadding = PaddingValues(horizontal = 22.dp, vertical = 10.dp),
                ) {
                    Text(
                        text = if (connected) "断开" else "连接",
                        fontWeight = FontWeight.Medium,
                    )
                }
            }

            Spacer(Modifier.height(16.dp))
            HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant, thickness = 0.7.dp)
            Spacer(Modifier.height(14.dp))

            // Clean live throughput, RTT, and tunnel stats row
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                MetricItem("下载", formatSpeed(status.downBps))
                MetricItem("上传", formatSpeed(status.upBps))
                val rtt = if (status.avgRttMs > 0) status.avgRttMs else status.minRttMs
                MetricItem("延迟", if (connected && rtt > 0) "${rtt.toInt()} ms" else "—")
                MetricItem("通道", if (connected) "${status.activeLanes}" else "0")
            }

            if (connected) {
                Spacer(Modifier.height(12.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    val transferred = (status.totalRxBytes + status.totalTxBytes)
                        .takeIf { it > 0L } ?: (status.wireRxBytes + status.wireTxBytes)
                    Text(
                        text = "${settings.routeMode.label} · 流量 ${formatBytes(transferred)}",
                        style = MaterialTheme.typography.labelMedium,
                        color = if (isDark) RillSuccessDark else RillSuccessLight,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f),
                    )
                    if (status.localListen.isNotBlank() && status.localListen != "off") {
                        Surface(
                            shape = CircleShape,
                            color = MaterialTheme.colorScheme.surfaceVariant,
                            modifier = Modifier.clickable { onCopyAddr(status.localListen) },
                        ) {
                            Row(
                                modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Text(
                                    text = status.localListen,
                                    style = MaterialTheme.typography.labelSmall,
                                    fontFamily = FontFamily.Monospace,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                                Spacer(Modifier.width(4.dp))
                                Icon(
                                    Icons.Rounded.ContentCopy,
                                    contentDescription = "复制",
                                    modifier = Modifier.size(12.dp),
                                    tint = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun MetricItem(label: String, value: String) {
    Column {
        Text(
            text = label,
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Spacer(Modifier.height(2.dp))
        Text(
            text = value,
            style = MaterialTheme.typography.bodyMedium,
            fontWeight = FontWeight.Medium,
            color = MaterialTheme.colorScheme.onSurface,
        )
    }
}

@Composable
private fun NodeRow(
    name: String,
    config: NodeConfig,
    selected: Boolean,
    running: Boolean,
    probe: ProbeResult?,
    probing: Boolean,
    onSelect: () -> Unit,
    onProbe: () -> Unit,
    onShare: () -> Unit,
    onEdit: () -> Unit,
    onDelete: () -> Unit,
) {
    val isDark = MaterialTheme.colorScheme.background.luminance() < 0.5f
    val rowBg = if (selected) {
        MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.28f)
    } else {
        MaterialTheme.colorScheme.surfaceContainerLowest
    }

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .background(rowBg)
            .clickable(onClick = onSelect)
            .padding(start = 8.dp, end = 8.dp, top = 10.dp, bottom = 10.dp),
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            RadioButton(selected = selected, onClick = onSelect)
            Column(modifier = Modifier.weight(1f)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        text = name,
                        style = MaterialTheme.typography.bodyLarge,
                        fontWeight = FontWeight.Medium,
                        color = MaterialTheme.colorScheme.onSurface,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                    if (running) {
                        Spacer(Modifier.width(6.dp))
                        Box(
                            modifier = Modifier
                                .size(7.dp)
                                .clip(CircleShape)
                                .background(if (isDark) RillSuccessDark else RillSuccessLight),
                        )
                    }
                }
                Text(
                    text = buildString {
                        append(config.displayEndpoint())
                        if (config.entries.size > 1) append(" (+${config.entries.size - 1} 入口)")
                        if (config.alternate.isNotBlank()) append(" + v6")
                        if (config.reality.isNotBlank()) append(" + TCP")
                    },
                    style = MaterialTheme.typography.bodySmall,
                    fontFamily = FontFamily.Monospace,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }

            // Latency badge
            if (probing) {
                CircularProgressIndicator(
                    modifier = Modifier
                        .padding(end = 8.dp)
                        .size(16.dp),
                    strokeWidth = 2.dp,
                )
            } else if (probe != null) {
                val (txt, col) = when {
                    !probe.ok -> "超时" to MaterialTheme.colorScheme.error
                    probe.latencyMs <= 200 -> "${probe.latencyMs} ms" to (if (isDark) RillSuccessDark else RillSuccessLight)
                    probe.latencyMs <= 500 -> "${probe.latencyMs} ms" to (if (isDark) RillWarningDark else RillWarningLight)
                    else -> "${probe.latencyMs} ms" to MaterialTheme.colorScheme.error
                }
                Text(
                    text = txt,
                    style = MaterialTheme.typography.labelMedium,
                    fontWeight = FontWeight.Medium,
                    color = col,
                    modifier = Modifier.padding(horizontal = 6.dp),
                )
            }
        }

        // Action icons row (kept tidy, easy tap targets on mobile)
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(start = 40.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween,
        ) {
            Text(
                text = if (probe?.ok == true && probe.egressIp.isNotBlank()) {
                    "出口 ${probe.egressIp}"
                } else {
                    "${config.cover.ifBlank { "mimic" }} · ${config.lanes} 通道"
                },
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            Row {
                IconButton(onClick = onProbe, modifier = Modifier.size(36.dp)) {
                    Icon(
                        Icons.Rounded.Speed,
                        contentDescription = "测速",
                        modifier = Modifier.size(18.dp),
                        tint = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                IconButton(onClick = onShare, modifier = Modifier.size(36.dp)) {
                    Icon(
                        Icons.Rounded.QrCode2,
                        contentDescription = "分享",
                        modifier = Modifier.size(18.dp),
                        tint = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                IconButton(onClick = onEdit, modifier = Modifier.size(36.dp)) {
                    Icon(
                        Icons.Rounded.Edit,
                        contentDescription = "编辑",
                        modifier = Modifier.size(18.dp),
                        tint = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                IconButton(onClick = onDelete, modifier = Modifier.size(36.dp)) {
                    Icon(
                        Icons.Rounded.DeleteOutline,
                        contentDescription = "删除",
                        modifier = Modifier.size(18.dp),
                        tint = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
        }
    }
}

private fun formatUptime(sec: Long): String {
    val h = sec / 3600
    val m = (sec % 3600) / 60
    val s = sec % 60
    return if (h > 0) String.format(Locale.US, "%02d:%02d:%02d", h, m, s)
    else String.format(Locale.US, "%02d:%02d", m, s)
}

private fun formatSpeed(bps: Long): String {
    val v = bps.coerceAtLeast(0L).toDouble()
    return when {
        v >= 1_048_576.0 -> String.format(Locale.US, "%.1f MB/s", v / 1_048_576.0)
        v >= 1024.0 -> String.format(Locale.US, "%.1f KB/s", v / 1024.0)
        else -> "${bps.coerceAtLeast(0L)} B/s"
    }
}

private fun formatBytes(bytes: Long): String {
    val b = bytes.toDouble()
    return when {
        b >= 1_073_741_824 -> String.format(Locale.US, "%.2f GB", b / 1_073_741_824.0)
        b >= 1_048_576 -> String.format(Locale.US, "%.1f MB", b / 1_048_576.0)
        b >= 1024 -> String.format(Locale.US, "%.0f KB", b / 1024.0)
        else -> "$bytes B"
    }
}
