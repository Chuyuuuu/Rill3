package com.chuyuuuu.rill.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.DeleteOutline
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.chuyuuuu.rill.data.EntryEndpointConfig
import com.chuyuuuu.rill.data.NodeConfig

@Composable
fun NodeEditorDialog(
    oldName: String?,
    initialConfig: NodeConfig?,
    onDismiss: () -> Unit,
    onSave: (oldName: String?, newName: String, config: NodeConfig) -> Unit,
) {
    val isNew = initialConfig == null
    val base = initialConfig ?: NodeConfig(cover = "reality", elastic = true)
    var name by remember { mutableStateOf(oldName.orEmpty()) }
    var server by remember { mutableStateOf(base.server) }
    var alternate by remember { mutableStateOf(base.alternate) }
    var reality by remember { mutableStateOf(base.reality) }
    var sni by remember { mutableStateOf(base.sni) }
    var clientKey by remember { mutableStateOf(base.clientKey) }
    var serverPub by remember { mutableStateOf(base.serverPub) }
    var psk by remember { mutableStateOf(base.psk) }

    val entries = remember {
        mutableStateListOf<EntryEndpointConfig>().apply {
            addAll(base.entries)
        }
    }

    var showAdv by remember { mutableStateOf(false) }
    var cover by remember { mutableStateOf(base.cover) }
    var tcpRail by remember { mutableStateOf(base.tcpRail) }
    var stealth by remember { mutableStateOf(base.stealth) }
    var handshakeSplit by remember { mutableStateOf(base.handshakeSplit) }
    var masquePath by remember { mutableStateOf(base.masquePath) }
    var tlsInsecure by remember { mutableStateOf(base.tlsInsecure) }
    var interfacesText by remember { mutableStateOf(base.interfaces.joinToString(",")) }
    var cipher by remember { mutableStateOf(base.cipher) }
    var lanes by remember { mutableStateOf(base.lanes.toString()) }
    var portRange by remember { mutableStateOf(base.portRange) }
    var initialMbps by remember { mutableStateOf(if (base.initialMbps > 0) base.initialMbps.toString() else "") }
    var maxMbps by remember { mutableStateOf(if (base.maxMbps > 0) base.maxMbps.toString() else "") }
    var targetMbps by remember { mutableStateOf(if (base.targetMbps > 0) base.targetMbps.toString() else "") }
    var elastic by remember { mutableStateOf(base.elastic) }
    var fastOpen by remember { mutableStateOf(base.fastOpen) }
    var noRacing by remember { mutableStateOf(base.noRacing) }

    val hasValidEndpoint = server.isNotBlank() ||
        reality.isNotBlank() ||
        entries.any { it.server.isNotBlank() || it.reality.isNotBlank() }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(if (oldName.isNullOrBlank()) "新建节点" else "编辑节点") },
        text = {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                EditorField("节点名称", name, { name = it }, "例如 hk / mesh")
                EditorField("主服务器地址 (IPv4/域名:端口)", server, { server = it }, "edge.example.com:443")
                EditorField("备选双栈地址 (可选 IPv6)", alternate, { alternate = it }, "[2001:db8::1]:443")
                EditorField("HTTPS/REALITY TCP 地址 (可选)", reality, { reality = it }, "edge.example.com:443")
                EditorField("TLS SNI 域名", sni, { sni = it }, "edge.example.com")
                EditorField("客户端私钥 (client_key)", clientKey, { clientKey = it }, "Base64URL 32B Ed25519")
                EditorField("服务端公钥 (server_pub)", serverPub, { serverPub = it }, "Base64URL 32B Ed25519")
                EditorField("PSK 混淆密钥 (可选)", psk, { psk = it }, "")

                // Multi-Entry Relay Editor (TrafficSliver-Net)
                Spacer(Modifier.height(4.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Text(
                        text = if (entries.isEmpty()) "多入口中继 (可选)" else "多入口中继 (${entries.size})",
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.Medium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    TextButton(
                        onClick = { entries.add(EntryEndpointConfig()) },
                    ) {
                        Icon(Icons.Rounded.Add, contentDescription = null, modifier = Modifier.size(16.dp))
                        Text("添加入口")
                    }
                }
                if (entries.isNotEmpty()) {
                    entries.forEachIndexed { idx, ent ->
                        Surface(
                            shape = RoundedCornerShape(14.dp),
                            color = MaterialTheme.colorScheme.surfaceContainerLow,
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Column(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(horizontal = 10.dp, vertical = 8.dp),
                                verticalArrangement = Arrangement.spacedBy(6.dp),
                            ) {
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                ) {
                                    Text(
                                        text = "入口 #${idx + 1}",
                                        style = MaterialTheme.typography.labelLarge,
                                        color = MaterialTheme.colorScheme.primary,
                                    )
                                    IconButton(
                                        onClick = { entries.removeAt(idx) },
                                        modifier = Modifier.size(28.dp),
                                    ) {
                                        Icon(
                                            Icons.Rounded.DeleteOutline,
                                            contentDescription = "删除入口",
                                            modifier = Modifier.size(18.dp),
                                            tint = MaterialTheme.colorScheme.error,
                                        )
                                    }
                                }
                                EditorField(
                                    label = "UDP 入口地址 (host:port)",
                                    value = ent.server,
                                    onChange = { entries[idx] = ent.copy(server = it) },
                                    placeholder = "edge${idx + 1}.example.com:443",
                                )
                                EditorField(
                                    label = "TCP 入口地址 (可选)",
                                    value = ent.reality,
                                    onChange = { entries[idx] = ent.copy(reality = it) },
                                    placeholder = "edge${idx + 1}.example.com:443",
                                )
                                EditorField(
                                    label = "入口 SNI 覆盖 (可选)",
                                    value = ent.sni,
                                    onChange = { entries[idx] = ent.copy(sni = it) },
                                    placeholder = "留空使用主 SNI",
                                )
                            }
                        }
                    }
                }

                TextButton(onClick = { showAdv = !showAdv }) {
                    Text(if (showAdv) "收起高级参数" else "展开高级传输参数")
                }

                if (showAdv) {
                    Text(
                        text = "外层传输协议 (cover)",
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        listOf("reality" to "REALITY (默认)", "masque" to "HTTP/3 MASQUE").forEach { (valStr, lbl) ->
                            FilterChip(
                                selected = cover.equals(valStr, ignoreCase = true),
                                onClick = { cover = valStr },
                                label = { Text(lbl) },
                            )
                        }
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        listOf("upgen" to "UPGen (未知协议)", "quic" to "原生 QUIC (旧)").forEach { (valStr, lbl) ->
                            FilterChip(
                                selected = cover.equals(valStr, ignoreCase = true),
                                onClick = { cover = valStr },
                                label = { Text(lbl) },
                            )
                        }
                    }
                    EditorField("自定义 cover", cover, { cover = it }, "reality / masque / upgen / quic")

                    Text(
                        text = "首包防指纹拆分 (handshake_split)",
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        listOf("auto" to "自动", "bwr" to "BWR 强制", "off" to "关闭").forEach { (valStr, lbl) ->
                            FilterChip(
                                selected = handshakeSplit.equals(valStr, ignoreCase = true),
                                onClick = { handshakeSplit = valStr },
                                label = { Text(lbl) },
                            )
                        }
                    }

                    EditorField("MASQUE 秘密路径 (留空自动派生)", masquePath, { masquePath = it }, "/api/v1/s/...")
                    EditorField("TCP 轨道策略 (tcp_rail)", tcpRail, { tcpRail = it }, "auto / always / off")
                    EditorField("流量整形 (stealth)", stealth, { stealth = it }, "standard / off / high")
                    EditorField("加密套件 (cipher)", cipher, { cipher = it }, "auto / aes / chacha")
                    EditorField("并发车道数 (lanes)", lanes, { lanes = it.filter(Char::isDigit) }, "4")
                    EditorField("节点出口网卡覆盖 (可选)", interfacesText, { interfacesText = it }, "留空跟随全局多宿主")
                    EditorField("端口跳跃范围 (port_range)", portRange, { portRange = it }, "20000-20099")
                    EditorField("起始速率 Mbps (initial_mbps)", initialMbps, { initialMbps = it }, "40")
                    EditorField("最大速率 Mbps (max_mbps)", maxMbps, { maxMbps = it }, "500")
                    EditorField("目标底噪 Mbps (target_mbps)", targetMbps, { targetMbps = it }, "0")

                    SwitchLine("弹性车道伸缩 (elastic)", elastic) { elastic = it }
                    SwitchLine("跳过外层 CA 校验 (仍保留 Ed25519 双向认证)", tlsInsecure) { tlsInsecure = it }
                    SwitchLine("0-RTT 首包快速打开 (fast_open)", fastOpen) { fastOpen = it }
                    SwitchLine("禁用跨路径竞速 (no_racing)", noRacing) { noRacing = it }
                }
            }
        },
        confirmButton = {
            Button(
                onClick = {
                    val cleanedEntries = entries.mapNotNull { ent ->
                        val cleaned = ent.copy(
                            server = ent.server.trim(),
                            alternate = ent.alternate.trim(),
                            reality = ent.reality.trim(),
                            sni = ent.sni.trim(),
                            masquePath = ent.masquePath.trim(),
                            iface = ent.iface.trim(),
                        )
                        if (cleaned.server.isBlank() && cleaned.alternate.isBlank() && cleaned.reality.isBlank()) {
                            null
                        } else {
                            cleaned
                        }
                    }
                    val cleanedIfaces = interfacesText
                        .split(",")
                        .map { it.trim() }
                        .filter { it.isNotBlank() }
                        .distinct()
                    val cfg = NodeConfig(
                        server = server.trim(),
                        alternate = alternate.trim(),
                        reality = reality.trim(),
                        entries = cleanedEntries,
                        tcpRail = tcpRail.trim().ifBlank { "auto" },
                        sni = sni.trim().ifBlank { "www.cloudflare.com" },
                        masquePath = masquePath.trim(),
                        tlsInsecure = tlsInsecure,
                        noRacing = noRacing,
                        clientKey = clientKey.trim(),
                        serverPub = serverPub.trim(),
                        psk = psk.trim(),
                        portRange = portRange.trim(),
                        lanes = lanes.toIntOrNull()?.coerceIn(1, 16) ?: 4,
                        initialMbps = initialMbps.toDoubleOrNull() ?: 0.0,
                        maxMbps = maxMbps.toDoubleOrNull() ?: 0.0,
                        targetMbps = targetMbps.toDoubleOrNull() ?: 0.0,
                        cipher = cipher.trim().ifBlank { "auto" },
                        cover = cover.trim().ifBlank { if (isNew) "reality" else "quic" },
                        stealth = stealth.trim().ifBlank { "standard" },
                        handshakeSplit = handshakeSplit.trim().ifBlank { "auto" },
                        elastic = elastic,
                        fastOpen = fastOpen,
                        strictOpen = base.strictOpen,
                        rotate = base.rotate,
                        interfaces = cleanedIfaces,
                    )
                    onSave(oldName, name.trim(), cfg)
                },
                enabled = name.isNotBlank() && hasValidEndpoint,
            ) {
                Text("保存")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("取消") }
        },
    )
}

@Composable
private fun EditorField(
    label: String,
    value: String,
    onChange: (String) -> Unit,
    placeholder: String,
) {
    OutlinedTextField(
        value = value,
        onValueChange = onChange,
        label = { Text(label) },
        placeholder = if (placeholder.isNotBlank()) ({ Text(placeholder) }) else null,
        singleLine = true,
        modifier = Modifier.fillMaxWidth(),
    )
}

@Composable
private fun SwitchLine(label: String, checked: Boolean, onChange: (Boolean) -> Unit) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 2.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween,
    ) {
        Text(label, style = MaterialTheme.typography.bodyMedium, modifier = Modifier.weight(1f))
        Spacer(Modifier.height(4.dp))
        Switch(checked = checked, onCheckedChange = onChange)
    }
}
