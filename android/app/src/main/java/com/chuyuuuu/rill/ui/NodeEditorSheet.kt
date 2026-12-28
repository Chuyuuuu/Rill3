package com.chuyuuuu.rill.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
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
import androidx.compose.ui.unit.dp
import com.chuyuuuu.rill.data.NodeConfig

@Composable
fun NodeEditorDialog(
    oldName: String?,
    initialConfig: NodeConfig?,
    onDismiss: () -> Unit,
    onSave: (oldName: String?, newName: String, config: NodeConfig) -> Unit,
) {
    val base = initialConfig ?: NodeConfig()
    var name by remember { mutableStateOf(oldName.orEmpty()) }
    var server by remember { mutableStateOf(base.server) }
    var alternate by remember { mutableStateOf(base.alternate) }
    var reality by remember { mutableStateOf(base.reality) }
    var sni by remember { mutableStateOf(base.sni) }
    var clientKey by remember { mutableStateOf(base.clientKey) }
    var serverPub by remember { mutableStateOf(base.serverPub) }
    var psk by remember { mutableStateOf(base.psk) }

    var showAdv by remember { mutableStateOf(false) }
    var cover by remember { mutableStateOf(base.cover) }
    var tcpRail by remember { mutableStateOf(base.tcpRail) }
    var stealth by remember { mutableStateOf(base.stealth) }
    var cipher by remember { mutableStateOf(base.cipher) }
    var lanes by remember { mutableStateOf(base.lanes.toString()) }
    var portRange by remember { mutableStateOf(base.portRange) }
    var initialMbps by remember { mutableStateOf(if (base.initialMbps > 0) base.initialMbps.toString() else "") }
    var maxMbps by remember { mutableStateOf(if (base.maxMbps > 0) base.maxMbps.toString() else "") }
    var targetMbps by remember { mutableStateOf(if (base.targetMbps > 0) base.targetMbps.toString() else "") }
    var elastic by remember { mutableStateOf(base.elastic) }
    var fastOpen by remember { mutableStateOf(base.fastOpen) }
    var noFec by remember { mutableStateOf(base.noFec) }
    var noRacing by remember { mutableStateOf(base.noRacing) }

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
                EditorField("节点名称", name, { name = it }, "例如 hk / us")
                EditorField("主服务器地址 (IPv4/域名:端口)", server, { server = it }, "1.2.3.4:443")
                EditorField("备选双栈地址 (可选 IPv6)", alternate, { alternate = it }, "[2001:db8::1]:443")
                EditorField("REALITY TCP 地址 (可选)", reality, { reality = it }, "1.2.3.4:443")
                EditorField("TLS SNI 域名", sni, { sni = it }, "www.apple.com")
                EditorField("客户端私钥 (client_key)", clientKey, { clientKey = it }, "Base64URL 32B Ed25519")
                EditorField("服务端公钥 (server_pub)", serverPub, { serverPub = it }, "Base64URL 32B Ed25519")
                EditorField("PSK 混淆密钥 (可选)", psk, { psk = it }, "")

                TextButton(onClick = { showAdv = !showAdv }) {
                    Text(if (showAdv) "收起高级参数" else "展开高级传输参数")
                }

                if (showAdv) {
                    EditorField("传输协议 (cover)", cover, { cover = it }, "quic / mimic / webrtc / raw")
                    EditorField("REALITY TCP 策略 (tcp_rail)", tcpRail, { tcpRail = it }, "auto / always / off")
                    EditorField("流量整形 (stealth)", stealth, { stealth = it }, "standard / off / high")
                    EditorField("加密套件 (cipher)", cipher, { cipher = it }, "auto / aes / chacha")
                    EditorField("并发车道数 (lanes)", lanes, { lanes = it.filter(Char::isDigit) }, "4")
                    EditorField("端口跳跃范围 (port_range)", portRange, { portRange = it }, "20000-20099")
                    EditorField("起始速率 Mbps (initial_mbps)", initialMbps, { initialMbps = it }, "40")
                    EditorField("最大速率 Mbps (max_mbps)", maxMbps, { maxMbps = it }, "500")
                    EditorField("目标底噪 Mbps (target_mbps)", targetMbps, { targetMbps = it }, "0")

                    SwitchLine("弹性车道伸缩 (elastic)", elastic) { elastic = it }
                    SwitchLine("0-RTT 首包快速打开 (fast_open)", fastOpen) { fastOpen = it }
                    SwitchLine("禁用 RLNC FEC (no_fec)", noFec) { noFec = it }
                    SwitchLine("禁用双通道首包竞速 (no_racing)", noRacing) { noRacing = it }
                }
            }
        },
        confirmButton = {
            Button(
                onClick = {
                    val cfg = NodeConfig(
                        server = server.trim(),
                        alternate = alternate.trim(),
                        reality = reality.trim(),
                        tcpRail = tcpRail.trim().ifBlank { "auto" },
                        sni = sni.trim().ifBlank { "www.apple.com" },
                        noRacing = noRacing,
                        clientKey = clientKey.trim(),
                        serverPub = serverPub.trim(),
                        psk = psk.trim(),
                        portRange = portRange.trim(),
                        lanes = lanes.toIntOrNull()?.coerceIn(1, 16) ?: 4,
                        initialMbps = initialMbps.toDoubleOrNull() ?: 0.0,
                        maxMbps = maxMbps.toDoubleOrNull() ?: 0.0,
                        targetMbps = targetMbps.toDoubleOrNull() ?: 0.0,
                        noFec = noFec,
                        cipher = cipher.trim().ifBlank { "auto" },
                        cover = cover.trim().ifBlank { "mimic" },
                        stealth = stealth.trim().ifBlank { "standard" },
                        elastic = elastic,
                        fastOpen = fastOpen,
                    )
                    onSave(oldName, name.trim(), cfg)
                },
                enabled = name.isNotBlank() && (server.isNotBlank() || reality.isNotBlank()),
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
