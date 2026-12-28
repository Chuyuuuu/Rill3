package com.chuyuuuu.rill.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.width
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.FolderOpen
import androidx.compose.material.icons.rounded.QrCodeScanner
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Checkbox
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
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

@Composable
fun ImportDialog(
    initialPayload: String = "",
    onDismiss: () -> Unit,
    onScanQr: () -> Unit,
    onPickJsonFile: () -> Unit,
    onImport: (payload: String, customName: String, salt: String, saveAsSub: Boolean) -> Unit,
) {
    var payload by remember(initialPayload) { mutableStateOf(initialPayload) }
    var customName by remember { mutableStateOf("") }
    var salt by remember { mutableStateOf("") }
    var saveAsSub by remember { mutableStateOf(true) }

    val trimmed = payload.trim()
    val isHttp = trimmed.startsWith("http://", true) || trimmed.startsWith("https://", true)
    val isEncrypted = trimmed.startsWith("RILLSUB1:", true) || isHttp

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("导入节点 / 订阅") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    OutlinedButton(onClick = onScanQr, modifier = Modifier.weight(1f)) {
                        Icon(Icons.Rounded.QrCodeScanner, null)
                        Spacer(Modifier.width(6.dp))
                        Text("扫码")
                    }
                    OutlinedButton(onClick = onPickJsonFile, modifier = Modifier.weight(1f)) {
                        Icon(Icons.Rounded.FolderOpen, null)
                        Spacer(Modifier.width(6.dp))
                        Text("选文件")
                    }
                }

                OutlinedTextField(
                    value = payload,
                    onValueChange = { payload = it },
                    label = { Text("rill:// 链接、订阅 URL、RILLSUB1 或 JSON") },
                    minLines = 3,
                    maxLines = 6,
                    modifier = Modifier.fillMaxWidth(),
                )

                OutlinedTextField(
                    value = customName,
                    onValueChange = { customName = it },
                    label = { Text("名称备注（可选）") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )

                if (isEncrypted) {
                    OutlinedTextField(
                        value = salt,
                        onValueChange = { salt = it },
                        label = { Text("专属 Salt / 解密密钥（可选）") },
                        placeholder = { Text("若 RILLSUB1 加密订阅未带 #salt= 请填此项") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                }

                if (isHttp) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Checkbox(checked = saveAsSub, onCheckedChange = { saveAsSub = it })
                        Text(
                            text = "保存到「订阅」标签方便日后一键刷新",
                            style = MaterialTheme.typography.bodySmall,
                        )
                    }
                }
            }
        },
        confirmButton = {
            Button(
                onClick = { onImport(trimmed, customName.trim(), salt.trim(), saveAsSub && isHttp) },
                enabled = trimmed.isNotBlank(),
            ) {
                Text("导入")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("取消") }
        },
    )
}
