package com.chuyuuuu.rill

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.provider.DocumentsContract
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.runtime.mutableStateOf
import androidx.core.content.ContextCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import com.chuyuuuu.rill.service.RillVpnService
import com.chuyuuuu.rill.ui.RillApp
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanOptions
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch

class MainActivity : ComponentActivity() {

    private val pendingImport = mutableStateOf<String?>(null)

    private val repo get() = (application as RillApplication).repository

    private val vpnPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == RESULT_OK) {
            RillVpnService.start(this, repo.bundle.value.active)
        } else {
            repo.postMessage("未授予 VPN 权限，无法启动隧道")
        }
    }

    private val notifPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { /* optional notification permission on Android 13+ */ }

    private val qrScanLauncher = registerForActivityResult(ScanContract()) { result ->
        val contents = result.contents?.trim()
        if (!contents.isNullOrBlank()) {
            pendingImport.value = contents
        }
    }

    private val jsonImportLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        val uri: Uri? = if (result.resultCode == RESULT_OK) result.data?.data else null
        if (uri != null) {
            importFromUri(uri)
        }
    }

    private val jsonExportLauncher = registerForActivityResult(
        ActivityResultContracts.CreateDocument("application/json")
    ) { uri: Uri? ->
        if (uri != null) {
            lifecycleScope.launch(Dispatchers.IO) {
                runCatching {
                    contentResolver.openOutputStream(uri)?.use { out ->
                        out.write(repo.exportAllNodesJson().toByteArray(Charsets.UTF_8))
                    }
                }.onSuccess {
                    repo.postMessage("已导出全部节点 JSON")
                }.onFailure {
                    repo.postMessage("导出失败：${it.message}")
                }
            }
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        requestNotificationPermissionIfNeeded()
        if (savedInstanceState == null) {
            handleIncomingIntent(intent)
        }

        // Poll core status while UI is in foreground for smooth 1s speed/RTT/log refresh.
        lifecycleScope.launch {
            repeatOnLifecycle(Lifecycle.State.STARTED) {
                while (isActive) {
                    if (RillVpnService.isRunning || repo.status.value.connected) {
                        repo.refreshStatusNow(includeLogs = true)
                    }
                    delay(1000)
                }
            }
        }

        setContent {
            RillApp(
                repository = repo,
                pendingImportPayload = pendingImport.value,
                onConsumePendingImport = { pendingImport.value = null },
                onToggleVpn = { toggleVpn() },
                onLaunchQrScanner = { launchQrScanner() },
                onLaunchJsonImportPicker = { launchJsonImportPicker() },
                onLaunchJsonExportPicker = {
                    jsonExportLauncher.launch("rill3-nodes.json")
                },
                onOpenExternalUrl = { url -> openExternalUrl(url) },
            )
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handleIncomingIntent(intent)
    }

    private fun handleIncomingIntent(intent: Intent?) {
        if (intent == null) return
        val dataStr = intent.dataString
        if (!dataStr.isNullOrBlank() && (dataStr.startsWith("rill://", true) || dataStr.startsWith("rill2://", true))) {
            pendingImport.value = dataStr
            return
        }
        when (intent.action) {
            Intent.ACTION_VIEW -> {
                val uri = intent.data
                if (uri != null && (uri.scheme == "content" || uri.scheme == "file")) {
                    importFromUri(uri)
                }
            }
            Intent.ACTION_SEND -> {
                val streamUri: Uri? = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    intent.getParcelableExtra(Intent.EXTRA_STREAM, Uri::class.java)
                } else {
                    @Suppress("DEPRECATION")
                    intent.getParcelableExtra(Intent.EXTRA_STREAM)
                }
                if (streamUri != null) {
                    importFromUri(streamUri)
                } else {
                    val sharedText = intent.getStringExtra(Intent.EXTRA_TEXT)?.trim()
                    if (!sharedText.isNullOrBlank()) {
                        pendingImport.value = sharedText
                    }
                }
            }
        }
        if (intent.getBooleanExtra(EXTRA_AUTO_CONNECT, false) && !RillVpnService.isRunning) {
            toggleVpn()
        }
    }

    private fun launchJsonImportPicker() {
        val intent = Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE)
            type = "*/*"
            // Open real filesystem ExternalStorageProvider (/sdcard/Download) instead of the
            // MediaStore-backed "Downloads" view so newly-saved files (e.g. from QQ) appear
            // immediately without waiting for MediaScanner indexing.
            putExtra(
                DocumentsContract.EXTRA_INITIAL_URI,
                DocumentsContract.buildDocumentUri(
                    "com.android.externalstorage.documents",
                    "primary:Download",
                ),
            )
            putExtra("android.provider.extra.SHOW_ADVANCED", true)
        }
        jsonImportLauncher.launch(intent)
    }

    private fun importFromUri(uri: Uri) {
        lifecycleScope.launch(Dispatchers.IO) {
            runCatching {
                contentResolver.openInputStream(uri)?.bufferedReader(Charsets.UTF_8)?.use { it.readText() }
            }.onSuccess { text ->
                if (!text.isNullOrBlank()) {
                    repo.importPayload(text)
                } else {
                    repo.postMessage("所选文件内容为空")
                }
            }.onFailure {
                repo.postMessage("读取文件失败：${it.message}")
            }
        }
    }

    private fun toggleVpn() {
        if (RillVpnService.isRunning) {
            RillVpnService.stop(this)
            return
        }
        if (repo.bundle.value.nodes.isEmpty()) {
            repo.postMessage("请先导入或新建一个节点")
            return
        }
        val prepare = VpnService.prepare(this)
        if (prepare != null) {
            vpnPermissionLauncher.launch(prepare)
        } else {
            RillVpnService.start(this, repo.bundle.value.active)
        }
    }

    private fun launchQrScanner() {
        val opts = ScanOptions().apply {
            setDesiredBarcodeFormats(ScanOptions.QR_CODE)
            setPrompt("扫描 Rill 节点或订阅二维码")
            setBeepEnabled(false)
            setOrientationLocked(false)
        }
        qrScanLauncher.launch(opts)
    }

    private fun openExternalUrl(url: String) {
        runCatching {
            val intent = Intent(Intent.ACTION_VIEW, Uri.parse(url)).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            startActivity(intent)
        }.onFailure {
            repo.postMessage("无法打开下载链接：${it.message}")
        }
    }

    private fun requestNotificationPermissionIfNeeded() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val granted = ContextCompat.checkSelfPermission(
                this,
                Manifest.permission.POST_NOTIFICATIONS,
            ) == PackageManager.PERMISSION_GRANTED
            if (!granted) {
                notifPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            }
        }
    }

    companion object {
        const val EXTRA_AUTO_CONNECT = "auto_connect"
    }
}
