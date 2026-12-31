package com.chuyuuuu.rill.service

import android.content.Context
import android.net.ConnectivityManager
import android.net.LocalSocket
import android.net.LocalSocketAddress
import android.util.Log
import com.chuyuuuu.rill.data.CoreApiClient
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.File
import java.io.FileDescriptor
import java.io.IOException

/**
 * Manages the pure-Go Rill/4 native core binary (librillcore.so) extracted by Android
 * into nativeLibraryDir. Communicates over authenticated loopback HTTP + Unix SCM_RIGHTS
 * LocalSocket for zero-copy TUN FileDescriptor handoff.
 */
object CoreProcessManager {
    private const val TAG = "RillCoreProc"
    private val mutex = Mutex()

    @Volatile
    private var process: Process? = null

    @Volatile
    private var apiClient: CoreApiClient? = null

    @Volatile
    private var tunSocketPath: String = ""

    @Volatile
    private var bindSocketAbstractName: String = ""

    fun bindSocketName(): String {
        if (bindSocketAbstractName.isBlank()) {
            bindSocketAbstractName = "rill-bind-${android.os.Process.myPid()}"
        }
        return bindSocketAbstractName
    }

    suspend fun ensureStarted(context: Context): CoreApiClient = mutex.withLock {
        val existing = apiClient
        val proc = process
        if (existing != null && proc != null && proc.isAlive && existing.ping()) {
            return existing
        }

        stopLocked()

        val appCtx = context.applicationContext
        val bin = File(appCtx.applicationInfo.nativeLibraryDir, "librillcore.so")
        if (!bin.exists()) {
            throw IOException(
                "未找到 librillcore.so (${bin.absolutePath})。请先运行 ./android/scripts/build-core.sh 编译 Go 内核。"
            )
        }

        val readyFile = File(appCtx.cacheDir, "rill-core-ready.json")
        val tunSock = File(appCtx.cacheDir, "rill-tun.sock")
        readyFile.delete()
        tunSock.delete()

        val bootstrapDns = resolveSystemDnsServers(appCtx)
        val bindSockArg = "@" + bindSocketName()
        val cmd = listOf(
            bin.absolutePath,
            "-ctrl", "127.0.0.1:0",
            "-tun-sock", tunSock.absolutePath,
            "-bind-sock", bindSockArg,
            "-ready-file", readyFile.absolutePath,
            "-bootstrap-dns", bootstrapDns,
        )

        val started = withContext(Dispatchers.IO) {
            ProcessBuilder(cmd)
                .directory(appCtx.filesDir)
                .redirectErrorStream(true)
                .start()
        }
        process = started
        tunSocketPath = tunSock.absolutePath

        // Drain stdout/stderr asynchronously to prevent pipe blocking.
        Thread({
            runCatching {
                started.inputStream.bufferedReader().forEachLine { line ->
                    Log.d(TAG, line)
                }
            }
        }, "rill-core-log-drain").apply { isDaemon = true }.start()

        // Wait up to 6 seconds for ready-file containing dynamic loopback port + token.
        var readyJson: JSONObject? = null
        repeat(60) {
            if (!started.isAlive) {
                throw IOException("Rill 核心进程异常退出 (exit=${started.exitValue()})")
            }
            if (readyFile.exists() && readyFile.length() > 8) {
                readyJson = runCatching { JSONObject(readyFile.readText(Charsets.UTF_8)) }.getOrNull()
                if (readyJson != null) return@repeat
            }
            delay(100)
        }

        val info = readyJson ?: run {
            stopLocked()
            throw IOException("等待 Rill 核心启动超时")
        }

        val addr = info.optString("addr")
        val token = info.optString("token")
        if (addr.isBlank() || token.isBlank()) {
            stopLocked()
            throw IOException("Rill 核心就绪信息无效")
        }

        val client = CoreApiClient("http://$addr", token)
        apiClient = client
        return client
    }

    suspend fun attachTunFd(fd: FileDescriptor, mtu: Int): Boolean = withContext(Dispatchers.IO) {
        val path = tunSocketPath
        if (path.isBlank()) return@withContext false
        LocalSocket().use { sock ->
            sock.connect(LocalSocketAddress(path, LocalSocketAddress.Namespace.FILESYSTEM))
            sock.setFileDescriptorsForSend(arrayOf(fd))
            val clampedMtu = mtu.coerceIn(1280, 9000)
            val header = byteArrayOf(
                0x01,
                ((clampedMtu shr 8) and 0xFF).toByte(),
                (clampedMtu and 0xFF).toByte(),
            )
            sock.outputStream.write(header)
            sock.outputStream.flush()
            val ack = sock.inputStream.read()
            ack == 1
        }
    }

    suspend fun stop() = mutex.withLock {
        stopLocked()
    }

    private fun stopLocked() {
        apiClient = null
        val p = process
        process = null
        if (p != null) {
            runCatching { p.destroy() }
        }
    }

    fun resolveSystemDnsServers(context: Context): String {
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
        val list = mutableListOf<String>()
        if (cm != null) {
            val active = cm.activeNetwork
            val props = active?.let { cm.getLinkProperties(it) }
            props?.dnsServers?.forEach { addr ->
                val host = addr.hostAddress
                if (!host.isNullOrBlank() && !host.startsWith("172.19.0.") && !host.startsWith("fdfe:dcba:")) {
                    list.add(host)
                }
            }
        }
        if (list.isEmpty()) {
            list.addAll(listOf("223.5.5.5", "119.29.29.29"))
        }
        return list.distinct().joinToString(",")
    }
}
