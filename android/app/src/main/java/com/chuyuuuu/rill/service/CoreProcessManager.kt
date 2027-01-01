package com.chuyuuuu.rill.service

import android.content.Context
import android.net.ConnectivityManager
import android.net.LocalSocket
import android.net.LocalSocketAddress
import android.util.Base64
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
import java.net.Inet4Address
import java.security.KeyStore
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager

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

        val caBundle = withContext(Dispatchers.IO) { exportAndroidCaRootsBundle(appCtx.cacheDir) }
        val started = withContext(Dispatchers.IO) {
            val pb = ProcessBuilder(cmd)
                .directory(appCtx.filesDir)
                .redirectErrorStream(true)
            val env = pb.environment()
            // librillcore.so is compiled with CGO_ENABLED=0 GOOS=linux, so Go's crypto/x509
            // does not scan Android's CA stores automatically (especially Android 14+ Conscrypt
            // APEX /apex/com.android.conscrypt/cacerts). Pass both the Java TrustManager PEM
            // bundle and Android CA directories so real-cert MASQUE/HTTPS nodes verify cleanly.
            env["SSL_CERT_DIR"] = ANDROID_SSL_CERT_DIRS
            if (caBundle != null) {
                env["SSL_CERT_FILE"] = caBundle.absolutePath
            }
            pb.start()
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

    private const val ANDROID_SSL_CERT_DIRS =
        "/apex/com.android.conscrypt/cacerts:/system/etc/security/cacerts:/data/misc/keychain/certs-added"

    /**
     * Exports all system & user trusted root CA certificates from Android's platform
     * TrustManager into a PEM bundle readable by the pure-Go librillcore.so subprocess.
     */
    private fun exportAndroidCaRootsBundle(cacheDir: File): File? = runCatching {
        val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
        tmf.init(null as KeyStore?)
        val issuers = tmf.trustManagers
            .filterIsInstance<X509TrustManager>()
            .flatMap { it.acceptedIssuers.toList() }
        if (issuers.isEmpty()) return null

        val sb = StringBuilder(issuers.size * 1400)
        val seen = HashSet<String>(issuers.size)
        for (cert in issuers) {
            val b64 = Base64.encodeToString(cert.encoded, Base64.NO_WRAP)
            if (!seen.add(b64)) continue
            sb.append("-----BEGIN CERTIFICATE-----\n")
            var idx = 0
            while (idx < b64.length) {
                val end = minOf(idx + 64, b64.length)
                sb.append(b64, idx, end).append('\n')
                idx = end
            }
            sb.append("-----END CERTIFICATE-----\n")
        }
        if (seen.isEmpty()) return null

        val dst = File(cacheDir, "rill-ca-roots.pem")
        val tmp = File(cacheDir, "rill-ca-roots.pem.tmp")
        tmp.writeText(sb.toString(), Charsets.US_ASCII)
        if (!tmp.renameTo(dst)) {
            dst.writeText(sb.toString(), Charsets.US_ASCII)
            tmp.delete()
        }
        dst
    }.onFailure { e ->
        Log.w(TAG, "exportAndroidCaRootsBundle failed, falling back to SSL_CERT_DIR: ${e.message}")
    }.getOrNull()

    fun resolveSystemDnsServers(context: Context): String {
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
        val v4 = mutableListOf<String>()
        val v6 = mutableListOf<String>()
        if (cm != null) {
            val active = cm.activeNetwork
            val props = active?.let { cm.getLinkProperties(it) }
            props?.dnsServers?.forEach { addr ->
                val raw = addr.hostAddress ?: return@forEach
                val host = raw.substringBefore('%')
                if (host.isBlank() ||
                    host.startsWith("172.19.0.") ||
                    host.startsWith("fdfe:dcba:") ||
                    host.startsWith("fe80:", ignoreCase = true) ||
                    addr.isLinkLocalAddress ||
                    addr.isLoopbackAddress
                ) {
                    return@forEach
                }
                if (addr is Inet4Address) {
                    v4.add(host)
                } else {
                    v6.add(host)
                }
            }
        }
        val list = mutableListOf<String>().apply {
            addAll(v4)
            addAll(v6)
        }
        if (list.isEmpty()) {
            list.addAll(listOf("223.5.5.5", "119.29.29.29"))
        }
        return list.distinct().joinToString(",")
    }
}
