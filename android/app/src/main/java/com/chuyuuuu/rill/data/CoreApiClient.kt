package com.chuyuuuu.rill.data

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL
import java.net.URLEncoder

class CoreApiClient(
    private val baseUrl: String,
    private val token: String,
) {
    suspend fun ping(): Boolean = withContext(Dispatchers.IO) {
        runCatching {
            val res = request("GET", "/api/ping", null, timeoutMs = 2000)
            res.optBoolean("ok", false)
        }.getOrDefault(false)
    }

    suspend fun status(includeLogs: Boolean = true): CoreStatus = withContext(Dispatchers.IO) {
        val q = if (includeLogs) "1" else "0"
        val res = request("GET", "/api/status?logs=$q", null, timeoutMs = 4000)
        CoreStatus.fromJson(res)
    }

    suspend fun checkUpdate(currentVersion: String): UpdateInfo = withContext(Dispatchers.IO) {
        val q = URLEncoder.encode(currentVersion, "UTF-8")
        val res = request("GET", "/api/check-update?current=$q", null, timeoutMs = 15000)
        UpdateInfo.fromJson(res)
    }

    suspend fun connect(
        nodeName: String,
        config: NodeConfig,
        settings: AppSettings,
        directDns: String,
        interfaces: List<String> = emptyList(),
    ): CoreStatus = withContext(Dispatchers.IO) {
        val body = JSONObject().apply {
            put("node_name", nodeName)
            put("config", config.toJson())
            put("listen", settings.listenAddress())
            put("allow_lan", settings.allowLan)
            put("route_mode", settings.routeMode.wireValue)
            put("remote_dns", settings.remoteDns)
            put("direct_dns", directDns)
            put("tcp_fallback", settings.enableTcpFallback)
            if (interfaces.isNotEmpty()) {
                put("interfaces", JSONArray(interfaces))
            }
        }
        val res = request("POST", "/api/connect", body, timeoutMs = 18000)
        CoreStatus.fromJson(res)
    }

    suspend fun disconnect() = withContext(Dispatchers.IO) {
        request("POST", "/api/disconnect", JSONObject(), timeoutMs = 5000)
    }

    suspend fun detachTun() = withContext(Dispatchers.IO) {
        request("POST", "/api/tun/detach", JSONObject(), timeoutMs = 4000)
    }

    suspend fun notifyNetworkChanged(bootstrapDns: String) = withContext(Dispatchers.IO) {
        val body = JSONObject().put("bootstrap_dns", bootstrapDns)
        request("POST", "/api/network-changed", body, timeoutMs = 4000)
    }

    suspend fun updateMultihome(interfaces: List<String>, bootstrapDns: String = "") = withContext(Dispatchers.IO) {
        val body = JSONObject().apply {
            put("interfaces", JSONArray(interfaces))
            if (bootstrapDns.isNotBlank()) put("bootstrap_dns", bootstrapDns)
        }
        request("POST", "/api/multihome", body, timeoutMs = 4000)
    }

    suspend fun clearLogs() = withContext(Dispatchers.IO) {
        request("POST", "/api/logs/clear", JSONObject(), timeoutMs = 3000)
    }

    suspend fun importPayload(
        payload: String,
        customName: String = "",
        salt: String = "",
    ): NodeBundle = withContext(Dispatchers.IO) {
        val body = JSONObject().apply {
            put("payload", payload)
            put("custom_name", customName)
            put("salt", salt)
        }
        val res = request("POST", "/api/import", body, timeoutMs = 20000)
        NodeBundle.fromJson(res)
    }

    suspend fun exportNode(name: String, config: NodeConfig): Pair<String, String> =
        withContext(Dispatchers.IO) {
            val body = JSONObject().apply {
                put("name", name)
                put("config", config.toJson())
            }
            val res = request("POST", "/api/export", body, timeoutMs = 5000)
            res.optString("uri", "") to res.optString("json", "")
        }

    suspend fun probeNode(name: String, config: NodeConfig): ProbeResult =
        withContext(Dispatchers.IO) {
            val body = JSONObject().apply {
                put("name", name)
                put("config", config.toJson())
            }
            val res = request("POST", "/api/probe", body, timeoutMs = 16000)
            ProbeResult.fromJson(res)
        }

    suspend fun probeAll(nodes: Map<String, NodeConfig>): Map<String, ProbeResult> =
        withContext(Dispatchers.IO) {
            val nodesObj = JSONObject()
            nodes.forEach { (k, v) -> nodesObj.put(k, v.toJson()) }
            val body = JSONObject().put("nodes", nodesObj)
            val res = request("POST", "/api/probe-all", body, timeoutMs = 30000)
            val out = linkedMapOf<String, ProbeResult>()
            val rObj = res.optJSONObject("results")
            if (rObj != null) {
                val keys = rObj.keys()
                while (keys.hasNext()) {
                    val k = keys.next()
                    rObj.optJSONObject(k)?.let { out[k] = ProbeResult.fromJson(it) }
                }
            }
            out
        }

    private fun request(method: String, path: String, body: JSONObject?, timeoutMs: Int): JSONObject {
        val conn = (URL("$baseUrl$path").openConnection() as HttpURLConnection).apply {
            requestMethod = method
            connectTimeout = timeoutMs
            readTimeout = timeoutMs
            setRequestProperty("X-Rill-Token", token)
            if (body != null) {
                doOutput = true
                setRequestProperty("Content-Type", "application/json; charset=utf-8")
            }
        }
        try {
            if (body != null) {
                conn.outputStream.use { os ->
                    os.write(body.toString().toByteArray(Charsets.UTF_8))
                }
            }
            val code = conn.responseCode
            val stream = if (code in 200..299) conn.inputStream else conn.errorStream
            val text = stream?.bufferedReader(Charsets.UTF_8)?.use { it.readText() }.orEmpty()
            val json = runCatching { JSONObject(text) }.getOrElse { JSONObject() }
            if (code !in 200..299) {
                val msg = json.optString("error").ifBlank { "核心请求失败 (HTTP $code)" }
                throw IOException(msg)
            }
            return json
        } finally {
            conn.disconnect()
        }
    }
}
