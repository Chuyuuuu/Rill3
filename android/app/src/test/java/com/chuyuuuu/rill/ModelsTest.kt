package com.chuyuuuu.rill

import com.chuyuuuu.rill.data.AppSettings
import com.chuyuuuu.rill.data.CoreStatus
import com.chuyuuuu.rill.data.EntryEndpointConfig
import com.chuyuuuu.rill.data.NodeBundle
import com.chuyuuuu.rill.data.NodeConfig
import com.chuyuuuu.rill.data.ProbeResult
import com.chuyuuuu.rill.data.RouteMode
import com.chuyuuuu.rill.data.SplitTunnelMode
import com.chuyuuuu.rill.data.SubscriptionItem
import com.chuyuuuu.rill.data.ThemeMode
import com.chuyuuuu.rill.data.UpdateInfo
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ModelsTest {

    @Test
    fun nodeBundleJsonRoundTrip() {
        val cfg = NodeConfig(
            server = "203.0.113.10:443",
            alternate = "[2001:db8::10]:443",
            reality = "203.0.113.10:443",
            entries = listOf(
                EntryEndpointConfig(server = "edge1.example.com:443", reality = "edge1.example.com:443", sni = "edge1.example.com"),
                EntryEndpointConfig(server = "edge2.example.com:443", sni = "edge2.example.com"),
            ),
            tcpRail = "always",
            sni = "www.cloudflare.com",
            masquePath = "/api/v1/edge",
            caFile = "/etc/ssl/custom-ca.pem",
            tlsInsecure = true,
            clientKey = "deadbeef",
            serverPub = "cafebabe",
            psk = "0123456789abcdef",
            portRange = "20000-20099",
            lanes = 6,
            initialMbps = 100.0,
            maxMbps = 500.0,
            cover = "masque",
            stealth = "strict",
            handshakeSplit = "bwr",
            elastic = true,
            fastOpen = true,
            rotate = "5m",
            interfaces = listOf("wifi", "cellular"),
        )
        val bundle = NodeBundle(
            active = "hk-1",
            nodes = mapOf("hk-1" to cfg, "us-1" to NodeConfig(server = "198.51.100.2:443")),
        )

        val json = JSONObject(bundle.toJson().toString())
        json.getJSONObject("nodes").getJSONObject("hk-1").put("fec_min", 0.08).put("no_fec", true)
        val parsed = NodeBundle.fromJson(json)
        assertEquals("hk-1", parsed.active)
        assertEquals(listOf("hk-1", "us-1"), parsed.sortedNames())
        val hk = parsed.nodes["hk-1"]!!
        assertFalse(hk.toJson().has("fec_min"))
        assertFalse(hk.toJson().has("no_fec"))
        assertEquals(cfg.server, hk.server)
        assertEquals(cfg.alternate, hk.alternate)
        assertEquals(cfg.reality, hk.reality)
        assertEquals("always", hk.tcpRail)
        assertEquals("masque", hk.cover)
        assertEquals("strict", hk.stealth)
        assertEquals("bwr", hk.handshakeSplit)
        assertEquals("/api/v1/edge", hk.masquePath)
        assertEquals("/etc/ssl/custom-ca.pem", hk.caFile)
        assertTrue(hk.tlsInsecure)
        assertEquals(2, hk.entries.size)
        assertEquals("edge2.example.com:443", hk.entries[1].server)
        assertEquals(listOf("wifi", "cellular"), hk.interfaces)
        assertEquals(6, hk.lanes)
        assertTrue(hk.elastic)
        assertTrue(hk.fastOpen)
        assertEquals("5m", hk.rotate)

        val entriesOnly = NodeConfig(
            entries = listOf(EntryEndpointConfig(reality = "edge-tcp.example.com:443")),
        )
        assertEquals("edge-tcp.example.com:443", entriesOnly.displayEndpoint())
    }

    @Test
    fun appSettingsJsonRoundTripAndListenAddress() {
        val settings = AppSettings(
            routeMode = RouteMode.DIRECT_LAN,
            remoteDns = "8.8.8.8:53",
            enableIpv6 = false,
            enableMultihome = true,
            mtu = 1360,
            localProxyEnabled = true,
            localProxyPort = 19090,
            allowLan = true,
            splitMode = SplitTunnelMode.BYPASS,
            splitPackages = setOf("com.example.bank", "com.example.chat"),
            themeMode = ThemeMode.DARK,
            dynamicColor = false,
            autoConnectOnBoot = true,
            ignoredUpdateTag = "v1.2.0-alpha",
        )

        assertEquals("0.0.0.0:19090", settings.listenAddress())
        assertEquals("off", settings.copy(localProxyEnabled = false).listenAddress())
        assertEquals("127.0.0.1:19090", settings.copy(allowLan = false).listenAddress())

        val parsed = AppSettings.fromJson(JSONObject(settings.toJson().toString()))
        assertEquals(settings, parsed)
    }

    @Test
    fun subscriptionAndCoreStatusParse() {
        val sub = SubscriptionItem(
            id = "sub-1",
            name = "主力节点",
            url = "https://sub.example.com/rill#fp=abcd",
            salt = "s3cr3t",
            nodeNames = listOf("hk-1", "jp-1"),
            lastUpdatedMs = 1735200000000L,
        )
        val parsedSub = SubscriptionItem.fromJson(JSONObject(sub.toJson().toString()))
        assertEquals(sub, parsedSub)

        val statusJson = JSONObject(
            """
            {
              "connected": true,
              "tun_active": true,
              "active_node": "hk-1",
              "local_listen": "127.0.0.1:18780",
              "route_mode": "rule",
              "down_mbps": 124.5,
              "up_mbps": 38.2,
              "down_bps": 15562500,
              "up_bps": 4775000,
              "total_rx_bytes": 9000000,
              "total_tx_bytes": 2000000,
              "uptime_sec": 3661,
              "telemetry": {
                "active_lanes": 4,
                "v4_lanes": 2,
                "v6_lanes": 1,
                "tcp_lanes": 1,
                "active_streams": 12,
                "avg_rtt_ms": 34.5,
                "min_rtt_ms": 28.0,
                "loss_pct": 0.4,
                "fec_pct": 0.0,
                "wire_tx_bytes": 1048576,
                "wire_rx_bytes": 8388608,
                "cover": "quic"
              },
              "logs": [
                {"time": "12:00:00", "msg": "TUN stack started"}
              ]
            }
            """.trimIndent(),
        )
        val st = CoreStatus.fromJson(statusJson)
        assertTrue(st.connected)
        assertTrue(st.tunActive)
        assertEquals("hk-1", st.activeNode)
        assertEquals(15562500L, st.downBps)
        assertEquals(4775000L, st.upBps)
        assertEquals(9000000L, st.totalRxBytes)
        assertEquals(2000000L, st.totalTxBytes)
        assertEquals(4, st.activeLanes)
        assertEquals("quic", st.cover)
        assertEquals(1, st.logs.size)
        assertEquals("TUN stack started", st.logs[0].msg)

        val probe = ProbeResult.fromJson(
            JSONObject("""{"name":"hk-1","ok":true,"latency_ms":42,"egress_ip":"203.0.113.99"}"""),
        )
        assertTrue(probe.ok)
        assertEquals(42L, probe.latencyMs)
        assertEquals("203.0.113.99", probe.egressIp)
        assertFalse(probe.error.isNotEmpty())

        val upd = UpdateInfo.fromJson(
            JSONObject(
                """
                {
                  "current_version": "v1.1.0-alpha",
                  "latest_version": "v1.2.0-alpha",
                  "has_update": true,
                  "name": "Rill/3 v1.2.0-alpha",
                  "notes": "Faster QUIC",
                  "release_url": "https://github.com/Chuyuuuu/Rill3/releases/tag/v1.2.0-alpha",
                  "download_url": "https://github.com/Chuyuuuu/Rill3/releases/download/v1.2.0-alpha/Rill-Android-universal.apk",
                  "asset_name": "Rill-Android-universal.apk",
                  "asset_size": 16324935,
                  "prerelease": true
                }
                """.trimIndent(),
            ),
        )
        assertTrue(upd.hasUpdate)
        assertEquals("v1.2.0-alpha", upd.latestVersion)
        assertEquals("Rill-Android-universal.apk", upd.assetName)
        assertEquals(16324935L, upd.assetSize)
    }
}
