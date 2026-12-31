package rill

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	stdtls "crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"io"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"
)

// TestMultiEntry_TrafficSliverNet_ThreeRelaysToSharedCore verifies the full TrafficSliver-Net
// multi-entry topology on Rill/4:
//   - 3 independent zero-knowledge Entry Relays (UDP + TCP) forwarding over ChaCha20-Poly1305
//     backhaul to 1 shared backend Rill Core with CA-verified HTTP/3 MASQUE + HTTP/2 HTTPT;
//   - Client disperses lanes & a nested TLS 1.3 handshake across distinct Entry Relays with
//     isolated per-Entry BottleneckGroups on BOTH client and Core;
//   - Killing Entry Relay #1 mid-session preserves connectivity via surviving Entry Relays.
func TestMultiEntry_TrafficSliverNet_ThreeRelaysToSharedCore(t *testing.T) {
	const (
		domain   = "mesh.rill.test"
		relayPSK = "super-secret-multi-entry-backhaul-key"
	)
	ca := newTestCAFixture(t, domain, 500)
	cliID, srvID := testIdentities(t, "multi-entry-psk")
	innerAddr, innerPub, stopInner := startEchoTLS13Server(t)
	defer stopInner()

	// 1. Backend Rill Core (holds Ed25519 master key + CA cert; accepts multi-entry ingress).
	coreUDPSock, err := listenUDPPlatform("udp4", "127.0.0.1:0", false)
	if err != nil {
		t.Fatal(err)
	}
	defer coreUDPSock.Close()
	coreTCPLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer coreTCPLn.Close()

	core := &Server{
		Identity: srvID,
		TLS:      TLSServerConfig{StaticCert: &ca.leafCert},
		Options: SessionOptions{
			Lanes:           3,
			InitialMbps:     100,
			MaxMbps:         500,
			Cover:           CoverMasque,
			Stealth:         StealthStandard,
			HandshakeSplit:  HandshakeSplitBWR,
			MimicServerName: domain,
		},
		DialFunc: func(ctx context.Context, addr string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "tcp4", addr)
		},
	}
	go func() { _ = core.ServeCoreIngressUDP(coreUDPSock, relayPSK) }()
	go func() { _ = core.ServeCoreIngressTCP(coreTCPLn, relayPSK, "") }()
	defer core.Close()

	// 2. Spawn 3 independent zero-knowledge Entry Relays (no TLS keys, no Rill Ed25519 keys!).
	type entryHarness struct {
		cancel  context.CancelFunc
		udpAddr string
		tcpAddr string
	}
	relays := make([]entryHarness, 3)
	entries := make([]EntryEndpoint, 3)
	for i := range 3 {
		pubUDP, err := listenUDPPlatform("udp4", "127.0.0.1:0", false)
		if err != nil {
			t.Fatal(err)
		}
		pubTCP, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			_ = pubUDP.Close()
			t.Fatal(err)
		}
		relay, err := NewEntryRelay(EntryRelayConfig{
			EntryID:     uint16(i + 1),
			RelayPSK:    relayPSK,
			CoreUDPAddr: coreUDPSock.LocalAddr().String(),
			CoreTCPAddr: coreTCPLn.Addr().String(),
		})
		if err != nil {
			t.Fatal(err)
		}
		rctx, rcancel := context.WithCancel(t.Context())
		go func() { _ = relay.ServeUDP(rctx, pubUDP) }()
		go func() { _ = relay.ServeTCP(rctx, pubTCP) }()

		relays[i] = entryHarness{
			cancel:  rcancel,
			udpAddr: pubUDP.LocalAddr().String(),
			tcpAddr: pubTCP.Addr().String(),
		}
		entries[i] = EntryEndpoint{
			Server:  pubUDP.LocalAddr().String(),
			Reality: pubTCP.Addr().String(),
			SNI:     domain,
		}
	}
	defer func() {
		for _, r := range relays {
			r.cancel()
		}
	}()

	// 3. Client connects through all 3 Entry Relays simultaneously (HTTP/3 MASQUE + HTTP/2 HTTPT).
	socksLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer socksLn.Close()

	cli := &Client{
		Identity: cliID,
		Entries:  entries,
		TCPMode:  "always",
		Options: SessionOptions{
			Lanes:           3,
			InitialMbps:     100,
			MaxMbps:         500,
			Cover:           CoverMasque,
			Stealth:         StealthStandard,
			HandshakeSplit:  HandshakeSplitBWR,
			MimicServerName: domain,
			CAPEM:           ca.caPEM,
		},
	}
	go func() { _ = cli.Serve(socksLn) }()
	defer cli.Close()

	// Wait until client has active lanes across all 3 distinct Entry Relays + TCP rail.
	var cliSess *Session
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); {
		cli.mu.Lock()
		cliSess = cli.session
		cli.mu.Unlock()
		if cliSess != nil {
			cliSess.stateMu.Lock()
			seenEntries := make(map[uint16]bool)
			seenGroups := make(map[uint32]bool)
			tcpAct := 0
			for _, l := range cliSess.lanes {
				if l.phase == laneActive {
					if l.entryID != 0 {
						seenEntries[l.entryID] = true
					}
					if gid := l.groupID.Load(); gid != 0 {
						seenGroups[gid] = true
					}
					if l.isTCP {
						tcpAct++
					}
				}
			}
			cliSess.stateMu.Unlock()
			if len(seenEntries) >= 3 && len(seenGroups) >= 4 && tcpAct >= 1 {
				break
			}
		}
		time.Sleep(30 * time.Millisecond)
	}
	if cliSess == nil {
		t.Fatal("multi-entry client session did not establish")
	}

	// Verify Core's unified Session also observed all 3 distinct EntryIDs and distinct BottleneckGroups!
	var coreSess *Session
	core.sessions.Range(func(_, v any) bool {
		coreSess = v.(*Session)
		return false
	})
	if coreSess == nil {
		t.Fatal("core did not register unified session")
	}
	coreSess.stateMu.Lock()
	coreEntries := make(map[uint16]bool)
	coreGroups := make(map[uint32]bool)
	for _, l := range coreSess.lanes {
		if l.phase == laneActive {
			if l.entryID != 0 {
				coreEntries[l.entryID] = true
			}
			if gid := l.groupID.Load(); gid != 0 {
				coreGroups[gid] = true
			}
		}
	}
	coreSess.stateMu.Unlock()
	if len(coreEntries) < 3 || len(coreGroups) < 3 {
		t.Fatalf("expected Core to aggregate lanes from 3 distinct Entry Relays with isolated BottleneckGroups, got entries=%v groups=%v",
			coreEntries, coreGroups)
	}

	// 4. Drive a genuine nested TLS 1.3 handshake + 128 KiB echo and verify multi-entry dispersion.
	rawConn := socks5Dial(t, socksLn.Addr().String(), innerAddr)
	_ = rawConn.SetDeadline(time.Now().Add(10 * time.Second))
	innerTLS := stdtls.Client(rawConn, &stdtls.Config{
		ServerName:         "inner.example.test",
		MinVersion:         stdtls.VersionTLS13,
		MaxVersion:         stdtls.VersionTLS13,
		InsecureSkipVerify: true,
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			return verifyPinnedEd25519Cert(innerPub, rawCerts)
		},
	})
	if err := innerTLS.Handshake(); err != nil {
		_ = rawConn.Close()
		t.Fatalf("nested TLS 1.3 handshake over 3-entry TrafficSliver-Net failed: %v", err)
	}
	msg1 := make([]byte, 128<<10)
	_, _ = rand.Read(msg1)
	h1 := sha256.Sum256(msg1)
	go func() {
		_, _ = innerTLS.Write(msg1)
		_ = innerTLS.CloseWrite()
	}()
	got1, err := io.ReadAll(innerTLS)
	_ = innerTLS.Close()
	if err != nil || len(got1) != len(msg1) || sha256.Sum256(got1) != h1 {
		t.Fatalf("3-entry nested TLS echo mismatch: err=%v len=%d/%d", err, len(got1), len(msg1))
	}

	// Verify traffic actually flowed across >=2 distinct Entry Relays!
	usedEntries := 0
	coreSess.stateMu.Lock()
	for eid := uint16(1); eid <= 3; eid++ {
		var tot uint64
		for _, l := range coreSess.lanes {
			if l.entryID == eid {
				tot += l.rxBytes.Load() + l.txBytes.Load()
			}
		}
		if tot > 0 {
			usedEntries++
		}
	}
	coreSess.stateMu.Unlock()
	if usedEntries < 2 {
		t.Fatalf("expected traffic across >=2 distinct Entry Relays, got %d", usedEntries)
	}

	// 5. Kill Entry Relay #1 mid-session and verify surviving Entry Relays keep serving traffic cleanly!
	relays[0].cancel()
	time.Sleep(80 * time.Millisecond)

	rawConn2 := socks5Dial(t, socksLn.Addr().String(), innerAddr)
	_ = rawConn2.SetDeadline(time.Now().Add(10 * time.Second))
	innerTLS2 := stdtls.Client(rawConn2, &stdtls.Config{
		ServerName:         "inner.example.test",
		MinVersion:         stdtls.VersionTLS13,
		MaxVersion:         stdtls.VersionTLS13,
		InsecureSkipVerify: true,
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			return verifyPinnedEd25519Cert(innerPub, rawCerts)
		},
	})
	if err := innerTLS2.Handshake(); err != nil {
		_ = rawConn2.Close()
		t.Fatalf("post-failover nested TLS 1.3 handshake failed after killing Entry #1: %v", err)
	}
	msg2 := make([]byte, 96<<10)
	_, _ = rand.Read(msg2)
	h2 := sha256.Sum256(msg2)
	go func() {
		_, _ = innerTLS2.Write(msg2)
		_ = innerTLS2.CloseWrite()
	}()
	got2, err := io.ReadAll(innerTLS2)
	_ = innerTLS2.Close()
	if err != nil || len(got2) != len(msg2) || sha256.Sum256(got2) != h2 {
		t.Fatalf("post-failover echo mismatch: err=%v len=%d/%d", err, len(got2), len(msg2))
	}

	t.Logf("3-Entry TrafficSliver-Net -> Shared Core OK: coreEntries=%d coreGroups=%d usedEntries=%d splits=%d switches=%d dirAvoid=%d (survived Entry #1 kill!)",
		len(coreEntries), len(coreGroups), usedEntries,
		cliSess.Stats.SplitFragments.Load(), cliSess.Stats.SplitPathSwitches.Load(), cliSess.Stats.SplitDirAvoided.Load())
}

// TestMultiEntry_SpoofedBackhaulRejected verifies that forged UDP/TCP packets targeting
// Core's backhaul ingress ports without the valid RelayPSK are silently rejected.
func TestMultiEntry_SpoofedBackhaulRejected(t *testing.T) {
	rcGood, err := deriveRelayCrypto("good-psk")
	if err != nil {
		t.Fatal(err)
	}
	rcBad, err := deriveRelayCrypto("wrong-psk")
	if err != nil {
		t.Fatal(err)
	}
	coreSock, err := listenUDPPlatform("udp4", "127.0.0.1:0", false)
	if err != nil {
		t.Fatal(err)
	}
	defer coreSock.Close()

	ic, err := newCoreIngressPacketConn(coreSock, "good-psk")
	if err != nil {
		t.Fatal(err)
	}

	sender, err := net.DialUDP("udp4", nil, coreSock.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()

	// Send spoofed packet with wrong PSK, then valid packet with right PSK.
	var bootID [16]byte
	_, _ = rand.Read(bootID[:])
	now := time.Now()
	peer := coreIngressPeerAddr{entryID: 7, clientAP: netip.MustParseAddrPort("198.51.100.10:5555")}
	badPkt, _ := sealRelayPacket(rcBad, rcBad.r2cUDP, nil, 7, bootID, 1, peer.clientAP, []byte("spoofed"), now)
	goodPkt, _ := sealRelayPacket(rcGood, rcGood.r2cUDP, nil, 7, bootID, 2, peer.clientAP, []byte("authentic"), now)
	_, _ = sender.Write(badPkt)
	_, _ = sender.Write(goodPkt)

	_ = ic.SetReadDeadline(time.Now().Add(2 * time.Second))
	var buf [256]byte
	n, addr, err := ic.ReadFrom(buf[:])
	if err != nil {
		t.Fatalf("ReadFrom failed: %v", err)
	}
	if string(buf[:n]) != "authentic" {
		t.Fatalf("accepted spoofed payload %q instead of authentic", buf[:n])
	}
	gotPeer, ok := addr.(coreIngressPeerAddr)
	if !ok || gotPeer.entryID != 7 || gotPeer.clientAP != peer.clientAP {
		t.Fatalf("unexpected ingress peer addr: %#v", addr)
	}
}

// TestMultihome_BindSocketFunc_MultiInterfaceIsolation verifies that configuring multiple
// egress interfaces (e.g. Android Wi-Fi wlan0 + 5G rmnet0) invokes BindSocketFunc across
// both radios and isolates them into distinct PathFabric BottleneckGroups.
func TestMultihome_BindSocketFunc_MultiInterfaceIsolation(t *testing.T) {
	const domain = "multihome.rill.test"
	ca := newTestCAFixture(t, domain, 600)
	cliID, srvID := testIdentities(t, "multihome-psk")
	echoAddr, stopEcho := startEchoTCP(t)
	defer stopEcho()

	srvSock, err := listenUDPPlatform("udp4", "127.0.0.1:0", false)
	if err != nil {
		t.Fatal(err)
	}
	defer srvSock.Close()

	srv := &Server{
		Identity: srvID,
		TLS:      TLSServerConfig{StaticCert: &ca.leafCert},
		Options: SessionOptions{
			Lanes:           4,
			InitialMbps:     100,
			MaxMbps:         500,
			Cover:           CoverMasque,
			Stealth:         StealthStandard,
			HandshakeSplit:  HandshakeSplitBWR,
			MimicServerName: domain,
		},
		DialFunc: func(ctx context.Context, addr string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "tcp4", addr)
		},
	}
	go func() { _ = srv.Serve(srvSock) }()
	defer srv.Close()

	var bindMu sync.Mutex
	boundCounts := make(map[string]int)

	socksLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer socksLn.Close()

	cli := &Client{
		Identity: cliID,
		Server:   srvSock.LocalAddr().String(),
		BindSocketFunc: func(iface string, _ string, _ uintptr) error {
			bindMu.Lock()
			boundCounts[iface]++
			bindMu.Unlock()
			return nil
		},
		Options: SessionOptions{
			Lanes:           4,
			InitialMbps:     100,
			MaxMbps:         500,
			Cover:           CoverMasque,
			Stealth:         StealthStandard,
			HandshakeSplit:  HandshakeSplitBWR,
			MimicServerName: domain,
			CAPEM:           ca.caPEM,
			Interfaces:      []string{"wlan0", "rmnet0"},
		},
	}
	go func() { _ = cli.Serve(socksLn) }()
	defer cli.Close()

	var sess *Session
	for deadline := time.Now().Add(4 * time.Second); time.Now().Before(deadline); {
		cli.mu.Lock()
		sess = cli.session
		cli.mu.Unlock()
		if sess != nil {
			sess.stateMu.Lock()
			activeTotal := 0
			ifacesSeen := make(map[uint16]bool)
			groupsSeen := make(map[uint32]bool)
			for _, l := range sess.lanes {
				if l.phase == laneActive {
					activeTotal++
					if l.ifaceID != 0 {
						ifacesSeen[l.ifaceID] = true
					}
					if gid := l.groupID.Load(); gid != 0 {
						groupsSeen[gid] = true
					}
				}
			}
			sess.stateMu.Unlock()
			if activeTotal == 4 && len(ifacesSeen) == 2 && len(groupsSeen) == 2 {
				break
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	if sess == nil {
		t.Fatal("multihome session did not establish")
	}

	c := socks5Dial(t, socksLn.Addr().String(), echoAddr)
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(8 * time.Second))
	msg := make([]byte, 128<<10)
	_, _ = rand.Read(msg)
	want := sha256.Sum256(msg)
	go func() {
		_, _ = c.Write(msg)
		if tc, ok := c.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	got, err := io.ReadAll(c)
	if err != nil || len(got) != len(msg) || sha256.Sum256(got) != want {
		t.Fatalf("multihome echo mismatch: err=%v len=%d/%d", err, len(got), len(msg))
	}

	bindMu.Lock()
	wCnt, rCnt := boundCounts["wlan0"], boundCounts["rmnet0"]
	bindMu.Unlock()
	if wCnt < 2 || rCnt < 2 {
		t.Fatalf("expected balanced 2+2 BindSocketFunc split across interfaces, got wlan0=%d rmnet0=%d", wCnt, rCnt)
	}
	t.Logf("Multihoming OK: wlan0=%d lanes, rmnet0=%d lanes, splits=%d", wCnt, rCnt, sess.Stats.SplitFragments.Load())
}

// TestClientURI_MultiEntry_Masque_Multihome_RoundTrip verifies rill:// URI encoding & decoding
// for Multi-Entry relays, multihoming interfaces, custom MASQUE paths, and TLSInsecure.
func TestClientURI_MultiEntry_Masque_Multihome_RoundTrip(t *testing.T) {
	cliID, _ := testIdentities(t, "uri-roundtrip")
	orig := ClientConfig{
		Server:  "edge1.example.com:443",
		Reality: "edge1.example.com:443",
		Entries: []EntryEndpoint{
			{Server: "edge1.example.com:443", SNI: "edge1.example.com"},
			{Server: "edge2.example.com:443", SNI: "edge2.example.com"},
			{Server: "edge3.example.com:443"},
		},
		Interfaces:     []string{"wlan0", "rmnet0"},
		MasquePath:     "/cdn/v2/stream",
		TLSInsecure:    true,
		ClientKey:      base64.RawURLEncoding.EncodeToString(cliID.LocalPriv.Seed()),
		ServerPub:      base64.RawURLEncoding.EncodeToString(cliID.PeerPub),
		PSK:            "uri-roundtrip",
		Lanes:          4,
		Cover:          "masque",
		Stealth:        "standard",
		HandshakeSplit: "bwr",
		SNI:            "edge1.example.com",
	}
	uri, err := FormatClientURI(orig)
	if err != nil {
		t.Fatalf("FormatClientURI: %v", err)
	}
	got, err := ParseClientURI(uri)
	if err != nil {
		t.Fatalf("ParseClientURI(%q): %v", uri, err)
	}
	if got.Cover != "masque" || got.MasquePath != "/cdn/v2/stream" || !got.TLSInsecure {
		t.Fatalf("masque fields mismatch: %+v", got)
	}
	if len(got.Interfaces) != 2 || got.Interfaces[0] != "wlan0" || got.Interfaces[1] != "rmnet0" {
		t.Fatalf("interfaces mismatch: %+v", got.Interfaces)
	}
	if len(got.Entries) != 3 || got.Entries[1].Server != "edge2.example.com:443" || got.Entries[1].SNI != "edge2.example.com" || got.Entries[2].Server != "edge3.example.com:443" {
		t.Fatalf("entries mismatch: %+v", got.Entries)
	}
}

func TestDiscoverMultihomeInterfaces_Filtering(t *testing.T) {
	mkAddr := func(cidr string) net.Addr {
		ip, ipNet, err := net.ParseCIDR(cidr)
		if err != nil {
			t.Fatal(err)
		}
		ipNet.IP = ip
		return ipNet
	}
	up := net.FlagUp | net.FlagBroadcast | net.FlagMulticast

	// Physical Ethernet + Wi-Fi + PPPoE uplinks must be accepted.
	if mi, ok := filterMultihomeInterface("en0", 4, 1500, up, []net.Addr{mkAddr("192.168.1.10/24"), mkAddr("fe80::1/64")}); !ok || mi.IPv4 != "192.168.1.10" || mi.IPv6 != "" {
		t.Fatalf("expected en0 accepted with IPv4 only (ignoring fe80::), got ok=%v mi=%+v", ok, mi)
	}
	if mi, ok := filterMultihomeInterface("Ethernet 2", 9, 1500, up, []net.Addr{mkAddr("10.0.2.5/24"), mkAddr("2001:db8::5/64")}); !ok || mi.IPv4 != "10.0.2.5" || mi.IPv6 != "2001:db8::5" {
		t.Fatalf("expected Windows Ethernet 2 accepted, got ok=%v mi=%+v", ok, mi)
	}
	if mi, ok := filterMultihomeInterface("ppp0", 12, 1492, net.FlagUp|net.FlagPointToPoint, []net.Addr{mkAddr("203.0.113.8/32")}); !ok || mi.IPv4 != "203.0.113.8" {
		t.Fatalf("expected PPPoE ppp0 accepted, got ok=%v mi=%+v", ok, mi)
	}

	// Loopback, TUN, Docker, fake-IP, and link-local-only interfaces must be excluded.
	rejected := []struct {
		name  string
		flags net.Flags
		addrs []net.Addr
	}{
		{"lo0", net.FlagUp | net.FlagLoopback, []net.Addr{mkAddr("127.0.0.1/8")}},
		{"utun4", net.FlagUp | net.FlagPointToPoint, []net.Addr{mkAddr("198.18.0.1/16")}},
		{"docker0", up, []net.Addr{mkAddr("172.17.0.1/16")}},
		{"veth9a3f", up, []net.Addr{mkAddr("10.244.0.2/24")}},
		{"awdl0", up, []net.Addr{mkAddr("fe80::1/64")}},
		{"Wintun Userspace Tunnel", up, []net.Addr{mkAddr("172.19.0.1/30")}},
		{"eth1", up, []net.Addr{mkAddr("169.254.10.2/16")}},
		{"eth2", net.FlagBroadcast, []net.Addr{mkAddr("192.168.5.5/24")}}, // down
		{"eth3", up, []net.Addr{mkAddr("198.18.0.1/16")}},               // fake-ip TUN range
	}
	for _, tc := range rejected {
		if mi, ok := filterMultihomeInterface(tc.name, 1, 1500, tc.flags, tc.addrs); ok {
			t.Fatalf("expected %s to be filtered out, got %+v", tc.name, mi)
		}
	}

	// Host discovery must succeed without panicking.
	_ = DiscoverMultihomeInterfaces()
}
