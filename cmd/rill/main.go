package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/Chuyuuuu/Rill3/cmd/internal/compatflags"
	"github.com/Chuyuuuu/Rill3/internal/rill"
	"github.com/Chuyuuuu/Rill3/internal/update"
)

func main() {
	log.SetFlags(log.Ldate | log.Ltime | log.LUTC)
	if len(os.Args) < 2 {
		log.Fatal("usage: rill keygen|server|relay|client|update [options]")
	}
	mode := os.Args[1]
	if mode == "update" {
		runRillUpdate(os.Args[2:])
		return
	}
	if mode == "relay" {
		runRillRelay(os.Args[2:])
		return
	}
	if mode == "version" || mode == "-v" || mode == "--version" {
		fmt.Printf("rill %s (%s/%s)\n", update.CurrentVersion, runtime.GOOS, runtime.GOARCH)
		return
	}
	fs := flag.NewFlagSet(mode, flag.ExitOnError)
	dir := fs.String("identity", ".", "directory with local key and both public certificates")

	if mode == "keygen" {
		role := fs.String("role", "", "client or server")
		fs.Parse(os.Args[2:])
		if err := rill.Generate(*dir, *role); err != nil {
			log.Fatal(err)
		}
		fmt.Printf("generated %s identity; exchange only the .crt file\n", *role)
		return
	}
	if mode != "server" && mode != "client" {
		log.Fatal("usage: rill keygen|server|relay|client|update [options]")
	}

	server := mode == "server"
	var remote, alternate, iface, ifacesSpec, entriesSpec, realityAddr, tcpRail, caFile string
	var fallbackAddr, realityListen, realityFallback, realityDest string
	var tlsCert, tlsKey, acmeDomain, acmeEmail, acmeCache, acmeHTTP string
	var webFallback, webRoot, masquePath, coreIngress, coreTCPIngress, relayPSK string
	var lanes, workers, bufferMiB, originFamily int
	var fixture, dual, elastic, fastOpen, strictOpen, noUpdateCheck, tlsInsecure, allowLegacyAuth bool

	defListen := "0.0.0.0:443"
	if !server {
		defListen = "127.0.0.1:18780"
		fs.BoolVar(&noUpdateCheck, "no-update-check", false, "skip automatic GitHub Release update check on startup")
		fs.StringVar(&remote, "server", "", "server IPv4:port or [IPv6]:port")
		fs.StringVar(&alternate, "alternate", "", "optional second address family endpoint for dual-stack UDP lanes")
		fs.StringVar(&entriesSpec, "entries", "", "comma-separated multi-entry endpoints (e.g. e1.example.com:443,e2.example.com:443)")
		fs.StringVar(&realityAddr, "reality", "", "optional REALITY/HTTP2 TLS 1.3 TCP server endpoint")
		fs.StringVar(&tcpRail, "tcp-rail", "auto", "TCP rail mode when -reality is set: off, auto, or always")
		fs.StringVar(&iface, "interface", "", "bind outbound sockets to a network interface")
		fs.StringVar(&ifacesSpec, "interfaces", "", "comma-separated egress interfaces for multihoming, or 'auto' to use all active physical NICs (e.g. auto, en0,en7, eth0,eth1)")
		fs.StringVar(&masquePath, "masque-path", "", "optional explicit HTTP/3 MASQUE / HTTP/2 HTTPT secret URL path")
		fs.StringVar(&caFile, "ca", "", "optional custom root CA PEM file for -cover masque TLS verification")
		fs.BoolVar(&tlsInsecure, "tls-insecure", false, "skip X.509 CA verification in -cover masque (mutual Ed25519 pinning still enforced)")
		fs.IntVar(&lanes, "lanes", 4, "concurrent UDP lanes (1..16)")
		fs.BoolVar(&elastic, "elastic", true, "elastic lazy lane scaling (1-2 lanes idle, scales to -lanes on demand)")
		fs.BoolVar(&fastOpen, "fast-open", false, "optimistically reply SOCKS5 OK before upstream connect confirmation (0-RTT)")
		fs.BoolVar(&strictOpen, "strict-open", false, "wait for upstream connect confirmation before SOCKS5 reply (default; overrides -fast-open)")
	} else {
		fs.BoolVar(&dual, "dual", false, "also listen on [::] at the IPv4 wildcard port")
		fs.StringVar(&fallbackAddr, "fallback", "", "UDP fallback target for unrecognized QUIC/DTLS probes (e.g. www.cloudflare.com:443 or 127.0.0.1:8443)")
		fs.StringVar(&realityDest, "reality-dest", rill.DefaultRealityDest, "donor HTTP/3+HTTPS+PQ host:port for bare-IP -cover reality transparent L4 forwarding ('off' for silent drop)")
		fs.StringVar(&realityListen, "reality-listen", "", "TLS 1.3 TCP (REALITY / HTTP/2 HTTPT / UPGen-TCP) listen address (e.g. 0.0.0.0:443)")
		fs.StringVar(&realityFallback, "reality-fallback", "", "TCP fallback target (defaults to -web-fallback or -fallback)")
		fs.StringVar(&tlsCert, "tls-cert", "", "genuine CA PEM certificate chain file (auto hot-reloads; enables HTTP/3 MASQUE & HTTP/2 HTTPT)")
		fs.StringVar(&tlsKey, "tls-key", "", "genuine CA PEM private key file")
		fs.StringVar(&acmeDomain, "acme-domain", "", "comma-separated domains for built-in ACME / Let's Encrypt auto-TLS")
		fs.StringVar(&acmeEmail, "acme-email", "", "optional ACME contact email")
		fs.StringVar(&acmeCache, "acme-cache", "rill-acme-cache", "directory to cache ACME certificates")
		fs.StringVar(&acmeHTTP, "acme-http", "", "optional HTTP-01 ACME challenge & HTTPS redirect listen addr (e.g. :80)")
		fs.StringVar(&webFallback, "web-fallback", "", "legitimate HTTP/HTTPS reverse-proxy upstream for unauthenticated HTTP/3 & HTTP/2 probes")
		fs.StringVar(&webRoot, "web-root", "", "static website root directory served to unauthenticated HTTP/3 & HTTP/2 probes")
		fs.StringVar(&masquePath, "masque-path", "", "optional explicit HTTP/3 MASQUE / HTTP/2 HTTPT secret URL path")
		fs.BoolVar(&allowLegacyAuth, "allow-legacy-auth", false, "also accept legacy raw RL3Q/RL3T handshakes alongside HTTP/3 MASQUE")
		fs.StringVar(&coreIngress, "core-ingress", "", "authenticated multi-entry UDP backhaul listen address (e.g. 0.0.0.0:9443)")
		fs.StringVar(&coreTCPIngress, "core-tcp-ingress", "", "authenticated multi-entry TCP backhaul listen address (e.g. 0.0.0.0:9444)")
		fs.StringVar(&relayPSK, "relay-psk", "", "shared ChaCha20-Poly1305 PSK authenticating Entry Relay <-> Core backhaul")
		fs.IntVar(&workers, "workers", 1, "SO_REUSEPORT UDP reader workers per port")
		fs.BoolVar(&fixture, "allow-fixture", false, "enable loopback benchmark origin at 127.0.0.1:38479")
		fs.IntVar(&bufferMiB, "origin-buffer", 0, "per-origin TCP receive buffer in MiB (0 for OS defaults)")
		fs.IntVar(&originFamily, "origin-family", 0, "preferred IP family from server to target (0 resolver order, 4 IPv4, 6 IPv6)")
	}

	listenAddr := fs.String("listen", defListen, "listen address")
	portRange := fs.String("port-range", "", "optional UDP port list or range (e.g. 443,8443 or 20000-20031)")
	initMbps := fs.Float64("initial", 40, "starting aggregate send rate in Mbps")
	maxMbps := fs.Float64("mbps", 1000, "maximum aggregate send rate in Mbps")
	targetMbps := fs.Float64("target-mbps", 0, "optional Brutal-style floor bandwidth in Mbps (0 = pure adaptive)")
	noRacing := fs.Bool("no-racing", false, "disable cross-path racing for initial packets, datagrams and tail retries")
	cipherName := fs.String("cipher", "auto", "cipher: auto, aes, or chacha")
	coverName := fs.String("cover", "reality", "outer protocol stack: reality (default bare-IP QUIC+TCP REALITY), masque (real CA cert H3+H2), upgen (USENIX'25 unique protocol), quic (legacy), auto, webrtc, or raw")
	quicCC := fs.String("quic-cc", "rill", "standard quic-go congestion control: rill (Rill/4 Coupled Elasticity CC) or cubic (quic-go default Cubic)")
	stealthName := fs.String("stealth", "standard", "traffic shaping level: off, standard, or high")
	handshakeSplitName := fs.String("handshake-split", "auto", "phase-1 handshake anti-affinity split: auto, off, or bwr")
	sni := fs.String("sni", rill.DefaultRealitySNI, "standard QUIC / REALITY TLS 1.3 SNI server name")
	rotateInterval := fs.Duration("rotate", 0, "optional proactive staggered lane rotation interval (e.g. 24s)")
	psk := fs.String("psk", "", "optional extra pre-shared obfuscation key")
	stats := fs.Bool("stats", false, "print periodic transport stats")
	fs = compatflags.Parse(fs, os.Args[2:])

	if fs.NArg() != 0 {
		log.Fatalf("unexpected arguments: %v", fs.Args())
	}
	if *maxMbps < 1 || *maxMbps > 2000 || *initMbps < 1 || *initMbps > 2000 || *targetMbps < 0 || *targetMbps > 2000 {
		log.Fatal("invalid rate arguments")
	}
	if bufferMiB < 0 || bufferMiB > 32 || (originFamily != 0 && originFamily != 4 && originFamily != 6) {
		log.Fatal("invalid origin-buffer or origin-family")
	}
	var cipherID byte
	switch strings.ToLower(*cipherName) {
	case "", "auto":
		cipherID = rill.CipherAuto
	case "aes", "aes128", "aes-128-gcm":
		cipherID = rill.CipherAES128GCM
	case "chacha", "chacha20", "chacha20-poly1305":
		cipherID = rill.CipherChaCha20Poly1305
	default:
		log.Fatalf("unknown cipher %q (use auto, aes, or chacha)", *cipherName)
	}
	coverMode, err := rill.ParseCoverMode(*coverName)
	if err != nil {
		log.Fatal(err)
	}
	stealthLevel, err := rill.ParseStealthLevel(*stealthName)
	if err != nil {
		log.Fatal(err)
	}
	handshakeSplitMode, err := rill.ParseHandshakeSplitMode(*handshakeSplitName)
	if err != nil {
		log.Fatal(err)
	}
	parsedPorts, err := rill.ParsePortSpec(*portRange)
	if err != nil {
		log.Fatal(err)
	}
	id, err := rill.LoadIdentity(*dir, server, *psk)
	if err != nil {
		log.Fatal(err)
	}

	opts := rill.SessionOptions{
		Lanes:           lanes,
		InitialMbps:     *initMbps,
		MaxMbps:         *maxMbps,
		TargetMbps:      *targetMbps,
		DisableRacing:   *noRacing,
		Cipher:          cipherID,
		Cover:           coverMode,
		Stealth:         stealthLevel,
		HandshakeSplit:  handshakeSplitMode,
		ElasticLanes:    elastic,
		FastOpen:        fastOpen && !strictOpen,
		RotateInterval:  *rotateInterval,
		MimicServerName: *sni,
		MasquePath:      masquePath,
		TLSInsecure:     tlsInsecure,
		CAFile:          caFile,
		QuicCC:          strings.ToLower(strings.TrimSpace(*quicCC)),
		Stats:           *stats,
		Interface:       iface,
		Interfaces:      rill.ParseInterfaceList(ifacesSpec),
		ServerPorts:     parsedPorts,
	}

	if server {
		sockets, err := rill.ListenUDPServers(*listenAddr, *portRange, workers, dual)
		if err != nil {
			log.Fatal(err)
		}
		for _, u := range sockets {
			defer u.Close()
		}
		var altSvcPort int
		if len(sockets) > 0 {
			if ua, ok := sockets[0].LocalAddr().(*net.UDPAddr); ok {
				altSvcPort = ua.Port
			}
		}
		resolvedRealityDest := strings.TrimSpace(realityDest)
		if strings.EqualFold(resolvedRealityDest, "off") || strings.EqualFold(resolvedRealityDest, "none") {
			resolvedRealityDest = ""
		}
		if resolvedRealityDest == "" {
			resolvedRealityDest = fallbackAddr
		}
		svc := &rill.Server{
			Identity:     id,
			Options:      opts,
			Fixture:      fixture,
			OriginBuffer: bufferMiB << 20,
			OriginFamily: originFamily,
			FallbackAddr: fallbackAddr,
			RealityDest:  resolvedRealityDest,
			TLS: rill.TLSServerConfig{
				CertFile:   tlsCert,
				KeyFile:    tlsKey,
				ACMEDomain: acmeDomain,
				ACMEEmail:  acmeEmail,
				ACMECache:  acmeCache,
				ACMEHTTP:   acmeHTTP,
			},
			WebFallback: rill.WebFallbackConfig{
				ProxyURL:   webFallback,
				RootDir:    webRoot,
				AltSvcPort: altSvcPort,
			},
			MasquePath:      masquePath,
			AllowLegacyAuth: allowLegacyAuth,
		}
		if coverMode.IsReality() && !svc.TLS.HasRealCert() {
			log.Printf("Rill Dual-Stack REALITY server (ML-KEM-768 bound ClientHello knock + donor-aligned SCID/cert/ticket/RTT + HTTP/3 MASQUE/Fast1RTT, quic-cc=%s, donor=%q; tip: use -cover masque with a real domain/ACME cert when available)",
				opts.QuicCC, resolvedRealityDest)
		} else if coverMode.IsUPGen() {
			log.Printf("Rill UPGen server (per-deployment unique PSF with Ex1-Ex4 envelope framing, silent-drop active probes)")
		} else if coverMode.IsMasque() || svc.TLS.HasRealCert() {
			log.Printf("Rill HTTP/3 MASQUE + HTTP/2 HTTPT server (TLS 1.3 X25519MLKEM768, realCert=%v, quic-cc=%s, fallback=%q, webRoot=%q)",
				svc.TLS.HasRealCert(), opts.QuicCC, webFallback, webRoot)
		} else if coverMode.IsStandardQUIC() {
			log.Printf("Rill standard QUIC v1 (quic-go RFC 9000/9001/9221 + Go crypto/tls TLS 1.3 X25519MLKEM768, quic-cc=%s)", opts.QuicCC)
		} else if fallbackAddr != "" {
			log.Printf("Rill stealth fallback relay enabled -> %s (RFC 9000 3x anti-amp; accepting mimic/webrtc/raw)", fallbackAddr)
		}
		if realityListen != "" {
			rln, rerr := net.Listen("tcp", realityListen)
			if rerr != nil {
				log.Fatal(rerr)
			}
			defer rln.Close()
			rfb := realityFallback
			if rfb == "" {
				rfb = webFallback
			}
			if rfb == "" {
				rfb = fallbackAddr
			}
			log.Printf("Rill TLS 1.3 TCP rail listening on %s (fallback -> %q)", rln.Addr(), rfb)
			go func() { _ = svc.ServeRealityTCP(rln, rfb) }()
		}
		if coreIngress != "" {
			csock, cerr := rill.ListenUDPServers(coreIngress, "", 1, false)
			if cerr != nil {
				log.Fatal(cerr)
			}
			defer csock[0].Close()
			log.Printf("Rill Core multi-entry UDP backhaul ingress listening on %s", csock[0].LocalAddr())
			go func() {
				if err := svc.ServeCoreIngressUDP(csock[0], relayPSK); err != nil {
					log.Printf("core UDP ingress error: %v", err)
				}
			}()
		}
		if coreTCPIngress != "" {
			cln, cerr := net.Listen("tcp", coreTCPIngress)
			if cerr != nil {
				log.Fatal(cerr)
			}
			defer cln.Close()
			log.Printf("Rill Core multi-entry TCP backhaul ingress listening on %s", cln.Addr())
			go func() {
				if err := svc.ServeCoreIngressTCP(cln, relayPSK, webFallback); err != nil {
					log.Printf("core TCP ingress error: %v", err)
				}
			}()
		}
		log.Fatal(svc.Serve(sockets...))
	}

	entries, err := rill.ParseEntryList(entriesSpec)
	if err != nil {
		log.Fatal(err)
	}
	if remote != "" {
		if _, _, err := net.SplitHostPort(remote); err != nil {
			log.Fatal("invalid -server address")
		}
	} else if realityAddr == "" && len(entries) == 0 {
		log.Fatal("missing -server, -reality, or -entries")
	}
	if alternate != "" {
		if _, _, err := net.SplitHostPort(alternate); err != nil {
			log.Fatal("invalid -alternate address")
		}
	}
	if realityAddr != "" {
		if _, _, err := net.SplitHostPort(realityAddr); err != nil {
			log.Fatal("invalid -reality address")
		}
	}
	tcpNet := "tcp4"
	if addr, e := netip.ParseAddrPort(*listenAddr); e == nil && addr.Addr().Unmap().Is6() {
		tcpNet = "tcp6"
	}
	tcp, err := net.Listen(tcpNet, *listenAddr)
	if err != nil {
		log.Fatal(err)
	}
	defer tcp.Close()

	cli := &rill.Client{
		Identity:    id,
		Server:      remote,
		Alternate:   alternate,
		RealityAddr: realityAddr,
		Entries:     entries,
		TCPMode:     tcpRail,
		Options:     opts,
	}
	if alternate != "" {
		log.Printf("Rill SOCKS5 TCP+UDP at %s (dual-stack cover=%s stealth=%s %d lanes: %s + %s reality=%q)", tcp.Addr(), coverMode, *stealthName, opts.Lanes, remote, alternate, realityAddr)
	} else {
		log.Printf("Rill SOCKS5 TCP+UDP at %s (cover=%s stealth=%s %d lanes reality=%q)", tcp.Addr(), coverMode, *stealthName, opts.Lanes, realityAddr)
	}
	if !noUpdateCheck {
		go func() {
			time.Sleep(2 * time.Second)
			ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
			defer cancel()
			info, err := update.Check(ctx, update.Options{Kind: update.KindServer, CurrentVersion: update.CurrentVersion})
			if err == nil && info != nil && info.HasUpdate && !strings.EqualFold(info.LatestVersion, update.LoadIgnoredVersion("")) {
				log.Printf("[update] 发现新版本 %s（当前 %s）-> GitHub 下载: %s （运行 `rill update -download` 下载或 `rill update -ignore` 忽略）",
					info.LatestVersion, info.CurrentVersion, info.DownloadURL)
			}
		}()
	}
	log.Fatal(cli.Serve(tcp))
}

func runRillUpdate(args []string) {
	fs := flag.NewFlagSet("update", flag.ExitOnError)
	doDownload := fs.Bool("download", false, "download latest release asset directly from GitHub")
	doIgnore := fs.Bool("ignore", false, "ignore latest release version")
	outPath := fs.String("out", "", "optional download destination path")
	proxyAddr := fs.String("proxy", "", "optional local HTTP proxy address")
	_ = fs.Parse(args)

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	info, err := update.Check(ctx, update.Options{
		Kind:           update.KindServer,
		CurrentVersion: update.CurrentVersion,
		ProxyAddr:      *proxyAddr,
	})
	cancel()
	if err != nil {
		log.Fatalf("检查更新失败: %v", err)
	}
	if !info.HasUpdate {
		fmt.Printf("当前已是最新版本 (%s)。\n", info.CurrentVersion)
		return
	}
	fmt.Printf("发现新版本: %s（当前 %s）\n下载地址  : %s\n", info.LatestVersion, info.CurrentVersion, info.DownloadURL)
	if *doIgnore {
		if err := update.SaveIgnoredVersion("", info.LatestVersion); err != nil {
			log.Fatalf("保存忽略记录失败: %v", err)
		}
		fmt.Printf("已忽略版本 %s。\n", info.LatestVersion)
		return
	}
	if *doDownload {
		dst := strings.TrimSpace(*outPath)
		if dst == "" {
			name := info.AssetName
			if name == "" {
				name = update.MatchAssetName(update.KindServer, runtime.GOOS, runtime.GOARCH)
			}
			dst = filepath.Join(".", name)
		}
		fmt.Printf("正在从 GitHub 下载到 %s ...\n", dst)
		dlCtx, dlCancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer dlCancel()
		if err := update.DownloadAsset(dlCtx, info.DownloadURL, dst, *proxyAddr, nil); err != nil {
			log.Fatalf("下载失败: %v", err)
		}
		fmt.Printf("下载完成：%s\n", dst)
	}
}

func runRillRelay(args []string) {
	fs := flag.NewFlagSet("relay", flag.ExitOnError)
	entryID := fs.Int("entry-id", 1, "unique non-zero entry relay identifier (1..65535)")
	listenUDP := fs.String("listen", "0.0.0.0:443", "public UDP listen address (empty to disable UDP relay)")
	dual := fs.Bool("dual", false, "also listen on [::] for public UDP")
	listenTCP := fs.String("tcp-listen", "", "optional public TCP listen address (e.g. 0.0.0.0:443)")
	coreUDP := fs.String("core-udp", "", "backend Rill Core UDP ingress address (e.g. core.internal:9443)")
	coreTCP := fs.String("core-tcp", "", "backend Rill Core TCP ingress address (e.g. core.internal:9444)")
	relayPSK := fs.String("relay-psk", "", "shared ChaCha20-Poly1305 PSK matching Core -relay-psk")
	fs = compatflags.Parse(fs, args)

	if *entryID < 1 || *entryID > 65535 {
		log.Fatal("invalid -entry-id (must be 1..65535)")
	}
	relay, err := rill.NewEntryRelay(rill.EntryRelayConfig{
		EntryID:     uint16(*entryID),
		RelayPSK:    *relayPSK,
		CoreUDPAddr: *coreUDP,
		CoreTCPAddr: *coreTCP,
	})
	if err != nil {
		log.Fatal(err)
	}

	ctx := context.Background()
	errCh := make(chan error, 4)
	started := 0

	if strings.TrimSpace(*listenUDP) != "" && strings.TrimSpace(*coreUDP) != "" {
		socks, serr := rill.ListenUDPServers(*listenUDP, "", 1, *dual)
		if serr != nil {
			log.Fatal(serr)
		}
		for _, u := range socks {
			started++
			log.Printf("Rill zero-knowledge Entry Relay #%d UDP %s -> Core %s", *entryID, u.LocalAddr(), *coreUDP)
			go func(sock *net.UDPConn) {
				errCh <- relay.ServeUDP(ctx, sock)
			}(u)
		}
	}
	if strings.TrimSpace(*listenTCP) != "" && strings.TrimSpace(*coreTCP) != "" {
		ln, lerr := net.Listen("tcp", *listenTCP)
		if lerr != nil {
			log.Fatal(lerr)
		}
		started++
		log.Printf("Rill zero-knowledge Entry Relay #%d TCP %s -> Core %s", *entryID, ln.Addr(), *coreTCP)
		go func() {
			errCh <- relay.ServeTCP(ctx, ln)
		}()
	}
	if started == 0 {
		log.Fatal("relay requires (-listen + -core-udp) and/or (-tcp-listen + -core-tcp)")
	}
	log.Fatal(<-errCh)
}
