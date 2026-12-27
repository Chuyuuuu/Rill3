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

	"github.com/Chuyuuuu/Rill3/internal/rill"
	"github.com/Chuyuuuu/Rill3/internal/update"
)

func main() {
	log.SetFlags(log.Ldate | log.Ltime | log.LUTC)
	if len(os.Args) < 2 {
		log.Fatal("usage: rill keygen|server|client|update [options]")
	}
	mode := os.Args[1]
	if mode == "update" {
		runRillUpdate(os.Args[2:])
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
		log.Fatal("usage: rill keygen|server|client|update [options]")
	}

	server := mode == "server"
	var remote, alternate, iface, realityAddr, tcpRail string
	var fallbackAddr, realityListen, realityFallback string
	var lanes, workers, bufferMiB, originFamily int
	var fixture, dual, elastic, fastOpen, strictOpen, probeSite, noUpdateCheck bool

	defListen := "0.0.0.0:443"
	if !server {
		defListen = "127.0.0.1:18780"
		fs.BoolVar(&noUpdateCheck, "no-update-check", false, "skip automatic GitHub Release update check on startup")
		fs.StringVar(&remote, "server", "", "server IPv4:port or [IPv6]:port")
		fs.StringVar(&alternate, "alternate", "", "optional second address family endpoint for dual-stack UDP lanes")
		fs.StringVar(&realityAddr, "reality", "", "optional REALITY TCP server endpoint for UDP-block survival & cross-protocol aggregation")
		fs.StringVar(&tcpRail, "tcp-rail", "auto", "REALITY TCP rail mode when -reality is set: off, auto, or always")
		fs.StringVar(&iface, "interface", "", "bind outbound sockets to a network interface")
		fs.IntVar(&lanes, "lanes", 4, "concurrent UDP lanes (1..16)")
		fs.BoolVar(&elastic, "elastic", false, "elastic lazy lane scaling (1-2 lanes idle, scales to -lanes on demand)")
		fs.BoolVar(&fastOpen, "fast-open", false, "optimistically reply SOCKS5 OK before upstream connect confirmation (0-RTT)")
		fs.BoolVar(&strictOpen, "strict-open", false, "wait for upstream connect confirmation before SOCKS5 reply (default; overrides -fast-open)")
	} else {
		fs.BoolVar(&dual, "dual", false, "also listen on [::] at the IPv4 wildcard port")
		fs.StringVar(&fallbackAddr, "fallback", "", "UDP fallback target for unrecognized QUIC/DTLS probes (e.g. www.apple.com:443 or 127.0.0.1:8443)")
		fs.BoolVar(&probeSite, "probe-site", false, "probe -fallback HTTP/3 site at startup to mirror its handshake profile")
		fs.StringVar(&realityListen, "reality-listen", "", "genuine kernel TLS 1.3 REALITY TCP listen address (e.g. 0.0.0.0:443)")
		fs.StringVar(&realityFallback, "reality-fallback", "", "REALITY TCP transparent HTTPS fallback target (defaults to -fallback)")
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
	fecMin := fs.Float64("fec-min", 0, "minimum sliding-window RLNC FEC ratio (0..0.35)")
	noFec := fs.Bool("no-fec", false, "disable sliding-window RLNC FEC")
	noRacing := fs.Bool("no-racing", false, "disable 0-RTT dual-lane speculative first-flight packet racing")
	cipherName := fs.String("cipher", "auto", "cipher: auto, aes, or chacha")
	coverName := fs.String("cover", "quic", "outer protocol stack: quic (standard RFC 9000/9001/9221 quic-go + TLS 1.3 ML-KEM-768), auto, webrtc, or raw")
	quicCC := fs.String("quic-cc", "rill", "standard quic-go congestion control: rill (Rill adaptive CC + RLNC) or cubic (quic-go default Cubic)")
	stealthName := fs.String("stealth", "standard", "traffic shaping level: off, standard, or high")
	sni := fs.String("sni", "www.apple.com", "standard QUIC / REALITY TLS 1.3 SNI server name")
	rotateInterval := fs.Duration("rotate", 0, "optional proactive staggered lane rotation interval (e.g. 24s)")
	psk := fs.String("psk", "", "optional extra pre-shared obfuscation key")
	stats := fs.Bool("stats", false, "print periodic transport stats")
	fs.Parse(os.Args[2:])

	if fs.NArg() != 0 {
		log.Fatalf("unexpected arguments: %v", fs.Args())
	}
	if *maxMbps < 1 || *maxMbps > 2000 || *initMbps < 1 || *initMbps > 2000 || *targetMbps < 0 || *targetMbps > 2000 || *fecMin < 0 || *fecMin > 0.35 {
		log.Fatal("invalid rate or FEC arguments")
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
		FecMinRatio:     *fecMin,
		DisableFec:      *noFec,
		DisableRacing:   *noRacing,
		Cipher:          cipherID,
		Cover:           coverMode,
		Stealth:         stealthLevel,
		ElasticLanes:    elastic,
		FastOpen:        fastOpen && !strictOpen,
		RotateInterval:  *rotateInterval,
		MimicServerName: *sni,
		QuicCC:          strings.ToLower(strings.TrimSpace(*quicCC)),
		Stats:           *stats,
		Interface:       iface,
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
		var siteProf rill.SiteQUICProfile
		if probeSite && fallbackAddr != "" {
			if p, perr := rill.ProbeSiteQUIC(fallbackAddr, *sni, 3*time.Second); perr == nil {
				siteProf = p
				log.Printf("Rill learned HTTP/3 fallback profile from %s: suite=0x%04x hs=%dB", fallbackAddr, p.Suite, p.HandshakeSize)
			}
		}
		svc := &rill.Server{
			Identity:     id,
			Options:      opts,
			Fixture:      fixture,
			OriginBuffer: bufferMiB << 20,
			OriginFamily: originFamily,
			FallbackAddr: fallbackAddr,
			SiteProfile:  siteProf,
		}
		if coverMode.IsStandardQUIC() {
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
				rfb = fallbackAddr
			}
			log.Printf("Rill REALITY TLS 1.3 TCP rail listening on %s (fallback -> %q)", rln.Addr(), rfb)
			go func() { _ = svc.ServeRealityTCP(rln, rfb) }()
		}
		log.Fatal(svc.Serve(sockets...))
	}

	if remote != "" {
		if _, _, err := net.SplitHostPort(remote); err != nil {
			log.Fatal("invalid -server address")
		}
	} else if realityAddr == "" {
		log.Fatal("missing -server or -reality")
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
