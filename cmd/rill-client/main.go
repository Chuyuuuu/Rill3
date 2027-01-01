package main

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Chuyuuuu/Rill3/cmd/internal/compatflags"
	"github.com/Chuyuuuu/Rill3/internal/rill"
	"github.com/Chuyuuuu/Rill3/internal/update"
)

var clientVersion = "rill-client " + update.CurrentVersion + " (Rill mixed SOCKS5+HTTP)"

func main() {
	log.SetFlags(log.Ldate | log.Ltime)

	if len(os.Args) >= 2 {
		switch os.Args[1] {
		case "version", "-v", "--version":
			fmt.Printf("%s (%s/%s)\n", clientVersion, runtime.GOOS, runtime.GOARCH)
			return
		case "update":
			runUpdateCmd(os.Args[2:])
			return
		case "export-url":
			runExport(os.Args[2:], false)
			return
		case "export-config":
			runExport(os.Args[2:], true)
			return
		case "help", "-h", "--help":
			printUsage()
			return
		}
	}

	runClient(os.Args[1:])
}

func printUsage() {
	fmt.Fprintf(os.Stderr, `%s

Usage:
  rill-client [flags]                    Start local mixed SOCKS5(TCP+UDP)+HTTP/HTTPS proxy
  rill-client -c nodes.json [flags]      Start active node from single/multi-node JSON config
  rill-client -c nodes.json -node hk     Start a specific named node from multi-node config
  rill-client -c nodes.json -all         Start ALL nodes concurrently on their configured ports
  rill-client -c nodes.json -list        List all configured nodes in a config file
  rill-client -url 'rill://...' [flags]  Start from compact rill:// URI (CLI flags override)
  rill-client 'rill://...'               Shorthand for -url
  rill-client export-url [flags]         Convert -identity dir + server settings to rill:// URI
  rill-client export-config [flags]      Convert -identity dir + server settings to standalone JSON
  rill-client update [flags]             Check GitHub Releases, download update, or ignore version
  rill-client version                    Show version and platform

If started with no arguments, rill-client automatically loads ./rill-client.json,
~/.config/rill/rill3-nodes.json, or ~/.config/rill/client.json when present.

Flags:
`, clientVersion)
	fs := flag.NewFlagSet("rill-client", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	registerFlags(fs, new(flagBag))
	fs.PrintDefaults()
}

type flagBag struct {
	configPath    string
	nodeName      string
	runAll        bool
	listNodes     bool
	uri           string
	identity      string
	server        string
	alternate     string
	reality       string
	tcpRail       string
	sni           string
	noRacing      bool
	listen        string
	allowLAN      bool
	socksOnly     bool
	portRange     string
	psk           string
	lanes         int
	initial       float64
	mbps          float64
	targetMbps    float64
	cipher        string
	cover          string
	stealth        string
	handshakeSplit string
	elastic        bool
	fastOpen      bool
	strictOpen    bool
	rotate         time.Duration
	iface          string
	ifaces         string
	entries        string
	masquePath     string
	caFile         string
	tlsInsecure    bool
	stats          bool
	noUpdateCheck  bool
}

func registerFlags(fs *flag.FlagSet, b *flagBag) {
	fs.StringVar(&b.configPath, "c", "", "path to single-node or multi-node JSON client config file")
	fs.StringVar(&b.nodeName, "node", "", "node name to run from a multi-node JSON config (defaults to active)")
	fs.BoolVar(&b.runAll, "all", false, "start all nodes in a multi-node JSON config concurrently")
	fs.BoolVar(&b.listNodes, "list", false, "list nodes in the JSON config file and exit")
	fs.StringVar(&b.uri, "url", "", "compact rill:// (or rill2://) connection URI")
	fs.StringVar(&b.identity, "identity", "", "directory containing client.key, client.crt and server.crt")
	fs.StringVar(&b.server, "server", "", "server IPv4:port or [IPv6]:port")
	fs.StringVar(&b.alternate, "alternate", "", "optional second address family endpoint for dual-stack")
	fs.StringVar(&b.reality, "reality", "", "optional REALITY TLS 1.3 TCP server endpoint for UDP-block survival & aggregation")
	fs.StringVar(&b.tcpRail, "tcp-rail", "auto", "REALITY TCP rail mode when -reality is set: off, auto, or always")
	fs.StringVar(&b.sni, "sni", rill.DefaultRealitySNI, "standard QUIC / REALITY TLS 1.3 SNI hostname")
	fs.BoolVar(&b.noRacing, "no-racing", false, "disable cross-path racing for initial packets, datagrams and tail retries")
	fs.StringVar(&b.listen, "listen", "127.0.0.1:18780", "local mixed proxy listen address")
	fs.BoolVar(&b.allowLAN, "lan", false, "allow binding non-loopback listen addresses (e.g. 0.0.0.0:18780)")
	fs.BoolVar(&b.socksOnly, "socks-only", false, "disable HTTP/HTTPS auto-detection and serve SOCKS5 only")
	fs.StringVar(&b.portRange, "port-range", "", "optional server UDP port list or range (e.g. 61950-61999)")
	fs.StringVar(&b.psk, "psk", "", "optional extra pre-shared obfuscation key")
	fs.IntVar(&b.lanes, "lanes", 4, "concurrent UDP lanes (1..16)")
	fs.Float64Var(&b.initial, "initial", 40, "starting aggregate UDP send rate in Mbps")
	fs.Float64Var(&b.mbps, "mbps", 1000, "maximum aggregate UDP send rate in Mbps")
	fs.Float64Var(&b.targetMbps, "target-mbps", 0, "optional Brutal-style floor bandwidth in Mbps (0 = pure adaptive)")
	fs.StringVar(&b.cipher, "cipher", "auto", "cipher: auto, aes, or chacha")
	fs.StringVar(&b.cover, "cover", "reality", "outer protocol stack: reality (default), masque, upgen, quic (legacy), auto, webrtc, or raw")
	fs.StringVar(&b.stealth, "stealth", "standard", "traffic shaping level: off, standard, or high")
	fs.StringVar(&b.handshakeSplit, "handshake-split", "auto", "phase-1 handshake anti-affinity split: auto, off, or bwr")
	fs.StringVar(&b.entries, "entries", "", "comma-separated multi-entry edge endpoints (e.g. e1.example.com:443,e2.example.com:443)")
	fs.StringVar(&b.masquePath, "masque-path", "", "optional explicit HTTP/3 MASQUE / HTTP/2 HTTPT secret URL path")
	fs.StringVar(&b.caFile, "ca", "", "optional custom root CA PEM file for -cover masque TLS verification")
	fs.BoolVar(&b.tlsInsecure, "tls-insecure", false, "skip X.509 CA verification in -cover masque (mutual Ed25519 pinning still enforced)")
	fs.BoolVar(&b.elastic, "elastic", true, "elastic lazy lane scaling (1-2 lanes idle, scales on demand)")
	fs.BoolVar(&b.fastOpen, "fast-open", false, "optimistically reply before upstream connect confirmation (0-RTT)")
	fs.BoolVar(&b.strictOpen, "strict-open", false, "wait for upstream connect confirmation before proxy reply (default; overrides -fast-open)")
	fs.DurationVar(&b.rotate, "rotate", 0, "optional proactive staggered lane rotation interval (e.g. 30s)")
	fs.StringVar(&b.iface, "interface", "", "bind outbound sockets to a specific network interface")
	fs.StringVar(&b.ifaces, "interfaces", "", "comma-separated egress interfaces for multihoming, or 'auto' to use all active physical NICs (e.g. auto, en0,en7, eth0,eth1)")
	fs.BoolVar(&b.stats, "stats", false, "print periodic transport stats")
	fs.BoolVar(&b.noUpdateCheck, "no-update-check", false, "skip automatic GitHub Release update check on startup")
}

func runClient(args []string) {
	fs := flag.NewFlagSet("rill-client", flag.ExitOnError)
	fs.Usage = printUsage
	var b flagBag
	registerFlags(fs, &b)
	fs = compatflags.Parse(fs, args)

	if fs.NArg() == 1 && (strings.HasPrefix(fs.Arg(0), "rill://") || strings.HasPrefix(fs.Arg(0), "rill2://")) && b.uri == "" {
		b.uri = fs.Arg(0)
	} else if fs.NArg() > 0 {
		log.Fatalf("unexpected arguments: %v", fs.Args())
	}

	setFlags := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) { setFlags[f.Name] = true })

	// Auto-discover default config when launched with no arguments, -node, or no explicit endpoint.
	if b.configPath == "" && b.uri == "" && (setFlags["node"] || (!setFlags["server"] && !setFlags["reality"] && !setFlags["entries"])) {
		if path := findDefaultConfig(); path != "" {
			b.configPath = path
			if !b.listNodes {
				log.Printf("using config %s", path)
			}
		} else if len(args) == 0 {
			printUsage()
			os.Exit(2)
		}
	}

	if b.configPath != "" && (b.listNodes || b.runAll) {
		bundle, err := rill.LoadClientBundle(b.configPath)
		if err != nil {
			log.Fatal(err)
		}
		names := sortedNodeNames(bundle.Nodes)
		if b.listNodes {
			for _, name := range names {
				nc := bundle.Nodes[name]
				applyConfigDefaults(&nc)
				mark := " "
				if name == bundle.Active {
					mark = "*"
				}
				serverCol := nc.Server
				if serverCol == "" && len(nc.Entries) > 0 {
					serverCol = fmt.Sprintf("entries(%d):%s", len(nc.Entries), nc.Entries[0].Server)
				}
				fmt.Printf("%s %-8s listen=%-16s server=%-22s alt=%-28s reality=%-22s cover=%s sni=%s\n",
					mark, name, nc.Listen, serverCol, nc.Alternate, nc.Reality, nc.Cover, nc.SNI)
			}
			return
		}
		runAllNodes(bundle, &b, setFlags)
		return
	}

	var cfg rill.ClientConfig
	var activeLabel string
	if b.configPath != "" {
		bundle, berr := rill.LoadClientBundle(b.configPath)
		if berr != nil {
			log.Fatal(berr)
		}
		pick := b.nodeName
		if pick == "" {
			pick = bundle.Active
		}
		if pick == "" {
			names := sortedNodeNames(bundle.Nodes)
			if len(names) > 0 {
				pick = names[0]
			}
		}
		selected, ok := bundle.Nodes[pick]
		if !ok {
			log.Fatalf("node %q not found in %s (available: %s)", pick, b.configPath, strings.Join(sortedNodeNames(bundle.Nodes), ", "))
		}
		cfg = selected
		if pick != "default" {
			activeLabel = pick
		}
	}
	if b.uri != "" {
		uCfg, uerr := rill.ParseClientURI(b.uri)
		if uerr != nil {
			log.Fatal(uerr)
		}
		mergeConfig(&cfg, uCfg)
	}

	applyFlagOverrides(&cfg, &b, setFlags)
	applyConfigDefaults(&cfg)

	ln, cli, summary := buildClientRunner(activeLabel, cfg)
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		sig := <-sigCh
		log.Printf("received %s, shutting down", sig)
		_ = ln.Close()
		cli.Close()
	}()

	log.Print(summary)
	if !b.noUpdateCheck {
		proxyAddr := ""
		if !b.socksOnly {
			proxyAddr = ln.Addr().String()
		}
		go notifyCLIUpdate(proxyAddr)
	}
	if err := cli.Serve(ln); err != nil && !isNetClosed(err) {
		log.Fatal(err)
	}
}

func runAllNodes(bundle rill.ClientBundle, b *flagBag, setFlags map[string]bool) {
	names := sortedNodeNames(bundle.Nodes)
	if len(names) == 0 {
		log.Fatal("no nodes found in config")
	}
	type running struct {
		name string
		ln   net.Listener
		cli  *rill.Client
	}
	var runners []running
	usedListen := make(map[string]string)
	for _, name := range names {
		cfg := bundle.Nodes[name]
		applyFlagOverrides(&cfg, b, setFlags)
		applyConfigDefaults(&cfg)
		if prev, dup := usedListen[cfg.Listen]; dup {
			log.Fatalf("duplicate listen address %s between nodes %q and %q (set distinct listen ports per node for -all)", cfg.Listen, prev, name)
		}
		usedListen[cfg.Listen] = name
		ln, cli, summary := buildClientRunner(name, cfg)
		log.Print(summary)
		runners = append(runners, running{name: name, ln: ln, cli: cli})
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		sig := <-sigCh
		log.Printf("received %s, shutting down %d node(s)", sig, len(runners))
		for _, r := range runners {
			_ = r.ln.Close()
			r.cli.Close()
		}
	}()

	var wg sync.WaitGroup
	if !b.noUpdateCheck && len(runners) > 0 {
		proxyAddr := ""
		if !b.socksOnly {
			proxyAddr = runners[0].ln.Addr().String()
		}
		go notifyCLIUpdate(proxyAddr)
	}
	for _, r := range runners {
		wg.Add(1)
		go func(cur running) {
			defer wg.Done()
			if err := cur.cli.Serve(cur.ln); err != nil && !isNetClosed(err) {
				log.Printf("[%s] serve error: %v", cur.name, err)
			}
		}(r)
	}
	wg.Wait()
}

func buildClientRunner(label string, cfg rill.ClientConfig) (net.Listener, *rill.Client, string) {
	if cfg.Server != "" {
		if _, _, err := net.SplitHostPort(cfg.Server); err != nil {
			log.Fatalf("[%s] invalid -server %q (expected host:port)", label, cfg.Server)
		}
	} else if cfg.Reality == "" && len(cfg.Entries) == 0 {
		log.Fatalf("[%s] missing -server, -reality, or -entries (expected host:port)", label)
	}
	if cfg.Alternate != "" {
		if _, _, err := net.SplitHostPort(cfg.Alternate); err != nil {
			log.Fatalf("[%s] invalid -alternate %q (expected host:port)", label, cfg.Alternate)
		}
	}
	if cfg.Reality != "" {
		if _, _, err := net.SplitHostPort(cfg.Reality); err != nil {
			log.Fatalf("[%s] invalid -reality %q (expected host:port)", label, cfg.Reality)
		}
	}
	if cfg.MaxMbps < 1 || cfg.MaxMbps > 2000 || cfg.InitialMbps < 1 || cfg.InitialMbps > 2000 ||
		cfg.TargetMbps < 0 || cfg.TargetMbps > 2000 {
		log.Fatalf("[%s] invalid rate parameters", label)
	}

	cipherID, err := parseCipher(cfg.Cipher)
	if err != nil {
		log.Fatal(err)
	}
	coverMode, err := rill.ParseCoverMode(cfg.Cover)
	if err != nil {
		log.Fatal(err)
	}
	stealthLevel, err := rill.ParseStealthLevel(cfg.Stealth)
	if err != nil {
		log.Fatal(err)
	}
	handshakeSplitMode, err := rill.ParseHandshakeSplitMode(cfg.HandshakeSplit)
	if err != nil {
		log.Fatal(err)
	}
	parsedPorts, err := rill.ParsePortSpec(cfg.PortRange)
	if err != nil {
		log.Fatal(err)
	}
	var rotateDur time.Duration
	if cfg.Rotate != "" {
		rotateDur, err = time.ParseDuration(cfg.Rotate)
		if err != nil {
			log.Fatalf("[%s] invalid rotate duration %q: %v", label, cfg.Rotate, err)
		}
	}

	id, err := rill.BuildClientIdentity(cfg)
	if err != nil {
		log.Fatal(err)
	}

	mixed := true
	if cfg.Mixed != nil {
		mixed = *cfg.Mixed
	}

	tcpNet := "tcp4"
	if ap, perr := netip.ParseAddrPort(cfg.Listen); perr == nil && ap.Addr().Unmap().Is6() {
		tcpNet = "tcp6"
	} else if host, _, herr := net.SplitHostPort(cfg.Listen); herr == nil && host == "" {
		tcpNet = "tcp"
	}
	ln, err := net.Listen(tcpNet, cfg.Listen)
	if err != nil {
		log.Fatal(err)
	}

	cli := &rill.Client{
		Identity:    id,
		Server:      cfg.Server,
		Alternate:   cfg.Alternate,
		RealityAddr: cfg.Reality,
		Entries:     cfg.Entries,
		TCPMode:     cfg.TCPMode,
		Mixed:       mixed,
		AllowLAN:    cfg.AllowLAN,
		Options: rill.SessionOptions{
			Lanes:           cfg.Lanes,
			InitialMbps:     cfg.InitialMbps,
			MaxMbps:         cfg.MaxMbps,
			TargetMbps:      cfg.TargetMbps,
			DisableRacing:   cfg.NoRacing,
			Cipher:          cipherID,
			Cover:           coverMode,
			Stealth:         stealthLevel,
			HandshakeSplit:  handshakeSplitMode,
			ElasticLanes:    cfg.Elastic,
			FastOpen:        cfg.FastOpen && !cfg.StrictOpen,
			RotateInterval:  rotateDur,
			MimicServerName: cfg.SNI,
			MasquePath:      cfg.MasquePath,
			TLSInsecure:     cfg.TLSInsecure,
			CAFile:          cfg.CAFile,
			Stats:           cfg.Stats,
			Interface:       cfg.Interface,
			Interfaces:      cfg.Interfaces,
			ServerPorts:     parsedPorts,
		},
	}

	protoLabel := "mixed SOCKS5(TCP+UDP)+HTTP"
	if !mixed {
		protoLabel = "SOCKS5(TCP+UDP)"
	}
	prefix := "rill-client"
	if label != "" {
		prefix = fmt.Sprintf("rill-client[%s]", label)
	}
	endpointDesc := cfg.Server
	if cfg.Alternate != "" {
		endpointDesc = fmt.Sprintf("dual-stack %s + %s", cfg.Server, cfg.Alternate)
	} else if endpointDesc == "" && len(cfg.Entries) > 0 {
		first := cfg.Entries[0].Server
		if first == "" {
			first = cfg.Entries[0].Reality
		}
		endpointDesc = fmt.Sprintf("entries(%d) %s", len(cfg.Entries), first)
	}
	realityDesc := ""
	if cfg.Reality != "" {
		realityDesc = fmt.Sprintf(" reality=%s(%s)", cfg.Reality, cfg.TCPMode)
	}
	summary := fmt.Sprintf("%s %s at %s (%s%s, cover=%s sni=%s stealth=%s lanes=%d elastic=%v)",
		prefix, protoLabel, ln.Addr(), endpointDesc, realityDesc, coverMode, cfg.SNI, cfg.Stealth, cfg.Lanes, cfg.Elastic)
	return ln, cli, summary
}

func sortedNodeNames(m map[string]rill.ClientConfig) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func runExport(args []string, asJSON bool) {
	fs := flag.NewFlagSet("export", flag.ExitOnError)
	var b flagBag
	registerFlags(fs, &b)
	compatflags.Parse(fs, args)

	if b.identity == "" {
		b.identity = "."
	}
	if b.server == "" && b.reality == "" && b.entries == "" {
		log.Fatal("missing -server, -reality, or -entries (expected host:port)")
	}
	if b.server != "" {
		if _, _, err := net.SplitHostPort(b.server); err != nil {
			log.Fatal("invalid -server (expected host:port)")
		}
	}
	if b.reality != "" {
		if _, _, err := net.SplitHostPort(b.reality); err != nil {
			log.Fatal("invalid -reality (expected host:port)")
		}
	}
	cliKey, srvPub, err := rill.ExportIdentityKeys(b.identity)
	if err != nil {
		log.Fatal(err)
	}

	mixed := !b.socksOnly
	cfg := rill.ClientConfig{
		Server:      b.server,
		Alternate:   b.alternate,
		Reality:     b.reality,
		TCPMode:     b.tcpRail,
		SNI:         b.sni,
		NoRacing:    b.noRacing,
		Listen:      b.listen,
		AllowLAN:    b.allowLAN,
		Mixed:       &mixed,
		ClientKey:   cliKey,
		ServerPub:   srvPub,
		PSK:         b.psk,
		PortRange:   b.portRange,
		Lanes:       b.lanes,
		InitialMbps: b.initial,
		MaxMbps:     b.mbps,
		TargetMbps:  b.targetMbps,
		Cipher:      b.cipher,
		Cover:          b.cover,
		Stealth:        b.stealth,
		HandshakeSplit: b.handshakeSplit,
		MasquePath:     b.masquePath,
		CAFile:         b.caFile,
		TLSInsecure:    b.tlsInsecure,
		Elastic:        b.elastic,
		FastOpen:       b.fastOpen && !b.strictOpen,
		StrictOpen:     b.strictOpen,
		Interface:      b.iface,
		Interfaces:     rill.ParseInterfaceList(b.ifaces),
		Stats:          b.stats,
	}
	if b.entries != "" {
		entries, eerr := rill.ParseEntryList(b.entries)
		if eerr != nil {
			log.Fatal(eerr)
		}
		cfg.Entries = entries
	}
	if b.rotate > 0 {
		cfg.Rotate = b.rotate.String()
	}

	if asJSON {
		out, err := json.MarshalIndent(cfg, "", "  ")
		if err != nil {
			log.Fatal(err)
		}
		fmt.Println(string(out))
		return
	}
	uri, err := rill.FormatClientURI(cfg)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(uri)
}

func findDefaultConfig() string {
	candidates := []string{"rill-client.json"}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		candidates = append(candidates,
			filepath.Join(home, ".config", "rill", "rill3-nodes.json"),
			filepath.Join(home, ".config", "rill", "client.json"),
		)
	}
	for _, p := range candidates {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p
		}
	}
	return ""
}

func mergeConfig(dst *rill.ClientConfig, src rill.ClientConfig) {
	if src.Server != "" {
		dst.Server = src.Server
	}
	if src.Alternate != "" {
		dst.Alternate = src.Alternate
	}
	if src.Reality != "" {
		dst.Reality = src.Reality
	}
	if src.TCPMode != "" {
		dst.TCPMode = src.TCPMode
	}
	if src.SNI != "" {
		dst.SNI = src.SNI
	}
	if src.NoRacing {
		dst.NoRacing = true
	}
	if src.ClientKey != "" {
		dst.ClientKey = src.ClientKey
	}
	if src.ServerPub != "" {
		dst.ServerPub = src.ServerPub
	}
	if src.PSK != "" {
		dst.PSK = src.PSK
	}
	if src.PortRange != "" {
		dst.PortRange = src.PortRange
	}
	if src.Lanes > 0 {
		dst.Lanes = src.Lanes
	}
	if src.InitialMbps > 0 {
		dst.InitialMbps = src.InitialMbps
	}
	if src.MaxMbps > 0 {
		dst.MaxMbps = src.MaxMbps
	}
	if src.TargetMbps > 0 {
		dst.TargetMbps = src.TargetMbps
	}
	if src.Cipher != "" {
		dst.Cipher = src.Cipher
	}
	if src.Cover != "" {
		dst.Cover = src.Cover
	}
	if src.Stealth != "" {
		dst.Stealth = src.Stealth
	}
	if src.HandshakeSplit != "" {
		dst.HandshakeSplit = src.HandshakeSplit
	}
	if len(src.Entries) > 0 {
		dst.Entries = src.Entries
	}
	if len(src.Interfaces) > 0 {
		dst.Interfaces = src.Interfaces
	}
	if src.MasquePath != "" {
		dst.MasquePath = src.MasquePath
	}
	if src.CAFile != "" {
		dst.CAFile = src.CAFile
	}
	if src.TLSInsecure {
		dst.TLSInsecure = true
	}
	if src.Elastic {
		dst.Elastic = true
	}
	if src.FastOpen {
		dst.FastOpen = true
	}
	if src.StrictOpen {
		dst.StrictOpen = true
		dst.FastOpen = false
	}
	if src.Rotate != "" {
		dst.Rotate = src.Rotate
	}
}

func applyFlagOverrides(cfg *rill.ClientConfig, b *flagBag, set map[string]bool) {
	if set["identity"] {
		cfg.Identity = b.identity
	}
	if set["server"] {
		cfg.Server = b.server
	}
	if set["alternate"] {
		cfg.Alternate = b.alternate
	}
	if set["reality"] {
		cfg.Reality = b.reality
	}
	if set["tcp-rail"] {
		cfg.TCPMode = b.tcpRail
	}
	if set["sni"] {
		cfg.SNI = b.sni
	}
	if set["no-racing"] {
		cfg.NoRacing = b.noRacing
	}
	if set["listen"] {
		cfg.Listen = b.listen
	}
	if set["lan"] {
		cfg.AllowLAN = b.allowLAN
	}
	if set["socks-only"] {
		m := !b.socksOnly
		cfg.Mixed = &m
	}
	if set["port-range"] {
		cfg.PortRange = b.portRange
	}
	if set["psk"] {
		cfg.PSK = b.psk
	}
	if set["lanes"] {
		cfg.Lanes = b.lanes
	}
	if set["initial"] {
		cfg.InitialMbps = b.initial
	}
	if set["mbps"] {
		cfg.MaxMbps = b.mbps
	}
	if set["target-mbps"] {
		cfg.TargetMbps = b.targetMbps
	}
	if set["cipher"] {
		cfg.Cipher = b.cipher
	}
	if set["cover"] {
		cfg.Cover = b.cover
	}
	if set["stealth"] {
		cfg.Stealth = b.stealth
	}
	if set["handshake-split"] {
		cfg.HandshakeSplit = b.handshakeSplit
	}
	if set["entries"] {
		entries, eerr := rill.ParseEntryList(b.entries)
		if eerr != nil {
			log.Fatal(eerr)
		}
		cfg.Entries = entries
	}
	if set["interfaces"] {
		cfg.Interfaces = rill.ParseInterfaceList(b.ifaces)
	}
	if set["masque-path"] {
		cfg.MasquePath = b.masquePath
	}
	if set["ca"] {
		cfg.CAFile = b.caFile
	}
	if set["tls-insecure"] {
		cfg.TLSInsecure = b.tlsInsecure
	}
	if set["elastic"] {
		cfg.Elastic = b.elastic
	}
	if set["fast-open"] {
		cfg.FastOpen = b.fastOpen
	}
	if set["strict-open"] {
		cfg.StrictOpen = b.strictOpen
		if b.strictOpen {
			cfg.FastOpen = false
		}
	}
	if set["rotate"] {
		cfg.Rotate = b.rotate.String()
	}
	if set["interface"] {
		cfg.Interface = b.iface
	}
	if set["stats"] {
		cfg.Stats = b.stats
	}
}

func applyConfigDefaults(cfg *rill.ClientConfig) {
	if cfg.Listen == "" {
		cfg.Listen = "127.0.0.1:18780"
	}
	if cfg.Lanes <= 0 {
		cfg.Lanes = 4
	}
	if cfg.InitialMbps <= 0 {
		cfg.InitialMbps = 40
	}
	if cfg.MaxMbps <= 0 {
		cfg.MaxMbps = 1000
	}
	if cfg.Cover == "" {
		cfg.Cover = "reality"
	}
	if cfg.SNI == "" {
		cfg.SNI = rill.DefaultRealitySNI
	}
	if cfg.TCPMode == "" {
		cfg.TCPMode = "auto"
	}
	if cfg.Stealth == "" {
		cfg.Stealth = "standard"
	}
	if cfg.Cipher == "" {
		cfg.Cipher = "auto"
	}
	if cfg.Identity == "" && cfg.ClientKey == "" {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			defDir := filepath.Join(home, ".config", "rill")
			if st, err := os.Stat(filepath.Join(defDir, "client.key")); err == nil && !st.IsDir() {
				cfg.Identity = defDir
			}
		}
	}
}

func parseCipher(name string) (byte, error) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "", "auto":
		return rill.CipherAuto, nil
	case "aes", "aes128", "aes-128-gcm":
		return rill.CipherAES128GCM, nil
	case "chacha", "chacha20", "chacha20-poly1305":
		return rill.CipherChaCha20Poly1305, nil
	default:
		return 0, fmt.Errorf("unknown cipher %q (use auto, aes, or chacha)", name)
	}
}

func isNetClosed(err error) bool {
	return strings.Contains(err.Error(), "use of closed network connection")
}

func notifyCLIUpdate(proxyAddr string) {
	time.Sleep(2 * time.Second)
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	info, err := update.Check(ctx, update.Options{
		Kind:           update.KindCLI,
		CurrentVersion: update.CurrentVersion,
		ProxyAddr:      proxyAddr,
	})
	if err != nil || info == nil || !info.HasUpdate {
		return
	}
	if strings.EqualFold(info.LatestVersion, update.LoadIgnoredVersion("")) {
		return
	}
	log.Printf("[update] 发现新版本 %s（当前 %s）-> GitHub 下载: %s （运行 `rill-client update` 下载，或 `rill-client update -ignore` 忽略此版本）",
		info.LatestVersion, info.CurrentVersion, info.DownloadURL)
}

func runUpdateCmd(args []string) {
	fs := flag.NewFlagSet("update", flag.ExitOnError)
	doDownload := fs.Bool("download", false, "download the matched release asset directly from GitHub")
	doIgnore := fs.Bool("ignore", false, "ignore the latest release tag so startup checks stop reminding")
	outPath := fs.String("out", "", "optional output file path when downloading")
	proxyAddr := fs.String("proxy", "", "optional local HTTP proxy address (e.g. 127.0.0.1:18780)")
	_ = fs.Parse(args)

	fmt.Printf("正在扫描 GitHub Release 更新（当前版本 %s）...\n", update.CurrentVersion)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	info, err := update.Check(ctx, update.Options{
		Kind:           update.KindCLI,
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

	fmt.Printf("\n发现新版本: %s（当前 %s）\n", info.LatestVersion, info.CurrentVersion)
	if info.AssetName != "" {
		fmt.Printf("匹配文件  : %s (%s)\n", info.AssetName, update.FormatSize(info.AssetSize))
	}
	fmt.Printf("下载地址  : %s\n", info.DownloadURL)
	if info.Notes != "" {
		fmt.Printf("\n更新说明:\n%s\n", info.Notes)
	}

	if *doIgnore {
		if err := update.SaveIgnoredVersion("", info.LatestVersion); err != nil {
			log.Fatalf("保存忽略记录失败: %v", err)
		}
		fmt.Printf("\n已忽略版本 %s。\n", info.LatestVersion)
		return
	}

	downloadNow := *doDownload
	openNow := false
	if !downloadNow {
		fi, err := os.Stdin.Stat()
		if err != nil || (fi.Mode()&os.ModeCharDevice) == 0 {
			return
		}
		fmt.Println("\n[1] 直接从 GitHub 下载到本地")
		fmt.Println("[2] 在浏览器中打开 GitHub 下载页")
		fmt.Println("[3] 忽略此版本")
		fmt.Println("[0] 取消")
		fmt.Print("请选择 [0-3]: ")
		line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		switch strings.TrimSpace(line) {
		case "1":
			downloadNow = true
		case "2":
			openNow = true
		case "3":
			if err := update.SaveIgnoredVersion("", info.LatestVersion); err != nil {
				log.Fatalf("保存忽略记录失败: %v", err)
			}
			fmt.Printf("已忽略版本 %s。\n", info.LatestVersion)
			return
		default:
			return
		}
	}

	if openNow {
		if err := update.OpenBrowser(info.DownloadURL); err != nil {
			fmt.Printf("打开浏览器失败 (%v)，请手动访问：%s\n", err, info.DownloadURL)
		} else {
			fmt.Println("已打开浏览器前往 GitHub 下载。")
		}
		return
	}

	dst := strings.TrimSpace(*outPath)
	if dst == "" {
		name := info.AssetName
		if name == "" {
			name = update.MatchAssetName(update.KindCLI, runtime.GOOS, runtime.GOARCH)
		}
		dst = filepath.Join(".", name)
	}
	fmt.Printf("正在从 GitHub 下载到 %s ...\n", dst)
	dlCtx, dlCancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer dlCancel()
	lastPct := -1
	err = update.DownloadAsset(dlCtx, info.DownloadURL, dst, *proxyAddr, func(got, total int64) {
		if total > 0 {
			pct := int(got * 100 / total)
			if pct >= lastPct+10 || pct == 100 {
				lastPct = pct
				fmt.Printf("\r下载进度: %d%% (%s / %s)", pct, update.FormatSize(got), update.FormatSize(total))
			}
		}
	})
	fmt.Println()
	if err != nil {
		log.Fatalf("下载失败: %v", err)
	}
	fmt.Printf("下载完成：%s\n", dst)
}
