package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"runtime/debug"
	"strings"
	"sync"
	"syscall"
	"time"
)

var (
	bootstrapDNSMu sync.RWMutex
	bootstrapDNS   = []string{"223.5.5.5:53", "119.29.29.29:53", "1.1.1.1:53", "8.8.8.8:53"}
)

func setAndroidBootstrapDNS(spec string) {
	var list []string
	for _, p := range strings.Split(spec, ",") {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		list = append(list, normalizeDNSAddr(p))
	}
	list = append(list, "223.5.5.5:53", "119.29.29.29:53", "1.1.1.1:53", "8.8.8.8:53")
	bootstrapDNSMu.Lock()
	bootstrapDNS = list
	bootstrapDNSMu.Unlock()
}

// installAndroidResolver replaces net.DefaultResolver because Android has no /etc/resolv.conf
// for CGO_ENABLED=0 pure-Go binaries. Every domain lookup cleanly queries Android's active
// link DNS servers with fallback to reliable public resolvers.
func installAndroidResolver() {
	net.DefaultResolver = &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			bootstrapDNSMu.RLock()
			servers := append([]string(nil), bootstrapDNS...)
			bootstrapDNSMu.RUnlock()

			d := &net.Dialer{Timeout: 3 * time.Second}
			var lastErr error
			for _, srv := range servers {
				c, err := d.DialContext(ctx, network, srv)
				if err == nil {
					return c, nil
				}
				lastErr = err
			}
			return nil, lastErr
		},
	}
}

func randomHexToken(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func main() {
	// Keep Android core well under mobile background memory ceilings.
	if os.Getenv("GOGC") == "" {
		debug.SetGCPercent(35)
	}
	if os.Getenv("GOMEMLIMIT") == "" {
		debug.SetMemoryLimit(40 << 20)
	}

	ctrlAddr := flag.String("ctrl", "127.0.0.1:0", "loopback HTTP control API listen address")
	tunSock := flag.String("tun-sock", "", "Unix domain socket path for Android VpnService SCM_RIGHTS TUN fd handoff")
	bindSock := flag.String("bind-sock", "", "Unix domain socket path for Android VpnService Network.bindSocket multihoming")
	readyFile := flag.String("ready-file", "", "optional path to write JSON {addr, token, pid} once ready")
	tokenFlag := flag.String("token", "", "optional shared auth token (auto-generated if empty)")
	bootDNS := flag.String("bootstrap-dns", "", "comma-separated Android link DNS servers")
	flag.Parse()

	if *bootDNS != "" {
		setAndroidBootstrapDNS(*bootDNS)
	}
	installAndroidResolver()

	logs := newLogRing(400, os.Stderr)
	log.SetOutput(logs)
	log.SetFlags(log.Ldate | log.Ltime)

	tok := strings.TrimSpace(*tokenFlag)
	if tok == "" {
		tok = randomHexToken(16)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	firstDirectDNS := "223.5.5.5:53"
	if *bootDNS != "" {
		if p := strings.TrimSpace(strings.Split(*bootDNS, ",")[0]); p != "" {
			firstDirectDNS = normalizeDNSAddr(p)
		}
	}
	eng := newAndroidEngine(ctx, tok, logs, firstDirectDNS)
	eng.SetBindSocketPath(*bindSock)

	if *tunSock != "" {
		if _, err := startTunFDServer(ctx, *tunSock, eng); err != nil {
			log.Fatalf("start TUN fd socket %s: %v", *tunSock, err)
		}
		log.Printf("TUN fd handoff socket ready at %s", *tunSock)
	}

	ln, err := net.Listen("tcp", *ctrlAddr)
	if err != nil {
		log.Fatalf("listen ctrl %s: %v", *ctrlAddr, err)
	}
	srv := &http.Server{
		Handler:           eng.httpHandler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	readyPayload := struct {
		Addr    string `json:"addr"`
		Token   string `json:"token"`
		TunSock string `json:"tun_sock,omitempty"`
		PID     int    `json:"pid"`
	}{
		Addr:    ln.Addr().String(),
		Token:   tok,
		TunSock: *tunSock,
		PID:     os.Getpid(),
	}
	if *readyFile != "" {
		if raw, merr := json.Marshal(readyPayload); merr == nil {
			tmp := *readyFile + ".tmp"
			if werr := os.WriteFile(tmp, raw, 0600); werr == nil {
				_ = os.Rename(tmp, *readyFile)
			}
		}
	}
	fmt.Printf("READY %s %s\n", readyPayload.Addr, readyPayload.Token)
	log.Printf("Rill/4 Android core listening on %s", readyPayload.Addr)

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigCh
		log.Printf("shutting down Rill/4 Android core")
		eng.Disconnect()
		cancel()
		shutCtx, shutCancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer shutCancel()
		_ = srv.Shutdown(shutCtx)
	}()

	if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
		log.Fatalf("ctrl http serve: %v", err)
	}
}
