//go:build unix

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestAndroidBindSocket_SCMRightsRoundTrip(t *testing.T) {
	// Keep the AF_UNIX socket path short for macOS/Darwin's 104-byte sockaddr_un.sun_path limit.
	tmpDir, err := os.MkdirTemp("/tmp", "rillbind-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(tmpDir) })
	sockPath := filepath.Join(tmpDir, "b.sock")
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: sockPath, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	gotTagCh := make(chan string, 1)
	gotFDCh := make(chan int, 1)
	go func() {
		uc, aerr := ln.AcceptUnix()
		if aerr != nil {
			return
		}
		defer uc.Close()
		buf := make([]byte, 128)
		oob := make([]byte, syscall.CmsgSpace(4))
		n, oobn, _, _, rerr := uc.ReadMsgUnix(buf, oob)
		if rerr != nil || n < 2 {
			_, _ = uc.Write([]byte{0})
			return
		}
		nameLen := int(buf[0])
		if 1+nameLen > n {
			_, _ = uc.Write([]byte{0})
			return
		}
		tag := string(buf[1 : 1+nameLen])
		msgs, perr := syscall.ParseSocketControlMessage(oob[:oobn])
		if perr != nil || len(msgs) == 0 {
			_, _ = uc.Write([]byte{0})
			return
		}
		fds, ferr := syscall.ParseUnixRights(&msgs[0])
		if ferr != nil || len(fds) == 0 {
			_, _ = uc.Write([]byte{0})
			return
		}
		fd := fds[0]
		_ = syscall.Close(fd)
		gotTagCh <- tag
		gotFDCh <- fd
		_, _ = uc.Write([]byte{1})
	}()

	u, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()

	raw, err := u.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var bindErr error
	if err := raw.Control(func(fd uintptr) {
		bindErr = androidBindSocket(sockPath, "cellular", fd)
	}); err != nil {
		t.Fatal(err)
	}
	if bindErr != nil {
		t.Fatalf("androidBindSocket failed: %v", bindErr)
	}
	if tag := <-gotTagCh; tag != "cellular" {
		t.Fatalf("received iface tag %q, want %q", tag, "cellular")
	}
	if fd := <-gotFDCh; fd < 0 {
		t.Fatalf("received invalid fd %d", fd)
	}
}

func TestAndroidEngine_MultihomeEndpoint(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	eng := newAndroidEngine(ctx, "tok-123", newLogRing(32, nil), "223.5.5.5:53")
	eng.SetBindSocketPath("/tmp/test-bind.sock")

	body, _ := json.Marshal(map[string]any{
		"interfaces":    []string{"wifi", "cellular"},
		"bootstrap_dns": "119.29.29.29",
	})
	req := httptest.NewRequest(http.MethodPost, "/api/multihome", bytes.NewReader(body))
	req.Header.Set("X-Rill-Token", "tok-123")
	rec := httptest.NewRecorder()
	eng.httpHandler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/multihome status=%d body=%s", rec.Code, rec.Body.String())
	}

	eng.mu.Lock()
	gotIfaces := append([]string(nil), eng.activeIfaces...)
	gotDNS := eng.directDNS
	eng.mu.Unlock()
	if len(gotIfaces) != 2 || gotIfaces[0] != "wifi" || gotIfaces[1] != "cellular" {
		t.Fatalf("activeIfaces=%v, want [wifi cellular]", gotIfaces)
	}
	if gotDNS != "119.29.29.29:53" {
		t.Fatalf("directDNS=%q, want 119.29.29.29:53", gotDNS)
	}
	_ = os.ErrNotExist
}
