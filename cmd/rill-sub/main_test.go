package main

import (
	"crypto/x509"
	"net"
	"path/filepath"
	"testing"
	"time"
)

func TestIPGuardBanAndRateLimit(t *testing.T) {
	g := newIPGuard()
	now := time.Unix(1_700_000_000, 0)

	for i := 0; i < 4; i++ {
		if g.recordFail("203.0.113.5", now.Add(time.Duration(i)*time.Second)) {
			t.Fatalf("unexpected ban on attempt %d", i+1)
		}
		if g.isBanned("203.0.113.5", now.Add(time.Duration(i)*time.Second)) {
			t.Fatalf("IP should not be banned yet on attempt %d", i+1)
		}
	}
	if !g.recordFail("203.0.113.5", now.Add(5*time.Second)) {
		t.Fatalf("expected 5th failed probe to ban IP")
	}
	if !g.isBanned("203.0.113.5", now.Add(10*time.Minute)) {
		t.Fatalf("expected IP to remain banned for 30 minutes")
	}
	if g.isBanned("203.0.113.5", now.Add(31*time.Minute)) {
		t.Fatalf("expected IP ban to expire after 30 minutes")
	}

	// Valid request rate limit (12/min).
	for i := 0; i < 12; i++ {
		if !g.allowValid("198.51.100.7", now.Add(time.Duration(i)*time.Second)) {
			t.Fatalf("expected valid request %d to be allowed", i+1)
		}
	}
	if g.allowValid("198.51.100.7", now.Add(20*time.Second)) {
		t.Fatalf("expected 13th request within 1 minute to be rate-limited")
	}
	if !g.allowValid("198.51.100.7", now.Add(90*time.Second)) {
		t.Fatalf("expected request after 1-minute window to be allowed")
	}
}

func TestEnsureSelfSignedTLSAndReuse(t *testing.T) {
	tmp := t.TempDir()
	certPath := filepath.Join(tmp, "tls.crt")
	keyPath := filepath.Join(tmp, "tls.key")

	cert1, fp1, err := ensureSelfSignedTLS(certPath, keyPath, "203.0.113.10")
	if err != nil {
		t.Fatalf("ensureSelfSignedTLS generate: %v", err)
	}
	if len(fp1) != 64 {
		t.Fatalf("expected 64-hex sha256 fingerprint, got %q", fp1)
	}
	leaf, err := x509.ParseCertificate(cert1.Certificate[0])
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	if len(leaf.IPAddresses) != 1 || !leaf.IPAddresses[0].Equal(net.ParseIP("203.0.113.10")) {
		t.Fatalf("expected IP SAN 203.0.113.10, got %v", leaf.IPAddresses)
	}

	// Second call reuses existing cert/key with identical fingerprint.
	_, fp2, err := ensureSelfSignedTLS(certPath, keyPath, "203.0.113.10")
	if err != nil {
		t.Fatalf("ensureSelfSignedTLS reuse: %v", err)
	}
	if fp2 != fp1 {
		t.Fatalf("expected reused cert fingerprint %s, got %s", fp1, fp2)
	}
}
