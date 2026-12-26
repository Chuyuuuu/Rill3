package rill

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

func TestEncryptDecryptSubscriptionRoundTrip(t *testing.T) {
	payload := []byte(`{"active":"fr","nodes":{"fr":{"server":"192.0.2.10:8443"}}}`)
	path := "/k9mX4pQ2vR8nL5tW7jB3cF6hZ1yD0sA9eU4gK2xM8vP5qN7rT3bH6wJ1cL4zY8fE"
	salt := "my-exclusive-salt-2026"

	enc1, err := EncryptSubscription(payload, path, salt)
	if err != nil {
		t.Fatalf("EncryptSubscription: %v", err)
	}
	enc2, err := EncryptSubscription(payload, path, salt)
	if err != nil {
		t.Fatalf("EncryptSubscription(2): %v", err)
	}
	if !IsEncryptedSubscription(enc1) {
		t.Fatalf("expected RILLSUB1 prefix, got %q", enc1[:min(20, len(enc1))])
	}
	if enc1 == enc2 {
		t.Fatalf("expected fresh random salt/nonce per encryption")
	}
	if strings.Contains(enc1, "192.0.2.10") || strings.Contains(enc1, "nodes") {
		t.Fatalf("plaintext leaked into encrypted envelope")
	}

	got, err := DecryptSubscription(enc1, path, salt)
	if err != nil {
		t.Fatalf("DecryptSubscription: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("plaintext mismatch: got %q, want %q", got, payload)
	}

	// Missing salt must return ErrSubSaltRequired.
	if _, err := DecryptSubscription(enc1, path, ""); !errors.Is(err, ErrSubSaltRequired) {
		t.Fatalf("expected ErrSubSaltRequired, got %v", err)
	}
	// Wrong salt must fail AEAD auth.
	if _, err := DecryptSubscription(enc1, path, "wrong-salt"); !errors.Is(err, ErrSubDecryptFailed) {
		t.Fatalf("expected ErrSubDecryptFailed on wrong salt, got %v", err)
	}
	// Wrong URL path must fail AEAD auth (path-bound anti-theft).
	if _, err := DecryptSubscription(enc1, "/different-path", salt); !errors.Is(err, ErrSubDecryptFailed) {
		t.Fatalf("expected ErrSubDecryptFailed on wrong path, got %v", err)
	}
	// Tampering with ciphertext must fail AEAD auth.
	tampered := enc1[:len(enc1)-2] + "AA"
	if tampered == enc1 {
		tampered = enc1[:len(enc1)-2] + "BB"
	}
	if _, err := DecryptSubscription(tampered, path, salt); !errors.Is(err, ErrSubDecryptFailed) {
		t.Fatalf("expected ErrSubDecryptFailed on tampered payload, got %v", err)
	}

	// Path-only (empty user salt) mode also round-trips cleanly.
	encPathOnly, err := EncryptSubscription(payload, path, "")
	if err != nil {
		t.Fatalf("EncryptSubscription(path-only): %v", err)
	}
	got2, err := DecryptSubscription(encPathOnly, path, "")
	if err != nil || !bytes.Equal(got2, payload) {
		t.Fatalf("path-only decrypt failed: err=%v got=%q", err, got2)
	}
}
