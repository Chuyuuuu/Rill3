package rill

import (
	"crypto/ed25519"
	"sync"
)

// MultiIdentity holds a server's own Ed25519 key plus one or more authorized client identities,
// each with a cryptographically isolated Static-Static X25519 ObfsKey & HPBlock.
// Leaking or compromising one client never exposes another client's credentials or traffic keys.
type MultiIdentity struct {
	mu    sync.RWMutex
	peers []*PeerIdentity
}

type PeerIdentity struct {
	Name string
	ID   *Identity
}

func NewMultiIdentity(primary *Identity) *MultiIdentity {
	m := &MultiIdentity{}
	if primary != nil {
		m.peers = append(m.peers, &PeerIdentity{Name: "default", ID: primary})
	}
	return m
}

func (m *MultiIdentity) AddPeer(name string, serverPriv ed25519.PrivateKey, clientPub ed25519.PublicKey, psk string) (*Identity, error) {
	id, err := NewIdentityFromKeys(true, serverPriv, clientPub, psk)
	if err != nil {
		return nil, err
	}
	m.mu.Lock()
	m.peers = append(m.peers, &PeerIdentity{Name: name, ID: id})
	m.mu.Unlock()
	return id, nil
}

func (m *MultiIdentity) Peers() []*PeerIdentity {
	m.mu.RLock()
	out := append([]*PeerIdentity(nil), m.peers...)
	m.mu.RUnlock()
	return out
}
