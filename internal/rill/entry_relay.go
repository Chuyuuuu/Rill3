package rill

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/metacubex/quic-go"
	mtls "github.com/metacubex/tls"
	"golang.org/x/crypto/chacha20poly1305"
)

// Zero-knowledge Multi-Entry Relay <-> Rill Core authenticated backhaul (TrafficSliver-Net model).
//
// Security properties:
//   - Entry Relays hold NO Rill Ed25519 master keys and NO outer TLS private keys.
//   - Backhaul uses XChaCha20-Poly1305 (192-bit nonce = 128-bit per-boot CSPRNG bootID || 64-bit seq)
//     with direction-separated HKDF subkeys, eliminating restart nonce-reuse completely.
//   - Wire header (24-byte nonce) is masked using AES-128 header protection keyed by the trailing
//     16-byte Poly1305 tag — zero plaintext magic ("RL4E"/"RL4T") and zero visible monotonic seq.
//   - Both UDP and TCP Core ingress enforce +/-60s timestamp freshness + per-(entryID, bootID)
//     16384-bit sliding ReplayFilter, and only update relayAddr[eid] on strictly advancing traffic
//     so replayed/spoofed packets can never hijack or blackhole an Entry Relay.

const (
	relayNonceLen      = chacha20poly1305.NonceSizeX // 24 bytes: bootID(16) || seq(8)
	relayInnerHdrLen   = 38                          // entryID(2) + flags(1) + rsv(1) + ip(16) + port(2) + ts(8) + seq(8)
	relayTCPFrameLen   = relayNonceLen + relayInnerHdrLen + chacha20poly1305.Overhead
	relayMaxBackhaul   = 2048
	relayMaxClockSkew  = 60 * time.Second
	relayReplayMaxKeys = 4096
	relayReplayIdleTTL = 5 * time.Minute
)

type relayCrypto struct {
	r2cUDP cipher.AEAD
	c2rUDP cipher.AEAD
	r2cTCP cipher.AEAD
	hp     cipher.Block
}

func deriveRelayCrypto(psk string) (*relayCrypto, error) {
	if strings.TrimSpace(psk) == "" {
		return nil, errors.New("rill relay: non-empty relay PSK is required")
	}
	derive := func(info string, n int) ([]byte, error) {
		return hkdf.Key(sha256.New, []byte(psk), []byte("rill4-relay-backhaul-v2"), info, n)
	}
	kR2C, err := derive("xchacha20poly1305-r2c-udp", chacha20poly1305.KeySize)
	if err != nil {
		return nil, err
	}
	kC2R, err := derive("xchacha20poly1305-c2r-udp", chacha20poly1305.KeySize)
	if err != nil {
		return nil, err
	}
	kTCP, err := derive("xchacha20poly1305-r2c-tcp", chacha20poly1305.KeySize)
	if err != nil {
		return nil, err
	}
	kHP, err := derive("aes128-hp", 16)
	if err != nil {
		return nil, err
	}
	aR2C, err := chacha20poly1305.NewX(kR2C)
	if err != nil {
		return nil, err
	}
	aC2R, err := chacha20poly1305.NewX(kC2R)
	if err != nil {
		return nil, err
	}
	aTCP, err := chacha20poly1305.NewX(kTCP)
	if err != nil {
		return nil, err
	}
	hp, err := aes.NewCipher(kHP)
	if err != nil {
		return nil, err
	}
	return &relayCrypto{
		r2cUDP: aR2C,
		c2rUDP: aC2R,
		r2cTCP: aTCP,
		hp:     hp,
	}, nil
}

func (rc *relayCrypto) maskNonce(pkt []byte) {
	if len(pkt) < relayNonceLen+16 {
		return
	}
	tag := pkt[len(pkt)-16:]
	var m1, m2, t2 [16]byte
	rc.hp.Encrypt(m1[:], tag)
	copy(t2[:], tag)
	t2[0] ^= 0x01
	rc.hp.Encrypt(m2[:], t2[:])
	for i := range 16 {
		pkt[i] ^= m1[i]
	}
	for i := range 8 {
		pkt[16+i] ^= m2[i]
	}
}

func (rc *relayCrypto) unmaskNonceInto(pkt []byte, nonce *[relayNonceLen]byte) bool {
	if len(pkt) < relayNonceLen+16 {
		return false
	}
	tag := pkt[len(pkt)-16:]
	var m1, m2, t2 [16]byte
	rc.hp.Encrypt(m1[:], tag)
	copy(t2[:], tag)
	t2[0] ^= 0x01
	rc.hp.Encrypt(m2[:], t2[:])
	for i := range 16 {
		nonce[i] = pkt[i] ^ m1[i]
	}
	for i := range 8 {
		nonce[16+i] = pkt[16+i] ^ m2[i]
	}
	return true
}

func encodeRelayInnerHeader(dst []byte, entryID uint16, clientAP netip.AddrPort, unixSec int64, seq uint64) {
	be.PutUint16(dst[0:2], entryID)
	addr := clientAP.Addr().Unmap()
	if addr.Is6() {
		dst[2] = 1
		a16 := addr.As16()
		copy(dst[4:20], a16[:])
	} else {
		dst[2] = 0
		clear(dst[4:20])
		a4 := addr.As4()
		copy(dst[16:20], a4[:])
	}
	dst[3] = 0
	be.PutUint16(dst[20:22], clientAP.Port())
	be.PutUint64(dst[22:30], uint64(unixSec))
	be.PutUint64(dst[30:38], seq)
}

func decodeRelayInnerHeader(src []byte) (entryID uint16, clientAP netip.AddrPort, unixSec int64, seq uint64, ok bool) {
	if len(src) < relayInnerHdrLen {
		return 0, netip.AddrPort{}, 0, 0, false
	}
	entryID = be.Uint16(src[0:2])
	if entryID == 0 {
		return 0, netip.AddrPort{}, 0, 0, false
	}
	port := be.Uint16(src[20:22])
	var addr netip.Addr
	if src[2]&1 != 0 {
		var a16 [16]byte
		copy(a16[:], src[4:20])
		addr = netip.AddrFrom16(a16).Unmap()
	} else {
		var a4 [4]byte
		copy(a4[:], src[16:20])
		addr = netip.AddrFrom4(a4)
	}
	unixSec = int64(be.Uint64(src[22:30]))
	seq = be.Uint64(src[30:38])
	return entryID, netip.AddrPortFrom(addr, port), unixSec, seq, true
}

func sealRelayPacket(rc *relayCrypto, aead cipher.AEAD, dst []byte, entryID uint16, bootID [16]byte, seq uint64, clientAP netip.AddrPort, payload []byte, now time.Time) ([]byte, error) {
	need := relayNonceLen + relayInnerHdrLen + len(payload) + aead.Overhead()
	if cap(dst) < need {
		dst = make([]byte, relayNonceLen, need)
	} else {
		dst = dst[:relayNonceLen]
	}
	copy(dst[0:16], bootID[:])
	be.PutUint64(dst[16:24], seq)

	var plainBuf [relayMaxBackhaul + relayInnerHdrLen]byte
	var plain []byte
	if relayInnerHdrLen+len(payload) <= len(plainBuf) {
		plain = plainBuf[:relayInnerHdrLen+len(payload)]
	} else {
		plain = make([]byte, relayInnerHdrLen+len(payload))
	}
	encodeRelayInnerHeader(plain[:relayInnerHdrLen], entryID, clientAP, now.Unix(), seq)
	copy(plain[relayInnerHdrLen:], payload)

	out := aead.Seal(dst[:relayNonceLen], dst[:relayNonceLen], plain, dst[:relayNonceLen])
	rc.maskNonce(out)
	return out, nil
}

func openRelayPacket(rc *relayCrypto, aead cipher.AEAD, dst, raw []byte, now time.Time) (entryID uint16, bootID [16]byte, seq uint64, clientAP netip.AddrPort, payload []byte, ok bool) {
	if len(raw) < relayNonceLen+relayInnerHdrLen+aead.Overhead() {
		return 0, bootID, 0, netip.AddrPort{}, nil, false
	}
	var nonce [relayNonceLen]byte
	if !rc.unmaskNonceInto(raw, &nonce) {
		return 0, bootID, 0, netip.AddrPort{}, nil, false
	}
	plain, err := aead.Open(dst[:0], nonce[:], raw[relayNonceLen:], nonce[:])
	if err != nil {
		return 0, bootID, 0, netip.AddrPort{}, nil, false
	}
	eid, ap, ts, innerSeq, valid := decodeRelayInnerHeader(plain)
	if !valid || innerSeq == 0 || innerSeq != be.Uint64(nonce[16:24]) {
		return 0, bootID, 0, netip.AddrPort{}, nil, false
	}
	skew := now.Unix() - ts
	maxSkew := int64(relayMaxClockSkew / time.Second)
	if skew < -maxSkew || skew > maxSkew {
		return 0, bootID, 0, netip.AddrPort{}, nil, false
	}
	copy(bootID[:], nonce[0:16])
	return eid, bootID, innerSeq, ap, plain[relayInnerHdrLen:], true
}

// --- Per-(EntryID, BootID) ReplayFilter & Anti-Hijack Tracker ---

type relayBootKey struct {
	entryID uint16
	bootID  [16]byte
}

type relayReplayEntry struct {
	filter   ReplayFilter
	maxSeq   uint64
	lastSeen time.Time
}

type relayReplayTable struct {
	mu           sync.Mutex
	entries      map[relayBootKey]*relayReplayEntry
	latestBoot   map[uint16][16]byte
	latestBootAt map[uint16]time.Time
	lastSweep    time.Time
}

func newRelayReplayTable() *relayReplayTable {
	return &relayReplayTable{
		entries:      make(map[relayBootKey]*relayReplayEntry, 16),
		latestBoot:   make(map[uint16][16]byte, 8),
		latestBootAt: make(map[uint16]time.Time, 8),
	}
}

// Accept checks (entryID, bootID, seq) against the sliding anti-replay window.
// Returns (accepted, isLatest) where isLatest is true only when this packet strictly advances
// the active boot session for entryID (preventing replayed/stale traffic from hijacking relayAddr).
func (t *relayReplayTable) Accept(entryID uint16, bootID [16]byte, seq uint64, now time.Time) (accepted bool, isLatest bool) {
	if entryID == 0 || seq == 0 {
		return false, false
	}
	key := relayBootKey{entryID: entryID, bootID: bootID}
	t.mu.Lock()
	defer t.mu.Unlock()

	if now.Sub(t.lastSweep) >= 60*time.Second || len(t.entries) >= relayReplayMaxKeys {
		t.lastSweep = now
		for k, e := range t.entries {
			if now.Sub(e.lastSeen) > relayReplayIdleTTL {
				delete(t.entries, k)
			}
		}
	}

	ent := t.entries[key]
	if ent == nil {
		if len(t.entries) >= relayReplayMaxKeys {
			return false, false
		}
		ent = &relayReplayEntry{}
		t.entries[key] = ent
	}
	if !ent.filter.Accept(seq) {
		return false, false
	}
	ent.lastSeen = now
	advanced := seq > ent.maxSeq
	if advanced {
		ent.maxSeq = seq
	}

	curBoot, hasBoot := t.latestBoot[entryID]
	if !hasBoot || curBoot == bootID {
		t.latestBoot[entryID] = bootID
		t.latestBootAt[entryID] = now
		return true, advanced
	}
	// A brand-new bootID (relay restart) takes over relayAddr only on a fresh sequence.
	if advanced && !now.Before(t.latestBootAt[entryID]) {
		t.latestBoot[entryID] = bootID
		t.latestBootAt[entryID] = now
		return true, true
	}
	return true, false
}

// --- Zero-Knowledge Edge Entry Relay ---

// EntryRelayConfig configures a stateless/zero-knowledge edge Entry Relay forwarding
// public UDP (QUIC/HTTP3) and/or TCP (HTTPS/HTTP2) client lanes to a backend Rill Core.
type EntryRelayConfig struct {
	EntryID     uint16 // Unique non-zero Entry identifier (1..65535)
	RelayPSK    string // Shared backhaul authentication & encryption key with Rill Core
	CoreUDPAddr string // Backend Rill Core UDP ingress address (e.g. "core.internal:9443")
	CoreTCPAddr string // Backend Rill Core TCP ingress address (e.g. "core.internal:9444")
}

// EntryRelay runs on an edge node (distinct ASN/IP) and forwards encrypted client lanes
// over an XChaCha20-Poly1305 authenticated backhaul to a shared backend Rill Core.
type EntryRelay struct {
	cfg      EntryRelayConfig
	rc       *relayCrypto
	bootID   [16]byte
	txSeq    atomic.Uint64
	tcpSeq   atomic.Uint64
	rxReplay *relayReplayTable
}

// NewEntryRelay validates cfg and initializes an EntryRelay.
func NewEntryRelay(cfg EntryRelayConfig) (*EntryRelay, error) {
	if cfg.EntryID == 0 {
		return nil, errors.New("rill relay: EntryID must be in 1..65535")
	}
	rc, err := deriveRelayCrypto(cfg.RelayPSK)
	if err != nil {
		return nil, err
	}
	var bootID [16]byte
	if _, err := rand.Read(bootID[:]); err != nil {
		return nil, err
	}
	return &EntryRelay{
		cfg:      cfg,
		rc:       rc,
		bootID:   bootID,
		rxReplay: newRelayReplayTable(),
	}, nil
}

// ServeUDP forwards public client UDP datagrams (QUIC/HTTP3) received on publicSock to CoreUDPAddr,
// and forwards authenticated backhaul replies from Core back to the exact client UDP endpoint.
func (r *EntryRelay) ServeUDP(ctx context.Context, publicSock *net.UDPConn) error {
	if strings.TrimSpace(r.cfg.CoreUDPAddr) == "" {
		return errors.New("rill relay: CoreUDPAddr is required for UDP forwarding")
	}
	coreAddr, err := net.ResolveUDPAddr("udp", r.cfg.CoreUDPAddr)
	if err != nil {
		return fmt.Errorf("resolve core UDP ingress %q: %w", r.cfg.CoreUDPAddr, err)
	}
	backhaul, err := net.DialUDP("udp", nil, coreAddr)
	if err != nil {
		return fmt.Errorf("dial core UDP ingress %q: %w", r.cfg.CoreUDPAddr, err)
	}
	tuneStdQUICSocket(publicSock)
	tuneStdQUICSocket(backhaul)

	go func() {
		<-ctx.Done()
		_ = publicSock.Close()
		_ = backhaul.Close()
	}()

	errCh := make(chan error, 2)

	// Public client -> Core backhaul.
	go func() {
		var rxBuf [relayMaxBackhaul]byte
		var txBuf [relayMaxBackhaul + 128]byte
		for {
			n, from, rerr := publicSock.ReadFromUDPAddrPort(rxBuf[:])
			if rerr != nil {
				errCh <- rerr
				return
			}
			if n == 0 {
				continue
			}
			seq := r.txSeq.Add(1)
			pkt, serr := sealRelayPacket(r.rc, r.rc.r2cUDP, txBuf[:0], r.cfg.EntryID, r.bootID, seq, from, rxBuf[:n], time.Now())
			if serr != nil {
				continue
			}
			_, _ = backhaul.Write(pkt)
		}
	}()

	// Core backhaul -> Public client.
	go func() {
		var rxBuf [relayMaxBackhaul + 128]byte
		var plainBuf [relayMaxBackhaul + relayInnerHdrLen]byte
		for {
			n, rerr := backhaul.Read(rxBuf[:])
			if rerr != nil {
				errCh <- rerr
				return
			}
			now := time.Now()
			eid, bootID, seq, clientAP, payload, ok := openRelayPacket(r.rc, r.rc.c2rUDP, plainBuf[:0], rxBuf[:n], now)
			if !ok || eid != r.cfg.EntryID || len(payload) == 0 {
				continue
			}
			if accepted, _ := r.rxReplay.Accept(eid, bootID, seq, now); !accepted {
				continue
			}
			_, _ = publicSock.WriteToUDPAddrPort(payload, clientAP)
		}
	}()

	select {
	case <-ctx.Done():
		return nil
	case err := <-errCh:
		if ctx.Err() != nil {
			return nil
		}
		return err
	}
}

// ServeTCP accepts public TLS 1.3 / HTTP/2 client TCP connections on publicLn, prepends an
// XChaCha20-Poly1305 authenticated Entry metadata preamble to CoreTCPAddr, and splices raw ciphertext bytes.
func (r *EntryRelay) ServeTCP(ctx context.Context, publicLn net.Listener) error {
	if strings.TrimSpace(r.cfg.CoreTCPAddr) == "" {
		return errors.New("rill relay: CoreTCPAddr is required for TCP forwarding")
	}
	go func() {
		<-ctx.Done()
		_ = publicLn.Close()
	}()
	for {
		cliConn, err := publicLn.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		go r.handleTCPClient(ctx, cliConn)
	}
}

func (r *EntryRelay) handleTCPClient(ctx context.Context, cliConn net.Conn) {
	defer cliConn.Close()
	if tc, ok := cliConn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	d := net.Dialer{Timeout: 5 * time.Second}
	coreConn, err := d.DialContext(ctx, "tcp", r.cfg.CoreTCPAddr)
	if err != nil {
		return
	}
	defer coreConn.Close()
	if tc, ok := coreConn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}

	var clientAP netip.AddrPort
	if ta, ok := cliConn.RemoteAddr().(*net.TCPAddr); ok {
		clientAP = ta.AddrPort()
	}
	if !clientAP.IsValid() {
		clientAP = netip.MustParseAddrPort("0.0.0.0:0")
	}

	var preambleBuf [relayTCPFrameLen]byte
	seq := r.tcpSeq.Add(1)
	preamble, err := sealRelayPacket(r.rc, r.rc.r2cTCP, preambleBuf[:0], r.cfg.EntryID, r.bootID, seq, clientAP, nil, time.Now())
	if err != nil {
		return
	}

	_ = coreConn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if _, err := coreConn.Write(preamble); err != nil {
		return
	}
	_ = coreConn.SetWriteDeadline(time.Time{})

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(coreConn, cliConn)
		if tc, ok := coreConn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(cliConn, coreConn)
		if tc, ok := cliConn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	wg.Wait()
}

// --- Backend Rill Core Multi-Entry Ingress ---

// coreIngressPeerAddr uniquely identifies a client lane arriving through Entry Relay entryID.
type coreIngressPeerAddr struct {
	entryID  uint16
	clientAP netip.AddrPort
}

func (a coreIngressPeerAddr) Network() string { return "udp" }
func (a coreIngressPeerAddr) String() string {
	return fmt.Sprintf("e%d:%s", a.entryID, a.clientAP.String())
}
func (a coreIngressPeerAddr) EntryID() uint16                { return a.entryID }
func (a coreIngressPeerAddr) ClientAddrPort() netip.AddrPort { return a.clientAP }

type queuedCoreIngressPkt struct {
	data []byte
	peer coreIngressPeerAddr
}

// coreIngressPacketConn adapts an authenticated multi-entry UDP backhaul socket into a
// standard net.PacketConn consumed directly by quic.Transport + HTTP/3 MASQUE on Rill Core.
type coreIngressPacketConn struct {
	sock        *net.UDPConn
	rc          *relayCrypto
	bootID      [16]byte
	txSeq       atomic.Uint64
	rxReplay    *relayReplayTable
	realityGate *quicRealityGate

	queueMu      sync.Mutex
	realityQueue []queuedCoreIngressPkt

	relayMu   sync.RWMutex
	relayAddr map[uint16]netip.AddrPort
}

func newCoreIngressPacketConn(sock *net.UDPConn, relayPSK string) (*coreIngressPacketConn, error) {
	rc, err := deriveRelayCrypto(relayPSK)
	if err != nil {
		return nil, err
	}
	var bootID [16]byte
	if _, err := rand.Read(bootID[:]); err != nil {
		return nil, err
	}
	tuneStdQUICSocket(sock)
	return &coreIngressPacketConn{
		sock:      sock,
		rc:        rc,
		bootID:    bootID,
		rxReplay:  newRelayReplayTable(),
		relayAddr: make(map[uint16]netip.AddrPort, 8),
	}, nil
}

func (c *coreIngressPacketConn) popRealityPkt() (queuedCoreIngressPkt, bool) {
	c.queueMu.Lock()
	if len(c.realityQueue) == 0 {
		c.queueMu.Unlock()
		return queuedCoreIngressPkt{}, false
	}
	q := c.realityQueue[0]
	copy(c.realityQueue, c.realityQueue[1:])
	c.realityQueue[len(c.realityQueue)-1] = queuedCoreIngressPkt{}
	c.realityQueue = c.realityQueue[:len(c.realityQueue)-1]
	c.queueMu.Unlock()
	return q, true
}

func (c *coreIngressPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	var raw [relayMaxBackhaul + 128]byte
	var plain [relayMaxBackhaul + relayInnerHdrLen]byte
	for {
		if q, ok := c.popRealityPkt(); ok {
			return copy(p, q.data), q.peer, nil
		}
		n, from, err := c.sock.ReadFromUDPAddrPort(raw[:])
		if err != nil {
			return 0, nil, err
		}
		now := time.Now()
		eid, bootID, seq, clientAP, payload, ok := openRelayPacket(c.rc, c.rc.r2cUDP, plain[:0], raw[:n], now)
		if !ok || len(payload) == 0 {
			continue
		}
		accepted, isLatest := c.rxReplay.Accept(eid, bootID, seq, now)
		if !accepted {
			continue
		}
		if isLatest {
			c.relayMu.RLock()
			cur := c.relayAddr[eid]
			c.relayMu.RUnlock()
			if cur != from {
				c.relayMu.Lock()
				c.relayAddr[eid] = from
				c.relayMu.Unlock()
			}
		}
		if c.realityGate != nil {
			sendBack := func(out []byte, to netip.AddrPort) {
				_, _ = c.writeToRelay(out, coreIngressPeerAddr{entryID: eid, clientAP: to})
			}
			deliver, intercepted := c.realityGate.InspectPacketFunc(sendBack, payload, clientAP)
			if intercepted {
				continue
			}
			if len(deliver) > 0 {
				peer := coreIngressPeerAddr{entryID: eid, clientAP: clientAP}
				if len(deliver) > 1 {
					c.queueMu.Lock()
					for _, dp := range deliver[1:] {
						c.realityQueue = append(c.realityQueue, queuedCoreIngressPkt{data: dp, peer: peer})
					}
					c.queueMu.Unlock()
				}
				return copy(p, deliver[0]), peer, nil
			}
		}
		copied := copy(p, payload)
		return copied, coreIngressPeerAddr{entryID: eid, clientAP: clientAP}, nil
	}
}

func (c *coreIngressPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	peer, ok := addr.(coreIngressPeerAddr)
	if !ok {
		return 0, errors.New("rill core ingress: invalid peer address type")
	}
	if c.realityGate != nil && len(p) >= 7 && p[0]&0x80 != 0 {
		c.realityGate.ObserveServerOutbound(peer.clientAP, p)
	}
	return c.writeToRelay(p, peer)
}

func (c *coreIngressPacketConn) writeToRelay(p []byte, peer coreIngressPeerAddr) (int, error) {
	c.relayMu.RLock()
	relayAP := c.relayAddr[peer.entryID]
	c.relayMu.RUnlock()
	if !relayAP.IsValid() {
		return 0, errors.New("rill core ingress: unknown entry relay address")
	}
	var txBuf [relayMaxBackhaul + 128]byte
	seq := c.txSeq.Add(1)
	sealed, err := sealRelayPacket(c.rc, c.rc.c2rUDP, txBuf[:0], peer.entryID, c.bootID, seq, peer.clientAP, p, time.Now())
	if err != nil {
		return 0, err
	}
	if _, err := c.sock.WriteToUDPAddrPort(sealed, relayAP); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *coreIngressPacketConn) Close() error                       { return c.sock.Close() }
func (c *coreIngressPacketConn) LocalAddr() net.Addr                { return c.sock.LocalAddr() }
func (c *coreIngressPacketConn) SetDeadline(t time.Time) error      { return c.sock.SetDeadline(t) }
func (c *coreIngressPacketConn) SetReadDeadline(t time.Time) error  { return c.sock.SetReadDeadline(t) }
func (c *coreIngressPacketConn) SetWriteDeadline(t time.Time) error { return c.sock.SetWriteDeadline(t) }

// ServeCoreIngressUDP accepts authenticated multi-entry UDP backhaul traffic on sock and
// feeds all Entry Relays into Rill Core's unified Session table (supporting both HTTP/3 MASQUE
// and standard QUIC with per-Entry BottleneckGroup isolation).
func (s *Server) ServeCoreIngressUDP(sock *net.UDPConn, relayPSK string) error {
	s.ensureRuntimeInit()
	id := s.primaryIdentity()
	if id == nil {
		return errors.New("rill server requires Identity or Peers")
	}
	ic, err := newCoreIngressPacketConn(sock, relayPSK)
	if err != nil {
		return err
	}
	defer ic.Close()
	if qGate, gerr := s.getQuicRealityGate(); gerr != nil {
		return gerr
	} else if qGate != nil {
		ic.realityGate = qGate
	}

	cp, err := s.getCertProvider()
	if err != nil {
		return err
	}
	if err := cp.StartACMEHTTP(s.ctx); err != nil {
		return err
	}
	baseTLSConf := cp.buildQUICTLSConfig()
	tlsConf := baseTLSConf.Clone()
	quicConf := defaultStdQUICConfig()
	// Account for 78B XChaCha20-Poly1305 backhaul encapsulation so packets never fragment on 1492B PPPoE links.
	quicConf.InitialPacketSize = 1200
	quicConf.DisablePathMTUDiscovery = true

	srvCIDLen := stdQUICServerConnIDLen
	if s.useRealityGate() {
		// Restrict to QUIC v1 so QUIC v2 (0x6b3343cf) or future Long Header Initials can never
		// bypass the v1 REALITY gate when originating from an already-admitted peer IP.
		quicConf.Versions = []quic.Version{quic.Version1}
		donorProf := s.getRealityDonorProfile()
		srvCIDLen = donorProf.effectiveQUICServerCIDLen()
		tlsConf.GetConfigForClient = func(chi *mtls.ClientHelloInfo) (*mtls.Config, error) {
			ctx := chi.Context()
			if ctx == nil {
				ctx = s.ctx
			}
			sleepWithContext(ctx, donorProf.quicPaceDelay())
			return baseTLSConf.Clone(), nil
		}
	}

	tr := &quic.Transport{Conn: ic, ConnectionIDLength: srvCIDLen}
	ln, err := tr.Listen(tlsConf, quicConf)
	if err != nil {
		_ = tr.Close()
		return fmt.Errorf("core ingress quic listen: %w", err)
	}
	defer func() {
		_ = ln.Close()
		_ = tr.Close()
	}()

	var masqueSrv *masqueQUICServer
	if s.useMasqueQUIC() {
		masqueSrv = newMasqueQUICServer(s)
	}

	ctx := s.ctx
	for {
		conn, aerr := ln.Accept(ctx)
		if aerr != nil {
			if ctx.Err() != nil {
				return nil
			}
			return aerr
		}
		var eid uint16
		var isV6 bool
		if peer, ok := conn.RemoteAddr().(coreIngressPeerAddr); ok {
			eid = peer.entryID
			isV6 = peer.clientAP.Addr().Unmap().Is6()
		}
		if masqueSrv != nil {
			go masqueSrv.serveConn(ctx, conn, nil, isV6, eid)
		} else {
			go s.handleCoreIngressLegacyQUICConn(ctx, conn, eid, isV6)
		}
	}
}

func (s *Server) handleCoreIngressLegacyQUICConn(ctx context.Context, conn *quic.Conn, entryID uint16, isV6 bool) {
	cubicMode := strings.EqualFold(s.Options.QuicCC, "cubic")
	var qcc *rillQuicCC
	if !cubicMode {
		qcc = newRillQuicCC()
		conn.SetCongestionControl(qcc)
	}
	authCtx, authCancel := context.WithTimeout(ctx, 5*time.Second)
	str, err := conn.AcceptStream(authCtx)
	authCancel()
	if err != nil {
		_ = conn.CloseWithError(h3ErrNoError, "")
		return
	}
	_ = str.SetDeadline(time.Now().Add(5 * time.Second))

	var raw [stdAuthReqLen]byte
	if _, err := io.ReadFull(str, raw[:]); err != nil {
		_ = str.Close()
		_ = conn.CloseWithError(h3ErrNoError, "")
		return
	}
	tlsState := conn.ConnectionState().TLS
	if tlsState.DidResume {
		_ = str.Close()
		_ = conn.CloseWithError(h3ErrNoError, "")
		return
	}
	req, verr := verifyStdAuthReq(stdAuthMagicQUIC, s.peerRegistry(), tlsState.ExportKeyingMaterial, raw[:])
	if verr != nil {
		_ = str.Close()
		_ = conn.CloseWithError(h3ErrNoError, "")
		return
	}
	if req.Flags&stdAuthFlagFast1RTT != 0 {
		var discard [stdFast1RTTMetaLen]byte
		if _, merr := io.ReadFull(str, discard[:]); merr != nil {
			_ = str.Close()
			_ = conn.CloseWithError(h3ErrNoError, "")
			return
		}
	}

	var remoteAP netip.AddrPort
	if peer, ok := conn.RemoteAddr().(coreIngressPeerAddr); ok {
		remoteAP = peer.clientAP
	}
	sess, laneID := s.admitStdSession(req)
	if sess == nil {
		_ = str.Close()
		_ = conn.CloseWithError(h3ErrNoError, "")
		return
	}
	pump := newQuicLanePump(conn, nil, nil, sess, nil, cubicMode)
	lane := sess.AddStdQUICLaneWithEntry(laneID, randomUint64(), remoteAP, isV6, entryID, 0, 1200, pump.send, pump.sendBatch, pump.canSend, pump.close)
	if lane == nil {
		pump.close()
		_ = str.Close()
		return
	}
	pump.lane = lane
	if qcc != nil {
		qcc.attachLane(lane)
		seedLaneSRTTFromQCC(sess, lane, qcc)
	}
	pump.start()

	respFlags := req.Flags &^ stdAuthFlagFast1RTT
	resp := encodeStdAuthResp(0, respFlags, sess.sessionID, lane.id)
	if _, werr := str.Write(resp[:]); werr != nil {
		sess.removeUnconfirmedLane(lane)
		pump.close()
		if !req.isJoin() {
			sess.Close()
		}
		return
	}
	_ = str.Close()
}

type coreIngressTCPConn struct {
	net.Conn
	entryID  uint16
	clientAP netip.AddrPort
}

func (c *coreIngressTCPConn) EntryID() uint16 { return c.entryID }
func (c *coreIngressTCPConn) RemoteAddr() net.Addr {
	if c.clientAP.IsValid() {
		return net.TCPAddrFromAddrPort(c.clientAP)
	}
	return c.Conn.RemoteAddr()
}

const (
	coreIngressTCPMaxPending = 256
	coreIngressTCPReadyCap   = 128
)

type coreIngressTCPListener struct {
	ln        net.Listener
	rc        *relayCrypto
	rxReplay  *relayReplayTable
	ready     chan net.Conn
	errReady  chan struct{}
	acceptErr error
	done      chan struct{}
	sem       chan struct{}
	closeOnce sync.Once
}

func newCoreIngressTCPListener(ln net.Listener, rc *relayCrypto) *coreIngressTCPListener {
	l := &coreIngressTCPListener{
		ln:       ln,
		rc:       rc,
		rxReplay: newRelayReplayTable(),
		ready:    make(chan net.Conn, coreIngressTCPReadyCap),
		errReady: make(chan struct{}),
		done:     make(chan struct{}),
		sem:      make(chan struct{}, coreIngressTCPMaxPending),
	}
	go l.acceptLoop()
	return l
}

func (l *coreIngressTCPListener) acceptLoop() {
	for {
		raw, err := l.ln.Accept()
		if err != nil {
			l.acceptErr = err
			close(l.errReady)
			return
		}
		select {
		case <-l.done:
			_ = raw.Close()
			return
		case l.sem <- struct{}{}:
			go l.verifyConn(raw)
		default:
			// Pending preamble verification saturated: shed excess connections instead of HoL blocking.
			_ = raw.Close()
		}
	}
}

func (l *coreIngressTCPListener) verifyConn(raw net.Conn) {
	defer func() { <-l.sem }()
	if tc, ok := raw.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	_ = raw.SetReadDeadline(time.Now().Add(5 * time.Second))
	var preamble [relayTCPFrameLen]byte
	if _, err := io.ReadFull(raw, preamble[:]); err != nil {
		_ = raw.Close()
		return
	}
	_ = raw.SetReadDeadline(time.Time{})
	now := time.Now()
	var plainBuf [relayInnerHdrLen]byte
	eid, bootID, seq, clientAP, _, ok := openRelayPacket(l.rc, l.rc.r2cTCP, plainBuf[:0], preamble[:], now)
	if !ok {
		_ = raw.Close()
		return
	}
	if accepted, _ := l.rxReplay.Accept(eid, bootID, seq, now); !accepted {
		_ = raw.Close()
		return
	}
	conn := &coreIngressTCPConn{Conn: raw, entryID: eid, clientAP: clientAP}
	select {
	case <-l.done:
		_ = raw.Close()
		return
	case <-l.errReady:
		_ = raw.Close()
		return
	default:
	}
	select {
	case l.ready <- conn:
		select {
		case <-l.done:
			select {
			case c := <-l.ready:
				_ = c.Close()
			default:
			}
		default:
		}
	case <-l.done:
		_ = raw.Close()
	case <-l.errReady:
		_ = raw.Close()
	}
}

func (l *coreIngressTCPListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ready:
		return c, nil
	default:
	}
	select {
	case c := <-l.ready:
		return c, nil
	case <-l.errReady:
		return nil, l.acceptErr
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *coreIngressTCPListener) Close() error {
	var err error
	l.closeOnce.Do(func() {
		close(l.done)
		err = l.ln.Close()
		for {
			select {
			case c := <-l.ready:
				_ = c.Close()
			default:
				return
			}
		}
	})
	return err
}

func (l *coreIngressTCPListener) Addr() net.Addr { return l.ln.Addr() }

// ServeCoreIngressTCP wraps a TCP listener to authenticate multi-entry Entry Relay preambles
// and serves them through Rill Core's standard ServeRealityTCP (HTTP/2 HTTPT or legacy TLS).
func (s *Server) ServeCoreIngressTCP(ln net.Listener, relayPSK, fallbackAddr string) error {
	rc, err := deriveRelayCrypto(relayPSK)
	if err != nil {
		return err
	}
	return s.ServeRealityTCP(newCoreIngressTCPListener(ln, rc), fallbackAddr)
}

var _ *mtls.Config // keep mtls import explicit if needed
