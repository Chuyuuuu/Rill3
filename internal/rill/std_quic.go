package rill

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/metacubex/quic-go"
	"github.com/metacubex/quic-go/congestion"
	"github.com/metacubex/quic-go/monotime"
	"github.com/metacubex/quic-go/qlog"
	"github.com/metacubex/quic-go/qlogwriter"
	mtls "github.com/metacubex/tls"
)

const (
	stdAuthVersion         byte = 4
	stdAuthFlagPathJoin    byte = 1 << 0
	stdAuthFlagFast1RTT    byte = 1 << 1 // Upgrade 1-RTT datagram data plane to zero-copy RFC 9001 fast path
	stdAuthReqLen               = 92     // magic(4) + ver(1) + flags(1) + lanes(1) + rsv(1) + sessID(8) + laneID(4) + joinSeq(8) + ed25519Sig(64)
	stdAuthRespLen              = 20     // magic(4) + status(1) + flags(1) + rsv(2) + sessID(8) + laneID(4)
	stdAuthExporterLbl          = "EXPORTER-rill-v3-auth"
	stdQUICInitialMTU           = 1252
	stdQUICMaxMTU               = 1452
	stdQUICServerConnIDLen      = 4  // Client->Server uplink & QUIC ACKs use minimal 4B DCID (saves 14B on every uplink packet & ACK, leaves 14B room for piggybacked ACKs)
	stdQUICClientConnIDLen      = 18 // Server->Client downlink uses 18B DCID: 1+18+2+3+(MTU-40)+16 == MTU -> enables quic-go native UDP GSO!
	stdQUICTxBatchCap           = 16 // bounded batch queue (backpressure at <3 batches -> <3ms queue, zero bufferbloat, 13-batch headroom for control/HARQ)
	h3ErrNoError                = quic.ApplicationErrorCode(0x100)
)

var (
	stdAuthMagicQUIC = [4]byte{'R', 'L', '3', 'Q'}
	stdAuthMagicTCP  = [4]byte{'R', 'L', '3', 'T'}
	stdAuthMagicResp = [4]byte{'R', 'L', '3', 'A'}
)

// serverCertDER returns a cached standard self-signed X.509 Ed25519 certificate for sni.
func (id *Identity) serverCertDER(sni string) ([]byte, error) {
	return id.serverCertDERWithPad(sni, 0)
}

// serverCertDERWithPad generates a self-signed Ed25519 X.509 leaf certificate for sni.
// When targetBytes > 0 (REALITY mode), attaches a random non-critical X.509 extension so
// the DER size matches the donor website's certificate chain length, neutralizing passive
// TLS 1.3 encrypted Server Handshake length fingerprinting.
func (id *Identity) serverCertDERWithPad(sni string, targetBytes int) ([]byte, error) {
	if id == nil || len(id.LocalPriv) != ed25519.PrivateKeySize {
		return nil, errCrypto
	}
	if sni == "" {
		sni = DefaultRealitySNI
	}
	if targetBytes > realityCertLenCap {
		targetBytes = realityCertLenCap
	}
	cacheKey := sni
	if targetBytes > 0 {
		cacheKey = fmt.Sprintf("%s#%d", sni, targetBytes)
	}
	id.tlsCertMu.Lock()
	defer id.tlsCertMu.Unlock()
	if id.tlsCerts == nil {
		id.tlsCerts = make(map[string][]byte)
	}
	if der, ok := id.tlsCerts[cacheKey]; ok {
		return der, nil
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 126))
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: sni},
		DNSNames:              []string{sni},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().AddDate(1, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	if targetBytes > 512 {
		// Base self-signed Ed25519 cert is ~430-470 bytes; compute exact padding payload.
		baseDER, berr := x509.CreateCertificate(rand.Reader, tmpl, tmpl, id.LocalPub, id.LocalPriv)
		if berr != nil {
			return nil, berr
		}
		padNeed := targetBytes - len(baseDER) - 24 // ~24B ASN.1 OID + OCTET STRING wrapper overhead
		if padNeed > 0 {
			padBuf := make([]byte, padNeed)
			if _, rerr := rand.Read(padBuf); rerr != nil {
				return nil, rerr
			}
			extVal, merr := asn1.Marshal(padBuf)
			if merr != nil {
				return nil, merr
			}
			tmpl.ExtraExtensions = []pkix.Extension{{
				Id:       realityCertPadOID,
				Critical: false,
				Value:    extVal,
			}}
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, id.LocalPub, id.LocalPriv)
	if err != nil {
		return nil, err
	}
	id.tlsCerts[cacheKey] = der
	return der, nil
}

// verifyPinnedEd25519Cert verifies that the server presented a valid self-consistent X.509
// certificate whose Ed25519 public key matches the pinned server key.
// Note that crypto/tls itself cryptographically verifies the TLS 1.3 CertificateVerify
// handshake signature against this exact public key.
func verifyPinnedEd25519Cert(peerPub ed25519.PublicKey, rawCerts [][]byte) error {
	if len(rawCerts) == 0 || len(peerPub) != ed25519.PublicKeySize {
		return errCrypto
	}
	cert, err := x509.ParseCertificate(rawCerts[0])
	if err != nil {
		return errCrypto
	}
	pub, ok := cert.PublicKey.(ed25519.PublicKey)
	if !ok || len(pub) != ed25519.PublicKeySize {
		return errCrypto
	}
	if subtle.ConstantTimeCompare(pub, peerPub) != 1 {
		return errCrypto
	}
	return nil
}

func buildQUICServerTLSConfig(id *Identity, sni string) (*mtls.Config, error) {
	der, err := id.serverCertDER(sni)
	if err != nil {
		return nil, err
	}
	cert := mtls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  id.LocalPriv,
	}
	return &mtls.Config{
		Certificates:           []mtls.Certificate{cert},
		MinVersion:             mtls.VersionTLS13,
		MaxVersion:             mtls.VersionTLS13,
		NextProtos:             []string{"h3"},
		CurvePreferences:       []mtls.CurveID{mtls.X25519MLKEM768, mtls.X25519},
		ClientAuth:             mtls.NoClientCert,
		SessionTicketsDisabled: true,
	}, nil
}

func buildQUICClientTLSConfig(id *Identity, sni string) *mtls.Config {
	if sni == "" {
		sni = DefaultRealitySNI
	}
	peerPub := id.PeerPub
	return &mtls.Config{
		ServerName:             sni,
		MinVersion:             mtls.VersionTLS13,
		MaxVersion:             mtls.VersionTLS13,
		NextProtos:             []string{"h3"},
		CurvePreferences:       []mtls.CurveID{mtls.X25519MLKEM768, mtls.X25519},
		SessionTicketsDisabled: true,
		InsecureSkipVerify:     true, // Standard pinned Ed25519 verification performed in VerifyPeerCertificate
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			return verifyPinnedEd25519Cert(peerPub, rawCerts)
		},
	}
}

func defaultStdQUICConfig() *quic.Config {
	// Vary QUIC Transport Parameters within realistic browser/H3 ranges per connection so
	// passive observers cannot match a single static Transport Parameters fingerprint.
	r := fastRandomUint32()
	idleSec := 30 + int(r%31) // 30..60s (Chrome uses 30s, Firefox 30s, Safari 60s)
	maxBidi := int64(64 + (r>>6)%65)
	maxUni := int64(64 + (r>>12)%65)
	initStrWin := uint64(512<<10) + uint64((r>>18)&0x7)*(128<<10) // 512 KiB .. 1.375 MiB
	initConnWin := uint64(2<<20) + uint64((r>>21)&0x7)*(512<<10)  // 2 MiB .. 5.5 MiB
	dgramMaxChoices := [4]int64{16384, 32768, 65535, 65536}
	dgramMax := dgramMaxChoices[(r>>24)&3]
	return &quic.Config{
		EnableDatagrams:                true,
		MaxDatagramFrameSize:           dgramMax,
		InitialPacketSize:              stdQUICInitialMTU,
		DisablePathMTUDiscovery:        false,
		MaxIdleTimeout:                 time.Duration(idleSec) * time.Second,
		HandshakeIdleTimeout:           6 * time.Second,
		MaxIncomingStreams:             maxBidi,
		MaxIncomingUniStreams:          maxUni,
		InitialStreamReceiveWindow:     initStrWin,
		MaxStreamReceiveWindow:         6 << 20,
		InitialConnectionReceiveWindow: initConnWin,
		MaxConnectionReceiveWindow:     15 << 20,
	}
}

// --- RFC 8446 Section 7.5 ExportKeyingMaterial + Ed25519 Peer Auth ---

// 按公钥值识别客户端，避免会话持有可变的注册表条目或公钥切片。
type clientPublicKey [ed25519.PublicKeySize]byte

type stdAuthReq struct {
	Version   byte
	Flags     byte
	Lanes     byte
	SessionID uint64
	LaneID    uint32
	JoinSeq   uint64
	clientKey clientPublicKey // 仅由本地验签填写，不在线上传输。
}

func (r stdAuthReq) isJoin() bool {
	return r.Flags&stdAuthFlagPathJoin != 0 && r.SessionID != 0
}

type stdAuthResp struct {
	Status    byte
	Flags     byte
	SessionID uint64
	LaneID    uint32
}

func buildStdAuthReq(
	magic [4]byte,
	id *Identity,
	exportFn func(label string, context []byte, length int) ([]byte, error),
	flags, lanes byte,
	sessionID uint64,
	laneID uint32,
	joinSeq uint64,
) ([stdAuthReqLen]byte, error) {
	var buf [stdAuthReqLen]byte
	if id == nil || len(id.LocalPriv) != ed25519.PrivateKeySize {
		return buf, errCrypto
	}
	ekm, err := exportFn(stdAuthExporterLbl, []byte(id.PSK), 32)
	if err != nil {
		return buf, err
	}
	copy(buf[0:4], magic[:])
	buf[4] = stdAuthVersion
	buf[5] = flags
	buf[6] = lanes
	buf[7] = 0
	be.PutUint64(buf[8:16], sessionID)
	be.PutUint32(buf[16:20], laneID)
	be.PutUint64(buf[20:28], joinSeq)

	var msg [32 + 28]byte
	copy(msg[:32], ekm)
	copy(msg[32:], buf[0:28])
	sig := ed25519.Sign(id.LocalPriv, msg[:])
	copy(buf[28:92], sig)
	return buf, nil
}

func verifyStdAuthReq(
	magic [4]byte,
	peers *MultiIdentity,
	exportFn func(label string, context []byte, length int) ([]byte, error),
	raw []byte,
) (stdAuthReq, error) {
	req, _, err := verifyStdAuthReqWithPeer(magic, peers, exportFn, raw)
	return req, err
}

func verifyStdAuthReqWithPeer(
	magic [4]byte,
	peers *MultiIdentity,
	exportFn func(label string, context []byte, length int) ([]byte, error),
	raw []byte,
) (stdAuthReq, *PeerIdentity, error) {
	var req stdAuthReq
	if len(raw) != stdAuthReqLen || peers == nil {
		return req, nil, errCrypto
	}
	if raw[0] != magic[0] || raw[1] != magic[1] || raw[2] != magic[2] || raw[3] != magic[3] {
		return req, nil, errCrypto
	}
	if raw[4] != stdAuthVersion {
		return req, nil, errVersion
	}
	req.Version = raw[4]
	req.Flags = raw[5]
	req.Lanes = raw[6]
	req.SessionID = be.Uint64(raw[8:16])
	req.LaneID = be.Uint32(raw[16:20])
	req.JoinSeq = be.Uint64(raw[20:28])
	sig := raw[28:92]

	var msg [32 + 28]byte
	copy(msg[32:], raw[0:28])
	for _, p := range peers.Peers() {
		if p == nil || p.ID == nil || len(p.ID.PeerPub) != ed25519.PublicKeySize {
			continue
		}
		ekm, err := exportFn(stdAuthExporterLbl, []byte(p.ID.PSK), 32)
		if err != nil {
			continue
		}
		copy(msg[:32], ekm)
		key := clientPublicKey(p.ID.PeerPub)
		if ed25519.Verify(key[:], msg[:], sig) {
			req.clientKey = key
			return req, p, nil
		}
	}
	return req, nil, errCrypto
}

func encodeStdAuthResp(status, flags byte, sessionID uint64, laneID uint32) [stdAuthRespLen]byte {
	var buf [stdAuthRespLen]byte
	copy(buf[0:4], stdAuthMagicResp[:])
	buf[4] = status
	buf[5] = flags
	be.PutUint64(buf[8:16], sessionID)
	be.PutUint32(buf[16:20], laneID)
	return buf
}

func decodeStdAuthResp(raw []byte) (stdAuthResp, error) {
	var resp stdAuthResp
	if len(raw) != stdAuthRespLen {
		return resp, errWire
	}
	if raw[0] != stdAuthMagicResp[0] || raw[1] != stdAuthMagicResp[1] || raw[2] != stdAuthMagicResp[2] || raw[3] != stdAuthMagicResp[3] {
		return resp, errCrypto
	}
	resp.Status = raw[4]
	resp.Flags = raw[5]
	resp.SessionID = be.Uint64(raw[8:16])
	resp.LaneID = be.Uint32(raw[16:20])
	if resp.Status != 0 {
		return resp, errCrypto
	}
	return resp, nil
}

// --- Pluggable quic-go Congestion Control Bridge (Rill CC + RFC 8899 DPLPMTUD Feed) ---

// rillQuicCC implements quic-go's CongestionControlEx interface so Rill/4's Bottleneck-Group
// Coupled Elasticity CC drives pacing and cwnd on top of standard RFC 9000/9001/9221
// quic-go without nested Cubic collapse, while forwarding quic-go's RFC 8899 DPLPMTUD
// updates straight into lane.mtu.
type rillQuicCC struct {
	rtt     congestion.RTTStatsProvider
	lane    atomic.Pointer[laneState]
	lastMTU atomic.Int32
}

var _ congestion.CongestionControlEx = (*rillQuicCC)(nil)

func newRillQuicCC() *rillQuicCC {
	c := &rillQuicCC{}
	c.lastMTU.Store(stdQUICInitialMTU)
	return c
}

func (c *rillQuicCC) attachLane(l *laneState) {
	if c == nil || l == nil {
		return
	}
	c.lane.Store(l)
	if m := int(c.lastMTU.Load()); m >= MinSafeDatagram {
		clamped := min(m, stdQUICMaxMTU)
		if int(l.mtu.Load()) < clamped {
			l.mtu.Store(int32(clamped))
		}
	}
}

func (c *rillQuicCC) SetRTTStatsProvider(provider congestion.RTTStatsProvider) { c.rtt = provider }
func (c *rillQuicCC) TimeUntilSend(congestion.ByteCount) monotime.Time         { return 0 }
func (c *rillQuicCC) HasPacingBudget(monotime.Time) bool                       { return true }
func (c *rillQuicCC) OnPacketSent(monotime.Time, congestion.ByteCount, congestion.PacketNumber, congestion.ByteCount, bool) {
}
func (c *rillQuicCC) CanSend(congestion.ByteCount) bool { return true }
func (c *rillQuicCC) MaybeExitSlowStart()               {}
func (c *rillQuicCC) OnPacketAcked(congestion.PacketNumber, congestion.ByteCount, congestion.ByteCount, monotime.Time) {
}
func (c *rillQuicCC) OnCongestionEvent(congestion.PacketNumber, congestion.ByteCount, congestion.ByteCount) {
}
func (c *rillQuicCC) OnCongestionEventEx(congestion.ByteCount, monotime.Time, []congestion.AckedPacketInfo, []congestion.LostPacketInfo) {
}
func (c *rillQuicCC) OnRetransmissionTimeout(bool) {}
func (c *rillQuicCC) SetMaxDatagramSize(size congestion.ByteCount) {
	m := int(size)
	if m < MinSafeDatagram {
		m = MinSafeDatagram
	}
	if m > stdQUICMaxMTU {
		m = stdQUICMaxMTU
	}
	c.lastMTU.Store(int32(m))
	if l := c.lane.Load(); l != nil {
		l.mtu.Store(int32(m))
	}
}
func (c *rillQuicCC) InSlowStart() bool                         { return false }
func (c *rillQuicCC) InRecovery() bool                          { return false }
func (c *rillQuicCC) GetCongestionWindow() congestion.ByteCount { return 64 << 20 }

// --- Per-Lane Non-Blocking RFC 9221 Datagram Pump ---

type quicTxBuf struct {
	buf *[MaxWireDatagram]byte
	n   int
}

type quicTxBatch struct {
	items [BatchMax]quicTxBuf
	n     int
}

var errTxQueueFull = errors.New("rill: local rail tx queue full")

type quicLanePump struct {
	conn      *quic.Conn
	transport *quic.Transport // non-nil for client-owned per-lane transport
	udpSock   *net.UDPConn    // non-nil for client-owned per-lane socket
	h3IO      h3DatagramIO    // non-nil for RFC 9297 HTTP/3 MASQUE datagram streams
	lane      *laneState
	sess      *Session
	cubicMode bool
	txCh      chan quicTxBatch
	done      chan struct{}
	closed    atomic.Bool
	closeOnce sync.Once
}

func newQuicLanePump(conn *quic.Conn, tr *quic.Transport, sock *net.UDPConn, sess *Session, lane *laneState, cubicMode bool) *quicLanePump {
	return newH3LanePump(conn, tr, sock, nil, sess, lane, cubicMode)
}

func newH3LanePump(conn *quic.Conn, tr *quic.Transport, sock *net.UDPConn, h3IO h3DatagramIO, sess *Session, lane *laneState, cubicMode bool) *quicLanePump {
	p := &quicLanePump{
		conn:      conn,
		transport: tr,
		udpSock:   sock,
		h3IO:      h3IO,
		lane:      lane,
		sess:      sess,
		cubicMode: cubicMode,
		done:      make(chan struct{}),
	}
	if cubicMode {
		p.txCh = make(chan quicTxBatch, stdQUICTxBatchCap)
	}
	return p
}

func (p *quicLanePump) sendRawDatagram(b []byte) error {
	if p.h3IO != nil {
		return p.h3IO.SendDatagram(b)
	}
	return p.conn.SendDatagram(b)
}

func (p *quicLanePump) recvRawDatagram(ctx context.Context) ([]byte, error) {
	if p.h3IO != nil {
		return p.h3IO.ReceiveDatagram(ctx)
	}
	return p.conn.ReceiveDatagram(ctx)
}

func (p *quicLanePump) start() {
	if p.cubicMode {
		go p.txLoop()
		go p.probeCubicMTU()
	}
	go p.rxLoop()
}

// probeCubicMTU synchronizes lane.mtu with quic-go's built-in RFC 8899 DPLPMTUD when
// -quic-cc cubic is active (so rillQuicCC.SetMaxDatagramSize callbacks are not installed).
func (p *quicLanePump) probeCubicMTU() {
	for _, wait := range []time.Duration{400 * time.Millisecond, 1200 * time.Millisecond, 2500 * time.Millisecond} {
		t := time.NewTimer(wait)
		select {
		case <-p.done:
			t.Stop()
			return
		case <-t.C:
		}
		if p.lane == nil {
			return
		}
		// Trigger a zero-wire-cost payload limit query via DatagramTooLargeError (never sent on wire).
		var probe [stdQUICMaxMTU + 64]byte
		err := p.sendRawDatagram(probe[:])
		var tooLarge *quic.DatagramTooLargeError
		if errors.As(err, &tooLarge) && tooLarge.MaxDatagramPayloadSize > 0 {
			liveMTU := int(tooLarge.MaxDatagramPayloadSize) + 40
			if liveMTU < MinSafeDatagram {
				liveMTU = MinSafeDatagram
			}
			if liveMTU > stdQUICMaxMTU {
				liveMTU = stdQUICMaxMTU
			}
			if int(p.lane.mtu.Load()) < liveMTU {
				p.lane.mtu.Store(int32(liveMTU))
			}
			if liveMTU >= stdQUICMaxMTU-12 {
				return
			}
		}
	}
}

func (p *quicLanePump) canSend() bool {
	if p.closed.Load() {
		return false
	}
	if !p.cubicMode {
		return true
	}
	// Cubic mode uses an async queue so per-lane cwnd stalls never block sibling lanes.
	return len(p.txCh) < 2
}

func (p *quicLanePump) send(pkt []byte) error {
	var one [1]TxPacket
	one[0].Data = pkt
	return p.sendBatch(one[:])
}

func (p *quicLanePump) sendBatch(pkts []TxPacket) error {
	if len(pkts) == 0 {
		return nil
	}
	if p.closed.Load() {
		return errSessionClosed
	}
	// Fast direct path for -quic-cc rill: rillQuicCC never cwnd-blocks SendDatagram, so pushing
	// the paced batch directly into quic-go's datagramQueue eliminates an extra 1400B copy,
	// goroutine wakeup, and async burst queueing while preserving uniform GSO trains!
	if !p.cubicMode {
		for i := range pkts {
			pkt := pkts[i].Data
			if len(pkt) == 0 || len(pkt) > MaxWireDatagram {
				continue
			}
			if err := p.sendRawDatagram(pkt); err != nil {
				var tooLarge *quic.DatagramTooLargeError
				if errors.As(err, &tooLarge) && tooLarge.MaxDatagramPayloadSize > 0 {
					safeMTU := int(tooLarge.MaxDatagramPayloadSize) + StdQUICWireOverhead - StdPlainHdrLen
					if safeMTU < MinSafeDatagram {
						safeMTU = MinSafeDatagram
					}
					if safeMTU > stdQUICMaxMTU {
						safeMTU = stdQUICMaxMTU
					}
					p.lane.mtu.Store(int32(safeMTU))
					continue
				}
				p.close()
				return err
			}
		}
		return nil
	}
	for off := 0; off < len(pkts); {
		var batch quicTxBatch
		for off < len(pkts) && batch.n < BatchMax {
			pkt := pkts[off].Data
			off++
			if len(pkt) == 0 || len(pkt) > MaxWireDatagram {
				continue
			}
			wb := getWireBuf()
			n := copy(wb[:], pkt)
			batch.items[batch.n] = quicTxBuf{buf: wb, n: n}
			batch.n++
		}
		if batch.n == 0 {
			continue
		}
		select {
		case p.txCh <- batch:
		case <-p.done:
			for i := 0; i < batch.n; i++ {
				putWireBuf(batch.items[i].buf)
			}
			return errSessionClosed
		default:
			for i := 0; i < batch.n; i++ {
				putWireBuf(batch.items[i].buf)
			}
			return errTxQueueFull
		}
	}
	return nil
}

func (p *quicLanePump) txLoop() {
	for {
		select {
		case <-p.done:
			p.drainTxPool()
			return
		case batch := <-p.txCh:
			wasFull := len(p.txCh) >= 2
			for i := 0; i < batch.n; i++ {
				item := batch.items[i]
				err := p.sendRawDatagram(item.buf[:item.n])
				putWireBuf(item.buf)
				if err != nil {
					var tooLarge *quic.DatagramTooLargeError
					if errors.As(err, &tooLarge) && tooLarge.MaxDatagramPayloadSize > 0 {
						safeMTU := int(tooLarge.MaxDatagramPayloadSize) + StdQUICWireOverhead - StdPlainHdrLen
						if safeMTU < MinSafeDatagram {
							safeMTU = MinSafeDatagram
						}
						if safeMTU > stdQUICMaxMTU {
							safeMTU = stdQUICMaxMTU
						}
						p.lane.mtu.Store(int32(safeMTU))
						continue
					}
					for j := i + 1; j < batch.n; j++ {
						putWireBuf(batch.items[j].buf)
					}
					p.close()
					p.drainTxPool()
					return
				}
			}
			if wasFull && p.sess != nil {
				p.sess.wakeTX()
			}
		}
	}
}

func (p *quicLanePump) drainTxPool() {
	for {
		select {
		case batch := <-p.txCh:
			for i := 0; i < batch.n; i++ {
				putWireBuf(batch.items[i].buf)
			}
		default:
			return
		}
	}
}

func (p *quicLanePump) rxLoop() {
	defer func() {
		p.close()
		if p.sess != nil && p.lane != nil {
			p.sess.onRailClosed(p.lane.id)
		}
	}()
	ctx := p.sess.Context()
	for {
		data, err := p.recvRawDatagram(ctx)
		if err != nil {
			return
		}
		p.sess.HandlePlainDatagram(p.lane, data)
	}
}

func (p *quicLanePump) close() {
	p.closeOnce.Do(func() {
		p.closed.Store(true)
		close(p.done)
		if p.conn != nil {
			_ = p.conn.CloseWithError(0, "")
		}
		if p.transport != nil {
			_ = p.transport.Close()
		}
		if p.udpSock != nil {
			_ = p.udpSock.Close()
		}
	})
}

// --- Socket Tuning for quic-go (Buffers Only — Let quic-go Manage GSO/ECN/DF Natively!) ---

func tuneStdQUICSocket(u *net.UDPConn) {
	if u == nil {
		return
	}
	for _, sz := range []int{16 << 20, 8 << 20, 4 << 20, 2 << 20} {
		if u.SetReadBuffer(sz) == nil {
			break
		}
	}
	for _, sz := range []int{16 << 20, 8 << 20, 4 << 20, 2 << 20} {
		if u.SetWriteBuffer(sz) == nil {
			break
		}
	}
}

// maybeDisableUnusedQuicECN disables quic-go's ECN marking when Rill's own adaptive CC
// (not quic-go Cubic) drives congestion control, preventing fq_codel ECN-CE 1:1 ACK storms
// on asymmetric uplinks and eliminating per-packet IP_TOS OOB cmsg syscall overhead.
func maybeDisableUnusedQuicECN(quicCC string) {
	if !strings.EqualFold(quicCC, "cubic") {
		if _, set := os.LookupEnv("QUIC_GO_DISABLE_ECN"); !set {
			_ = os.Setenv("QUIC_GO_DISABLE_ECN", "1")
		}
	}
}

// --- Per-Connection Fast1RTT Metadata Isolation (KeyLog + Negotiated CIDs + Bootstrap PN Bound) ---

type stdQUICConnMetaKey struct{}

type stdQUICConnMeta struct {
	isServer bool
	keyLog   *tlsKeyLogStore

	mu              sync.Mutex
	clientDCIDs     map[cidKey]struct{}
	serverDCIDs     map[cidKey]struct{}
	max1RTTTxPN     uint64
	has1RTTTxPN     bool
	max1RTTRxPN     uint64
	has1RTTRxPN     bool
	keyPhaseRotated bool
}

func newStdQUICConnMeta(isServer bool) *stdQUICConnMeta {
	return &stdQUICConnMeta{
		isServer:    isServer,
		keyLog:      newTLSKeyLogStore(),
		clientDCIDs: make(map[cidKey]struct{}, 4),
		serverDCIDs: make(map[cidKey]struct{}, 4),
	}
}

func withStdQUICConnMeta(ctx context.Context, meta *stdQUICConnMeta) context.Context {
	return context.WithValue(ctx, stdQUICConnMetaKey{}, meta)
}

func stdQUICConnMetaFromContext(ctx context.Context) *stdQUICConnMeta {
	if ctx == nil {
		return nil
	}
	meta, _ := ctx.Value(stdQUICConnMetaKey{}).(*stdQUICConnMeta)
	return meta
}

func (m *stdQUICConnMeta) newTrace() qlogwriter.Trace {
	return &stdQUICMetaTrace{meta: m}
}

func (m *stdQUICConnMeta) recordHeader(sent bool, hdr qlog.PacketHeader) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if hdr.PacketType == qlog.PacketType1RTT {
		if hdr.KeyPhaseBit == qlog.KeyPhaseOne {
			m.keyPhaseRotated = true
		}
		if hdr.PacketNumber >= 0 {
			pn := uint64(hdr.PacketNumber)
			if sent {
				if !m.has1RTTTxPN || pn > m.max1RTTTxPN {
					m.max1RTTTxPN = pn
					m.has1RTTTxPN = true
				}
			} else {
				if !m.has1RTTRxPN || pn > m.max1RTTRxPN {
					m.max1RTTRxPN = pn
					m.has1RTTRxPN = true
				}
			}
		}
	}
	addClientCID := func(raw []byte) {
		if len(raw) < 4 || len(raw) > 20 || len(m.clientDCIDs) >= 16 {
			return
		}
		m.clientDCIDs[makeCIDKey(raw)] = struct{}{}
	}
	addServerCID := func(raw []byte) {
		if len(raw) < 4 || len(raw) > 20 || len(m.serverDCIDs) >= 16 {
			return
		}
		m.serverDCIDs[makeCIDKey(raw)] = struct{}{}
	}
	dest := hdr.DestConnectionID.Bytes()
	src := hdr.SrcConnectionID.Bytes()
	if hdr.PacketType == qlog.PacketType1RTT {
		if sent == m.isServer {
			addClientCID(dest)
		} else {
			addServerCID(dest)
		}
		return
	}
	if hdr.PacketType == qlog.PacketTypeHandshake || (hdr.PacketType == qlog.PacketTypeInitial && sent == m.isServer) {
		if sent == m.isServer {
			addClientCID(dest)
			addServerCID(src)
		} else {
			addServerCID(dest)
			addClientCID(src)
		}
	}
}

func (m *stdQUICConnMeta) verifyFastMeta(clientDCID, serverDCID [stdFast1RTTCIDLen]byte) bool {
	return m.verifyFastMetaVar(clientDCID[:], serverDCID[:])
}

func (m *stdQUICConnMeta) verifyFastMetaVar(clientDCID, serverDCID []byte) bool {
	if m == nil || len(clientDCID) < 4 || len(clientDCID) > 20 || len(serverDCID) < 4 || len(serverDCID) > 20 {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.keyPhaseRotated {
		return false
	}
	if m.has1RTTTxPN && m.max1RTTTxPN >= stdFast1RTTBootstrapMaxPN {
		return false
	}
	if m.has1RTTRxPN && m.max1RTTRxPN >= stdFast1RTTBootstrapMaxPN {
		return false
	}
	_, okC := m.clientDCIDs[makeCIDKey(clientDCID)]
	_, okS := m.serverDCIDs[makeCIDKey(serverDCID)]
	return okC && okS
}

func (m *stdQUICConnMeta) clientDCIDSnapshot(extra [stdFast1RTTCIDLen]byte) [][stdFast1RTTCIDLen]byte {
	keys := m.clientDCIDSnapshotVar(extra[:])
	out := make([][stdFast1RTTCIDLen]byte, 0, len(keys))
	for _, k := range keys {
		if k.n == stdFast1RTTCIDLen {
			var c [stdFast1RTTCIDLen]byte
			copy(c[:], k.raw[:stdFast1RTTCIDLen])
			out = append(out, c)
		}
	}
	return out
}

func (m *stdQUICConnMeta) clientDCIDSnapshotVar(extra []byte) []cidKey {
	m.mu.Lock()
	defer m.mu.Unlock()
	ek := makeCIDKey(extra)
	out := make([]cidKey, 0, len(m.clientDCIDs)+1)
	seenExtra := false
	for cid := range m.clientDCIDs {
		if cid == ek {
			seenExtra = true
		}
		out = append(out, cid)
	}
	if ek.n >= 4 && !seenExtra {
		out = append(out, ek)
	}
	return out
}

type stdQUICMetaTrace struct {
	meta *stdQUICConnMeta
}

func (t *stdQUICMetaTrace) AddProducer() qlogwriter.Recorder { return t }

func (t *stdQUICMetaTrace) SupportsSchemas(schema string) bool {
	return schema == qlog.EventSchema
}

func (t *stdQUICMetaTrace) RecordEvent(ev qlogwriter.Event) {
	switch e := ev.(type) {
	case qlog.PacketSent:
		t.meta.recordHeader(true, e.Header)
	case qlog.PacketReceived:
		t.meta.recordHeader(false, e.Header)
	}
}

func (t *stdQUICMetaTrace) Close() error { return nil }

// --- Server-Side Standard quic-go + TLS 1.3 Listener & Connection Handler ---

func (s *Server) serveStdQUIC(sockets ...*net.UDPConn) error {
	id := s.primaryIdentity()
	if id == nil {
		return errors.New("rill server requires Identity or Peers")
	}
	cubicMode := strings.EqualFold(s.Options.QuicCC, "cubic")
	maybeDisableUnusedQuicECN(s.Options.QuicCC)
	cp, err := s.getCertProvider()
	if err != nil {
		return fmt.Errorf("build server TLS config: %w", err)
	}
	if err := cp.StartACMEHTTP(s.ctx); err != nil {
		return err
	}
	baseTLSConf := cp.buildQUICTLSConfig()
	tlsConf := baseTLSConf.Clone()
	quicConf := defaultStdQUICConfig()
	var donorProf *realityDonorProfile
	srvCIDLen := stdQUICServerConnIDLen
	if s.useRealityGate() {
		donorProf = s.getRealityDonorProfile()
		srvCIDLen = donorProf.effectiveQUICServerCIDLen()
		// Restrict bare-IP REALITY strictly to QUIC v1 so QUIC v2 Initials can never bypass quicRealityGate.
		quicConf.Versions = []quic.Version{quic.Version1}
	}
	if !cubicMode || donorProf != nil {
		tlsConf.GetConfigForClient = func(chi *mtls.ClientHelloInfo) (*mtls.Config, error) {
			if donorProf != nil {
				ctx := chi.Context()
				if ctx == nil {
					ctx = s.ctx
				}
				sleepWithContext(ctx, donorProf.quicPaceDelay())
			}
			cfg := baseTLSConf.Clone()
			if !cubicMode {
				if meta := stdQUICConnMetaFromContext(chi.Context()); meta != nil {
					cfg.KeyLogWriter = meta.keyLog
				}
			}
			return cfg, nil
		}
	}
	if !cubicMode {
		quicConf.Tracer = func(ctx context.Context, _ bool, _ quic.ConnectionID) qlogwriter.Trace {
			if meta := stdQUICConnMetaFromContext(ctx); meta != nil {
				return meta.newTrace()
			}
			return nil
		}
	}
	var masqueSrv *masqueQUICServer
	if s.useMasqueQUIC() {
		masqueSrv = newMasqueQUICServer(s)
	}
	qGate, gerr := s.getQuicRealityGate()
	if gerr != nil {
		return gerr
	}

	s.lifeMu.Lock()
	if s.closed {
		s.lifeMu.Unlock()
		return nil
	}
	ctx := s.ctx

	type listenerEntry struct {
		ln   *quic.Listener
		mux  *stdQUICMuxConn
		isV6 bool
	}
	var entries []listenerEntry
	var listeners []*quic.Listener
	var transports []*quic.Transport
	// Share fastByDCID per IP family across all SO_REUSEPORT worker sockets so client NAT
	// source-port rebinding never blackholes a fast1RTT lane when hashed to a sibling worker.
	fastTableV4 := newFastQUICTable()
	fastTableV6 := newFastQUICTable()
	for _, u := range sockets {
		tuneStdQUICSocket(u)
		isV6 := false
		if ua, ok := u.LocalAddr().(*net.UDPAddr); ok && ua.IP != nil && ua.IP.To4() == nil {
			isV6 = true
		}
		ft := fastTableV4
		if isV6 {
			ft = fastTableV6
		}
		mux := newStdQUICMuxConnWithTable(u, true, isV6, ft)
		mux.realityGate = qGate
		tr := &quic.Transport{Conn: mux, ConnectionIDLength: srvCIDLen}
		if !cubicMode {
			tr.ConnContext = func(connCtx context.Context, _ *quic.ClientInfo) (context.Context, error) {
				return withStdQUICConnMeta(connCtx, newStdQUICConnMeta(true)), nil
			}
		}
		ln, lerr := tr.Listen(tlsConf, quicConf)
		if lerr != nil {
			for _, oldLn := range listeners {
				_ = oldLn.Close()
			}
			for _, oldTr := range transports {
				_ = oldTr.Close()
			}
			s.lifeMu.Unlock()
			s.cancelRuntime()
			return fmt.Errorf("quic listen %v: %w", u.LocalAddr(), lerr)
		}
		entries = append(entries, listenerEntry{ln: ln, mux: mux, isV6: isV6})
		listeners = append(listeners, ln)
		transports = append(transports, tr)
	}
	s.quicListeners = listeners
	s.quicTransports = transports
	s.lifeMu.Unlock()

	defer func() {
		s.cancelRuntime()
		for _, ln := range listeners {
			_ = ln.Close()
		}
		for _, tr := range transports {
			_ = tr.Close()
		}
	}()

	var wg sync.WaitGroup
	for _, ent := range entries {
		wg.Add(1)
		go func(e listenerEntry) {
			defer wg.Done()
			for {
				conn, aerr := e.ln.Accept(ctx)
				if aerr != nil {
					return
				}
				if masqueSrv != nil {
					go masqueSrv.serveConn(ctx, conn, e.mux, e.isV6, 0)
				} else {
					go s.handleStdQUICConn(ctx, conn, e.mux, e.isV6)
				}
			}
		}(ent)
	}
	wg.Wait()
	return nil
}

func (s *Server) handleStdQUICConn(ctx context.Context, conn *quic.Conn, mux *stdQUICMuxConn, sockIsV6 bool) {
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
	s.handleStdQUICAuthStream(ctx, conn, str, mux, sockIsV6, qcc, 0)
}

func (s *Server) handleStdQUICAuthStream(ctx context.Context, conn *quic.Conn, str *quic.Stream, mux *stdQUICMuxConn, sockIsV6 bool, qcc *rillQuicCC, entryID uint16) {
	cubicMode := strings.EqualFold(s.Options.QuicCC, "cubic")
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

	// Read optional 40-byte fast1RTT handoff metadata (ClientRandom + negotiated 4B CIDs)
	// authenticated inside TLS 1.3 Stream 0.
	var (
		hasFastMeta bool
		clientRand  [32]byte
		clientDCID  [stdFast1RTTCIDLen]byte
		serverDCID  [stdFast1RTTCIDLen]byte
	)
	if req.Flags&stdAuthFlagFast1RTT != 0 {
		var meta [stdFast1RTTMetaLen]byte
		if _, merr := io.ReadFull(str, meta[:]); merr != nil {
			_ = str.Close()
			_ = conn.CloseWithError(h3ErrNoError, "")
			return
		}
		copy(clientRand[:], meta[0:32])
		copy(clientDCID[:], meta[32:36])
		copy(serverDCID[:], meta[36:40])
		hasFastMeta = true
	}

	isV6 := sockIsV6
	var remoteAP netip.AddrPort
	if ua, ok := conn.RemoteAddr().(*net.UDPAddr); ok {
		remoteAP = ua.AddrPort()
		if ua.IP.To4() == nil {
			isV6 = true
		} else {
			isV6 = false
		}
	}
	if entryID == 0 {
		if ep, ok := conn.RemoteAddr().(interface {
			EntryID() uint16
			ClientAddrPort() netip.AddrPort
		}); ok {
			entryID = ep.EntryID()
			remoteAP = ep.ClientAddrPort()
			isV6 = remoteAP.Addr().Unmap().Is6()
		}
	}

	sess, laneID := s.admitStdSession(req)
	if sess == nil {
		_ = str.Close()
		_ = conn.CloseWithError(h3ErrNoError, "")
		return
	}
	if !req.isJoin() && s.Options.Stats {
		fmt.Printf("Rill std-quic session cipher=0x%04x curve=0x%04x alpn=%s\n", tlsState.CipherSuite, uint16(tlsState.CurveID), tlsState.NegotiatedProtocol)
	}

	laneToken := randomUint64()

	// Fast 1-RTT zero-copy RFC 9001 handoff for -quic-cc rill (default).
	// Strictly bind ClientRandom, bidirectional 4B CIDs, and bootstrap 1-RTT PNs to this conn.
	connMeta := stdQUICConnMetaFromContext(conn.Context())
	if !cubicMode && hasFastMeta && mux != nil && connMeta != nil {
		if cr, cliSec, srvSec, ok := connMeta.keyLog.PopSingle(); ok &&
			subtle.ConstantTimeCompare(cr[:], clientRand[:]) == 1 &&
			connMeta.verifyFastMeta(clientDCID, serverDCID) {
			if fc, ferr := newFastQUICCrypto(tlsState.CipherSuite, srvSec, cliSec, clientDCID, serverDCID, stdFast1RTTStartPN); ferr == nil {
				bootDone := make(chan struct{})
				var bootClosed atomic.Bool
				closeBootstrap := func() {
					if bootClosed.Swap(true) {
						return
					}
					close(bootDone)
					cids := connMeta.clientDCIDSnapshot(clientDCID)
					for _, cid := range cids {
						mux.SuppressOutgoingPeerDCID(remoteAP, cid)
					}
					go func() {
						defer func() {
							for _, cid := range cids {
								mux.UnsuppressOutgoingPeerDCID(remoteAP, cid)
							}
						}()
						_ = conn.CloseWithError(0, "")
					}()
				}

				var lanePtr atomic.Pointer[laneState]
				fastEntry, registered := mux.TryRegisterFast(serverDCID, fc, func(rillPN uint64, rillPlain []byte, isClose bool, from netip.AddrPort, localIP netip.Addr) {
					lane := lanePtr.Load()
					if lane == nil {
						return
					}
					if !bootClosed.Load() {
						closeBootstrap()
					}
					if localIP.IsValid() {
						sess.SetLaneLocalIP(lane, localIP)
					}
					if isClose {
						sess.onRailClosed(lane.id)
						return
					}
					sess.HandleFastQUICDatagram(lane, rillPN, rillPlain, from)
				})
				if registered {
					var closeOnce sync.Once
					fastClose := func() {
						closeOnce.Do(func() {
							closeBootstrap()
							var cbuf [64]byte
							if cpkt, cerr := fc.SealClose(cbuf[:]); cerr == nil && remoteAP.IsValid() {
								var one [1]TxPacket
								one[0] = TxPacket{Data: cpkt, To: remoteAP, LocalIP: sess.laneLocalIP(lanePtr.Load())}
								_, _ = WriteUDPBatch(mux.UDPConn, true, mux.caps, one[:])
							}
							mux.UnregisterFastEntry(serverDCID, fastEntry)
							mux.forgetPeerLocalIP(remoteAP)
						})
					}

					lane := sess.AddFastQUICLaneWithEntry(laneID, laneToken, mux.UDPConn, remoteAP, isV6, entryID, 0, mux.caps, fc, laneJoining, fastClose)
					if lane == nil {
						mux.UnregisterFastEntry(serverDCID, fastEntry)
						mux.forgetPeerLocalIP(remoteAP)
						_ = str.Close()
						_ = conn.CloseWithError(h3ErrNoError, "")
						return
					}
					if initLocalIP := mux.PeerLocalIP(remoteAP); initLocalIP.IsValid() {
						sess.SetLaneLocalIP(lane, initLocalIP)
					}
					if qcc != nil && qcc.rtt != nil {
						if sr := qcc.rtt.SmoothedRTT(); sr >= time.Millisecond && sr <= 2*time.Second {
							now := time.Now()
							sess.stateMu.Lock()
							if lane.cc.SRTT == 0 {
								lane.cc.SRTT = sr
								lane.cc.LatestRTT = sr
								lane.cc.MinRTT = lane.cc.MinRTTFilter.Update(sr, now)
								sess.redistributeLocked(sess.fabric.GroupFor(lane))
							}
							sess.stateMu.Unlock()
						}
					}
					lanePtr.Store(lane)
					go func() {
						t := time.NewTimer(5 * time.Second)
						defer t.Stop()
						select {
						case <-bootDone:
						case <-ctx.Done():
							closeBootstrap()
						case <-t.C:
							closeBootstrap()
						}
					}()

					resp := encodeStdAuthResp(0, req.Flags, sess.sessionID, lane.id)
					if _, werr := str.Write(resp[:]); werr != nil {
						sess.removeUnconfirmedLane(lane)
						fastClose()
						if !req.isJoin() {
							sess.Close()
						}
						return
					}
					_ = str.Close()
					return
				}
			}
		}
	}

	// Fallback / -quic-cc cubic: keep 1-RTT data on standard quic-go RFC 9221 DATAGRAM pump.
	pump := newQuicLanePump(conn, nil, nil, sess, nil, cubicMode)
	lane := sess.AddStdQUICLaneWithEntry(laneID, laneToken, remoteAP, isV6, entryID, 0, stdQUICInitialMTU, pump.send, pump.sendBatch, pump.canSend, pump.close)
	if lane == nil {
		pump.close()
		_ = str.Close()
		return
	}
	pump.lane = lane
	if qcc != nil {
		qcc.attachLane(lane)
		if qcc.rtt != nil {
			if sr := qcc.rtt.SmoothedRTT(); sr >= time.Millisecond && sr <= 2*time.Second {
				now := time.Now()
				sess.stateMu.Lock()
				if lane.cc.SRTT == 0 {
					lane.cc.SRTT = sr
					lane.cc.LatestRTT = sr
					lane.cc.MinRTT = lane.cc.MinRTTFilter.Update(sr, now)
				}
				sess.stateMu.Unlock()
			}
		}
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

// --- Client-Side Standard quic-go + TLS 1.3 Dialer & Sibling Lane Join ---

func (c *Client) listenClientQUICSocket(isV6 bool) (*net.UDPConn, error) {
	return c.listenClientQUICSocketForIface(isV6, c.Options.Interface)
}

func (c *Client) listenClientQUICSocketForIface(isV6 bool, ifaceName string) (*net.UDPConn, error) {
	return c.listenUDPBoundToIface(isV6, ifaceName)
}

func (c *Client) pickTargetEndpoint(preferFamily int, attempt int) (primary, fallback string) {
	primary, fallback = c.Server, c.Alternate
	if c.Alternate == "" {
		return primary, ""
	}
	srvFam, altFam := entryEndpointFamilies(c.Server, c.Alternate)
	switch {
	case preferFamily != 0 && altFam == preferFamily && srvFam != preferFamily:
		return c.Alternate, c.Server
	case preferFamily != 0 && srvFam == preferFamily:
		return c.Server, c.Alternate
	case attempt >= 0 && attempt%2 == 1:
		return c.Alternate, c.Server
	case attempt < 0 && c.laneDialSeq.Add(1)%2 == 1:
		return c.Alternate, c.Server
	}
	return c.Server, c.Alternate
}

func (c *Client) dialStdQUICConn(
	parentCtx context.Context,
	endpoint string,
	portOverride uint16,
	flags byte,
	sessionID uint64,
	laneID uint32,
	joinSeq uint64,
	timeout time.Duration,
) (resp stdAuthResp, conn *quic.Conn, tr *quic.Transport, sock *net.UDPConn, h3IO h3DatagramIO, qcc *rillQuicCC, fastFC *fastQUICCrypto, caps SocketCaps, isV6 bool, remote netip.AddrPort, hsRTT time.Duration, err error) {
	return c.dialStdQUICConnWithTarget(parentCtx, endpoint, "", "", c.Options.Interface, portOverride, 0, flags, sessionID, laneID, joinSeq, timeout)
}

func (c *Client) dialStdQUICConnWithTarget(
	parentCtx context.Context,
	endpoint string,
	sniOverride string,
	masquePathOverride string,
	ifaceName string,
	portOverride uint16,
	targetFamily int,
	flags byte,
	sessionID uint64,
	laneID uint32,
	joinSeq uint64,
	timeout time.Duration,
) (resp stdAuthResp, conn *quic.Conn, tr *quic.Transport, sock *net.UDPConn, h3IO h3DatagramIO, qcc *rillQuicCC, fastFC *fastQUICCrypto, caps SocketCaps, isV6 bool, remote netip.AddrPort, hsRTT time.Duration, err error) {
	if c.Options.Cover.IsMasque() {
		return c.dialMasqueQUICConn(parentCtx, endpoint, sniOverride, masquePathOverride, ifaceName, portOverride, targetFamily, flags, sessionID, laneID, joinSeq, timeout)
	}
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	remote, isV6, err = c.resolveTargetForFamily(endpoint, portOverride, targetFamily)
	if err != nil {
		return
	}
	cubicMode := strings.EqualFold(c.Options.QuicCC, "cubic")
	maybeDisableUnusedQuicECN(c.Options.QuicCC)
	explicitIface := strings.TrimSpace(ifaceName)
	effIface := c.effectiveBypassIface(remote.Addr(), explicitIface)
	autoBypass := explicitIface == "" && effIface != ""
	sock, err = c.listenClientQUICSocketForIface(isV6, effIface)
	if err != nil && autoBypass {
		c.invalidateBypassIfaceCache()
		effIface = ""
		autoBypass = false
		sock, err = c.listenClientQUICSocketForIface(isV6, "")
	}
	if err != nil {
		return
	}
	mux := newStdQUICMuxConn(sock, false, isV6)
	cidLen := stdQUICClientConnIDLen
	if !cubicMode {
		cidLen = stdFast1RTTCIDLen
	}
	tr = &quic.Transport{Conn: mux, ConnectionIDLength: cidLen}
	sni := strings.TrimSpace(sniOverride)
	if sni == "" {
		sni = c.Options.MimicServerName
	}
	tlsConf := buildQUICClientTLSConfig(c.Identity, sni)
	quicConf := defaultStdQUICConfig()
	var cliMeta *stdQUICConnMeta
	if !cubicMode {
		cliMeta = newStdQUICConnMeta(false)
		tlsConf.KeyLogWriter = cliMeta.keyLog
		quicConf.Tracer = func(context.Context, bool, quic.ConnectionID) qlogwriter.Trace {
			return cliMeta.newTrace()
		}
	}

	dialCtx, cancel := context.WithTimeout(parentCtx, timeout)
	defer cancel()

	conn, err = tr.Dial(dialCtx, net.UDPAddrFromAddrPort(remote), tlsConf, quicConf)
	if err != nil {
		if autoBypass {
			c.invalidateBypassIfaceCache()
		}
		_ = tr.Close()
		_ = sock.Close()
		return
	}
	tlsState := conn.ConnectionState().TLS
	if tlsState.DidResume {
		_ = conn.CloseWithError(0, "")
		_ = tr.Close()
		_ = sock.Close()
		err = errCrypto
		return
	}
	if !cubicMode {
		qcc = newRillQuicCC()
		conn.SetCongestionControl(qcc)
	}

	str, serr := conn.OpenStreamSync(dialCtx)
	if serr != nil {
		_ = conn.CloseWithError(0, "")
		_ = tr.Close()
		_ = sock.Close()
		err = serr
		return
	}
	_ = str.SetDeadline(time.Now().Add(5 * time.Second))

	var (
		wantFast   bool
		cliSec     []byte
		srvSec     []byte
		clientDCID [stdFast1RTTCIDLen]byte
		serverDCID [stdFast1RTTCIDLen]byte
		meta       [stdFast1RTTMetaLen]byte
	)
	if !cubicMode && cliMeta != nil {
		if cr, cs, ss, ok1 := cliMeta.keyLog.PopSingle(); ok1 {
			if cDCID, sDCID, ok2 := mux.ObservedClientHandshakeCIDs(); ok2 && cliMeta.verifyFastMeta(cDCID, sDCID) {
				wantFast = true
				cliSec, srvSec = cs, ss
				clientDCID, serverDCID = cDCID, sDCID
				flags |= stdAuthFlagFast1RTT
				copy(meta[0:32], cr[:])
				copy(meta[32:36], cDCID[:])
				copy(meta[36:40], sDCID[:])
			}
		}
	}

	reqBytes, rerr := buildStdAuthReq(stdAuthMagicQUIC, c.Identity, tlsState.ExportKeyingMaterial, flags, byte(c.Options.Lanes), sessionID, laneID, joinSeq)
	if rerr != nil {
		_ = str.Close()
		_ = conn.CloseWithError(0, "")
		_ = tr.Close()
		_ = sock.Close()
		err = rerr
		return
	}
	var outBuf [stdAuthReqLen + stdFast1RTTMetaLen]byte
	outN := copy(outBuf[:], reqBytes[:])
	if wantFast {
		outN += copy(outBuf[outN:], meta[:])
	}
	authStart := time.Now()
	if _, werr := str.Write(outBuf[:outN]); werr != nil {
		_ = str.Close()
		_ = conn.CloseWithError(0, "")
		_ = tr.Close()
		_ = sock.Close()
		err = werr
		return
	}
	var respRaw [stdAuthRespLen]byte
	if _, rerr = io.ReadFull(str, respRaw[:]); rerr != nil {
		_ = str.Close()
		_ = conn.CloseWithError(0, "")
		_ = tr.Close()
		_ = sock.Close()
		err = rerr
		return
	}
	hsRTT = time.Since(authStart)
	if qcc != nil && qcc.rtt != nil {
		if sr := qcc.rtt.SmoothedRTT(); sr > 0 && (hsRTT <= 0 || sr < hsRTT) {
			hsRTT = sr
		}
	}
	_ = str.Close()

	resp, err = decodeStdAuthResp(respRaw[:])
	if err != nil {
		_ = conn.CloseWithError(0, "")
		_ = tr.Close()
		_ = sock.Close()
		return
	}

	if wantFast && resp.Flags&stdAuthFlagFast1RTT != 0 && cliMeta.verifyFastMeta(clientDCID, serverDCID) {
		fc, ferr := newFastQUICCrypto(tlsState.CipherSuite, cliSec, srvSec, serverDCID, clientDCID, stdFast1RTTStartPN)
		if ferr == nil {
			// Detach bootstrap quic-go cleanly without sending CONNECTION_CLOSE and without closing sock!
			mux.SuppressAllWrites()
			_ = tr.Close()
			clearClientExtraSockOpts(sock, isV6)
			fastFC = fc
			caps = mux.caps
			conn = nil
			tr = nil
			qcc = nil
		}
	}
	return
}

func (c *Client) readFastQUICLaneLoop(sess *Session, lane *laneState, fc *fastQUICCrypto, sock *net.UDPConn, caps SocketCaps) {
	defer sess.onRailClosed(lane.id)
	ReadUDPLoop(sock, false, caps, func(pkt []byte, from netip.AddrPort) {
		rillPN, rillPlain, isFast, isClose, ok := fc.OpenDatagram(pkt)
		if !isFast || !ok {
			return
		}
		if isClose {
			sess.onRailClosed(lane.id)
			return
		}
		if len(rillPlain) > 0 {
			sess.HandleFastQUICDatagram(lane, rillPN, rillPlain, from)
		}
	})
}

func (c *Client) attachClientStdQUICLane(
	sess *Session,
	laneID uint32,
	conn *quic.Conn,
	tr *quic.Transport,
	sock *net.UDPConn,
	h3IO h3DatagramIO,
	qcc *rillQuicCC,
	fastFC *fastQUICCrypto,
	caps SocketCaps,
	isV6 bool,
	entryID uint16,
	ifaceID uint16,
	remote netip.AddrPort,
	hsRTT time.Duration,
) *laneState {
	seedRTT := func(l *laneState) {
		if l == nil || l.cc == nil || hsRTT < time.Millisecond || hsRTT > 2*time.Second {
			return
		}
		now := time.Now()
		sess.stateMu.Lock()
		if l.cc.SRTT == 0 {
			l.cc.SRTT = hsRTT
			l.cc.LatestRTT = hsRTT
			l.cc.MinRTT = l.cc.MinRTTFilter.Update(hsRTT, now)
			sess.redistributeLocked(sess.fabric.GroupFor(l))
		}
		sess.stateMu.Unlock()
	}
	if fastFC != nil {
		var closeOnce sync.Once
		fastClose := func() {
			closeOnce.Do(func() {
				var cbuf [64]byte
				if cpkt, cerr := fastFC.SealClose(cbuf[:]); cerr == nil && remote.IsValid() {
					_, _ = sock.WriteToUDPAddrPort(cpkt, remote)
				}
				_ = sock.Close()
			})
		}
		lane := sess.AddFastQUICLaneWithEntry(laneID, randomUint64(), sock, remote, isV6, entryID, ifaceID, caps, fastFC, laneActive, fastClose)
		if lane == nil {
			fastClose()
			return nil
		}
		seedRTT(lane)
		go c.readFastQUICLaneLoop(sess, lane, fastFC, sock, caps)
		sess.enqueueConfirmPing(lane.id)
		return lane
	}
	pump := newH3LanePump(conn, tr, sock, h3IO, sess, nil, qcc == nil)
	lane := sess.AddStdQUICLaneWithEntry(laneID, randomUint64(), remote, isV6, entryID, ifaceID, stdQUICInitialMTU, pump.send, pump.sendBatch, pump.canSend, pump.close)
	if lane == nil {
		pump.close()
		return nil
	}
	seedRTT(lane)
	pump.lane = lane
	if qcc != nil {
		qcc.attachLane(lane)
		if qcc.rtt != nil {
			if sr := qcc.rtt.SmoothedRTT(); sr >= time.Millisecond && sr <= 2*time.Second {
				now := time.Now()
				sess.stateMu.Lock()
				if lane.cc.SRTT == 0 {
					lane.cc.SRTT = sr
					lane.cc.LatestRTT = sr
					lane.cc.MinRTT = lane.cc.MinRTTFilter.Update(sr, now)
				}
				sess.stateMu.Unlock()
			}
		}
	}
	pump.start()
	return lane
}

func (c *Client) handshakeStdQUIC(maxAttempts int, attemptTimeout time.Duration) (*Session, error) {
	if maxAttempts < 1 {
		maxAttempts = 4
	}
	if attemptTimeout <= 0 {
		attemptTimeout = 4 * time.Second
	}
	var lastErr error
	for attempt := range maxAttempts {
		if c.ctx.Err() != nil {
			return nil, c.ctx.Err()
		}
		var port uint16
		if n := len(c.Options.ServerPorts); n > 0 {
			port = c.Options.ServerPorts[int(randomUint32()%uint32(n))]
		}
		cands := c.buildUDPDialCandidates(0, attempt)
		if len(cands) == 0 {
			return nil, errors.New("rill: no UDP entry endpoints configured")
		}
		var (
			picked  laneDialTarget
			resp    stdAuthResp
			conn    *quic.Conn
			tr      *quic.Transport
			sock    *net.UDPConn
			h3IO    h3DatagramIO
			qcc     *rillQuicCC
			fastFC  *fastQUICCrypto
			caps    SocketCaps
			isV6    bool
			remote  netip.AddrPort
			hsRTT   time.Duration
			dialErr error
		)
		for _, cand := range cands {
			resp, conn, tr, sock, h3IO, qcc, fastFC, caps, isV6, remote, hsRTT, dialErr = c.dialStdQUICConnWithTarget(
				c.ctx, cand.endpoint, cand.sni, cand.masquePath, cand.ifaceName, port, cand.targetFamily, 0, 0, 1, 1, attemptTimeout,
			)
			if dialErr == nil {
				picked = cand
				break
			}
			lastErr = dialErr
		}
		if dialErr != nil {
			continue
		}

		opts := c.Options
		if !opts.Cover.IsMasque() {
			opts.Cover = CoverStdQUIC
		}
		opts.HasAlternate = c.Alternate != "" || len(c.effectiveEntries()) > 1 || len(c.effectiveInterfaces()) > 1
		if len(opts.ServerPorts) == 0 && len(c.effectiveEntries()) <= 1 {
			opts.ServerPorts = []uint16{remote.Port()}
		}
		sess := NewPlainSession(c.ctx, false, resp.SessionID, opts)
		sess.dialClientQUIC = c.makeClientQUICDialer(sess)
		sess.onDatagram = c.dispatchServerDatagram

		if c.attachClientStdQUICLane(sess, resp.LaneID, conn, tr, sock, h3IO, qcc, fastFC, caps, isV6, picked.entryID, picked.ifaceID, remote, hsRTT) == nil {
			sess.Close()
			return nil, errSessionClosed
		}
		// Advance laneDialSeq past the initial lane's (entry, interface) slot so sibling lanes
		// spread evenly across all configured Entries & Interfaces (e.g., 2+2 across Wi-Fi & 5G).
		c.laneDialSeq.Store(uint32(attempt + 1))
		sess.Start()
		sess.SpawnClientSiblingLanes()
		return sess, nil
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, errHandshakeTimeout
}

func (c *Client) makeClientQUICDialer(sess *Session) func(port uint16, preferFamily int, laneID uint32, joinSeq uint64) (*laneState, error) {
	return func(port uint16, preferFamily int, laneID uint32, joinSeq uint64) (*laneState, error) {
		cands := c.buildUDPDialCandidates(preferFamily, -1)
		if len(cands) == 0 {
			return nil, errors.New("rill: no UDP entry endpoints configured")
		}
		// Never override distinct entry ports when multiple Entries have their own ports.
		dialPort := port
		if len(c.effectiveEntries()) > 1 {
			dialPort = 0
		}
		var (
			picked  laneDialTarget
			resp    stdAuthResp
			conn    *quic.Conn
			tr      *quic.Transport
			sock    *net.UDPConn
			h3IO    h3DatagramIO
			qcc     *rillQuicCC
			fastFC  *fastQUICCrypto
			caps    SocketCaps
			isV6    bool
			remote  netip.AddrPort
			hsRTT   time.Duration
			dialErr error
		)
		dialTimeout := 4 * time.Second
		if c.Options.Cover.IsMasque() {
			// REALITY / HTTP/3 MASQUE 握手包含 ML-KEM-768 Initial + SETTINGS + Extended CONNECT（4-5 RTT），
			// 高 RTT 且丢包线路上适当放宽到 6s，避免双栈 IPv6 过早超时静默回退 IPv4。
			dialTimeout = 6 * time.Second
		}
		for _, cand := range cands {
			resp, conn, tr, sock, h3IO, qcc, fastFC, caps, isV6, remote, hsRTT, dialErr = c.dialStdQUICConnWithTarget(
				sess.Context(), cand.endpoint, cand.sni, cand.masquePath, cand.ifaceName, dialPort, cand.targetFamily, stdAuthFlagPathJoin, sess.sessionID, laneID, joinSeq, dialTimeout,
			)
			if dialErr == nil {
				picked = cand
				break
			}
		}
		if dialErr != nil {
			return nil, dialErr
		}
		if resp.SessionID != sess.sessionID {
			if conn != nil {
				_ = conn.CloseWithError(0, "")
			}
			if tr != nil {
				_ = tr.Close()
			}
			if sock != nil {
				_ = sock.Close()
			}
			return nil, errCrypto
		}
		lane := c.attachClientStdQUICLane(sess, resp.LaneID, conn, tr, sock, h3IO, qcc, fastFC, caps, isV6, picked.entryID, picked.ifaceID, remote, hsRTT)
		if lane == nil {
			return nil, errSessionClosed
		}
		return lane, nil
	}
}
