package rill

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	stdtls "crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	stdhttp "net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	mhttp "github.com/metacubex/http"
	"github.com/metacubex/quic-go"
	"github.com/metacubex/quic-go/http3"
	"github.com/metacubex/quic-go/qlogwriter"
	"github.com/metacubex/quic-go/quicvarint"
	mtls "github.com/metacubex/tls"
	"golang.org/x/net/http2"
)

const (
	masquePathDomainSep  = "rill4-masque-path-v2:"
	masqueSrvRespLbl     = "RILL4-MASQUE-RESP"
	masqueProtocolName   = "connect-udp"
	masqueRespTokenBytes = stdAuthRespLen + ed25519.SignatureSize // 20B resp + 64B server Ed25519 sig
	masqueRespHeader     = "X-Capsule-Token"
)

// noOpMetaSessionCache causes metacubex/tls ClientHello to include standard browser
// extensions (session_ticket + psk_key_exchange_modes) while NEVER storing or resuming
// any TLS session ticket (preserving strict forward secrecy & no-resumption guarantees).
type noOpMetaSessionCache struct{}

func (noOpMetaSessionCache) Get(string) (*mtls.ClientSessionState, bool) { return nil, false }
func (noOpMetaSessionCache) Put(string, *mtls.ClientSessionState)        {}

// h3DatagramIO abstracts RFC 9297 HTTP/3 datagram send/receive on both server (*http3.Stream)
// and client (*http3.RequestStream) streams when running non-Fast1RTT HTTP/3 MASQUE.
type h3DatagramIO interface {
	SendDatagram([]byte) error
	ReceiveDatagram(context.Context) ([]byte, error)
}

// deriveMasquePath deterministically derives a high-entropy (128-bit) unguessable URL path
// from the peer's Static-Static X25519 DH ObfsKey (never public serverPub alone), so leaking
// server.crt never exposes the endpoint path and each tenant gets an isolated path.
func deriveMasquePath(id *Identity) string {
	if id == nil {
		return "/.well-known/masque/udp"
	}
	mac := hmac.New(sha256.New, id.ObfsKey[:])
	mac.Write([]byte(masquePathDomainSep))
	sum := mac.Sum(nil)
	return "/api/v1/s/" + base64.RawURLEncoding.EncodeToString(sum[:16])
}

func normalizeMasquePath(raw string) string {
	p := strings.TrimSpace(raw)
	if p == "" {
		return ""
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	return p
}

func resolveClientMasquePath(explicit string, id *Identity) string {
	if p := normalizeMasquePath(explicit); p != "" {
		return p
	}
	if id != nil && len(id.PeerPub) == ed25519.PublicKeySize {
		return deriveMasquePath(id)
	}
	return "/.well-known/masque/udp"
}

func (s *Server) useMasqueQUIC() bool {
	return s.Options.Cover.IsMasque() || s.TLS.HasRealCert() || strings.TrimSpace(s.MasquePath) != ""
}

func (s *Server) useMasqueTCP() bool {
	return s.Options.Cover.IsMasque() || s.TLS.HasRealCert() || strings.TrimSpace(s.MasquePath) != ""
}

func (s *Server) matchMasquePath(reqPath string) bool {
	if exp := normalizeMasquePath(s.MasquePath); exp != "" {
		return subtle.ConstantTimeCompare([]byte(reqPath), []byte(exp)) == 1
	}
	if exp := normalizeMasquePath(s.Options.MasquePath); exp != "" {
		return subtle.ConstantTimeCompare([]byte(reqPath), []byte(exp)) == 1
	}
	reg := s.peerRegistry()
	if reg == nil {
		return false
	}
	matched := 0
	for _, p := range reg.Peers() {
		if p == nil || p.ID == nil || len(p.ID.LocalPub) != ed25519.PublicKeySize {
			continue
		}
		want := deriveMasquePath(p.ID)
		if len(reqPath) == len(want) && subtle.ConstantTimeCompare([]byte(reqPath), []byte(want)) == 1 {
			matched = 1
		}
	}
	return matched == 1
}

// encodeMasqueAuthResp produces a mutually authenticated response token bound to the current
// TLS 1.3 connection's ExportKeyingMaterial, the client's signature prefix, and the Rill
// response fields. This preserves full Ed25519 server identity pinning even when outer TLS
// uses rotating CA/Let's Encrypt certificates instead of a self-signed Ed25519 leaf.
func encodeMasqueAuthResp(
	srvID *Identity,
	peerPSK string,
	exportFn func(label string, context []byte, length int) ([]byte, error),
	clientSigPrefix []byte,
	status, flags byte,
	sessionID uint64,
	laneID uint32,
) (string, error) {
	if srvID == nil || len(srvID.LocalPriv) != ed25519.PrivateKeySize || len(clientSigPrefix) < 16 {
		return "", errCrypto
	}
	ekm, err := exportFn(stdAuthExporterLbl, []byte(peerPSK), 32)
	if err != nil {
		return "", err
	}
	resp20 := encodeStdAuthResp(status, flags, sessionID, laneID)
	msg := make([]byte, 0, 32+len(masqueSrvRespLbl)+stdAuthRespLen+16)
	msg = append(msg, ekm...)
	msg = append(msg, masqueSrvRespLbl...)
	msg = append(msg, resp20[:]...)
	msg = append(msg, clientSigPrefix[:16]...)
	sig := ed25519.Sign(srvID.LocalPriv, msg)

	var out [masqueRespTokenBytes]byte
	copy(out[:stdAuthRespLen], resp20[:])
	copy(out[stdAuthRespLen:], sig)
	return base64.RawURLEncoding.EncodeToString(out[:]), nil
}

func verifyMasqueAuthResp(
	cliID *Identity,
	exportFn func(label string, context []byte, length int) ([]byte, error),
	clientSigPrefix []byte,
	token string,
) (stdAuthResp, error) {
	var resp stdAuthResp
	if cliID == nil || len(cliID.PeerPub) != ed25519.PublicKeySize || len(clientSigPrefix) < 16 {
		return resp, errCrypto
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(token))
	if err != nil || len(raw) != masqueRespTokenBytes {
		return resp, errCrypto
	}
	resp, err = decodeStdAuthResp(raw[:stdAuthRespLen])
	if err != nil {
		return resp, err
	}
	ekm, err := exportFn(stdAuthExporterLbl, []byte(cliID.PSK), 32)
	if err != nil {
		return resp, err
	}
	msg := make([]byte, 0, 32+len(masqueSrvRespLbl)+stdAuthRespLen+16)
	msg = append(msg, ekm...)
	msg = append(msg, masqueSrvRespLbl...)
	msg = append(msg, raw[:stdAuthRespLen]...)
	msg = append(msg, clientSigPrefix[:16]...)
	if !ed25519.Verify(cliID.PeerPub, msg, raw[stdAuthRespLen:]) {
		return stdAuthResp{}, errCrypto
	}
	return resp, nil
}

func extractBearerToken(hdr string) ([]byte, bool) {
	hdr = strings.TrimSpace(hdr)
	if len(hdr) <= 7 || !strings.EqualFold(hdr[:7], "Bearer ") {
		return nil, false
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(hdr[7:]))
	if err != nil || len(raw) < stdAuthReqLen {
		return nil, false
	}
	return raw, true
}

func buildMasqueQUICClientTLSConfig(id *Identity, sni string, opts SessionOptions) (*mtls.Config, error) {
	if sni == "" {
		sni = DefaultRealitySNI
	}
	roots, err := loadClientRootCAs(opts.CAFile, opts.CAPEM)
	if err != nil {
		return nil, err
	}
	cfg := &mtls.Config{
		ServerName:             sni,
		RootCAs:                roots,
		InsecureSkipVerify:     opts.TLSInsecure,
		MinVersion:             mtls.VersionTLS13,
		MaxVersion:             mtls.VersionTLS13,
		NextProtos:             []string{"h3"},
		CurvePreferences:       []mtls.CurveID{mtls.X25519MLKEM768, mtls.X25519, mtls.CurveP256, mtls.CurveP384},
		SessionTicketsDisabled: false,
		ClientSessionCache:     noOpMetaSessionCache{},
	}
	if opts.Cover.IsReality() && id != nil && len(id.PeerPub) == ed25519.PublicKeySize {
		// Embed ML-KEM-768 key_share + SNI bound knock in ClientHello.Random (standard 8B QUIC CID!).
		cfg.Rand = newQUICRealityRand(deriveRealityKnockKey(id), sni)
		// In bare-IP REALITY mode (no custom CA provided), pin the server's Ed25519 certificate
		// during TLS 1.3 handshake so bearer auth tokens are NEVER leaked if redirected to a donor site.
		if opts.CAFile == "" && len(opts.CAPEM) == 0 && !opts.TLSInsecure {
			peerPub := id.PeerPub
			cfg.InsecureSkipVerify = true
			cfg.VerifyPeerCertificate = func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
				return verifyPinnedEd25519Cert(peerPub, rawCerts)
			}
		}
	}
	return cfg, nil
}

func buildMasqueTCPClientTLSConfig(id *Identity, sni string, opts SessionOptions) (*mtls.Config, error) {
	if sni == "" {
		sni = DefaultRealitySNI
	}
	roots, err := loadClientRootCAs(opts.CAFile, opts.CAPEM)
	if err != nil {
		return nil, err
	}
	cfg := &mtls.Config{
		ServerName:             sni,
		RootCAs:                roots,
		InsecureSkipVerify:     opts.TLSInsecure,
		MinVersion:             mtls.VersionTLS12, // Browser-aligned ClientHello; dialMasqueTCP enforces VersionTLS13 post-handshake
		MaxVersion:             mtls.VersionTLS13,
		NextProtos:             []string{"h2", "http/1.1"}, // Browser-aligned ALPN; dialMasqueTCP enforces h2 post-handshake
		CurvePreferences:       []mtls.CurveID{mtls.X25519MLKEM768, mtls.X25519, mtls.CurveP256, mtls.CurveP384},
		SessionTicketsDisabled: false,
		ClientSessionCache:     noOpMetaSessionCache{},
	}
	if opts.Cover.IsReality() && id != nil && len(id.PeerPub) == ed25519.PublicKeySize {
		// Embed time-bound replay-resistant ML-KEM-768 key_share + SNI bound knock into TLS 1.3
		// ClientHello.SessionID while keeping ClientRandom 100% unmodified crypto/rand.
		cfg.Rand = newTCPRealityRand(deriveRealityKnockKey(id), sni)
		if opts.CAFile == "" && len(opts.CAPEM) == 0 && !opts.TLSInsecure {
			peerPub := id.PeerPub
			cfg.InsecureSkipVerify = true
			cfg.VerifyPeerCertificate = func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
				return verifyPinnedEd25519Cert(peerPub, rawCerts)
			}
		}
	}
	return cfg, nil
}

// --- Server-Side HTTP/3 MASQUE (RFC 9114 / 9297 / 9298) + Fast1RTT Handoff ---

type masqueQUICConnInfo struct {
	conn     *quic.Conn
	mux      *stdQUICMuxConn
	sockIsV6 bool
	qcc      *rillQuicCC
	entryID  uint16
}

type masqueQUICConnInfoKey struct{}

type masqueQUICServer struct {
	srv      *Server
	h3Srv    *http3.Server
	fallback mhttp.Handler
	conns    sync.Map // *quic.Conn -> *masqueQUICConnInfo
}

func newMasqueQUICServer(s *Server) *masqueQUICServer {
	fbCfg := s.WebFallback
	if fbCfg.ProxyURL == "" && fbCfg.RootDir == "" && s.FallbackAddr != "" {
		fbCfg.ProxyURL = s.FallbackAddr
	}
	m := &masqueQUICServer{
		srv:      s,
		fallback: newMetaWebFallbackHandler(fbCfg),
	}
	m.h3Srv = &http3.Server{
		EnableDatagrams: true,
		Handler:         mhttp.HandlerFunc(m.handleHTTP3),
		ConnContext: func(ctx context.Context, c *quic.Conn) context.Context {
			if v, ok := m.conns.Load(c); ok {
				return context.WithValue(ctx, masqueQUICConnInfoKey{}, v.(*masqueQUICConnInfo))
			}
			return ctx
		},
	}
	return m
}

func (m *masqueQUICServer) serveConn(ctx context.Context, conn *quic.Conn, mux *stdQUICMuxConn, sockIsV6 bool, entryID uint16) {
	cubicMode := strings.EqualFold(m.srv.Options.QuicCC, "cubic")
	var qcc *rillQuicCC
	if !cubicMode {
		qcc = newRillQuicCC()
		conn.SetCongestionControl(qcc)
	}
	info := &masqueQUICConnInfo{
		conn:     conn,
		mux:      mux,
		sockIsV6: sockIsV6,
		qcc:      qcc,
		entryID:  entryID,
	}
	m.conns.Store(conn, info)
	defer m.conns.Delete(conn)

	if !m.srv.AllowLegacyAuth {
		defer func() {
			// ServeQUICConn does not close conn on return; ensure clean teardown if not already handed off.
			_ = conn.CloseWithError(0, "")
		}()
		_ = m.h3Srv.ServeQUICConn(conn)
		return
	}

	// Dual-mode rolling-migration listener: send HTTP/3 SETTINGS on the control stream while
	// inspecting the first bidirectional stream via non-consuming varint Peek. A legacy raw
	// "-cover quic" client writes "RL3Q" (2-byte varint 0x124c) without ever sending an H3
	// control stream, so NewRawServerConn never starts H3 datagram reading and both Fast1RTT
	// and -quic-cc cubic legacy clients hand off cleanly alongside HTTP/3 MASQUE clients.
	hconn, err := m.h3Srv.NewRawServerConn(conn)
	if err != nil {
		_ = conn.CloseWithError(0, "")
		return
	}
	go func() {
		for {
			ustr, uerr := conn.AcceptUniStream(conn.Context())
			if uerr != nil {
				return
			}
			go hconn.HandleUnidirectionalStream(ustr)
		}
	}()

	firstStr, err := conn.AcceptStream(ctx)
	if err != nil {
		_ = conn.CloseWithError(0, "")
		return
	}
	if ft, perr := quicvarint.Peek(firstStr); perr == nil && ft == 0x124c {
		// Legacy "RL3Q" auth stream: handleStdQUICAuthStream owns conn lifecycle from here.
		m.srv.handleStdQUICAuthStream(ctx, conn, firstStr, mux, sockIsV6, qcc, entryID)
		return
	}

	defer func() { _ = conn.CloseWithError(0, "") }()
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		hconn.HandleRequestStream(firstStr)
	}()
	for {
		str, aerr := conn.AcceptStream(ctx)
		if aerr != nil {
			break
		}
		wg.Add(1)
		go func(s *quic.Stream) {
			defer wg.Done()
			hconn.HandleRequestStream(s)
		}(str)
	}
	wg.Wait()
}

func (m *masqueQUICServer) handleHTTP3(w mhttp.ResponseWriter, r *mhttp.Request) {
	if r.Method != mhttp.MethodConnect || !strings.EqualFold(r.Proto, masqueProtocolName) || !m.srv.matchMasquePath(r.URL.Path) {
		m.fallback.ServeHTTP(w, r)
		return
	}
	rawAuth, ok := extractBearerToken(r.Header.Get("Proxy-Authorization"))
	if !ok || len(rawAuth) < stdAuthReqLen || len(rawAuth) > stdAuthReqLen+32+1+20+1+20 {
		m.fallback.ServeHTTP(w, r)
		return
	}
	if r.TLS == nil || r.TLS.DidResume {
		m.fallback.ServeHTTP(w, r)
		return
	}
	req, peer, verr := verifyStdAuthReqWithPeer(stdAuthMagicQUIC, m.srv.peerRegistry(), r.TLS.ExportKeyingMaterial, rawAuth[:stdAuthReqLen])
	if verr != nil || peer == nil || peer.ID == nil {
		m.fallback.ServeHTTP(w, r)
		return
	}
	info, _ := r.Context().Value(masqueQUICConnInfoKey{}).(*masqueQUICConnInfo)
	if info == nil || info.conn == nil {
		m.fallback.ServeHTTP(w, r)
		return
	}

	var (
		hasFastMeta bool
		clientRand  [32]byte
		clientDCID  []byte
		serverDCID  []byte
	)
	if req.Flags&stdAuthFlagFast1RTT != 0 {
		meta := rawAuth[stdAuthReqLen:]
		if len(meta) == stdFast1RTTMetaLen {
			// Legacy 40-byte Fast1RTT meta: [32B clientRand | 4B clientDCID | 4B serverDCID]
			copy(clientRand[:], meta[0:32])
			clientDCID = append([]byte(nil), meta[32:36]...)
			serverDCID = append([]byte(nil), meta[36:40]...)
			hasFastMeta = true
		} else if len(meta) >= 32+1+4+stdFast1RTTCIDLen && meta[32]&0x80 == 0 {
			// Variable clientDCID + 4B serverDCID Fast1RTT meta:
			// [32B clientRand | 1B cidLen | clientDCID[cidLen] | 4B serverDCID]
			cidLen := int(meta[32])
			if cidLen >= 4 && cidLen <= 20 && len(meta) == 32+1+cidLen+stdFast1RTTCIDLen {
				copy(clientRand[:], meta[0:32])
				clientDCID = append([]byte(nil), meta[33:33+cidLen]...)
				serverDCID = append([]byte(nil), meta[33+cidLen:33+cidLen+stdFast1RTTCIDLen]...)
				hasFastMeta = true
			}
		} else if len(meta) >= 32+1+4+1+4 && meta[32]&0x80 != 0 {
			// Variable clientDCID + variable serverDCID Fast1RTT meta (donor-mirrored SCID 4..20B):
			// [32B clientRand | (0x80|cLen) | clientDCID[cLen] | sLen | serverDCID[sLen]]
			cLen := int(meta[32] & 0x7f)
			if cLen >= 4 && cLen <= 20 && 33+cLen < len(meta) {
				sLen := int(meta[33+cLen])
				if sLen >= 4 && sLen <= 20 && len(meta) == 32+1+cLen+1+sLen {
					copy(clientRand[:], meta[0:32])
					clientDCID = append([]byte(nil), meta[33:33+cLen]...)
					serverDCID = append([]byte(nil), meta[34+cLen:34+cLen+sLen]...)
					hasFastMeta = true
				}
			}
		}
	}

	conn := info.conn
	mux := info.mux
	qcc := info.qcc
	cubicMode := strings.EqualFold(m.srv.Options.QuicCC, "cubic")

	isV6 := info.sockIsV6
	var remoteAP netip.AddrPort
	if ua, ok := conn.RemoteAddr().(*net.UDPAddr); ok {
		remoteAP = ua.AddrPort()
		isV6 = ua.IP.To4() == nil
	}
	entryID := info.entryID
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

	sess, laneID := m.srv.admitStdSession(req)
	if sess == nil {
		m.fallback.ServeHTTP(w, r)
		return
	}

	laneToken := randomUint64()
	clientSigPrefix := rawAuth[28:44]

	// Branch A: Fast1RTT zero-copy RFC 9001 handoff on direct UDP socket (-quic-cc rill).
	connMeta := stdQUICConnMetaFromContext(conn.Context())
	if !cubicMode && hasFastMeta && mux != nil && connMeta != nil {
		if cr, cliSec, srvSec, ok := connMeta.keyLog.PopSingle(); ok &&
			subtle.ConstantTimeCompare(cr[:], clientRand[:]) == 1 &&
			connMeta.verifyFastMetaVar(clientDCID, serverDCID) {
			if fc, ferr := newFastQUICCryptoVar(r.TLS.CipherSuite, srvSec, cliSec, clientDCID, serverDCID, stdFast1RTTStartPN); ferr == nil {
				srvCIDKey := makeCIDKey(serverDCID)
				bootDone := make(chan struct{})
				var bootClosed atomic.Bool
				closeBootstrap := func() {
					if bootClosed.Swap(true) {
						return
					}
					close(bootDone)
					cids := connMeta.clientDCIDSnapshotVar(clientDCID)
					for _, cid := range cids {
						mux.SuppressOutgoingPeerDCIDKey(remoteAP, cid)
					}
					go func() {
						defer func() {
							for _, cid := range cids {
								mux.UnsuppressOutgoingPeerDCIDKey(remoteAP, cid)
							}
						}()
						_ = conn.CloseWithError(0, "")
					}()
				}

				var lanePtr atomic.Pointer[laneState]
				fastEntry, registered := mux.TryRegisterFastKey(srvCIDKey, fc, func(rillPN uint64, rillPlain []byte, isClose bool, from netip.AddrPort, localIP netip.Addr) {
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
							mux.UnregisterFastKeyEntry(srvCIDKey, fastEntry)
							mux.forgetPeerLocalIP(remoteAP)
						})
					}

					lane := sess.AddFastQUICLaneWithEntry(laneID, laneToken, mux.UDPConn, remoteAP, isV6, entryID, 0, mux.caps, fc, laneJoining, fastClose)
					if lane == nil {
						mux.UnregisterFastKeyEntry(srvCIDKey, fastEntry)
						mux.forgetPeerLocalIP(remoteAP)
						m.fallback.ServeHTTP(w, r)
						return
					}
					if initLocalIP := mux.PeerLocalIP(remoteAP); initLocalIP.IsValid() {
						sess.SetLaneLocalIP(lane, initLocalIP)
					}
					seedLaneSRTTFromQCC(sess, lane, qcc)
					lanePtr.Store(lane)

					respToken, serr := encodeMasqueAuthResp(m.srv.primaryIdentity(), peer.ID.PSK, r.TLS.ExportKeyingMaterial, clientSigPrefix, 0, req.Flags, sess.sessionID, lane.id)
					if serr != nil {
						sess.removeUnconfirmedLane(lane)
						fastClose()
						if !req.isJoin() {
							sess.Close()
						}
						m.fallback.ServeHTTP(w, r)
						return
					}

					w.Header().Set("Capsule-Protocol", "?1")
					w.Header().Set(masqueRespHeader, respToken)
					w.WriteHeader(mhttp.StatusOK)
					if fl, ok := w.(mhttp.Flusher); ok {
						fl.Flush()
					}
					// Hijack HTTP/3 stream so http3 does not auto-FIN before the client completes Fast1RTT switch.
					if hs, ok := w.(http3.HTTPStreamer); ok {
						_ = hs.HTTPStream()
					}
					t := time.NewTimer(5 * time.Second)
					defer t.Stop()
					select {
					case <-bootDone:
					case <-r.Context().Done():
						closeBootstrap()
					case <-t.C:
						closeBootstrap()
					}
					return
				}
			}
		}
	}

	// Branch B: Genuine RFC 9297 HTTP/3 Datagrams on the hijacked Extended CONNECT stream
	// (used for -quic-cc cubic, multi-entry backhaul ingress, or when Fast1RTT is unavailable).
	respFlags := req.Flags &^ stdAuthFlagFast1RTT
	respToken, serr := encodeMasqueAuthResp(m.srv.primaryIdentity(), peer.ID.PSK, r.TLS.ExportKeyingMaterial, clientSigPrefix, 0, respFlags, sess.sessionID, laneID)
	if serr != nil {
		if !req.isJoin() {
			sess.Close()
		}
		m.fallback.ServeHTTP(w, r)
		return
	}
	hs, ok := w.(http3.HTTPStreamer)
	if !ok {
		if !req.isJoin() {
			sess.Close()
		}
		m.fallback.ServeHTTP(w, r)
		return
	}

	w.Header().Set("Capsule-Protocol", "?1")
	w.Header().Set(masqueRespHeader, respToken)
	w.WriteHeader(mhttp.StatusOK)
	if fl, ok := w.(mhttp.Flusher); ok {
		fl.Flush()
	}
	h3Str := hs.HTTPStream()

	pump := newH3LanePump(conn, nil, nil, h3Str, sess, nil, cubicMode)
	lane := sess.AddStdQUICLaneWithEntry(laneID, laneToken, remoteAP, isV6, entryID, 0, stdQUICInitialMTU, pump.send, pump.sendBatch, pump.canSend, pump.close)
	if lane == nil {
		pump.close()
		if !req.isJoin() {
			sess.Close()
		}
		return
	}
	pump.lane = lane
	if qcc != nil {
		qcc.attachLane(lane)
		seedLaneSRTTFromQCC(sess, lane, qcc)
	}
	pump.start()

	// Keep the HTTP/3 handler alive until the lane closes so RFC 9297 stream datagrams remain registered.
	select {
	case <-pump.done:
	case <-r.Context().Done():
		pump.close()
	}
}

func seedLaneSRTTFromQCC(sess *Session, lane *laneState, qcc *rillQuicCC) {
	if sess == nil || lane == nil || qcc == nil || qcc.rtt == nil {
		return
	}
	sr := qcc.rtt.SmoothedRTT()
	if sr < time.Millisecond || sr > 2*time.Second {
		return
	}
	now := time.Now()
	sess.stateMu.Lock()
	if lane.cc != nil && lane.cc.SRTT == 0 {
		lane.cc.SRTT = sr
		lane.cc.LatestRTT = sr
		lane.cc.MinRTT = lane.cc.MinRTTFilter.Update(sr, now)
	}
	sess.stateMu.Unlock()
}

// --- Client-Side HTTP/3 MASQUE Dialer (RFC 9298 Extended CONNECT + Mutual Auth + Fast1RTT) ---

func (c *Client) dialMasqueQUICConn(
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
	if c.Options.Cover.IsReality() {
		cidLen = realityQUICClientCIDLen
	} else if !cubicMode {
		cidLen = stdFast1RTTCIDLen
	}
	tr = &quic.Transport{Conn: mux, ConnectionIDLength: cidLen}

	sni := strings.TrimSpace(sniOverride)
	if sni == "" {
		sni = strings.TrimSpace(c.Options.MimicServerName)
	}
	if sni == "" {
		if h, _, splitErr := net.SplitHostPort(endpoint); splitErr == nil && net.ParseIP(h) == nil {
			sni = h
		}
	}
	tlsConf, terr := buildMasqueQUICClientTLSConfig(c.Identity, sni, c.Options)
	if terr != nil {
		_ = tr.Close()
		_ = sock.Close()
		err = terr
		return
	}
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

	h3Tr := &http3.Transport{EnableDatagrams: true}
	h3Conn := h3Tr.NewClientConn(conn)
	select {
	case <-h3Conn.ReceivedSettings():
	case <-dialCtx.Done():
		_ = conn.CloseWithError(0, "")
		_ = tr.Close()
		_ = sock.Close()
		err = dialCtx.Err()
		return
	}
	if !h3Conn.Settings().EnableExtendedConnect || !h3Conn.Settings().EnableDatagrams {
		_ = conn.CloseWithError(0, "")
		_ = tr.Close()
		_ = sock.Close()
		err = errors.New("rill masque: server did not negotiate HTTP/3 Extended CONNECT + Datagrams")
		return
	}

	var (
		wantFast   bool
		cliSec     []byte
		srvSec     []byte
		clientDCID []byte
		serverDCID []byte
		metaBuf    [32 + 1 + 20 + 1 + 20]byte
		metaLen    int
	)
	if !cubicMode && cliMeta != nil {
		if cr, cs, ss, ok1 := cliMeta.keyLog.PopSingle(); ok1 {
			if cDCID, sDCID, ok2 := mux.ObservedClientHandshakeCIDsVar(); ok2 && cliMeta.verifyFastMetaVar(cDCID, sDCID) {
				wantFast = true
				cliSec, srvSec = cs, ss
				clientDCID, serverDCID = cDCID, sDCID
				flags |= stdAuthFlagFast1RTT
				copy(metaBuf[0:32], cr[:])
				if len(cDCID) == stdFast1RTTCIDLen && len(sDCID) == stdFast1RTTCIDLen {
					copy(metaBuf[32:36], cDCID)
					copy(metaBuf[36:40], sDCID)
					metaLen = stdFast1RTTMetaLen
				} else if len(sDCID) == stdFast1RTTCIDLen {
					metaBuf[32] = byte(len(cDCID))
					copy(metaBuf[33:33+len(cDCID)], cDCID)
					copy(metaBuf[33+len(cDCID):33+len(cDCID)+stdFast1RTTCIDLen], sDCID)
					metaLen = 32 + 1 + len(cDCID) + stdFast1RTTCIDLen
				} else {
					metaBuf[32] = 0x80 | byte(len(cDCID))
					copy(metaBuf[33:33+len(cDCID)], cDCID)
					metaBuf[33+len(cDCID)] = byte(len(sDCID))
					copy(metaBuf[34+len(cDCID):34+len(cDCID)+len(sDCID)], sDCID)
					metaLen = 32 + 1 + len(cDCID) + 1 + len(sDCID)
				}
			}
		}
	}

	reqBytes, rerr := buildStdAuthReq(stdAuthMagicQUIC, c.Identity, tlsState.ExportKeyingMaterial, flags, byte(c.Options.Lanes), sessionID, laneID, joinSeq)
	if rerr != nil {
		_ = conn.CloseWithError(0, "")
		_ = tr.Close()
		_ = sock.Close()
		err = rerr
		return
	}
	var rawTok [stdAuthReqLen + 32 + 1 + 20 + 1 + 20]byte
	tokN := copy(rawTok[:], reqBytes[:])
	if wantFast {
		tokN += copy(rawTok[tokN:], metaBuf[:metaLen])
	}
	bearer := "Bearer " + base64.RawURLEncoding.EncodeToString(rawTok[:tokN])

	reqStr, serr := h3Conn.OpenRequestStream(dialCtx)
	if serr != nil {
		_ = conn.CloseWithError(0, "")
		_ = tr.Close()
		_ = sock.Close()
		err = serr
		return
	}
	_ = reqStr.SetDeadline(time.Now().Add(timeout))

	mpath := masquePathOverride
	if mpath == "" {
		mpath = c.Options.MasquePath
	}
	mpath = resolveClientMasquePath(mpath, c.Identity)
	authority := sni
	if authority == "" {
		authority = remote.String()
	}
	h3Req := &mhttp.Request{
		Method: mhttp.MethodConnect,
		Proto:  masqueProtocolName,
		Host:   authority,
		URL: &url.URL{
			Scheme: "https",
			Host:   authority,
			Path:   mpath,
		},
		Header: mhttp.Header{
			"Capsule-Protocol":    {"?1"},
			"Proxy-Authorization": {bearer},
			"User-Agent":          {"Mozilla/5.0"},
		},
	}

	authStart := time.Now()
	if werr := reqStr.SendRequestHeader(h3Req); werr != nil {
		_ = reqStr.Close()
		_ = conn.CloseWithError(0, "")
		_ = tr.Close()
		_ = sock.Close()
		err = werr
		return
	}
	httpResp, rerr := reqStr.ReadResponse()
	if rerr != nil {
		_ = reqStr.Close()
		_ = conn.CloseWithError(0, "")
		_ = tr.Close()
		_ = sock.Close()
		err = rerr
		return
	}
	_ = reqStr.SetDeadline(time.Time{})
	hsRTT = time.Since(authStart)
	if qcc != nil && qcc.rtt != nil {
		if sr := qcc.rtt.SmoothedRTT(); sr > 0 && (hsRTT <= 0 || sr < hsRTT) {
			hsRTT = sr
		}
	}
	if httpResp.StatusCode != mhttp.StatusOK {
		_ = reqStr.Close()
		_ = conn.CloseWithError(0, "")
		_ = tr.Close()
		_ = sock.Close()
		err = fmt.Errorf("rill masque: unexpected HTTP/3 status %d", httpResp.StatusCode)
		return
	}

	resp, err = verifyMasqueAuthResp(c.Identity, tlsState.ExportKeyingMaterial, reqBytes[28:44], httpResp.Header.Get(masqueRespHeader))
	if err != nil {
		_ = reqStr.Close()
		_ = conn.CloseWithError(0, "")
		_ = tr.Close()
		_ = sock.Close()
		return
	}

	if wantFast && resp.Flags&stdAuthFlagFast1RTT != 0 && cliMeta.verifyFastMetaVar(clientDCID, serverDCID) {
		fc, ferr := newFastQUICCryptoVar(tlsState.CipherSuite, cliSec, srvSec, serverDCID, clientDCID, stdFast1RTTStartPN)
		if ferr == nil {
			mux.SuppressAllWrites()
			_ = tr.Close()
			clearClientExtraSockOpts(sock, isV6)
			fastFC = fc
			caps = mux.caps
			conn = nil
			tr = nil
			qcc = nil
			return
		}
	}

	h3IO = reqStr
	return
}

// --- Server & Client HTTP/2 + HTTP/1.1 HTTPT over TLS 1.3 TCP ---

type h2RailPump struct {
	reader    io.Reader
	writer    io.Writer
	flushFn   func()
	closeFn   func()
	lane      *laneState
	sess      *Session
	txCh      chan quicTxBuf
	done      chan struct{}
	txDone    chan struct{}
	closeOnce sync.Once
}

func newH2RailPump(r io.Reader, w io.Writer, flushFn, closeFn func(), sess *Session, lane *laneState) *h2RailPump {
	return &h2RailPump{
		reader:  r,
		writer:  w,
		flushFn: flushFn,
		closeFn: closeFn,
		lane:    lane,
		sess:    sess,
		txCh:    make(chan quicTxBuf, stdTLSTxQueueCap),
		done:    make(chan struct{}),
		txDone:  make(chan struct{}),
	}
}

func (p *h2RailPump) start() {
	go p.txLoop()
	go p.rxLoop()
}

func (p *h2RailPump) canSend() bool {
	select {
	case <-p.done:
		return false
	default:
	}
	return len(p.txCh) < stdTLSTxDataLimit
}

func (p *h2RailPump) send(pkt []byte) error {
	if len(pkt) == 0 || len(pkt) > MaxWireDatagram {
		return errWire
	}
	select {
	case <-p.done:
		return errSessionClosed
	default:
	}
	wb := getWireBuf()
	n := copy(wb[:], pkt)
	select {
	case p.txCh <- quicTxBuf{buf: wb, n: n}:
		return nil
	case <-p.done:
		putWireBuf(wb)
		return errSessionClosed
	default:
		putWireBuf(wb)
		return errTxQueueFull
	}
}

func (p *h2RailPump) txLoop() {
	defer close(p.txDone)
	bw := bufio.NewWriterSize(p.writer, stdTLSWriteBufSize)
	var lenHdr [2]byte
	for {
		var first quicTxBuf
		select {
		case <-p.done:
			p.drainTxPool()
			return
		case first = <-p.txCh:
		}
		writeOne := func(item quicTxBuf) error {
			be.PutUint16(lenHdr[:], uint16(item.n))
			_, e1 := bw.Write(lenHdr[:])
			_, e2 := bw.Write(item.buf[:item.n])
			putWireBuf(item.buf)
			if e1 != nil {
				return e1
			}
			return e2
		}
		wasFull := len(p.txCh) >= stdTLSTxDataLimit-1
		if err := writeOne(first); err != nil {
			p.close()
			p.drainTxPool()
			return
		}
	drainLoop:
		for bw.Buffered() < stdTLSWriteBufSize-MaxWireDatagram-2 {
			select {
			case next := <-p.txCh:
				if err := writeOne(next); err != nil {
					p.close()
					p.drainTxPool()
					return
				}
			default:
				break drainLoop
			}
		}
		if err := bw.Flush(); err != nil {
			p.close()
			p.drainTxPool()
			return
		}
		if p.flushFn != nil {
			p.flushFn()
		}
		if wasFull && p.sess != nil {
			p.sess.wakeTX()
		}
	}
}

func (p *h2RailPump) drainTxPool() {
	for {
		select {
		case item := <-p.txCh:
			putWireBuf(item.buf)
		default:
			return
		}
	}
}

func (p *h2RailPump) rxLoop() {
	defer func() {
		p.close()
		if p.sess != nil && p.lane != nil {
			p.sess.onRailClosed(p.lane.id)
		}
	}()
	br := bufio.NewReaderSize(p.reader, 32<<10)
	var lenHdr [2]byte
	var buf [MaxWireDatagram]byte
	for {
		if p.sess.Context().Err() != nil {
			return
		}
		if _, err := io.ReadFull(br, lenHdr[:]); err != nil {
			return
		}
		n := int(be.Uint16(lenHdr[:]))
		if n < StdPlainHdrLen || n > MaxWireDatagram {
			return
		}
		if _, err := io.ReadFull(br, buf[:n]); err != nil {
			return
		}
		p.sess.HandlePlainDatagram(p.lane, buf[:n])
	}
}

func (p *h2RailPump) close() {
	p.closeOnce.Do(func() {
		close(p.done)
		if p.closeFn != nil {
			p.closeFn()
		}
	})
}

type tcpEntryCtxKey struct{}

// serveMasqueTCP runs a genuine net/http + HTTP/2 TLS 1.3 server on ln with real CA/ACME certs
// and HTTPT full-duplex POST tunneling on the secret path. Unauthenticated traffic and active
// probes are served identically to a real HTTPS website via WebFallback.
func (s *Server) serveMasqueTCP(ln net.Listener, fallbackAddr string) error {
	cp, err := s.getCertProvider()
	if err != nil {
		return err
	}
	if err := cp.StartACMEHTTP(s.ctx); err != nil {
		return err
	}

	fbCfg := s.WebFallback
	if fbCfg.ProxyURL == "" && fbCfg.RootDir == "" && fallbackAddr != "" {
		fbCfg.ProxyURL = fallbackAddr
	}
	if fbCfg.AltSvcPort == 0 && len(s.Options.ServerPorts) > 0 {
		fbCfg.AltSvcPort = int(s.Options.ServerPorts[0])
	}
	fallback := newStdWebFallbackHandler(fbCfg)

	handler := stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
		if r.Method != stdhttp.MethodPost || !s.matchMasquePath(r.URL.Path) {
			fallback.ServeHTTP(w, r)
			return
		}
		rawAuth, ok := extractBearerToken(r.Header.Get("Authorization"))
		if !ok || len(rawAuth) != stdAuthReqLen {
			fallback.ServeHTTP(w, r)
			return
		}
		if r.TLS == nil || r.TLS.DidResume {
			fallback.ServeHTTP(w, r)
			return
		}
		req, peer, verr := verifyStdAuthReqWithPeer(stdAuthMagicTCP, s.peerRegistry(), r.TLS.ExportKeyingMaterial, rawAuth[:stdAuthReqLen])
		if verr != nil || peer == nil || peer.ID == nil {
			fallback.ServeHTTP(w, r)
			return
		}
		flusher, ok := w.(stdhttp.Flusher)
		if !ok {
			fallback.ServeHTTP(w, r)
			return
		}

		sess, laneID := s.admitStdSession(req)
		if sess == nil {
			fallback.ServeHTTP(w, r)
			return
		}
		respToken, serr := encodeMasqueAuthResp(s.primaryIdentity(), peer.ID.PSK, r.TLS.ExportKeyingMaterial, rawAuth[28:44], 0, req.Flags, sess.sessionID, laneID)
		if serr != nil {
			if !req.isJoin() {
				sess.Close()
			}
			fallback.ServeHTTP(w, r)
			return
		}

		isV6 := false
		if host, _, splitErr := net.SplitHostPort(r.RemoteAddr); splitErr == nil {
			if ip := net.ParseIP(host); ip != nil && ip.To4() == nil {
				isV6 = true
			}
		}
		var entryID uint16
		if v, ok := r.Context().Value(tcpEntryCtxKey{}).(uint16); ok {
			entryID = v
		}

		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set(masqueRespHeader, respToken)
		w.WriteHeader(stdhttp.StatusOK)
		flusher.Flush()

		var closeOnce sync.Once
		reqCtx, reqCancel := context.WithCancel(r.Context())
		defer reqCancel()

		pump := newH2RailPump(r.Body, w, flusher.Flush, func() {
			closeOnce.Do(func() {
				reqCancel()
				_ = r.Body.Close()
			})
		}, sess, nil)
		lane := sess.AddPlainRailWithEntry(laneID, randomUint64(), isV6, entryID, 0, WideProbeDatagram, pump.send, pump.canSend, pump.close)
		if lane == nil {
			pump.close()
			if !req.isJoin() {
				sess.Close()
			}
			return
		}
		pump.lane = lane
		pump.start()

		select {
		case <-pump.done:
		case <-reqCtx.Done():
			pump.close()
		}
		// Wait for txLoop to exit before ServeHTTP returns so http2.responseWriter.handlerDone
		// never races with an in-flight Flush()!
		<-pump.txDone
	})

	tlsConf := cp.buildTCPTLSConfig()
	httpSrv := &stdhttp.Server{
		Handler:           handler,
		TLSConfig:         tlsConf,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       90 * time.Second,
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			if tc, ok := c.(*stdtls.Conn); ok {
				c = tc.NetConn()
			}
			if ec, ok := c.(interface{ EntryID() uint16 }); ok {
				return context.WithValue(ctx, tcpEntryCtxKey{}, ec.EntryID())
			}
			return ctx
		},
	}
	h2Srv := &http2.Server{
		MaxConcurrentStreams: 256,
		IdleTimeout:          90 * time.Second,
	}
	if err := http2.ConfigureServer(httpSrv, h2Srv); err != nil {
		return err
	}

	// True TCP-REALITY mode (bare-IP default without real CA cert): peek raw TLS ClientHello
	// BEFORE crypto/tls.Server runs. Unauthenticated & replayed probes are transparently
	// L4-spliced to the genuine donor HTTPS site — Rill NEVER exposes a self-signed certificate!
	if tcpGate := s.getTCPRealityGate(); tcpGate != nil {
		donorAddr := s.effectiveRealityDest()
		if donorAddr == "" {
			donorAddr = fallbackAddr
		}
		go func() {
			<-s.ctx.Done()
			_ = ln.Close()
		}()
		for {
			rawConn, aerr := ln.Accept()
			if aerr != nil {
				if s.ctx.Err() != nil {
					return nil
				}
				return aerr
			}
			go func(rc net.Conn) {
				if tc, ok := rc.(*net.TCPConn); ok {
					_ = tc.SetNoDelay(true)
				}
				var entryID uint16
				if ec, ok := rc.(interface{ EntryID() uint16 }); ok {
					entryID = ec.EntryID()
				}
				// Buffer full TLS 1.3 PQ ClientHello record (up to 16 KiB + 5B record header)
				// so tcpGate verifies the ML-KEM-768 key_share binding without consuming stream bytes.
				// For stalled/incomplete TLS records (>80ms), speculatively open an idle TCP socket to
				// the donor (sending zero bytes) so incomplete probes close in lockstep with Donor's
				// own timeout instead of stacking peekDeadline + T_donor.
				br := bufio.NewReaderSize(rc, 16384+16)
				specDial := startTCPRealitySpecDial(s.ctx, rc, donorAddr)
				_ = rc.SetReadDeadline(time.Now().Add(tcpRealityPeekDeadline))
				authed := tcpGate.AuthorizeClientHello(br)
				_ = rc.SetReadDeadline(time.Time{})
				if !authed {
					up, upPrefix, donorClosed := specDial.takeForFallback()
					if donorClosed {
						_ = rc.Close()
						return
					}
					if up != nil {
						splicePreDialedConn(&prefixedConn{Conn: rc, r: br}, up, nil, upPrefix)
						return
					}
					spliceWithPrefix(&prefixedConn{Conn: rc, r: br}, nil, donorAddr)
					return
				}
				specDial.cancelAndClose()
				// Align local ServerHello RTT with VPS <-> Donor handshake RTT so active probes
				// cannot separate authorized vs. donor-spliced TCP-REALITY connections by latency.
				sleepWithContext(s.ctx, s.getRealityDonorProfile().tcpPaceDelay())
				tlsConn := stdtls.Server(&prefixedConn{Conn: rc, r: br}, tlsConf)
				_ = tlsConn.SetDeadline(time.Now().Add(8 * time.Second))
				hsCtx, hsCancel := context.WithTimeout(s.ctx, 8*time.Second)
				herr := tlsConn.HandshakeContext(hsCtx)
				hsCancel()
				if herr != nil {
					_ = tlsConn.Close()
					return
				}
				_ = tlsConn.SetDeadline(time.Time{})
				defer tlsConn.Close()
				connCtx := s.ctx
				if entryID != 0 {
					connCtx = context.WithValue(connCtx, tcpEntryCtxKey{}, entryID)
				}
				h2Srv.ServeConn(tlsConn, &http2.ServeConnOpts{
					Context:    connCtx,
					BaseConfig: httpSrv,
					Handler:    handler,
				})
			}(rawConn)
		}
	}

	if !s.AllowLegacyAuth {
		go func() {
			<-s.ctx.Done()
			shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			_ = httpSrv.Shutdown(shutCtx)
			cancel()
		}()
		tlsLn := stdtls.NewListener(ln, tlsConf)
		err = httpSrv.Serve(tlsLn)
		if errors.Is(err, stdhttp.ErrServerClosed) {
			return nil
		}
		return err
	}

	// Dual-mode rolling-migration listener: accept TLS 1.3 connections and peek the first 4
	// decrypted bytes. Legacy "-cover quic" TCP rails write "RL3T"; HTTP/2 HTTPT and HTTPS
	// fallback traffic dispatch seamlessly to h2Srv.ServeConn or HTTP/1.1 httpSrv.
	h1Ln := newChanListener(ln.Addr())
	go func() {
		_ = httpSrv.Serve(h1Ln)
	}()
	go func() {
		<-s.ctx.Done()
		_ = ln.Close()
		_ = h1Ln.Close()
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		_ = httpSrv.Shutdown(shutCtx)
		cancel()
	}()
	defer h1Ln.Close()

	for {
		rawConn, aerr := ln.Accept()
		if aerr != nil {
			if s.ctx.Err() != nil {
				return nil
			}
			return aerr
		}
		go func(rc net.Conn) {
			if tc, ok := rc.(*net.TCPConn); ok {
				_ = tc.SetNoDelay(true)
			}
			var entryID uint16
			if ec, ok := rc.(interface{ EntryID() uint16 }); ok {
				entryID = ec.EntryID()
			}
			tlsConn := stdtls.Server(rc, tlsConf)
			_ = tlsConn.SetDeadline(time.Now().Add(8 * time.Second))
			hsCtx, hsCancel := context.WithTimeout(s.ctx, 8*time.Second)
			herr := tlsConn.HandshakeContext(hsCtx)
			hsCancel()
			if herr != nil {
				_ = tlsConn.Close()
				return
			}
			br := bufio.NewReaderSize(tlsConn, 4096)
			magic, perr := br.Peek(4)
			_ = tlsConn.SetDeadline(time.Time{})
			if perr != nil {
				_ = tlsConn.Close()
				return
			}
			if [4]byte(magic) == stdAuthMagicTCP {
				s.handleStdTCPLegacyStream(rc, tlsConn, br, entryID, fallbackAddr)
				return
			}
			pc := &tlsPrefixedConn{Conn: tlsConn, r: br, entryID: entryID}
			if tlsConn.ConnectionState().NegotiatedProtocol == "h2" {
				defer tlsConn.Close()
				connCtx := s.ctx
				if entryID != 0 {
					connCtx = context.WithValue(connCtx, tcpEntryCtxKey{}, entryID)
				}
				h2Srv.ServeConn(pc, &http2.ServeConnOpts{
					Context:    connCtx,
					BaseConfig: httpSrv,
					Handler:    handler,
				})
				return
			}
			if !h1Ln.enqueue(pc) {
				_ = tlsConn.Close()
			}
		}(rawConn)
	}
}

type tlsPrefixedConn struct {
	*stdtls.Conn
	r       io.Reader
	entryID uint16
}

const (
	tcpRealityPeekDeadline = 4 * time.Second
	tcpRealitySpecDialWait = 80 * time.Millisecond
)

var tcpRealitySpecDialSem = make(chan struct{}, 128)

// tcpRealitySpecDial aligns stalled/incomplete TCP-REALITY probe timeouts with the
// donor's own handshake deadline. Fast complete ClientHellos (<80ms) never trigger it;
// stalled probes open an idle donor socket at 80ms (forwarding zero bytes before auth
// fails) so Donor's timeout clock runs in parallel rather than stacking after peek timeout.
type tcpRealitySpecDial struct {
	mu          sync.Mutex
	timer       *time.Timer
	started     bool
	abandon     bool
	handoff     bool
	dialCancel  context.CancelFunc
	done        chan struct{}
	up          net.Conn
	firstByte   [1]byte
	hasFirst    bool
	donorClosed atomic.Bool
}

func startTCPRealitySpecDial(parent context.Context, rc net.Conn, donorAddr string) *tcpRealitySpecDial {
	if donorAddr == "" {
		return nil
	}
	if parent == nil {
		parent = context.Background()
	}
	dialCtx, dialCancel := context.WithCancel(parent)
	d := &tcpRealitySpecDial{
		dialCancel: dialCancel,
		done:       make(chan struct{}),
	}
	d.timer = time.AfterFunc(tcpRealitySpecDialWait, func() {
		d.mu.Lock()
		if d.abandon || d.handoff {
			d.mu.Unlock()
			return
		}
		d.started = true
		d.mu.Unlock()
		defer close(d.done)

		select {
		case tcpRealitySpecDialSem <- struct{}{}:
			defer func() { <-tcpRealitySpecDialSem }()
		default:
			return
		}

		dialer := net.Dialer{Timeout: 3 * time.Second}
		up, err := dialer.DialContext(dialCtx, "tcp", donorAddr)
		if err != nil {
			return
		}

		d.mu.Lock()
		if d.abandon {
			d.mu.Unlock()
			_ = up.Close()
			return
		}
		d.up = up
		if d.handoff {
			d.mu.Unlock()
			return
		}
		d.mu.Unlock()

		n, rerr := up.Read(d.firstByte[:])
		if n > 0 {
			d.mu.Lock()
			d.hasFirst = true
			d.mu.Unlock()
			return
		}
		if ne, ok := rerr.(net.Error); ok && ne.Timeout() {
			return
		}
		d.mu.Lock()
		abandoned := d.abandon
		d.mu.Unlock()
		if !abandoned {
			d.donorClosed.Store(true)
			_ = rc.SetReadDeadline(time.Now())
		}
	})
	return d
}

func (d *tcpRealitySpecDial) cancelAndClose() {
	if d == nil {
		return
	}
	d.mu.Lock()
	d.abandon = true
	d.timer.Stop()
	up := d.up
	d.up = nil
	d.mu.Unlock()
	d.dialCancel()
	if up != nil {
		_ = up.Close()
	}
}

func (d *tcpRealitySpecDial) takeForFallback() (net.Conn, []byte, bool) {
	if d == nil {
		return nil, nil, false
	}
	d.mu.Lock()
	d.handoff = true
	d.timer.Stop()
	started := d.started
	up := d.up
	d.mu.Unlock()

	if !started {
		d.dialCancel()
		return nil, nil, false
	}
	if up != nil {
		_ = up.SetReadDeadline(time.Now())
	}
	<-d.done
	d.dialCancel()

	d.mu.Lock()
	up = d.up
	var first []byte
	if d.hasFirst {
		first = []byte{d.firstByte[0]}
	}
	d.up = nil
	d.mu.Unlock()

	if d.donorClosed.Load() {
		if up != nil {
			_ = up.Close()
		}
		return nil, nil, true
	}
	if up == nil {
		return nil, nil, false
	}
	_ = up.SetReadDeadline(time.Time{})
	return up, first, false
}

func (p *tlsPrefixedConn) Read(b []byte) (int, error) { return p.r.Read(b) }
func (p *tlsPrefixedConn) EntryID() uint16            { return p.entryID }

type chanListener struct {
	addr      net.Addr
	ch        chan net.Conn
	done      chan struct{}
	closeOnce sync.Once
}

func newChanListener(addr net.Addr) *chanListener {
	return &chanListener{
		addr: addr,
		ch:   make(chan net.Conn, 64),
		done: make(chan struct{}),
	}
}

func (l *chanListener) enqueue(c net.Conn) bool {
	select {
	case l.ch <- c:
		return true
	case <-l.done:
		return false
	}
}

func (l *chanListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *chanListener) Close() error {
	l.closeOnce.Do(func() { close(l.done) })
	return nil
}

func (l *chanListener) Addr() net.Addr { return l.addr }

func (c *Client) dialMasqueTCP(
	parentCtx context.Context,
	addr string,
	sniOverride string,
	masquePathOverride string,
	ifaceName string,
	flags byte,
	sessionID uint64,
	laneID uint32,
	joinSeq uint64,
) (resp stdAuthResp, pump *h2RailPump, isV6 bool, err error) {
	dialCtx, cancel := context.WithTimeout(parentCtx, 8*time.Second)
	defer cancel()

	rawConn, err := c.dialTCPForIface(dialCtx, addr, ifaceName)
	if err != nil {
		return stdAuthResp{}, nil, false, err
	}
	if tc, ok := rawConn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	if ta, ok := rawConn.RemoteAddr().(*net.TCPAddr); ok && ta.IP.To4() == nil {
		isV6 = true
	}

	sni := strings.TrimSpace(sniOverride)
	if sni == "" {
		sni = strings.TrimSpace(c.Options.MimicServerName)
	}
	if sni == "" {
		if h, _, splitErr := net.SplitHostPort(addr); splitErr == nil && net.ParseIP(h) == nil {
			sni = h
		}
	}
	tlsConf, terr := buildMasqueTCPClientTLSConfig(c.Identity, sni, c.Options)
	if terr != nil {
		_ = rawConn.Close()
		return stdAuthResp{}, nil, false, terr
	}

	tlsConn := mtls.Client(rawConn, tlsConf)
	_ = tlsConn.SetDeadline(time.Now().Add(6 * time.Second))
	if err := tlsConn.HandshakeContext(dialCtx); err != nil {
		_ = tlsConn.Close()
		return stdAuthResp{}, nil, false, err
	}
	_ = tlsConn.SetDeadline(time.Time{})

	state := tlsConn.ConnectionState()
	if state.Version != mtls.VersionTLS13 || state.DidResume || state.NegotiatedProtocol != "h2" {
		_ = tlsConn.Close()
		return stdAuthResp{}, nil, false, errCrypto
	}

	reqBytes, err := buildStdAuthReq(stdAuthMagicTCP, c.Identity, state.ExportKeyingMaterial, flags, byte(c.Options.Lanes), sessionID, laneID, joinSeq)
	if err != nil {
		_ = tlsConn.Close()
		return stdAuthResp{}, nil, false, err
	}

	h2Tr := &http2.Transport{}
	cc, err := h2Tr.NewClientConn(tlsConn)
	if err != nil {
		_ = tlsConn.Close()
		return stdAuthResp{}, nil, false, err
	}

	pr, pw := io.Pipe()
	mpath := masquePathOverride
	if mpath == "" {
		mpath = c.Options.MasquePath
	}
	mpath = resolveClientMasquePath(mpath, c.Identity)
	authority := sni
	if authority == "" {
		authority = addr
	}

	streamCtx, streamCancel := context.WithCancel(parentCtx)
	httpReq, err := stdhttp.NewRequestWithContext(streamCtx, stdhttp.MethodPost, "https://"+authority+mpath, pr)
	if err != nil {
		streamCancel()
		_ = pw.Close()
		_ = pr.Close()
		_ = cc.Close()
		return stdAuthResp{}, nil, false, err
	}
	httpReq.Header.Set("Authorization", "Bearer "+base64.RawURLEncoding.EncodeToString(reqBytes[:]))
	httpReq.Header.Set("Content-Type", "application/octet-stream")
	httpReq.Header.Set("User-Agent", "Mozilla/5.0")

	type rtRes struct {
		resp *stdhttp.Response
		err  error
	}
	rtCh := make(chan rtRes, 1)
	go func() {
		r, e := cc.RoundTrip(httpReq)
		rtCh <- rtRes{resp: r, err: e}
	}()

	var httpResp *stdhttp.Response
	select {
	case res := <-rtCh:
		if res.err != nil {
			streamCancel()
			_ = pw.Close()
			_ = pr.Close()
			_ = cc.Close()
			return stdAuthResp{}, nil, false, res.err
		}
		httpResp = res.resp
	case <-dialCtx.Done():
		streamCancel()
		_ = pw.Close()
		_ = pr.Close()
		_ = cc.Close()
		return stdAuthResp{}, nil, false, dialCtx.Err()
	}

	if httpResp.StatusCode != stdhttp.StatusOK {
		_ = httpResp.Body.Close()
		streamCancel()
		_ = pw.Close()
		_ = pr.Close()
		_ = cc.Close()
		return stdAuthResp{}, nil, false, fmt.Errorf("rill httpt: unexpected HTTP/2 status %d", httpResp.StatusCode)
	}

	resp, err = verifyMasqueAuthResp(c.Identity, state.ExportKeyingMaterial, reqBytes[28:44], httpResp.Header.Get(masqueRespHeader))
	if err != nil {
		_ = httpResp.Body.Close()
		streamCancel()
		_ = pw.Close()
		_ = pr.Close()
		_ = cc.Close()
		return stdAuthResp{}, nil, false, err
	}

	pump = newH2RailPump(httpResp.Body, pw, nil, func() {
		streamCancel()
		_ = pw.Close()
		_ = httpResp.Body.Close()
		_ = cc.Close()
	}, nil, nil)
	return resp, pump, isV6, nil
}
