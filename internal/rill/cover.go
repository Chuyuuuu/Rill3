package rill

import (
	"crypto/rand"
	"crypto/subtle"
	"fmt"
	"strings"
)

// CoverMode selects the outer wire protocol framing of Rill packets.
// Standard mode uses upstream quic-go + Go crypto/tls TLS 1.3 (X25519MLKEM768);
// legacy diagnostic modes (CoverWebRTC and CoverRaw) share the raw UDP server path
// with optional FallbackRelay forwarding under RFC 9000 Section 8.1 3x anti-amplification.
type CoverMode uint8

const (
	CoverStdQUIC   CoverMode = iota // Standard RFC 9000/9001/9221 quic-go + Go crypto/tls TLS 1.3 (X25519MLKEM768)
	CoverRaw                        // Legacy masked raw wire format (internal/unit diagnostics)
	CoverMimicQUIC                  // Alias mapped to standard QUIC on this branch
	CoverWebRTC                     // RFC 6347 DTLS 1.2 + RTP/SRTP (legacy diagnostics)
	CoverAuto                       // Standard QUIC with automatic standard TLS 1.3 TCP fallback
	CoverMasque                     // RFC 9114/9297/9298 HTTP/3 MASQUE + HTTP/2 HTTPT with real CA cert & web fallback
	CoverReality                    // Out-of-the-box Dual-Stack QUIC-REALITY + TCP-REALITY (pre-handshake knock + donor L4 relay + H3 MASQUE)
	CoverUPGen                      // UPGen per-deployment unique protocol framing with Ex1-Ex4 envelope rules
)

func (m CoverMode) String() string {
	switch m {
	case CoverStdQUIC:
		return "quic"
	case CoverRaw:
		return "raw"
	case CoverMimicQUIC:
		return "quic"
	case CoverWebRTC:
		return "webrtc"
	case CoverAuto:
		return "auto"
	case CoverMasque:
		return "masque"
	case CoverReality:
		return "reality"
	case CoverUPGen:
		return "upgen"
	default:
		return "reality"
	}
}

func ParseCoverMode(s string) (CoverMode, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "reality", "quic-reality", "default":
		return CoverReality, nil
	case "quic", "std", "stdquic", "standard", "mimic", "h3", "http3", "quic-mimic", "chrome":
		return CoverStdQUIC, nil
	case "masque", "h3-masque", "http3-masque", "httpt", "web":
		return CoverMasque, nil
	case "upgen", "proteus":
		return CoverUPGen, nil
	case "auto":
		return CoverAuto, nil
	case "webrtc", "dtls", "srtp":
		return CoverWebRTC, nil
	case "raw":
		return CoverRaw, nil
	default:
		return CoverReality, fmt.Errorf("unknown cover mode %q (use reality, masque, upgen, quic, auto, webrtc, or raw)", s)
	}
}

// IsStandardQUIC reports whether this cover mode uses the standard quic-go + crypto/tls stack.
func (m CoverMode) IsStandardQUIC() bool {
	return m == CoverStdQUIC || m == CoverMimicQUIC || m == CoverAuto || m == CoverMasque || m == CoverReality
}

// IsMasque reports whether this cover mode uses RFC 9298 HTTP/3 MASQUE + HTTP/2 HTTPT framing.
func (m CoverMode) IsMasque() bool {
	return m == CoverMasque || m == CoverReality
}

// IsReality reports whether this cover mode enables pre-handshake REALITY knock + donor L4 forwarding.
func (m CoverMode) IsReality() bool {
	return m == CoverReality
}

// IsUPGen reports whether this cover mode uses USENIX '25 UPGen per-deployment protocol generation.
func (m CoverMode) IsUPGen() bool {
	return m == CoverUPGen
}

// StealthLevel controls traffic-shaping aggressiveness (padding, jitter, stream-open padding).
type StealthLevel uint8

const (
	StealthStandard StealthLevel = iota // Default: random ports, staggered join, desync keepalive, ACK padding, MTU jitter
	StealthOff                          // Minimal framing (diagnostics / legacy benchmark comparison)
	StealthHigh                         // Stronger padding on StreamOpen + wider ACK/control padding distribution
)

func ParseStealthLevel(s string) (StealthLevel, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "standard", "default", "on":
		return StealthStandard, nil
	case "off", "none":
		return StealthOff, nil
	case "high", "max":
		return StealthHigh, nil
	default:
		return StealthStandard, fmt.Errorf("unknown stealth level %q (use off, standard, or high)", s)
	}
}

const (
	MaxWireOverhead     = 32 // CoverWebRTC: 16B RTP/CSRC header + 16B AEAD tag
	StdQUICWireOverhead = 44 // Standard quic-go RFC 9001/9221: 1B flags + 18B CID + 2B PN + 3B DATAGRAM hdr + 16B AEAD + 4B Rill pktNum
	StdPlainHdrLen      = 4  // 4-byte pktNum prefix inside RFC 9221 DATAGRAM / TLS 1.3 record
	dtlsCoverHdrLen     = 21 // 13B DTLS 1.2 record header + 8B cover auth tag
	webrtcDataHdrLen    = 16 // 12B RTP v2 + 4B CSRC[0] (carries full 64-bit laneToken)
	quicMinInitialSize  = 1200
)

// CoverDataOverhead returns the wire overhead subtracted from lane.mtu to size Rill plaintext frames.
func CoverDataOverhead(mode CoverMode) int {
	switch mode {
	case CoverMasque, CoverReality:
		return StdQUICWireOverhead + 1 // +1B RFC 9297 Quarter-Stream-ID varint (or 16B clientDCID Fast1RTT)
	case CoverStdQUIC, CoverMimicQUIC, CoverAuto:
		return StdQUICWireOverhead
	case CoverUPGen:
		return upgenMaxWireOverhead
	case CoverWebRTC:
		return webrtcDataHdrLen + WireTagLen
	default:
		return WireHeaderLen + WireTagLen
	}
}

// --- Cover Control / Handshake Envelope (DTLS 1.2 Record for WebRTC fallback) ---

func (id *Identity) computeDtlsCoverTag(dtlsHdr13, tail16 []byte) [8]byte {
	var in, out [16]byte
	copy(in[:], tail16[:16])
	for i := range 13 {
		in[i] ^= dtlsHdr13[i]
	}
	id.HPBlock.Encrypt(out[:], in[:])
	var tag [8]byte
	copy(tag[:], out[:8])
	return tag
}

// WrapControlCover wraps a sealed raw Rill control/handshake datagram (ClientHello, ServerHello,
// LaneJoin, LaneAck) into the DTLS 1.2 (CoverWebRTC) or UPGen PSF (CoverUPGen) cover envelope.
func (id *Identity) WrapControlCover(mode CoverMode, rawCtrl []byte, isInitial bool) ([]byte, error) {
	if len(rawCtrl) < WireOverhead {
		return nil, errWire
	}
	if mode == CoverUPGen {
		return id.WrapUPGenControl(rawCtrl)
	}
	if mode == CoverWebRTC {
		out := make([]byte, dtlsCoverHdrLen+len(rawCtrl))
		out[0] = 0x16               // DTLS Handshake ContentType
		out[1], out[2] = 0xFE, 0xFD // DTLS 1.2
		if isInitial {
			out[3], out[4] = 0x00, 0x00 // Epoch 0
		} else {
			out[3], out[4] = 0x00, 0x01 // Epoch 1
		}
		_, _ = rand.Read(out[5:11]) // 6-byte DTLS record sequence
		be.PutUint16(out[11:13], uint16(8+len(rawCtrl)))
		tag8 := id.computeDtlsCoverTag(out[:13], rawCtrl[len(rawCtrl)-16:])
		copy(out[13:21], tag8[:])
		copy(out[21:], rawCtrl)
		return out, nil
	}
	return rawCtrl, nil
}

// UnwrapControlCover inspects an incoming UDP datagram for a DTLS 1.2 (CoverWebRTC)
// or per-deployment UPGen PSF (CoverUPGen) control envelope.
func (id *Identity) UnwrapControlCover(pkt []byte) ([]byte, CoverMode, bool) {
	if raw, ok := id.UnwrapUPGenControl(pkt); ok {
		return raw, CoverUPGen, true
	}
	if len(pkt) >= dtlsCoverHdrLen+WireOverhead &&
		pkt[0] == 0x16 && pkt[1] == 0xFE && pkt[2] == 0xFD {
		recLen := int(be.Uint16(pkt[11:13]))
		if recLen == len(pkt)-13 {
			raw := pkt[dtlsCoverHdrLen:]
			want := id.computeDtlsCoverTag(pkt[:13], raw[len(raw)-16:])
			if subtle.ConstantTimeCompare(pkt[13:21], want[:]) == 1 {
				return raw, CoverWebRTC, true
			}
		}
	}
	return nil, CoverRaw, false
}

// --- Data-Plane Cover Seal & Open (Legacy WebRTC & Raw Diagnostic Covers) ---

// SealDataCovered encrypts and frames a data-plane datagram in non-QUIC UDP cover modes.
func (sc *SessionCrypto) SealDataCovered(mode CoverMode, dst []byte, laneToken uint64, laneID uint32, pktNum uint64, plain []byte) ([]byte, error) {
	switch mode {
	case CoverUPGen:
		return sc.sealDataUPGen(dst, laneToken, laneID, pktNum, plain)
	case CoverWebRTC:
		return sc.sealDataWebRTC(dst, laneToken, laneID, pktNum, plain)
	default:
		return sc.SealData(dst, laneToken, laneID, pktNum, plain)
	}
}

// sealDataWebRTC emits an RFC 3550/3711 RTP/SRTP datagram with CSRC[0] carrying full 64-bit laneToken:
//   [0]:     0x81 (V=2, P=0, X=0, CC=1)
//   [1]:     0x60 | ((phase ^ (mask[0]&1)) << 7) (Dynamic PT=96, Marker bit = masked keyPhase)
//   [2..3]:  monotonic RTP sequence number = uint16(pktNum) + uint16(laneToken>>16)
//   [4..7]:  monotonic RTP timestamp = uint32(pktNum) + uint32(laneToken)
//   [8..11]: constant RTP SSRC = uint32(laneToken >> 32)
//   [12..15]: constant RTP CSRC[0] = uint32(laneToken)
//   [16..]:  AEAD ciphertext + 16B tag
func (sc *SessionCrypto) sealDataWebRTC(dst []byte, laneToken uint64, laneID uint32, pktNum uint64, plain []byte) ([]byte, error) {
	if len(plain) > MaxPlaintext || len(dst) < webrtcDataHdrLen+len(plain)+WireTagLen {
		return nil, errWire
	}
	phase, aead := sc.maybeRotateTX()
	hdr := dst[:webrtcDataHdrLen]
	hdr[0] = 0x81
	hdr[1] = 0x60 | ((phase & 1) << 7)
	be.PutUint16(hdr[2:4], uint16(pktNum)+uint16(laneToken>>16))
	be.PutUint32(hdr[4:8], uint32(pktNum)+uint32(laneToken))
	be.PutUint32(hdr[8:12], uint32(laneToken>>32))
	be.PutUint32(hdr[12:16], uint32(laneToken))

	var nonce [12]byte
	be.PutUint32(nonce[0:4], laneID)
	be.PutUint64(nonce[4:12], pktNum)

	pkt := aead.Seal(hdr, nonce[:], plain, hdr)

	// Mask only the Marker bit (keyPhase) using trailing AEAD tag so key phase never leaks.
	var mask [16]byte
	sc.id.HPBlock.Encrypt(mask[:], pkt[len(pkt)-WireTagLen:])
	pkt[1] ^= (mask[0] & 1) << 7
	return pkt, nil
}

// ParseWebRTCDataToken extracts the 64-bit laneToken (SSRC||CSRC[0]) in O(1).
func ParseWebRTCDataToken(pkt []byte) (uint64, bool) {
	if len(pkt) < webrtcDataHdrLen+WireTagLen || pkt[0] != 0x81 || pkt[1]&0x7F != 0x60 {
		return 0, false
	}
	tok := (uint64(be.Uint32(pkt[8:12])) << 32) | uint64(be.Uint32(pkt[12:16]))
	return tok, true
}

// OpenDataWebRTC unmasks the RTP Marker bit and decrypts an SRTP-covered data payload.
func (sc *SessionCrypto) OpenDataWebRTC(dst, pkt []byte, laneToken uint64, laneID uint32, largest uint64) ([]byte, uint64, error) {
	if len(pkt) < webrtcDataHdrLen+WireTagLen || pkt[0] != 0x81 || pkt[1]&0x7F != 0x60 {
		return nil, 0, errCrypto
	}
	var mask [16]byte
	sc.id.HPBlock.Encrypt(mask[:], pkt[len(pkt)-WireTagLen:])
	var hdr [webrtcDataHdrLen]byte
	copy(hdr[:], pkt[:webrtcDataHdrLen])
	hdr[1] ^= (mask[0] & 1) << 7
	phase := (hdr[1] >> 7) & 1
	pktNumLow := be.Uint32(hdr[4:8]) - uint32(laneToken)
	pktNum := ReconstructPktNum(largest, pktNumLow)
	plain, err := sc.openDataWithAAD(dst, pkt[webrtcDataHdrLen:], hdr[:], phase, laneID, pktNum)
	return plain, pktNum, err
}
