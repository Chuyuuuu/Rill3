package rill

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"math/bits"
	"net"
	"sync"
	"time"

	"github.com/metacubex/mlkem"
)

// UPGen / Proteus-inspired Unidentified Protocol Generation (USENIX Security '25)
// combined with structural byte-distribution envelope rules (Ex1–Ex4).
//
// Security hardening:
//   - Per-peer Protocol Specification File (PSF) derived via HKDF-SHA256 from id.ObfsKey
//     (Static-Static X25519 DH + serverPub + clientPub + PSK) — NEVER from public serverPub
//     alone, and with full MultiIdentity isolation across co-tenants.
//   - Hybrid Post-Quantum X25519 + ML-KEM-768 key exchange on BOTH UPGen-UDP and UPGen-TCP.
//   - UPGen-UDP data plane applies AES-128 tag-based header protection across ALL 13 header
//     bytes (flags, laneToken, pktNum) after the short deployment-unique prefix — zero
//     constant laneToken, zero constant FlagsBase, zero visible XOR-counter.
//   - UPGen-TCP data plane authenticates EVERY 2-byte length header with a dedicated AEAD
//     16-byte tag (18B encrypted+authenticated length chunk) BEFORE reading payload bytes —
//     eliminating repeating XOR masks and NDSS '20 TCP length-field active-probing oracles.
//   - Full UPGen-TCP lane join support so -tcp-rail auto/always seamlessly rescues degraded
//     UPGen-UDP sessions.

const (
	upgenMaxWireOverhead   = 40 // Up to 6B prefix + 1B flags + 8B token + 4B pktNum + 16B AEAD tag (+5B margin)
	upgenMACLen            = 8
	upgenMaxCtrlPayload    = 1100
	upgenTCPLenChunkSize   = 2 + WireTagLen // 18B: AEAD-authenticated 2B (len | phase<<15) + 16B tag
	upgenTCPPQPadMin       = 32
	upgenTCPPQPadMax       = 192
	upgenUDPPQClientPadMin = 8
	upgenUDPPQClientPadMax = 48
	upgenUDPPQServerPadMin = 16
	upgenUDPPQServerPadMax = 96
	upgenTCPDropMin        = 4500 * time.Millisecond
	upgenTCPDropMax        = 7500 * time.Millisecond
	upgenTCPMaxDrain       = 64 << 10
	upgenTCPMaxDrainConc   = 512
)

type upgenStrategy uint8

const (
	upgenStratASCIIPrefix upgenStrategy = iota // Ex2: >=6 leading printable ASCII bytes
	upgenStratLowPopcount                      // Ex1: avg popcount <= 3.4 bits/byte
	upgenStratHighASCII                        // Ex3: >50% printable ASCII bytes
	upgenStratContigASCII                      // Ex4: >20 contiguous printable ASCII bytes
)

var (
	upgenASCIIPrefixAlphabet = []byte("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-./:")
	upgenASCIITagAlphabet    = []byte("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-")
	upgenLowPopBytes         = [9]byte{0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80}
)

type upgenProfile struct {
	Strategy      upgenStrategy
	MACKey        [32]byte
	CtrlPrefix    [12]byte
	CtrlPrefixLen int
	ASCIIDelim    byte
	TagLen        int // 24..36 for Strategy 3 (Ex4)
	PadMin        int
	PadSpan       int

	// Steady-state UDP data-plane framing unique to this peer/deployment.
	DataPrefix    [6]byte
	DataPrefixLen int // 2..6
	DataHdrLen    int // DataPrefixLen + 1(flags) + 8(token) + 4(pktNum) = 15..19
	FlagsBase     byte
	TokenMask     uint64
	PktNumXOR     uint32
}

func (id *Identity) upgenProfile() *upgenProfile {
	if id == nil {
		return nil
	}
	if p := id.upgenProf.Load(); p != nil {
		return p
	}
	p := deriveUPGenProfileFromObfsKey(id.ObfsKey)
	id.upgenProf.Store(p)
	return p
}

// deriveUPGenProfileFromObfsKey derives a unique PSF strictly from Static-Static DH ObfsKey.
func deriveUPGenProfileFromObfsKey(obfsKey [32]byte) *upgenProfile {
	seed, err := hkdf.Key(sha256.New, obfsKey[:], nil, "rill4-upgen-psf-v2", 96)
	if err != nil {
		sum := sha256.Sum256(obfsKey[:])
		seed = make([]byte, 96)
		copy(seed, sum[:])
	}
	p := &upgenProfile{
		Strategy: upgenStrategy(seed[0] % 4),
	}
	copy(p.MACKey[:], seed[64:96])

	switch p.Strategy {
	case upgenStratASCIIPrefix:
		p.CtrlPrefixLen = 7 + int(seed[1]%6) // 7..12 printable ASCII chars (>=6 for Ex2)
		for i := 0; i < p.CtrlPrefixLen; i++ {
			p.CtrlPrefix[i] = upgenASCIIPrefixAlphabet[int(seed[2+i])%len(upgenASCIIPrefixAlphabet)]
		}
		p.PadMin = 8 + int(seed[14]%17)
		p.PadSpan = 16 + int(seed[15]%33)
	case upgenStratLowPopcount:
		p.CtrlPrefixLen = 2 + int(seed[1]%4) // 2..5 sparse binary header bytes
		for i := 0; i < p.CtrlPrefixLen; i++ {
			p.CtrlPrefix[i] = upgenLowPopBytes[int(seed[2+i])%len(upgenLowPopBytes)]
		}
		p.PadMin = 4
		p.PadSpan = 20
	case upgenStratHighASCII:
		p.CtrlPrefixLen = 6 + int(seed[1]%5) // 6..10 ASCII verb bytes
		for i := 0; i < p.CtrlPrefixLen; i++ {
			p.CtrlPrefix[i] = upgenASCIITagAlphabet[int(seed[2+i])%len(upgenASCIITagAlphabet)]
		}
		delims := []byte{':', '/', '=', '|', ' '}
		p.ASCIIDelim = delims[int(seed[13])%len(delims)]
		p.PadMin = 6 + int(seed[14]%12)
		p.PadSpan = 12 + int(seed[15]%20)
	case upgenStratContigASCII:
		p.CtrlPrefixLen = 3 + int(seed[1]%5) // 3..7 opaque binary header bytes
		copy(p.CtrlPrefix[:p.CtrlPrefixLen], seed[2:2+p.CtrlPrefixLen])
		p.TagLen = 24 + int(seed[13]%13) // 24..36 contiguous printable ASCII (>20 for Ex4)
		p.PadMin = 6 + int(seed[14]%16)
		p.PadSpan = 12 + int(seed[15]%24)
	}

	p.DataPrefixLen = 2 + int(seed[16]%5) // 2..6 bytes
	copy(p.DataPrefix[:p.DataPrefixLen], seed[17:17+p.DataPrefixLen])
	if p.DataPrefix[0] == 0x16 && p.DataPrefix[1] == 0xFE {
		p.DataPrefix[1] ^= 0x55
	}
	p.FlagsBase = seed[23] & 0xFE
	p.DataHdrLen = p.DataPrefixLen + 1 + 8 + 4
	p.TokenMask = be.Uint64(seed[24:32])
	p.PktNumXOR = be.Uint32(seed[32:36])
	return p
}

func (p *upgenProfile) computeCtrlMAC(header, rawCtrl []byte) [upgenMACLen]byte {
	mac := hmac.New(sha256.New, p.MACKey[:])
	mac.Write(header)
	mac.Write(rawCtrl)
	var out [upgenMACLen]byte
	copy(out[:], mac.Sum(nil)[:upgenMACLen])
	return out
}

func randomPrintableASCII(dst []byte) {
	_, _ = rand.Read(dst)
	for i := range dst {
		dst[i] = upgenASCIITagAlphabet[int(dst[i])%len(upgenASCIITagAlphabet)]
	}
}

func randomLowPopBytes(dst []byte) {
	_, _ = rand.Read(dst)
	for i := range dst {
		dst[i] = upgenLowPopBytes[int(dst[i])%len(upgenLowPopBytes)]
	}
}

func totalPopcount(b []byte) int {
	total := 0
	for _, x := range b {
		total += bits.OnesCount8(x)
	}
	return total
}

// WrapUPGenControl encodes rawCtrl into this peer's unique self-delimiting UPGen
// handshake/control envelope satisfying Ex1–Ex4 envelope rules.
func (id *Identity) WrapUPGenControl(rawCtrl []byte) ([]byte, error) {
	if len(rawCtrl) < WireOverhead || len(rawCtrl) > upgenMaxCtrlPayload {
		return nil, errWire
	}
	p := id.upgenProfile()
	if p == nil {
		return nil, errCrypto
	}

	var randPad [2]byte
	_, _ = rand.Read(randPad[:])
	padLen := p.PadMin
	if p.PadSpan > 0 {
		padLen += int(randPad[0]) % p.PadSpan
	}

	switch p.Strategy {
	case upgenStratASCIIPrefix:
		hdrLen := p.CtrlPrefixLen + 3
		out := make([]byte, hdrLen+upgenMACLen+len(rawCtrl)+padLen)
		copy(out[:p.CtrlPrefixLen], p.CtrlPrefix[:p.CtrlPrefixLen])
		be.PutUint16(out[p.CtrlPrefixLen:p.CtrlPrefixLen+2], uint16(len(rawCtrl)))
		out[p.CtrlPrefixLen+2] = byte(padLen)
		mac := p.computeCtrlMAC(out[:hdrLen], rawCtrl)
		copy(out[hdrLen:hdrLen+upgenMACLen], mac[:])
		copy(out[hdrLen+upgenMACLen:], rawCtrl)
		randomPrintableASCII(out[hdrLen+upgenMACLen+len(rawCtrl):])
		return out, nil

	case upgenStratLowPopcount:
		hdrLen := p.CtrlPrefixLen + 4
		baseLen := hdrLen + upgenMACLen + len(rawCtrl)
		tmp := make([]byte, baseLen)
		copy(tmp[:p.CtrlPrefixLen], p.CtrlPrefix[:p.CtrlPrefixLen])
		be.PutUint16(tmp[p.CtrlPrefixLen:p.CtrlPrefixLen+2], uint16(len(rawCtrl)))
		baseBits := totalPopcount(tmp[:p.CtrlPrefixLen+2]) + 16 + totalPopcount(rawCtrl) + upgenMACLen*5
		needPad := int(float64(baseBits-3*baseLen)/2.0) + 12 + padLen
		if needPad < 16 {
			needPad = 16
		}
		if baseLen+needPad > MaxWireDatagram-32 {
			needPad = MaxWireDatagram - 32 - baseLen
		}
		out := make([]byte, baseLen+needPad)
		copy(out[:p.CtrlPrefixLen], p.CtrlPrefix[:p.CtrlPrefixLen])
		be.PutUint16(out[p.CtrlPrefixLen:p.CtrlPrefixLen+2], uint16(len(rawCtrl)))
		be.PutUint16(out[p.CtrlPrefixLen+2:p.CtrlPrefixLen+4], uint16(needPad))
		mac := p.computeCtrlMAC(out[:hdrLen], rawCtrl)
		copy(out[hdrLen:hdrLen+upgenMACLen], mac[:])
		copy(out[hdrLen+upgenMACLen:], rawCtrl)
		randomLowPopBytes(out[baseLen:])
		for float64(totalPopcount(out))/float64(len(out)) > 3.25 && len(out) < MaxWireDatagram-16 {
			var extra [16]byte
			out = append(out, extra[:]...)
			be.PutUint16(out[p.CtrlPrefixLen+2:p.CtrlPrefixLen+4], uint16(len(out)-baseLen))
			mac = p.computeCtrlMAC(out[:hdrLen], rawCtrl)
			copy(out[hdrLen:hdrLen+upgenMACLen], mac[:])
		}
		return out, nil

	case upgenStratHighASCII:
		inner := make([]byte, 2+upgenMACLen+len(rawCtrl))
		be.PutUint16(inner[0:2], uint16(len(rawCtrl)))
		mac := p.computeCtrlMAC(p.CtrlPrefix[:p.CtrlPrefixLen], rawCtrl)
		copy(inner[2:2+upgenMACLen], mac[:])
		copy(inner[2+upgenMACLen:], rawCtrl)
		b64 := base64.RawURLEncoding.EncodeToString(inner)
		out := make([]byte, p.CtrlPrefixLen+1+len(b64)+1+padLen+1)
		off := 0
		off += copy(out[off:], p.CtrlPrefix[:p.CtrlPrefixLen])
		out[off] = p.ASCIIDelim
		off++
		off += copy(out[off:], b64)
		out[off] = p.ASCIIDelim
		off++
		randomPrintableASCII(out[off : off+padLen])
		off += padLen
		out[off] = '\n'
		return out, nil

	case upgenStratContigASCII:
		hdrLen := p.CtrlPrefixLen + 4 + p.TagLen
		out := make([]byte, hdrLen+upgenMACLen+len(rawCtrl)+padLen)
		copy(out[:p.CtrlPrefixLen], p.CtrlPrefix[:p.CtrlPrefixLen])
		out[p.CtrlPrefixLen] = byte(p.TagLen)
		be.PutUint16(out[p.CtrlPrefixLen+1:p.CtrlPrefixLen+3], uint16(len(rawCtrl)))
		out[p.CtrlPrefixLen+3] = byte(padLen)
		randomPrintableASCII(out[p.CtrlPrefixLen+4 : hdrLen])
		mac := p.computeCtrlMAC(out[:hdrLen], rawCtrl)
		copy(out[hdrLen:hdrLen+upgenMACLen], mac[:])
		copy(out[hdrLen+upgenMACLen:], rawCtrl)
		_, _ = rand.Read(out[hdrLen+upgenMACLen+len(rawCtrl):])
		return out, nil
	}
	return nil, errWire
}

// UnwrapUPGenControl verifies the peer's unique UPGen prefix + keyed MAC and extracts rawCtrl.
func (id *Identity) UnwrapUPGenControl(pkt []byte) ([]byte, bool) {
	p := id.upgenProfile()
	if p == nil || len(pkt) < p.CtrlPrefixLen+upgenMACLen+WireOverhead {
		return nil, false
	}
	if !bytes.Equal(pkt[:p.CtrlPrefixLen], p.CtrlPrefix[:p.CtrlPrefixLen]) {
		return nil, false
	}
	switch p.Strategy {
	case upgenStratASCIIPrefix:
		hdrLen := p.CtrlPrefixLen + 3
		if len(pkt) < hdrLen+upgenMACLen+WireOverhead {
			return nil, false
		}
		rawLen := int(be.Uint16(pkt[p.CtrlPrefixLen : p.CtrlPrefixLen+2]))
		padLen := int(pkt[p.CtrlPrefixLen+2])
		if rawLen < WireOverhead || rawLen > upgenMaxCtrlPayload || hdrLen+upgenMACLen+rawLen+padLen != len(pkt) {
			return nil, false
		}
		rawCtrl := pkt[hdrLen+upgenMACLen : hdrLen+upgenMACLen+rawLen]
		want := p.computeCtrlMAC(pkt[:hdrLen], rawCtrl)
		if subtle.ConstantTimeCompare(pkt[hdrLen:hdrLen+upgenMACLen], want[:]) != 1 {
			return nil, false
		}
		return rawCtrl, true

	case upgenStratLowPopcount:
		hdrLen := p.CtrlPrefixLen + 4
		if len(pkt) < hdrLen+upgenMACLen+WireOverhead {
			return nil, false
		}
		rawLen := int(be.Uint16(pkt[p.CtrlPrefixLen : p.CtrlPrefixLen+2]))
		padLen := int(be.Uint16(pkt[p.CtrlPrefixLen+2 : p.CtrlPrefixLen+4]))
		if rawLen < WireOverhead || rawLen > upgenMaxCtrlPayload || hdrLen+upgenMACLen+rawLen+padLen != len(pkt) {
			return nil, false
		}
		rawCtrl := pkt[hdrLen+upgenMACLen : hdrLen+upgenMACLen+rawLen]
		want := p.computeCtrlMAC(pkt[:hdrLen], rawCtrl)
		if subtle.ConstantTimeCompare(pkt[hdrLen:hdrLen+upgenMACLen], want[:]) != 1 {
			return nil, false
		}
		return rawCtrl, true

	case upgenStratHighASCII:
		if len(pkt) < p.CtrlPrefixLen+4 || pkt[p.CtrlPrefixLen] != p.ASCIIDelim || pkt[len(pkt)-1] != '\n' {
			return nil, false
		}
		rest := pkt[p.CtrlPrefixLen+1 : len(pkt)-1]
		idx := bytes.IndexByte(rest, p.ASCIIDelim)
		if idx <= 0 {
			return nil, false
		}
		inner, err := base64.RawURLEncoding.DecodeString(string(rest[:idx]))
		if err != nil || len(inner) < 2+upgenMACLen+WireOverhead {
			return nil, false
		}
		rawLen := int(be.Uint16(inner[0:2]))
		if rawLen < WireOverhead || rawLen > upgenMaxCtrlPayload || 2+upgenMACLen+rawLen != len(inner) {
			return nil, false
		}
		rawCtrl := inner[2+upgenMACLen:]
		want := p.computeCtrlMAC(p.CtrlPrefix[:p.CtrlPrefixLen], rawCtrl)
		if subtle.ConstantTimeCompare(inner[2:2+upgenMACLen], want[:]) != 1 {
			return nil, false
		}
		return rawCtrl, true

	case upgenStratContigASCII:
		if len(pkt) < p.CtrlPrefixLen+4+p.TagLen+upgenMACLen+WireOverhead {
			return nil, false
		}
		tagLen := int(pkt[p.CtrlPrefixLen])
		rawLen := int(be.Uint16(pkt[p.CtrlPrefixLen+1 : p.CtrlPrefixLen+3]))
		padLen := int(pkt[p.CtrlPrefixLen+3])
		if tagLen != p.TagLen || rawLen < WireOverhead || rawLen > upgenMaxCtrlPayload {
			return nil, false
		}
		hdrLen := p.CtrlPrefixLen + 4 + tagLen
		if hdrLen+upgenMACLen+rawLen+padLen != len(pkt) {
			return nil, false
		}
		rawCtrl := pkt[hdrLen+upgenMACLen : hdrLen+upgenMACLen+rawLen]
		want := p.computeCtrlMAC(pkt[:hdrLen], rawCtrl)
		if subtle.ConstantTimeCompare(pkt[hdrLen:hdrLen+upgenMACLen], want[:]) != 1 {
			return nil, false
		}
		return rawCtrl, true
	}
	return nil, false
}

// readUPGenControlFromStream reads a single self-delimiting UPGen control envelope from a TCP stream
// starting at byte 0 (zero binary length prefix so Ex1–Ex4 envelope rules hold verbatim on TCP too!).
func (id *Identity) readUPGenControlFromStream(br *bufio.Reader) ([]byte, bool) {
	p := id.upgenProfile()
	if p == nil {
		return nil, false
	}
	prefix := make([]byte, p.CtrlPrefixLen)
	if _, err := io.ReadFull(br, prefix); err != nil {
		return nil, false
	}
	if !bytes.Equal(prefix, p.CtrlPrefix[:p.CtrlPrefixLen]) {
		return nil, false
	}
	switch p.Strategy {
	case upgenStratASCIIPrefix:
		var meta [3]byte
		if _, err := io.ReadFull(br, meta[:]); err != nil {
			return nil, false
		}
		rawLen := int(be.Uint16(meta[0:2]))
		padLen := int(meta[2])
		if rawLen < WireOverhead || rawLen > upgenMaxCtrlPayload {
			return nil, false
		}
		full := make([]byte, p.CtrlPrefixLen+3+upgenMACLen+rawLen+padLen)
		copy(full, prefix)
		copy(full[p.CtrlPrefixLen:], meta[:])
		if _, err := io.ReadFull(br, full[p.CtrlPrefixLen+3:]); err != nil {
			return nil, false
		}
		return id.UnwrapUPGenControl(full)

	case upgenStratLowPopcount:
		var meta [4]byte
		if _, err := io.ReadFull(br, meta[:]); err != nil {
			return nil, false
		}
		rawLen := int(be.Uint16(meta[0:2]))
		padLen := int(be.Uint16(meta[2:4]))
		if rawLen < WireOverhead || rawLen > upgenMaxCtrlPayload || padLen > MaxWireDatagram {
			return nil, false
		}
		full := make([]byte, p.CtrlPrefixLen+4+upgenMACLen+rawLen+padLen)
		copy(full, prefix)
		copy(full[p.CtrlPrefixLen:], meta[:])
		if _, err := io.ReadFull(br, full[p.CtrlPrefixLen+4:]); err != nil {
			return nil, false
		}
		return id.UnwrapUPGenControl(full)

	case upgenStratHighASCII:
		line, err := br.ReadSlice('\n')
		if err != nil || len(line) > 2048 {
			return nil, false
		}
		full := make([]byte, len(prefix)+len(line))
		copy(full, prefix)
		copy(full[len(prefix):], line)
		return id.UnwrapUPGenControl(full)

	case upgenStratContigASCII:
		var meta [4]byte
		if _, err := io.ReadFull(br, meta[:]); err != nil {
			return nil, false
		}
		tagLen := int(meta[0])
		rawLen := int(be.Uint16(meta[1:3]))
		padLen := int(meta[3])
		if tagLen != p.TagLen || rawLen < WireOverhead || rawLen > upgenMaxCtrlPayload {
			return nil, false
		}
		full := make([]byte, p.CtrlPrefixLen+4+tagLen+upgenMACLen+rawLen+padLen)
		copy(full, prefix)
		copy(full[p.CtrlPrefixLen:], meta[:])
		if _, err := io.ReadFull(br, full[p.CtrlPrefixLen+4:]); err != nil {
			return nil, false
		}
		return id.UnwrapUPGenControl(full)
	}
	return nil, false
}

// --- UPGen UDP Data-Plane Seal, O(1) Tag-Masked Token Parse & Open ---

// sealDataUPGen seals a data-plane UDP datagram with full AES-128 tag-based header protection
// across all 13 metadata bytes (flags, laneToken, pktNumLow):
//
//	[DataPrefix (2..6B) | AES_HP_Mask(flags(1B) || laneToken(8B) || pktNumLow(4B)) | AEAD(plain) + 16B tag]
func (sc *SessionCrypto) sealDataUPGen(dst []byte, laneToken uint64, laneID uint32, pktNum uint64, plain []byte) ([]byte, error) {
	p := sc.id.upgenProfile()
	if p == nil || len(plain) > MaxPlaintext || len(dst) < p.DataHdrLen+len(plain)+WireTagLen {
		return nil, errWire
	}
	phase, aead := sc.maybeRotateTX()
	hdr := dst[:p.DataHdrLen]
	copy(hdr[:p.DataPrefixLen], p.DataPrefix[:p.DataPrefixLen])
	hdr[p.DataPrefixLen] = p.FlagsBase | (phase & 1)
	be.PutUint64(hdr[p.DataPrefixLen+1:p.DataPrefixLen+9], laneToken^p.TokenMask)
	be.PutUint32(hdr[p.DataPrefixLen+9:p.DataHdrLen], uint32(pktNum)^p.PktNumXOR)

	var nonce [12]byte
	be.PutUint32(nonce[0:4], laneID)
	be.PutUint64(nonce[4:12], pktNum)

	pkt := aead.Seal(hdr, nonce[:], plain, hdr)

	// Full AES-128 header protection over all 13 bytes (flags + laneToken + pktNumLow)
	// keyed by the trailing 16-byte AEAD tag: zero constant token or monotonic counter on wire!
	var mask [16]byte
	sc.id.HPBlock.Encrypt(mask[:], pkt[len(pkt)-WireTagLen:])
	for i := range 13 {
		pkt[p.DataPrefixLen+i] ^= mask[i]
	}
	return pkt, nil
}

// ParseUPGenDataToken unmasks the 13-byte header via AES-128 HP and extracts laneToken in O(1).
func (id *Identity) ParseUPGenDataToken(pkt []byte) (uint64, bool) {
	p := id.upgenProfile()
	if p == nil || len(pkt) < p.DataHdrLen+WireTagLen {
		return 0, false
	}
	if !bytes.Equal(pkt[:p.DataPrefixLen], p.DataPrefix[:p.DataPrefixLen]) {
		return 0, false
	}
	var mask [16]byte
	id.HPBlock.Encrypt(mask[:], pkt[len(pkt)-WireTagLen:])
	flags := pkt[p.DataPrefixLen] ^ mask[0]
	if flags&0xFE != p.FlagsBase {
		return 0, false
	}
	var tokBuf [8]byte
	for i := range 8 {
		tokBuf[i] = pkt[p.DataPrefixLen+1+i] ^ mask[1+i]
	}
	tok := be.Uint64(tokBuf[:]) ^ p.TokenMask
	return tok, true
}

// OpenDataUPGen unmasks all 13 metadata bytes and decrypts a UPGen-framed UDP data datagram.
func (sc *SessionCrypto) OpenDataUPGen(dst, pkt []byte, laneToken uint64, laneID uint32, largest uint64) ([]byte, uint64, error) {
	p := sc.id.upgenProfile()
	if p == nil || len(pkt) < p.DataHdrLen+WireTagLen {
		return nil, 0, errCrypto
	}
	if !bytes.Equal(pkt[:p.DataPrefixLen], p.DataPrefix[:p.DataPrefixLen]) {
		return nil, 0, errCrypto
	}
	var mask [16]byte
	sc.id.HPBlock.Encrypt(mask[:], pkt[len(pkt)-WireTagLen:])
	var hdr [20]byte
	copy(hdr[:p.DataPrefixLen], pkt[:p.DataPrefixLen])
	for i := range 13 {
		hdr[p.DataPrefixLen+i] = pkt[p.DataPrefixLen+i] ^ mask[i]
	}
	if hdr[p.DataPrefixLen]&0xFE != p.FlagsBase {
		return nil, 0, errCrypto
	}
	if be.Uint64(hdr[p.DataPrefixLen+1:p.DataPrefixLen+9])^p.TokenMask != laneToken {
		return nil, 0, errCrypto
	}
	phase := hdr[p.DataPrefixLen] & 1
	pktNumLow := be.Uint32(hdr[p.DataPrefixLen+9:p.DataHdrLen]) ^ p.PktNumXOR
	pktNum := ReconstructPktNum(largest, pktNumLow)
	plain, err := sc.openDataWithAAD(dst, pkt[p.DataHdrLen:], hdr[:p.DataHdrLen], phase, laneID, pktNum)
	return plain, pktNum, err
}

// --- UPGen UDP Hybrid Post-Quantum ML-KEM-768 Upgrade Packets ---

// SealUPGenPQPacket seals a PSF-prefixed, tag-masked, randomly padded PktTypePQClientKey (0x60)
// or PktTypePQServerCT (0x70) UDP packet carrying the 1184B ML-KEM-768 encapsulation key or
// 1088B ciphertext. Random padding eliminates universal fixed PQ packet lengths while keeping
// C->S under 1280B (IPv6 min MTU) and S->C strictly <= C->S (zero amplification).
func (sc *SessionCrypto) SealUPGenPQPacket(dst []byte, pktType byte, nonceSalt uint32, body []byte) ([]byte, error) {
	p := sc.id.upgenProfile()
	if p == nil || len(body) == 0 {
		return nil, errWire
	}
	padMin, padMax := upgenUDPPQClientPadMin, upgenUDPPQClientPadMax
	if pktType == PktTypePQServerCT {
		padMin, padMax = upgenUDPPQServerPadMin, upgenUDPPQServerPadMax
	}
	var padRand [1]byte
	_, _ = rand.Read(padRand[:])
	padLen := padMin + int(padRand[0])%(padMax-padMin+1)
	plainLen := 2 + len(body) + padLen
	hdrTotal := p.DataPrefixLen + WireHeaderLen
	if len(dst) < hdrTotal+plainLen+WireTagLen {
		return nil, errWire
	}
	copy(dst[:p.DataPrefixLen], p.DataPrefix[:p.DataPrefixLen])
	hdr := dst[p.DataPrefixLen:hdrTotal]
	be.PutUint64(hdr[0:8], sc.sessionID)
	hdr[8] = pktType
	be.PutUint32(hdr[9:13], nonceSalt)

	plain := make([]byte, plainLen)
	be.PutUint16(plain[0:2], uint16(len(body)))
	copy(plain[2:2+len(body)], body)
	_, _ = rand.Read(plain[2+len(body):])

	var nonce [12]byte
	copy(nonce[0:7], hdr[0:7])
	nonce[7] = pktType
	copy(nonce[8:12], hdr[9:13])

	pkt := sc.ctrlAEAD.Seal(dst[:hdrTotal], nonce[:], plain, dst[:hdrTotal])
	sc.id.MaskHeader(pkt[p.DataPrefixLen:])
	return pkt, nil
}

// UnmaskUPGenPQHeader verifies the peer's unique DataPrefix and unmasks the 13-byte PQ header.
func (id *Identity) UnmaskUPGenPQHeader(pkt []byte, hdr *[WireHeaderLen]byte) bool {
	p := id.upgenProfile()
	if p == nil || len(pkt) < p.DataPrefixLen+WireHeaderLen+2+WireTagLen {
		return false
	}
	if !bytes.Equal(pkt[:p.DataPrefixLen], p.DataPrefix[:p.DataPrefixLen]) {
		return false
	}
	return id.UnmaskHeaderInto(pkt[p.DataPrefixLen:], hdr)
}

// OpenUPGenPQPacket decrypts, authenticates, and unpads a PSF-prefixed PktTypePQClientKey or PktTypePQServerCT packet.
func (sc *SessionCrypto) OpenUPGenPQPacket(pkt []byte, hdr *[WireHeaderLen]byte) ([]byte, error) {
	p := sc.id.upgenProfile()
	if p == nil || len(pkt) < p.DataPrefixLen+WireHeaderLen+2+WireTagLen {
		return nil, errCrypto
	}
	if !bytes.Equal(pkt[:p.DataPrefixLen], p.DataPrefix[:p.DataPrefixLen]) {
		return nil, errCrypto
	}
	var aad [6 + WireHeaderLen]byte
	copy(aad[:p.DataPrefixLen], p.DataPrefix[:p.DataPrefixLen])
	copy(aad[p.DataPrefixLen:p.DataPrefixLen+WireHeaderLen], hdr[:])

	var nonce [12]byte
	copy(nonce[0:7], hdr[0:7])
	nonce[7] = hdr[8]
	copy(nonce[8:12], hdr[9:13])
	plain, err := sc.ctrlAEAD.Open(nil, nonce[:], pkt[p.DataPrefixLen+WireHeaderLen:], aad[:p.DataPrefixLen+WireHeaderLen])
	if err != nil || len(plain) < 2 {
		return nil, errCrypto
	}
	bodyLen := int(be.Uint16(plain[0:2]))
	if bodyLen == 0 || 2+bodyLen > len(plain) {
		return nil, errCrypto
	}
	return plain[2 : 2+bodyLen], nil
}

// --- UPGen-TCP Variable-Length AEAD PQ Framing & NDSS '20 Silent-Drain Defense ---

func upgenJitterDuration(minD, maxD time.Duration) time.Duration {
	if maxD <= minD {
		return minD
	}
	var b [8]byte
	_, _ = rand.Read(b[:])
	span := uint64(maxD - minD)
	return minD + time.Duration(be.Uint64(b[:])%span)
}

func (id *Identity) writeUPGenTCPPQFrame(w io.Writer, salt [12]byte, lenLabel, bodyLabel string, peerPub, payload []byte) error {
	var padRand [1]byte
	_, _ = rand.Read(padRand[:])
	padLen := upgenTCPPQPadMin + int(padRand[0])%(upgenTCPPQPadMax-upgenTCPPQPadMin+1)

	plain := make([]byte, 2+len(payload)+padLen)
	be.PutUint16(plain[0:2], uint16(len(payload)))
	copy(plain[2:2+len(payload)], payload)
	_, _ = rand.Read(plain[2+len(payload):])

	lenAEAD, err := id.handshakeAEAD(salt[:], lenLabel)
	if err != nil {
		return err
	}
	bodyAEAD, err := id.handshakeAEAD(salt[:], bodyLabel)
	if err != nil {
		return err
	}
	var plainLen [2]byte
	be.PutUint16(plainLen[:], uint16(len(plain)))
	encLen := lenAEAD.Seal(nil, salt[:], plainLen[:], peerPub)

	aad := make([]byte, len(encLen)+len(peerPub))
	copy(aad, encLen)
	copy(aad[len(encLen):], peerPub)
	encBody := bodyAEAD.Seal(nil, salt[:], plain, aad)

	frame := make([]byte, len(encLen)+len(encBody))
	copy(frame, encLen)
	copy(frame[len(encLen):], encBody)
	_, err = w.Write(frame)
	return err
}

func (id *Identity) readUPGenTCPPQFrame(br *bufio.Reader, salt [12]byte, lenLabel, bodyLabel string, peerPub []byte, wantPayloadLen int) ([]byte, error) {
	var encLen [upgenTCPLenChunkSize]byte
	if _, err := io.ReadFull(br, encLen[:]); err != nil {
		return nil, err
	}
	lenAEAD, err := id.handshakeAEAD(salt[:], lenLabel)
	if err != nil {
		return nil, err
	}
	decLen, err := lenAEAD.Open(nil, salt[:], encLen[:], peerPub)
	if err != nil || len(decLen) != 2 {
		return nil, errCrypto
	}
	plainLen := int(be.Uint16(decLen))
	minLen := 2 + wantPayloadLen
	maxLen := minLen + upgenTCPPQPadMax
	if plainLen < minLen || plainLen > maxLen {
		return nil, errCrypto
	}
	encBody := make([]byte, plainLen+WireTagLen)
	if _, err := io.ReadFull(br, encBody); err != nil {
		return nil, err
	}
	bodyAEAD, err := id.handshakeAEAD(salt[:], bodyLabel)
	if err != nil {
		return nil, err
	}
	aad := make([]byte, len(encLen)+len(peerPub))
	copy(aad, encLen[:])
	copy(aad[len(encLen):], peerPub)
	plain, err := bodyAEAD.Open(nil, salt[:], encBody, aad)
	if err != nil || len(plain) < 2+wantPayloadLen {
		return nil, errCrypto
	}
	if int(be.Uint16(plain[0:2])) != wantPayloadLen {
		return nil, errCrypto
	}
	return plain[2 : 2+wantPayloadLen], nil
}

func (s *Server) getUPGenDrainSem() chan struct{} {
	s.upgenDrainOnce.Do(func() {
		s.upgenDrainSem = make(chan struct{}, upgenTCPMaxDrainConc)
	})
	return s.upgenDrainSem
}

// silentDrainAndClose holds and drains an unauthenticated UPGen-TCP probe until peer EOF
// or the connection's pre-selected randomized dropDeadline, eliminating NDSS '20 handshake
// prefix/length/MAC close-timing oracles while bounding total concurrent drain slots.
func (s *Server) silentDrainAndClose(rc net.Conn, br *bufio.Reader, deadline time.Time) {
	defer func() { _ = rc.Close() }()
	ctx := s.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	if ctx.Err() != nil {
		return
	}
	sem := s.getUPGenDrainSem()
	select {
	case sem <- struct{}{}:
		defer func() { <-sem }()
	default:
		return
	}
	if time.Until(deadline) <= 0 {
		return
	}
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = rc.SetReadDeadline(time.Now())
		case <-done:
		}
	}()
	defer close(done)

	_ = rc.SetReadDeadline(deadline)
	var discard [2048]byte
	drained := 0
	for drained < upgenTCPMaxDrain {
		n, err := br.Read(discard[:])
		drained += n
		if err != nil {
			return
		}
	}
	if rem := time.Until(deadline); rem > 0 {
		timer := time.NewTimer(rem)
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-ctx.Done():
		}
	}
}

// --- UPGen-TCP Rail (AEAD-Authenticated Length Chunks + Hybrid ML-KEM-768 KEX + Multi-User) ---

type upgenTCPRailPump struct {
	conn      net.Conn
	br        *bufio.Reader
	sc        *SessionCrypto
	lane      *laneState
	sess      *Session
	laneID    uint32
	txSeq     uint64
	rxSeq     uint64
	txCh      chan quicTxBuf
	done      chan struct{}
	closeOnce sync.Once
}

func newUPGenTCPRailPump(conn net.Conn, br *bufio.Reader, sc *SessionCrypto, sess *Session, lane *laneState, laneID uint32) *upgenTCPRailPump {
	return &upgenTCPRailPump{
		conn:   conn,
		br:     br,
		sc:     sc,
		lane:   lane,
		sess:   sess,
		laneID: laneID,
		txCh:   make(chan quicTxBuf, stdTLSTxQueueCap),
		done:   make(chan struct{}),
	}
}

func (p *upgenTCPRailPump) start() {
	go p.txLoop()
	go p.rxLoop()
}

func (p *upgenTCPRailPump) canSend() bool {
	select {
	case <-p.done:
		return false
	default:
	}
	return len(p.txCh) < stdTLSTxDataLimit
}

func (p *upgenTCPRailPump) send(pkt []byte) error {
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

func (p *upgenTCPRailPump) tcpNonceDomain() uint32 {
	// Per-lane domain ensures a TCP rail joined onto an existing UDP SessionCrypto never
	// collides with any UDP laneID nonce (high bit 0x80000000 reserved for TCP rails).
	return 0x80000000 | (p.laneID & 0x7FFFFFFF)
}

func (p *upgenTCPRailPump) txLoop() {
	bw := bufio.NewWriterSize(p.conn, stdTLSWriteBufSize)
	domain := p.tcpNonceDomain()
	var plainLen [2]byte
	var encLenBuf [upgenTCPLenChunkSize]byte
	var ctBuf [MaxWireDatagram + 64]byte
	for {
		var first quicTxBuf
		select {
		case <-p.done:
			p.drainTxPool()
			return
		case first = <-p.txCh:
		}
		writeOne := func(item quicTxBuf) error {
			p.txSeq++
			phase, dataAEAD := p.sc.maybeRotateTX()

			// 1. AEAD-authenticated 2-byte length + phase header (18B on wire -> zero length oracle!).
			var lenNonce [12]byte
			be.PutUint32(lenNonce[0:4], domain^0x5550474C) // "UPGL" ^ laneDomain
			be.PutUint64(lenNonce[4:12], p.txSeq)
			be.PutUint16(plainLen[:], uint16(item.n)|(uint16(phase&1)<<15))
			encLen := p.sc.txLenAEAD.Seal(encLenBuf[:0], lenNonce[:], plainLen[:], nil)

			// 2. AEAD-authenticated payload bound to encLen as AAD.
			var dataNonce [12]byte
			be.PutUint32(dataNonce[0:4], domain)
			be.PutUint64(dataNonce[4:12], p.txSeq)
			ct := dataAEAD.Seal(ctBuf[:0], dataNonce[:], item.buf[:item.n], encLen)
			putWireBuf(item.buf)

			if _, err := bw.Write(encLen); err != nil {
				return err
			}
			_, err := bw.Write(ct)
			return err
		}
		wasFull := len(p.txCh) >= stdTLSTxDataLimit-1
		if err := writeOne(first); err != nil {
			p.close()
			p.drainTxPool()
			return
		}
	drainLoop:
		for bw.Buffered() < stdTLSWriteBufSize-MaxWireDatagram-64 {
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
		if wasFull && p.sess != nil {
			p.sess.wakeTX()
		}
	}
}

func (p *upgenTCPRailPump) drainTxPool() {
	for {
		select {
		case item := <-p.txCh:
			putWireBuf(item.buf)
		default:
			return
		}
	}
}

func (p *upgenTCPRailPump) rxLoop() {
	defer func() {
		p.close()
		if p.sess != nil && p.lane != nil {
			p.sess.onRailClosed(p.lane.id)
		}
	}()
	domain := p.tcpNonceDomain()
	var encLen [upgenTCPLenChunkSize]byte
	var plainLenBuf [2]byte
	var ctBuf [MaxWireDatagram + 64]byte
	var plainBuf [MaxWireDatagram + 16]byte
	for {
		if p.sess.Context().Err() != nil {
			return
		}
		// Read & cryptographically authenticate the 18B length chunk BEFORE trusting payload length!
		if _, err := io.ReadFull(p.br, encLen[:]); err != nil {
			return
		}
		p.rxSeq++
		var lenNonce [12]byte
		be.PutUint32(lenNonce[0:4], domain^0x5550474C)
		be.PutUint64(lenNonce[4:12], p.rxSeq)
		decLen, err := p.sc.rxLenAEAD.Open(plainLenBuf[:0], lenNonce[:], encLen[:], nil)
		if err != nil || len(decLen) != 2 {
			return
		}
		rawLen := be.Uint16(decLen)
		phase := byte(rawLen >> 15)
		n := int(rawLen & 0x7FFF)
		if n < StdPlainHdrLen || n > MaxWireDatagram {
			return
		}
		ctLen := n + WireTagLen
		if _, err := io.ReadFull(p.br, ctBuf[:ctLen]); err != nil {
			return
		}
		plain, err := p.sc.openDataWithAAD(plainBuf[:0], ctBuf[:ctLen], encLen[:], phase, domain, p.rxSeq)
		if err != nil {
			return
		}
		p.sess.HandlePlainDatagram(p.lane, plain)
	}
}

func (p *upgenTCPRailPump) close() {
	p.closeOnce.Do(func() {
		close(p.done)
		if p.conn != nil {
			_ = p.conn.Close()
		}
	})
}

// serveUPGenTCP accepts UPGen-TCP connections across ALL authorized MultiIdentity peers.
// First TCP packet satisfies Ex1–Ex4 envelope rules via each peer's ObfsKey-derived PSF,
// followed by ML-KEM-768 hybrid key exchange (standalone) or LaneJoin onto an existing session.
// Unauthorized or replayed probes are silently dropped (zero bytes replied).
func (s *Server) serveUPGenTCP(ln net.Listener) error {
	if s.primaryIdentity() == nil {
		return errors.New("rill upgen tcp server requires Identity or Peers")
	}
	go func() {
		<-s.ctx.Done()
		_ = ln.Close()
	}()
	for {
		rc, err := ln.Accept()
		if err != nil {
			if s.ctx.Err() != nil {
				return nil
			}
			return err
		}
		go s.handleUPGenTCPConn(rc)
	}
}

func (s *Server) matchUPGenPeerTCP(br *bufio.Reader) *Identity {
	peers := s.peerRegistry().Peers()
	if len(peers) == 0 {
		return nil
	}
	maxPref := 0
	for _, pe := range peers {
		if pe == nil || pe.ID == nil {
			continue
		}
		if prof := pe.ID.upgenProfile(); prof != nil && prof.CtrlPrefixLen > maxPref {
			maxPref = prof.CtrlPrefixLen
		}
	}
	if maxPref == 0 {
		return nil
	}
	// Read fixed maxPref bytes before checking any prefix so probes cannot measure individual prefix lengths.
	head, err := br.Peek(maxPref)
	if err != nil {
		return nil
	}
	for _, pe := range peers {
		if pe == nil || pe.ID == nil {
			continue
		}
		prof := pe.ID.upgenProfile()
		if prof != nil && bytes.Equal(head[:prof.CtrlPrefixLen], prof.CtrlPrefix[:prof.CtrlPrefixLen]) {
			return pe.ID
		}
	}
	return nil
}

func (s *Server) handleUPGenTCPConn(rc net.Conn) {
	if tc, ok := rc.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	// Pre-select a randomized drop deadline for ALL unauthenticated handshake errors so
	// prefix mismatch, truncated frames, bad lengths, bad MACs, and replays are timing-identical.
	dropDeadline := time.Now().Add(upgenJitterDuration(upgenTCPDropMin, upgenTCPDropMax))
	_ = rc.SetDeadline(dropDeadline)
	br := bufio.NewReaderSize(rc, 32<<10)
	id := s.matchUPGenPeerTCP(br)
	if id == nil {
		s.silentDrainAndClose(rc, br, dropDeadline)
		return
	}
	rawCtrl, ok := id.readUPGenControlFromStream(br)
	if !ok {
		s.silentDrainAndClose(rc, br, dropDeadline)
		return
	}
	var hdr [WireHeaderLen]byte
	if !id.UnmaskHeaderInto(rawCtrl, &hdr) {
		s.silentDrainAndClose(rc, br, dropDeadline)
		return
	}

	var entryID uint16
	if ec, ok := rc.(interface{ EntryID() uint16 }); ok {
		entryID = ec.EntryID()
	}
	isV6 := false
	if ta, ok := rc.RemoteAddr().(*net.TCPAddr); ok && ta.IP.To4() == nil {
		isV6 = true
	}

	switch hdr[8] & 0xF0 {
	case PktTypeLaneJoin:
		// Attach a UPGen-TCP rescue rail to an existing UPGen-UDP Session!
		sessionID := be.Uint64(hdr[0:8])
		v, exists := s.sessions.Load(sessionID)
		if !exists {
			s.silentDrainAndClose(rc, br, dropDeadline)
			return
		}
		sess := v.(*Session)
		if sess.opts.Cover != CoverUPGen || sess.crypto == nil || sess.owner != clientPublicKey(id.PeerPub) {
			s.silentDrainAndClose(rc, br, dropDeadline)
			return
		}
		laneID, laneToken, joinSeq, err := sess.crypto.OpenLaneCtrl(rawCtrl, &hdr)
		if err != nil || laneID == 0 || laneToken == 0 {
			s.silentDrainAndClose(rc, br, dropDeadline)
			return
		}
		sess.joinReplayMu.Lock()
		live := sess.ctx.Err() == nil && sess.joinReplay.Accept(joinSeq)
		sess.joinReplayMu.Unlock()
		if !live {
			s.silentDrainAndClose(rc, br, dropDeadline)
			return
		}

		wire := getWireBuf()
		ackPkt, err := sess.crypto.SealLaneCtrl(wire[:], PktTypeLaneAck, laneID, laneToken, joinSeq, randomUint32())
		if err != nil {
			putWireBuf(wire)
			_ = rc.Close()
			return
		}
		outPkt, err := id.WrapUPGenControl(ackPkt)
		putWireBuf(wire)
		if err != nil {
			_ = rc.Close()
			return
		}
		if _, err := rc.Write(outPkt); err != nil {
			_ = rc.Close()
			return
		}
		_ = rc.SetDeadline(time.Time{})

		pump := newUPGenTCPRailPump(rc, br, sess.crypto, sess, nil, laneID)
		lane := sess.AddPlainRailWithEntry(laneID, laneToken, isV6, entryID, 0, WideProbeDatagram, pump.send, pump.canSend, pump.close)
		if lane == nil {
			pump.close()
			return
		}
		pump.lane = lane
		pump.start()
		return

	case PktTypeClientHello:
		ch, err := id.OpenClientHello(rawCtrl, &hdr)
		if err != nil || !s.acceptSalt(ch.Salt) {
			s.silentDrainAndClose(rc, br, dropDeadline)
			return
		}
		cliPub, err := ecdh.X25519().NewPublicKey(ch.ClientPub[:])
		if err != nil {
			s.silentDrainAndClose(rc, br, dropDeadline)
			return
		}
		srvEphem, err := ecdh.X25519().GenerateKey(randReader)
		if err != nil {
			_ = rc.Close()
			return
		}
		x25519SS, err := srvEphem.ECDH(cliPub)
		if err != nil {
			_ = rc.Close()
			return
		}

		cipherID := PreferredCipher(ch.Cipher)
		sessionID := randomUint64()
		laneToken := randomUint64()

		// Flight 2 (S->C): send ONLY the Ex1-Ex4 compliant wrapped ServerHello before reading ML-KEM EK
		// so Flight 1 (C->S) and Flight 2 (S->C) never coalesce with high-entropy PQ ciphertext.
		wire := getWireBuf()
		shPkt, err := id.SealServerHello(wire[:], ch, srvEphem, cipherID, sessionID, laneToken)
		if err != nil {
			putWireBuf(wire)
			_ = rc.Close()
			return
		}
		outPkt, err := id.WrapUPGenControl(shPkt)
		putWireBuf(wire)
		if err != nil {
			_ = rc.Close()
			return
		}
		_ = rc.SetDeadline(time.Now().Add(6 * time.Second))
		if _, err := rc.Write(outPkt); err != nil {
			_ = rc.Close()
			return
		}

		// Flight 3 (C->S): read AEAD-length-authenticated, randomly padded ML-KEM-768 encapsulation key.
		ekBytes, err := id.readUPGenTCPPQFrame(br, ch.Salt, "rill-v4-pq-ek-len", "rill-v4-pq-ek", ch.ClientPub[:], mlkem.EncapsulationKeySize768)
		if err != nil {
			_ = rc.Close()
			return
		}
		encapKey, err := mlkem.NewEncapsulationKey768(ekBytes)
		if err != nil {
			_ = rc.Close()
			return
		}
		mlkemSS, mlkemCT := encapKey.Encapsulate()
		hybridIKM := make([]byte, 0, len(mlkemSS)+len(x25519SS))
		hybridIKM = append(hybridIKM, mlkemSS...)
		hybridIKM = append(hybridIKM, x25519SS...)
		hybridSS, err := hkdfExpand(hybridIKM, ch.Salt[:], "rill-v2-pq-hybrid", 32)
		if err != nil {
			_ = rc.Close()
			return
		}
		sc, err := NewSessionCrypto(id, true, cipherID, sessionID, hybridSS, ch.Salt)
		if err != nil {
			_ = rc.Close()
			return
		}

		// Flight 4 (S->C): send AEAD-length-authenticated, randomly padded ML-KEM-768 ciphertext.
		if err := id.writeUPGenTCPPQFrame(rc, ch.Salt, "rill-v4-pq-ct-len", "rill-v4-pq-ct", srvEphem.PublicKey().Bytes(), mlkemCT); err != nil {
			_ = rc.Close()
			return
		}
		_ = rc.SetDeadline(time.Time{})

		sess := s.spawnSession(sessionID, sc, clientPublicKey(id.PeerPub), CoverUPGen, int(ch.Lanes))
		if sess == nil {
			_ = rc.Close()
			return
		}
		sess.Start()

		pump := newUPGenTCPRailPump(rc, br, sc, sess, nil, 1)
		lane := sess.AddPlainRailWithEntry(1, laneToken, isV6, entryID, 0, WideProbeDatagram, pump.send, pump.canSend, pump.close)
		if lane == nil {
			pump.close()
			sess.Close()
			return
		}
		pump.lane = lane
		pump.start()
	default:
		s.silentDrainAndClose(rc, br, dropDeadline)
	}
}

// dialUPGenTCPSession establishes a standalone post-quantum (X25519 + ML-KEM-768) UPGen-TCP
// session using a 2-RTT envelope-clean handshake so TCP Flight #1 (C->S) and Flight #2 (S->C)
// strictly satisfy Ex1–Ex4 byte-distribution rules on every strategy without PQ coalescing.
func (c *Client) dialUPGenTCPSession(addr string) (*Session, error) {
	cands := c.buildTCPDialCandidates(addr, 0)
	if len(cands) == 0 {
		return nil, errors.New("rill upgen tcp: no TCP endpoint configured")
	}
	target := cands[0]
	dialCtx, cancel := context.WithTimeout(c.ctx, 8*time.Second)
	defer cancel()
	rc, err := c.dialTCPBoundToIface(dialCtx, target.endpoint, target.ifaceName)
	if err != nil {
		return nil, err
	}
	if tc, ok := rc.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	_ = rc.SetDeadline(time.Now().Add(6 * time.Second))

	ephem, err := ecdh.X25519().GenerateKey(randReader)
	if err != nil {
		_ = rc.Close()
		return nil, err
	}
	var mlkemSeed [mlkem.SeedSize]byte
	if _, err := io.ReadFull(randReader, mlkemSeed[:]); err != nil {
		_ = rc.Close()
		return nil, err
	}
	dk, err := mlkem.NewDecapsulationKey768(mlkemSeed[:])
	if err != nil {
		_ = rc.Close()
		return nil, err
	}
	ekBytes := dk.Encapsulator().Bytes()

	cipherID := PreferredCipher(c.Options.Cipher)
	var chBuf [MaxWireDatagram]byte
	rawCH, salt, err := c.Identity.SealClientHelloMin(chBuf[:], ephem, cipherID, byte(c.Options.Lanes), 0)
	if err != nil {
		_ = rc.Close()
		return nil, err
	}
	wrappedCH, err := c.Identity.WrapUPGenControl(rawCH)
	if err != nil {
		_ = rc.Close()
		return nil, err
	}

	// Flight 1 (C->S): transmit ONLY wrappedCH and wait for Flight 2 so TCP segment #1
	// strictly obeys Ex1-Ex4 on all 4 strategies (including Strategy 1 LowPopcount).
	if _, err := rc.Write(wrappedCH); err != nil {
		_ = rc.Close()
		return nil, err
	}

	br := bufio.NewReaderSize(rc, 32<<10)
	rawSH, ok := c.Identity.readUPGenControlFromStream(br)
	if !ok {
		_ = rc.Close()
		return nil, fmt.Errorf("rill upgen tcp: invalid server handshake")
	}
	var hdr [WireHeaderLen]byte
	if !c.Identity.UnmaskHeaderInto(rawSH, &hdr) || hdr[8]&0xF0 != PktTypeServerHello {
		_ = rc.Close()
		return nil, errCrypto
	}
	sh, err := c.Identity.OpenServerHello(rawSH, &hdr, salt, ephem.PublicKey().Bytes())
	if err != nil {
		_ = rc.Close()
		return nil, err
	}

	// Flight 3 (C->S): send AEAD-length-authenticated, randomly padded ML-KEM-768 encapsulation key.
	if err := c.Identity.writeUPGenTCPPQFrame(rc, salt, "rill-v4-pq-ek-len", "rill-v4-pq-ek", ephem.PublicKey().Bytes(), ekBytes); err != nil {
		_ = rc.Close()
		return nil, err
	}

	// Flight 4 (S->C): read AEAD-length-authenticated, randomly padded ML-KEM-768 ciphertext.
	mlkemCT, err := c.Identity.readUPGenTCPPQFrame(br, salt, "rill-v4-pq-ct-len", "rill-v4-pq-ct", sh.ServerPub[:], mlkem.CiphertextSize768)
	if err != nil {
		_ = rc.Close()
		return nil, errCrypto
	}
	mlkemSS, err := dk.Decapsulate(mlkemCT)
	if err != nil {
		_ = rc.Close()
		return nil, err
	}

	srvPub, err := ecdh.X25519().NewPublicKey(sh.ServerPub[:])
	if err != nil {
		_ = rc.Close()
		return nil, err
	}
	x25519SS, err := ephem.ECDH(srvPub)
	if err != nil {
		_ = rc.Close()
		return nil, err
	}
	hybridIKM := make([]byte, 0, len(mlkemSS)+len(x25519SS))
	hybridIKM = append(hybridIKM, mlkemSS...)
	hybridIKM = append(hybridIKM, x25519SS...)
	hybridSS, err := hkdfExpand(hybridIKM, salt[:], "rill-v2-pq-hybrid", 32)
	if err != nil {
		_ = rc.Close()
		return nil, err
	}

	sc, err := NewSessionCrypto(c.Identity, false, sh.Cipher, sh.SessionID, hybridSS, salt)
	if err != nil {
		_ = rc.Close()
		return nil, err
	}
	_ = rc.SetDeadline(time.Time{})

	isV6 := false
	if ta, ok := rc.RemoteAddr().(*net.TCPAddr); ok && ta.IP.To4() == nil {
		isV6 = true
	}
	opts := c.Options
	opts.Cover = CoverUPGen
	sess := NewSession(c.ctx, false, sc, opts)
	sess.onDatagram = c.dispatchServerDatagram
	pump := newUPGenTCPRailPump(rc, br, sc, sess, nil, 1)
	lane := sess.AddPlainRailWithEntry(1, sh.LaneToken, isV6, target.entryID, target.ifaceID, WideProbeDatagram, pump.send, pump.canSend, pump.close)
	if lane == nil {
		pump.close()
		sess.Close()
		return nil, errSessionClosed
	}
	pump.lane = lane
	pump.start()
	sess.Start()
	return sess, nil
}

// attachUPGenTCPRail joins a UPGen-TCP rail onto an active UPGen-UDP Session so -tcp-rail auto/always
// cleanly rescues degraded or blackholed UPGen-UDP sessions.
func (c *Client) attachUPGenTCPRail(sess *Session, addr string) (*laneState, error) {
	if sess == nil || sess.crypto == nil || sess.Context().Err() != nil {
		return nil, errSessionClosed
	}
	cands := c.buildTCPDialCandidates(addr, -1)
	if len(cands) == 0 {
		return nil, errors.New("rill upgen tcp: no TCP endpoint configured")
	}
	target := cands[0]
	dialCtx, cancel := context.WithTimeout(sess.Context(), 8*time.Second)
	defer cancel()
	rc, err := c.dialTCPBoundToIface(dialCtx, target.endpoint, target.ifaceName)
	if err != nil {
		return nil, err
	}
	if tc, ok := rc.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	_ = rc.SetDeadline(time.Now().Add(6 * time.Second))

	sess.stateMu.Lock()
	laneID := sess.nextLaneID
	sess.nextLaneID++
	sess.stateMu.Unlock()
	laneToken := randomUint64()
	joinSeq := sess.nextJoinSeq.Add(1)

	wire := getWireBuf()
	rawJoin, err := sess.crypto.SealLaneCtrl(wire[:], PktTypeLaneJoin, laneID, laneToken, joinSeq, randomUint32())
	if err != nil {
		putWireBuf(wire)
		_ = rc.Close()
		return nil, err
	}
	wrappedJoin, err := c.Identity.WrapUPGenControl(rawJoin)
	putWireBuf(wire)
	if err != nil {
		_ = rc.Close()
		return nil, err
	}
	if _, err := rc.Write(wrappedJoin); err != nil {
		_ = rc.Close()
		return nil, err
	}

	br := bufio.NewReaderSize(rc, 32<<10)
	rawAck, ok := c.Identity.readUPGenControlFromStream(br)
	if !ok {
		_ = rc.Close()
		return nil, errCrypto
	}
	var hdr [WireHeaderLen]byte
	if !c.Identity.UnmaskHeaderInto(rawAck, &hdr) || hdr[8]&0xF0 != PktTypeLaneAck {
		_ = rc.Close()
		return nil, errCrypto
	}
	ackLaneID, ackToken, ackSeq, err := sess.crypto.OpenLaneCtrl(rawAck, &hdr)
	if err != nil || ackLaneID != laneID || ackToken != laneToken || ackSeq != joinSeq {
		_ = rc.Close()
		return nil, errCrypto
	}
	_ = rc.SetDeadline(time.Time{})

	isV6 := false
	if ta, ok := rc.RemoteAddr().(*net.TCPAddr); ok && ta.IP.To4() == nil {
		isV6 = true
	}
	pump := newUPGenTCPRailPump(rc, br, sess.crypto, sess, nil, laneID)
	lane := sess.AddPlainRailWithEntry(laneID, laneToken, isV6, target.entryID, target.ifaceID, WideProbeDatagram, pump.send, pump.canSend, pump.close)
	if lane == nil {
		pump.close()
		return nil, errSessionClosed
	}
	pump.lane = lane
	pump.start()
	return lane, nil
}
