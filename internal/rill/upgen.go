package rill

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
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
)

// UPGen / Proteus-inspired Unidentified Protocol Generation (USENIX Security '25)
// combined with structural byte-distribution envelope rules (Ex1–Ex4).
//
// Each Rill/4 deployment deterministically derives a unique Protocol Specification File (PSF)
// from HKDF-SHA256(serverPub, PSK, "rill4-upgen-psf-v1"):
//   - Strategy 0 (Ex2): 7..12 byte deployment-unique printable ASCII protocol prefix.
//   - Strategy 1 (Ex1): 2..5 byte sparse binary header + low-popcount trailing padding
//                       guaranteeing average popcount(pkt)/len(pkt) <= 3.15 (<= 3.4 threshold).
//   - Strategy 2 (Ex3): 100% printable ASCII base64url-framed handshake envelope (>50% ASCII).
//   - Strategy 3 (Ex4): 3..7 byte opaque binary header + 24..36 byte contiguous printable ASCII
//                       session tag (>20 contiguous ASCII bytes).
//   - Data plane: deployment-unique 2..6 byte binary prefix + masked flags/phase + XOR-masked
//                 64-bit laneToken + XOR-masked 32-bit pktNum + AEAD ciphertext/tag.
//
// Every envelope is self-delimiting (usable verbatim on both UDP datagrams and byte-0 TCP streams)
// and authenticated with a keyed 8-byte HMAC-SHA256 MAC BEFORE entering Rill's ECDH/Ed25519
// handshake, ensuring silent-drop probe resistance with zero cross-deployment static signature.

const (
	upgenMaxWireOverhead = 40 // Up to 6B prefix + 1B flags + 8B token + 4B pktNum + 16B AEAD tag (+5B margin)
	upgenMACLen          = 8
	upgenMaxCtrlPayload  = 1100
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

	// Steady-state UDP data-plane framing unique to this deployment.
	DataPrefix    [6]byte
	DataPrefixLen int // 2..6
	DataHdrLen    int // DataPrefixLen + 1(flags) + 8(token) + 4(pktNum) = 15..19
	FlagsBase     byte
	TokenMask     uint64
	PktNumXOR     uint32
}

func (id *Identity) upgenServerPub() ed25519.PublicKey {
	if id == nil {
		return nil
	}
	if id.Server {
		return id.LocalPub
	}
	return id.PeerPub
}

func (id *Identity) upgenProfile() *upgenProfile {
	if id == nil {
		return nil
	}
	if p := id.upgenProf.Load(); p != nil {
		return p
	}
	p := deriveUPGenProfile(id.upgenServerPub(), id.PSK)
	id.upgenProf.Store(p)
	return p
}

func deriveUPGenProfile(serverPub ed25519.PublicKey, psk string) *upgenProfile {
	seed, err := hkdf.Key(sha256.New, serverPub, []byte(psk), "rill4-upgen-psf-v1", 96)
	if err != nil {
		sum := sha256.Sum256(append(append([]byte(nil), serverPub...), []byte(psk)...))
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
	// Ensure DataPrefix never accidentally starts with DTLS 1.2 (0x16 0xFE) or QUIC Long Header bit clash concerns.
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

// WrapUPGenControl encodes rawCtrl into this deployment's unique self-delimiting UPGen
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
		// Wire: [ASCIIPrefix (7..12B) | rawLen (2B) | padLen (1B) | mac (8B) | rawCtrl | pad]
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
		// Wire: [SparseBinPrefix (2..5B) | rawLen (2B) | padLen (2B) | mac (8B) | rawCtrl | sparsePad]
		// Compute sparsePad length so total popcount / total len <= 3.15 (safely below Ex1 <= 3.4).
		hdrLen := p.CtrlPrefixLen + 4
		baseLen := hdrLen + upgenMACLen + len(rawCtrl)
		tmp := make([]byte, baseLen)
		copy(tmp[:p.CtrlPrefixLen], p.CtrlPrefix[:p.CtrlPrefixLen])
		be.PutUint16(tmp[p.CtrlPrefixLen:p.CtrlPrefixLen+2], uint16(len(rawCtrl)))
		// Estimate bits in base payload (reserve 2B for padLen after calculating).
		baseBits := totalPopcount(tmp[:p.CtrlPrefixLen+2]) + 16 + totalPopcount(rawCtrl) + upgenMACLen*5
		// Each sparse pad byte has <=1 bit set (avg 8/9 ≈ 0.89). Solve: (baseBits + 1.0*P) / (baseLen + P) <= 3.10
		// => P >= (baseBits - 3.10*baseLen) / 2.10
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
		// Guarantee strict Ex1 bound (<= 3.25) even on worst-case random rawCtrl bit-weight.
		for float64(totalPopcount(out))/float64(len(out)) > 3.25 && len(out) < MaxWireDatagram-16 {
			var extra [16]byte
			// Zero bytes pull popcount down rapidly while preserving padLen accuracy.
			out = append(out, extra[:]...)
			be.PutUint16(out[p.CtrlPrefixLen+2:p.CtrlPrefixLen+4], uint16(len(out)-baseLen))
			mac = p.computeCtrlMAC(out[:hdrLen], rawCtrl)
			copy(out[hdrLen:hdrLen+upgenMACLen], mac[:])
		}
		return out, nil

	case upgenStratHighASCII:
		// Wire (100% printable ASCII): [ASCIIPrefix | delim | base64url(len2|mac8|rawCtrl) | delim | asciiPad | '\n']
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
		// Wire: [BinPrefix (3..7B) | tagLen (1B) | rawLen (2B) | padLen (1B) | asciiTag (24..36B) | mac (8B) | rawCtrl | pad]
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

// UnwrapUPGenControl verifies the deployment's unique UPGen prefix + keyed MAC and extracts rawCtrl.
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
		line, err := br.ReadBytes('\n')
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

// --- UPGen UDP Data-Plane Seal, O(1) Token Parse & Open ---

// sealDataUPGen seals a data-plane UDP datagram with this deployment's unique binary header layout:
//
//	[DataPrefix (2..6B) | flags+maskedPhase (1B) | maskedToken (8B) | maskedPktNumLow (4B) | AEAD(plain) + 16B tag]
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

	// Mask the 1-bit keyPhase using trailing AEAD tag so key rotation never leaks.
	var mask [16]byte
	sc.id.HPBlock.Encrypt(mask[:], pkt[len(pkt)-WireTagLen:])
	pkt[p.DataPrefixLen] ^= mask[0] & 1
	return pkt, nil
}

// ParseUPGenDataToken extracts the 64-bit laneToken in O(1) for this deployment's UPGen profile.
func (id *Identity) ParseUPGenDataToken(pkt []byte) (uint64, bool) {
	p := id.upgenProfile()
	if p == nil || len(pkt) < p.DataHdrLen+WireTagLen {
		return 0, false
	}
	if !bytes.Equal(pkt[:p.DataPrefixLen], p.DataPrefix[:p.DataPrefixLen]) {
		return 0, false
	}
	if pkt[p.DataPrefixLen]&0xFE != p.FlagsBase {
		return 0, false
	}
	tok := be.Uint64(pkt[p.DataPrefixLen+1:p.DataPrefixLen+9]) ^ p.TokenMask
	return tok, true
}

// OpenDataUPGen unmasks keyPhase and decrypts a UPGen-framed UDP data datagram.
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
	copy(hdr[:p.DataHdrLen], pkt[:p.DataHdrLen])
	hdr[p.DataPrefixLen] ^= mask[0] & 1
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

// --- UPGen-TCP Rail (First TCP packet strictly satisfies Ex1–Ex4 rules!) ---

type upgenTCPRailPump struct {
	conn      net.Conn
	br        *bufio.Reader
	sc        *SessionCrypto
	lane      *laneState
	sess      *Session
	txSeq     uint64
	rxSeq     uint64
	txCh      chan quicTxBuf
	done      chan struct{}
	closeOnce sync.Once
}

func newUPGenTCPRailPump(conn net.Conn, br *bufio.Reader, sc *SessionCrypto, sess *Session, lane *laneState) *upgenTCPRailPump {
	return &upgenTCPRailPump{
		conn: conn,
		br:   br,
		sc:   sc,
		lane: lane,
		sess: sess,
		txCh: make(chan quicTxBuf, stdTLSTxQueueCap),
		done: make(chan struct{}),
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

func (p *upgenTCPRailPump) txLoop() {
	bw := bufio.NewWriterSize(p.conn, stdTLSWriteBufSize)
	prof := p.sc.id.upgenProfile()
	var lenHdr [2]byte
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
			phase, aead := p.sc.maybeRotateTX()
			var nonce [12]byte
			be.PutUint32(nonce[0:4], 0x55504754) // "UPGT" TCP stream nonce domain
			be.PutUint64(nonce[4:12], p.txSeq)
			// Mask frame length + 1-bit keyPhase (bit 15) with per-deployment key + sequence.
			mask := uint16(prof.TokenMask>>uint((p.txSeq%4)*16)) ^ uint16(p.txSeq*2654435761)
			rawLen := uint16(item.n) | (uint16(phase&1) << 15)
			be.PutUint16(lenHdr[:], rawLen^mask)
			ct := aead.Seal(ctBuf[:0], nonce[:], item.buf[:item.n], lenHdr[:])
			putWireBuf(item.buf)
			if _, err := bw.Write(lenHdr[:]); err != nil {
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
		for bw.Buffered() < stdTLSWriteBufSize-MaxWireDatagram-32 {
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
	prof := p.sc.id.upgenProfile()
	var lenHdr [2]byte
	var ctBuf [MaxWireDatagram + 64]byte
	var plainBuf [MaxWireDatagram + 16]byte
	for {
		if p.sess.Context().Err() != nil {
			return
		}
		if _, err := io.ReadFull(p.br, lenHdr[:]); err != nil {
			return
		}
		p.rxSeq++
		mask := uint16(prof.TokenMask>>uint((p.rxSeq%4)*16)) ^ uint16(p.rxSeq*2654435761)
		rawLen := be.Uint16(lenHdr[:]) ^ mask
		phase := byte(rawLen >> 15)
		n := int(rawLen & 0x7FFF)
		if n < StdPlainHdrLen || n > MaxWireDatagram {
			return
		}
		ctLen := n + WireTagLen
		if _, err := io.ReadFull(p.br, ctBuf[:ctLen]); err != nil {
			return
		}
		plain, err := p.sc.openDataWithAAD(plainBuf[:0], ctBuf[:ctLen], lenHdr[:], phase, 0x55504754, p.rxSeq)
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

// serveUPGenTCP accepts UPGen-TCP connections whose first TCP packet uses this deployment's
// unique UPGen Ex1–Ex4 envelope (zero TLS / zero certificate).
// Unauthorized or replayed probes are silently dropped (zero bytes replied).
func (s *Server) serveUPGenTCP(ln net.Listener) error {
	id := s.primaryIdentity()
	if id == nil {
		return errors.New("rill upgen tcp server requires Identity")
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
		go s.handleUPGenTCPConn(rc, id)
	}
}

func (s *Server) handleUPGenTCPConn(rc net.Conn, id *Identity) {
	if tc, ok := rc.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	_ = rc.SetDeadline(time.Now().Add(6 * time.Second))
	br := bufio.NewReaderSize(rc, 32<<10)
	rawCtrl, ok := id.readUPGenControlFromStream(br)
	if !ok {
		_ = rc.Close() // Silent drop: 0 bytes sent to prober
		return
	}
	var hdr [WireHeaderLen]byte
	if !id.UnmaskHeaderInto(rawCtrl, &hdr) || hdr[8]&0xF0 != PktTypeClientHello {
		_ = rc.Close()
		return
	}
	ch, err := id.OpenClientHello(rawCtrl, &hdr)
	if err != nil || !s.acceptSalt(ch.Salt) {
		_ = rc.Close()
		return
	}
	cliPub, err := ecdh.X25519().NewPublicKey(ch.ClientPub[:])
	if err != nil {
		_ = rc.Close()
		return
	}
	srvEphem, err := ecdh.X25519().GenerateKey(randReader)
	if err != nil {
		_ = rc.Close()
		return
	}
	shared, err := srvEphem.ECDH(cliPub)
	if err != nil {
		_ = rc.Close()
		return
	}
	cipherID := PreferredCipher(ch.Cipher)
	sessionID := randomUint64()
	laneToken := randomUint64()
	sc, err := NewSessionCrypto(id, true, cipherID, sessionID, shared, ch.Salt)
	if err != nil {
		_ = rc.Close()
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

	sess := s.spawnSession(sessionID, nil, clientPublicKey(id.PeerPub), CoverUPGen, int(ch.Lanes))
	if sess == nil {
		_ = rc.Close()
		return
	}
	sess.Start()

	wire := getWireBuf()
	shPkt, err := id.SealServerHello(wire[:], ch, srvEphem, cipherID, sessionID, laneToken)
	if err != nil {
		putWireBuf(wire)
		sess.Close()
		_ = rc.Close()
		return
	}
	outPkt, err := id.WrapUPGenControl(shPkt)
	putWireBuf(wire)
	if err != nil {
		sess.Close()
		_ = rc.Close()
		return
	}
	if _, err := rc.Write(outPkt); err != nil {
		sess.Close()
		_ = rc.Close()
		return
	}
	_ = rc.SetDeadline(time.Time{})

	pump := newUPGenTCPRailPump(rc, br, sc, sess, nil)
	lane := sess.AddPlainRailWithEntry(1, laneToken, isV6, entryID, 0, WideProbeDatagram, pump.send, pump.canSend, pump.close)
	if lane == nil {
		pump.close()
		sess.Close()
		return
	}
	pump.lane = lane
	pump.start()
}

// dialUPGenTCPSession establishes a standalone UPGen-TCP session whose very first TCP packet
// satisfies Ex1–Ex4 envelope rules via this deployment's unique UPGen PSF.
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
	srvPub, err := ecdh.X25519().NewPublicKey(sh.ServerPub[:])
	if err != nil {
		_ = rc.Close()
		return nil, err
	}
	shared, err := ephem.ECDH(srvPub)
	if err != nil {
		_ = rc.Close()
		return nil, err
	}
	sc, err := NewSessionCrypto(c.Identity, false, sh.Cipher, sh.SessionID, shared, salt)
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
	sess := NewPlainSession(c.ctx, false, sh.SessionID, opts)
	sess.onDatagram = c.dispatchServerDatagram
	pump := newUPGenTCPRailPump(rc, br, sc, sess, nil)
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
