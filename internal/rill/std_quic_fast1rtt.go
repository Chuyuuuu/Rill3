package rill

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"hash"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	mtls "github.com/metacubex/tls"
	"golang.org/x/crypto/chacha20"
	"golang.org/x/crypto/chacha20poly1305"
)

const (
	// RFC 9000/9001/9221 1-RTT Short Header with 4-byte DCID + 4-byte PN + 0x30 DATAGRAM + 16B AEAD tag.
	FastQUICWireOverhead       = 26 // 1B flags + 4B DCID + 4B PN + 1B DATAGRAM(0x30) + 16B AEAD tag
	stdFast1RTTStartPN         = uint64(4096)
	stdFast1RTTBootstrapMaxPN  = stdFast1RTTStartPN - 256
	stdFast1RTTCIDLen          = 4
	stdFast1RTTMetaLen         = 40 // 32B TLS ClientRandom + 4B ClientDCID + 4B ServerDCID
)

// quic1RTTKeySet implements RFC 9001 Section 5.1 (key derivation), Section 5.3 (AEAD packet
// protection), Section 5.4 (AES-ECB / ChaCha20 header protection), and Section 6 (Key Update
// via "quic ku" HKDF secret chaining; header protection key remains fixed per RFC 9001 §6.1).
// All methods are stateless after construction and safe for concurrent use.
type quic1RTTKeySet struct {
	cipherSuite uint16
	secret      []byte // Current phase 1-RTT traffic secret (for RFC 9001 §6 "quic ku" chaining)
	phase       uint64 // Monotonic key phase generation (wire KeyPhase bit = phase & 1)
	aead        cipher.AEAD
	iv          [12]byte
	hpAES       cipher.Block // non-nil for AES-128-GCM / AES-256-GCM
	hpChaCha    [32]byte     // used when hpAES == nil (ChaCha20-Poly1305)
	isChaCha    bool
}

func tls13HKDFExpandLabel(h func() hash.Hash, secret []byte, label string, length int) ([]byte, error) {
	fullLabel := "tls13 " + label
	info := make([]byte, 2+1+len(fullLabel)+1)
	be.PutUint16(info[0:2], uint16(length))
	info[2] = byte(len(fullLabel))
	copy(info[3:], fullLabel)
	info[3+len(fullLabel)] = 0
	return hkdf.Expand(h, secret, string(info), length)
}

func newQUIC1RTTKeySet(cipherSuite uint16, trafficSecret []byte) (*quic1RTTKeySet, error) {
	var (
		h      func() hash.Hash
		keyLen int
		chaCha bool
	)
	switch cipherSuite {
	case mtls.TLS_AES_128_GCM_SHA256:
		h = sha256.New
		keyLen = 16
	case mtls.TLS_AES_256_GCM_SHA384:
		h = sha512.New384
		keyLen = 32
	case mtls.TLS_CHACHA20_POLY1305_SHA256:
		h = sha256.New
		keyLen = 32
		chaCha = true
	default:
		return nil, errCrypto
	}
	if len(trafficSecret) < keyLen {
		return nil, errCrypto
	}

	key, err := tls13HKDFExpandLabel(h, trafficSecret, "quic key", keyLen)
	if err != nil {
		return nil, err
	}
	iv, err := tls13HKDFExpandLabel(h, trafficSecret, "quic iv", 12)
	if err != nil {
		return nil, err
	}
	hp, err := tls13HKDFExpandLabel(h, trafficSecret, "quic hp", keyLen)
	if err != nil {
		return nil, err
	}

	ks := &quic1RTTKeySet{
		cipherSuite: cipherSuite,
		secret:      append([]byte(nil), trafficSecret...),
		isChaCha:    chaCha,
	}
	copy(ks.iv[:], iv)
	if chaCha {
		ks.aead, err = chacha20poly1305.New(key)
		if err != nil {
			return nil, err
		}
		copy(ks.hpChaCha[:], hp)
	} else {
		blk, err := aes.NewCipher(key)
		if err != nil {
			return nil, err
		}
		ks.aead, err = cipher.NewGCM(blk)
		if err != nil {
			return nil, err
		}
		ks.hpAES, err = aes.NewCipher(hp)
		if err != nil {
			return nil, err
		}
	}
	return ks, nil
}

// NextPhase derives the next RFC 9001 Section 6.1 1-RTT AEAD key & IV via "quic ku"
// while preserving the immutable header protection key (hpAES / hpChaCha).
func (ks *quic1RTTKeySet) NextPhase() (*quic1RTTKeySet, error) {
	var (
		h      func() hash.Hash
		keyLen int
	)
	switch ks.cipherSuite {
	case mtls.TLS_AES_128_GCM_SHA256:
		h = sha256.New
		keyLen = 16
	case mtls.TLS_AES_256_GCM_SHA384:
		h = sha512.New384
		keyLen = 32
	case mtls.TLS_CHACHA20_POLY1305_SHA256:
		h = sha256.New
		keyLen = 32
	default:
		return nil, errCrypto
	}
	nextSecret, err := tls13HKDFExpandLabel(h, ks.secret, "quic ku", len(ks.secret))
	if err != nil {
		return nil, err
	}
	key, err := tls13HKDFExpandLabel(h, nextSecret, "quic key", keyLen)
	if err != nil {
		return nil, err
	}
	iv, err := tls13HKDFExpandLabel(h, nextSecret, "quic iv", 12)
	if err != nil {
		return nil, err
	}
	nxt := &quic1RTTKeySet{
		cipherSuite: ks.cipherSuite,
		secret:      nextSecret,
		phase:       ks.phase + 1,
		hpAES:       ks.hpAES,
		hpChaCha:    ks.hpChaCha,
		isChaCha:    ks.isChaCha,
	}
	copy(nxt.iv[:], iv)
	if ks.isChaCha {
		nxt.aead, err = chacha20poly1305.New(key)
		if err != nil {
			return nil, err
		}
	} else {
		blk, err := aes.NewCipher(key)
		if err != nil {
			return nil, err
		}
		nxt.aead, err = cipher.NewGCM(blk)
		if err != nil {
			return nil, err
		}
	}
	return nxt, nil
}

func (ks *quic1RTTKeySet) headerProtectionMask(sample []byte, out *[16]byte) {
	if !ks.isChaCha {
		ks.hpAES.Encrypt(out[:], sample[:16])
		return
	}
	// RFC 9001 Section 5.4.4: ChaCha20 header protection.
	counter := uint32(sample[0]) | uint32(sample[1])<<8 | uint32(sample[2])<<16 | uint32(sample[3])<<24
	c, err := chacha20.NewUnauthenticatedCipher(ks.hpChaCha[:], sample[4:16])
	if err != nil {
		return
	}
	c.SetCounter(counter)
	var zeros [5]byte
	c.XORKeyStream(out[:5], zeros[:])
}

func (ks *quic1RTTKeySet) makeNonce(pn uint64, nonce *[12]byte) {
	*nonce = ks.iv
	nonce[4] ^= byte(pn >> 56)
	nonce[5] ^= byte(pn >> 48)
	nonce[6] ^= byte(pn >> 40)
	nonce[7] ^= byte(pn >> 32)
	nonce[8] ^= byte(pn >> 24)
	nonce[9] ^= byte(pn >> 16)
	nonce[10] ^= byte(pn >> 8)
	nonce[11] ^= byte(pn)
}

// SealShortHeaderInPlaceWithScratch encrypts a QUIC v1 1-RTT Short Header packet (4-byte PN)
// in-place using caller-provided nonce/mask scratch arrays for literal 0 B/op, 0 allocs/op.
func (ks *quic1RTTKeySet) SealShortHeaderInPlaceWithScratch(dst []byte, dcid []byte, pn uint64, payloadLen int, nonce *[12]byte, mask *[16]byte) ([]byte, error) {
	hdrLen := 1 + len(dcid) + 4
	totalLen := hdrLen + payloadLen + 16
	if len(dst) < totalLen || payloadLen <= 0 {
		return nil, errWire
	}
	// Unprotected Short Header: HeaderForm=0, FixedBit=1, Spin=0, Reserved=00, KeyPhase=(phase&1), PNLen=3 (4 bytes).
	dst[0] = 0x43 | byte((ks.phase&1)<<2)
	copy(dst[1:], dcid)
	pnOff := 1 + len(dcid)
	be.PutUint32(dst[pnOff:pnOff+4], uint32(pn))

	ks.makeNonce(pn, nonce)
	ct := ks.aead.Seal(dst[hdrLen:hdrLen], nonce[:], dst[hdrLen:hdrLen+payloadLen], dst[:hdrLen])
	out := dst[:hdrLen+len(ct)]

	// RFC 9001 Section 5.4.2: sample starts at pnOff + 4 (first 16 bytes of ciphertext+tag).
	ks.headerProtectionMask(out[pnOff+4:pnOff+20], mask)
	out[0] ^= mask[0] & 0x1f
	out[pnOff] ^= mask[1]
	out[pnOff+1] ^= mask[2]
	out[pnOff+2] ^= mask[3]
	out[pnOff+3] ^= mask[4]
	return out, nil
}

// SealShortHeaderInPlace encrypts a QUIC v1 1-RTT Short Header packet (4-byte PN) in-place.
func (ks *quic1RTTKeySet) SealShortHeaderInPlace(dst []byte, dcid []byte, pn uint64, payloadLen int) ([]byte, error) {
	var nonce [12]byte
	var mask [16]byte
	return ks.SealShortHeaderInPlaceWithScratch(dst, dcid, pn, payloadLen, &nonce, &mask)
}

// SealShortHeader encrypts a QUIC v1 1-RTT Short Header packet (4-byte PN) into dst.
func (ks *quic1RTTKeySet) SealShortHeader(dst []byte, dcid []byte, pn uint64, quicPayload []byte) ([]byte, error) {
	hdrLen := 1 + len(dcid) + 4
	if len(dst) < hdrLen+len(quicPayload)+16 || len(quicPayload) == 0 {
		return nil, errWire
	}
	copy(dst[hdrLen:], quicPayload)
	return ks.SealShortHeaderInPlace(dst, dcid, pn, len(quicPayload))
}

// OpenShortHeaderInPlace decrypts a QUIC v1 1-RTT Short Header packet in-place (zero copy, zero alloc).
// It unprotects the header in raw, verifies AEAD, and returns (pn, decryptedQUICPayload, nil).
func (ks *quic1RTTKeySet) OpenShortHeaderInPlace(raw []byte, dcidLen int, largestPN uint64) (uint64, []byte, error) {
	pnOff := 1 + dcidLen
	if len(raw) < pnOff+4+16 || raw[0]&0x80 != 0 {
		return 0, nil, errWire
	}
	var mask [16]byte
	ks.headerProtectionMask(raw[pnOff+4:pnOff+20], &mask)
	firstByte := raw[0] ^ (mask[0] & 0x1f)
	if firstByte&0x40 == 0 {
		return 0, nil, errCrypto
	}
	pnLen := int(firstByte&0x03) + 1
	hdrLen := pnOff + pnLen
	if len(raw) < hdrLen+17 {
		return 0, nil, errWire
	}
	// Construct unprotected header on stack so raw stays untouched on auth failure!
	var aad [1 + 20 + 4]byte
	aad[0] = firstByte
	copy(aad[1:pnOff], raw[1:pnOff])
	var trunc uint64
	for i := 0; i < pnLen; i++ {
		b := raw[pnOff+i] ^ mask[1+i]
		aad[pnOff+i] = b
		trunc = (trunc << 8) | uint64(b)
	}
	pn := decodeQUICPacketNumber(largestPN, trunc, uint(pnLen*8))
	var nonce [12]byte
	ks.makeNonce(pn, &nonce)
	plain, err := ks.aead.Open(raw[hdrLen:hdrLen], nonce[:], raw[hdrLen:], aad[:hdrLen])
	if err != nil {
		return 0, nil, err
	}
	return pn, plain, nil
}

// RFC 9000 Appendix A.3 packet number reconstruction.
func decodeQUICPacketNumber(largestPN, truncatedPN uint64, pnNBits uint) uint64 {
	expectedPN := largestPN + 1
	pnWin := uint64(1) << pnNBits
	pnHWin := pnWin / 2
	pnMask := pnWin - 1
	candidatePN := (expectedPN &^ pnMask) | truncatedPN
	if candidatePN+pnHWin <= expectedPN && candidatePN < (uint64(1)<<62)-pnWin {
		return candidatePN + pnWin
	}
	if candidatePN > expectedPN+pnHWin && candidatePN >= pnWin {
		return candidatePN - pnWin
	}
	return candidatePN
}

// --- RFC 9000/9221 Varint & Frame Helpers ---

func appendQUICVarint(dst []byte, v uint64) []byte {
	switch {
	case v < (1 << 6):
		return append(dst, byte(v))
	case v < (1 << 14):
		return append(dst, byte(0x40|(v>>8)), byte(v))
	case v < (1 << 30):
		return append(dst, byte(0x80|(v>>24)), byte(v>>16), byte(v>>8), byte(v))
	default:
		return append(dst,
			byte(0xc0|(v>>56)), byte(v>>48), byte(v>>40), byte(v>>32),
			byte(v>>24), byte(v>>16), byte(v>>8), byte(v),
		)
	}
}

func consumeQUICVarint(b []byte) (uint64, int, bool) {
	if len(b) == 0 {
		return 0, 0, false
	}
	prefix := b[0] >> 6
	n := 1 << prefix
	if len(b) < n {
		return 0, 0, false
	}
	v := uint64(b[0] & 0x3f)
	for i := 1; i < n; i++ {
		v = (v << 8) | uint64(b[i])
	}
	return v, n, true
}

// fastQUICCrypto drives a zero-copy RFC 9000/9001/9221 1-RTT Short Header lane after
// standard quic-go + TLS 1.3 (X25519MLKEM768) handshake and ExportKeyingMaterial auth,
// including RFC 9001 Section 6 KeyPhase key updates for long-lived flow stealth.
type fastQUICCrypto struct {
	tx        *quic1RTTKeySet
	rxMu      sync.Mutex // Protects rare RFC 9001 §6 RX key phase transitions only
	rxCur     atomic.Pointer[quic1RTTKeySet]
	rxPrev    atomic.Pointer[quic1RTTKeySet]
	rxNext    atomic.Pointer[quic1RTTKeySet]
	txDCID    [20]byte
	txDCIDLen int
	rxDCID    [20]byte
	rxDCIDLen int
	startPN   uint64

	txPhaseBytes uint64 // Bytes sealed in current TX KeyPhase
	txPhaseLimit uint64 // Randomized 64..192 MiB key-update rotation threshold
	rxPhaseMaxPN atomic.Uint64

	rxLargestPN atomic.Uint64
	rxCount     atomic.Uint64
	ackedCount  atomic.Uint64
	txMaxPN     atomic.Uint64

	// Dedicated single-goroutine scratch buffers (txLoop for SealDatagram, single socket RX loop
	// for OpenDatagram) so interface calls to cipher.AEAD/cipher.Block allocate 0 B/op.
	txNonce [12]byte
	txMask  [16]byte
	rxNonce [12]byte
	rxMask  [16]byte
	rxAAD   [1 + 20 + 4]byte
}

const (
	fastKeyUpdateMinBytes = 64 << 20
	fastKeyUpdateMaxBytes = 192 << 20
)

func nextKeyUpdateLimit() uint64 {
	return fastKeyUpdateMinBytes + uint64(randomUint32())%(fastKeyUpdateMaxBytes-fastKeyUpdateMinBytes)
}

func newFastQUICCrypto(cipherSuite uint16, txSecret, rxSecret []byte, txDCID, rxDCID [stdFast1RTTCIDLen]byte, startPN uint64) (*fastQUICCrypto, error) {
	return newFastQUICCryptoVar(cipherSuite, txSecret, rxSecret, txDCID[:], rxDCID[:], startPN)
}

func newFastQUICCryptoVar(cipherSuite uint16, txSecret, rxSecret, txDCID, rxDCID []byte, startPN uint64) (*fastQUICCrypto, error) {
	if len(txDCID) < 4 || len(txDCID) > 20 || len(rxDCID) < 4 || len(rxDCID) > 20 {
		return nil, errWire
	}
	txKS, err := newQUIC1RTTKeySet(cipherSuite, txSecret)
	if err != nil {
		return nil, err
	}
	rxKS, err := newQUIC1RTTKeySet(cipherSuite, rxSecret)
	if err != nil {
		return nil, err
	}
	rxNxt, err := rxKS.NextPhase()
	if err != nil {
		return nil, err
	}
	fc := &fastQUICCrypto{
		tx:           txKS,
		txDCIDLen:    len(txDCID),
		rxDCIDLen:    len(rxDCID),
		startPN:      startPN,
		txPhaseLimit: nextKeyUpdateLimit(),
	}
	copy(fc.txDCID[:], txDCID)
	copy(fc.rxDCID[:], rxDCID)
	fc.rxCur.Store(rxKS)
	fc.rxNext.Store(rxNxt)
	fc.rxLargestPN.Store(startPN)
	return fc, nil
}

// RotateTXKeyPhase advances the sender's RFC 9001 §6 1-RTT KeyPhase immediately.
func (fc *fastQUICCrypto) RotateTXKeyPhase() error {
	nxt, err := fc.tx.NextPhase()
	if err != nil {
		return err
	}
	fc.tx = nxt
	fc.txPhaseBytes = 0
	fc.txPhaseLimit = nextKeyUpdateLimit()
	return nil
}

// TXKeyPhase returns the current sender key phase generation (wire bit = phase & 1).
func (fc *fastQUICCrypto) TXKeyPhase() uint64 { return fc.tx.phase }

// RXKeyPhase returns the current receiver key phase generation (wire bit = phase & 1).
func (fc *fastQUICCrypto) RXKeyPhase() uint64 { return fc.rxCur.Load().phase }

// WireOverhead returns the exact RFC 9001 1-RTT Short Header + DATAGRAM + AEAD tag overhead
// for outbound packets using this lane's negotiated TX DCID length (4..20 bytes).
func (fc *fastQUICCrypto) WireOverhead() int {
	if fc == nil || fc.txDCIDLen < 4 {
		return FastQUICWireOverhead
	}
	return 1 + fc.txDCIDLen + 4 + 1 + 16
}

// RXWireOverhead returns the exact RFC 9001 1-RTT Short Header + DATAGRAM + AEAD tag overhead
// for inbound packets using this lane's negotiated RX DCID length (4..20 bytes).
func (fc *fastQUICCrypto) RXWireOverhead() int {
	if fc == nil || fc.rxDCIDLen < 4 {
		return FastQUICWireOverhead
	}
	return 1 + fc.rxDCIDLen + 4 + 1 + 16
}

// advanceRXPhase atomically promotes rxNext -> rxCur, retains previous rxCur in rxPrev for
// late-arriving out-of-order packets, and pre-derives the next RFC 9001 §6 key phase.
func (fc *fastQUICCrypto) advanceRXPhase(promoted *quic1RTTKeySet, maxOldPN uint64) {
	fc.rxMu.Lock()
	defer fc.rxMu.Unlock()
	cur := fc.rxCur.Load()
	if cur == nil || promoted.phase <= cur.phase {
		return
	}
	fc.rxPhaseMaxPN.Store(maxOldPN)
	fc.rxPrev.Store(cur)
	fc.rxCur.Store(promoted)
	if nxt, err := promoted.NextPhase(); err == nil {
		fc.rxNext.Store(nxt)
	}
}

// SealDatagram seals rillPlain directly in-place inside dst as a genuine RFC 9001 1-RTT
// Short Header packet containing an RFC 9221 DATAGRAM (0x30) frame (plus an optional
// RFC 9000 ACK frame on non-bulk packets when room permits), with zero payload copy.
func (fc *fastQUICCrypto) SealDatagram(dst []byte, rillPktNum uint64, rillPlain []byte, maxWire int) ([]byte, error) {
	if len(rillPlain) == 0 {
		return nil, errWire
	}
	hdrLen := 1 + fc.txDCIDLen + 4
	if len(dst) < hdrLen+1+len(rillPlain)+16 {
		return nil, errWire
	}
	off := hdrLen

	// Periodically piggyback a compact RFC 9000 ACK (0x02) frame (~5-7B once every 24 received
	// packets) on non-bulk packets (<900B, e.g. Rill FrameAck/control) so bulk GSO trains stay
	// 100% uniform length while maintaining genuine RFC 9000 ACK progression on the wire.
	rxCnt := fc.rxCount.Load()
	if len(rillPlain) < 900 && rxCnt > fc.ackedCount.Load()+23 {
		largest := fc.rxLargestPN.Load()
		if largest > fc.startPN {
			var ackTmp [32]byte
			a := ackTmp[:0]
			a = append(a, 0x02) // RFC 9000 ACK frame
			a = appendQUICVarint(a, largest)
			a = append(a, 0x00) // ACK Delay = 0
			a = append(a, 0x00) // ACK Range Count = 0
			rng := uint64(0)
			if largest > fc.startPN+1 {
				rng = min(uint64(23), largest-fc.startPN-1)
			}
			a = appendQUICVarint(a, rng)
			if hdrLen+len(a)+1+len(rillPlain)+16 <= min(len(dst), maxWire) {
				off += copy(dst[off:], a)
				fc.ackedCount.Store(rxCnt)
			}
		}
	}

	dst[off] = 0x30 // RFC 9221 DATAGRAM frame (no length field -> consumes remainder of packet)
	off++
	off += copy(dst[off:], rillPlain)
	for {
		cur := fc.txMaxPN.Load()
		if rillPktNum <= cur || fc.txMaxPN.CompareAndSwap(cur, rillPktNum) {
			break
		}
	}
	// RFC 9001 §6 automatic KeyPhase rotation on long-lived flows (after randomized 64..192 MiB).
	fc.txPhaseBytes += uint64(off - hdrLen)
	if fc.txPhaseLimit > 0 && fc.txPhaseBytes >= fc.txPhaseLimit {
		_ = fc.RotateTXKeyPhase()
	}
	return fc.tx.SealShortHeaderInPlaceWithScratch(dst, fc.txDCID[:fc.txDCIDLen], fc.startPN+rillPktNum, off-hdrLen, &fc.txNonce, &fc.txMask)
}

// SealClose seals a genuine RFC 9000 CONNECTION_CLOSE (0x1c, NO_ERROR) Short Header packet
// using a strictly fresh packet number beyond all previously sealed datagrams (zero nonce reuse).
func (fc *fastQUICCrypto) SealClose(dst []byte) ([]byte, error) {
	closePN := fc.txMaxPN.Add(10000)
	closeFrame := [4]byte{0x1c, 0x00, 0x00, 0x00}
	return fc.tx.SealShortHeader(dst, fc.txDCID[:fc.txDCIDLen], fc.startPN+closePN, closeFrame[:])
}

// OpenDatagram checks whether raw is a fast1RTT packet (4-byte PN, pn >= startPN) and decrypts
// it in-place with a single header-protection mask operation.
// If raw belongs to the bootstrap quic-go connection, returns isFast=false without mutating raw.
func (fc *fastQUICCrypto) OpenDatagram(raw []byte) (rillPktNum uint64, rillPlain []byte, isFast bool, isClose bool, ok bool) {
	return fc.OpenDatagramWithScratch(raw, &fc.rxNonce, &fc.rxMask, &fc.rxAAD)
}

// OpenDatagramWithScratch is identical to OpenDatagram but uses caller-owned scratch arrays so
// multiple SO_REUSEPORT worker sockets can safely share a single server fastByDCID dispatch table
// with zero allocations and zero data races during client NAT port migration and RFC 9001 §6 KeyPhase updates.
func (fc *fastQUICCrypto) OpenDatagramWithScratch(raw []byte, nonce *[12]byte, mask *[16]byte, aadBuf *[1 + 20 + 4]byte) (rillPktNum uint64, rillPlain []byte, isFast bool, isClose bool, ok bool) {
	largest := fc.rxLargestPN.Load()
	curKS := fc.rxCur.Load()

	// Unprotect header once (header protection key is invariant across RFC 9001 §6 KeyPhase updates!).
	pnOff := 1 + fc.rxDCIDLen
	if len(raw) < pnOff+4+16 || raw[0]&0x80 != 0 {
		return 0, nil, false, false, false
	}
	curKS.headerProtectionMask(raw[pnOff+4:pnOff+20], mask)
	firstByte := raw[0] ^ (mask[0] & 0x1f)
	if firstByte&0x40 == 0 {
		return 0, nil, false, false, false
	}
	if int(firstByte&0x03)+1 != 4 {
		// Bootstrap quic-go packets use 1-2 byte PNs; leave raw untouched for quic-go!
		return 0, nil, false, false, false
	}
	b0 := raw[pnOff] ^ mask[1]
	b1 := raw[pnOff+1] ^ mask[2]
	b2 := raw[pnOff+2] ^ mask[3]
	b3 := raw[pnOff+3] ^ mask[4]
	trunc := uint64(b0)<<24 | uint64(b1)<<16 | uint64(b2)<<8 | uint64(b3)
	pn := decodeQUICPacketNumber(largest, trunc, 32)
	if pn < fc.startPN {
		return 0, nil, false, false, false
	}
	hdrLen := pnOff + 4
	if len(raw) < hdrLen+17 {
		return 0, nil, true, false, false
	}

	// Build AAD in caller scratch until AEAD succeeds (prevents mutating raw on forged packets, 0 B/op).
	aad := aadBuf[:hdrLen]
	aad[0] = firstByte
	copy(aad[1:pnOff], raw[1:pnOff])
	aad[pnOff], aad[pnOff+1], aad[pnOff+2], aad[pnOff+3] = b0, b1, b2, b3

	wirePhaseBit := uint64((firstByte >> 2) & 1)
	var qPlain []byte
	var err error
	if wirePhaseBit == (curKS.phase & 1) {
		curKS.makeNonce(pn, nonce)
		qPlain, err = curKS.aead.Open(raw[hdrLen:hdrLen], nonce[:], raw[hdrLen:], aad[:])
	} else {
		// Phase bit differs from rxCur: try rxPrev (late out-of-order packet) if pn < largest,
		// else try rxNext (RFC 9001 §6 peer-initiated KeyPhase update!).
		triedNext := false
		if prevKS := fc.rxPrev.Load(); prevKS != nil && pn <= fc.rxPhaseMaxPN.Load() {
			prevKS.makeNonce(pn, nonce)
			qPlain, err = prevKS.aead.Open(raw[hdrLen:hdrLen], nonce[:], raw[hdrLen:], aad[:])
		} else {
			triedNext = true
			if nxtKS := fc.rxNext.Load(); nxtKS != nil {
				nxtKS.makeNonce(pn, nonce)
				qPlain, err = nxtKS.aead.Open(raw[hdrLen:hdrLen], nonce[:], raw[hdrLen:], aad[:])
				if err == nil {
					fc.advanceRXPhase(nxtKS, largest)
				}
			} else {
				err = errCrypto
			}
		}
		if err != nil && !triedNext {
			if nxtKS := fc.rxNext.Load(); nxtKS != nil {
				nxtKS.makeNonce(pn, nonce)
				qPlain, err = nxtKS.aead.Open(raw[hdrLen:hdrLen], nonce[:], raw[hdrLen:], aad[:])
				if err == nil {
					fc.advanceRXPhase(nxtKS, largest)
				}
			}
		}
	}
	if err != nil {
		return 0, nil, true, false, false
	}
	raw[0], raw[pnOff], raw[pnOff+1], raw[pnOff+2], raw[pnOff+3] = firstByte, b0, b1, b2, b3
	for {
		cur := fc.rxLargestPN.Load()
		if pn <= cur || fc.rxLargestPN.CompareAndSwap(cur, pn) {
			break
		}
	}
	fc.rxCount.Add(1)

	// Parse standard RFC 9000 / RFC 9221 frames inside decrypted 1-RTT packet.
	off := 0
	for off < len(qPlain) {
		ft := qPlain[off]
		off++
		switch ft {
		case 0x00, 0x01: // PADDING, PING
			continue
		case 0x02, 0x03: // ACK / ACK_ECN
			_, n1, ok1 := consumeQUICVarint(qPlain[off:]) // Largest Acked
			if !ok1 {
				return 0, nil, true, false, false
			}
			off += n1
			_, n2, ok2 := consumeQUICVarint(qPlain[off:]) // ACK Delay
			if !ok2 {
				return 0, nil, true, false, false
			}
			off += n2
			rangeCnt, n3, ok3 := consumeQUICVarint(qPlain[off:])
			if !ok3 {
				return 0, nil, true, false, false
			}
			off += n3
			_, n4, ok4 := consumeQUICVarint(qPlain[off:]) // First ACK Range
			if !ok4 {
				return 0, nil, true, false, false
			}
			off += n4
			for range rangeCnt {
				_, ng, okg := consumeQUICVarint(qPlain[off:])
				if !okg {
					return 0, nil, true, false, false
				}
				off += ng
				_, nl, okl := consumeQUICVarint(qPlain[off:])
				if !okl {
					return 0, nil, true, false, false
				}
				off += nl
			}
			if ft == 0x03 {
				for range 3 {
					_, ne, oke := consumeQUICVarint(qPlain[off:])
					if !oke {
						return 0, nil, true, false, false
					}
					off += ne
				}
			}
		case 0x1c, 0x1d: // CONNECTION_CLOSE
			return pn - fc.startPN, nil, true, true, true
		case 0x30: // RFC 9221 DATAGRAM without length (rest of packet)
			return pn - fc.startPN, qPlain[off:], true, false, true
		case 0x31: // RFC 9221 DATAGRAM with length
			dlen, nl, okl := consumeQUICVarint(qPlain[off:])
			if !okl || off+nl+int(dlen) > len(qPlain) {
				return 0, nil, true, false, false
			}
			off += nl
			return pn - fc.startPN, qPlain[off : off+int(dlen)], true, false, true
		default:
			// Unknown/other QUIC frame (e.g. HANDSHAKE_DONE/NEW_CONNECTION_ID) -> stop scanning safely.
			return pn - fc.startPN, nil, true, false, true
		}
	}
	return pn - fc.startPN, nil, true, false, true
}

// --- Standard TLS 1.3 KeyLogWriter Capture (NSS Key Log Format) ---

type tls1RTTPair struct {
	clientSecret []byte
	serverSecret []byte
	at           time.Time
}

// tlsKeyLogStore implements io.Writer for mtls.Config.KeyLogWriter to capture exact
// TLS 1.3 1-RTT traffic secrets (CLIENT_TRAFFIC_SECRET_0 & SERVER_TRAFFIC_SECRET_0)
// keyed by the 32-byte TLS ClientRandom. Entries are popped on use and expire after 30s.
type tlsKeyLogStore struct {
	mu      sync.Mutex
	entries map[[32]byte]*tls1RTTPair
	last    [32]byte
	hasLast bool
}

func newTLSKeyLogStore() *tlsKeyLogStore {
	return &tlsKeyLogStore{
		entries: make(map[[32]byte]*tls1RTTPair),
	}
}

func (s *tlsKeyLogStore) Write(p []byte) (int, error) {
	lines := bytes.Split(p, []byte("\n"))
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	// Lazy expiry of abandoned handshakes.
	if len(s.entries) > 64 {
		for k, v := range s.entries {
			if now.Sub(v.at) > 30*time.Second {
				delete(s.entries, k)
			}
		}
	}
	for _, line := range lines {
		line = bytes.TrimSpace(line)
		if len(line) == 0 {
			continue
		}
		fields := strings.Fields(string(line))
		if len(fields) != 3 {
			continue
		}
		label, crHex, secHex := fields[0], fields[1], fields[2]
		if label != "CLIENT_TRAFFIC_SECRET_0" && label != "SERVER_TRAFFIC_SECRET_0" {
			continue
		}
		crBytes, err1 := hex.DecodeString(crHex)
		secBytes, err2 := hex.DecodeString(secHex)
		if err1 != nil || err2 != nil || len(crBytes) != 32 || len(secBytes) < 32 {
			continue
		}
		var cr [32]byte
		copy(cr[:], crBytes)
		e := s.entries[cr]
		if e == nil {
			e = &tls1RTTPair{at: now}
			s.entries[cr] = e
		}
		e.at = now
		if label == "CLIENT_TRAFFIC_SECRET_0" {
			e.clientSecret = secBytes
		} else {
			e.serverSecret = secBytes
		}
		s.last = cr
		s.hasLast = true
	}
	return len(p), nil
}

// PopSingle retrieves and deletes the single connection's (clientRandom, clientSec, serverSec)
// from a per-connection tlsKeyLogStore (forward secrecy + strict connection isolation).
func (s *tlsKeyLogStore) PopSingle() (cr [32]byte, clientSec, serverSec []byte, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.hasLast {
		return cr, nil, nil, false
	}
	cr = s.last
	e := s.entries[cr]
	if e == nil || len(e.clientSecret) == 0 || len(e.serverSecret) == 0 {
		return cr, nil, nil, false
	}
	delete(s.entries, cr)
	return cr, e.clientSecret, e.serverSecret, true
}
