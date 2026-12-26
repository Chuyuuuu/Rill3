package rill

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"time"
)

// --- RFC 9001 Section 5 & Appendix A: True QUIC v1 Initial Cryptography ---

// RFC 9001 Section 5.2 QUIC v1 initial salt.
var quicV1InitialSalt = []byte{
	0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3,
	0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
	0xcc, 0xbb, 0x7f, 0x0a,
}

const (
	quicMimicDatagramSize = 1250 // Standard Chrome QUIC v1 Initial datagram size

	tlsSuiteAES128GCM       uint16 = 0x1301
	tlsSuiteAES256GCM       uint16 = 0x1302
	tlsSuiteChaCha20Poly1305 uint16 = 0x1303

	tlsGroupX25519          uint16 = 0x001d
	tlsGroupP256            uint16 = 0x0017
	tlsGroupX25519MLKEM768  uint16 = 0x11ec

	tlsExtServerName        uint16 = 0x0000
	tlsExtSupportedGroups   uint16 = 0x000a
	tlsExtSigAlgs           uint16 = 0x000d
	tlsExtALPN              uint16 = 0x0010
	tlsExtExtendedMaster    uint16 = 0x0017
	tlsExtSessionTicket     uint16 = 0x0023
	tlsExtPreSharedKey      uint16 = 0x0029
	tlsExtEarlyData         uint16 = 0x002a
	tlsExtSupportedVersions uint16 = 0x002b
	tlsExtPSKKeyExModes     uint16 = 0x002d
	tlsExtKeyShare          uint16 = 0x0033
	tlsExtQUICTransParams   uint16 = 0x0039
	tlsExtECH               uint16 = 0xfe0d
	tlsExtRenegInfo         uint16 = 0xff01
)

var (
	errIncompleteFlight = errors.New("rillv2: incomplete QUIC Initial ClientHello flight")
	errNotMimicFlight   = errors.New("rillv2: not a valid Rill mimic flight")
)

// tls13ExpandLabel implements RFC 8446 Section 7.1 HKDF-Expand-Label (SHA-256).
func tls13ExpandLabel(secret []byte, label string, context []byte, length int) ([]byte, error) {
	fullLabel := "tls13 " + label
	info := make([]byte, 0, 2+1+len(fullLabel)+1+len(context))
	info = be.AppendUint16(info, uint16(length))
	info = append(info, byte(len(fullLabel)))
	info = append(info, fullLabel...)
	info = append(info, byte(len(context)))
	info = append(info, context...)
	return hkdf.Expand(sha256.New, secret, string(info), length)
}

// QUICInitialKeys holds RFC 9001 AES-128-GCM and Header Protection keys for one direction.
type QUICInitialKeys struct {
	AEAD cipher.AEAD
	IV   [12]byte
	HP   cipher.Block
}

// DeriveQUICv1InitialKeys derives standard RFC 9001 Section 5.2 Initial keys from DCID.
func DeriveQUICv1InitialKeys(dcid []byte) (clientKeys, serverKeys QUICInitialKeys, err error) {
	initialSecret, err := hkdf.Extract(sha256.New, dcid, quicV1InitialSalt)
	if err != nil {
		return clientKeys, serverKeys, err
	}
	clientKeys, err = deriveQUICDirectionKeys(initialSecret, "client in")
	if err != nil {
		return clientKeys, serverKeys, err
	}
	serverKeys, err = deriveQUICDirectionKeys(initialSecret, "server in")
	if err != nil {
		return clientKeys, serverKeys, err
	}
	return clientKeys, serverKeys, nil
}

func deriveQUICDirectionKeys(initialSecret []byte, dirLabel string) (QUICInitialKeys, error) {
	var k QUICInitialKeys
	dirSecret, err := tls13ExpandLabel(initialSecret, dirLabel, nil, 32)
	if err != nil {
		return k, err
	}
	key, err := tls13ExpandLabel(dirSecret, "quic key", nil, 16)
	if err != nil {
		return k, err
	}
	iv, err := tls13ExpandLabel(dirSecret, "quic iv", nil, 12)
	if err != nil {
		return k, err
	}
	hpKey, err := tls13ExpandLabel(dirSecret, "quic hp", nil, 16)
	if err != nil {
		return k, err
	}
	blk, err := aes.NewCipher(key)
	if err != nil {
		return k, err
	}
	aead, err := cipher.NewGCM(blk)
	if err != nil {
		return k, err
	}
	hp, err := aes.NewCipher(hpKey)
	if err != nil {
		return k, err
	}
	k.AEAD = aead
	copy(k.IV[:], iv)
	k.HP = hp
	return k, nil
}

func (k *QUICInitialKeys) nonceForPN(pn uint64) [12]byte {
	var nonce [12]byte
	copy(nonce[:], k.IV[:])
	for i := 0; i < 8; i++ {
		nonce[11-i] ^= byte(pn >> (8 * i))
	}
	return nonce
}

// --- RFC 9000 VarInt Codec ---

func appendQUICVarInt(dst []byte, v uint64) []byte {
	switch {
	case v < 1<<6:
		return append(dst, byte(v))
	case v < 1<<14:
		return be.AppendUint16(dst, 0x4000|uint16(v))
	case v < 1<<30:
		return be.AppendUint32(dst, 0x80000000|uint32(v))
	default:
		return be.AppendUint64(dst, 0xC000000000000000|v)
	}
}

func parseQUICVarInt(b []byte) (val uint64, n int, ok bool) {
	if len(b) == 0 {
		return 0, 0, false
	}
	prefix := b[0] >> 6
	n = 1 << prefix
	if len(b) < n {
		return 0, 0, false
	}
	switch n {
	case 1:
		return uint64(b[0] & 0x3F), 1, true
	case 2:
		return uint64(be.Uint16(b[:2]) & 0x3FFF), 2, true
	case 4:
		return uint64(be.Uint32(b[:4]) & 0x3FFFFFFF), 4, true
	case 8:
		return be.Uint64(b[:8]) & 0x3FFFFFFFFFFFFFFF, 8, true
	}
	return 0, 0, false
}

// SealQUICInitial seals a fully RFC 9000/9001 compliant QUIC v1 Initial packet with
// Header Protection and optional PADDING up to minDatagramSize.
func (k *QUICInitialKeys) SealQUICInitial(dcid, scid, token []byte, pn uint32, pnLen int, payload []byte, minDatagramSize int) ([]byte, error) {
	if pnLen < 1 || pnLen > 4 || len(dcid) > 20 || len(scid) > 20 {
		return nil, errWire
	}
	// Reserve header prefix before Length field.
	hdr := make([]byte, 0, 32+len(dcid)+len(scid)+len(token))
	hdr = append(hdr, 0xC0|byte(pnLen-1)) // Long Header, Fixed=1, Initial(00), PNLen
	hdr = append(hdr, 0x00, 0x00, 0x00, 0x01)
	hdr = append(hdr, byte(len(dcid)))
	hdr = append(hdr, dcid...)
	hdr = append(hdr, byte(len(scid)))
	hdr = append(hdr, scid...)
	hdr = appendQUICVarInt(hdr, uint64(len(token)))
	hdr = append(hdr, token...)

	plain := payload
	// Ensure sample (4-pnLen + 16 bytes) always exists and optional minDatagramSize is satisfied.
	minPlain := max(4-pnLen, 1)
	if minDatagramSize > 0 {
		// Length varint takes 2 bytes for sizes 64..16383.
		estLenVar := 2
		needPlain := minDatagramSize - len(hdr) - estLenVar - pnLen - WireTagLen
		if needPlain > minPlain {
			minPlain = needPlain
		}
	}
	if len(plain) < minPlain {
		padded := make([]byte, minPlain)
		copy(padded, plain)
		plain = padded
	}

	pktLenField := uint64(pnLen + len(plain) + WireTagLen)
	hdr = appendQUICVarInt(hdr, pktLenField)
	pnOffset := len(hdr)
	for i := pnLen - 1; i >= 0; i-- {
		hdr = append(hdr, byte(pn>>(8*i)))
	}

	nonce := k.nonceForPN(uint64(pn))
	out := make([]byte, len(hdr), len(hdr)+len(plain)+WireTagLen)
	copy(out, hdr)
	out = k.AEAD.Seal(out, nonce[:], plain, hdr)

	// RFC 9001 Section 5.4.1 Header Protection (sample starts at pnOffset + 4).
	sampleOff := pnOffset + 4
	if sampleOff+16 > len(out) {
		return nil, errWire
	}
	var mask [16]byte
	k.HP.Encrypt(mask[:], out[sampleOff:sampleOff+16])
	out[0] ^= mask[0] & 0x0F
	for i := 0; i < pnLen; i++ {
		out[pnOffset+i] ^= mask[1+i]
	}
	return out, nil
}

// ParsedQUICInitial holds the unmasked header and decrypted payload of a QUIC v1 Initial packet.
type ParsedQUICInitial struct {
	DCID    []byte
	SCID    []byte
	Token   []byte
	PN      uint64
	Payload []byte
	End     int // byte offset where this QUIC Initial packet ends in the UDP datagram
}

// ParseQUICInitialHeader parses the unprotected Long Header envelope of a QUIC v1 Initial packet
// without modifying pkt. Returns pnOffset and total packet End offset.
func ParseQUICInitialHeader(pkt []byte) (dcid, scid, token []byte, pnOffset, end int, err error) {
	if len(pkt) < 16 || pkt[0]&0xF0 != 0xC0 {
		return nil, nil, nil, 0, 0, errWire
	}
	if pkt[1] != 0x00 || pkt[2] != 0x00 || pkt[3] != 0x00 || pkt[4] != 0x01 {
		return nil, nil, nil, 0, 0, errWire
	}
	pos := 5
	dlen := int(pkt[pos])
	pos++
	if dlen > 20 || pos+dlen >= len(pkt) {
		return nil, nil, nil, 0, 0, errWire
	}
	dcid = pkt[pos : pos+dlen]
	pos += dlen
	slen := int(pkt[pos])
	pos++
	if slen > 20 || pos+slen >= len(pkt) {
		return nil, nil, nil, 0, 0, errWire
	}
	scid = pkt[pos : pos+slen]
	pos += slen
	tokLen, n, ok := parseQUICVarInt(pkt[pos:])
	if !ok || pos+n+int(tokLen) >= len(pkt) {
		return nil, nil, nil, 0, 0, errWire
	}
	pos += n
	token = pkt[pos : pos+int(tokLen)]
	pos += int(tokLen)
	pktLen, n, ok := parseQUICVarInt(pkt[pos:])
	if !ok || pktLen < 20 || pos+n+int(pktLen) > len(pkt) {
		return nil, nil, nil, 0, 0, errWire
	}
	pos += n
	return dcid, scid, token, pos, pos + int(pktLen), nil
}

// OpenQUICInitial removes RFC 9001 Header Protection and decrypts a QUIC v1 Initial packet.
func (k *QUICInitialKeys) OpenQUICInitial(pkt []byte) (ParsedQUICInitial, error) {
	dcid, scid, token, pnOffset, end, err := ParseQUICInitialHeader(pkt)
	if err != nil {
		return ParsedQUICInitial{}, err
	}
	sampleOff := pnOffset + 4
	if sampleOff+16 > end {
		return ParsedQUICInitial{}, errWire
	}
	var mask [16]byte
	k.HP.Encrypt(mask[:], pkt[sampleOff:sampleOff+16])
	first := pkt[0] ^ (mask[0] & 0x0F)
	pnLen := int(first&0x03) + 1
	if pnOffset+pnLen+WireTagLen > end {
		return ParsedQUICInitial{}, errWire
	}
	aad := make([]byte, pnOffset+pnLen)
	copy(aad, pkt[:pnOffset+pnLen])
	aad[0] = first
	var pn uint64
	for i := 0; i < pnLen; i++ {
		b := pkt[pnOffset+i] ^ mask[1+i]
		aad[pnOffset+i] = b
		pn = (pn << 8) | uint64(b)
	}
	nonce := k.nonceForPN(pn)
	plain, err := k.AEAD.Open(nil, nonce[:], pkt[pnOffset+pnLen:end], aad)
	if err != nil {
		return ParsedQUICInitial{}, errCrypto
	}
	return ParsedQUICInitial{
		DCID:    append([]byte(nil), dcid...),
		SCID:    append([]byte(nil), scid...),
		Token:   append([]byte(nil), token...),
		PN:      pn,
		Payload: plain,
		End:     end,
	}, nil
}

// --- Minimal QUIC CRYPTO / ACK / PADDING Frame Codec ---

func appendQUICCryptoFrame(dst []byte, offset uint64, data []byte) []byte {
	dst = append(dst, 0x06) // CRYPTO frame
	dst = appendQUICVarInt(dst, offset)
	dst = appendQUICVarInt(dst, uint64(len(data)))
	return append(dst, data...)
}

func appendQUICAckFrame(dst []byte, largestAcked uint64, firstRange uint64) []byte {
	dst = append(dst, 0x02) // ACK frame
	dst = appendQUICVarInt(dst, largestAcked)
	dst = appendQUICVarInt(dst, 0) // ACK delay
	dst = appendQUICVarInt(dst, 0) // ACK range count
	dst = appendQUICVarInt(dst, firstRange)
	return dst
}

type quicCryptoChunk struct {
	offset uint64
	data   []byte
}

func extractQUICCryptoFrames(payload []byte) ([]quicCryptoChunk, error) {
	var chunks []quicCryptoChunk
	pos := 0
	for pos < len(payload) {
		ft := payload[pos]
		pos++
		switch ft {
		case 0x00: // PADDING
			continue
		case 0x01: // PING
			continue
		case 0x02, 0x03: // ACK / ACK_ECN
			_, n1, ok1 := parseQUICVarInt(payload[pos:])
			if !ok1 {
				return nil, errWire
			}
			pos += n1
			_, n2, ok2 := parseQUICVarInt(payload[pos:])
			if !ok2 {
				return nil, errWire
			}
			pos += n2
			rc, n3, ok3 := parseQUICVarInt(payload[pos:])
			if !ok3 {
				return nil, errWire
			}
			pos += n3
			_, n4, ok4 := parseQUICVarInt(payload[pos:])
			if !ok4 {
				return nil, errWire
			}
			pos += n4
			for i := uint64(0); i < rc; i++ {
				_, g, okG := parseQUICVarInt(payload[pos:])
				if !okG {
					return nil, errWire
				}
				pos += g
				_, r, okR := parseQUICVarInt(payload[pos:])
				if !okR {
					return nil, errWire
				}
				pos += r
			}
			if ft == 0x03 {
				for range 3 {
					_, e, okE := parseQUICVarInt(payload[pos:])
					if !okE {
						return nil, errWire
					}
					pos += e
				}
			}
		case 0x06: // CRYPTO
			off, n1, ok1 := parseQUICVarInt(payload[pos:])
			if !ok1 {
				return nil, errWire
			}
			pos += n1
			ln, n2, ok2 := parseQUICVarInt(payload[pos:])
			if !ok2 || pos+n2+int(ln) > len(payload) {
				return nil, errWire
			}
			pos += n2
			chunks = append(chunks, quicCryptoChunk{
				offset: off,
				data:   append([]byte(nil), payload[pos:pos+int(ln)]...),
			})
			pos += int(ln)
		default:
			// Unknown frame inside Initial -> stop parsing gracefully.
			return chunks, nil
		}
	}
	return chunks, nil
}

// reassembleCryptoStream merges out-of-order CRYPTO frame chunks starting at offset 0.
func reassembleCryptoStream(chunks []quicCryptoChunk) ([]byte, bool) {
	if len(chunks) == 0 {
		return nil, false
	}
	var maxEnd uint64
	for _, c := range chunks {
		if c.offset+uint64(len(c.data)) > maxEnd {
			maxEnd = c.offset + uint64(len(c.data))
		}
	}
	if maxEnd < 4 || maxEnd > 16384 {
		return nil, false
	}
	buf := make([]byte, maxEnd)
	have := make([]bool, maxEnd)
	for _, c := range chunks {
		for i, b := range c.data {
			buf[int(c.offset)+i] = b
			have[int(c.offset)+i] = true
		}
	}
	for i := 0; i < 4; i++ {
		if !have[i] {
			return nil, false
		}
	}
	if buf[0] != 0x01 && buf[0] != 0x02 { // ClientHello(1) or ServerHello(2)
		return nil, false
	}
	msgLen := int(buf[1])<<16 | int(buf[2])<<8 | int(buf[3])
	total := 4 + msgLen
	if total > int(maxEnd) || total > 16384 {
		return nil, false
	}
	for i := 0; i < total; i++ {
		if !have[i] {
			return nil, false
		}
	}
	return buf[:total], true
}

// --- Dynamic Chrome TLS 1.3 ClientHello / ServerHello Builder & Parser ---

var chromeGreaseValues = [...]uint16{
	0x0a0a, 0x1a1a, 0x2a2a, 0x3a3a, 0x4a4a, 0x5a5a, 0x6a6a, 0x7a7a,
	0x8a8a, 0x9a9a, 0xaaaa, 0xbaba, 0xcaca, 0xdada, 0xeaea, 0xfafa,
}

func randomGrease() uint16 {
	return chromeGreaseValues[randomUint32()%uint32(len(chromeGreaseValues))]
}

func appendTLSExt(dst []byte, extType uint16, body []byte) []byte {
	dst = be.AppendUint16(dst, extType)
	dst = be.AppendUint16(dst, uint16(len(body)))
	return append(dst, body...)
}

// BuildChromeTLSClientHello builds a genuine modern Chrome TLS 1.3 ClientHello
// carrying X25519MLKEM768 (0x11ec = ek||ephC) + X25519 (0x001d = ephC) + ECH (0xfe0d = echPayload).
// When isQUIC is true, includes ALPN "h3" and quic_transport_parameters (0x0039);
// when isQUIC is false (TCP REALITY), includes ALPN "h2"/"http/1.1" and a 32-byte legacy session_id.
func BuildChromeTLSClientHello(sni string, ephC, ek, echPayload []byte, isQUIC, withPSK bool, scid []byte) ([]byte, error) {
	if len(ephC) != HybridX25519Size || len(ek) != HybridKEMEKSize || !isValidECHPayloadLen(len(echPayload)) {
		return nil, errWire
	}
	if sni == "" {
		sni = "www.apple.com"
	}
	var rnd [32]byte
	_, _ = rand.Read(rnd[:])

	var sessID []byte
	if !isQUIC {
		sessID = make([]byte, 32)
		_, _ = rand.Read(sessID)
	}

	gSuite := randomGrease()
	gGroup := randomGrease()
	gVer := randomGrease()
	gExt1 := randomGrease()
	gExt2 := randomGrease()
	if gExt2 == gExt1 {
		gExt2 = 0xeaea
	}

	// Build extensions in modern Chrome order.
	var exts []byte
	// 1. GREASE extension 1
	exts = appendTLSExt(exts, gExt1, nil)
	// 2. server_name (SNI)
	var sniBody []byte
	sniListLen := 1 + 2 + len(sni)
	sniBody = be.AppendUint16(sniBody, uint16(sniListLen))
	sniBody = append(sniBody, 0x00) // host_name
	sniBody = be.AppendUint16(sniBody, uint16(len(sni)))
	sniBody = append(sniBody, sni...)
	exts = appendTLSExt(exts, tlsExtServerName, sniBody)
	// 3. extended_master_secret & renegotiation_info
	exts = appendTLSExt(exts, tlsExtExtendedMaster, nil)
	exts = appendTLSExt(exts, tlsExtRenegInfo, []byte{0x00})
	// 4. supported_groups (GREASE, X25519MLKEM768, X25519, P-256)
	var sgBody []byte
	sgBody = be.AppendUint16(sgBody, 8)
	sgBody = be.AppendUint16(sgBody, gGroup)
	sgBody = be.AppendUint16(sgBody, tlsGroupX25519MLKEM768)
	sgBody = be.AppendUint16(sgBody, tlsGroupX25519)
	sgBody = be.AppendUint16(sgBody, tlsGroupP256)
	exts = appendTLSExt(exts, tlsExtSupportedGroups, sgBody)
	// 5. ALPN
	var alpnBody []byte
	if isQUIC {
		alpnBody = []byte{0x00, 0x03, 0x02, 'h', '3'}
	} else {
		alpnBody = []byte{0x00, 0x0c, 0x02, 'h', '2', 0x08, 'h', 't', 't', 'p', '/', '1', '.', '1'}
	}
	exts = appendTLSExt(exts, tlsExtALPN, alpnBody)
	// 6. signature_algorithms
	sigAlgs := []uint16{0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601}
	var saBody []byte
	saBody = be.AppendUint16(saBody, uint16(len(sigAlgs)*2))
	for _, sa := range sigAlgs {
		saBody = be.AppendUint16(saBody, sa)
	}
	exts = appendTLSExt(exts, tlsExtSigAlgs, saBody)
	// 7. supported_versions (GREASE, TLS 1.3)
	var svBody []byte
	svBody = append(svBody, 4)
	svBody = be.AppendUint16(svBody, gVer)
	svBody = be.AppendUint16(svBody, 0x0304)
	exts = appendTLSExt(exts, tlsExtSupportedVersions, svBody)
	// 8. psk_key_exchange_modes (psk_dhe_ke = 1)
	exts = appendTLSExt(exts, tlsExtPSKKeyExModes, []byte{0x01, 0x01})
	// 9. key_share: GREASE (1B) + 0x11ec (ek[1184]||ephC[32]) + 0x001d (ephC[32])
	var ksEntries []byte
	ksEntries = be.AppendUint16(ksEntries, gGroup)
	ksEntries = be.AppendUint16(ksEntries, 1)
	ksEntries = append(ksEntries, 0x00)
	ksEntries = be.AppendUint16(ksEntries, tlsGroupX25519MLKEM768)
	ksEntries = be.AppendUint16(ksEntries, uint16(len(ek)+len(ephC)))
	ksEntries = append(ksEntries, ek...)
	ksEntries = append(ksEntries, ephC...)
	ksEntries = be.AppendUint16(ksEntries, tlsGroupX25519)
	ksEntries = be.AppendUint16(ksEntries, uint16(len(ephC)))
	ksEntries = append(ksEntries, ephC...)
	var ksBody []byte
	ksBody = be.AppendUint16(ksBody, uint16(len(ksEntries)))
	ksBody = append(ksBody, ksEntries...)
	exts = appendTLSExt(exts, tlsExtKeyShare, ksBody)
	// 10. encrypted_client_hello (outer format: type=0, kdf=1, aead=1, cfgID, enc[32], payload)
	var echEnc [32]byte
	var cfgID [1]byte
	_, _ = rand.Read(echEnc[:])
	_, _ = rand.Read(cfgID[:])
	var echBody []byte
	echBody = append(echBody, 0x00)           // ClientHelloOuter
	echBody = be.AppendUint16(echBody, 0x0001) // HKDF-SHA256
	echBody = be.AppendUint16(echBody, 0x0001) // AES-128-GCM
	echBody = append(echBody, cfgID[0])
	echBody = be.AppendUint16(echBody, 32)
	echBody = append(echBody, echEnc[:]...)
	echBody = be.AppendUint16(echBody, uint16(len(echPayload)))
	echBody = append(echBody, echPayload...)
	exts = appendTLSExt(exts, tlsExtECH, echBody)
	// 11. quic_transport_parameters (0x0039) when over QUIC
	if isQUIC {
		var tp []byte
		appendTP := func(id uint64, val []byte) {
			tp = appendQUICVarInt(tp, id)
			tp = appendQUICVarInt(tp, uint64(len(val)))
			tp = append(tp, val...)
		}
		appendTP(0x01, appendQUICVarInt(nil, 30000))        // max_idle_timeout = 30s
		appendTP(0x03, appendQUICVarInt(nil, 1472))         // max_udp_payload_size
		appendTP(0x04, appendQUICVarInt(nil, 15728640))     // initial_max_data
		appendTP(0x05, appendQUICVarInt(nil, 6291456))      // initial_max_stream_data_bidi_local
		appendTP(0x06, appendQUICVarInt(nil, 6291456))      // initial_max_stream_data_bidi_remote
		appendTP(0x07, appendQUICVarInt(nil, 6291456))      // initial_max_stream_data_uni
		appendTP(0x08, appendQUICVarInt(nil, 100))          // initial_max_streams_bidi
		appendTP(0x09, appendQUICVarInt(nil, 103))          // initial_max_streams_uni
		appendTP(0x0f, scid)                                // initial_source_connection_id
		exts = appendTLSExt(exts, tlsExtQUICTransParams, tp)
	} else {
		exts = appendTLSExt(exts, tlsExtSessionTicket, nil)
	}
	// 12. Optional 0-RTT early_data + pre_shared_key (for PathJoin / browser-like flow resumption)
	if withPSK {
		if isQUIC {
			exts = appendTLSExt(exts, tlsExtEarlyData, nil)
		}
		exts = appendTLSExt(exts, gExt2, []byte{0x00})
		// pre_shared_key MUST be the final extension per RFC 8446 Section 4.2.11.
		var idBytes [64]byte
		var binder [32]byte
		_, _ = rand.Read(idBytes[:])
		_, _ = rand.Read(binder[:])
		var pskBody []byte
		pskBody = be.AppendUint16(pskBody, uint16(2+len(idBytes)+4))
		pskBody = be.AppendUint16(pskBody, uint16(len(idBytes)))
		pskBody = append(pskBody, idBytes[:]...)
		pskBody = be.AppendUint32(pskBody, randomUint32())
		pskBody = be.AppendUint16(pskBody, uint16(1+len(binder)))
		pskBody = append(pskBody, byte(len(binder)))
		pskBody = append(pskBody, binder[:]...)
		exts = appendTLSExt(exts, tlsExtPreSharedKey, pskBody)
	} else {
		exts = appendTLSExt(exts, gExt2, []byte{0x00})
	}

	// Assemble ClientHello body.
	var body []byte
	body = append(body, 0x03, 0x03) // legacy_version TLS 1.2
	body = append(body, rnd[:]...)
	body = append(body, byte(len(sessID)))
	body = append(body, sessID...)
	suites := []uint16{gSuite, tlsSuiteAES128GCM, tlsSuiteAES256GCM, tlsSuiteChaCha20Poly1305}
	body = be.AppendUint16(body, uint16(len(suites)*2))
	for _, cs := range suites {
		body = be.AppendUint16(body, cs)
	}
	body = append(body, 0x01, 0x00) // legacy_compression_methods = null
	body = be.AppendUint16(body, uint16(len(exts)))
	body = append(body, exts...)

	// Wrap TLS Handshake header (type=1 ClientHello, 24-bit length).
	out := make([]byte, 4+len(body))
	out[0] = 0x01
	out[1] = byte(len(body) >> 16)
	out[2] = byte(len(body) >> 8)
	out[3] = byte(len(body))
	copy(out[4:], body)
	return out, nil
}

// ParsedChromeClientHello extracts the hybrid key shares, ECH payload, and SNI from a TLS 1.3 ClientHello.
type ParsedChromeClientHello struct {
	SessionID  []byte
	ServerName string
	Suite      uint16
	EK         []byte
	EphC       []byte
	ECHPayload []byte
	HasPSK     bool
}

func ParseChromeTLSClientHello(hs []byte) (ParsedChromeClientHello, error) {
	var out ParsedChromeClientHello
	if len(hs) < 42 || hs[0] != 0x01 {
		return out, errWire
	}
	msgLen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
	if 4+msgLen > len(hs) {
		return out, errWire
	}
	b := hs[4 : 4+msgLen]
	pos := 2 + 32 // legacy_version + random
	if pos >= len(b) {
		return out, errWire
	}
	sidLen := int(b[pos])
	pos++
	if pos+sidLen+2 > len(b) {
		return out, errWire
	}
	out.SessionID = append([]byte(nil), b[pos:pos+sidLen]...)
	pos += sidLen
	csLen := int(be.Uint16(b[pos:]))
	pos += 2
	if csLen%2 != 0 || pos+csLen+1 > len(b) {
		return out, errWire
	}
	for i := 0; i < csLen; i += 2 {
		cs := be.Uint16(b[pos+i:])
		if out.Suite == 0 && (cs == tlsSuiteAES128GCM || cs == tlsSuiteAES256GCM || cs == tlsSuiteChaCha20Poly1305) {
			out.Suite = cs
		}
	}
	if out.Suite == 0 {
		out.Suite = tlsSuiteAES128GCM
	}
	pos += csLen
	compLen := int(b[pos])
	pos += 1 + compLen
	if pos+2 > len(b) {
		return out, errWire
	}
	extTotal := int(be.Uint16(b[pos:]))
	pos += 2
	if pos+extTotal > len(b) {
		return out, errWire
	}
	extEnd := pos + extTotal
	var x25519Only []byte
	for pos+4 <= extEnd {
		et := be.Uint16(b[pos:])
		el := int(be.Uint16(b[pos+2:]))
		pos += 4
		if pos+el > extEnd {
			return out, errWire
		}
		eb := b[pos : pos+el]
		pos += el
		switch et {
		case tlsExtServerName:
			if len(eb) >= 5 && eb[2] == 0x00 {
				nl := int(be.Uint16(eb[3:5]))
				if 5+nl <= len(eb) {
					out.ServerName = string(eb[5 : 5+nl])
				}
			}
		case tlsExtKeyShare:
			if len(eb) >= 2 {
				kl := int(be.Uint16(eb[:2]))
				p := 2
				for p+4 <= len(eb) && p < 2+kl {
					grp := be.Uint16(eb[p:])
					gl := int(be.Uint16(eb[p+2:]))
					p += 4
					if p+gl > len(eb) {
						break
					}
					val := eb[p : p+gl]
					p += gl
					if grp == tlsGroupX25519MLKEM768 && len(val) == HybridKEMEKSize+HybridX25519Size {
						out.EK = append([]byte(nil), val[:HybridKEMEKSize]...)
						out.EphC = append([]byte(nil), val[HybridKEMEKSize:]...)
					} else if grp == tlsGroupX25519 && len(val) == HybridX25519Size {
						x25519Only = val
					}
				}
			}
		case tlsExtECH:
			// Outer ECH: type(1)=0 | kdf(2) | aead(2) | cfgID(1) | encLen(2) | enc | payloadLen(2) | payload
			if len(eb) >= 10 && eb[0] == 0x00 {
				encLen := int(be.Uint16(eb[6:8]))
				p := 8 + encLen
				if p+2 <= len(eb) {
					pl := int(be.Uint16(eb[p : p+2]))
					p += 2
					if p+pl <= len(eb) {
						out.ECHPayload = append([]byte(nil), eb[p:p+pl]...)
					}
				}
			}
		case tlsExtPreSharedKey:
			out.HasPSK = true
		}
	}
	// Verify standard Chrome invariant: 0x001d X25519 share matches trailing 32B of 0x11ec share.
	if len(out.EphC) == HybridX25519Size && len(x25519Only) == HybridX25519Size && !bytes.Equal(out.EphC, x25519Only) {
		return out, errNotMimicFlight
	}
	return out, nil
}

// BuildChromeTLSServerHello builds a compliant TLS 1.3 ServerHello carrying
// the ML-KEM-768 ciphertext || X25519 server public key in key_share 0x11ec.
func BuildChromeTLSServerHello(sessionID []byte, suite uint16, ct, ephS []byte, acceptPSK bool) ([]byte, error) {
	if len(ct) != HybridKEMCTSize || len(ephS) != HybridX25519Size {
		return nil, errWire
	}
	if suite == 0 {
		suite = tlsSuiteAES128GCM
	}
	var rnd [32]byte
	_, _ = rand.Read(rnd[:])

	var exts []byte
	// supported_versions = TLS 1.3 (0x0304)
	exts = appendTLSExt(exts, tlsExtSupportedVersions, []byte{0x03, 0x04})
	// key_share = 0x11ec (ct[1088] || ephS[32])
	var ks []byte
	ks = be.AppendUint16(ks, tlsGroupX25519MLKEM768)
	ks = be.AppendUint16(ks, uint16(len(ct)+len(ephS)))
	ks = append(ks, ct...)
	ks = append(ks, ephS...)
	exts = appendTLSExt(exts, tlsExtKeyShare, ks)
	if acceptPSK {
		exts = appendTLSExt(exts, tlsExtPreSharedKey, []byte{0x00, 0x00})
	}

	var body []byte
	body = append(body, 0x03, 0x03)
	body = append(body, rnd[:]...)
	body = append(body, byte(len(sessionID)))
	body = append(body, sessionID...)
	body = be.AppendUint16(body, suite)
	body = append(body, 0x00) // compression method = null
	body = be.AppendUint16(body, uint16(len(exts)))
	body = append(body, exts...)

	out := make([]byte, 4+len(body))
	out[0] = 0x02 // ServerHello
	out[1] = byte(len(body) >> 16)
	out[2] = byte(len(body) >> 8)
	out[3] = byte(len(body))
	copy(out[4:], body)
	return out, nil
}

// ParseChromeTLSServerHello extracts CT[1088] and EphS[32] from a TLS 1.3 ServerHello.
func ParseChromeTLSServerHello(hs []byte) (suite uint16, ct, ephS []byte, err error) {
	if len(hs) < 42 || hs[0] != 0x02 {
		return 0, nil, nil, errWire
	}
	msgLen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
	if 4+msgLen > len(hs) {
		return 0, nil, nil, errWire
	}
	b := hs[4 : 4+msgLen]
	pos := 2 + 32
	if pos >= len(b) {
		return 0, nil, nil, errWire
	}
	sidLen := int(b[pos])
	pos += 1 + sidLen
	if pos+5 > len(b) {
		return 0, nil, nil, errWire
	}
	suite = be.Uint16(b[pos:])
	pos += 3 // suite(2) + comp(1)
	extTotal := int(be.Uint16(b[pos:]))
	pos += 2
	if pos+extTotal > len(b) {
		return 0, nil, nil, errWire
	}
	extEnd := pos + extTotal
	for pos+4 <= extEnd {
		et := be.Uint16(b[pos:])
		el := int(be.Uint16(b[pos+2:]))
		pos += 4
		if pos+el > extEnd {
			return 0, nil, nil, errWire
		}
		eb := b[pos : pos+el]
		pos += el
		if et == tlsExtKeyShare && len(eb) == 4+HybridKEMCTSize+HybridX25519Size {
			if be.Uint16(eb[:2]) == tlsGroupX25519MLKEM768 {
				val := eb[4:]
				ct = append([]byte(nil), val[:HybridKEMCTSize]...)
				ephS = append([]byte(nil), val[HybridKEMCTSize:]...)
			}
		}
	}
	if len(ct) != HybridKEMCTSize || len(ephS) != HybridX25519Size {
		return 0, nil, nil, errCrypto
	}
	return suite, ct, ephS, nil
}

// --- Full Mimic QUIC Handshake Flight Builders (2x1250B Chrome Initial + Server Initial/Handshake) ---

// SiteQUICProfile describes the observed handshake response shape of a real HTTP/3 site,
// learned via ProbeSiteQUIC so our server mirrors the real site's suite and packet sizes!
type SiteQUICProfile struct {
	Suite         uint16
	HandshakeSize int // size of server Handshake datagram (default 1250)
	ExtraPkts     int // optional additional chaff Handshake datagrams (0..2)
}

func defaultSiteProfile() SiteQUICProfile {
	return SiteQUICProfile{Suite: tlsSuiteAES128GCM, HandshakeSize: quicMimicDatagramSize}
}

// ProbeSiteQUIC probes a real HTTP/3 server with a Chrome hybrid QUIC Initial flight and
// learns its cipher suite and ServerHello/Handshake datagram dimensions for mimicry.
func ProbeSiteQUIC(addr, sni string, timeout time.Duration) (SiteQUICProfile, error) {
	prof := defaultSiteProfile()
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	uaddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return prof, err
	}
	conn, err := net.DialUDP("udp", nil, uaddr)
	if err != nil {
		return prof, err
	}
	defer conn.Close()

	ephem, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return prof, err
	}
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		return prof, err
	}
	var fakeECH [echPayloadLen176]byte
	_, _ = rand.Read(fakeECH[:])
	var dcid [8]byte
	_, _ = rand.Read(dcid[:])

	flight, err := BuildMimicQUICClientFlight(sni, dcid[:], ephem.PublicKey().Bytes(), dk.EncapsulationKey().Bytes(), fakeECH[:], false, 0)
	if err != nil {
		return prof, err
	}
	for _, d := range flight {
		if _, err := conn.Write(d); err != nil {
			return prof, err
		}
	}
	_, srvKeys, err := DeriveQUICv1InitialKeys(dcid[:])
	if err != nil {
		return prof, err
	}

	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	var chunks []quicCryptoChunk
	var buf [4096]byte
	hsCount := 0
	for range 8 {
		n, rerr := conn.Read(buf[:])
		if rerr != nil {
			break
		}
		pkt := buf[:n]
		if parsed, oerr := srvKeys.OpenQUICInitial(pkt); oerr == nil {
			if cks, cerr := extractQUICCryptoFrames(parsed.Payload); cerr == nil {
				chunks = append(chunks, cks...)
			}
			// Check for coalesced Handshake packet after Initial.
			if parsed.End < len(pkt) && pkt[parsed.End]&0xF0 == 0xE0 {
				prof.HandshakeSize = len(pkt)
			}
		} else if len(pkt) > 25 && pkt[0]&0xF0 == 0xE0 {
			hsCount++
			if len(pkt) >= 200 && len(pkt) <= MaxWireDatagram {
				prof.HandshakeSize = len(pkt)
			}
		}
		_ = conn.SetReadDeadline(time.Now().Add(250 * time.Millisecond))
	}
	if hsBytes, ok := reassembleCryptoStream(chunks); ok {
		if suite, _, _, perr := ParseChromeTLSServerHello(hsBytes); perr == nil && suite != 0 {
			prof.Suite = suite
		}
	}
	if hsCount > 1 {
		prof.ExtraPkts = min(2, hsCount-1)
	}
	return prof, nil
}

// BuildMimicQUICClientFlight produces Chrome's exact 2-datagram x 1250B RFC 9001 QUIC v1 Initial flight.
func BuildMimicQUICClientFlight(sni string, dcid, ephC, ek, echPayload []byte, withPSK bool, basePN uint32) ([][]byte, error) {
	chBytes, err := BuildChromeTLSClientHello(sni, ephC, ek, echPayload, true, withPSK, nil)
	if err != nil {
		return nil, err
	}
	cliKeys, _, err := DeriveQUICv1InitialKeys(dcid)
	if err != nil {
		return nil, err
	}
	// Split ClientHello cleanly across 2 standard 1250B QUIC Initial datagrams (max ~1150B CRYPTO per pkt).
	const maxChunk = 1140
	var out [][]byte
	offset := 0
	pn := basePN
	for offset < len(chBytes) {
		end := min(offset+maxChunk, len(chBytes))
		cryptoFrame := appendQUICCryptoFrame(nil, uint64(offset), chBytes[offset:end])
		dgram, err := cliKeys.SealQUICInitial(dcid, nil, nil, pn, 4, cryptoFrame, quicMimicDatagramSize)
		if err != nil {
			return nil, err
		}
		out = append(out, dgram)
		offset = end
		pn++
	}
	return out, nil
}

// BuildMimicQUICServerFlight constructs the server's RFC 9001 Initial (ACK + TLS 1.3 ServerHello)
// and QUIC Handshake packet carrying the authenticated HybridReply, obeying the learned SiteQUICProfile.
func BuildMimicQUICServerFlight(id *Identity, dcid []byte, laneToken uint64, chSessionID []byte, suite uint16, ct, ephS, sealedReply []byte, acceptPSK bool, prof SiteQUICProfile) ([][]byte, error) {
	if prof.Suite != 0 {
		suite = prof.Suite
	}
	_, srvKeys, err := DeriveQUICv1InitialKeys(dcid)
	if err != nil {
		return nil, err
	}
	shBytes, err := BuildChromeTLSServerHello(chSessionID, suite, ct, ephS, acceptPSK)
	if err != nil {
		return nil, err
	}
	var scid [8]byte
	be.PutUint64(scid[:], laneToken)

	// Packet 1: RFC 9001 Server Initial (ACK + ServerHello in CRYPTO frame, SCID = laneToken).
	initPayload := appendQUICAckFrame(nil, 1, 1)
	initPayload = appendQUICCryptoFrame(initPayload, 0, shBytes)
	initPkt, err := srvKeys.SealQUICInitial(nil, scid[:], nil, 0, 4, initPayload, quicMimicDatagramSize)
	if err != nil {
		return nil, err
	}

	// Packet 2: QUIC v1 Handshake Long Header (0xE3) carrying sealedReply (padded to prof.HandshakeSize).
	hsTarget := prof.HandshakeSize
	if hsTarget < 256 || hsTarget > MaxWireDatagram {
		hsTarget = quicMimicDatagramSize
	}
	bodyLen := max(len(sealedReply), hsTarget-quicHsHdrLen)
	hsBody := make([]byte, bodyLen)
	copy(hsBody, sealedReply)
	if bodyLen > len(sealedReply) {
		_, _ = rand.Read(hsBody[len(sealedReply):])
	}
	// Wrap with QUIC v1 Handshake header whose DCID is random and SCID is scid (laneToken).
	hsPkt := make([]byte, quicHsHdrLen+len(hsBody))
	hsPkt[0] = 0xE3 // Long Header, Fixed=1, Handshake(10), PNLen=4
	hsPkt[1], hsPkt[2], hsPkt[3], hsPkt[4] = 0x00, 0x00, 0x00, 0x01
	hsPkt[5] = 8
	_, _ = rand.Read(hsPkt[6:14])
	hsPkt[14] = 8
	copy(hsPkt[15:23], scid[:])
	be.PutUint16(hsPkt[23:25], 0x4000|uint16(len(hsBody)))
	copy(hsPkt[25:], hsBody)

	// Store sealedReply length cleanly inside 2 bytes encrypted by HPBlock using hsPkt[6:14]||scid[:8]
	// Wait: SealedReply already carries fixed-length AEAD tag at end OR we pad INSIDE SealHybridReply!
	// Even cleaner: callers pass sealedReply already padded to hsTarget-quicHsHdrLen via SealHybridReply!
	if len(sealedReply) == len(hsBody) {
		// Exact AEAD ciphertext occupies entire Handshake payload (zero trailing unauthenticated bytes!).
		copy(hsPkt[25:], sealedReply)
	}
	return [][]byte{initPkt, hsPkt}, nil
}

// ParseMimicQUICServerFlight parses the server's RFC 9001 Initial + Handshake response datagrams
// (in any arrival order) and authenticates the server's Ed25519 signature + ML-KEM-768 decapsulation.
func ParseMimicQUICServerFlight(id *Identity, dcid, ephC []byte, dk *mlkem.DecapsulationKey768, datagrams [][]byte) (HybridReply, []byte, error) {
	_, srvKeys, err := DeriveQUICv1InitialKeys(dcid)
	if err != nil {
		return HybridReply{}, nil, err
	}
	var chunks []quicCryptoChunk
	var scid []byte
	var hsBodies [][]byte
	for _, d := range datagrams {
		if len(d) < 25 {
			continue
		}
		switch d[0] & 0xF0 {
		case 0xC0:
			if parsed, oerr := srvKeys.OpenQUICInitial(d); oerr == nil {
				if len(parsed.SCID) == 8 {
					scid = parsed.SCID
				}
				if cks, cerr := extractQUICCryptoFrames(parsed.Payload); cerr == nil {
					chunks = append(chunks, cks...)
				}
			}
		case 0xE0:
			if len(d) >= quicHsHdrLen+12+95+WireTagLen &&
				d[1] == 0x00 && d[2] == 0x00 && d[3] == 0x00 && d[4] == 0x01 &&
				d[5] == 8 && d[14] == 8 {
				wl := be.Uint16(d[23:25])
				if wl&0xC000 == 0x4000 && int(wl&0x3FFF) == len(d)-quicHsHdrLen {
					hsBodies = append(hsBodies, d[quicHsHdrLen:])
				}
			}
		}
	}
	shBytes, ok := reassembleCryptoStream(chunks)
	if !ok {
		return HybridReply{}, nil, errIncompleteFlight
	}
	_, ct, ephS, err := ParseChromeTLSServerHello(shBytes)
	if err != nil {
		return HybridReply{}, nil, err
	}
	for _, body := range hsBodies {
		if hr, pqShared, oerr := id.OpenHybridReply(body, ephC, ephS, ct, dk); oerr == nil {
			if len(scid) == 8 && be.Uint64(scid) != hr.LaneToken {
				continue
			}
			return hr, pqShared, nil
		}
	}
	return HybridReply{}, nil, errIncompleteFlight
}

// --- Server-Side MimicQUICAcceptor: Reassembles Flights, Enforces 3x Anti-Amplification, Hands Strangers to Fallback ---

type mimicFlightKey struct {
	from netip.AddrPort
	dcid [20]byte
	n    uint8
}

type mimicFlight struct {
	born      time.Time
	rawDgrams [][]byte
	chunks    []quicCryptoChunk
	notOurs   bool
	answered  [][]byte
	ampRecv   uint64
	ampSent   uint64
}

type MimicVerdict uint8

const (
	MimicWait MimicVerdict = iota
	MimicAuthenticated
	MimicRepeat
	MimicNotOurs
)

type MimicResult struct {
	Verdict  MimicVerdict
	Init     HybridInit
	PeerID   *Identity
	ClientCH ParsedChromeClientHello
	DCID     []byte
	Held     [][]byte // all buffered datagrams of a stranger's flight for transparent HTTP/3 fallback
	Cached   [][]byte // cached answer on retransmit (bounded by 3x amplification)
}

type MimicQUICAcceptor struct {
	peers *MultiIdentity

	mu      sync.Mutex
	flights map[mimicFlightKey]*mimicFlight
	seenEph map[[32]byte]time.Time
}

func NewMimicQUICAcceptor(peers *MultiIdentity) *MimicQUICAcceptor {
	return &MimicQUICAcceptor{
		peers:   peers,
		flights: make(map[mimicFlightKey]*mimicFlight),
		seenEph: make(map[[32]byte]time.Time),
	}
}

func (a *MimicQUICAcceptor) Offer(from netip.AddrPort, pkt []byte) MimicResult {
	dcid, _, _, _, _, err := ParseQUICInitialHeader(pkt)
	if err != nil || len(dcid) == 0 {
		return MimicResult{Verdict: MimicNotOurs, Held: [][]byte{pkt}}
	}
	cliKeys, _, err := DeriveQUICv1InitialKeys(dcid)
	if err != nil {
		return MimicResult{Verdict: MimicNotOurs, Held: [][]byte{pkt}}
	}
	parsed, err := cliKeys.OpenQUICInitial(pkt)
	if err != nil {
		return MimicResult{Verdict: MimicNotOurs, Held: [][]byte{pkt}}
	}
	cks, err := extractQUICCryptoFrames(parsed.Payload)
	if err != nil {
		return MimicResult{Verdict: MimicNotOurs, Held: [][]byte{pkt}}
	}

	var fk mimicFlightKey
	fk.from = from
	fk.n = uint8(copy(fk.dcid[:], dcid))
	now := time.Now()

	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.flights) > 1024 {
		for k, f := range a.flights {
			if now.Sub(f.born) > 10*time.Second {
				delete(a.flights, k)
			}
		}
	}
	f := a.flights[fk]
	if f != nil && now.Sub(f.born) > 10*time.Second {
		delete(a.flights, fk)
		f = nil
	}
	if f == nil {
		f = &mimicFlight{born: now}
		a.flights[fk] = f
	}
	f.ampRecv += uint64(len(pkt))
	if f.notOurs {
		return MimicResult{Verdict: MimicNotOurs, Held: [][]byte{pkt}}
	}
	if len(f.answered) > 0 {
		// Re-send cached answer within 3x amplification budget!
		var out [][]byte
		for _, d := range f.answered {
			if f.ampSent+uint64(len(d)) <= f.ampRecv*fallbackAmpFactor {
				f.ampSent += uint64(len(d))
				out = append(out, d)
			}
		}
		return MimicResult{Verdict: MimicRepeat, Cached: out}
	}
	if len(f.rawDgrams) >= 8 {
		f.notOurs = true
		held := append(f.rawDgrams, append([]byte(nil), pkt...))
		f.rawDgrams, f.chunks = nil, nil
		return MimicResult{Verdict: MimicNotOurs, Held: held}
	}
	f.rawDgrams = append(f.rawDgrams, append([]byte(nil), pkt...))
	f.chunks = append(f.chunks, cks...)

	chBytes, complete := reassembleCryptoStream(f.chunks)
	if !complete {
		return MimicResult{Verdict: MimicWait}
	}
	ch, perr := ParseChromeTLSClientHello(chBytes)
	if perr != nil || len(ch.EK) != HybridKEMEKSize || len(ch.EphC) != HybridX25519Size || !isValidECHPayloadLen(len(ch.ECHPayload)) {
		f.notOurs = true
		held := f.rawDgrams
		f.rawDgrams, f.chunks = nil, nil
		return MimicResult{Verdict: MimicNotOurs, Held: held}
	}
	hi, peerID, oerr := a.peers.OpenHybridInit(ch.ECHPayload, ch.EphC, ch.EK)
	if oerr != nil {
		f.notOurs = true
		held := f.rawDgrams
		f.rawDgrams, f.chunks = nil, nil
		return MimicResult{Verdict: MimicNotOurs, Held: held}
	}
	// Anti-replay on ClientPub (6 minute window).
	if len(a.seenEph) > 4096 {
		for k, at := range a.seenEph {
			if now.Sub(at) > 6*time.Minute {
				delete(a.seenEph, k)
			}
		}
	}
	if _, replayed := a.seenEph[hi.ClientPub]; replayed {
		f.notOurs = true
		held := f.rawDgrams
		f.rawDgrams, f.chunks = nil, nil
		return MimicResult{Verdict: MimicNotOurs, Held: held}
	}
	a.seenEph[hi.ClientPub] = now
	f.rawDgrams, f.chunks = nil, nil

	return MimicResult{
		Verdict:  MimicAuthenticated,
		Init:     hi,
		PeerID:   peerID,
		ClientCH: ch,
		DCID:     append([]byte(nil), dcid...),
	}
}

// CacheAnswer stores the server's response flight so lost-answer retransmits get the exact same reply.
func (a *MimicQUICAcceptor) CacheAnswer(from netip.AddrPort, dcid []byte, answer [][]byte) [][]byte {
	var fk mimicFlightKey
	fk.from = from
	fk.n = uint8(copy(fk.dcid[:], dcid))
	a.mu.Lock()
	defer a.mu.Unlock()
	f := a.flights[fk]
	if f == nil {
		return answer
	}
	f.answered = answer
	var out [][]byte
	for _, d := range answer {
		if f.ampSent+uint64(len(d)) <= f.ampRecv*fallbackAmpFactor {
			f.ampSent += uint64(len(d))
			out = append(out, d)
		}
	}
	return out
}

func fmtSiteLog(p SiteQUICProfile) string {
	return fmt.Sprintf("suite=0x%04x hs=%dB extra=%d", p.Suite, p.HandshakeSize, p.ExtraPkts)
}
