package rill

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/metacubex/quic-go"
)

// RFC 9001 Section 5.2 QUIC v1 Initial salt (test-only wire inspector).
var testQUICv1Salt = []byte{
	0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3,
	0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
	0xcc, 0xbb, 0x7f, 0x0a,
}

type testQUICInitHeader struct {
	dcid  []byte
	scid  []byte
	pnPos int
	end   int
}

func testParseQUICv1InitialHeader(raw []byte) (testQUICInitHeader, error) {
	ver, dcid, scid, ok := parseQUICLongHeaderCIDs(raw)
	if !ok || raw[0]&0xF0 != 0xC0 || ver != 1 {
		return testQUICInitHeader{}, errors.New("not a QUIC v1 Initial packet")
	}
	pos := 7 + len(dcid) + len(scid)
	tokLen, n, ok := consumeQUICVarint(raw[pos:])
	if !ok || pos+n+int(tokLen) >= len(raw) {
		return testQUICInitHeader{}, errors.New("invalid QUIC Initial token")
	}
	pos += n + int(tokLen)
	pktLen, n, ok := consumeQUICVarint(raw[pos:])
	if !ok || pktLen < 20 || pos+n+int(pktLen) > len(raw) {
		return testQUICInitHeader{}, errors.New("invalid QUIC Initial length")
	}
	pos += n
	return testQUICInitHeader{
		dcid:  dcid,
		scid:  scid,
		pnPos: pos,
		end:   pos + int(pktLen),
	}, nil
}

func testDeriveQUICv1ClientInitial(dcid []byte) (aead cipher.AEAD, iv [12]byte, hp cipher.Block, err error) {
	sec, err := hkdf.Extract(sha256.New, dcid, testQUICv1Salt)
	if err != nil {
		return nil, iv, nil, err
	}
	cliSec, err := tls13HKDFExpandLabel(sha256.New, sec, "client in", 32)
	if err != nil {
		return nil, iv, nil, err
	}
	key, err := tls13HKDFExpandLabel(sha256.New, cliSec, "quic key", 16)
	if err != nil {
		return nil, iv, nil, err
	}
	ivSlice, err := tls13HKDFExpandLabel(sha256.New, cliSec, "quic iv", 12)
	if err != nil {
		return nil, iv, nil, err
	}
	hpKey, err := tls13HKDFExpandLabel(sha256.New, cliSec, "quic hp", 16)
	if err != nil {
		return nil, iv, nil, err
	}
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, iv, nil, err
	}
	aead, err = cipher.NewGCM(blk)
	if err != nil {
		return nil, iv, nil, err
	}
	hp, err = aes.NewCipher(hpKey)
	if err != nil {
		return nil, iv, nil, err
	}
	copy(iv[:], ivSlice)
	return aead, iv, hp, nil
}

func testOpenQUICv1ClientInitial(raw, keyDCID []byte) ([]byte, error) {
	hdr, err := testParseQUICv1InitialHeader(raw)
	if err != nil {
		return nil, err
	}
	aead, iv, hp, err := testDeriveQUICv1ClientInitial(keyDCID)
	if err != nil {
		return nil, err
	}
	samplePos := hdr.pnPos + 4
	if samplePos+16 > hdr.end {
		return nil, errors.New("packet too short for HP sample")
	}
	var mask [16]byte
	hp.Encrypt(mask[:], raw[samplePos:samplePos+16])
	first := raw[0] ^ (mask[0] & 0x0F)
	pnLen := int(first&0x03) + 1
	if hdr.pnPos+pnLen+16 > hdr.end {
		return nil, errors.New("packet too short for PN + tag")
	}
	aad := make([]byte, hdr.pnPos+pnLen)
	copy(aad, raw[:hdr.pnPos+pnLen])
	aad[0] = first
	var pn uint64
	for i := 0; i < pnLen; i++ {
		b := raw[hdr.pnPos+i] ^ mask[1+i]
		aad[hdr.pnPos+i] = b
		pn = (pn << 8) | uint64(b)
	}
	nonce := iv
	for i := 0; i < 8; i++ {
		nonce[11-i] ^= byte(pn >> (8 * i))
	}
	return aead.Open(nil, nonce[:], raw[hdr.pnPos+pnLen:hdr.end], aad)
}

type testCryptoChunk struct {
	offset uint64
	data   []byte
}

func testExtractQUICCryptoFrames(payload []byte) []testCryptoChunk {
	var out []testCryptoChunk
	for pos := 0; pos < len(payload); {
		ft := payload[pos]
		pos++
		switch ft {
		case 0x00, 0x01: // PADDING or PING
			continue
		case 0x06: // CRYPTO frame: offset(varint), length(varint), data
			off, n1, ok1 := consumeQUICVarint(payload[pos:])
			if !ok1 {
				return out
			}
			pos += n1
			ln, n2, ok2 := consumeQUICVarint(payload[pos:])
			if !ok2 || pos+n2+int(ln) > len(payload) {
				return out
			}
			pos += n2
			out = append(out, testCryptoChunk{
				offset: off,
				data:   append([]byte(nil), payload[pos:pos+int(ln)]...),
			})
			pos += int(ln)
		default:
			return out
		}
	}
	return out
}

// TestStdQUIC_InitialSNIScrambling_USENIX25 verifies at the wire packet level that
// metacubex/quic-go's QUIC v1 Initial ClientHello scrambling (USENIX Security '25) is
// active on Rill/4 dials: the SNI bytes are split out-of-order across multiple CRYPTO
// frames so stateless line-rate Initial SNI inspectors cannot match the contiguous SNI,
// while reassembling CRYPTO frames by offset recovers the full TLS 1.3 ClientHello.
func TestStdQUIC_InitialSNIScrambling_USENIX25(t *testing.T) {
	const testSNI = "sni-scramble-verify.rill.example"
	cliID, srvID := testIdentities(t, "sni-scramble")

	srvSock, err := listenUDPPlatform("udp4", "127.0.0.1:0", false)
	if err != nil {
		t.Fatal(err)
	}
	defer srvSock.Close()

	srv := &Server{
		Identity: srvID,
		Options: SessionOptions{
			Lanes:           1,
			Cover:           CoverStdQUIC,
			MimicServerName: testSNI,
		},
	}
	go func() { _ = srv.Serve(srvSock) }()
	defer srv.Close()

	proxy := startUDPCaptureProxy(t, srvSock.LocalAddr().(*net.UDPAddr).Port, nil)

	localSock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer localSock.Close()
	tr := &quic.Transport{Conn: localSock}
	defer tr.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	conn, err := tr.Dial(ctx, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: proxy.Port()}, buildQUICClientTLSConfig(cliID, testSNI), defaultStdQUICConfig())
	if err != nil {
		t.Fatalf("QUIC dial failed: %v", err)
	}
	_ = conn.CloseWithError(0, "")

	c2s, _ := proxy.snapshot()
	var (
		chunks       []testCryptoChunk
		firstDCID    []byte
		maxEnd       uint64
		outOfOrder   bool
		prevEnd      uint64
		initPktCount int
	)
	for _, p := range c2s {
		hdr, herr := testParseQUICv1InitialHeader(p.data)
		if herr != nil {
			continue
		}
		// RFC 9001 Section 5.2: client Initial keys are ALWAYS derived from the very first
		// Client Initial DCID, even after subsequent Initial packets switch DCID to server SCID.
		if firstDCID == nil {
			firstDCID = append([]byte(nil), hdr.dcid...)
		}
		initPktCount++
		plain, oerr := testOpenQUICv1ClientInitial(p.data, firstDCID)
		if oerr != nil {
			t.Fatalf("decrypt QUIC v1 client Initial failed: %v", oerr)
		}
		for _, ch := range testExtractQUICCryptoFrames(plain) {
			if bytes.Contains(ch.data, []byte(testSNI)) {
				t.Fatalf("SNI %q appeared contiguously inside a single QUIC Initial CRYPTO frame (offset=%d len=%d); USENIX'25 scrambling not active!",
					testSNI, ch.offset, len(ch.data))
			}
			if ch.offset < prevEnd {
				outOfOrder = true
			}
			if end := ch.offset + uint64(len(ch.data)); end > maxEnd {
				maxEnd = end
			}
			prevEnd = ch.offset + uint64(len(ch.data))
			chunks = append(chunks, ch)
		}
	}
	if initPktCount == 0 || len(chunks) < 2 {
		t.Fatalf("expected >=1 QUIC Initial packets with >=2 CRYPTO frames, got pkts=%d frames=%d", initPktCount, len(chunks))
	}
	if !outOfOrder {
		t.Fatalf("expected out-of-order scrambled CRYPTO frame offsets across ClientHello SNI, got %+v", chunks)
	}
	reassembled := make([]byte, maxEnd)
	for _, ch := range chunks {
		copy(reassembled[ch.offset:], ch.data)
	}
	if !bytes.Contains(reassembled, []byte(testSNI)) {
		t.Fatalf("reassembled ClientHello (%d bytes) did not contain SNI %q", len(reassembled), testSNI)
	}
	t.Logf("USENIX'25 QUIC Initial SNI scrambling verified on wire: initPkts=%d cryptoFrames=%d outOfOrder=%v reassembled=%dB",
		initPktCount, len(chunks), outOfOrder, len(reassembled))
}
