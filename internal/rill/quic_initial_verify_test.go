package rill

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"errors"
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
