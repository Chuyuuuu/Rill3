package rill

import (
	"crypto/hkdf"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/chacha20poly1305"
)

const (
	// EncryptedSubscriptionPrefix marks an AEAD-encrypted Rill/3 subscription payload.
	EncryptedSubscriptionPrefix = "RILLSUB1:"

	subEnvelopeVersion byte = 1
	subFlagPathBound   byte = 1 << 0
	subFlagUserSalt    byte = 1 << 1

	subSaltLen   = 16
	subNonceLen  = chacha20poly1305.NonceSizeX // 24 bytes
	subHeaderLen = 1 + 1 + subSaltLen + subNonceLen

	subPBKDF2Iterations = 100_000
	subClientDomainSalt = "rill3.client.subscription.exclusive.salt.v1"
	subHKDFInfo         = "rill3-subscription-xchacha20poly1305-v1"
)

var (
	// ErrSubSaltRequired indicates the encrypted subscription requires a user-supplied salt.
	ErrSubSaltRequired = errors.New("此订阅已启用专属 Salt 加密，请填写专属 Salt / 解密密钥")
	// ErrSubDecryptFailed indicates authentication or key derivation failed.
	ErrSubDecryptFailed = errors.New("订阅解密失败：专属 Salt、订阅路径不匹配或内容已被篡改")
)

// IsEncryptedSubscription reports whether raw carries a RILLSUB1 encrypted envelope.
func IsEncryptedSubscription(raw string) bool {
	s := strings.TrimSpace(strings.TrimPrefix(raw, "\uFEFF"))
	return strings.HasPrefix(s, EncryptedSubscriptionPrefix)
}

func normalizeSubPath(urlPath string) string {
	p := strings.TrimSpace(urlPath)
	if p == "" {
		return ""
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	return p
}

func deriveSubscriptionKey(flags byte, envSalt []byte, urlPath, userSalt string) ([]byte, error) {
	// Combine the Rill/3 client-exclusive domain salt with the per-envelope random salt.
	domainHash := sha256.Sum256([]byte(subClientDomainSalt))
	combinedSalt := make([]byte, 0, len(domainHash)+len(envSalt))
	combinedSalt = append(combinedSalt, domainHash[:]...)
	combinedSalt = append(combinedSalt, envSalt...)

	// Build length-prefixed IKM binding protocol tag, optional URL path, and optional user salt.
	var ikm []byte
	appendField := func(b []byte) {
		var lenBuf [4]byte
		binary.BigEndian.PutUint32(lenBuf[:], uint32(len(b)))
		ikm = append(ikm, lenBuf[:]...)
		ikm = append(ikm, b...)
	}
	appendField([]byte(subClientDomainSalt))

	if flags&subFlagPathBound != 0 {
		appendField([]byte(normalizeSubPath(urlPath)))
	}
	if flags&subFlagUserSalt != 0 {
		stretched, err := pbkdf2.Key(sha256.New, userSalt, combinedSalt, subPBKDF2Iterations, 32)
		if err != nil {
			return nil, err
		}
		appendField(stretched)
	}

	return hkdf.Key(sha256.New, ikm, combinedSalt, subHKDFInfo, chacha20poly1305.KeySize)
}

// EncryptSubscription encrypts subscription plaintext (JSON or rill:// list) into a
// RILLSUB1 XChaCha20-Poly1305 envelope bound to the Rill/3 client domain salt, optional
// obfuscated URL path, and optional exclusive user salt.
func EncryptSubscription(plaintext []byte, urlPath, userSalt string) (string, error) {
	if len(plaintext) == 0 {
		return "", errors.New("subscription plaintext cannot be empty")
	}
	var flags byte
	normPath := normalizeSubPath(urlPath)
	if normPath != "" {
		flags |= subFlagPathBound
	}
	userSalt = strings.TrimSpace(userSalt)
	if userSalt != "" {
		flags |= subFlagUserSalt
	}

	header := make([]byte, subHeaderLen)
	header[0] = subEnvelopeVersion
	header[1] = flags
	if _, err := rand.Read(header[2 : 2+subSaltLen]); err != nil {
		return "", fmt.Errorf("generate subscription salt: %w", err)
	}
	if _, err := rand.Read(header[2+subSaltLen : subHeaderLen]); err != nil {
		return "", fmt.Errorf("generate subscription nonce: %w", err)
	}

	envSalt := header[2 : 2+subSaltLen]
	nonce := header[2+subSaltLen : subHeaderLen]
	key, err := deriveSubscriptionKey(flags, envSalt, normPath, userSalt)
	if err != nil {
		return "", fmt.Errorf("derive subscription key: %w", err)
	}
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return "", err
	}
	sealed := aead.Seal(header, nonce, plaintext, header)
	return EncryptedSubscriptionPrefix + base64.RawURLEncoding.EncodeToString(sealed), nil
}

// DecryptSubscription authenticates and decrypts a RILLSUB1 subscription envelope.
func DecryptSubscription(envelope, urlPath, userSalt string) ([]byte, error) {
	s := strings.TrimSpace(strings.TrimPrefix(envelope, "\uFEFF"))
	if !strings.HasPrefix(s, EncryptedSubscriptionPrefix) {
		return nil, errors.New("not a RILLSUB1 encrypted subscription")
	}
	b64 := strings.Map(func(r rune) rune {
		switch r {
		case ' ', '\t', '\r', '\n':
			return -1
		default:
			return r
		}
	}, strings.TrimPrefix(s, EncryptedSubscriptionPrefix))

	raw, err := base64.RawURLEncoding.DecodeString(b64)
	if err != nil {
		raw, err = base64.URLEncoding.DecodeString(b64)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid base64", ErrSubDecryptFailed)
		}
	}
	if len(raw) <= subHeaderLen+chacha20poly1305.Overhead {
		return nil, fmt.Errorf("%w: truncated payload", ErrSubDecryptFailed)
	}
	if raw[0] != subEnvelopeVersion {
		return nil, fmt.Errorf("不支持的加密订阅版本 v%d，请更新 Rill 客户端", raw[0])
	}
	flags := raw[1]
	if flags&^(subFlagPathBound|subFlagUserSalt) != 0 {
		return nil, fmt.Errorf("不支持的加密订阅标志 0x%02x，请更新 Rill 客户端", flags)
	}

	userSalt = strings.TrimSpace(userSalt)
	if flags&subFlagUserSalt != 0 && userSalt == "" {
		return nil, ErrSubSaltRequired
	}

	header := raw[:subHeaderLen]
	envSalt := header[2 : 2+subSaltLen]
	nonce := header[2+subSaltLen : subHeaderLen]
	ciphertext := raw[subHeaderLen:]

	key, err := deriveSubscriptionKey(flags, envSalt, normalizeSubPath(urlPath), userSalt)
	if err != nil {
		return nil, err
	}
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	plain, err := aead.Open(nil, nonce, ciphertext, header)
	if err != nil {
		return nil, ErrSubDecryptFailed
	}
	return plain, nil
}
