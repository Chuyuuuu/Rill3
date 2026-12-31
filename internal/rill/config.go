package rill

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// ClientConfig is a single-file JSON or rill:// (or legacy rill2://) URI configuration for Rill clients.
// It can reference either a traditional 3-file identity directory (Identity) OR embed
// compact raw Ed25519 keys (ClientKey + ServerPub) so a single file/URI is self-contained.
type ClientConfig struct {
	Server         string          `json:"server"`
	Alternate      string          `json:"alternate,omitempty"`
	Reality        string          `json:"reality,omitempty"`
	Entries        []EntryEndpoint `json:"entries,omitempty"`
	TCPMode        string          `json:"tcp_rail,omitempty"`
	SNI            string          `json:"sni,omitempty"`
	MasquePath     string          `json:"masque_path,omitempty"`
	CAFile         string          `json:"ca_file,omitempty"`
	TLSInsecure    bool            `json:"tls_insecure,omitempty"`
	NoRacing       bool            `json:"no_racing,omitempty"`
	Listen         string          `json:"listen,omitempty"`
	AllowLAN       bool            `json:"allow_lan,omitempty"`
	Mixed          *bool           `json:"mixed,omitempty"`
	Identity       string          `json:"identity,omitempty"`
	ClientKey      string          `json:"client_key,omitempty"` // base64url 32-byte Ed25519 seed
	ServerPub      string          `json:"server_pub,omitempty"` // base64url 32-byte Ed25519 public key
	PSK            string          `json:"psk,omitempty"`
	PortRange      string          `json:"port_range,omitempty"`
	Lanes          int             `json:"lanes,omitempty"`
	InitialMbps    float64         `json:"initial_mbps,omitempty"`
	MaxMbps        float64         `json:"max_mbps,omitempty"`
	TargetMbps     float64         `json:"target_mbps,omitempty"`
	Cipher         string          `json:"cipher,omitempty"`
	Cover          string          `json:"cover,omitempty"`
	Stealth        string          `json:"stealth,omitempty"`
	HandshakeSplit string          `json:"handshake_split,omitempty"`
	Elastic        bool            `json:"elastic,omitempty"`
	FastOpen       bool            `json:"fast_open,omitempty"`
	StrictOpen     bool            `json:"strict_open,omitempty"`
	Rotate         string          `json:"rotate,omitempty"`
	Interface      string          `json:"interface,omitempty"`
	Interfaces     []string        `json:"interfaces,omitempty"`
	Stats          bool            `json:"stats,omitempty"`
}

// ClientBundle represents either a single ClientConfig JSON file or a multi-node
// JSON file containing named profiles under "nodes" with an optional default "active".
type ClientBundle struct {
	Active string                  `json:"active,omitempty"`
	Nodes  map[string]ClientConfig `json:"nodes,omitempty"`
}

// LoadClientBundle reads either a single-node or multi-node JSON config file.
func LoadClientBundle(path string) (ClientBundle, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return ClientBundle{}, err
	}
	var bundle ClientBundle
	if err := json.Unmarshal(raw, &bundle); err != nil {
		return ClientBundle{}, fmt.Errorf("parse config %s: %w", path, err)
	}
	if len(bundle.Nodes) > 0 {
		return bundle, nil
	}
	var single ClientConfig
	if err := json.Unmarshal(raw, &single); err != nil {
		return ClientBundle{}, fmt.Errorf("parse config %s: %w", path, err)
	}
	return ClientBundle{
		Active: "default",
		Nodes:  map[string]ClientConfig{"default": single},
	}, nil
}

// SaveClientBundle atomically writes a ClientBundle JSON file with 0600 permissions.
func SaveClientBundle(path string, bundle ClientBundle) error {
	raw, err := json.MarshalIndent(bundle, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0600); err != nil {
		return err
	}
	if err := os.Chmod(tmp, 0600); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// LoadClientConfig reads a JSON ClientConfig from path (for multi-node files, selects Active).
func LoadClientConfig(path string) (ClientConfig, error) {
	b, err := LoadClientBundle(path)
	if err != nil {
		return ClientConfig{}, err
	}
	if cfg, ok := b.Nodes[b.Active]; ok {
		return cfg, nil
	}
	for _, cfg := range b.Nodes {
		return cfg, nil
	}
	return ClientConfig{}, fmt.Errorf("config %s contains no nodes", path)
}

// ExportIdentityKeys extracts compact base64url-encoded 32-byte client seed and server
// public key from an existing Rill identity directory.
func ExportIdentityKeys(dir string) (clientKeyB64, serverPubB64 string, err error) {
	id, err := LoadIdentity(dir, false, "")
	if err != nil {
		return "", "", err
	}
	return base64.RawURLEncoding.EncodeToString(id.LocalPriv.Seed()),
		base64.RawURLEncoding.EncodeToString(id.PeerPub), nil
}

// BuildClientIdentity constructs a Rill client Identity from either inline keys
// (ClientKey + ServerPub) or an Identity directory on disk.
func BuildClientIdentity(cfg ClientConfig) (*Identity, error) {
	if cfg.ClientKey != "" || cfg.ServerPub != "" {
		seed, err := decodeKey32(cfg.ClientKey)
		if err != nil {
			return nil, fmt.Errorf("invalid client_key: %w", err)
		}
		pub, err := decodeKey32(cfg.ServerPub)
		if err != nil {
			return nil, fmt.Errorf("invalid server_pub: %w", err)
		}
		priv := ed25519.NewKeyFromSeed(seed)
		return NewIdentityFromKeys(false, priv, ed25519.PublicKey(pub), cfg.PSK)
	}
	if cfg.Identity == "" {
		return nil, errors.New("missing identity directory or inline client_key/server_pub")
	}
	return LoadIdentity(cfg.Identity, false, cfg.PSK)
}

func decodeKey32(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, errors.New("empty key")
	}
	for _, enc := range []*base64.Encoding{
		base64.RawURLEncoding,
		base64.URLEncoding,
		base64.RawStdEncoding,
		base64.StdEncoding,
	} {
		if b, err := enc.DecodeString(s); err == nil && len(b) == 32 {
			return b, nil
		}
	}
	return nil, errors.New("expected 32-byte base64/base64url key")
}

// FormatClientURI serializes a ClientConfig with inline keys into a compact rill:// URI:
//
//	rill://<base64url(seed32||srvPub32)>@<server>?alt=...&reality=...&sni=...&cover=mimic&lanes=4...
func FormatClientURI(cfg ClientConfig) (string, error) {
	host := strings.TrimSpace(cfg.Server)
	if host == "" {
		host = strings.TrimSpace(cfg.Reality)
	}
	if host == "" && len(cfg.Entries) > 0 {
		host = strings.TrimSpace(cfg.Entries[0].Server)
		if host == "" {
			host = strings.TrimSpace(cfg.Entries[0].Reality)
		}
	}
	if host == "" {
		return "", errors.New("missing server, reality, or entries address")
	}
	seed, err := decodeKey32(cfg.ClientKey)
	if err != nil {
		return "", fmt.Errorf("invalid client_key: %w", err)
	}
	pub, err := decodeKey32(cfg.ServerPub)
	if err != nil {
		return "", fmt.Errorf("invalid server_pub: %w", err)
	}
	var blob [64]byte
	copy(blob[:32], seed)
	copy(blob[32:], pub)
	userinfo := base64.RawURLEncoding.EncodeToString(blob[:])

	q := url.Values{}
	if cfg.Alternate != "" {
		q.Set("alt", cfg.Alternate)
	}
	if cfg.Reality != "" {
		q.Set("reality", cfg.Reality)
	}
	if cfg.TCPMode != "" && cfg.TCPMode != "auto" {
		q.Set("tcp", cfg.TCPMode)
	}
	if cfg.SNI != "" {
		q.Set("sni", cfg.SNI)
	}
	if cfg.MasquePath != "" {
		q.Set("mpath", cfg.MasquePath)
	}
	if cfg.TLSInsecure {
		q.Set("insecure", "1")
	}
	if len(cfg.Entries) > 0 {
		if el := FormatEntryList(cfg.Entries); el != "" {
			q.Set("entries", el)
		}
	}
	if len(cfg.Interfaces) > 0 {
		q.Set("ifaces", strings.Join(cfg.Interfaces, ","))
	}
	if cfg.NoRacing {
		q.Set("noracing", "1")
	}
	if cfg.PortRange != "" {
		q.Set("ports", cfg.PortRange)
	}
	if cfg.PSK != "" {
		q.Set("psk", cfg.PSK)
	}
	if cfg.Lanes > 0 {
		q.Set("lanes", strconv.Itoa(cfg.Lanes))
	}
	if cfg.Cover != "" && cfg.Cover != "mimic" && cfg.Cover != "quic" {
		q.Set("cover", cfg.Cover)
	}
	if cfg.Stealth != "" && cfg.Stealth != "standard" {
		q.Set("stealth", cfg.Stealth)
	}
	if cfg.HandshakeSplit != "" && cfg.HandshakeSplit != "auto" {
		q.Set("split", cfg.HandshakeSplit)
	}
	if cfg.Cipher != "" && cfg.Cipher != "auto" {
		q.Set("cipher", cfg.Cipher)
	}
	if cfg.InitialMbps > 0 {
		q.Set("initial", strconv.FormatFloat(cfg.InitialMbps, 'f', -1, 64))
	}
	if cfg.MaxMbps > 0 {
		q.Set("mbps", strconv.FormatFloat(cfg.MaxMbps, 'f', -1, 64))
	}
	if cfg.TargetMbps > 0 {
		q.Set("target", strconv.FormatFloat(cfg.TargetMbps, 'f', -1, 64))
	}
	if cfg.Elastic {
		q.Set("elastic", "1")
	}
	if cfg.FastOpen && !cfg.StrictOpen {
		q.Set("fastopen", "1")
	}
	if cfg.StrictOpen {
		q.Set("strict", "1")
	}
	if cfg.Rotate != "" {
		q.Set("rotate", cfg.Rotate)
	}

	u := &url.URL{
		Scheme:   "rill",
		User:     url.User(userinfo),
		Host:     host,
		RawQuery: q.Encode(),
	}
	return u.String(), nil
}

// ParseClientURI parses a compact rill:// (or legacy rill2://) URI into a ClientConfig.
func ParseClientURI(raw string) (ClientConfig, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return ClientConfig{}, err
	}
	if u.Scheme != "rill" && u.Scheme != "rill2" {
		return ClientConfig{}, fmt.Errorf("unsupported URI scheme %q (expected rill)", u.Scheme)
	}
	if u.Host == "" {
		return ClientConfig{}, errors.New("missing server host:port in rill2 URI")
	}
	if u.User == nil {
		return ClientConfig{}, errors.New("missing key payload in rill2 URI")
	}
	blob, err := base64.RawURLEncoding.DecodeString(u.User.Username())
	if err != nil || len(blob) != 64 {
		return ClientConfig{}, errors.New("invalid 64-byte key payload in rill2 URI")
	}
	q := u.Query()
	cfg := ClientConfig{
		Server:         u.Host,
		Alternate:      q.Get("alt"),
		Reality:        q.Get("reality"),
		TCPMode:        q.Get("tcp"),
		SNI:            q.Get("sni"),
		MasquePath:     q.Get("mpath"),
		TLSInsecure:    parseBoolQuery(q.Get("insecure")),
		NoRacing:       parseBoolQuery(q.Get("noracing")),
		PortRange:      q.Get("ports"),
		PSK:            q.Get("psk"),
		Cover:          q.Get("cover"),
		Stealth:        q.Get("stealth"),
		HandshakeSplit: q.Get("split"),
		Cipher:         q.Get("cipher"),
		Rotate:         q.Get("rotate"),
		ClientKey:      base64.RawURLEncoding.EncodeToString(blob[:32]),
		ServerPub:      base64.RawURLEncoding.EncodeToString(blob[32:]),
		Elastic:        parseBoolQuery(q.Get("elastic")),
		FastOpen:       parseBoolQuery(q.Get("fastopen")) || parseBoolQuery(q.Get("fast_open")),
		StrictOpen:     parseBoolQuery(q.Get("strict")),
	}
	if v := q.Get("entries"); v != "" {
		entries, eerr := ParseEntryList(v)
		if eerr != nil {
			return ClientConfig{}, fmt.Errorf("invalid entries=%q: %w", v, eerr)
		}
		cfg.Entries = entries
	}
	if v := q.Get("ifaces"); v != "" {
		cfg.Interfaces = ParseInterfaceList(v)
	}
	if cfg.StrictOpen {
		cfg.FastOpen = false
	}
	if v := q.Get("lanes"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return ClientConfig{}, fmt.Errorf("invalid lanes=%q", v)
		}
		cfg.Lanes = n
	}
	if v := q.Get("initial"); v != "" {
		f, err := strconv.ParseFloat(v, 64)
		if err != nil {
			return ClientConfig{}, fmt.Errorf("invalid initial=%q", v)
		}
		cfg.InitialMbps = f
	}
	if v := q.Get("mbps"); v != "" {
		f, err := strconv.ParseFloat(v, 64)
		if err != nil {
			return ClientConfig{}, fmt.Errorf("invalid mbps=%q", v)
		}
		cfg.MaxMbps = f
	}
	if v := q.Get("target"); v != "" {
		f, err := strconv.ParseFloat(v, 64)
		if err != nil {
			return ClientConfig{}, fmt.Errorf("invalid target=%q", v)
		}
		cfg.TargetMbps = f
	}
	if cfg.Rotate != "" {
		if _, err := time.ParseDuration(cfg.Rotate); err != nil {
			return ClientConfig{}, fmt.Errorf("invalid rotate=%q: %w", cfg.Rotate, err)
		}
	}
	return cfg, nil
}

func parseBoolQuery(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}
