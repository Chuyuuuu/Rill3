package gui

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/Chuyuuuu/Rill3/internal/rill"
)

// SubscriptionItem matches Android's SubscriptionItem JSON schema so desktop and mobile
// subscription metadata remain consistent across platforms.
type SubscriptionItem struct {
	ID            string   `json:"id"`
	Name          string   `json:"name"`
	URL           string   `json:"url"`
	Salt          string   `json:"salt,omitempty"`
	NodeNames     []string `json:"node_names"`
	LastUpdatedMs int64    `json:"last_updated_ms"`
	LastError     string   `json:"last_error,omitempty"`
}

func subscriptionsFilePath() string {
	return filepath.Join(rillConfigDir(), "subscriptions.json")
}

func loadSubscriptions() []SubscriptionItem {
	raw, err := os.ReadFile(subscriptionsFilePath())
	if err != nil {
		return nil
	}
	var list []SubscriptionItem
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil
	}
	for i := range list {
		if list[i].ID == "" {
			list[i].ID = newSubscriptionID()
		}
		if list[i].NodeNames == nil {
			list[i].NodeNames = []string{}
		}
	}
	return list
}

func saveSubscriptions(list []SubscriptionItem) error {
	dir := rillConfigDir()
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	if list == nil {
		list = []SubscriptionItem{}
	}
	raw, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	dst := subscriptionsFilePath()
	tmp := dst + ".tmp"
	if err := os.WriteFile(tmp, raw, 0600); err != nil {
		return err
	}
	_ = os.Chmod(tmp, 0600)
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func newSubscriptionID() string {
	var b [12]byte
	if _, err := rand.Read(b[:]); err == nil {
		return hex.EncodeToString(b[:])
	}
	return fmt.Sprintf("sub-%d", time.Now().UnixNano())
}

func displayRedactedSubURL(raw string) string {
	s := strings.TrimSpace(raw)
	if idx := strings.IndexByte(s, '#'); idx >= 0 {
		s = s[:idx]
	}
	if len(s) > 64 {
		return s[:48] + "..." + s[len(s)-10:]
	}
	return s
}

func subscriptionHasSalt(sub SubscriptionItem) bool {
	if strings.TrimSpace(sub.Salt) != "" {
		return true
	}
	return strings.Contains(strings.ToLower(sub.URL), "#salt=")
}

// fetchSubscriptionText downloads and decrypts (if RILLSUB1) an HTTP(S) subscription URL
// without mutating AppManager state.
func (m *AppManager) fetchSubscriptionText(ctx context.Context, rawURL, userSalt string) (text string, bodyLen int, err error) {
	rawURL = strings.TrimSpace(rawURL)
	if !isHTTPSubscriptionURL(rawURL) {
		return "", 0, fmt.Errorf("请输入有效的 http:// 或 https:// 订阅链接")
	}
	fetchURL, urlPath, effectiveSalt, pinnedFP, hostIsIP, err := parseSubscriptionTarget(rawURL, userSalt)
	if err != nil {
		return "", 0, err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	reqCtx, cancel := context.WithTimeout(ctx, subscriptionHTTPTimeout)
	defer cancel()

	doFetch := func(hc *http.Client) (*http.Response, error) {
		req, rerr := http.NewRequestWithContext(reqCtx, http.MethodGet, fetchURL, nil)
		if rerr != nil {
			return nil, fmt.Errorf("构造订阅请求失败: %w", rerr)
		}
		req.Header.Set("User-Agent", "Rill/3")
		req.Header.Set("Accept", "text/plain, application/json, */*")
		return hc.Do(req)
	}

	m.mu.Lock()
	customHC := m.subHTTPClient
	m.mu.Unlock()

	var resp *http.Response
	requireAEAD := false

	if customHC != nil {
		resp, err = doFetch(customHC)
	} else if pinnedFP != "" {
		wantFP := strings.ToLower(strings.ReplaceAll(pinnedFP, ":", ""))
		tr := &http.Transport{
			Proxy:                 http.ProxyFromEnvironment,
			DisableKeepAlives:     true,
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: 12 * time.Second,
			TLSClientConfig: &tls.Config{
				MinVersion:         tls.VersionTLS13,
				InsecureSkipVerify: true,
				VerifyConnection: func(cs tls.ConnectionState) error {
					if len(cs.PeerCertificates) == 0 {
						return errors.New("server presented no TLS certificate")
					}
					sum := sha256.Sum256(cs.PeerCertificates[0].Raw)
					if hex.EncodeToString(sum[:]) != wantFP {
						return errors.New("TLS 证书指纹校验不匹配")
					}
					return nil
				},
			},
		}
		defer tr.CloseIdleConnections()
		resp, err = doFetch(&http.Client{Transport: tr, Timeout: subscriptionHTTPTimeout})
	} else {
		tr := &http.Transport{
			Proxy:                 http.ProxyFromEnvironment,
			DisableKeepAlives:     true,
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: 12 * time.Second,
		}
		defer tr.CloseIdleConnections()
		resp, err = doFetch(&http.Client{Transport: tr, Timeout: subscriptionHTTPTimeout})

		// Direct bare-IP self-signed HTTPS fallback: permitted ONLY when the
		// fetched payload passes RILLSUB1 AEAD cryptographic authentication.
		if err != nil && hostIsIP && strings.HasPrefix(strings.ToLower(fetchURL), "https://") && isSelfSignedTLSError(err) {
			trSelf := &http.Transport{
				Proxy:                 http.ProxyFromEnvironment,
				DisableKeepAlives:     true,
				TLSHandshakeTimeout:   10 * time.Second,
				ResponseHeaderTimeout: 12 * time.Second,
				TLSClientConfig: &tls.Config{
					MinVersion:         tls.VersionTLS13,
					InsecureSkipVerify: true,
				},
			}
			defer trSelf.CloseIdleConnections()
			resp, err = doFetch(&http.Client{Transport: trSelf, Timeout: subscriptionHTTPTimeout})
			if err == nil {
				requireAEAD = true
			}
		}
	}

	if err != nil {
		return "", 0, fmt.Errorf("拉取订阅失败: %w", err)
	}
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxSubscriptionBytes+1))
	_ = resp.Body.Close()
	if readErr != nil {
		return "", 0, fmt.Errorf("读取订阅内容失败: %w", readErr)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", 0, fmt.Errorf("拉取订阅失败: HTTP %d", resp.StatusCode)
	}
	if len(body) > maxSubscriptionBytes {
		return "", 0, fmt.Errorf("订阅内容过大（超过 4 MiB）")
	}
	text = strings.TrimSpace(strings.TrimPrefix(string(body), "\uFEFF"))
	if text == "" {
		return "", 0, fmt.Errorf("订阅链接返回内容为空")
	}

	if rill.IsEncryptedSubscription(text) {
		plainBytes, derr := rill.DecryptSubscription(text, urlPath, effectiveSalt)
		if derr != nil {
			return "", 0, derr
		}
		text = string(plainBytes)
	} else if requireAEAD {
		return "", 0, fmt.Errorf("直连 IP 自签 HTTPS 订阅仅允许 RILLSUB1 加密内容（如需明文请使用受信任证书或附加 #fp= 指纹）")
	}
	return text, len(body), nil
}

// parsePayloadNodes parses a subscription or raw payload into a validated map of nodes
// without modifying AppManager state.
func parsePayloadNodes(raw, customName string, existing map[string]rill.ClientConfig, allowBase64 bool) (nodes map[string]rill.ClientConfig, activeHint string, err error) {
	raw = strings.TrimSpace(strings.TrimPrefix(raw, "\uFEFF"))
	if raw == "" {
		return nil, "", fmt.Errorf("导入内容不能为空")
	}
	customName = strings.TrimSpace(customName)

	if strings.HasPrefix(raw, "{") {
		var bundle rill.ClientBundle
		if jerr := json.Unmarshal([]byte(raw), &bundle); jerr == nil && len(bundle.Nodes) > 0 {
			for k, v := range bundle.Nodes {
				if strings.TrimSpace(v.Server) == "" && strings.TrimSpace(v.Reality) == "" && len(v.Entries) == 0 {
					return nil, "", fmt.Errorf("节点 %s 缺少服务器地址", k)
				}
				if _, ierr := rill.BuildClientIdentity(v); ierr != nil {
					return nil, "", fmt.Errorf("节点 %s 密钥无效: %w", k, ierr)
				}
			}
			return bundle.Nodes, bundle.Active, nil
		}
		var single rill.ClientConfig
		if jerr := json.Unmarshal([]byte(raw), &single); jerr != nil {
			return nil, "", fmt.Errorf("JSON 解析失败: %w", jerr)
		}
		if strings.TrimSpace(single.Server) == "" && strings.TrimSpace(single.Reality) == "" && len(single.Entries) == 0 {
			return nil, "", fmt.Errorf("JSON 配置缺少 server / reality / entries 地址")
		}
		if _, ierr := rill.BuildClientIdentity(single); ierr != nil {
			return nil, "", fmt.Errorf("密钥无效: %w", ierr)
		}
		name := customName
		if name == "" {
			name = deriveNodeName(single, existing)
		}
		return map[string]rill.ClientConfig{name: single}, name, nil
	}

	if strings.HasPrefix(raw, "[") {
		var uriList []string
		if jerr := json.Unmarshal([]byte(raw), &uriList); jerr == nil && len(uriList) > 0 {
			uris := make([]string, 0, len(uriList))
			for _, item := range uriList {
				item = strings.TrimSpace(item)
				if strings.HasPrefix(item, "rill://") || strings.HasPrefix(item, "rill2://") {
					uris = append(uris, item)
				}
			}
			if len(uris) > 0 {
				return parseURINodes(uris, customName, existing)
			}
		}

		type namedClientConfig struct {
			Name string `json:"name"`
			rill.ClientConfig
		}
		var items []namedClientConfig
		if jerr := json.Unmarshal([]byte(raw), &items); jerr != nil {
			return nil, "", fmt.Errorf("JSON 数组解析失败: %w", jerr)
		}
		if len(items) == 0 {
			return nil, "", fmt.Errorf("JSON 数组为空")
		}
		batchUsed := make(map[string]bool, len(items))
		out := make(map[string]rill.ClientConfig, len(items))
		first := ""
		for i, item := range items {
			if strings.TrimSpace(item.Server) == "" && strings.TrimSpace(item.Reality) == "" && len(item.Entries) == 0 {
				return nil, "", fmt.Errorf("第 %d 个节点缺少服务器地址", i+1)
			}
			if _, ierr := rill.BuildClientIdentity(item.ClientConfig); ierr != nil {
				return nil, "", fmt.Errorf("第 %d 个节点密钥无效: %w", i+1, ierr)
			}
			name := strings.TrimSpace(item.Name)
			if name == "" && customName != "" && len(items) == 1 {
				name = customName
			}
			if name != "" {
				name = uniqueBatchName(name, batchUsed)
			} else {
				name = deriveNodeNameWithBatch(item.ClientConfig, existing, batchUsed)
			}
			batchUsed[name] = true
			out[name] = item.ClientConfig
			if first == "" {
				first = name
			}
		}
		return out, first, nil
	}

	if uris := extractRillURIs(raw); len(uris) > 0 {
		return parseURINodes(uris, customName, existing)
	}

	if allowBase64 {
		if decoded, ok := decodeSubscriptionBase64(raw); ok {
			return parsePayloadNodes(decoded, customName, existing, false)
		}
	}

	return nil, "", fmt.Errorf("未识别到有效的 rill:// 链接或 JSON 配置")
}

func parseURINodes(uris []string, customName string, existing map[string]rill.ClientConfig) (map[string]rill.ClientConfig, string, error) {
	batchUsed := make(map[string]bool, len(uris))
	out := make(map[string]rill.ClientConfig, len(uris))
	first := ""
	for _, line := range uris {
		cfg, err := rill.ParseClientURI(line)
		if err != nil {
			return nil, "", fmt.Errorf("解析链接失败: %w", err)
		}
		var name string
		if customName != "" && len(uris) == 1 {
			name = customName
		} else if frag := extractURIFragment(line); frag != "" {
			name = uniqueBatchName(frag, batchUsed)
		} else {
			name = deriveNodeNameWithBatch(cfg, existing, batchUsed)
		}
		batchUsed[name] = true
		out[name] = cfg
		if first == "" {
			first = name
		}
	}
	return out, first, nil
}

// AddSubscription fetches a subscription URL, imports its nodes, and saves (or updates by URL)
// a SubscriptionItem for one-click refresh later—matching Android RillRepository.importPayload.
func (m *AppManager) AddSubscription(ctx context.Context, name, rawURL, userSalt string) (SubscriptionItem, []string, error) {
	rawURL = strings.TrimSpace(rawURL)
	name = strings.TrimSpace(name)
	userSalt = strings.TrimSpace(userSalt)

	text, bodyLen, err := m.fetchSubscriptionText(ctx, rawURL, userSalt)
	if err != nil {
		return SubscriptionItem{}, nil, err
	}

	m.mu.Lock()
	parsed, activeHint, perr := parsePayloadNodes(text, "", m.bundle.Nodes, true)
	if perr != nil {
		m.mu.Unlock()
		return SubscriptionItem{}, nil, perr
	}

	existingIdx := -1
	for i := range m.subscriptions {
		if m.subscriptions[i].URL == rawURL {
			existingIdx = i
			break
		}
	}

	// If updating an existing subscription with the same URL, remove stale nodes exclusive to it.
	if existingIdx >= 0 {
		otherOwned := m.otherSubNodeSetLocked(m.subscriptions[existingIdx].ID)
		for _, oldKey := range m.subscriptions[existingIdx].NodeNames {
			if _, stillPresent := parsed[oldKey]; !stillPresent && !otherOwned[oldKey] {
				delete(m.bundle.Nodes, oldKey)
				delete(m.probes, oldKey)
			}
		}
	}

	added := make([]string, 0, len(parsed))
	for k, v := range parsed {
		m.bundle.Nodes[k] = v
		added = append(added, k)
	}
	sort.Strings(added)

	if _, ok := m.bundle.Nodes[m.bundle.Active]; !ok || m.bundle.Active == "" {
		if activeHint != "" {
			if _, ok := m.bundle.Nodes[activeHint]; ok {
				m.bundle.Active = activeHint
			}
		}
		if _, ok := m.bundle.Nodes[m.bundle.Active]; !ok || m.bundle.Active == "" {
			all := sortedNames(m.bundle.Nodes)
			if len(all) > 0 {
				m.bundle.Active = all[0]
			} else {
				m.bundle.Active = ""
			}
		}
	}

	label := name
	if label == "" {
		if existingIdx >= 0 && m.subscriptions[existingIdx].Name != "" {
			label = m.subscriptions[existingIdx].Name
		} else {
			label = fmt.Sprintf("订阅 %d", len(m.subscriptions)+1)
		}
	}
	id := newSubscriptionID()
	if existingIdx >= 0 {
		id = m.subscriptions[existingIdx].ID
	}
	item := SubscriptionItem{
		ID:            id,
		Name:          label,
		URL:           rawURL,
		Salt:          userSalt,
		NodeNames:     added,
		LastUpdatedMs: time.Now().UnixMilli(),
		LastError:     "",
	}
	if existingIdx >= 0 {
		m.subscriptions[existingIdx] = item
	} else {
		m.subscriptions = append(m.subscriptions, item)
	}

	saveErr := m.saveLocked()
	if saveErr == nil {
		saveErr = saveSubscriptions(m.subscriptions)
	}
	wasConn := m.connected
	mode := m.settings.Mode
	active := m.bundle.Active
	m.mu.Unlock()

	if saveErr != nil {
		return SubscriptionItem{}, nil, saveErr
	}
	log.Printf("saved subscription %q (%d node(s), %s, %d bytes)", item.Name, len(added), redactSubscriptionURL(rawURL), bodyLen)
	if wasConn && (mode == "all" || active != "") {
		_ = m.Connect(active, mode)
	} else {
		m.notifyChange()
	}
	return item, added, nil
}

// RefreshSubscription re-fetches a saved subscription, pruning stale nodes exclusive to it
// and updating its metadata / error banner.
func (m *AppManager) RefreshSubscription(ctx context.Context, id string) (SubscriptionItem, []string, error) {
	m.mu.Lock()
	idx := -1
	var sub SubscriptionItem
	for i := range m.subscriptions {
		if m.subscriptions[i].ID == id {
			idx = i
			sub = m.subscriptions[i]
			break
		}
	}
	m.mu.Unlock()
	if idx < 0 {
		return SubscriptionItem{}, nil, fmt.Errorf("订阅不存在")
	}

	text, bodyLen, err := m.fetchSubscriptionText(ctx, sub.URL, sub.Salt)
	if err != nil {
		m.recordSubscriptionError(id, err.Error())
		return SubscriptionItem{}, nil, err
	}

	m.mu.Lock()
	// Re-locate by ID in case the list changed while fetching.
	idx = -1
	for i := range m.subscriptions {
		if m.subscriptions[i].ID == id {
			idx = i
			sub = m.subscriptions[i]
			break
		}
	}
	if idx < 0 {
		m.mu.Unlock()
		return SubscriptionItem{}, nil, fmt.Errorf("订阅已被删除")
	}

	parsed, activeHint, perr := parsePayloadNodes(text, "", m.bundle.Nodes, true)
	if perr != nil {
		m.subscriptions[idx].LastError = perr.Error()
		_ = saveSubscriptions(m.subscriptions)
		m.mu.Unlock()
		m.notifyChange()
		return SubscriptionItem{}, nil, perr
	}

	otherOwned := m.otherSubNodeSetLocked(id)
	for _, oldKey := range sub.NodeNames {
		if _, stillPresent := parsed[oldKey]; !stillPresent && !otherOwned[oldKey] {
			delete(m.bundle.Nodes, oldKey)
			delete(m.probes, oldKey)
		}
	}
	added := make([]string, 0, len(parsed))
	for k, v := range parsed {
		m.bundle.Nodes[k] = v
		added = append(added, k)
	}
	sort.Strings(added)

	if _, ok := m.bundle.Nodes[m.bundle.Active]; !ok || m.bundle.Active == "" {
		if activeHint != "" {
			if _, ok := m.bundle.Nodes[activeHint]; ok {
				m.bundle.Active = activeHint
			}
		}
		if _, ok := m.bundle.Nodes[m.bundle.Active]; !ok || m.bundle.Active == "" {
			all := sortedNames(m.bundle.Nodes)
			if len(all) > 0 {
				m.bundle.Active = all[0]
			} else {
				m.bundle.Active = ""
			}
		}
	}

	updated := sub
	updated.NodeNames = added
	updated.LastUpdatedMs = time.Now().UnixMilli()
	updated.LastError = ""
	m.subscriptions[idx] = updated

	saveErr := m.saveLocked()
	if saveErr == nil {
		saveErr = saveSubscriptions(m.subscriptions)
	}
	wasConn := m.connected
	mode := m.settings.Mode
	active := m.bundle.Active
	m.mu.Unlock()

	if saveErr != nil {
		return SubscriptionItem{}, nil, saveErr
	}
	log.Printf("refreshed subscription %q (%d node(s), %d bytes)", updated.Name, len(added), bodyLen)
	if wasConn && active != "" {
		_ = m.Connect(active, mode)
	} else {
		m.notifyChange()
	}
	return updated, added, nil
}

// RefreshAllSubscriptions refreshes every saved subscription sequentially.
func (m *AppManager) RefreshAllSubscriptions(ctx context.Context) (okCount, total int) {
	m.mu.Lock()
	ids := make([]string, len(m.subscriptions))
	for i, s := range m.subscriptions {
		ids[i] = s.ID
	}
	m.mu.Unlock()

	total = len(ids)
	for _, id := range ids {
		if ctx != nil && ctx.Err() != nil {
			break
		}
		if _, _, err := m.RefreshSubscription(ctx, id); err == nil {
			okCount++
		}
	}
	return okCount, total
}

// DeleteSubscription removes a saved subscription and optionally deletes nodes imported by it
// (preserving any node also owned by another saved subscription).
func (m *AppManager) DeleteSubscription(id string, removeNodes bool) error {
	m.opMu.Lock()
	m.mu.Lock()
	idx := -1
	var target SubscriptionItem
	for i := range m.subscriptions {
		if m.subscriptions[i].ID == id {
			idx = i
			target = m.subscriptions[i]
			break
		}
	}
	if idx < 0 {
		m.mu.Unlock()
		m.opMu.Unlock()
		return fmt.Errorf("订阅不存在")
	}

	m.subscriptions = append(m.subscriptions[:idx], m.subscriptions[idx+1:]...)
	var detached detachedRunners
	wasConn := m.connected
	mode := m.settings.Mode
	needReconnect := false
	needDisconnect := false

	if removeNodes && len(target.NodeNames) > 0 {
		otherOwned := m.otherSubNodeSetLocked("")
		removedAnyRunning := false
		for _, n := range target.NodeNames {
			if otherOwned[n] {
				continue
			}
			if _, running := m.runners[n]; running {
				removedAnyRunning = true
			}
			delete(m.bundle.Nodes, n)
			delete(m.probes, n)
		}
		if _, ok := m.bundle.Nodes[m.bundle.Active]; !ok {
			names := sortedNames(m.bundle.Nodes)
			if len(names) > 0 {
				m.bundle.Active = names[0]
			} else {
				m.bundle.Active = ""
			}
		}
		if removedAnyRunning {
			if len(m.bundle.Nodes) == 0 {
				detached = m.detachRunnersLocked(true)
				needDisconnect = true
			} else {
				needReconnect = true
			}
		}
	}

	saveErr := saveSubscriptions(m.subscriptions)
	if saveErr == nil && removeNodes {
		saveErr = m.saveLocked()
	}
	active := m.bundle.Active
	m.mu.Unlock()

	if needDisconnect {
		closeDetachedRunners(detached)
	}
	m.opMu.Unlock()

	if saveErr != nil {
		return saveErr
	}
	log.Printf("deleted subscription %q (removeNodes=%v)", target.Name, removeNodes)
	if wasConn && needReconnect && active != "" {
		return m.Connect(active, mode)
	}
	m.notifyChange()
	return nil
}

func (m *AppManager) recordSubscriptionError(id, errMsg string) {
	m.mu.Lock()
	for i := range m.subscriptions {
		if m.subscriptions[i].ID == id {
			m.subscriptions[i].LastError = errMsg
			_ = saveSubscriptions(m.subscriptions)
			break
		}
	}
	m.mu.Unlock()
	m.notifyChange()
}

func (m *AppManager) otherSubNodeSetLocked(excludeID string) map[string]bool {
	owned := make(map[string]bool)
	for _, s := range m.subscriptions {
		if excludeID != "" && s.ID == excludeID {
			continue
		}
		for _, n := range s.NodeNames {
			owned[n] = true
		}
	}
	return owned
}
