package panel

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	log "github.com/sirupsen/logrus"
)

const defaultCertStorageDir = "/etc/v2node"

var dnsEnvKeyValueStartRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=`)

func isWithinDir(baseDir, targetPath string) bool {
	if targetPath == "" || strings.ContainsRune(targetPath, 0) {
		return false
	}
	cleanBase := filepath.Clean(baseDir)
	cleanTarget := filepath.Clean(targetPath)
	rel, err := filepath.Rel(cleanBase, cleanTarget)
	if err != nil {
		return false
	}
	return rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel)
}

// ParseDNSEnv parses DNS-01 environment pairs separated by newlines, semicolons,
// or commas while preserving commas inside values such as DNSPOD_API_KEY=12345,abcdef.
func ParseDNSEnv(raw string) map[string]string {
	out := make(map[string]string)
	if strings.TrimSpace(raw) == "" {
		return out
	}
	lines := strings.FieldsFunc(raw, func(r rune) bool {
		return r == '\n' || r == '\r' || r == ';'
	})
	var entries []string
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		for len(line) > 0 {
			splitIdx := -1
			for i := 0; i < len(line); i++ {
				if line[i] == ',' && i+1 < len(line) && dnsEnvKeyValueStartRe.MatchString(strings.TrimLeft(line[i+1:], " \t")) {
					splitIdx = i
					break
				}
			}
			if splitIdx == -1 {
				entries = append(entries, strings.TrimSpace(line))
				break
			}
			entries = append(entries, strings.TrimSpace(line[:splitIdx]))
			line = strings.TrimSpace(line[splitIdx+1:])
		}
	}
	for _, entry := range entries {
		if entry == "" {
			continue
		}
		kv := strings.SplitN(entry, "=", 2)
		if len(kv) != 2 {
			continue
		}
		k := strings.TrimSpace(kv[0])
		if k == "" {
			continue
		}
		v := strings.TrimSpace(kv[1])
		v = strings.Trim(v, `"'`)
		out[k] = v
	}
	return out
}

func (c *Client) ResetNodeETag() {
	c.stateMu.Lock()
	c.nodeEtag = ""
	c.responseBodyHash = ""
	c.stateMu.Unlock()
}

func (c *Client) ResetUserETag() {
	c.stateMu.Lock()
	c.userEtag = ""
	c.stateMu.Unlock()
}
// Security type
const (
	None    = 0
	Tls     = 1
	Reality = 2
)

const defaultPollInterval = 60 * time.Second

// FlexUint64 unmarshals either JSON number (0), quoted string ("0"), empty string (""), or null.
type FlexUint64 uint64

func (f *FlexUint64) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		*f = 0
		return nil
	}
	if trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil {
			return err
		}
		s = strings.TrimSpace(s)
		if s == "" {
			*f = 0
			return nil
		}
		v, err := strconv.ParseUint(s, 10, 64)
		if err != nil {
			return err
		}
		*f = FlexUint64(v)
		return nil
	}
	var v uint64
	if err := json.Unmarshal(trimmed, &v); err != nil {
		return err
	}
	*f = FlexUint64(v)
	return nil
}

// FlexString unmarshals either JSON string, number, bool, or null into a string.
type FlexString string

func (f *FlexString) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		*f = ""
		return nil
	}
	if trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil {
			return err
		}
		*f = FlexString(s)
		return nil
	}
	*f = FlexString(string(trimmed))
	return nil
}

func (f FlexString) IsTruthy() bool {
	s := strings.TrimSpace(string(f))
	return s == "1" || strings.EqualFold(s, "true")
}

// FlexStringSlice unmarshals either JSON string array (["h2","http/1.1"]), comma-separated string ("h2,http/1.1"), or null.
type FlexStringSlice []string

func (f *FlexStringSlice) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		*f = nil
		return nil
	}
	if trimmed[0] == '[' {
		var items []string
		if err := json.Unmarshal(trimmed, &items); err != nil {
			return err
		}
		out := make([]string, 0, len(items))
		for _, item := range items {
			item = strings.TrimSpace(item)
			if item != "" {
				out = append(out, item)
			}
		}
		*f = out
		return nil
	}
	if trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil {
			return err
		}
		if strings.TrimSpace(s) == "" {
			*f = nil
			return nil
		}
		parts := strings.Split(s, ",")
		out := make([]string, 0, len(parts))
		for _, p := range parts {
			p = strings.TrimSpace(p)
			if p != "" {
				out = append(out, p)
			}
		}
		*f = out
		return nil
	}
	return fmt.Errorf("cannot unmarshal %s into FlexStringSlice", string(trimmed))
}

type NodeInfo struct {
	Id           int
	Type         string
	Security     int
	PushInterval time.Duration
	PullInterval time.Duration
	Tag          string
	Common       *CommonNode
}

type CommonNode struct {
	Protocol   string      `json:"protocol"`
	ListenIP   string      `json:"listen_ip"`
	ServerPort int         `json:"server_port"`
	Routes     []Route     `json:"routes"`
	BaseConfig *BaseConfig `json:"base_config"`
	//vless vmess trojan
	Tls                  int             `json:"tls"`
	TlsSettings          TlsSettings     `json:"tls_settings"`
	CertInfo             *CertInfo
	Network              string          `json:"network"`
	NetworkSettings      json.RawMessage `json:"network_settings"`
	TrustedXForwardedFor []string        `json:"trusted_x_forwarded_for"`
	Encryption           string          `json:"encryption"`
	EncryptionSettings   EncSettings     `json:"encryption_settings"`
	ServerName           string          `json:"server_name"`
	Flow                 string          `json:"flow"`
	//shadowsocks
	Cipher    string `json:"cipher"`
	ServerKey string `json:"server_key"`
	//tuic
	CongestionControl string `json:"congestion_control"`
	ZeroRTTHandshake  bool   `json:"zero_rtt_handshake"`
	//anytls
	PaddingScheme []string `json:"padding_scheme,omitempty"`
	//hysteria hysteria2
	UpMbps                  int    `json:"up_mbps"`
	DownMbps                int    `json:"down_mbps"`
	Obfs                    string `json:"obfs"`
	ObfsPassword            string `json:"obfs_password"`
	Ignore_Client_Bandwidth bool   `json:"ignore_client_bandwidth"`
}

func isEmptyJSONArrayOrNull(trimmed []byte) bool {
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return true
	}
	if trimmed[0] == '[' {
		inner := bytes.TrimSpace(trimmed[1:])
		return len(inner) == 1 && inner[0] == ']'
	}
	return false
}

func (c *CommonNode) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	type commonNodeAlias CommonNode
	alias := commonNodeAlias(*c)
	if err := json.Unmarshal(trimmed, &alias); err != nil {
		return err
	}
	if isEmptyJSONArrayOrNull(bytes.TrimSpace(alias.NetworkSettings)) {
		alias.NetworkSettings = nil
	}
	*c = CommonNode(alias)
	return nil
}

type Route struct {
	Id          int      `json:"id"`
	Match       []string `json:"match"`
	Action      string   `json:"action"`
	ActionValue *string  `json:"action_value"`
}

type BaseConfig struct {
	PushInterval           any `json:"push_interval"`
	PullInterval           any `json:"pull_interval"`
	DeviceOnlineMinTraffic int `json:"device_online_min_traffic"`
	NodeReportMinTraffic   int `json:"node_report_min_traffic"`
}

type TlsSettings struct {
	ServerName       string          `json:"server_name"`
	ServerNames      []string        `json:"server_names"`
	Dest             string          `json:"dest"`
	ServerPort       FlexString      `json:"server_port"`
	ShortId          string          `json:"short_id"`
	ShortIds         []string        `json:"short_ids"`
	PrivateKey       string          `json:"private_key"`
	Mldsa65Seed      string          `json:"mldsa65Seed"`
	Xver             FlexUint64      `json:"xver"`
	// MaxTimeDiff is the maximum allowed clock skew for REALITY handshakes in milliseconds
	// (matching Xray-core REALITYConfig.MaxTimeDiff). Omitted or 0 uses v2node's safe default (60000ms).
	MaxTimeDiff      FlexUint64      `json:"max_time_diff"`
	CertMode         string          `json:"cert_mode"`
	CertFile         string          `json:"cert_file"`
	KeyFile          string          `json:"key_file"`
	TlsCert          string          `json:"tls_cert"`
	TlsKey           string          `json:"tls_key"`
	Provider         string          `json:"provider"`
	DNSEnv           string          `json:"dns_env"`
	RejectUnknownSni FlexString      `json:"reject_unknown_sni"`
	Alpn             FlexStringSlice `json:"alpn"`
	Ech              string          `json:"ech"`
	EchKey           string          `json:"ech_key"`
}

func (t *TlsSettings) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if isEmptyJSONArrayOrNull(trimmed) {
		*t = TlsSettings{}
		return nil
	}
	type tlsSettingsAlias TlsSettings
	var alias tlsSettingsAlias
	if err := json.Unmarshal(trimmed, &alias); err != nil {
		return err
	}
	*t = TlsSettings(alias)
	return nil
}

type CertInfo struct {
	CertMode         string
	CertFile         string
	KeyFile          string
	TlsCert          string
	TlsKey           string
	Email            string
	CertDomain       string
	CertDomains      []string
	DNSEnv           map[string]string
	Provider         string
	RejectUnknownSni bool
}

type EncSettings struct {
	Mode          string `json:"mode"`
	Ticket        string `json:"ticket"`
	ServerPadding string `json:"server_padding"`
	PrivateKey    string `json:"private_key"`
}

func (e *EncSettings) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if isEmptyJSONArrayOrNull(trimmed) {
		*e = EncSettings{}
		return nil
	}
	type encSettingsAlias EncSettings
	var alias encSettingsAlias
	if err := json.Unmarshal(trimmed, &alias); err != nil {
		return err
	}
	*e = EncSettings(alias)
	return nil
}

func (c *Client) GetNodeInfo(ctx context.Context) (*NodeInfo, error) {
	const path = "/api/v2/server/config"

	for attempt := 0; attempt < 2; attempt++ {
		c.stateMu.Lock()
		etag := c.nodeEtag
		prevHash := c.responseBodyHash
		c.stateMu.Unlock()

		req := c.newRequest(ctx).
			ForceContentType("application/json")
		if etag != "" {
			req.SetHeader("If-None-Match", etag)
		}

		r, err := req.Get(path)
		if err != nil {
			return nil, err
		}
		if r == nil {
			return nil, fmt.Errorf("received nil response")
		}
		if r.RawBody() != nil {
			_ = r.RawBody().Close()
		}

		if c.ensureLegacyFallbackIfNeeded(r) {
			continue
		}

		if r.StatusCode() == 304 {
			return nil, nil
		}
		if r.StatusCode() != 200 {
			return nil, fmt.Errorf("get node info failed with status %d: %s", r.StatusCode(), truncateBytes(r.Body(), 200))
		}

		body := r.Body()
		hash := sha256.Sum256(body)
		newBodyHash := hex.EncodeToString(hash[:])
		if prevHash != "" && prevHash == newBodyHash {
			c.stateMu.Lock()
			c.nodeEtag = r.Header().Get("ETag")
			c.stateMu.Unlock()
			return nil, nil
		}

		cm := &CommonNode{}
		if err := json.Unmarshal(body, cm); err != nil {
			return nil, fmt.Errorf("decode node params error: %s", err)
		}

		node := &NodeInfo{
			Id: c.NodeId,
		}
		switch cm.Protocol {
		case "vmess", "trojan", "hysteria2", "tuic", "anytls", "vless":
			node.Type = cm.Protocol
			node.Security = cm.Tls
		case "shadowsocks":
			node.Type = cm.Protocol
			node.Security = 0
		default:
			return nil, fmt.Errorf("unsupport protocol: %s", cm.Protocol)
		}

		c.stateMu.Lock()
		c.responseBodyHash = newBodyHash
		c.nodeEtag = r.Header().Get("ETag")
		c.stateMu.Unlock()

		node.Tag = fmt.Sprintf("[%s]-%s:%d", c.APIHost, node.Type, node.Id)
		defaultCertFile := filepath.Join(defaultCertStorageDir, cm.Protocol+strconv.Itoa(c.NodeId)+".cer")
		defaultKeyFile := filepath.Join(defaultCertStorageDir, cm.Protocol+strconv.Itoa(c.NodeId)+".key")
		cf := strings.TrimSpace(cm.TlsSettings.CertFile)
		kf := strings.TrimSpace(cm.TlsSettings.KeyFile)
		if cf == "" {
			cf = defaultCertFile
		}
		if kf == "" {
			kf = defaultKeyFile
		}
		switch cm.TlsSettings.CertMode {
		case "remote", "self", "dns", "http":
			if !isWithinDir(defaultCertStorageDir, cf) {
				log.WithFields(log.Fields{"node_id": c.NodeId, "cert_file": cf}).Warn("Ignoring out-of-scope cert_file for managed cert_mode, using default path")
				cf = defaultCertFile
			}
			if !isWithinDir(defaultCertStorageDir, kf) {
				log.WithFields(log.Fields{"node_id": c.NodeId, "key_file": kf}).Warn("Ignoring out-of-scope key_file for managed cert_mode, using default path")
				kf = defaultKeyFile
			}
		}
		cm.CertInfo = &CertInfo{
			CertMode:         cm.TlsSettings.CertMode,
			CertFile:         cf,
			KeyFile:          kf,
			Email:            "node@v2board.com",
			CertDomain:       cm.TlsSettings.PrimaryServerName(),
			CertDomains:      cm.TlsSettings.EffectiveServerNames(),
			DNSEnv:           make(map[string]string),
			Provider:         strings.TrimSpace(cm.TlsSettings.Provider),
			RejectUnknownSni: cm.TlsSettings.RejectUnknownSni.IsTruthy(),
		}
		if cm.CertInfo.CertMode == "dns" && cm.TlsSettings.DNSEnv != "" {
			cm.CertInfo.DNSEnv = ParseDNSEnv(cm.TlsSettings.DNSEnv)
		}
		if cm.CertInfo.CertMode == "remote" {
			cm.CertInfo.TlsCert = cm.TlsSettings.TlsCert
			cm.CertInfo.TlsKey = cm.TlsSettings.TlsKey
		}
		if cm.BaseConfig == nil {
			cm.BaseConfig = &BaseConfig{}
		}
		node.PushInterval = intervalToDuration(cm.BaseConfig.PushInterval, defaultPollInterval)
		node.PullInterval = intervalToDuration(cm.BaseConfig.PullInterval, defaultPollInterval)
		node.Common = cm
		return node, nil
	}
	return nil, fmt.Errorf("get node info failed after auth fallback")
}

func intervalToDuration(i any, def time.Duration) time.Duration {
	if i == nil {
		return def
	}
	var secs int64
	switch v := i.(type) {
	case int:
		secs = int64(v)
	case int64:
		secs = v
	case float64:
		secs = int64(v)
	case json.Number:
		secs, _ = v.Int64()
	case string:
		parsed, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
		if err == nil {
			secs = parsed
		}
	default:
		return def
	}
	if secs <= 0 {
		return def
	}
	return time.Duration(secs) * time.Second
}

func (t TlsSettings) EffectiveServerNames() []string {
	if len(t.ServerNames) > 0 {
		out := make([]string, 0, len(t.ServerNames))
		for _, name := range t.ServerNames {
			name = strings.TrimSpace(name)
			if name != "" {
				out = append(out, name)
			}
		}
		if len(out) > 0 {
			return out
		}
	}
	if name := strings.TrimSpace(t.ServerName); name != "" {
		return []string{name}
	}
	return nil
}

func (t TlsSettings) EffectiveShortIds() []string {
	seen := make(map[string]struct{}, len(t.ShortIds)+1)
	out := make([]string, 0, len(t.ShortIds)+1)
	for _, sid := range t.ShortIds {
		sid = strings.TrimSpace(sid)
		if sid == "" {
			continue
		}
		if _, exists := seen[sid]; !exists {
			seen[sid] = struct{}{}
			out = append(out, sid)
		}
	}
	if sid := strings.TrimSpace(t.ShortId); sid != "" {
		if _, exists := seen[sid]; !exists {
			out = append(out, sid)
		}
	}
	if len(out) > 0 {
		return out
	}
	return []string{""}
}

func (t TlsSettings) PrimaryServerName() string {
	serverNames := t.EffectiveServerNames()
	if len(serverNames) == 0 {
		return ""
	}
	return serverNames[0]
}
