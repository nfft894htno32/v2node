package core

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	stdnet "net"
	"strconv"
	"strings"
	"time"

	log "github.com/sirupsen/logrus"
	panel "github.com/wyx2685/v2node/api/v2board"
	"github.com/wyx2685/v2node/common/sysmem"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/inbound"
	"github.com/xtls/xray-core/infra/conf"
	coreConf "github.com/xtls/xray-core/infra/conf"
)

const (
	// defaultRealityMaxTimeDiffMs is the fallback REALITY MaxTimeDiff (180s, in milliseconds)
	// when the panel omits max_time_diff or sends 0. Paired with the SessionId replay cache,
	// 180s prevents false drops on mildly drifted client/NAT clocks while enforcing 0% replay tolerance.
	defaultRealityMaxTimeDiffMs uint64 = 180000
	// minRealityMaxTimeDiffMs guards against seconds-vs-milliseconds unit confusion (e.g. 60 instead of 60000),
	// since REALITY ClientTime has 1-second resolution and <5000ms risks widespread false rejections.
	minRealityMaxTimeDiffMs uint64 = 5000
	// maxRealityMaxTimeDiffMs prevents uint64->time.Duration(ms) int64 overflow in xray-core.
	maxRealityMaxTimeDiffMs uint64 = math.MaxInt64 / uint64(time.Millisecond)

	// Legacy XHTTP client defaults used by un-updated subscribers (mode="auto", xPaddingBytes 100-1000, max POST 1MB).
	legacyXHTTPDefaultPadMin      int32 = 100
	legacyXHTTPDefaultPadMax      int32 = 1000
	legacyXHTTPDefaultMaxPostSize int32 = 1000000
)

func normalizeOptionalJSONObject(raw json.RawMessage) json.RawMessage {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) || bytes.Equal(trimmed, []byte("[]")) {
		return nil
	}
	if len(trimmed) >= 2 && trimmed[0] == '[' && trimmed[len(trimmed)-1] == ']' && len(bytes.TrimSpace(trimmed[1:len(trimmed)-1])) == 0 {
		return nil
	}
	return trimmed
}

type NetworkSettingsProxyProtocol struct {
	AcceptProxyProtocol bool `json:"acceptProxyProtocol"`
}

func (v *V2Core) removeInbound(tag string) error {
	if v.ihm == nil {
		return errors.New("inbound manager not initialized")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return v.ihm.RemoveHandler(ctx, tag)
}

func (v *V2Core) addInbound(config *core.InboundHandlerConfig) error {
	if v.ihm == nil {
		return errors.New("inbound manager not initialized")
	}
	rawHandler, err := core.CreateObject(v.Server, config)
	if err != nil {
		return err
	}
	handler, ok := rawHandler.(inbound.Handler)
	if !ok {
		return fmt.Errorf("not an InboundHandler: %s", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := v.ihm.AddHandler(ctx, handler); err != nil {
		return err
	}
	return nil
}

func formatRealityDest(dest, serverPort string) string {
	dest = strings.TrimSpace(dest)
	serverPort = strings.TrimSpace(serverPort)
	if _, _, err := stdnet.SplitHostPort(dest); err == nil {
		return dest
	}
	if serverPort == "" {
		serverPort = "443"
	}
	return stdnet.JoinHostPort(strings.Trim(dest, "[]"), serverPort)
}

func decodeBase64Flexible(raw string) ([]byte, error) {
	lines := strings.Split(strings.TrimSpace(raw), "\n")
	var b strings.Builder
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "-----") {
			continue
		}
		b.WriteString(line)
	}
	cleaned := strings.Join(strings.Fields(b.String()), "")
	if cleaned == "" {
		return nil, errors.New("empty ECH key payload")
	}
	encodings := []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	}
	for _, enc := range encodings {
		if decoded, err := enc.DecodeString(cleaned); err == nil && len(decoded) > 0 {
			return decoded, nil
		}
	}
	return nil, errors.New("invalid base64 encoding for ECH server key")
}

func isValidXrayECHKeySetList(data []byte) bool {
	if len(data) < 8 {
		return false
	}
	off := 0
	count := 0
	for off < len(data) {
		if off+2 > len(data) {
			return false
		}
		skLen := int(binary.BigEndian.Uint16(data[off : off+2]))
		off += 2
		if skLen <= 0 || off+skLen+2 > len(data) {
			return false
		}
		off += skLen
		cfgLen := int(binary.BigEndian.Uint16(data[off : off+2]))
		off += 2
		if cfgLen < 4 || off+cfgLen > len(data) {
			return false
		}
		cfg := data[off : off+cfgLen]
		off += cfgLen
		version := binary.BigEndian.Uint16(cfg[0:2])
		bodyLen := int(binary.BigEndian.Uint16(cfg[2:4]))
		if version != 0xfe0d || bodyLen+4 != cfgLen {
			return false
		}
		count++
	}
	return off == len(data) && count > 0
}

func parseSingboxECHKeysToXray(data []byte) ([]byte, error) {
	if len(data) < 10 {
		return nil, errors.New("ECH key payload too short")
	}
	configsLen := int(binary.BigEndian.Uint16(data[0:2]))
	if configsLen < 5 || 2+configsLen+2 > len(data) {
		return nil, errors.New("invalid ECH configs length prefix")
	}
	configsBuf := data[2 : 2+configsLen]
	cfgByID := make(map[uint8][]byte)
	var allCfgs [][]byte
	for cOff := 0; cOff < len(configsBuf); {
		if cOff+4 > len(configsBuf) {
			return nil, errors.New("truncated ECHConfig header")
		}
		version := binary.BigEndian.Uint16(configsBuf[cOff : cOff+2])
		bodyLen := int(binary.BigEndian.Uint16(configsBuf[cOff+2 : cOff+4]))
		totalLen := 4 + bodyLen
		if cOff+totalLen > len(configsBuf) || bodyLen < 1 {
			return nil, errors.New("truncated ECHConfig body")
		}
		cfg := configsBuf[cOff : cOff+totalLen]
		cOff += totalLen
		if version == 0xfe0d {
			cfgByID[cfg[4]] = cfg
			allCfgs = append(allCfgs, cfg)
		}
	}
	if len(allCfgs) == 0 {
		return nil, errors.New("no valid ECHConfig (0xfe0d) found")
	}

	off := 2 + configsLen
	numKeys := int(binary.BigEndian.Uint16(data[off : off+2]))
	off += 2
	if numKeys <= 0 {
		return nil, errors.New("num_keys must be > 0")
	}

	var out bytes.Buffer
	for i := 0; i < numKeys; i++ {
		if off+3 > len(data) {
			return nil, errors.New("truncated ECH key entry")
		}
		configID := data[off]
		off++
		skLen := int(binary.BigEndian.Uint16(data[off : off+2]))
		off += 2
		if skLen <= 0 || off+skLen > len(data) {
			return nil, errors.New("invalid ECH private key length")
		}
		sk := data[off : off+skLen]
		off += skLen

		cfg, ok := cfgByID[configID]
		if !ok && len(allCfgs) == 1 && numKeys == 1 {
			cfg = allCfgs[0]
			ok = true
		}
		if !ok {
			return nil, fmt.Errorf("missing matching ECHConfig for config_id %d", configID)
		}

		var lenBuf [2]byte
		binary.BigEndian.PutUint16(lenBuf[:], uint16(len(sk)))
		out.Write(lenBuf[:])
		out.Write(sk)
		binary.BigEndian.PutUint16(lenBuf[:], uint16(len(cfg)))
		out.Write(lenBuf[:])
		out.Write(cfg)
	}
	if off != len(data) {
		return nil, errors.New("unexpected trailing bytes in ECH key payload")
	}
	return out.Bytes(), nil
}

// normalizeECHServerKeys accepts either Xray's native ECHKeySetList base64
// or Sing-box / v2board MarshalECHKeys base64/PEM and outputs Xray ECHKeySetList base64.
func normalizeECHServerKeys(raw string) (string, error) {
	decoded, err := decodeBase64Flexible(raw)
	if err != nil {
		return "", err
	}
	if isValidXrayECHKeySetList(decoded) {
		return base64.StdEncoding.EncodeToString(decoded), nil
	}
	converted, err := parseSingboxECHKeysToXray(decoded)
	if err != nil {
		return "", fmt.Errorf("unsupported ECH server key format: %w", err)
	}
	if !isValidXrayECHKeySetList(converted) {
		return "", errors.New("converted ECH server key failed structural validation")
	}
	return base64.StdEncoding.EncodeToString(converted), nil
}

func isInvalidRangeJSON(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return true
	}
	var s string
	if err := json.Unmarshal(trimmed, &s); err == nil {
		s = strings.TrimSpace(s)
		return s == "" || s == "0-0" || s == "-1"
	}
	return false
}

func sanitizeSplitHTTPRanges(m map[string]json.RawMessage) {
	rangeKeys := []string{
		"xPaddingBytes",
		"uplinkChunkSize",
		"scMaxEachPostBytes",
		"scMinPostsIntervalMs",
		"scStreamUpServerSecs",
		"sessionIDLength",
	}
	for _, k := range rangeKeys {
		if v, ok := m[k]; ok && isInvalidRangeJSON(v) {
			delete(m, k)
		}
	}
	if xmuxRaw, ok := m["xmux"]; ok {
		trimmed := bytes.TrimSpace(xmuxRaw)
		if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
			delete(m, "xmux")
			return
		}
		var xmuxMap map[string]json.RawMessage
		if err := json.Unmarshal(trimmed, &xmuxMap); err == nil && xmuxMap != nil {
			for _, k := range []string{
				"maxConcurrency",
				"maxConnections",
				"cMaxReuseTimes",
				"hMaxRequestTimes",
				"hMaxReusableSecs",
			} {
				if v, exists := xmuxMap[k]; exists && isInvalidRangeJSON(v) {
					delete(xmuxMap, k)
				}
			}
			if encoded, err := json.Marshal(xmuxMap); err == nil {
				m["xmux"] = encoded
			}
		}
	}
}

func defaultSplitHTTPFlowDefaultsForRAM(mem uint64) (streamWin int, connWin int, maxBufferedPosts int64) {
	switch {
	case mem > 0 && mem <= 384<<20:
		return 4 << 20, 16 << 20, 32
	case mem > 0 && mem <= 768<<20:
		return 8 << 20, 32 << 20, 64
	default:
		return 16 << 20, 64 << 20, 128
	}
}

func inspectPositiveJSONIntKey(m map[string]json.RawMessage, targetKey string) (int, bool) {
	for k, raw := range m {
		if !strings.EqualFold(k, targetKey) {
			continue
		}
		trimmed := bytes.TrimSpace(raw)
		if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
			delete(m, k)
			return 0, false
		}
		var v int
		if err := json.Unmarshal(trimmed, &v); err == nil {
			if v <= 0 {
				delete(m, k)
				return 0, false
			}
			return v, true
		}
		// Keep non-integer input untouched so downstream HTTP2Config validation reports it.
		return 0, true
	}
	return 0, false
}

func applySplitHTTPPerformanceDefaults(cfg *coreConf.SplitHTTPConfig, mem uint64) {
	if cfg == nil {
		return
	}
	streamWin, connWin, maxPosts := defaultSplitHTTPFlowDefaultsForRAM(mem)
	if cfg.ScMaxBufferedPosts <= 0 {
		cfg.ScMaxBufferedPosts = maxPosts
	}

	trimmedH2 := bytes.TrimSpace(cfg.H2Params)
	if len(trimmedH2) == 0 || bytes.Equal(trimmedH2, []byte("null")) {
		if encoded, err := json.Marshal(map[string]int{
			"MaxReceiveBufferPerStream":     streamWin,
			"MaxReceiveBufferPerConnection": connWin,
		}); err == nil {
			cfg.H2Params = encoded
		}
		return
	}

	var h2Map map[string]json.RawMessage
	if err := json.Unmarshal(trimmedH2, &h2Map); err != nil || h2Map == nil {
		return
	}
	changed := false
	userStreamWin, hasStreamWin := inspectPositiveJSONIntKey(h2Map, "MaxReceiveBufferPerStream")
	if !hasStreamWin {
		if rawVal, err := json.Marshal(streamWin); err == nil {
			h2Map["MaxReceiveBufferPerStream"] = rawVal
			userStreamWin = streamWin
			changed = true
		}
	}
	if _, hasConnWin := inspectPositiveJSONIntKey(h2Map, "MaxReceiveBufferPerConnection"); !hasConnWin {
		effectiveConnWin := connWin
		if userStreamWin > effectiveConnWin {
			effectiveConnWin = userStreamWin
		}
		if rawVal, err := json.Marshal(effectiveConnWin); err == nil {
			h2Map["MaxReceiveBufferPerConnection"] = rawVal
			changed = true
		}
	}
	if changed {
		if encoded, err := json.Marshal(h2Map); err == nil {
			cfg.H2Params = encoded
		}
	}
}

func defaultXHTTP3QuicParamsForRAM(mem uint64) *coreConf.QuicParamsConfig {
	switch {
	case mem > 0 && mem <= 384<<20:
		return &coreConf.QuicParamsConfig{
			InitStreamReceiveWindow:     512 * 1024,
			MaxStreamReceiveWindow:      4 * 1024 * 1024,
			InitConnectionReceiveWindow: 1536 * 1024,
			MaxConnectionReceiveWindow:  12 * 1024 * 1024,
		}
	case mem > 0 && mem <= 768<<20:
		return &coreConf.QuicParamsConfig{
			InitStreamReceiveWindow:     1024 * 1024,
			MaxStreamReceiveWindow:      8 * 1024 * 1024,
			InitConnectionReceiveWindow: 3 * 1024 * 1024,
			MaxConnectionReceiveWindow:  24 * 1024 * 1024,
		}
	default:
		return &coreConf.QuicParamsConfig{
			InitStreamReceiveWindow:     2 * 1024 * 1024,
			MaxStreamReceiveWindow:      16 * 1024 * 1024,
			InitConnectionReceiveWindow: 6 * 1024 * 1024,
			MaxConnectionReceiveWindow:  48 * 1024 * 1024,
		}
	}
}

func applySplitHTTP3QuicDefaults(sc *coreConf.StreamConfig, mem uint64) {
	if sc == nil {
		return
	}
	isXHTTP := sc.SplitHTTPSettings != nil
	if !isXHTTP && sc.Network != nil {
		n := strings.ToLower(strings.TrimSpace(string(*sc.Network)))
		isXHTTP = n == "xhttp" || n == "splithttp"
	}
	if !isXHTTP || !strings.EqualFold(sc.Security, "tls") || sc.TLSSettings == nil || sc.TLSSettings.ALPN == nil {
		return
	}
	alpn := *sc.TLSSettings.ALPN
	if len(alpn) != 1 || !strings.EqualFold(strings.TrimSpace(alpn[0]), "h3") {
		return
	}
	if sc.FinalMask == nil {
		sc.FinalMask = &coreConf.FinalMask{}
	}
	if sc.FinalMask.QuicParams == nil {
		sc.FinalMask.QuicParams = defaultXHTTP3QuicParamsForRAM(mem)
	}
}

func normalizeInboundSplitHTTPCompat(cfg *coreConf.SplitHTTPConfig) {
	if cfg == nil {
		return
	}
	// 1. Inbound mode="auto" lets xray-core splithttp hub accept stream-one (un-updated
	// legacy subscribers), stream-up, and packet-up (updated extra subscribers) concurrently.
	switch strings.ToLower(strings.TrimSpace(cfg.Mode)) {
	case "", "auto", "packet-up", "stream-up", "stream-one":
		cfg.Mode = "auto"
	}
	// Preserve UplinkDataKey defaults before widening UplinkDataPlacement to "auto"
	// so SplitHTTPConfig.Build() passes with mode="auto" while hub.go accepts cookie/header/body.
	switch strings.ToLower(strings.TrimSpace(cfg.UplinkDataPlacement)) {
	case "cookie":
		if cfg.UplinkDataKey == "" {
			cfg.UplinkDataKey = "x_data"
		}
		cfg.UplinkDataPlacement = "auto"
	case "header":
		if cfg.UplinkDataKey == "" {
			cfg.UplinkDataKey = "X-Data"
		}
		cfg.UplinkDataPlacement = "auto"
	}
	// hub.go natively accepts GET uplink whenever seqStr != "" as well as POST uplink;
	// clearing inbound UplinkHTTPMethod="GET" avoids Build()'s client-only packet-up check.
	if strings.EqualFold(strings.TrimSpace(cfg.UplinkHTTPMethod), "GET") {
		cfg.UplinkHTTPMethod = ""
	}
	// 2. In standard non-obfs mode, un-updated subscribers send default xPaddingBytes in [100, 1000].
	// Widen the server inbound acceptance range to the union with [100, 1000] so custom panel
	// extra.xPaddingBytes never rejects un-updated subscribers with HTTP 400.
	if !cfg.XPaddingObfsMode && (cfg.XPaddingBytes.From > 0 || cfg.XPaddingBytes.To > 0) {
		if cfg.XPaddingBytes.From <= 0 || cfg.XPaddingBytes.From > legacyXHTTPDefaultPadMin {
			cfg.XPaddingBytes.From = legacyXHTTPDefaultPadMin
		}
		if cfg.XPaddingBytes.To < legacyXHTTPDefaultPadMax {
			cfg.XPaddingBytes.To = legacyXHTTPDefaultPadMax
		}
	}
	// 3. Keep server inbound POST size limit >= 1,000,000 bytes so legacy clients never
	// hit HTTP 413 when panel extra lowers client-side scMaxEachPostBytes chunking.
	if cfg.ScMaxEachPostBytes.To > 0 && cfg.ScMaxEachPostBytes.To < legacyXHTTPDefaultMaxPostSize {
		if cfg.ScMaxEachPostBytes.From <= 0 || cfg.ScMaxEachPostBytes.From > legacyXHTTPDefaultMaxPostSize {
			cfg.ScMaxEachPostBytes.From = legacyXHTTPDefaultMaxPostSize
		}
		cfg.ScMaxEachPostBytes.To = legacyXHTTPDefaultMaxPostSize
	}
	// 4. Xmux is client-only (unused by hub.go); if panel JSON sets both maxConcurrency and
	// maxConnections, clear inbound maxConnections so listener Build() does not fail.
	if cfg.Xmux.MaxConcurrency.To > 0 && cfg.Xmux.MaxConnections.To > 0 {
		cfg.Xmux.MaxConnections = coreConf.Int32Range{}
	}
}

func unmarshalSplitHTTPSettings(raw json.RawMessage) (*coreConf.SplitHTTPConfig, error) {
	raw = normalizeOptionalJSONObject(raw)
	if len(raw) == 0 {
		cfg := &coreConf.SplitHTTPConfig{}
		normalizeInboundSplitHTTPCompat(cfg)
		applySplitHTTPPerformanceDefaults(cfg, sysmem.TotalBytes())
		return cfg, nil
	}
	var topMap map[string]json.RawMessage
	if err := json.Unmarshal(raw, &topMap); err != nil {
		return nil, fmt.Errorf("unmarshal xhttp settings error: %s", err)
	}
	if topMap == nil {
		cfg := &coreConf.SplitHTTPConfig{}
		normalizeInboundSplitHTTPCompat(cfg)
		applySplitHTTPPerformanceDefaults(cfg, sysmem.TotalBytes())
		return cfg, nil
	}

	delete(topMap, "downloadSettings")
	if extraRaw, ok := topMap["extra"]; ok {
		delete(topMap, "extra")
		trimmedExtra := bytes.TrimSpace(extraRaw)
		if len(trimmedExtra) > 0 && !bytes.Equal(trimmedExtra, []byte("null")) {
			var extraMap map[string]json.RawMessage
			if err := json.Unmarshal(trimmedExtra, &extraMap); err == nil && extraMap != nil {
				delete(extraMap, "downloadSettings")
				delete(extraMap, "extra")
				if val, hasOld := extraMap["sessionPlacement"]; hasOld {
					if _, hasNew := extraMap["sessionIDPlacement"]; !hasNew {
						extraMap["sessionIDPlacement"] = val
					}
					delete(extraMap, "sessionPlacement")
				}
				if val, hasOld := extraMap["sessionKey"]; hasOld {
					if _, hasNew := extraMap["sessionIDKey"]; !hasNew {
						extraMap["sessionIDKey"] = val
					}
					delete(extraMap, "sessionKey")
				}
				// Merge extra into topMap so top-level fields not overridden in extra stay intact
				// and Xray's `c = &extra` never clobbers the remaining 21 SplitHTTP fields.
				for k, v := range extraMap {
					topMap[k] = v
				}
			}
		}
	}
	sanitizeSplitHTTPRanges(topMap)

	mergedRaw, err := json.Marshal(topMap)
	if err != nil {
		return nil, fmt.Errorf("marshal normalized xhttp settings error: %s", err)
	}
	cfg := &coreConf.SplitHTTPConfig{}
	if err := json.Unmarshal(mergedRaw, cfg); err != nil {
		return nil, fmt.Errorf("unmarshal xhttp settings error: %s", err)
	}
	cfg.Extra = nil
	normalizeInboundSplitHTTPCompat(cfg)
	applySplitHTTPPerformanceDefaults(cfg, sysmem.TotalBytes())
	return cfg, nil
}

func applyStreamNetwork(network string, rawSettings json.RawMessage) (*coreConf.StreamConfig, error) {
	norm := strings.ToLower(strings.TrimSpace(network))
	if norm == "" {
		norm = "tcp"
	}
	rawSettings = normalizeOptionalJSONObject(rawSettings)
	if len(rawSettings) == 0 {
		t := coreConf.TransportProtocol(norm)
		sc := &coreConf.StreamConfig{Network: &t}
		if norm == "splithttp" || norm == "xhttp" {
			cfg := &coreConf.SplitHTTPConfig{}
			normalizeInboundSplitHTTPCompat(cfg)
			applySplitHTTPPerformanceDefaults(cfg, sysmem.TotalBytes())
			sc.SplitHTTPSettings = cfg
		}
		return sc, nil
	}

	if norm == "http" {
		var probe struct {
			Header json.RawMessage `json:"header"`
		}
		if err := json.Unmarshal(rawSettings, &probe); err == nil && len(bytes.TrimSpace(probe.Header)) > 0 && !bytes.Equal(bytes.TrimSpace(probe.Header), []byte("null")) {
			norm = "tcp"
		} else {
			return nil, errors.New("legacy h2/http transport was removed in xray-core; use xhttp (splithttp) or tcp http obfuscation")
		}
	}

	t := coreConf.TransportProtocol(norm)
	sc := &coreConf.StreamConfig{Network: &t}
	switch norm {
	case "tcp", "raw":
		if err := json.Unmarshal(rawSettings, &sc.TCPSettings); err != nil {
			return nil, fmt.Errorf("unmarshal tcp settings error: %s", err)
		}
	case "ws", "websocket":
		if err := json.Unmarshal(rawSettings, &sc.WSSettings); err != nil {
			return nil, fmt.Errorf("unmarshal ws settings error: %s", err)
		}
	case "grpc":
		if err := json.Unmarshal(rawSettings, &sc.GRPCSettings); err != nil {
			return nil, fmt.Errorf("unmarshal grpc settings error: %s", err)
		}
	case "kcp", "mkcp":
		if err := json.Unmarshal(rawSettings, &sc.KCPSettings); err != nil {
			return nil, fmt.Errorf("unmarshal kcp settings error: %s", err)
		}
	case "httpupgrade":
		if err := json.Unmarshal(rawSettings, &sc.HTTPUPGRADESettings); err != nil {
			return nil, fmt.Errorf("unmarshal httpupgrade settings error: %s", err)
		}
	case "splithttp", "xhttp":
		cfg, err := unmarshalSplitHTTPSettings(rawSettings)
		if err != nil {
			return nil, err
		}
		sc.SplitHTTPSettings = cfg
	default:
		return nil, fmt.Errorf("the network type %q is not valid", network)
	}
	return sc, nil
}

// BuildInbound build Inbound config for different protocol
func buildInbound(nodeInfo *panel.NodeInfo, tag string) (*core.InboundHandlerConfig, error) {
	if nodeInfo == nil || nodeInfo.Common == nil {
		return nil, errors.New("node info or common config is nil")
	}
	if nodeInfo.Common.ServerPort <= 0 || nodeInfo.Common.ServerPort > 65535 {
		return nil, fmt.Errorf("invalid server_port: %d", nodeInfo.Common.ServerPort)
	}
	in := &coreConf.InboundDetourConfig{}
	var err error
	switch nodeInfo.Type {
	case "vless":
		err = buildVLess(nodeInfo, in)
	case "vmess":
		err = buildVMess(nodeInfo, in)
	case "trojan":
		err = buildTrojan(nodeInfo, in)
	case "shadowsocks":
		err = buildShadowsocks(nodeInfo, in)
	case "hysteria2":
		err = buildHysteria2(nodeInfo, in)
	case "tuic":
		err = buildTuic(nodeInfo, in)
	case "anytls":
		err = buildAnyTLS(nodeInfo, in)
	default:
		return nil, fmt.Errorf("unsupported node type: %s", nodeInfo.Type)
	}
	if err != nil {
		return nil, err
	}
	// Set network protocol
	networkSettings := normalizeOptionalJSONObject(nodeInfo.Common.NetworkSettings)
	if len(networkSettings) > 0 {
		n := &NetworkSettingsProxyProtocol{}
		err := json.Unmarshal(networkSettings, n)
		if err != nil {
			return nil, fmt.Errorf("unmarshal network settings error: %s", err)
		}
		if n.AcceptProxyProtocol {
			if in.StreamSetting == nil {
				t := coreConf.TransportProtocol(nodeInfo.Common.Network)
				in.StreamSetting = &coreConf.StreamConfig{
					Network: &t,
					SocketSettings: &coreConf.SocketConfig{
						AcceptProxyProtocol: true,
					},
				}
			} else if in.StreamSetting.SocketSettings == nil {
				in.StreamSetting.SocketSettings = &coreConf.SocketConfig{
					AcceptProxyProtocol: true,
				}
			} else {
				in.StreamSetting.SocketSettings.AcceptProxyProtocol = true
			}
		}
	}
	// Set socket settings for trusted X-Forwarded-For headers
	if len(nodeInfo.Common.TrustedXForwardedFor) > 0 {
		if in.StreamSetting == nil {
			return nil, errors.New("stream settings must be configured to set trusted X-Forwarded-For headers")
		}
		if in.StreamSetting.SocketSettings == nil {
			in.StreamSetting.SocketSettings = &coreConf.SocketConfig{}
		}
		in.StreamSetting.SocketSettings.TrustedXForwardedFor = nodeInfo.Common.TrustedXForwardedFor
	}

	// Set server port
	in.PortList = &coreConf.PortList{
		Range: []coreConf.PortRange{
			{
				From: uint32(nodeInfo.Common.ServerPort),
				To:   uint32(nodeInfo.Common.ServerPort),
			}},
	}
	// Set Listen IP address
	ipAddress := net.ParseAddress(nodeInfo.Common.ListenIP)
	in.ListenOn = &coreConf.Address{Address: ipAddress}
	// Set SniffingConfig (RouteOnly avoids altering target IP unless DNS/FakeDNS requires it)
	sniffingConfig := &coreConf.SniffingConfig{
		Enabled:      true,
		DestOverride: coreConf.StringList{"http", "tls", "quic"},
		RouteOnly:    true,
	}
	in.SniffingConfig = sniffingConfig

	// Set TLS or Reality settings
	switch nodeInfo.Security {
	case panel.Tls:
		if nodeInfo.Common.CertInfo == nil {
			return nil, errors.New("the CertInfo is not vail")
		}
		switch strings.TrimSpace(nodeInfo.Common.CertInfo.CertMode) {
		case "none", "":
			break
		case "file", "self", "remote", "dns", "http":
			if in.StreamSetting == nil {
				in.StreamSetting = &coreConf.StreamConfig{}
			}
			in.StreamSetting.Security = "tls"
			in.StreamSetting.TLSSettings = &coreConf.TLSConfig{
				Certs: []*coreConf.TLSCertConfig{
					{
						CertFile:       nodeInfo.Common.CertInfo.CertFile,
						KeyFile:        nodeInfo.Common.CertInfo.KeyFile,
						OneTimeLoading: true,
						OcspStapling:   0,
					},
				},
				RejectUnknownSNI: nodeInfo.Common.CertInfo.RejectUnknownSni,
			}
			ts := &nodeInfo.Common.TlsSettings
			if len(ts.Alpn) > 0 {
				alpnList := coreConf.StringList(ts.Alpn)
				in.StreamSetting.TLSSettings.ALPN = &alpnList
			} else if nodeInfo.Type == "hysteria2" || nodeInfo.Type == "tuic" {
				alpnList := coreConf.StringList{"h3"}
				in.StreamSetting.TLSSettings.ALPN = &alpnList
			}
			if ts.EchKey != "" && !strings.EqualFold(strings.TrimSpace(ts.Ech), "cloudflare") {
				normalizedECH, err := normalizeECHServerKeys(ts.EchKey)
				if err != nil {
					return nil, fmt.Errorf("invalid ech_key: %w", err)
				}
				in.StreamSetting.TLSSettings.ECHServerKeys = normalizedECH
			}
		default:
			return nil, fmt.Errorf("unsupported cert_mode: %s", nodeInfo.Common.CertInfo.CertMode)
		}
	case panel.Reality:
		if in.StreamSetting == nil {
			in.StreamSetting = &coreConf.StreamConfig{}
		}
		in.StreamSetting.Security = "reality"
		v := nodeInfo.Common
		serverNames := v.TlsSettings.EffectiveServerNames()
		shortIds := v.TlsSettings.EffectiveShortIds()
		dest := strings.TrimSpace(v.TlsSettings.Dest)
		if dest == "" {
			dest = v.TlsSettings.PrimaryServerName()
		}
		if dest == "" {
			return nil, errors.New("reality dest/server_name is empty")
		}
		xver := uint64(v.TlsSettings.Xver)
		maxTimeDiff := uint64(v.TlsSettings.MaxTimeDiff)
		if maxTimeDiff == 0 {
			maxTimeDiff = defaultRealityMaxTimeDiffMs
		} else if maxTimeDiff < minRealityMaxTimeDiffMs {
			log.WithFields(log.Fields{
				"tag":           tag,
				"configured_ms": maxTimeDiff,
				"clamped_to_ms": minRealityMaxTimeDiffMs,
			}).Warn("reality max_time_diff is in milliseconds (<5000ms risks 1s Unix timestamp skew failures); clamping to 5000ms")
			maxTimeDiff = minRealityMaxTimeDiffMs
		} else if maxTimeDiff > maxRealityMaxTimeDiffMs {
			return nil, fmt.Errorf("invalid reality max_time_diff: %d ms exceeds maximum supported duration", maxTimeDiff)
		}
		d, err := json.Marshal(formatRealityDest(dest, string(v.TlsSettings.ServerPort)))
		if err != nil {
			return nil, fmt.Errorf("marshal reality dest error: %s", err)
		}
		in.StreamSetting.REALITYSettings = &coreConf.REALITYConfig{
			Dest:         d,
			Xver:         xver,
			Show:         false,
			ServerNames:  serverNames,
			PrivateKey:   strings.TrimSpace(v.TlsSettings.PrivateKey),
			MinClientVer: "0.0.0",
			MaxTimeDiff:  maxTimeDiff,
			ShortIds:     shortIds,
			Mldsa65Seed:  strings.TrimSpace(v.TlsSettings.Mldsa65Seed),
		}
	default:
		break
	}
	applySplitHTTP3QuicDefaults(in.StreamSetting, sysmem.TotalBytes())
	in.Tag = tag
	return in.Build()
}

func buildVLess(nodeInfo *panel.NodeInfo, inbound *coreConf.InboundDetourConfig) error {
	v := nodeInfo.Common
	inbound.Protocol = "vless"
	decryption := "none"
	if v.Encryption != "" && !strings.EqualFold(v.Encryption, "none") {
		switch v.Encryption {
		case "mlkem768x25519plus":
			encSettings := v.EncryptionSettings
			mode := strings.TrimSpace(encSettings.Mode)
			if mode == "" {
				mode = "native"
			}
			ticket := strings.TrimSpace(encSettings.Ticket)
			if ticket == "" {
				ticket = "600s"
			}
			privKey := strings.TrimSpace(encSettings.PrivateKey)
			if privKey == "" {
				return errors.New("vless mlkem768x25519plus missing encryption_settings.private_key")
			}
			parts := []string{
				"mlkem768x25519plus",
				mode,
				ticket,
			}
			if encSettings.ServerPadding != "" {
				parts = append(parts, encSettings.ServerPadding)
			}
			parts = append(parts, privKey)
			decryption = strings.Join(parts, ".")
		default:
			return fmt.Errorf("vless decryption method %s is not support", v.Encryption)
		}
	}
	s, err := json.Marshal(&coreConf.VLessInboundConfig{
		Decryption: decryption,
	})
	if err != nil {
		return fmt.Errorf("marshal vless config error: %s", err)
	}
	inbound.Settings = (*json.RawMessage)(&s)
	networkSettings := normalizeOptionalJSONObject(v.NetworkSettings)
	if len(networkSettings) == 0 && (v.Network == "" || v.Network == "tcp") {
		return nil
	}
	sc, err := applyStreamNetwork(v.Network, networkSettings)
	if err != nil {
		return err
	}
	inbound.StreamSetting = sc
	return nil
}

func buildVMess(nodeInfo *panel.NodeInfo, inbound *coreConf.InboundDetourConfig) error {
	v := nodeInfo.Common
	inbound.Protocol = "vmess"
	s, err := json.Marshal(&coreConf.VMessInboundConfig{})
	if err != nil {
		return fmt.Errorf("marshal vmess settings error: %s", err)
	}
	inbound.Settings = (*json.RawMessage)(&s)
	networkSettings := normalizeOptionalJSONObject(v.NetworkSettings)
	if len(networkSettings) == 0 && (v.Network == "" || v.Network == "tcp") {
		return nil
	}
	sc, err := applyStreamNetwork(v.Network, networkSettings)
	if err != nil {
		return err
	}
	inbound.StreamSetting = sc
	return nil
}

func buildTrojan(nodeInfo *panel.NodeInfo, inbound *coreConf.InboundDetourConfig) error {
	inbound.Protocol = "trojan"
	v := nodeInfo.Common
	s, err := json.Marshal(&coreConf.TrojanServerConfig{})
	if err != nil {
		return fmt.Errorf("marshal trojan settings error: %s", err)
	}
	inbound.Settings = (*json.RawMessage)(&s)
	sc, err := applyStreamNetwork(v.Network, v.NetworkSettings)
	if err != nil {
		return err
	}
	inbound.StreamSetting = sc
	return nil
}

type ShadowsocksHTTPNetworkSettings struct {
	AcceptProxyProtocol bool   `json:"acceptProxyProtocol"`
	Path                string `json:"path"`
	Host                string `json:"Host"`
	HostLower           string `json:"host"`
}

func buildShadowsocks(nodeInfo *panel.NodeInfo, inbound *coreConf.InboundDetourConfig) error {
	inbound.Protocol = "shadowsocks"
	s := nodeInfo.Common
	settings := &coreConf.ShadowsocksServerConfig{
		Cipher: s.Cipher,
	}
	keyLength := 32
	if s.Cipher == "2022-blake3-aes-128-gcm" {
		keyLength = 16
	}
	p := make([]byte, keyLength)
	_, err := rand.Read(p)
	if err != nil {
		return fmt.Errorf("generate random password error: %s", err)
	}
	randomPasswd := hex.EncodeToString(p)
	cipher := s.Cipher
	if s.ServerKey != "" {
		settings.Password = s.ServerKey
		randomPasswd = base64.StdEncoding.EncodeToString(p)
		cipher = ""
	}
	defaultSSuser := &coreConf.ShadowsocksUserConfig{
		Cipher:   cipher,
		Password: randomPasswd,
	}
	settings.Users = append(settings.Users, defaultSSuser)
	// Default: support both tcp and udp
	settings.NetworkList = &coreConf.NetworkList{"tcp", "udp"}
	// Only set StreamSetting when NetworkSettings is configured
	networkSettings := normalizeOptionalJSONObject(s.NetworkSettings)
	if len(networkSettings) != 0 {
		shttp := &ShadowsocksHTTPNetworkSettings{}
		err := json.Unmarshal(networkSettings, shttp)
		if err != nil {
			return fmt.Errorf("unmarshal shadowsocks settings error: %s", err)
		}
		ssHost := shttp.Host
		if ssHost == "" {
			ssHost = shttp.HostLower
		}
		// HTTP obfuscation requires TCP only (PROXY protocol can work with UDP)
		if shttp.Path != "" || ssHost != "" {
			// Restrict protocol-level network list to TCP only for HTTP obfuscation
			settings.NetworkList = &coreConf.NetworkList{"tcp"}
		}

		// Set StreamSetting for TCP features (PROXY protocol and/or HTTP obfuscation)
		if shttp.AcceptProxyProtocol || shttp.Path != "" || ssHost != "" {
			t := coreConf.TransportProtocol("tcp")
			inbound.StreamSetting = &coreConf.StreamConfig{Network: &t}
			inbound.StreamSetting.TCPSettings = &coreConf.TCPConfig{}
			inbound.StreamSetting.TCPSettings.AcceptProxyProtocol = shttp.AcceptProxyProtocol
			// Set HTTP header settings if path or host is configured
			if shttp.Path != "" || ssHost != "" {
				httpHeader := map[string]interface{}{
					"type":    "http",
					"request": map[string]interface{}{},
				}
				request := httpHeader["request"].(map[string]interface{})
				// Use "/" as default path if not specified
				path := shttp.Path
				if path == "" {
					path = "/"
				}
				request["path"] = []string{path}
				if ssHost != "" {
					request["headers"] = map[string]interface{}{
						"Host": []string{ssHost},
					}
				}
				headerJSON, err := json.Marshal(httpHeader)
				if err == nil {
					inbound.StreamSetting.TCPSettings.HeaderConfig = json.RawMessage(headerJSON)
				}
			}
		}
	}

	sets, err := json.Marshal(settings)
	inbound.Settings = (*json.RawMessage)(&sets)
	if err != nil {
		return fmt.Errorf("marshal shadowsocks settings error: %s", err)
	}
	return nil
}

func buildHysteria2(nodeInfo *panel.NodeInfo, inbound *coreConf.InboundDetourConfig) error {
	inbound.Protocol = "hysteria"
	s := nodeInfo.Common
	settings := &coreConf.HysteriaServerConfig{
		Version: 2,
	}

	t := coreConf.TransportProtocol("hysteria")
	up := conf.Bandwidth(strconv.Itoa(s.UpMbps) + "mbps")
	down := conf.Bandwidth(strconv.Itoa(s.DownMbps) + "mbps")
	inbound.StreamSetting = &coreConf.StreamConfig{Network: &t}
	hysteriasetting := &coreConf.HysteriaConfig{
		Version: 2,
	}
	finalmask := &coreConf.FinalMask{}
	if !s.Ignore_Client_Bandwidth && (s.UpMbps > 0 || s.DownMbps > 0) {
		finalmask.QuicParams = &coreConf.QuicParamsConfig{
			Congestion: "brutal",
			BrutalUp:   up,
			BrutalDown: down,
		}
	}
	if mem := sysmem.TotalBytes(); mem > 0 && mem <= 384<<20 {
		if finalmask.QuicParams == nil {
			finalmask.QuicParams = &coreConf.QuicParamsConfig{}
		}
		finalmask.QuicParams.InitStreamReceiveWindow = 512 * 1024
		finalmask.QuicParams.MaxStreamReceiveWindow = 2 * 1024 * 1024
		finalmask.QuicParams.InitConnectionReceiveWindow = 1536 * 1024
		finalmask.QuicParams.MaxConnectionReceiveWindow = 6 * 1024 * 1024
	}
	if s.Obfs != "" && s.ObfsPassword != "" {
		obfsPayload, err := json.Marshal(struct {
			Password string `json:"password"`
		}{
			Password: s.ObfsPassword,
		})
		if err != nil {
			return fmt.Errorf("marshal hysteria2 obfs password error: %s", err)
		}
		rawobfsJSON := json.RawMessage(obfsPayload)
		finalmask.Udp = []conf.Mask{
			{
				Type:     s.Obfs,
				Settings: &rawobfsJSON,
			},
		}
	}
	inbound.StreamSetting.FinalMask = finalmask
	sets, err := json.Marshal(settings)
	inbound.Settings = (*json.RawMessage)(&sets)
	inbound.StreamSetting.HysteriaSettings = hysteriasetting
	if err != nil {
		return fmt.Errorf("marshal hysteria2 settings error: %s", err)
	}
	return nil
}

func buildTuic(nodeInfo *panel.NodeInfo, inbound *coreConf.InboundDetourConfig) error {
	inbound.Protocol = "tuic"
	s := nodeInfo.Common
	settings := &coreConf.TuicServerConfig{
		CongestionControl: s.CongestionControl,
		ZeroRttHandshake:  s.ZeroRTTHandshake,
	}
	t := coreConf.TransportProtocol("tuic")
	inbound.StreamSetting = &coreConf.StreamConfig{Network: &t}
	sets, err := json.Marshal(settings)
	inbound.Settings = (*json.RawMessage)(&sets)
	if err != nil {
		return fmt.Errorf("marshal tuic settings error: %s", err)
	}
	return nil
}

func buildAnyTLS(nodeInfo *panel.NodeInfo, inbound *coreConf.InboundDetourConfig) error {
	inbound.Protocol = "anytls"
	v := nodeInfo.Common
	settings := &coreConf.AnyTLSServerConfig{
		PaddingScheme: v.PaddingScheme,
	}
	sc, err := applyStreamNetwork(v.Network, v.NetworkSettings)
	if err != nil {
		return err
	}
	inbound.StreamSetting = sc
	sets, err := json.Marshal(settings)
	inbound.Settings = (*json.RawMessage)(&sets)
	if err != nil {
		return fmt.Errorf("marshal anytls settings error: %s", err)
	}
	return nil
}
