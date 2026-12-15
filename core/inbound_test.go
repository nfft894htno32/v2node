package core

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	panel "github.com/wyx2685/v2node/api/v2board"
	"github.com/wyx2685/v2node/conf"
	_ "github.com/wyx2685/v2node/core/distro/all"
	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/transport/internet"
	xrayReality "github.com/xtls/xray-core/transport/internet/reality"
	"github.com/xtls/xray-core/transport/internet/splithttp"
	xtls "github.com/xtls/xray-core/transport/internet/tls"
)

// makeTestSingboxECHKeys constructs the exact MarshalECHKeys payload emitted by v2board Helper::generateEchKeyPair.
func makeTestSingboxECHKeys(outerSNI string) string {
	var pubKey [32]byte
	var privKey [32]byte
	_, _ = rand.Read(pubKey[:])
	_, _ = rand.Read(privKey[:])
	configID := byte(77)

	var body []byte
	body = append(body, configID)
	body = binary.BigEndian.AppendUint16(body, 0x0020)
	body = binary.BigEndian.AppendUint16(body, 32)
	body = append(body, pubKey[:]...)
	body = binary.BigEndian.AppendUint16(body, 6)
	body = binary.BigEndian.AppendUint16(body, 0x0001)
	body = binary.BigEndian.AppendUint16(body, 0x0001)
	body = binary.BigEndian.AppendUint16(body, 0x0020) // doesn't affect framing
	body = append(body, 0)                             // max_name_length
	body = append(body, byte(len(outerSNI)))
	body = append(body, outerSNI...)
	body = binary.BigEndian.AppendUint16(body, 0)

	var echConfig []byte
	echConfig = binary.BigEndian.AppendUint16(echConfig, 0xfe0d)
	echConfig = binary.BigEndian.AppendUint16(echConfig, uint16(len(body)))
	echConfig = append(echConfig, body...)

	var echKeys []byte
	echKeys = binary.BigEndian.AppendUint16(echKeys, uint16(len(echConfig)))
	echKeys = append(echKeys, echConfig...)
	echKeys = binary.BigEndian.AppendUint16(echKeys, 1)
	echKeys = append(echKeys, configID)
	echKeys = binary.BigEndian.AppendUint16(echKeys, 32)
	echKeys = append(echKeys, privKey[:]...)

	return base64.StdEncoding.EncodeToString(echKeys)
}

func TestNormalizeECHServerKeysCompatibility(t *testing.T) {
	singboxB64 := makeTestSingboxECHKeys("cloudflare-ech.com")
	normalized, err := normalizeECHServerKeys(singboxB64)
	if err != nil {
		t.Fatalf("normalizeECHServerKeys failed: %v", err)
	}
	rawXrayBytes, err := base64.StdEncoding.DecodeString(normalized)
	if err != nil {
		t.Fatalf("decode normalized base64 failed: %v", err)
	}
	keys, err := xtls.ConvertToGoECHKeys(rawXrayBytes)
	if err != nil || len(keys) != 1 {
		t.Fatalf("Xray ConvertToGoECHKeys rejected converted payload: len=%d err=%v", len(keys), err)
	}
	// Passing already-normalized Xray format must stay idempotent
	normalized2, err := normalizeECHServerKeys(normalized)
	if err != nil || normalized2 != normalized {
		t.Fatalf("idempotency failed: got=%q want=%q err=%v", normalized2, normalized, err)
	}
}

func TestBuildInboundProtocolsAndAntiCensorship(t *testing.T) {
	echB64 := makeTestSingboxECHKeys("front.example.com")
	var realityPrivRaw [32]byte
	_, _ = rand.Read(realityPrivRaw[:])
	realityPrivRaw[0] &= 248
	realityPrivRaw[31] &= 127
	realityPrivRaw[31] |= 64
	realityPrivKey := base64.RawURLEncoding.EncodeToString(realityPrivRaw[:])

	t.Run("VLESS_PQ_Reality", func(t *testing.T) {
		node := &panel.NodeInfo{
			Id:       1,
			Type:     "vless",
			Security: panel.Reality,
			Tag:      "vless-reality",
			Common: &panel.CommonNode{
				Protocol:   "vless",
				ListenIP:   "0.0.0.0",
				ServerPort: 443,
				Network:    "tcp",
				Flow:       "xtls-rprx-vision",
				Encryption: "mlkem768x25519plus",
				EncryptionSettings: panel.EncSettings{
					Mode:          "native",
					Ticket:        "600s",
					ServerPadding: "100-200-1000",
					PrivateKey:    realityPrivKey,
				},
				TlsSettings: panel.TlsSettings{
					Dest:        "2606:4700::1",
					ServerPort:  "443",
					ServerNames: []string{"www.microsoft.com"},
					ShortIds:    []string{"01234567"},
					PrivateKey:  realityPrivKey,
					Xver:        0,
				},
			},
		}
		cfg, err := buildInbound(node, node.Tag)
		if err != nil {
			t.Fatalf("buildInbound VLESS PQ Reality failed: %v", err)
		}
		if cfg.ReceiverSettings == nil || cfg.ProxySettings == nil {
			t.Fatalf("expected built receiver and proxy settings")
		}
	})

	t.Run("VLESS_XHTTP_Extra_And_NullExtra", func(t *testing.T) {
		for _, ns := range []string{
			`{"path":"/x","host":"cdn.example.com","mode":"packet-up","extra":{"xPaddingObfsMode":true,"xPaddingBytes":"100-500","noGRPCHeader":true,"sessionPlacement":"header","sessionKey":"X-Session","xmux":{"maxConcurrency":"16-32"}}}`,
			`{"path":"/x2","mode":"auto","extra":null}`,
		} {
			node := &panel.NodeInfo{
				Id:       2,
				Type:     "vless",
				Security: panel.None,
				Tag:      "vless-xhttp",
				Common: &panel.CommonNode{
					Protocol:        "vless",
					ListenIP:        "0.0.0.0",
					ServerPort:      8443,
					Network:         "xhttp",
					NetworkSettings: json.RawMessage(ns),
				},
			}
			if _, err := buildInbound(node, node.Tag); err != nil {
				t.Fatalf("buildInbound VLESS XHTTP (%s) failed: %v", ns, err)
			}
		}
	})

	t.Run("Trojan_Reality_XHTTP_And_HTTPUpgrade", func(t *testing.T) {
		for _, tc := range []struct {
			sec int
			net string
			ns  string
		}{
			{panel.Reality, "xhttp", `{"path":"/tr","mode":"stream-one"}`},
			{panel.None, "httpupgrade", `{"path":"/hu","host":"hu.example.com"}`},
		} {
			node := &panel.NodeInfo{
				Id:       3,
				Type:     "trojan",
				Security: tc.sec,
				Tag:      "trojan-" + tc.net,
				Common: &panel.CommonNode{
					Protocol:        "trojan",
					ListenIP:        "0.0.0.0",
					ServerPort:      8444,
					Network:         tc.net,
					NetworkSettings: json.RawMessage(tc.ns),
					TlsSettings: panel.TlsSettings{
						Dest:        "example.com",
						ServerPort:  "443",
						ServerNames: []string{"example.com"},
						ShortIds:    []string{"abcd"},
						PrivateKey:  realityPrivKey,
					},
				},
			}
			if _, err := buildInbound(node, node.Tag); err != nil {
				t.Fatalf("buildInbound Trojan %s failed: %v", tc.net, err)
			}
		}
	})

	t.Run("AnyTLS_CustomECH_CustomALPN", func(t *testing.T) {
		certPEM, keyPEM := mustTempCertPair(t)
		node := &panel.NodeInfo{
			Id:       4,
			Type:     "anytls",
			Security: panel.Tls,
			Tag:      "anytls-ech",
			Common: &panel.CommonNode{
				Protocol:      "anytls",
				ListenIP:      "0.0.0.0",
				ServerPort:    8445,
				Network:       "tcp",
				PaddingScheme: []string{"stop=8", "0=30-30"},
				TlsSettings: panel.TlsSettings{
					CertMode:   "file",
					ServerName: "ech.example.com",
					Alpn:       []string{"h2", "http/1.1"},
					Ech:        "custom",
					EchKey:     echB64,
				},
				CertInfo: &panel.CertInfo{
					CertMode: "file",
					CertFile: certPEM,
					KeyFile:  keyPEM,
				},
			},
		}
		if _, err := buildInbound(node, node.Tag); err != nil {
			t.Fatalf("buildInbound AnyTLS ECH failed: %v", err)
		}
	})

	t.Run("Hysteria2_Salamander_QuoteEscaping", func(t *testing.T) {
		certPEM, keyPEM := mustTempCertPair(t)
		node := &panel.NodeInfo{
			Id:       5,
			Type:     "hysteria2",
			Security: panel.Tls,
			Tag:      "hy2",
			Common: &panel.CommonNode{
				Protocol:     "hysteria2",
				ListenIP:     "0.0.0.0",
				ServerPort:   8446,
				UpMbps:       100,
				DownMbps:     200,
				Obfs:         "salamander",
				ObfsPassword: `p@ss"with\quotes`,
				CertInfo: &panel.CertInfo{
					CertMode: "file",
					CertFile: certPEM,
					KeyFile:  keyPEM,
				},
			},
		}
		if _, err := buildInbound(node, node.Tag); err != nil {
			t.Fatalf("buildInbound Hysteria2 failed: %v", err)
		}
	})

	t.Run("TUIC_And_SS2022", func(t *testing.T) {
		certPEM, keyPEM := mustTempCertPair(t)
		tuicNode := &panel.NodeInfo{
			Id:       6,
			Type:     "tuic",
			Security: panel.Tls,
			Tag:      "tuic-node",
			Common: &panel.CommonNode{
				Protocol:          "tuic",
				ListenIP:          "0.0.0.0",
				ServerPort:        8447,
				CongestionControl: "bbr",
				ZeroRTTHandshake:  true,
				CertInfo: &panel.CertInfo{
					CertMode: "file",
					CertFile: certPEM,
					KeyFile:  keyPEM,
				},
			},
		}
		if _, err := buildInbound(tuicNode, tuicNode.Tag); err != nil {
			t.Fatalf("buildInbound TUIC failed: %v", err)
		}

		ssNode := &panel.NodeInfo{
			Id:       7,
			Type:     "shadowsocks",
			Security: panel.None,
			Tag:      "ss2022-node",
			Common: &panel.CommonNode{
				Protocol:   "shadowsocks",
				ListenIP:   "0.0.0.0",
				ServerPort: 8448,
				Cipher:     "2022-blake3-aes-128-gcm",
				ServerKey:  base64.StdEncoding.EncodeToString(make([]byte, 16)),
			},
		}
		if _, err := buildInbound(ssNode, ssNode.Tag); err != nil {
			t.Fatalf("buildInbound SS2022 failed: %v", err)
		}
	})
}

func TestStage2BInboundAndCustomConfigEdgeCases(t *testing.T) {
	t.Run("VLESS_EncryptionNone", func(t *testing.T) {
		node := &panel.NodeInfo{
			Id:       11,
			Type:     "vless",
			Security: panel.None,
			Tag:      "vless-none-enc",
			Common: &panel.CommonNode{
				Protocol:   "vless",
				ListenIP:   "0.0.0.0",
				ServerPort: 8451,
				Network:    "tcp",
				Encryption: "none",
			},
		}
		if _, err := buildInbound(node, node.Tag); err != nil {
			t.Fatalf("buildInbound VLESS encryption=none failed: %v", err)
		}
	})

	t.Run("SplitHTTP_ExtraMergeAndSanitize", func(t *testing.T) {
		raw := json.RawMessage(`{
			"path": "/xp",
			"host": "x.example.com",
			"mode": "packet-up",
			"downloadSettings": {"address": "1.2.3.4", "port": 443},
			"extra": {
				"xPaddingObfsMode": true,
				"xPaddingBytes": "0-0",
				"sessionPlacement": "header",
				"sessionKey": "X-Session",
				"xmux": {
					"cMaxReuseTimes": "-1",
					"maxConcurrency": "16-32"
				}
			}
		}`)
		cfg, err := unmarshalSplitHTTPSettings(raw)
		if err != nil {
			t.Fatalf("unmarshalSplitHTTPSettings failed: %v", err)
		}
		if cfg.Extra != nil || cfg.DownloadSettings != nil {
			t.Fatalf("expected Extra and DownloadSettings cleared after merge, got Extra=%v DownloadSettings=%v", cfg.Extra, cfg.DownloadSettings)
		}
		if cfg.Path != "/xp" || !cfg.XPaddingObfsMode {
			t.Fatalf("expected top-level path=/xp and xPaddingObfsMode=true preserved, got path=%q obfs=%v", cfg.Path, cfg.XPaddingObfsMode)
		}
		data, err := json.Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		s := string(data)
		if strings.Contains(s, "0-0") || strings.Contains(s, `"-1"`) || !strings.Contains(s, `"downloadSettings":null`) || !strings.Contains(s, `"sessionIDPlacement":"header"`) || !strings.Contains(s, `"sessionIDKey":"X-Session"`) {
			t.Fatalf("sanitization/merge failed in serialized SplitHTTP config: %s", s)
		}
		if _, err := cfg.Build(); err != nil {
			t.Fatalf("SplitHTTP cfg.Build() failed: %v", err)
		}
	})

	t.Run("SplitHTTP_LegacySubscriberBackwardCompatNormalization", func(t *testing.T) {
		raw := json.RawMessage(`{
			"path": "/093km0edju8g",
			"mode": "packet-up",
			"extra": {
				"xPaddingBytes": "220-480",
				"scMaxEachPostBytes": "131072-262144",
				"uplinkDataPlacement": "cookie",
				"uplinkHTTPMethod": "GET",
				"noGRPCHeader": true,
				"xmux": {
					"maxConcurrency": "8-16",
					"maxConnections": "2-4",
					"cMaxReuseTimes": "32-64"
				}
			}
		}`)
		cfg, err := unmarshalSplitHTTPSettings(raw)
		if err != nil {
			t.Fatalf("unmarshalSplitHTTPSettings failed: %v", err)
		}
		if cfg.Mode != "auto" {
			t.Fatalf("expected inbound Mode normalized to auto so legacy stream-one and new packet-up coexist, got %q", cfg.Mode)
		}
		if cfg.UplinkDataPlacement != "auto" || cfg.UplinkDataKey != "x_data" {
			t.Fatalf("expected inbound UplinkDataPlacement=auto with UplinkDataKey=x_data preserved, got placement=%q key=%q", cfg.UplinkDataPlacement, cfg.UplinkDataKey)
		}
		if cfg.XPaddingBytes.From != 100 || cfg.XPaddingBytes.To != 1000 {
			t.Fatalf("expected non-obfs inbound XPaddingBytes widened to [100,1000] union, got [%d,%d]", cfg.XPaddingBytes.From, cfg.XPaddingBytes.To)
		}
		if cfg.ScMaxEachPostBytes.To < 1000000 {
			t.Fatalf("expected inbound ScMaxEachPostBytes.To >= 1000000 for legacy compat, got %d", cfg.ScMaxEachPostBytes.To)
		}
		if cfg.Xmux.MaxConnections.To != 0 || cfg.Xmux.MaxConcurrency.To != 16 {
			t.Fatalf("expected inbound Xmux conflict resolved in favor of MaxConcurrency, got conn=%+v conc=%+v", cfg.Xmux.MaxConnections, cfg.Xmux.MaxConcurrency)
		}
		if _, err := cfg.Build(); err != nil {
			t.Fatalf("normalized SplitHTTP cfg.Build() failed: %v", err)
		}
	})

	t.Run("Hysteria2_PartialZeroBandwidthUsesBrutal", func(t *testing.T) {
		certPEM, keyPEM := mustTempCertPair(t)
		node := &panel.NodeInfo{
			Id:       12,
			Type:     "hysteria2",
			Security: panel.Tls,
			Tag:      "hy2-brutal-asym",
			Common: &panel.CommonNode{
				Protocol:   "hysteria2",
				ListenIP:   "0.0.0.0",
				ServerPort: 8452,
				UpMbps:     0,
				DownMbps:   100,
				CertInfo: &panel.CertInfo{
					CertMode: "file",
					CertFile: certPEM,
					KeyFile:  keyPEM,
				},
			},
		}
		if _, err := buildInbound(node, node.Tag); err != nil {
			t.Fatalf("buildInbound Hysteria2 UpMbps=0 DownMbps=100 failed: %v", err)
		}
	})

	t.Run("CustomConfig_RoutesOrderAndGlobalDNSAndSSRFGuard", func(t *testing.T) {
		dnsTarget := "1.1.1.1"
		blockRoute := panel.Route{Id: 1, Action: "block", Match: []string{"ads.example.com"}}
		outVal := `{"protocol":"freedom","tag":"custom_proxy"}`
		defRoute := panel.Route{Id: 2, Action: "default_out", ActionValue: &outVal}

		if routesSignature([]panel.Route{blockRoute, defRoute}) == routesSignature([]panel.Route{defRoute, blockRoute}) {
			t.Fatalf("expected routesSignature to depend on rule order")
		}

		infos := []*panel.NodeInfo{
			{
				Id:  1,
				Tag: "node-a",
				Common: &panel.CommonNode{
					Routes: []panel.Route{
						{Id: 10, Action: "dns", ActionValue: &dnsTarget},
						blockRoute,
						defRoute,
					},
				},
			},
			{
				Id:  2,
				Tag: "node-b",
				Common: &panel.CommonNode{
					Routes: []panel.Route{defRoute, blockRoute},
				},
			},
		}
		dnsCfg, outbounds, routerCfg, err := GetCustomConfig(infos)
		if err != nil {
			t.Fatalf("GetCustomConfig failed: %v", err)
		}
		if len(dnsCfg.NameServer) != 1 {
			t.Fatalf("expected only global panel DNS (localhost omitted), got %d servers", len(dnsCfg.NameServer))
		}
		if len(outbounds) < 4 {
			t.Fatalf("expected Default/block/dns_out + custom outbound, got %d", len(outbounds))
		}
		if len(routerCfg.Rule) != 5 { // 2 rules for node-a + 2 rules for node-b + trailing udp:53 dns_out rule
			t.Fatalf("expected 5 router rules across separated order groups, got %d", len(routerCfg.Rule))
		}
		if routerCfg.Rule[len(routerCfg.Rule)-1].GetTag() != "dns_out" {
			t.Fatalf("expected fallback UDP:53 -> dns_out to be placed after panel routes, got %q", routerCfg.Rule[len(routerCfg.Rule)-1].GetTag())
		}
		if _, err := buildDefaultOutbound(false); err != nil {
			t.Fatalf("buildDefaultOutbound failed: %v", err)
		}
	})
}

func TestXHTTPFlowControlAndBufferDefaults(t *testing.T) {
	t.Run("H2Params_AutoInjected_And_ValidForNetHTTP", func(t *testing.T) {
		cfg, err := unmarshalSplitHTTPSettings(json.RawMessage(`{"path":"/fast","mode":"auto"}`))
		if err != nil {
			t.Fatalf("unmarshalSplitHTTPSettings failed: %v", err)
		}
		if cfg.ScMaxBufferedPosts < 32 {
			t.Fatalf("expected ScMaxBufferedPosts >= 32, got %d", cfg.ScMaxBufferedPosts)
		}
		if len(cfg.H2Params) == 0 {
			t.Fatalf("expected non-empty H2Params")
		}
		var h2Cfg http.HTTP2Config
		if err := json.Unmarshal(cfg.H2Params, &h2Cfg); err != nil {
			t.Fatalf("net/http.HTTP2Config rejected H2Params (%s): %v", string(cfg.H2Params), err)
		}
		if h2Cfg.MaxReceiveBufferPerStream < 4<<20 || h2Cfg.MaxReceiveBufferPerConnection < 16<<20 {
			t.Fatalf("unexpected H2 receive windows: stream=%d conn=%d", h2Cfg.MaxReceiveBufferPerStream, h2Cfg.MaxReceiveBufferPerConnection)
		}
	})

	t.Run("H2Params_EmptyNetworkSettings_StillAppliesDefaults", func(t *testing.T) {
		sc, err := applyStreamNetwork("xhttp", nil)
		if err != nil {
			t.Fatalf("applyStreamNetwork(xhttp, nil) failed: %v", err)
		}
		if sc.SplitHTTPSettings == nil || len(sc.SplitHTTPSettings.H2Params) == 0 {
			t.Fatalf("expected SplitHTTPSettings with H2Params when rawSettings is empty")
		}
		built, err := sc.SplitHTTPSettings.Build()
		if err != nil {
			t.Fatalf("SplitHTTPSettings.Build failed: %v", err)
		}
		shCfg := built.(*splithttp.Config)
		var h2Cfg http.HTTP2Config
		if err := json.Unmarshal(shCfg.H2Params, &h2Cfg); err != nil {
			t.Fatalf("unmarshal built H2Params failed: %v", err)
		}
		if h2Cfg.MaxReceiveBufferPerStream < 4<<20 {
			t.Fatalf("expected stream window >= 4 MiB, got %d", h2Cfg.MaxReceiveBufferPerStream)
		}
	})

	t.Run("H2Params_PreservesUserOverrides_And_ScalesConnWindow", func(t *testing.T) {
		raw := json.RawMessage(`{
			"path": "/custom",
			"scMaxBufferedPosts": 256,
			"extra": {
				"h2Params": {
					"MaxConcurrentStreams": 300,
					"maxReceiveBufferPerStream": 100663296,
					"maxReceiveBufferPerConnection": 0
				}
			}
		}`)
		cfg, err := unmarshalSplitHTTPSettings(raw)
		if err != nil {
			t.Fatalf("unmarshalSplitHTTPSettings failed: %v", err)
		}
		if cfg.ScMaxBufferedPosts != 256 {
			t.Fatalf("expected explicit scMaxBufferedPosts=256 preserved, got %d", cfg.ScMaxBufferedPosts)
		}
		var h2Cfg http.HTTP2Config
		if err := json.Unmarshal(cfg.H2Params, &h2Cfg); err != nil {
			t.Fatalf("unmarshal merged H2Params (%s) failed: %v", string(cfg.H2Params), err)
		}
		if h2Cfg.MaxConcurrentStreams != 300 {
			t.Fatalf("expected MaxConcurrentStreams=300 preserved, got %d", h2Cfg.MaxConcurrentStreams)
		}
		if h2Cfg.MaxReceiveBufferPerStream != 100663296 {
			t.Fatalf("expected user stream window 96 MiB preserved, got %d", h2Cfg.MaxReceiveBufferPerStream)
		}
		if h2Cfg.MaxReceiveBufferPerConnection < h2Cfg.MaxReceiveBufferPerStream {
			t.Fatalf("expected conn window >= stream window, got conn=%d stream=%d", h2Cfg.MaxReceiveBufferPerConnection, h2Cfg.MaxReceiveBufferPerStream)
		}
	})

	t.Run("XHTTP3_ALPN_H3_ConfiguresQuicReceiveWindows", func(t *testing.T) {
		certPEM, keyPEM := mustTempCertPair(t)
		h3Node := &panel.NodeInfo{
			Id:       21,
			Type:     "vless",
			Security: panel.Tls,
			Tag:      "vless-xhttp-h3",
			Common: &panel.CommonNode{
				Protocol:        "vless",
				ListenIP:        "0.0.0.0",
				ServerPort:      8461,
				Network:         "xhttp",
				NetworkSettings: json.RawMessage(`{"path":"/h3"}`),
				TlsSettings: panel.TlsSettings{
					CertMode: "file",
					Alpn:     []string{"h3"},
				},
				CertInfo: &panel.CertInfo{
					CertMode: "file",
					CertFile: certPEM,
					KeyFile:  keyPEM,
				},
			},
		}
		built, err := buildInbound(h3Node, h3Node.Tag)
		if err != nil {
			t.Fatalf("buildInbound XHTTP/3 failed: %v", err)
		}
		rcInst, err := built.ReceiverSettings.GetInstance()
		if err != nil {
			t.Fatalf("ReceiverSettings.GetInstance failed: %v", err)
		}
		rc := rcInst.(*proxyman.ReceiverConfig)
		if rc.StreamSettings == nil || rc.StreamSettings.QuicParams == nil {
			t.Fatalf("expected StreamSettings.QuicParams populated for XHTTP/3 (ALPN=[h3])")
		}
		qp := rc.StreamSettings.QuicParams
		if qp.MaxStreamReceiveWindow < 4<<20 || qp.MaxConnReceiveWindow < 12<<20 {
			t.Fatalf("unexpected XHTTP/3 QuicParams windows: stream=%d conn=%d", qp.MaxStreamReceiveWindow, qp.MaxConnReceiveWindow)
		}

		// Ensure H2 XHTTP+TLS does NOT populate QuicParams
		h2Node := *h3Node
		h2Common := *h3Node.Common
		h2Common.TlsSettings.Alpn = []string{"h2", "http/1.1"}
		h2Node.Common = &h2Common
		builtH2, err := buildInbound(&h2Node, "vless-xhttp-h2")
		if err != nil {
			t.Fatalf("buildInbound XHTTP/2 failed: %v", err)
		}
		rcH2Inst, _ := builtH2.ReceiverSettings.GetInstance()
		rcH2 := rcH2Inst.(*proxyman.ReceiverConfig)
		if rcH2.StreamSettings != nil && rcH2.StreamSettings.QuicParams != nil {
			t.Fatalf("expected nil QuicParams when ALPN is not solely [h3], got %+v", (*internet.QuicParams)(rcH2.StreamSettings.QuicParams))
		}
	})

	t.Run("RAMTierHelpers_And_EffectiveBufferSize", func(t *testing.T) {
		if s, c, p := defaultSplitHTTPFlowDefaultsForRAM(256 << 20); s != 4<<20 || c != 16<<20 || p != 32 {
			t.Fatalf("unexpected <=384MiB H2 defaults: %d %d %d", s, c, p)
		}
		if s, c, p := defaultSplitHTTPFlowDefaultsForRAM(512 << 20); s != 8<<20 || c != 32<<20 || p != 64 {
			t.Fatalf("unexpected <=768MiB H2 defaults: %d %d %d", s, c, p)
		}
		if s, c, p := defaultSplitHTTPFlowDefaultsForRAM(2 << 30); s != 16<<20 || c != 64<<20 || p != 128 {
			t.Fatalf("unexpected >768MiB H2 defaults: %d %d %d", s, c, p)
		}
		if defaultBufferSizeKiBForRAM(256<<20) != 32 || defaultBufferSizeKiBForRAM(512<<20) != 128 || defaultBufferSizeKiBForRAM(2<<30) != 512 {
			t.Fatalf("unexpected defaultBufferSizeKiBForRAM tiers")
		}
		zero := int32(0)
		custom := int32(256)
		if effectiveBufferSizeKiB(&conf.Conf{BufferSize: &zero}) != -1 {
			t.Fatalf("expected BufferSize=0 -> -1 (unlimited)")
		}
		if effectiveBufferSizeKiB(&conf.Conf{BufferSize: &custom}) != 256 {
			t.Fatalf("expected explicit BufferSize=256 preserved")
		}
	})
}

func makeTestRealityPrivateKey(t *testing.T) string {
	t.Helper()
	var privRaw [32]byte
	if _, err := rand.Read(privRaw[:]); err != nil {
		t.Fatalf("rand.Read failed: %v", err)
	}
	privRaw[0] &= 248
	privRaw[31] &= 127
	privRaw[31] |= 64
	return base64.RawURLEncoding.EncodeToString(privRaw[:])
}

func extractBuiltRealityConfig(t *testing.T, built *core.InboundHandlerConfig) *xrayReality.Config {
	t.Helper()
	if built == nil || built.ReceiverSettings == nil {
		t.Fatalf("expected non-nil built ReceiverSettings")
	}
	rcInst, err := built.ReceiverSettings.GetInstance()
	if err != nil {
		t.Fatalf("ReceiverSettings.GetInstance failed: %v", err)
	}
	rc := rcInst.(*proxyman.ReceiverConfig)
	if rc.StreamSettings == nil || len(rc.StreamSettings.SecuritySettings) == 0 {
		t.Fatalf("expected StreamSettings.SecuritySettings populated")
	}
	secInst, err := rc.StreamSettings.SecuritySettings[0].GetInstance()
	if err != nil {
		t.Fatalf("SecuritySettings[0].GetInstance failed: %v", err)
	}
	cfg, ok := secInst.(*xrayReality.Config)
	if !ok {
		t.Fatalf("expected *xrayReality.Config, got %T", secInst)
	}
	return cfg
}

func TestBuildInboundRealityMaxTimeDiffAndHardening(t *testing.T) {
	privKey := makeTestRealityPrivateKey(t)

	cases := []struct {
		name         string
		extraJSON    string
		wantProtoMs  uint64
		wantDuration time.Duration
	}{
		{
			name:         "Omitted_UsesDefault180s",
			extraJSON:    ``,
			wantProtoMs:  defaultRealityMaxTimeDiffMs,
			wantDuration: 180 * time.Second,
		},
		{
			name:         "ZeroNumeric_UsesDefault180s",
			extraJSON:    `,"max_time_diff":0`,
			wantProtoMs:  defaultRealityMaxTimeDiffMs,
			wantDuration: 180 * time.Second,
		},
		{
			name:         "ZeroString_UsesDefault180s",
			extraJSON:    `,"max_time_diff":"0"`,
			wantProtoMs:  defaultRealityMaxTimeDiffMs,
			wantDuration: 180 * time.Second,
		},
		{
			name:         "EmptyString_UsesDefault180s",
			extraJSON:    `,"max_time_diff":""`,
			wantProtoMs:  defaultRealityMaxTimeDiffMs,
			wantDuration: 180 * time.Second,
		},
		{
			name:         "Null_UsesDefault180s",
			extraJSON:    `,"max_time_diff":null`,
			wantProtoMs:  defaultRealityMaxTimeDiffMs,
			wantDuration: 180 * time.Second,
		},
		{
			name:         "ExplicitNumeric_Preserved",
			extraJSON:    `,"max_time_diff":30000`,
			wantProtoMs:  30000,
			wantDuration: 30 * time.Second,
		},
		{
			name:         "ExplicitString_Preserved",
			extraJSON:    `,"max_time_diff":"120000"`,
			wantProtoMs:  120000,
			wantDuration: 120 * time.Second,
		},
		{
			name:         "ExplicitWhitespaceString_Preserved",
			extraJSON:    `,"max_time_diff":" 45000 "`,
			wantProtoMs:  45000,
			wantDuration: 45 * time.Second,
		},
		{
			name:         "Sub5000NumericSecondsConfusion_ClampedTo5s",
			extraJSON:    `,"max_time_diff":60`,
			wantProtoMs:  minRealityMaxTimeDiffMs,
			wantDuration: 5 * time.Second,
		},
		{
			name:         "Sub5000String_ClampedTo5s",
			extraJSON:    `,"max_time_diff":"1000"`,
			wantProtoMs:  minRealityMaxTimeDiffMs,
			wantDuration: 5 * time.Second,
		},
		{
			name:         "Exact5000_Preserved",
			extraJSON:    `,"max_time_diff":5000`,
			wantProtoMs:  5000,
			wantDuration: 5 * time.Second,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw := `{
				"protocol":"vless",
				"listen_ip":"0.0.0.0",
				"server_port":443,
				"tls":2,
				"network":"tcp",
				"tls_settings":{
					"dest":"www.example.com",
					"server_port":"443",
					"server_names":["www.example.com"],
					"short_ids":["01234567"],
					"private_key":"` + privKey + `"
					` + tc.extraJSON + `
				}
			}`
			var cm panel.CommonNode
			if err := json.Unmarshal([]byte(raw), &cm); err != nil {
				t.Fatalf("json.Unmarshal CommonNode failed: %v", err)
			}
			node := &panel.NodeInfo{
				Id:       101,
				Type:     "vless",
				Security: panel.Reality,
				Tag:      "reality-" + tc.name,
				Common:   &cm,
			}
			built, err := buildInbound(node, node.Tag)
			if err != nil {
				t.Fatalf("buildInbound failed: %v", err)
			}
			rcfg := extractBuiltRealityConfig(t, built)
			if rcfg.MaxTimeDiff != tc.wantProtoMs {
				t.Fatalf("protobuf MaxTimeDiff = %d ms, want %d ms", rcfg.MaxTimeDiff, tc.wantProtoMs)
			}
			runtimeCfg := rcfg.GetREALITYConfig()
			if runtimeCfg.MaxTimeDiff != tc.wantDuration {
				t.Fatalf("runtime reality.Config.MaxTimeDiff = %v, want %v", runtimeCfg.MaxTimeDiff, tc.wantDuration)
			}
			if rcfg.Show || runtimeCfg.Show {
				t.Fatalf("expected Show=false on REALITY config")
			}
		})
	}

	t.Run("OverflowMaxTimeDiff_Rejected", func(t *testing.T) {
		node := &panel.NodeInfo{
			Id:       102,
			Type:     "vless",
			Security: panel.Reality,
			Tag:      "reality-overflow",
			Common: &panel.CommonNode{
				Protocol:   "vless",
				ListenIP:   "0.0.0.0",
				ServerPort: 443,
				Network:    "tcp",
				TlsSettings: panel.TlsSettings{
					Dest:        "www.example.com",
					ServerPort:  "443",
					ServerNames: []string{"www.example.com"},
					ShortIds:    []string{"01234567"},
					PrivateKey:  privKey,
					MaxTimeDiff: panel.FlexUint64(maxRealityMaxTimeDiffMs + 1),
				},
			},
		}
		if _, err := buildInbound(node, node.Tag); err == nil {
			t.Fatalf("expected overflow max_time_diff to be rejected")
		}
	})

	t.Run("ServerNamesAndShortIdsEdgeCases", func(t *testing.T) {
		// Blank entries in ServerNames must be filtered so empty SNI is never authorized;
		// whitespace-only Dest falls back to PrimaryServerName; empty ShortId stays backward compatible.
		node := &panel.NodeInfo{
			Id:       103,
			Type:     "vless",
			Security: panel.Reality,
			Tag:      "reality-edge-valid",
			Common: &panel.CommonNode{
				Protocol:   "vless",
				ListenIP:   "0.0.0.0",
				ServerPort: 443,
				Network:    "tcp",
				TlsSettings: panel.TlsSettings{
					Dest:        "   ",
					ServerPort:  "443",
					ServerNames: []string{"", "  ", " www.example.com "},
					PrivateKey:  " " + privKey + " ",
				},
			},
		}
		built, err := buildInbound(node, node.Tag)
		if err != nil {
			t.Fatalf("buildInbound with trimmed ServerNames and empty ShortId failed: %v", err)
		}
		rcfg := extractBuiltRealityConfig(t, built)
		if rcfg.Dest != "www.example.com:443" {
			t.Fatalf("expected Dest fallback to www.example.com:443, got %q", rcfg.Dest)
		}
		if len(rcfg.ServerNames) != 1 || rcfg.ServerNames[0] != "www.example.com" {
			t.Fatalf("expected sanitized ServerNames=[www.example.com], got %#v", rcfg.ServerNames)
		}
		runtimeCfg := rcfg.GetREALITYConfig()
		if runtimeCfg.ServerNames[""] {
			t.Fatalf("empty SNI must not be registered in reality.Config.ServerNames")
		}
		if !runtimeCfg.ShortIds[[8]byte{}] {
			t.Fatalf("expected empty ShortId backward compatibility ([8]byte{} allowed)")
		}

		// All-blank ServerNames must fail closed.
		badNode := &panel.NodeInfo{
			Id:       104,
			Type:     "vless",
			Security: panel.Reality,
			Tag:      "reality-edge-empty-sni",
			Common: &panel.CommonNode{
				Protocol:   "vless",
				ListenIP:   "0.0.0.0",
				ServerPort: 443,
				Network:    "tcp",
				TlsSettings: panel.TlsSettings{
					Dest:        "1.2.3.4:443",
					ServerNames: []string{"", "   "},
					ShortIds:    []string{"01234567"},
					PrivateKey:  privKey,
				},
			},
		}
		if _, err := buildInbound(badNode, badNode.Tag); err == nil {
			t.Fatalf("expected all-blank ServerNames to be rejected")
		}
	})

	t.Run("EmptyArrayAndNullNetworkSettings_NormalizedCleanly", func(t *testing.T) {
		for _, raw := range []json.RawMessage{
			json.RawMessage(`[]`),
			json.RawMessage(`[ ]`),
			json.RawMessage(`null`),
		} {
			for _, proto := range []struct {
				typ string
				net string
			}{
				{"vless", "tcp"},
				{"vless", "xhttp"},
				{"vmess", "ws"},
				{"trojan", "grpc"},
				{"shadowsocks", "tcp"},
				{"anytls", "tcp"},
			} {
				node := &panel.NodeInfo{
					Id:       105,
					Type:     proto.typ,
					Security: panel.None,
					Tag:      "empty-arr-" + proto.typ + "-" + proto.net,
					Common: &panel.CommonNode{
						Protocol:        proto.typ,
						ListenIP:        "0.0.0.0",
						ServerPort:      8443,
						Network:         proto.net,
						NetworkSettings: raw,
						Cipher:          "aes-256-gcm",
					},
				}
				if _, err := buildInbound(node, node.Tag); err != nil {
					t.Fatalf("buildInbound(%s/%s, raw=%s) failed: %v", proto.typ, proto.net, string(raw), err)
				}
			}
		}
	})
}
