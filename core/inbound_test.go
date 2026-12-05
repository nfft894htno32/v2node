package core

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"strings"
	"testing"

	panel "github.com/wyx2685/v2node/api/v2board"
	_ "github.com/wyx2685/v2node/core/distro/all"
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
		if len(routerCfg.Rule) != 5 { // udp:53 dns rule + 2 rules for node-a + 2 rules for node-b
			t.Fatalf("expected 5 router rules across separated order groups, got %d", len(routerCfg.Rule))
		}
		if _, err := buildDefaultOutbound(false); err != nil {
			t.Fatalf("buildDefaultOutbound failed: %v", err)
		}
	})
}
