package core

import (
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"slices"
	"testing"

	panel "github.com/wyx2685/v2node/api/v2board"
	"github.com/wyx2685/v2node/conf"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/proxy/freedom"
)

func extractFreedomConfig(t *testing.T, ob *core.OutboundHandlerConfig) *freedom.Config {
	t.Helper()
	if ob == nil || ob.ProxySettings == nil {
		t.Fatalf("expected non-nil outbound ProxySettings")
	}
	inst, err := ob.ProxySettings.GetInstance()
	if err != nil {
		t.Fatalf("ProxySettings.GetInstance failed: %v", err)
	}
	cfg, ok := inst.(*freedom.Config)
	if !ok {
		t.Fatalf("expected *freedom.Config, got %T", inst)
	}
	return cfg
}

func TestDefaultOutboundZeroDelaySSRFAndSpecialCIDRs(t *testing.T) {
	requiredCIDRs := []string{
		"0.0.0.0/8",
		"10.0.0.0/8",
		"100.64.0.0/10",
		"127.0.0.0/8",
		"169.254.0.0/16",
		"172.16.0.0/12",
		"192.168.0.0/16",
		"255.255.255.255/32",
		"::/128",
		"::1/128",
		"64:ff9b::/96",
		"64:ff9b:1::/48",
		"100::/64",
		"100:0:0:1::/64",
		"2001::/32",
		"2001:2::/48",
		"2001:db8::/32",
		"2002::/16",
		"fc00::/7",
		"fe80::/10",
		"ff00::/8",
	}
	for _, cidr := range requiredCIDRs {
		if !slices.Contains([]string(defaultPrivateCIDRs), cidr) {
			t.Fatalf("defaultPrivateCIDRs missing required CIDR %q", cidr)
		}
	}

	// Verify NAT64/6to4/broadcast IPs match isDefaultPrivateIP
	for _, probeIP := range []string{
		"127.0.0.1",
		"169.254.169.254",
		"255.255.255.255",
		"64:ff9b::7f00:1",
		"64:ff9b:1::a00:1",
		"100::1",
		"2001::1",
		"2001:db8::1",
		"2002:7f00:0001::1",
	} {
		if !isDefaultPrivateIP(net.ParseIP(probeIP)) {
			t.Fatalf("expected %s to be recognized as private/special IP", probeIP)
		}
	}

	ob, err := buildDefaultOutbound(true)
	if err != nil {
		t.Fatalf("buildDefaultOutbound failed: %v", err)
	}
	fcfg := extractFreedomConfig(t, ob)
	if len(fcfg.FinalRules) != 1 {
		t.Fatalf("expected 1 FinalRule on Default outbound, got %d", len(fcfg.FinalRules))
	}
	rule := fcfg.FinalRules[0]
	if rule.Action != freedom.RuleAction_Block {
		t.Fatalf("expected RuleAction_Block, got %v", rule.Action)
	}
	if rule.Delay == nil || rule.Delay.Min != 0 || rule.Delay.Max != 0 {
		t.Fatalf("expected instant 0-0 block delay to prevent 30-90s tarpit, got %+v", rule.Delay)
	}
}

func TestCustomConfigTransitDNSOrderingEmptyMatchAndFreedomSSRF(t *testing.T) {
	freedomDefaultJSON := `{"protocol":"freedom","tag":"transit_freedom"}`
	freedomLANJSON := `{"protocol":"freedom","tag":"lan_freedom"}`
	socksTransitJSON := `{"protocol":"socks","tag":"landing_socks","settings":{"servers":[{"address":"203.0.113.9","port":1080}]}}`

	infos := []*panel.NodeInfo{
		{
			Id:  1,
			Tag: "transit-node",
			Common: &panel.CommonNode{
				Routes: []panel.Route{
					// Empty/whitespace matches must be skipped cleanly without breaking RouterConfig.Build()
					{Id: 1, Action: "block", Match: nil},
					{Id: 2, Action: "block_ip", Match: []string{"", "   "}},
					{Id: 3, Action: "block_port", Match: []string{"  "}},
					{Id: 4, Action: "protocol", Match: []string{}},
					{Id: 5, Action: "route", Match: []string{""}, ActionValue: &socksTransitJSON},
					{Id: 6, Action: "route_ip", Match: []string{" "}, ActionValue: &socksTransitJSON},
					// Valid rules with mixed blank entries
					{Id: 7, Action: "block_port", Match: []string{"", " 53 ", " "}},
					{Id: 8, Action: "route_ip", Match: []string{"10.20.0.0/16"}, ActionValue: &freedomLANJSON},
					{Id: 9, Action: "default_out", ActionValue: &freedomDefaultJSON},
				},
			},
		},
	}

	_, outbounds, routerCfg, err := GetCustomConfig(infos)
	if err != nil {
		t.Fatalf("GetCustomConfig failed: %v", err)
	}

	// Expected router rules: [0] block_port:53, [1] route_ip 10.20.0.0/16 -> lan_freedom,
	// [2] default_out -> transit_freedom, [3] fallback UDP:53 -> dns_out LAST!
	if len(routerCfg.Rule) != 4 {
		t.Fatalf("expected 4 valid router rules (6 empty-match skipped + 3 panel rules + 1 fallback dns_out), got %d", len(routerCfg.Rule))
	}
	if routerCfg.Rule[0].GetTag() != "block" {
		t.Fatalf("expected rule[0] to be block_port -> block, got %q", routerCfg.Rule[0].GetTag())
	}
	if routerCfg.Rule[1].GetTag() != "lan_freedom" {
		t.Fatalf("expected rule[1] to be route_ip -> lan_freedom, got %q", routerCfg.Rule[1].GetTag())
	}
	if routerCfg.Rule[2].GetTag() != "transit_freedom" {
		t.Fatalf("expected rule[2] to be default_out -> transit_freedom BEFORE dns_out, got %q", routerCfg.Rule[2].GetTag())
	}
	if routerCfg.Rule[3].GetTag() != "dns_out" {
		t.Fatalf("expected fallback UDP:53 -> dns_out at final index 3, got %q", routerCfg.Rule[3].GetTag())
	}

	// Verify custom Freedom default_out received 0ms SSRF FinalRules, while targeted private route_ip did NOT.
	var foundTransitFreedom, foundLANFreedom bool
	for _, ob := range outbounds {
		switch ob.Tag {
		case "transit_freedom":
			foundTransitFreedom = true
			fcfg := extractFreedomConfig(t, ob)
			if len(fcfg.FinalRules) != 1 || fcfg.FinalRules[0].Delay == nil || fcfg.FinalRules[0].Delay.Min != 0 || fcfg.FinalRules[0].Delay.Max != 0 {
				t.Fatalf("expected custom Freedom default_out to have injected 0-0 SSRF FinalRules, got %+v", fcfg.FinalRules)
			}
		case "lan_freedom":
			foundLANFreedom = true
			fcfg := extractFreedomConfig(t, ob)
			if len(fcfg.FinalRules) != 2 || fcfg.FinalRules[0].Action != freedom.RuleAction_Allow || fcfg.FinalRules[1].Action != freedom.RuleAction_Block {
				t.Fatalf("expected targeted private route_ip Freedom outbound to prepend RuleAction_Allow ahead of 0-0 SSRF block, got %+v", fcfg.FinalRules)
			}
		case "landing_socks":
			t.Fatalf("expected empty-match route/route_ip not to register orphan landing_socks outbound")
		}
	}
	if !foundTransitFreedom || !foundLANFreedom {
		t.Fatalf("missing expected custom outbounds: transit=%v lan=%v", foundTransitFreedom, foundLANFreedom)
	}
}

func TestValidateCoreConfigManagedAndFileCertsAndInvalidInbounds(t *testing.T) {
	echB64 := makeTestSingboxECHKeys("ech.example.com")
	certPath, keyPath := mustTempCertPair(t)
	certBytes, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatal(err)
	}
	keyBytes, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	nonExistentDir := filepath.Join(t.TempDir(), "not-created-yet")
	missingCert := filepath.Join(nonExistentDir, "managed.cer")
	missingKey := filepath.Join(nonExistentDir, "managed.key")

	t.Run("ManagedModesWithoutCertFilesOnDiskYet_Succeed", func(t *testing.T) {
		for _, mode := range []string{"self", "dns", "http", "remote"} {
			ci := &panel.CertInfo{
				CertMode:   mode,
				CertFile:   missingCert,
				KeyFile:    missingKey,
				CertDomain: "node.example.com",
			}
			if mode == "remote" {
				ci.TlsCert = string(certBytes)
				ci.TlsKey = string(keyBytes)
			}
			info := &panel.NodeInfo{
				Id:       10,
				Type:     "anytls",
				Security: panel.Tls,
				Tag:      "managed-" + mode,
				Common: &panel.CommonNode{
					Protocol:        "anytls",
					ListenIP:        "0.0.0.0",
					ServerPort:      443,
					Network:         "tcp",
					NetworkSettings: json.RawMessage(`[]`),
					TlsSettings: panel.TlsSettings{
						CertMode: mode,
						Alpn:     []string{"h2", "http/1.1"},
						Ech:      "custom",
						EchKey:   echB64,
					},
					CertInfo: ci,
				},
			}
			if err := ValidateCoreConfig(conf.New(), []*panel.NodeInfo{info}); err != nil {
				t.Fatalf("ValidateCoreConfig failed for cold managed mode %q without disk files: %v", mode, err)
			}
		}
	})

	t.Run("ManagedModeWithExistingCertFilesOnDisk_RunsFullBuild", func(t *testing.T) {
		info := &panel.NodeInfo{
			Id:       11,
			Type:     "trojan",
			Security: panel.Tls,
			Tag:      "managed-existing",
			Common: &panel.CommonNode{
				Protocol:   "trojan",
				ListenIP:   "0.0.0.0",
				ServerPort: 443,
				Network:    "xhttp",
				TlsSettings: panel.TlsSettings{
					CertMode: "self",
					Alpn:     []string{"h3"},
				},
				CertInfo: &panel.CertInfo{
					CertMode: "self",
					CertFile: certPath,
					KeyFile:  keyPath,
				},
			},
		}
		if err := ValidateCoreConfig(conf.New(), []*panel.NodeInfo{info}); err != nil {
			t.Fatalf("ValidateCoreConfig failed for managed mode with existing cert files: %v", err)
		}
	})

	t.Run("ManagedModeStillCatchesInvalidECHAndBadTransportEvenBeforeCertExists", func(t *testing.T) {
		badECH := &panel.NodeInfo{
			Id:       12,
			Type:     "vless",
			Security: panel.Tls,
			Tag:      "managed-bad-ech",
			Common: &panel.CommonNode{
				Protocol:   "vless",
				ListenIP:   "0.0.0.0",
				ServerPort: 443,
				Network:    "tcp",
				TlsSettings: panel.TlsSettings{
					CertMode: "dns",
					Ech:      "custom",
					EchKey:   "NOT_A_VALID_ECH_KEY",
				},
				CertInfo: &panel.CertInfo{
					CertMode: "dns",
					CertFile: missingCert,
					KeyFile:  missingKey,
				},
			},
		}
		if err := ValidateCoreConfig(conf.New(), []*panel.NodeInfo{badECH}); err == nil {
			t.Fatalf("expected invalid ECH key to fail pre-flight even when managed cert files do not exist yet")
		}

		badTransport := &panel.NodeInfo{
			Id:       13,
			Type:     "vless",
			Security: panel.Tls,
			Tag:      "managed-bad-net",
			Common: &panel.CommonNode{
				Protocol:   "vless",
				ListenIP:   "0.0.0.0",
				ServerPort: 443,
				Network:    "unsupported_net",
				CertInfo: &panel.CertInfo{
					CertMode: "self",
					CertFile: missingCert,
					KeyFile:  missingKey,
				},
			},
		}
		if err := ValidateCoreConfig(conf.New(), []*panel.NodeInfo{badTransport}); err == nil {
			t.Fatalf("expected invalid transport to fail pre-flight even when managed cert files do not exist yet")
		}
	})

	t.Run("RemoteCertModeRejectsInvalidPEMEvenIfOldFilesExist", func(t *testing.T) {
		badRemote := &panel.NodeInfo{
			Id:       14,
			Type:     "trojan",
			Security: panel.Tls,
			Tag:      "remote-bad-pem",
			Common: &panel.CommonNode{
				Protocol:   "trojan",
				ListenIP:   "0.0.0.0",
				ServerPort: 443,
				Network:    "tcp",
				CertInfo: &panel.CertInfo{
					CertMode: "remote",
					CertFile: certPath,
					KeyFile:  keyPath,
					TlsCert:  "INVALID_PEM",
					TlsKey:   "INVALID_KEY",
				},
			},
		}
		if err := ValidateCoreConfig(conf.New(), []*panel.NodeInfo{badRemote}); err == nil {
			t.Fatalf("expected invalid remote PEM to fail ValidateCoreConfig")
		}
	})

	t.Run("FileCertModeRejectsMissingOrMismatchedCertFiles", func(t *testing.T) {
		missingFileNode := &panel.NodeInfo{
			Id:       15,
			Type:     "trojan",
			Security: panel.Tls,
			Tag:      "file-missing",
			Common: &panel.CommonNode{
				Protocol:   "trojan",
				ListenIP:   "0.0.0.0",
				ServerPort: 443,
				Network:    "tcp",
				CertInfo: &panel.CertInfo{
					CertMode: "file",
					CertFile: missingCert,
					KeyFile:  missingKey,
				},
			},
		}
		if err := ValidateCoreConfig(conf.New(), []*panel.NodeInfo{missingFileNode}); err == nil {
			t.Fatalf("expected missing file-mode cert to fail ValidateCoreConfig")
		}

		_, otherKeyPath := mustTempCertPair(t)
		mismatchedFileNode := &panel.NodeInfo{
			Id:       16,
			Type:     "trojan",
			Security: panel.Tls,
			Tag:      "file-mismatch",
			Common: &panel.CommonNode{
				Protocol:   "trojan",
				ListenIP:   "0.0.0.0",
				ServerPort: 443,
				Network:    "tcp",
				CertInfo: &panel.CertInfo{
					CertMode: "file",
					CertFile: certPath,
					KeyFile:  otherKeyPath,
				},
			},
		}
		if err := ValidateCoreConfig(conf.New(), []*panel.NodeInfo{mismatchedFileNode}); err == nil {
			t.Fatalf("expected mismatched cert/key in file mode to fail ValidateCoreConfig")
		}
	})
}
