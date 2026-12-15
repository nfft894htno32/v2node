package core

import (
	"bytes"
	"encoding/json"
	"net"
	"strings"
	"sync"

	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf"
)

var defaultPrivateCIDRs = conf.StringList{
	"0.0.0.0/8",
	"10.0.0.0/8",
	"100.64.0.0/10",
	"127.0.0.0/8",
	"169.254.0.0/16",
	"172.16.0.0/12",
	"192.0.0.0/24",
	"192.0.2.0/24",
	"192.168.0.0/16",
	"198.18.0.0/15",
	"198.51.100.0/24",
	"203.0.113.0/24",
	"224.0.0.0/4",
	"240.0.0.0/4",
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

func defaultSSRFFinalRules() []*conf.FreedomFinalRuleConfig {
	zeroDelay := &conf.Int32Range{Left: 0, Right: 0, From: 0, To: 0}
	return []*conf.FreedomFinalRuleConfig{
		{
			Action:   "block",
			IP:       &defaultPrivateCIDRs,
			Delay:    zeroDelay,
			LogLevel: "warning",
		},
	}
}

var getDefaultPrivateNets = sync.OnceValue(func() []*net.IPNet {
	nets := make([]*net.IPNet, 0, len(defaultPrivateCIDRs))
	for _, raw := range defaultPrivateCIDRs {
		if _, ipNet, err := net.ParseCIDR(raw); err == nil {
			nets = append(nets, ipNet)
		}
	}
	return nets
})

func isDefaultPrivateIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	for _, n := range getDefaultPrivateNets() {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

func routeMatchesPrivateIP(matches []string) bool {
	privNets := getDefaultPrivateNets()
	for _, raw := range matches {
		m := strings.TrimSpace(raw)
		if m == "" {
			continue
		}
		if strings.EqualFold(m, "geoip:private") {
			return true
		}
		if ip := net.ParseIP(m); ip != nil {
			if isDefaultPrivateIP(ip) {
				return true
			}
			continue
		}
		if _, cidr, err := net.ParseCIDR(m); err == nil {
			for _, priv := range privNets {
				if priv.Contains(cidr.IP) || cidr.Contains(priv.IP) {
					return true
				}
			}
		}
	}
	return false
}

func buildRouteIPFreedomFinalRules(matches []string) []*conf.FreedomFinalRuleConfig {
	allowIPs := make(conf.StringList, 0, len(matches))
	for _, raw := range matches {
		m := strings.TrimSpace(raw)
		if m == "" {
			continue
		}
		if strings.EqualFold(m, "geoip:private") {
			allowIPs = append(allowIPs, defaultPrivateCIDRs...)
			continue
		}
		allowIPs = append(allowIPs, m)
	}
	rules := make([]*conf.FreedomFinalRuleConfig, 0, 2)
	if len(allowIPs) > 0 {
		rules = append(rules, &conf.FreedomFinalRuleConfig{
			Action: "allow",
			IP:     &allowIPs,
		})
	}
	rules = append(rules, defaultSSRFFinalRules()...)
	return rules
}

func ensureFreedomSSRFProtection(outbound *conf.OutboundDetourConfig, action string, matches []string) error {
	if outbound == nil || !strings.EqualFold(strings.TrimSpace(outbound.Protocol), "freedom") {
		return nil
	}
	if outbound.StreamSetting != nil && outbound.StreamSetting.SocketSettings != nil &&
		strings.TrimSpace(outbound.StreamSetting.SocketSettings.DialerProxy) != "" {
		return nil
	}

	var settingsMap map[string]json.RawMessage
	if outbound.Settings != nil {
		trimmed := bytes.TrimSpace(*outbound.Settings)
		if len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null")) {
			if err := json.Unmarshal(trimmed, &settingsMap); err != nil {
				return err
			}
		}
	}
	if settingsMap == nil {
		settingsMap = make(map[string]json.RawMessage, 1)
	}

	var privateRedirectIP string
	for k, rawVal := range settingsMap {
		if strings.EqualFold(k, "finalRules") {
			trimmed := bytes.TrimSpace(rawVal)
			if len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null")) {
				return nil
			}
		}
		if strings.EqualFold(k, "redirect") {
			var redirect string
			if err := json.Unmarshal(rawVal, &redirect); err == nil {
				if host, _, splitErr := net.SplitHostPort(strings.TrimSpace(redirect)); splitErr == nil && host != "" {
					if ip := net.ParseIP(strings.Trim(host, "[]")); ip != nil && isDefaultPrivateIP(ip) {
						privateRedirectIP = ip.String()
					}
				}
			}
		}
	}

	var finalRules []*conf.FreedomFinalRuleConfig
	switch {
	case privateRedirectIP != "":
		finalRules = buildRouteIPFreedomFinalRules([]string{privateRedirectIP})
	case action == "route_ip" && routeMatchesPrivateIP(matches):
		// Upstream Xray freedom.getDefaultFinalRule blocks private IPs (with a 30-90s tarpit) for
		// vless/vmess/trojan/hysteria/shadowsocks even when finalRules is omitted; prepend an explicit
		// allow rule for the targeted private matches while still 0ms-blocking all other private CIDRs.
		finalRules = buildRouteIPFreedomFinalRules(matches)
	default:
		finalRules = defaultSSRFFinalRules()
	}

	rulesJSON, err := json.Marshal(finalRules)
	if err != nil {
		return err
	}
	settingsMap["finalRules"] = rulesJSON
	merged, err := json.Marshal(settingsMap)
	if err != nil {
		return err
	}
	rawSettings := json.RawMessage(merged)
	outbound.Settings = &rawSettings
	return nil
}

// buildDefaultOutbound builds the default freedom outbound with instant 0ms private/loopback SSRF protection
// (closing upstream freedom.getDefaultFinalRule gaps for tuic and anytls without requiring geoip.dat or 30-90s tarpits).
func buildDefaultOutbound(hasIPv6 bool) (*core.OutboundHandlerConfig, error) {
	strategy := "UseIPv4"
	if hasIPv6 {
		strategy = "UseIPv4v6"
	}
	settingsJSON, err := json.Marshal(&conf.FreedomConfig{
		FinalRules: defaultSSRFFinalRules(),
	})
	if err != nil {
		return nil, err
	}
	rawSettings := json.RawMessage(settingsJSON)

	outboundDetourConfig := &conf.OutboundDetourConfig{
		Protocol: "freedom",
		Tag:      "Default",
		Settings: &rawSettings,
		StreamSetting: &conf.StreamConfig{
			SocketSettings: &conf.SocketConfig{
				DomainStrategy: strategy,
			},
		},
	}
	return outboundDetourConfig.Build()
}

// build block outbund
func buildBlockOutbound() (*core.OutboundHandlerConfig, error) {
	outboundDetourConfig := &conf.OutboundDetourConfig{}
	outboundDetourConfig.Protocol = "blackhole"
	outboundDetourConfig.Tag = "block"
	return outboundDetourConfig.Build()
}

// build dns outbound
func buildDnsOutbound() (*core.OutboundHandlerConfig, error) {
	outboundDetourConfig := &conf.OutboundDetourConfig{}
	outboundDetourConfig.Protocol = "dns"
	outboundDetourConfig.Tag = "dns_out"
	return outboundDetourConfig.Build()
}
