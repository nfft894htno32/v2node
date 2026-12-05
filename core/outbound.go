package core

import (
	"encoding/json"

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
	"::/128",
	"::1/128",
	"fc00::/7",
	"fe80::/10",
	"ff00::/8",
}

// buildDefaultOutbound builds the default freedom outbound with private/loopback SSRF protection
// (closing upstream freedom.getDefaultFinalRule gaps for tuic and anytls without requiring geoip.dat).
func buildDefaultOutbound(hasIPv6 bool) (*core.OutboundHandlerConfig, error) {
	strategy := "UseIPv4"
	if hasIPv6 {
		strategy = "UseIPv4v6"
	}
	settingsJSON, err := json.Marshal(&conf.FreedomConfig{
		FinalRules: []*conf.FreedomFinalRuleConfig{
			{
				Action:   "block",
				IP:       &defaultPrivateCIDRs,
				LogLevel: "warning",
			},
		},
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
