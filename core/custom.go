package core

import (
	"encoding/json"
	"fmt"
	"net"
	"slices"
	"strings"

	log "github.com/sirupsen/logrus"
	panel "github.com/wyx2685/v2node/api/v2board"
	"github.com/xtls/xray-core/app/dns"
	"github.com/xtls/xray-core/app/router"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
	coreConf "github.com/xtls/xray-core/infra/conf"
)

// hasPublicIPv6 checks if the machine has a public IPv6 address
func hasPublicIPv6() bool {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return false
	}
	for _, addr := range addrs {
		ipNet, ok := addr.(*net.IPNet)
		if !ok {
			continue
		}
		ip := ipNet.IP
		if ip.To4() == nil && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() && !ip.IsPrivate() {
			return true
		}
	}
	return false
}

func cleanRouteMatches(matches []string) []string {
	if len(matches) == 0 {
		return nil
	}
	out := make([]string, 0, len(matches))
	for _, m := range matches {
		m = strings.TrimSpace(m)
		if m != "" {
			out = append(out, m)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func routesSignature(routes []panel.Route) string {
	var b strings.Builder
	for _, r := range routes {
		if r.Action == "dns" {
			continue
		}
		val := ""
		if r.ActionValue != nil {
			val = *r.ActionValue
		}
		_, _ = fmt.Fprintf(&b, "%d\x00%s\x00%s\x00%s\x01", r.Id, r.Action, strings.Join(cleanRouteMatches(r.Match), "\x02"), val)
	}
	return b.String()
}

type routeNodeGroup struct {
	tags   []string
	routes []panel.Route
}

func GetCustomConfig(infos []*panel.NodeInfo) (*dns.Config, []*core.OutboundHandlerConfig, *router.Config, error) {
	ipv6 := hasPublicIPv6()
	queryStrategy := "UseIPv4"
	if ipv6 {
		queryStrategy = "UseIPv4v6"
	}

	globalDNSServers := make([]*coreConf.NameServerConfig, 0)
	domainDNSServers := make([]*coreConf.NameServerConfig, 0)

	defaultOutbound, err := buildDefaultOutbound(ipv6)
	if err != nil {
		return nil, nil, nil, err
	}
	blockOutbound, err := buildBlockOutbound()
	if err != nil {
		return nil, nil, nil, err
	}
	dnsOutbound, err := buildDnsOutbound()
	if err != nil {
		return nil, nil, nil, err
	}

	coreOutboundConfig := []*core.OutboundHandlerConfig{
		defaultOutbound,
		blockOutbound,
		dnsOutbound,
	}
	outboundJSONByTag := map[string]string{
		"Default": "",
		"block":   "",
		"dns_out": "",
	}

	domainStrategy := "AsIs"
	coreRouterConfig := &coreConf.RouterConfig{
		RuleList:       make([]json.RawMessage, 0),
		DomainStrategy: &domainStrategy,
	}

	seenDNS := make(map[string]struct{})
	groups := make([]*routeNodeGroup, 0)
	groupIndex := make(map[string]int)

	for _, info := range infos {
		if info == nil || info.Common == nil || len(info.Common.Routes) == 0 {
			continue
		}
		var hasRouting bool
		for _, route := range info.Common.Routes {
			if route.Action == "dns" {
				if route.ActionValue == nil || strings.TrimSpace(*route.ActionValue) == "" {
					continue
				}
				dnsAddr := strings.TrimSpace(*route.ActionValue)
				cleanedMatch := cleanRouteMatches(route.Match)
				dnsKey := dnsAddr + "\x00" + strings.Join(cleanedMatch, "\x01")
				if _, dup := seenDNS[dnsKey]; dup {
					continue
				}
				seenDNS[dnsKey] = struct{}{}
				server := &coreConf.NameServerConfig{
					Address: &coreConf.Address{
						Address: xnet.ParseAddress(dnsAddr),
					},
				}
				if len(cleanedMatch) != 0 {
					server.Domains = cleanedMatch
					server.SkipFallback = true
					domainDNSServers = append(domainDNSServers, server)
				} else {
					globalDNSServers = append(globalDNSServers, server)
				}
				continue
			}
			hasRouting = true
		}
		if !hasRouting {
			continue
		}

		sig := routesSignature(info.Common.Routes)
		if idx, ok := groupIndex[sig]; ok {
			if !slices.Contains(groups[idx].tags, info.Tag) {
				groups[idx].tags = append(groups[idx].tags, info.Tag)
			}
		} else {
			groupIndex[sig] = len(groups)
			groups = append(groups, &routeNodeGroup{
				tags:   []string{info.Tag},
				routes: info.Common.Routes,
			})
		}
	}

	// Only fall back to localhost DNS when no global DNS server was configured by the panel;
	// otherwise localhost would shadow panel anti-pollution global DNS (action="dns", match=[]).
	servers := make([]*coreConf.NameServerConfig, 0, 1+len(globalDNSServers)+len(domainDNSServers))
	servers = append(servers, domainDNSServers...)
	if len(globalDNSServers) > 0 {
		servers = append(servers, globalDNSServers...)
	} else {
		servers = append(servers, &coreConf.NameServerConfig{
			Address: &coreConf.Address{
				Address: xnet.ParseAddress("localhost"),
			},
		})
	}
	coreDnsConfig := &coreConf.DNSConfig{
		Servers:       servers,
		QueryStrategy: queryStrategy,
	}

	// Emit router rules strictly in per-group ordered sequence FIRST so panel routes, block_port:53,
	// and transit default_out take precedence over the fallback UDP:53 -> dns_out rule.
	for _, group := range groups {
		var inboundTagField interface{}
		if len(group.tags) == 1 {
			inboundTagField = group.tags[0]
		} else {
			inboundTagField = group.tags
		}

		for _, route := range group.routes {
			var payload map[string]interface{}
			switch route.Action {
			case "dns":
				continue
			case "block":
				matches := cleanRouteMatches(route.Match)
				if len(matches) == 0 {
					continue
				}
				payload = map[string]interface{}{
					"inboundTag":  inboundTagField,
					"domain":      matches,
					"outboundTag": "block",
				}
			case "block_ip":
				matches := cleanRouteMatches(route.Match)
				if len(matches) == 0 {
					continue
				}
				payload = map[string]interface{}{
					"inboundTag":  inboundTagField,
					"ip":          matches,
					"outboundTag": "block",
				}
			case "block_port":
				matches := cleanRouteMatches(route.Match)
				if len(matches) == 0 {
					continue
				}
				payload = map[string]interface{}{
					"inboundTag":  inboundTagField,
					"port":        strings.Join(matches, ","),
					"outboundTag": "block",
				}
			case "protocol":
				matches := cleanRouteMatches(route.Match)
				if len(matches) == 0 {
					continue
				}
				payload = map[string]interface{}{
					"inboundTag":  inboundTagField,
					"protocol":    matches,
					"outboundTag": "block",
				}
			case "route", "route_ip", "default_out":
				var matches []string
				if route.Action != "default_out" {
					matches = cleanRouteMatches(route.Match)
					if len(matches) == 0 {
						continue
					}
				}
				if route.ActionValue == nil {
					continue
				}
				rawOut := strings.TrimSpace(*route.ActionValue)
				if rawOut == "" {
					continue
				}
				outbound := &coreConf.OutboundDetourConfig{}
				if err := json.Unmarshal([]byte(rawOut), outbound); err != nil {
					log.WithFields(log.Fields{"route_id": route.Id, "err": err}).Warn("Skip invalid custom outbound JSON")
					continue
				}
				if err := ensureFreedomSSRFProtection(outbound, route.Action, matches); err != nil {
					log.WithFields(log.Fields{"route_id": route.Id, "err": err}).Warn("Skip invalid custom freedom outbound settings")
					continue
				}
				if outbound.Tag == "" {
					outbound.Tag = fmt.Sprintf("custom_out_%d", route.Id)
				}
				effectiveKey := rawOut
				if outbound.Settings != nil {
					effectiveKey = rawOut + "\x00" + string(*outbound.Settings)
				}
				if existingRaw, exists := outboundJSONByTag[outbound.Tag]; exists && existingRaw != effectiveKey {
					candidate := outbound.Tag + "#" + group.tags[0]
					if existingCand, candExists := outboundJSONByTag[candidate]; candExists && existingCand != effectiveKey {
						candidate = fmt.Sprintf("%s#%d", candidate, route.Id)
					}
					outbound.Tag = candidate
				}
				if _, exists := outboundJSONByTag[outbound.Tag]; !exists {
					builtOutbound, err := outbound.Build()
					if err != nil {
						log.WithFields(log.Fields{"route_id": route.Id, "tag": outbound.Tag, "err": err}).Warn("Skip invalid custom outbound build")
						continue
					}
					outboundJSONByTag[outbound.Tag] = effectiveKey
					coreOutboundConfig = append(coreOutboundConfig, builtOutbound)
				}

				switch route.Action {
				case "route":
					payload = map[string]interface{}{
						"inboundTag":  inboundTagField,
						"domain":      matches,
						"outboundTag": outbound.Tag,
					}
				case "route_ip":
					payload = map[string]interface{}{
						"inboundTag":  inboundTagField,
						"ip":          matches,
						"outboundTag": outbound.Tag,
					}
				case "default_out":
					payload = map[string]interface{}{
						"inboundTag":  inboundTagField,
						"network":     "tcp,udp",
						"outboundTag": outbound.Tag,
					}
				}
			default:
				continue
			}
			if rawRule, err := json.Marshal(payload); err == nil {
				coreRouterConfig.RuleList = append(coreRouterConfig.RuleList, rawRule)
			}
		}
	}

	dnsRule, _ := json.Marshal(map[string]interface{}{
		"port":        "53",
		"network":     "udp",
		"outboundTag": "dns_out",
	})
	coreRouterConfig.RuleList = append(coreRouterConfig.RuleList, dnsRule)

	DnsConfig, err := coreDnsConfig.Build()
	if err != nil {
		return nil, nil, nil, err
	}
	RouterConfig, err := coreRouterConfig.Build()
	if err != nil {
		return nil, nil, nil, err
	}
	return DnsConfig, coreOutboundConfig, RouterConfig, nil
}
