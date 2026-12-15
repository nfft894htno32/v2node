package core

import (
	"crypto/tls"
	"fmt"
	"os"
	"strings"
	"sync"

	log "github.com/sirupsen/logrus"
	panel "github.com/wyx2685/v2node/api/v2board"
	"github.com/wyx2685/v2node/common/sysmem"
	"github.com/wyx2685/v2node/conf"
	"github.com/wyx2685/v2node/core/app/dispatcher"
	_ "github.com/wyx2685/v2node/core/distro/all"
	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/app/stats"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/inbound"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/features/routing"
	coreConf "github.com/xtls/xray-core/infra/conf"
	"google.golang.org/protobuf/proto"
)

type AddUsersParams struct {
	Tag   string
	Users []panel.UserInfo
	*panel.NodeInfo
}

type V2Core struct {
	Config     *conf.Conf
	ReloadCh   chan struct{}
	access     sync.Mutex
	Server     *core.Instance
	ihm        inbound.Manager
	ohm        outbound.Manager
	dispatcher *dispatcher.DefaultDispatcher
}

func New(config *conf.Conf) *V2Core {
	return &V2Core{
		Config: config,
	}
}

func defaultBufferSizeKiBForRAM(mem uint64) int32 {
	switch {
	case mem > 0 && mem <= 384<<20:
		return 32
	case mem > 0 && mem <= 768<<20:
		return 128
	default:
		return 512
	}
}

func effectiveBufferSizeKiB(c *conf.Conf) int32 {
	if c != nil && c.BufferSize != nil {
		if *c.BufferSize <= 0 {
			return -1
		}
		return *c.BufferSize
	}
	return defaultBufferSizeKiBForRAM(sysmem.TotalBytes())
}

func validateInboundPreFlight(info *panel.NodeInfo, idx int) error {
	if info == nil {
		return nil
	}
	tag := info.Tag
	if tag == "" {
		tag = fmt.Sprintf("preflight_%d_%d", info.Id, idx)
	}
	if info.Common == nil {
		return fmt.Errorf("validate inbound %s failed: common config is nil", tag)
	}
	if info.Security != panel.Tls {
		if _, err := buildInbound(info, tag); err != nil {
			return fmt.Errorf("validate inbound %s failed: %w", tag, err)
		}
		return nil
	}

	if info.Common.CertInfo == nil {
		return fmt.Errorf("validate inbound %s failed: CertInfo is nil", tag)
	}
	cert := info.Common.CertInfo
	mode := strings.TrimSpace(cert.CertMode)
	switch mode {
	case "", "none":
		if _, err := buildInbound(info, tag); err != nil {
			return fmt.Errorf("validate inbound %s failed: %w", tag, err)
		}
		return nil
	case "file":
		if _, err := tls.LoadX509KeyPair(cert.CertFile, cert.KeyFile); err != nil {
			return fmt.Errorf("validate inbound %s file certificate failed: %w", tag, err)
		}
		if _, err := buildInbound(info, tag); err != nil {
			return fmt.Errorf("validate inbound %s failed: %w", tag, err)
		}
		return nil
	case "remote", "self", "dns", "http":
		if mode == "remote" {
			if cert.TlsCert == "" || cert.TlsKey == "" {
				return fmt.Errorf("validate inbound %s remote certificate failed: tls_cert or tls_key is empty", tag)
			}
			if _, err := tls.X509KeyPair([]byte(cert.TlsCert), []byte(cert.TlsKey)); err != nil {
				return fmt.Errorf("validate inbound %s remote certificate failed: %w", tag, err)
			}
		}
		certMissing := cert.CertFile == "" || cert.KeyFile == ""
		if !certMissing {
			_, certErr := os.Stat(cert.CertFile)
			_, keyErr := os.Stat(cert.KeyFile)
			if os.IsNotExist(certErr) || os.IsNotExist(keyErr) {
				certMissing = true
			}
		}
		if certMissing {
			ts := &info.Common.TlsSettings
			if ts.EchKey != "" && !strings.EqualFold(strings.TrimSpace(ts.Ech), "cloudflare") {
				if _, err := normalizeECHServerKeys(ts.EchKey); err != nil {
					return fmt.Errorf("validate inbound %s failed: invalid ech_key: %w", tag, err)
				}
			}
			if len(ts.Alpn) > 0 {
				alpnList := coreConf.StringList(ts.Alpn)
				if _, err := (&coreConf.TLSConfig{ALPN: &alpnList}).Build(); err != nil {
					return fmt.Errorf("validate inbound %s failed: %w", tag, err)
				}
			}
			infoCopy := *info
			commonCopy := *info.Common
			certCopy := *cert
			certCopy.CertMode = "none"
			commonCopy.CertInfo = &certCopy
			infoCopy.Common = &commonCopy
			if _, err := buildInbound(&infoCopy, tag); err != nil {
				return fmt.Errorf("validate inbound %s failed: %w", tag, err)
			}
			return nil
		}
		if _, err := buildInbound(info, tag); err != nil {
			return fmt.Errorf("validate inbound %s failed: %w", tag, err)
		}
		return nil
	default:
		return fmt.Errorf("validate inbound %s failed: unsupported cert_mode %q", tag, cert.CertMode)
	}
}

// ValidateCoreConfig builds and verifies DNS/Outbound/Route and Inbound configs without binding sockets.
func ValidateCoreConfig(c *conf.Conf, infos []*panel.NodeInfo) error {
	if _, _, _, err := GetCustomConfig(infos); err != nil {
		return err
	}
	for i, info := range infos {
		if err := validateInboundPreFlight(info, i); err != nil {
			return err
		}
	}
	return nil
}

func (v *V2Core) Start(infos []*panel.NodeInfo) error {
	v.access.Lock()
	defer v.access.Unlock()
	srv, err := getCore(v.Config, infos)
	if err != nil {
		return err
	}
	v.Server = srv
	if err := v.Server.Start(); err != nil {
		return err
	}
	v.ihm = v.Server.GetFeature(inbound.ManagerType()).(inbound.Manager)
	v.ohm = v.Server.GetFeature(outbound.ManagerType()).(outbound.Manager)
	v.dispatcher = v.Server.GetFeature(routing.DispatcherType()).(*dispatcher.DefaultDispatcher)
	return nil
}

func (v *V2Core) Close() error {
	v.access.Lock()
	defer v.access.Unlock()
	v.Config = nil
	v.ihm = nil
	v.ohm = nil
	v.dispatcher = nil
	if v.Server == nil {
		return nil
	}
	err := v.Server.Close()
	v.Server = nil
	return err
}

func getCore(c *conf.Conf, infos []*panel.NodeInfo) (*core.Instance, error) {
	// Log Config
	coreLogConfig := &coreConf.LogConfig{
		LogLevel:  c.LogConfig.Level,
		AccessLog: c.LogConfig.Access,
		ErrorLog:  c.LogConfig.Output,
	}
	// Custom config
	dnsConfig, outBoundConfig, routeConfig, err := GetCustomConfig(infos)
	if err != nil {
		return nil, fmt.Errorf("failed to build custom config: %w", err)
	}
	// Inbound config
	var inBoundConfig []*core.InboundHandlerConfig

	// Policy config (BufferSize tuned per system RAM; Handshake 8s resists slow probing & covers PQ handshakes)
	bufSizeKiB := effectiveBufferSizeKiB(c)
	levelPolicyConfig := &coreConf.Policy{
		StatsUserUplink:   false,
		StatsUserDownlink: false,
		Handshake:         proto.Uint32(8),
		ConnectionIdle:    proto.Uint32(120),
		UplinkOnly:        proto.Uint32(2),
		DownlinkOnly:      proto.Uint32(4),
		BufferSize:        proto.Int32(bufSizeKiB),
	}
	corePolicyConfig := &coreConf.PolicyConfig{}
	corePolicyConfig.Levels = map[uint32]*coreConf.Policy{0: levelPolicyConfig}
	policyConfig, _ := corePolicyConfig.Build()
	// Build Xray conf
	config := &core.Config{
		App: []*serial.TypedMessage{
			serial.ToTypedMessage(coreLogConfig.Build()),
			serial.ToTypedMessage(&dispatcher.Config{}),
			serial.ToTypedMessage(&stats.Config{}),
			serial.ToTypedMessage(&proxyman.InboundConfig{}),
			serial.ToTypedMessage(&proxyman.OutboundConfig{}),
			serial.ToTypedMessage(policyConfig),
			serial.ToTypedMessage(dnsConfig),
			serial.ToTypedMessage(routeConfig),
		},
		Inbound:  inBoundConfig,
		Outbound: outBoundConfig,
	}
	server, err := core.New(config)
	if err != nil {
		return nil, fmt.Errorf("failed to create instance: %w", err)
	}
	log.Infof("Xray Core Version: %s (pipe buffer: %d KiB)", core.Version(), bufSizeKiB)
	return server, nil
}
