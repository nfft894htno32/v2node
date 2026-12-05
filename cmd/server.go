package cmd

import (
	"fmt"
	"net/http"
	"net/http/pprof"
	"os"
	"os/signal"
	"runtime/debug"
	"syscall"

	log "github.com/sirupsen/logrus"
	"github.com/spf13/cobra"
	"github.com/wyx2685/v2node/common/sysmem"
	"github.com/wyx2685/v2node/conf"
	"github.com/wyx2685/v2node/core"
	"github.com/wyx2685/v2node/limiter"
	"github.com/wyx2685/v2node/node"
)

var (
	config string
	watch  bool
)

var serverCommand = cobra.Command{
	Use:   "server",
	Short: "Run v2node server",
	Run:   serverHandle,
	Args:  cobra.NoArgs,
}

func init() {
	serverCommand.PersistentFlags().
		StringVarP(&config, "config", "c",
			"/etc/v2node/config.json", "config file path")
	serverCommand.PersistentFlags().
		BoolVarP(&watch, "watch", "w",
			true, "watch file path change")
	command.AddCommand(&serverCommand)
}

func ensureXrayAssetLocation() {
	if os.Getenv("XRAY_LOCATION_ASSET") != "" {
		return
	}
	if _, err := os.Stat("/etc/v2node/geoip.dat"); err == nil {
		_ = os.Setenv("XRAY_LOCATION_ASSET", "/etc/v2node")
	}
}

func applyRuntimeMemoryTuning(c *conf.Conf) {
	totalMem := sysmem.TotalBytes()
	if c != nil && c.MemLimitMB > 0 {
		limit := int64(c.MemLimitMB) << 20
		debug.SetMemoryLimit(limit)
		log.Infof("Applied configured GOMEMLIMIT=%d MiB", c.MemLimitMB)
	} else if os.Getenv("GOMEMLIMIT") == "" && totalMem > 0 && totalMem <= 512<<20 {
		limit := int64(totalMem * 70 / 100)
		if limit < 48<<20 {
			limit = 48 << 20
		}
		debug.SetMemoryLimit(limit)
		log.Infof("Auto-tuned GOMEMLIMIT=%d MiB for %d MiB RAM", limit>>20, totalMem>>20)
	}

	if c != nil && c.GOGC > 0 {
		debug.SetGCPercent(c.GOGC)
		log.Infof("Applied configured GOGC=%d", c.GOGC)
	} else if os.Getenv("GOGC") == "" && totalMem > 0 && totalMem <= 512<<20 {
		debug.SetGCPercent(50)
		log.Info("Auto-tuned GOGC=50 for small-RAM host")
	}
}

func applyLogConfig(lc conf.LogConfig) {
	switch lc.Level {
	case "debug":
		log.SetLevel(log.DebugLevel)
	case "info":
		log.SetLevel(log.InfoLevel)
	case "warn", "warning":
		log.SetLevel(log.WarnLevel)
	case "error":
		log.SetLevel(log.ErrorLevel)
	}
	oldWriter, wasFile := log.StandardLogger().Out.(*os.File)
	if lc.Output == "" {
		log.SetOutput(os.Stdout)
		if wasFile && oldWriter != os.Stdout && oldWriter != os.Stderr {
			_ = oldWriter.Close()
		}
		return
	}
	f, err := os.OpenFile(lc.Output, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
	if err != nil {
		log.WithField("err", err).Error("Open log file failed, using stdout instead")
		return
	}
	log.SetOutput(f)
	if wasFile && oldWriter != os.Stdout && oldWriter != os.Stderr && oldWriter != f {
		_ = oldWriter.Close()
	}
}

func startPrivatePprofServer(port int) {
	mux := http.NewServeMux()
	mux.HandleFunc("/debug/pprof/", pprof.Index)
	mux.HandleFunc("/debug/pprof/cmdline", pprof.Cmdline)
	mux.HandleFunc("/debug/pprof/profile", pprof.Profile)
	mux.HandleFunc("/debug/pprof/symbol", pprof.Symbol)
	mux.HandleFunc("/debug/pprof/trace", pprof.Trace)
	go func() {
		log.Infof("Starting isolated pprof server on 127.0.0.1:%d", port)
		if err := http.ListenAndServe(fmt.Sprintf("127.0.0.1:%d", port), mux); err != nil {
			log.WithField("err", err).Error("pprof server failed")
		}
	}()
}

func serverHandle(_ *cobra.Command, _ []string) {
	showVersion()
	ensureXrayAssetLocation()
	c := conf.New()
	err := c.LoadFromPath(config)
	log.SetFormatter(&log.TextFormatter{
		DisableTimestamp: true,
		DisableQuote:     true,
		PadLevelText:     false,
	})
	if err != nil {
		log.WithField("err", err).Error("Load config file failed")
		return
	}
	applyLogConfig(c.LogConfig)
	applyRuntimeMemoryTuning(c)

	if c.PprofPort != 0 {
		startPrivatePprofServer(c.PprofPort)
	}
	//init limiter
	limiter.Init()
	//get node info
	nodes, err := node.New(c.NodeConfigs)
	if err != nil {
		log.WithField("err", err).Error("Get node info failed")
		return
	}
	log.Info("Got nodes info from server")
	//core
	var reloadCh = make(chan struct{}, 1)
	v2core := core.New(c)
	v2core.ReloadCh = reloadCh
	err = v2core.Start(nodes.NodeInfos)
	if err != nil {
		log.WithField("err", err).Error("Start core failed")
		return
	}
	defer v2core.Close()
	//node
	err = nodes.Start(c.NodeConfigs, v2core)
	if err != nil {
		log.WithField("err", err).Error("Run nodes failed")
		return
	}
	log.Info("Nodes started")
	if watch {
		err = c.Watch(config, func() {
			select {
			case reloadCh <- struct{}{}:
			default: // drop if a reload is already queued
			}
		})
		if err != nil {
			log.WithField("err", err).Error("start watch failed")
			return
		}
	}
	// Return startup/geodata parsing heap spikes to the OS immediately on small-RAM VPSes
	debug.FreeOSMemory()

	osSignals := make(chan os.Signal, 1)
	signal.Notify(osSignals, syscall.SIGINT, syscall.SIGTERM)

	for {
		select {
		case <-osSignals:
			log.Info("收到退出信号，正在优雅关闭程序并上报流量...")
			if err := nodes.Close(); err != nil {
				log.WithField("err", err).Warn("关闭节点时发生警告")
			}
			_ = v2core.Close()
			if outFile, ok := log.StandardLogger().Out.(*os.File); ok && outFile != os.Stdout && outFile != os.Stderr {
				_ = outFile.Close()
			}
			return
		case <-reloadCh:
			log.Info("收到重启信号，正在重新加载配置...")
			if err := reload(config, &nodes, &v2core); err != nil {
				log.WithField("err", err).Error("重新加载配置失败")
			} else {
				log.Info("重启成功")
			}
		}
	}
}

func reload(config string, nodes **node.Node, v2core **core.V2Core) error {
	// Pre-flight config load, panel fetch, and router/outbound build BEFORE closing active core.
	newConf := conf.New()
	if err := newConf.LoadFromPath(config); err != nil {
		return fmt.Errorf("load config failed (keeping active instance): %w", err)
	}
	newNodes, err := node.New(newConf.NodeConfigs)
	if err != nil {
		return fmt.Errorf("fetch panel node info failed (keeping active instance): %w", err)
	}
	if err := core.ValidateCoreConfig(newConf, newNodes.NodeInfos); err != nil {
		return fmt.Errorf("validate core routing/custom config failed (keeping active instance): %w", err)
	}

	var oldReloadCh chan struct{}
	if *v2core != nil {
		oldReloadCh = (*v2core).ReloadCh
	}

	if err := (*nodes).Close(); err != nil {
		log.WithField("err", err).Warn("Close previous nodes warning")
	}
	if err := (*v2core).Close(); err != nil {
		return err
	}

	applyLogConfig(newConf.LogConfig)
	applyRuntimeMemoryTuning(newConf)

	newCore := core.New(newConf)
	newCore.ReloadCh = oldReloadCh
	if err := newCore.Start(newNodes.NodeInfos); err != nil {
		log.WithField("err", err).Fatal("Restart core failed after teardown, exiting for service supervisor recovery")
		return err
	}
	if err := newNodes.Start(newConf.NodeConfigs, newCore); err != nil {
		_ = newCore.Close()
		log.WithField("err", err).Fatal("Restart nodes failed after teardown, exiting for service supervisor recovery")
		return err
	}

	*nodes = newNodes
	*v2core = newCore

	debug.FreeOSMemory()
	return nil
}
