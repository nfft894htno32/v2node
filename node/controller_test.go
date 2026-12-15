package node

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	panel "github.com/wyx2685/v2node/api/v2board"
	"github.com/wyx2685/v2node/conf"
	vCore "github.com/wyx2685/v2node/core"
	"github.com/wyx2685/v2node/limiter"
)

func reserveFreeTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserveFreeTCPPort: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func TestHotReloadPreValidationAndRollbackPreserveInboundWithoutFullReload(t *testing.T) {
	limiter.Init()
	goodPort := reserveFreeTCPPort(t)
	occupiedLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen occupied port: %v", err)
	}
	defer occupiedLn.Close()
	occupiedPort := occupiedLn.Addr().(*net.TCPAddr).Port

	var configMode atomic.Value
	configMode.Store("good")
	var configETagSeq atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/api/v2/server/config"):
			mode := configMode.Load().(string)
			etag := fmt.Sprintf(`"cfg-%s-%d"`, mode, configETagSeq.Add(1))
			w.Header().Set("ETag", etag)
			switch mode {
			case "good":
				_, _ = fmt.Fprintf(w, `{
					"protocol": "vless",
					"listen_ip": "127.0.0.1",
					"server_port": %d,
					"network": "tcp",
					"network_settings": [],
					"tls": 0,
					"tls_settings": [],
					"encryption": "none",
					"encryption_settings": []
				}`, goodPort)
			case "bad-remote-cert":
				_, _ = fmt.Fprintf(w, `{
					"protocol": "vless",
					"listen_ip": "127.0.0.1",
					"server_port": %d,
					"network": "tcp",
					"tls": 1,
					"tls_settings": {
						"cert_mode": "remote",
						"tls_cert": "INVALID-CERT",
						"tls_key": "INVALID-KEY"
					}
				}`, goodPort)
			case "occupied-port":
				_, _ = fmt.Fprintf(w, `{
					"protocol": "vless",
					"listen_ip": "127.0.0.1",
					"server_port": %d,
					"network": "tcp",
					"tls": 0
				}`, occupiedPort)
			}
		case strings.HasSuffix(r.URL.Path, "/api/v1/server/UniProxy/user"):
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("ETag", `"users-v1"`)
			_, _ = w.Write([]byte(`{"users":[{"id":1,"uuid":"11111111-1111-1111-1111-111111111111","speed_limit":0,"device_limit":0}]}`))
		case strings.HasSuffix(r.URL.Path, "/api/v1/server/UniProxy/alivelist"):
			_, _ = w.Write([]byte(`{"alive":[]}`))
		default:
			_, _ = w.Write([]byte(`{"data":true}`))
		}
	}))
	defer srv.Close()

	retry := 0
	nodeCfg := conf.NodeConfig{
		APIHost:    srv.URL,
		NodeID:     1,
		Key:        "test-key",
		Timeout:    5,
		RetryCount: &retry,
	}
	client, err := panel.New(&nodeCfg)
	if err != nil {
		t.Fatalf("panel.New: %v", err)
	}
	initInfo, err := client.GetNodeInfo(context.Background())
	if err != nil {
		t.Fatalf("initial GetNodeInfo: %v", err)
	}

	c := conf.New()
	c.LogConfig.Level = "none"
	vc := vCore.New(c)
	vc.ReloadCh = make(chan struct{}, 1)
	if err := vc.Start([]*panel.NodeInfo{initInfo}); err != nil {
		t.Fatalf("vc.Start: %v", err)
	}
	defer vc.Close()

	ctrl := NewController(client, &nodeCfg, initInfo)
	if err := ctrl.Start(vc); err != nil {
		t.Fatalf("ctrl.Start: %v", err)
	}
	defer ctrl.Close()

	assertListening := func(stage string) {
		t.Helper()
		conn, dialErr := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", goodPort))
		if dialErr != nil {
			t.Fatalf("%s: expected original inbound on port %d to remain active, dial failed: %v", stage, goodPort, dialErr)
		}
		_ = conn.Close()
	}
	assertNoFullReload := func(stage string) {
		t.Helper()
		select {
		case <-vc.ReloadCh:
			t.Fatalf("%s: unexpected full reload triggered on single-node recoverable failure", stage)
		default:
		}
	}

	assertListening("initial start")

	// 1. Pre-DelNode failure (invalid remote cert PEM): must preserve existing inbound without DelNode or full reload.
	configMode.Store("bad-remote-cert")
	if err := ctrl.nodeInfoMonitor(context.Background()); err != nil {
		t.Fatalf("nodeInfoMonitor(bad-remote-cert) returned error: %v", err)
	}
	assertNoFullReload("bad-remote-cert")
	assertListening("after bad-remote-cert")

	// 2. Direct pre-validation check (invalid route/config in ValidateCoreConfig): must fail BEFORE DelNode.
	badActionVal := "invalid-dns-address"
	invalidRouteInfo := &panel.NodeInfo{
		Id:       initInfo.Id,
		Type:     "vless",
		Security: panel.None,
		Tag:      initInfo.Tag,
		Common: &panel.CommonNode{
			Protocol:        "vless",
			ListenIP:        "127.0.0.1",
			ServerPort:      goodPort,
			Network:         "tcp",
			NetworkSettings: json.RawMessage(`{"invalid_json":`),
			Routes: []panel.Route{
				{Id: 1, Match: []string{"main"}, Action: "dns", ActionValue: &badActionVal},
			},
		},
	}
	_ = badActionVal
	ctrl.mu.Lock()
	// Also test pre-validation error wrapping when ValidateCoreConfig rejects config.
	badProtoInfo := &panel.NodeInfo{
		Id:       initInfo.Id,
		Type:     "unsupported-proto",
		Security: panel.None,
		Tag:      initInfo.Tag,
		Common:   invalidRouteInfo.Common,
	}
	preErr := ctrl.reloadInboundLocked(badProtoInfo)
	ctrl.mu.Unlock()
	if preErr == nil || !errors.Is(preErr, errInboundPreserved) {
		t.Fatalf("expected errInboundPreserved on bad reload config, got %v", preErr)
	}
	assertListening("after badProtoInfo reloadInboundLocked")

	// 3. Runtime AddNode bind failure (port already occupied): must roll back to goodPort and NOT trigger full reload.
	configMode.Store("occupied-port")
	if err := ctrl.nodeInfoMonitor(context.Background()); err != nil {
		t.Fatalf("nodeInfoMonitor(occupied-port) returned error: %v", err)
	}
	assertNoFullReload("occupied-port rollback")
	assertListening("after occupied-port rollback")
	ctrl.mu.Lock()
	gotPort := ctrl.info.Common.ServerPort
	ctrl.mu.Unlock()
	if gotPort != goodPort {
		t.Fatalf("expected rolled-back ServerPort=%d, got %d", goodPort, gotPort)
	}
}

func TestNodeStartCleansUpPreviouslyStartedControllersOnPartialFailure(t *testing.T) {
	limiter.Init()
	port1 := reserveFreeTCPPort(t)
	occupiedLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen occupied port: %v", err)
	}
	defer occupiedLn.Close()
	occupiedPort := occupiedLn.Addr().(*net.TCPAddr).Port

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		nodeID := r.URL.Query().Get("node_id")
		switch {
		case strings.HasSuffix(r.URL.Path, "/api/v2/server/config"):
			port := port1
			if nodeID == "2" {
				port = occupiedPort
			}
			_, _ = fmt.Fprintf(w, `{
				"protocol": "vless",
				"listen_ip": "127.0.0.1",
				"server_port": %d,
				"network": "tcp",
				"tls": 0
			}`, port)
		case strings.HasSuffix(r.URL.Path, "/api/v1/server/UniProxy/user"):
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"users":[]}`))
		case strings.HasSuffix(r.URL.Path, "/api/v1/server/UniProxy/alivelist"):
			_, _ = w.Write([]byte(`{"alive":[]}`))
		default:
			_, _ = w.Write([]byte(`{"data":true}`))
		}
	}))
	defer srv.Close()

	retry := 0
	cfgs := []conf.NodeConfig{
		{APIHost: srv.URL, NodeID: 1, Key: "k", Timeout: 5, RetryCount: &retry},
		{APIHost: srv.URL, NodeID: 2, Key: "k", Timeout: 5, RetryCount: &retry},
	}
	n, err := New(cfgs)
	if err != nil {
		t.Fatalf("node.New: %v", err)
	}

	c := conf.New()
	c.LogConfig.Level = "none"
	vc := vCore.New(c)
	vc.ReloadCh = make(chan struct{}, 1)
	if err := vc.Start(n.NodeInfos); err != nil {
		t.Fatalf("vc.Start: %v", err)
	}
	defer vc.Close()

	firstTag := n.NodeInfos[0].Tag
	if err := n.Start(cfgs, vc); err == nil {
		t.Fatalf("expected Node.Start to fail when controller[1] port is occupied")
	}

	// Verify controller[0] was closed: limiter removed, periodic tasks cleared, and port1 released.
	if _, err := limiter.GetLimiter(firstTag); err == nil {
		t.Fatalf("expected controller[0] limiter %q to be deleted after partial Start failure", firstTag)
	}
	n.controllers[0].mu.Lock()
	tasksAlive := n.controllers[0].nodeInfoMonitorPeriodic != nil || n.controllers[0].userReportPeriodic != nil
	n.controllers[0].mu.Unlock()
	if tasksAlive {
		t.Fatalf("expected controller[0] periodic tasks to be stopped after partial Start failure")
	}
	lnCheck, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port1))
	if err != nil {
		t.Fatalf("expected controller[0] inbound port %d to be released, listen failed: %v", port1, err)
	}
	_ = lnCheck.Close()
}
