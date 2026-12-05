package panel

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/wyx2685/v2node/conf"
)

func testClient(t *testing.T, handler http.HandlerFunc) (*Client, *httptest.Server) {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	retry := 0
	c, err := New(&conf.NodeConfig{
		APIHost:    srv.URL,
		NodeID:     7,
		Key:        "secret-node-key",
		Timeout:    5,
		RetryCount: &retry,
	})
	if err != nil {
		t.Fatalf("New client failed: %v", err)
	}
	return c, srv
}

func TestHeaderAuthAndLegacyFallback(t *testing.T) {
	var calls atomic.Int32
	c, _ := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		if n == 1 {
			if got := r.Header.Get("X-Server-Token"); got != "secret-node-key" {
				t.Errorf("expected X-Server-Token header, got %q", got)
			}
			if got := r.URL.Query().Get("token"); got != "" {
				t.Errorf("expected no query token by default, got %q", got)
			}
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"message":"token is null"}`))
			return
		}
		if got := r.URL.Query().Get("token"); got != "secret-node-key" {
			t.Errorf("expected legacy fallback query token, got %q", got)
		}
		w.Header().Set("ETag", `"v1"`)
		_, _ = w.Write([]byte(`{"protocol":"vless","listen_ip":"0.0.0.0","server_port":443,"tls":2,"tls_settings":{"xver":0,"server_port":443,"alpn":"h2,http/1.1"}}`))
	})

	info, err := c.GetNodeInfo(context.Background())
	if err != nil {
		t.Fatalf("GetNodeInfo failed after fallback: %v", err)
	}
	if info == nil || info.Type != "vless" || info.PullInterval == 0 {
		t.Fatalf("unexpected info: %+v", info)
	}
	if got := calls.Load(); got != 2 {
		t.Fatalf("expected 2 HTTP calls (header then legacy fallback), got %d", got)
	}
}

func TestGetNodeInfoFlexibleTypesAndStatusValidation(t *testing.T) {
	var failNext atomic.Bool
	failNext.Store(false)
	var step atomic.Int32

	c, _ := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Server-Token") != "secret-node-key" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if failNext.Load() {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`server error`))
			return
		}
		s := step.Add(1)
		if s == 1 {
			w.Header().Set("ETag", `"etag-node-1"`)
			_, _ = w.Write([]byte(`{
				"protocol": "trojan",
				"listen_ip": "0.0.0.0",
				"server_port": 443,
				"tls": 1,
				"tls_settings": {
					"server_name": "example.com",
					"xver": "1",
					"server_port": 443,
					"reject_unknown_sni": 1,
					"alpn": ["h2", "http/1.1"],
					"ech": "custom",
					"ech_key": "abc=="
				}
			}`))
			return
		}
		if inm := r.Header.Get("If-None-Match"); inm != `"etag-node-1"` {
			t.Errorf("expected ETag header preserved across 500 error, got %q", inm)
		}
		w.WriteHeader(http.StatusNotModified)
	})

	info, err := c.GetNodeInfo(context.Background())
	if err != nil {
		t.Fatalf("GetNodeInfo step 1 error: %v", err)
	}
	if uint64(info.Common.TlsSettings.Xver) != 1 {
		t.Fatalf("expected Xver=1, got %d", info.Common.TlsSettings.Xver)
	}
	if len(info.Common.TlsSettings.Alpn) != 2 || info.Common.TlsSettings.Alpn[0] != "h2" {
		t.Fatalf("expected ALPN parsed, got %+v", info.Common.TlsSettings.Alpn)
	}
	if !info.Common.CertInfo.RejectUnknownSni {
		t.Fatalf("expected RejectUnknownSni=true")
	}

	failNext.Store(true)
	if _, err := c.GetNodeInfo(context.Background()); err == nil {
		t.Fatalf("expected error on 500 response")
	}

	failNext.Store(false)
	info2, err := c.GetNodeInfo(context.Background())
	if err != nil || info2 != nil {
		t.Fatalf("expected (nil, nil) on 304, got (%+v, %v)", info2, err)
	}
}

func TestGetUserList304VsEmptyVsError(t *testing.T) {
	mode := "nonempty"
	c, _ := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		switch mode {
		case "nonempty":
			w.Header().Set("ETag", `"u1"`)
			_, _ = w.Write([]byte(`{"users":[{"id":1,"uuid":"11111111-1111-1111-1111-111111111111","speed_limit":10,"device_limit":2}]}`))
		case "304":
			if r.Header.Get("If-None-Match") != `"u1"` {
				t.Errorf("unexpected If-None-Match: %q", r.Header.Get("If-None-Match"))
			}
			w.WriteHeader(http.StatusNotModified)
		case "empty":
			w.Header().Set("ETag", `"u2"`)
			_, _ = w.Write([]byte(`{"users":[]}`))
		case "502":
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write([]byte(`bad gateway`))
		}
	})

	users, err := c.GetUserList(context.Background())
	if err != nil || len(users) != 1 {
		t.Fatalf("expected 1 user, got len=%d err=%v", len(users), err)
	}

	mode = "304"
	users, err = c.GetUserList(context.Background())
	if !errors.Is(err, ErrUserListNotModified) {
		t.Fatalf("expected ErrUserListNotModified on 304, got users=%v err=%v", users, err)
	}

	mode = "empty"
	users, err = c.GetUserList(context.Background())
	if err != nil || users == nil || len(users) != 0 {
		t.Fatalf("expected empty non-nil slice and nil err on 200 empty list, got users=%#v err=%v", users, err)
	}

	mode = "502"
	if _, err := c.GetUserList(context.Background()); err == nil || !strings.Contains(err.Error(), "502") {
		t.Fatalf("expected 502 error, got %v", err)
	}
}

func TestAliveAndReportStatusValidation(t *testing.T) {
	statusCode := 200
	body := `{"alive":[]}`
	c, _ := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/push") || strings.HasSuffix(r.URL.Path, "/alive") {
			w.WriteHeader(statusCode)
			_, _ = w.Write([]byte(body))
			return
		}
		w.WriteHeader(statusCode)
		_, _ = w.Write([]byte(body))
	})

	alive, err := c.GetUserAlive(context.Background())
	if err != nil || len(alive) != 0 {
		t.Fatalf("expected empty alive map for PHP [], got %+v err=%v", alive, err)
	}

	body = `{"alive":{"10":2}}`
	alive, err = c.GetUserAlive(context.Background())
	if err != nil || alive[10] != 2 {
		t.Fatalf("expected alive[10]=2, got %+v err=%v", alive, err)
	}

	statusCode = 500
	body = `error`
	if _, err := c.GetUserAlive(context.Background()); err == nil {
		t.Fatalf("expected error from GetUserAlive on 500")
	}
	if err := c.ReportUserTraffic(context.Background(), []UserTraffic{{UID: 1, Upload: 100, Download: 200}}); err == nil {
		t.Fatalf("expected error from ReportUserTraffic on 500")
	}
	statusCode = 200
	body = `{"status":"fail","message":"invalid token"}`
	if err := c.ReportNodeOnlineUsers(context.Background(), &map[int][]string{1: {"1.2.3.4"}}); err == nil {
		t.Fatalf("expected error when panel returns status:fail JSON")
	}
	body = `{"data":true}`
	if err := c.ReportUserTraffic(context.Background(), []UserTraffic{{UID: 1, Upload: 100, Download: 200}}); err != nil {
		t.Fatalf("expected success on 200 data:true, got %v", err)
	}
	_ = json.Marshal
}

func TestParseDNSEnvAndEffectiveShortIds(t *testing.T) {
	parsed := ParseDNSEnv("DNSPOD_API_KEY=12345,abcdef\nCLOUDFLARE_DNS_API_TOKEN='tok1';ALICLOUD_ACCESS_KEY=\"ak1\",CF_Token=tok2")
	if parsed["DNSPOD_API_KEY"] != "12345,abcdef" {
		t.Fatalf("expected DNSPOD_API_KEY comma value preserved, got %q", parsed["DNSPOD_API_KEY"])
	}
	if parsed["CLOUDFLARE_DNS_API_TOKEN"] != "tok1" || parsed["ALICLOUD_ACCESS_KEY"] != "ak1" || parsed["CF_Token"] != "tok2" {
		t.Fatalf("unexpected ParseDNSEnv output: %+v", parsed)
	}

	sidsEmpty := (TlsSettings{}).EffectiveShortIds()
	if len(sidsEmpty) != 1 || sidsEmpty[0] != "" {
		t.Fatalf("expected empty ShortId to yield [\"\"], got %#v", sidsEmpty)
	}
	sidsSingle := (TlsSettings{ShortId: "abcd"}).EffectiveShortIds()
	if len(sidsSingle) != 1 || sidsSingle[0] != "abcd" {
		t.Fatalf("expected ShortId=abcd, got %#v", sidsSingle)
	}
}

func TestGetUserListNullAndManagedCertContainment(t *testing.T) {
	step := 0
	c, _ := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/user") {
			w.Header().Set("ETag", `"null-users"`)
			_, _ = w.Write([]byte(`{"users":null}`))
			return
		}
		step++
		w.Header().Set("ETag", `"node-contain"`)
		_, _ = w.Write([]byte(`{
			"protocol": "trojan",
			"listen_ip": "0.0.0.0",
			"server_port": 443,
			"tls": 1,
			"tls_settings": {
				"cert_mode": "remote",
				"cert_file": "../../etc/passwd",
				"key_file": "/root/.ssh/id_rsa",
				"cert": "C",
				"key": "K"
			}
		}`))
	})

	users, err := c.GetUserList(context.Background())
	if err != nil || users == nil || len(users) != 0 {
		t.Fatalf("expected non-nil empty users slice on users:null, got users=%#v err=%v", users, err)
	}

	info, err := c.GetNodeInfo(context.Background())
	if err != nil {
		t.Fatalf("GetNodeInfo failed: %v", err)
	}
	if !isWithinDir(defaultCertStorageDir, info.Common.CertInfo.CertFile) || !isWithinDir(defaultCertStorageDir, info.Common.CertInfo.KeyFile) {
		t.Fatalf("expected traversal cert/key paths to fall back inside %s, got cert=%q key=%q",
			defaultCertStorageDir, info.Common.CertInfo.CertFile, info.Common.CertInfo.KeyFile)
	}
	if filepath.Base(info.Common.CertInfo.CertFile) != "passwd" && !strings.HasSuffix(info.Common.CertInfo.CertFile, ".cer") {
		t.Fatalf("unexpected fallback cert path: %q", info.Common.CertInfo.CertFile)
	}
}
