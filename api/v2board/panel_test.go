package panel

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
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
	sidsFiltered := (TlsSettings{ShortIds: []string{"01234567", " ", ""}}).EffectiveShortIds()
	if !reflect.DeepEqual(sidsFiltered, []string{"01234567"}) {
		t.Fatalf("expected blank entries filtered out of ShortIds, got %#v", sidsFiltered)
	}
	sidsFallbackToSingle := (TlsSettings{ShortId: " 89abcdef ", ShortIds: []string{" ", ""}}).EffectiveShortIds()
	if !reflect.DeepEqual(sidsFallbackToSingle, []string{"89abcdef"}) {
		t.Fatalf("expected all-blank ShortIds to fall back to trimmed ShortId, got %#v", sidsFallbackToSingle)
	}
	sidsAllBlank := (TlsSettings{ShortId: "  ", ShortIds: []string{" ", ""}}).EffectiveShortIds()
	if !reflect.DeepEqual(sidsAllBlank, []string{""}) {
		t.Fatalf("expected all-blank ShortIds and ShortId to return [\"\"], got %#v", sidsAllBlank)
	}
	sidsMergedRotation := (TlsSettings{ShortId: " legacy01 ", ShortIds: []string{"new00002", "legacy01", ""}}).EffectiveShortIds()
	if !reflect.DeepEqual(sidsMergedRotation, []string{"new00002", "legacy01"}) {
		t.Fatalf("expected ShortIds and legacy ShortId merged & deduplicated for smooth rotation, got %#v", sidsMergedRotation)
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

func TestPHPEmptyArraySettingsAndMultiSANUnmarshaling(t *testing.T) {
	const phpPayload = `{
		"protocol": "vless",
		"listen_ip": "0.0.0.0",
		"server_port": 443,
		"network": "tcp",
		"network_settings": [],
		"tls": 0,
		"tls_settings": [],
		"encryption": "none",
		"encryption_settings": [],
		"padding_scheme": []
	}`
	var direct CommonNode
	if err := json.Unmarshal([]byte(phpPayload), &direct); err != nil {
		t.Fatalf("direct json.Unmarshal on PHP [] settings failed: %v", err)
	}
	if direct.NetworkSettings != nil {
		t.Fatalf("expected NetworkSettings normalized to nil for [], got %q", string(direct.NetworkSettings))
	}
	if direct.TlsSettings.CertMode != "" || direct.EncryptionSettings.Mode != "" {
		t.Fatalf("expected zero TlsSettings/EncSettings for [], got tls=%+v enc=%+v", direct.TlsSettings, direct.EncryptionSettings)
	}

	// Non-empty invalid arrays must still return an error.
	var bad CommonNode
	if err := json.Unmarshal([]byte(`{"protocol":"vless","tls_settings":[1,2]}`), &bad); err == nil {
		t.Fatalf("expected non-empty array in tls_settings to fail unmarshaling")
	}
	if err := json.Unmarshal([]byte(`{"protocol":"vless","encryption_settings":["bad"]}`), &bad); err == nil {
		t.Fatalf("expected non-empty array in encryption_settings to fail unmarshaling")
	}

	step := 0
	c, _ := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		step++
		if step == 1 {
			w.Header().Set("ETag", `"php-empty-1"`)
			_, _ = w.Write([]byte(phpPayload))
			return
		}
		w.Header().Set("ETag", `"multi-san-2"`)
		_, _ = w.Write([]byte(`{
			"protocol": "trojan",
			"listen_ip": "0.0.0.0",
			"server_port": 443,
			"tls": 1,
			"network": "ws",
			"network_settings": [ ],
			"tls_settings": {
				"cert_mode": "dns",
				"server_names": ["a.example.com", " b.example.com ", ""]
			},
			"encryption_settings": null
		}`))
	})

	info1, err := c.GetNodeInfo(context.Background())
	if err != nil {
		t.Fatalf("GetNodeInfo on PHP [] payload failed: %v", err)
	}
	if info1.Common.NetworkSettings != nil {
		t.Fatalf("expected nil NetworkSettings from GetNodeInfo, got %s", string(info1.Common.NetworkSettings))
	}

	info2, err := c.GetNodeInfo(context.Background())
	if err != nil {
		t.Fatalf("GetNodeInfo step 2 failed: %v", err)
	}
	if info2.Common.CertInfo.CertDomain != "a.example.com" {
		t.Fatalf("expected primary CertDomain=a.example.com, got %q", info2.Common.CertInfo.CertDomain)
	}
	wantDomains := []string{"a.example.com", "b.example.com"}
	if !reflect.DeepEqual(info2.Common.CertInfo.CertDomains, wantDomains) {
		t.Fatalf("expected CertDomains=%v, got %v", wantDomains, info2.Common.CertInfo.CertDomains)
	}
}

func TestGetUserListHTTP200LegacyFallbackConcurrentAndPreconfiguredQuery(t *testing.T) {
	c, _ := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		tokens := r.URL.Query()["token"]
		if len(tokens) > 1 {
			t.Errorf("duplicate token query param: %v", tokens)
		}
		if len(tokens) == 0 || tokens[0] != "secret-node-key" {
			// Legacy panel returning HTTP 200 JSON error on missing query token
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"fail","message":"token is null"}`))
			return
		}
		switch {
		case strings.HasSuffix(r.URL.Path, "/user"):
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"users":[{"id":9,"uuid":"99999999-9999-9999-9999-999999999999","speed_limit":0,"device_limit":0}]}`))
		case strings.HasSuffix(r.URL.Path, "/alivelist"):
			_, _ = w.Write([]byte(`{"alive":{"9":1}}`))
		case strings.HasSuffix(r.URL.Path, "/push"), strings.HasSuffix(r.URL.Path, "/alive"):
			_, _ = w.Write([]byte(`{"data":true}`))
		default:
			_, _ = w.Write([]byte(`{"protocol":"vless","listen_ip":"0.0.0.0","server_port":443,"tls":0,"tls_settings":[],"network_settings":[],"encryption_settings":[]}`))
		}
	})

	// Test HTTP 200 {"status":"fail","message":"token is null"} fallback on GetUserList first,
	// while racing concurrent API requests to exercise atomic legacyTokenActive under -race.
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	wg.Add(4)
	go func() {
		defer wg.Done()
		users, err := c.GetUserList(context.Background())
		if err != nil {
			errs <- err
			return
		}
		if len(users) != 1 || users[0].Id != 9 {
			errs <- errors.New("unexpected user list after HTTP 200 legacy fallback")
		}
	}()
	go func() {
		defer wg.Done()
		if _, err := c.GetUserAlive(context.Background()); err != nil {
			errs <- err
		}
	}()
	go func() {
		defer wg.Done()
		if _, err := c.GetNodeInfo(context.Background()); err != nil {
			errs <- err
		}
	}()
	go func() {
		defer wg.Done()
		if err := c.ReportNodeOnlineUsers(context.Background(), &map[int][]string{9: {"1.1.1.1"}}); err != nil {
			errs <- err
		}
	}()
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent legacy fallback error: %v", err)
	}

	// Verify LegacyTokenQuery: true sends exactly one token query parameter without duplication.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tokens := r.URL.Query()["token"]
		if len(tokens) != 1 || tokens[0] != "pre-key" {
			t.Errorf("expected single token=pre-key query param, got %v", tokens)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(`{"alive":[]}`))
	}))
	t.Cleanup(srv.Close)
	retry := 0
	preClient, err := New(&conf.NodeConfig{
		APIHost:          srv.URL,
		NodeID:           3,
		Key:              "pre-key",
		RetryCount:       &retry,
		LegacyTokenQuery: true,
	})
	if err != nil {
		t.Fatalf("New(LegacyTokenQuery=true) failed: %v", err)
	}
	if _, err := preClient.GetUserAlive(context.Background()); err != nil {
		t.Fatalf("GetUserAlive with LegacyTokenQuery=true failed: %v", err)
	}
}

func TestReportUserTrafficAccumulatesDuplicateUID(t *testing.T) {
	var gotPayload map[string][]int64
	c, _ := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read push body: %v", err)
		}
		if err := json.Unmarshal(raw, &gotPayload); err != nil {
			t.Errorf("unmarshal push body: %v", err)
		}
		_, _ = w.Write([]byte(`{"data":true}`))
	})

	err := c.ReportUserTraffic(context.Background(), []UserTraffic{
		{UID: 42, Upload: 1000, Download: 2000},
		{UID: 7, Upload: 50, Download: 60},
		{UID: 42, Upload: 350, Download: 650},
	})
	if err != nil {
		t.Fatalf("ReportUserTraffic failed: %v", err)
	}
	if !reflect.DeepEqual(gotPayload["42"], []int64{1350, 2650}) {
		t.Fatalf("expected accumulated UID 42 traffic [1350 2650], got %v", gotPayload["42"])
	}
	if !reflect.DeepEqual(gotPayload["7"], []int64{50, 60}) {
		t.Fatalf("expected UID 7 traffic [50 60], got %v", gotPayload["7"])
	}
}
