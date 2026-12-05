package core

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	panel "github.com/wyx2685/v2node/api/v2board"
	"github.com/wyx2685/v2node/common/counter"
	"github.com/wyx2685/v2node/common/format"
	"github.com/wyx2685/v2node/conf"
	"github.com/wyx2685/v2node/core/app/dispatcher"
)

func mustTempCertPair(t *testing.T) (string, string) {
	t.Helper()
	dir := t.TempDir()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		Version:      3,
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		DNSNames:     []string{"localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certFile := filepath.Join(dir, "cert.pem")
	keyFile := filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0600); err != nil {
		t.Fatal(err)
	}
	return certFile, keyFile
}

func TestTrafficRollbackAndWindowTracking(t *testing.T) {
	vc := New(conf.New())
	vc.dispatcher = &dispatcher.DefaultDispatcher{}

	tag := "node-tr"
	email := format.UserTag(tag, "user-1")
	tc := counter.NewTrafficCounter()
	ts := tc.GetCounterWithUID(email, 88)
	vc.dispatcher.Counter.Store(tag, tc)

	up := &counter.XrayTrafficCounter{V: &ts.UpCounter, Window: &ts.WindowTraffic}
	down := &counter.XrayTrafficCounter{V: &ts.DownCounter, Window: &ts.WindowTraffic}
	up.Add(1500)
	down.Add(2500)

	// Window traffic stays decoupled from NodeReportMinTraffic threshold
	win := vc.ConsumeWindowTraffic(tag)
	if win[88] != 4000 {
		t.Fatalf("expected ConsumeWindowTraffic=4000, got %d", win[88])
	}
	if win2 := vc.ConsumeWindowTraffic(tag); len(win2) != 0 {
		t.Fatalf("expected second ConsumeWindowTraffic empty, got %+v", win2)
	}

	slice, rollbacks, err := vc.GetUserTrafficSlice(tag, 1)
	if err != nil || len(slice) != 1 || slice[0].UID != 88 || slice[0].Upload != 1500 || slice[0].Download != 2500 {
		t.Fatalf("unexpected GetUserTrafficSlice: %+v err=%v", slice, err)
	}
	if ts.UpCounter.Load() != 0 || ts.DownCounter.Load() != 0 {
		t.Fatalf("expected atomic Swap(0) after harvest")
	}

	vc.RollbackUserTraffic(tag, rollbacks)
	if ts.UpCounter.Load() != 1500 || ts.DownCounter.Load() != 2500 {
		t.Fatalf("expected rollback to restore 1500/2500, got %d/%d", ts.UpCounter.Load(), ts.DownCounter.Load())
	}
}

func TestBuildMemoryUserAllProtocols(t *testing.T) {
	u := &panel.UserInfo{Id: 1, Uuid: "11111111-1111-1111-1111-111111111111"}
	for _, protoName := range []string{"vmess", "vless", "trojan", "shadowsocks", "hysteria2", "tuic", "anytls"} {
		info := &panel.NodeInfo{
			Type: protoName,
			Common: &panel.CommonNode{
				Protocol: protoName,
				Cipher:   "aes-256-gcm",
				Flow:     "xtls-rprx-vision",
			},
		}
		mu, err := buildMemoryUser("tag1", u, info)
		if err != nil || mu == nil || mu.Account == nil {
			t.Fatalf("buildMemoryUser(%s) failed: %v", protoName, err)
		}
	}

	// Short SS-2022 UUID must return error instead of panicking with slice out of bounds
	ss2022Info := &panel.NodeInfo{
		Type: "shadowsocks",
		Common: &panel.CommonNode{
			Protocol:  "shadowsocks",
			Cipher:    "2022-blake3-aes-256-gcm",
			ServerKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		},
	}
	if _, err := buildMemoryUser("tag1", &panel.UserInfo{Id: 2, Uuid: "short"}, ss2022Info); err == nil {
		t.Fatalf("expected error on short SS-2022 key instead of panic")
	}
}

func TestDelUsersTombstoneAndAddUsersIdempotent(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	vc := New(conf.New())
	if err := vc.Start(nil); err != nil {
		t.Fatalf("V2Core.Start failed: %v", err)
	}
	defer func() { _ = vc.Close() }()

	tag := "test-vless-users"
	info := &panel.NodeInfo{
		Id:       9,
		Type:     "vless",
		Security: panel.None,
		Tag:      tag,
		Common: &panel.CommonNode{
			Protocol:   "vless",
			ListenIP:   "127.0.0.1",
			ServerPort: port,
			Network:    "tcp",
		},
	}
	if err := vc.AddNode(tag, info); err != nil {
		t.Fatalf("AddNode failed: %v", err)
	}

	u := panel.UserInfo{Id: 501, Uuid: "11111111-1111-1111-1111-111111111111"}
	added, err := vc.AddUsers(&AddUsersParams{Tag: tag, Users: []panel.UserInfo{u}, NodeInfo: info})
	if err != nil || added != 1 {
		t.Fatalf("first AddUsers failed: added=%d err=%v", added, err)
	}
	// Duplicate AddUsers must replace cleanly instead of failing with "already exists".
	added2, err := vc.AddUsers(&AddUsersParams{Tag: tag, Users: []panel.UserInfo{u}, NodeInfo: info})
	if err != nil || added2 != 1 {
		t.Fatalf("idempotent AddUsers failed: added=%d err=%v", added2, err)
	}

	// Idle user should not pre-allocate TrafficStorage in Counter until traffic arrives.
	var tc *counter.TrafficCounter
	if v, ok := vc.dispatcher.Counter.Load(tag); ok {
		tc = v.(*counter.TrafficCounter)
	}
	if tc != nil {
		if _, exists := tc.Counters.Load(format.UserTag(tag, u.Uuid)); exists {
			t.Fatalf("expected no pre-allocated TrafficStorage for idle user")
		}
	}

	// Record small sub-mintraffic bytes, delete user -> tombstone must ensure final harvest even below mintraffic!
	tObj := counter.NewTrafficCounter()
	ts := tObj.GetCounterWithUID(format.UserTag(tag, u.Uuid), u.Id)
	ts.UpCounter.Add(64)
	ts.DownCounter.Add(128)
	vc.dispatcher.Counter.Store(tag, tObj)

	if err := vc.DelUsers([]panel.UserInfo{u}, tag, info); err != nil {
		t.Fatalf("DelUsers failed: %v", err)
	}
	slice, _, err := vc.GetUserTrafficSlice(tag, 10) // mintraffic = 10 KB
	if err != nil || len(slice) != 1 || slice[0].UID != u.Id || slice[0].Upload != 64 || slice[0].Download != 128 {
		t.Fatalf("expected deleted user tombstone to flush sub-threshold traffic, got %+v err=%v", slice, err)
	}
	if _, stillPresent := tObj.Counters.Load(format.UserTag(tag, u.Uuid)); stillPresent {
		t.Fatalf("expected deleted user entry to be pruned after harvest")
	}
}
