package reality

import (
	"bufio"
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	gotls "crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"net"
	"net/http"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	utls "github.com/refraction-networking/utls"
)

const testMockSNI = "mock.reality.local"
const testMockOriginBody = "MOCK-ORIGIN-OK"

type mockOriginServer struct {
	addr     string
	certPool *x509.CertPool
	cert     gotls.Certificate
	ln       net.Listener
	srv      *http.Server
}

func startMockOriginServer(t *testing.T) *mockOriginServer {
	t.Helper()

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate origin key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1001),
		Subject: pkix.Name{
			CommonName: testMockSNI,
			// Pad org field so coalesced TLS 1.3 server handshake flight exceeds 512B
			// and is strictly larger than REALITY's temporary Ed25519 certificate.
			Organization: []string{strings.Repeat("MockOriginCertPadding", 30)},
		},
		DNSNames:              []string{testMockSNI},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create origin cert: %v", err)
	}
	parsedCert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse origin cert: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(parsedCert)

	tlsCert := gotls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
		Leaf:        parsedCert,
	}
	tlsCfg := &gotls.Config{
		Certificates: []gotls.Certificate{tlsCert},
		MinVersion:   gotls.VersionTLS13,
		MaxVersion:   gotls.VersionTLS13,
		NextProtos:   []string{"http/1.1"},
	}

	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock origin: %v", err)
	}
	tlsLn := gotls.NewListener(rawLn, tlsCfg)

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, testMockOriginBody)
	})
	srv := &http.Server{Handler: mux}
	go func() {
		_ = srv.Serve(tlsLn)
	}()

	m := &mockOriginServer{
		addr:     rawLn.Addr().String(),
		certPool: pool,
		cert:     tlsCert,
		ln:       tlsLn,
		srv:      srv,
	}
	t.Cleanup(func() {
		_ = srv.Close()
		_ = tlsLn.Close()
	})
	return m
}

type realityServerFixture struct {
	addr     string
	ln       net.Listener
	privKey  *ecdh.PrivateKey
	pubKey   []byte
	shortID  [8]byte
	config   *Config
	origin   *mockOriginServer
	accepted chan *Conn
	srvErrs  chan error
	wg       sync.WaitGroup
}

func startRealityServerFixture(t *testing.T, origin *mockOriginServer, mutateCfg func(*Config)) *realityServerFixture {
	t.Helper()

	privKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate x25519 key: %v", err)
	}
	var shortID [8]byte
	copy(shortID[:], []byte{0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0})

	var dialer net.Dialer
	cfg := &Config{
		DialContext:            dialer.DialContext,
		Type:                   "tcp",
		Dest:                   origin.addr,
		ServerNames:            map[string]bool{testMockSNI: true},
		PrivateKey:             privKey,
		MaxTimeDiff:            60 * time.Second,
		ShortIds:               map[[8]byte]bool{shortID: true},
		SessionTicketsDisabled: true,
		RootCAs:                origin.certPool,
	}
	if mutateCfg != nil {
		mutateCfg(cfg)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen reality server: %v", err)
	}

	f := &realityServerFixture{
		addr:     ln.Addr().String(),
		ln:       ln,
		privKey:  privKey,
		pubKey:   privKey.PublicKey().Bytes(),
		shortID:  shortID,
		config:   cfg,
		origin:   origin,
		accepted: make(chan *Conn, 64),
		srvErrs:  make(chan error, 64),
	}

	f.wg.Add(1)
	go func() {
		defer f.wg.Done()
		for {
			rawConn, err := ln.Accept()
			if err != nil {
				return
			}
			f.wg.Add(1)
			go func(c net.Conn) {
				defer f.wg.Done()
				rc, err := Server(context.Background(), c, cfg)
				if err != nil {
					select {
					case f.srvErrs <- err:
					default:
					}
					return
				}
				select {
				case f.accepted <- rc:
				default:
					_ = rc.Close()
				}
			}(rawConn)
		}
	}()

	t.Cleanup(func() {
		_ = ln.Close()
		f.wg.Wait()
	})
	return f
}

// recordingConn captures all raw bytes written by client or received from server.
type recordingConn struct {
	net.Conn
	mu      sync.Mutex
	written bytes.Buffer
	read    bytes.Buffer
}

func (r *recordingConn) Write(p []byte) (int, error) {
	n, err := r.Conn.Write(p)
	if n > 0 {
		r.mu.Lock()
		r.written.Write(p[:n])
		r.mu.Unlock()
	}
	return n, err
}

func (r *recordingConn) Read(p []byte) (int, error) {
	n, err := r.Conn.Read(p)
	if n > 0 {
		r.mu.Lock()
		r.read.Write(p[:n])
		r.mu.Unlock()
	}
	return n, err
}

func (r *recordingConn) WrittenBytes() []byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	return bytes.Clone(r.written.Bytes())
}

func (r *recordingConn) ReadBytes() []byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	return bytes.Clone(r.read.Bytes())
}

type testClientResult struct {
	uConn          *utls.UConn
	recorder       *recordingConn
	realityAuthed  bool
	originVerified bool
	peerCert       *x509.Certificate
	clientHelloRaw []byte
}

type realityClientHelloTemplate struct {
	hello        utls.PubClientHelloMsg
	keyShareKeys utls.KeySharePrivateKeys
	authKey      []byte
	rawHello     []byte
}

func buildRealityClientHelloTemplate(
	t *testing.T,
	serverPubKey []byte,
	shortID [8]byte,
	clientTime time.Time,
	alpn []string,
) *realityClientHelloTemplate {
	t.Helper()

	dummyClient, dummyServer := net.Pipe()
	defer dummyClient.Close()
	defer dummyServer.Close()

	uConn := utls.UClient(dummyClient, &utls.Config{
		ServerName:             testMockSNI,
		NextProtos:             alpn,
		InsecureSkipVerify:     true,
		SessionTicketsDisabled: true,
	}, utls.HelloGolang)
	if err := uConn.BuildHandshakeState(); err != nil {
		t.Fatalf("BuildHandshakeState: %v", err)
	}

	hello := uConn.HandshakeState.Hello
	hello.SessionId = make([]byte, 32)
	raw, err := hello.Marshal()
	if err != nil {
		t.Fatalf("Marshal ClientHello: %v", err)
	}
	hello.Raw = raw
	copy(hello.Raw[39:], hello.SessionId)
	hello.SessionId[0] = 1
	hello.SessionId[1] = 8
	hello.SessionId[2] = 24
	hello.SessionId[3] = 0
	binary.BigEndian.PutUint32(hello.SessionId[4:], uint32(clientTime.Unix()))
	copy(hello.SessionId[8:], shortID[:])

	pubKey, err := ecdh.X25519().NewPublicKey(serverPubKey)
	if err != nil {
		t.Fatalf("NewPublicKey: %v", err)
	}
	ecdhe := uConn.HandshakeState.State13.KeyShareKeys.Ecdhe
	if ecdhe == nil {
		ecdhe = uConn.HandshakeState.State13.KeyShareKeys.MlkemEcdhe
	}
	if ecdhe == nil {
		t.Fatal("no TLS 1.3 ECDHE key share")
	}
	shared, err := ecdhe.ECDH(pubKey)
	if err != nil {
		t.Fatalf("ECDH: %v", err)
	}
	authKey, err := hkdf.Key(sha256.New, shared, hello.Random[:20], "REALITY", 32)
	if err != nil {
		t.Fatalf("hkdf: %v", err)
	}
	block, err := aes.NewCipher(authKey)
	if err != nil {
		t.Fatalf("aes: %v", err)
	}
	aeadCipher, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatalf("gcm: %v", err)
	}
	aeadCipher.Seal(hello.SessionId[:0], hello.Random[20:], hello.SessionId[:16], hello.Raw)
	copy(hello.Raw[39:], hello.SessionId)

	tpl := &realityClientHelloTemplate{
		hello:        *hello,
		keyShareKeys: *uConn.HandshakeState.State13.KeyShareKeys,
		authKey:      bytes.Clone(authKey),
		rawHello:     bytes.Clone(hello.Raw),
	}
	return tpl
}

func dialRealityWithTemplate(
	t *testing.T,
	serverAddr string,
	originCertPool *x509.CertPool,
	tpl *realityClientHelloTemplate,
) (*testClientResult, error) {
	t.Helper()

	rawConn, err := net.DialTimeout("tcp", serverAddr, 5*time.Second)
	if err != nil {
		return nil, err
	}
	rec := &recordingConn{Conn: rawConn}
	res := &testClientResult{
		recorder:       rec,
		clientHelloRaw: bytes.Clone(tpl.rawHello),
	}

	utlsCfg := &utls.Config{
		ServerName:             testMockSNI,
		NextProtos:             append([]string(nil), tpl.hello.AlpnProtocols...),
		InsecureSkipVerify:     true,
		SessionTicketsDisabled: true,
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return errors.New("no peer certs")
			}
			cert, err := x509.ParseCertificate(rawCerts[0])
			if err != nil {
				return err
			}
			res.peerCert = cert
			if pub, ok := cert.PublicKey.(ed25519.PublicKey); ok {
				h := hmac.New(sha512.New, tpl.authKey)
				h.Write(pub)
				if bytes.Equal(h.Sum(nil), cert.Signature) {
					res.realityAuthed = true
					return nil
				}
			}
			if originCertPool != nil {
				if _, err := cert.Verify(x509.VerifyOptions{
					DNSName: testMockSNI,
					Roots:   originCertPool,
				}); err == nil {
					res.originVerified = true
					return nil
				} else {
					return err
				}
			}
			return nil
		},
	}

	uConn := utls.UClient(rec, utlsCfg, utls.HelloGolang)
	if err := uConn.BuildHandshakeState(); err != nil {
		_ = rawConn.Close()
		return nil, err
	}

	helloCopy := tpl.hello
	helloCopy.Raw = bytes.Clone(tpl.rawHello)
	helloCopy.Random = bytes.Clone(tpl.hello.Random)
	helloCopy.SessionId = bytes.Clone(tpl.hello.SessionId)
	keysCopy := tpl.keyShareKeys
	uConn.HandshakeState.Hello = &helloCopy
	uConn.HandshakeState.State13.KeyShareKeys = &keysCopy

	_ = rawConn.SetDeadline(time.Now().Add(5 * time.Second))
	if err := uConn.Handshake(); err != nil {
		_ = rawConn.Close()
		return res, err
	}
	_ = rawConn.SetDeadline(time.Time{})
	res.uConn = uConn
	return res, nil
}

func dialRealityTestClient(
	t *testing.T,
	serverAddr string,
	serverPubKey []byte,
	shortID [8]byte,
	originCertPool *x509.CertPool,
	clientTime time.Time,
	_ []byte,
	alpn []string,
) (*testClientResult, error) {
	t.Helper()
	tpl := buildRealityClientHelloTemplate(t, serverPubKey, shortID, clientTime, alpn)
	return dialRealityWithTemplate(t, serverAddr, originCertPool, tpl)
}

func doHTTPGetOverConn(conn net.Conn) (int, string, error) {
	req := fmt.Sprintf("GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", testMockSNI)
	if _, err := io.WriteString(conn, req); err != nil {
		return 0, "", err
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return resp.StatusCode, "", err
	}
	return resp.StatusCode, string(body), nil
}

func makeDeterministicSeed(tag byte) []byte {
	seed := make([]byte, 4096)
	for i := range seed {
		seed[i] = byte((i*31 + int(tag)*17 + 7) & 0xff)
	}
	return seed
}

func TestRealityHandshakeAndSilentReplayFallback(t *testing.T) {
	origin := startMockOriginServer(t)
	fix := startRealityServerFixture(t, origin, nil)

	// Pre-seed detection cache for alpn=1 (http/1.1) so this test isolates handshake + anti-replay.
	key := detectKey(origin.addr, testMockSNI, 1)
	GlobalPostHandshakeRecordsLens.Store(key, []int{})
	GlobalMaxCSSMsgCount.Store(key, 16)
	t.Cleanup(func() {
		GlobalPostHandshakeRecordsLens.Delete(key)
		GlobalMaxCSSMsgCount.Delete(key)
		detectEntries.Delete(key)
	})

	fixedTime := time.Now().Truncate(time.Second)
	tpl1 := buildRealityClientHelloTemplate(t, fix.pubKey, fix.shortID, fixedTime, []string{"http/1.1"})

	// 1. First connection with valid ClientHello MUST authenticate as REALITY.
	c1, err := dialRealityWithTemplate(t, fix.addr, origin.certPool, tpl1)
	if err != nil {
		t.Fatalf("first REALITY handshake failed: %v", err)
	}
	defer c1.uConn.Close()
	if !c1.realityAuthed || c1.originVerified {
		t.Fatalf("expected REALITY auth on first handshake, got realityAuthed=%v originVerified=%v", c1.realityAuthed, c1.originVerified)
	}

	var srvConn *Conn
	select {
	case srvConn = <-fix.accepted:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for server REALITY Conn")
	}
	defer srvConn.Close()

	// Verify bidirectional app data works on authenticated REALITY conn.
	go func() {
		buf := make([]byte, 32)
		n, rerr := srvConn.Read(buf)
		if rerr == nil {
			_, _ = srvConn.Write(append([]byte("echo:"), buf[:n]...))
		}
	}()
	if _, err := c1.uConn.Write([]byte("ping")); err != nil {
		t.Fatalf("write over REALITY conn: %v", err)
	}
	respBuf := make([]byte, 32)
	n, err := c1.uConn.Read(respBuf)
	if err != nil {
		t.Fatalf("read over REALITY conn: %v", err)
	}
	if string(respBuf[:n]) != "echo:ping" {
		t.Fatalf("unexpected REALITY payload: %q", string(respBuf[:n]))
	}

	// 2. Replay the EXACT same ClientHello (bit-for-bit identical wire ClientHello):
	// MUST silently fall back to Mock Origin with 0 RST, real origin certificate, and HTTP 200 OK.
	c2, err := dialRealityWithTemplate(t, fix.addr, origin.certPool, tpl1)
	if err != nil {
		t.Fatalf("replayed ClientHello should transparently complete TLS with origin, got err: %v", err)
	}
	defer c2.uConn.Close()

	wirePrefixLen := 5 + len(tpl1.rawHello)
	w1 := c1.recorder.WrittenBytes()
	w2 := c2.recorder.WrittenBytes()
	if len(w1) < wirePrefixLen || len(w2) < wirePrefixLen || !bytes.Equal(w1[:wirePrefixLen], w2[:wirePrefixLen]) {
		t.Fatal("test bug: wire ClientHello bytes differed between original and replay")
	}
	if c2.realityAuthed {
		t.Fatal("replayed ClientHello MUST NOT authenticate as REALITY")
	}
	if !c2.originVerified {
		t.Fatal("replayed ClientHello MUST receive and verify Mock Origin's real certificate")
	}
	status, body, err := doHTTPGetOverConn(c2.uConn)
	if err != nil {
		t.Fatalf("HTTP GET over replayed fallback conn failed: %v", err)
	}
	if status != http.StatusOK || body != testMockOriginBody {
		t.Fatalf("unexpected fallback HTTP response: status=%d body=%q", status, body)
	}

	// 3. Fresh ClientHello with different entropy MUST still succeed as REALITY.
	c3, err := dialRealityTestClient(t, fix.addr, fix.pubKey, fix.shortID, origin.certPool, fixedTime, nil, []string{"http/1.1"})
	if err != nil {
		t.Fatalf("fresh REALITY handshake after replay failed: %v", err)
	}
	defer c3.uConn.Close()
	if !c3.realityAuthed {
		t.Fatal("expected fresh ClientHello to authenticate as REALITY")
	}
	select {
	case sc := <-fix.accepted:
		_ = sc.Close()
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for fresh server REALITY Conn")
	}

	// 4. Verify DisableAntiReplay opt-out still works for specialized tests.
	fixNoReplay := startRealityServerFixture(t, origin, func(cfg *Config) {
		cfg.DisableAntiReplay = true
	})
	tplOptOut := buildRealityClientHelloTemplate(t, fixNoReplay.pubKey, fixNoReplay.shortID, fixedTime, []string{"http/1.1"})
	for attempt := 1; attempt <= 2; attempt++ {
		c, err := dialRealityWithTemplate(t, fixNoReplay.addr, origin.certPool, tplOptOut)
		if err != nil {
			t.Fatalf("DisableAntiReplay attempt %d failed: %v", attempt, err)
		}
		if !c.realityAuthed {
			t.Fatalf("DisableAntiReplay attempt %d expected REALITY auth", attempt)
		}
		_ = c.uConn.Close()
		select {
		case sc := <-fixNoReplay.accepted:
			_ = sc.Close()
		case <-time.After(3 * time.Second):
			t.Fatalf("DisableAntiReplay attempt %d timed out waiting for server conn", attempt)
		}
	}
}

func TestRealityConcurrentReplayRace(t *testing.T) {
	origin := startMockOriginServer(t)
	fix := startRealityServerFixture(t, origin, nil)

	key := detectKey(origin.addr, testMockSNI, 1)
	GlobalPostHandshakeRecordsLens.Store(key, []int{})
	GlobalMaxCSSMsgCount.Store(key, 16)
	t.Cleanup(func() {
		GlobalPostHandshakeRecordsLens.Delete(key)
		GlobalMaxCSSMsgCount.Delete(key)
		detectEntries.Delete(key)
	})

	const workers = 10
	fixedTime := time.Now().Truncate(time.Second)
	sharedTpl := buildRealityClientHelloTemplate(t, fix.pubKey, fix.shortID, fixedTime, []string{"http/1.1"})

	var (
		wg             sync.WaitGroup
		realityWins    atomic.Int32
		originFallback atomic.Int32
		startGate      = make(chan struct{})
	)

	// Drain accepted server conns cleanly.
	stopDrain := make(chan struct{})
	doneDrain := make(chan struct{})
	go func() {
		defer close(doneDrain)
		for {
			select {
			case sc := <-fix.accepted:
				_ = sc.Close()
			case <-stopDrain:
				return
			}
		}
	}()

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-startGate
			res, err := dialRealityWithTemplate(t, fix.addr, origin.certPool, sharedTpl)
			if err != nil {
				t.Errorf("concurrent replay client error: %v", err)
				return
			}
			defer res.uConn.Close()
			if res.realityAuthed {
				realityWins.Add(1)
				return
			}
			if !res.originVerified {
				t.Errorf("expected origin cert verification on replay fallback")
				return
			}
			status, body, herr := doHTTPGetOverConn(res.uConn)
			if herr != nil || status != http.StatusOK || body != testMockOriginBody {
				t.Errorf("fallback HTTP failed: status=%d body=%q err=%v", status, body, herr)
				return
			}
			originFallback.Add(1)
		}()
	}

	close(startGate)
	wg.Wait()
	close(stopDrain)
	<-doneDrain

	if got := realityWins.Load(); got != 1 {
		t.Fatalf("expected exactly 1 REALITY auth win under concurrent replay, got %d", got)
	}
	if got := originFallback.Load(); got != workers-1 {
		t.Fatalf("expected %d silent origin fallbacks, got %d", workers-1, got)
	}
}

func TestRealityExpiredClientHelloSilentFallback(t *testing.T) {
	origin := startMockOriginServer(t)
	fix := startRealityServerFixture(t, origin, func(cfg *Config) {
		cfg.MaxTimeDiff = 60 * time.Second
	})

	cases := []struct {
		name   string
		offset time.Duration
		seed   byte
	}{
		{name: "past_expired", offset: -120 * time.Second, seed: 11},
		{name: "future_expired", offset: 120 * time.Second, seed: 12},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clientTime := time.Now().Add(tc.offset)
			res, err := dialRealityTestClient(t, fix.addr, fix.pubKey, fix.shortID, origin.certPool, clientTime, makeDeterministicSeed(tc.seed), []string{"http/1.1"})
			if err != nil {
				t.Fatalf("expired ClientHello should silently fall back to origin, got err: %v", err)
			}
			defer res.uConn.Close()
			if res.realityAuthed {
				t.Fatal("expired ClientHello MUST NOT authenticate as REALITY")
			}
			if !res.originVerified {
				t.Fatal("expired ClientHello MUST verify origin real certificate")
			}
			status, body, err := doHTTPGetOverConn(res.uConn)
			if err != nil {
				t.Fatalf("HTTP GET on expired fallback failed: %v", err)
			}
			if status != http.StatusOK || body != testMockOriginBody {
				t.Fatalf("unexpected fallback HTTP response: status=%d body=%q", status, body)
			}
		})
	}
}

func TestReplayCacheShardingRotationAndFailClosed(t *testing.T) {
	goroutinesBefore := runtime.NumGoroutine()

	var clockMu sync.Mutex
	curTime := time.Now()
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curTime
	}
	advance := func(d time.Duration) {
		clockMu.Lock()
		curTime = curTime.Add(d)
		clockMu.Unlock()
	}

	const maxPerShard = 4
	rc := newReplayCacheWithClock(10*time.Second, maxPerShard, nowFn)

	makeKey := func(shard byte, id byte) [32]byte {
		var k [32]byte
		k[0] = shard
		k[1] = id
		return k
	}

	// Fill shard 0 up to hard limit (4).
	for i := byte(0); i < maxPerShard; i++ {
		k := makeKey(0, i)
		if !rc.CheckAndRecord(k) {
			t.Fatalf("expected fresh key %d in shard 0 to succeed", i)
		}
		if rc.CheckAndRecord(k) {
			t.Fatalf("expected immediate replay of key %d to be rejected", i)
		}
	}

	// 5th distinct key in shard 0 BEFORE rotation MUST Fail-Closed.
	if rc.CheckAndRecord(makeKey(0, 99)) {
		t.Fatal("expected Fail-Closed when shard 0 is at hard capacity before window rotation")
	}

	// Independent shard 1 MUST still accept keys.
	if !rc.CheckAndRecord(makeKey(1, 0)) {
		t.Fatal("expected shard 1 to remain independent when shard 0 is full")
	}

	// Advance by 1*window: curr -> prev, curr becomes empty!
	advance(10 * time.Second)

	// Keys from previous generation MUST still be rejected as replays.
	for i := byte(0); i < maxPerShard; i++ {
		if rc.CheckAndRecord(makeKey(0, i)) {
			t.Fatalf("expected key %d in prev generation to remain rejected", i)
		}
	}

	// New key in shard 0 MUST now be accepted after rotation!
	if !rc.CheckAndRecord(makeKey(0, 100)) {
		t.Fatal("expected new key in shard 0 to succeed after 1-window rotation")
	}

	// Advance another 1*window: original 4 keys drop out of prev, key 100 moves to prev.
	advance(10 * time.Second)
	if rc.CheckAndRecord(makeKey(0, 100)) {
		t.Fatal("expected key 100 in prev generation to remain rejected")
	}
	if !rc.CheckAndRecord(makeKey(0, 0)) {
		t.Fatal("expected expired key 0 to be accepted after 2*window")
	}

	// Advance >= 2*window: both generations cleared.
	advance(25 * time.Second)
	if !rc.CheckAndRecord(makeKey(0, 100)) {
		t.Fatal("expected key 100 to be accepted after >= 2*window idle jump")
	}

	// Verify Config default ReplayCache window behavior (2*maxTimeDiff + 2s clock-slew margin).
	wantDefaultWin := 2*defaultReplayWindow + replayClockSlewMargin
	cfgZero := &Config{}
	if got := cfgZero.getReplayCache().Window(); got != wantDefaultWin {
		t.Fatalf("expected %v replay window when MaxTimeDiff==0, got %v", wantDefaultWin, got)
	}
	if got := cfgZero.getReplayCache().MaxEntriesPerShard(); got != defaultReplayMaxPerShard {
		t.Fatalf("expected default maxPerShard=%d, got %d", defaultReplayMaxPerShard, got)
	}
	cfg60 := &Config{MaxTimeDiff: 60 * time.Second}
	if got := cfg60.getReplayCache().Window(); got != wantDefaultWin {
		t.Fatalf("expected 2*MaxTimeDiff+2s (%v) replay window for positive clock skew coverage, got %v", wantDefaultWin, got)
	}
	cfgOverflow := &Config{MaxTimeDiff: time.Duration(math.MaxInt64)}
	if got := cfgOverflow.getReplayCache().Window(); got != time.Duration(math.MaxInt64) {
		t.Fatalf("expected overflow-guarded MaxInt64 window, got %v", got)
	}

	// Verify Fail-Closed also causes silent fallback to origin end-to-end.
	origin := startMockOriginServer(t)
	fullCache := NewReplayCache(60*time.Second, 1)
	for shard := byte(0); shard < 16; shard++ {
		var filler [32]byte
		filler[0] = shard
		filler[31] = 0xff
		fullCache.CheckAndRecord(filler)
	}
	fixFull := startRealityServerFixture(t, origin, func(cfg *Config) {
		cfg.ReplayCache = fullCache
	})
	resFull, err := dialRealityTestClient(t, fixFull.addr, fixFull.pubKey, fixFull.shortID, origin.certPool, time.Now(), makeDeterministicSeed(77), []string{"http/1.1"})
	if err != nil {
		t.Fatalf("Fail-Closed fallback should silently complete TLS with origin, got err: %v", err)
	}
	defer resFull.uConn.Close()
	if resFull.realityAuthed || !resFull.originVerified {
		t.Fatalf("expected Fail-Closed to silently fall back to origin, got realityAuthed=%v originVerified=%v", resFull.realityAuthed, resFull.originVerified)
	}
	status, body, err := doHTTPGetOverConn(resFull.uConn)
	if err != nil || status != http.StatusOK || body != testMockOriginBody {
		t.Fatalf("Fail-Closed origin HTTP failed: status=%d body=%q err=%v", status, body, err)
	}

	// Concurrent stress test under -race.
	stressRC := NewReplayCache(30*time.Second, 8192)
	var wg sync.WaitGroup
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func(gid int) {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				var k [32]byte
				k[0] = byte((gid + i) & 0x0f)
				k[1] = byte(gid)
				binary.BigEndian.PutUint16(k[2:4], uint16(i))
				if !stressRC.CheckAndRecord(k) {
					t.Errorf("unexpected failure on unique key gid=%d i=%d", gid, i)
				}
				if stressRC.CheckAndRecord(k) {
					t.Errorf("unexpected replay acceptance gid=%d i=%d", gid, i)
				}
			}
		}(g)
	}
	wg.Wait()

	// Ensure ReplayCache spawns zero background goroutines.
	if after := runtime.NumGoroutine(); after > goroutinesBefore+10 {
		t.Fatalf("unexpected goroutine growth: before=%d after=%d", goroutinesBefore, after)
	}
}

func TestMaxUselessRecordsLoadedOnCacheHit(t *testing.T) {
	origin := startMockOriginServer(t)
	fix := startRealityServerFixture(t, origin, nil)

	key := detectKey(origin.addr, testMockSNI, 1)
	// Populate BOTH maps as on a normal cache hit (upstream bug broke early and skipped MaxUselessRecords!).
	GlobalPostHandshakeRecordsLens.Store(key, []int{128, 256})
	GlobalMaxCSSMsgCount.Store(key, 32)
	t.Cleanup(func() {
		GlobalPostHandshakeRecordsLens.Delete(key)
		GlobalMaxCSSMsgCount.Delete(key)
		detectEntries.Delete(key)
	})

	c, err := dialRealityTestClient(t, fix.addr, fix.pubKey, fix.shortID, origin.certPool, time.Now(), makeDeterministicSeed(21), []string{"http/1.1"})
	if err != nil {
		t.Fatalf("REALITY handshake failed: %v", err)
	}
	defer c.uConn.Close()
	if !c.realityAuthed {
		t.Fatal("expected REALITY auth")
	}

	var srvConn *Conn
	select {
	case srvConn = <-fix.accepted:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for server Conn")
	}
	defer srvConn.Close()

	if srvConn.MaxUselessRecords != 32 {
		t.Fatalf("expected MaxUselessRecords=32 on cache hit, got %d", srvConn.MaxUselessRecords)
	}

	// Verify app data still works cleanly after fake post-handshake NST records (128, 256).
	go func() {
		_, _ = srvConn.Write([]byte("after-nst-ok"))
	}()
	buf := make([]byte, 32)
	n, err := c.uConn.Read(buf)
	if err != nil {
		t.Fatalf("read after post-handshake NST records failed: %v", err)
	}
	if string(buf[:n]) != "after-nst-ok" {
		t.Fatalf("unexpected payload after NST records: %q", string(buf[:n]))
	}
}

func TestColdStartNo5sBlockInvalidLensNoPanicAndAutoRefresh(t *testing.T) {
	t.Run("invalid_lens_no_panic", func(t *testing.T) {
		origin := startMockOriginServer(t)
		fix := startRealityServerFixture(t, origin, nil)

		key := detectKey(origin.addr, testMockSNI, 1)
		// Include negative, <22, boundary 22, normal, and oversized >maxPlaintext+22 values.
		GlobalPostHandshakeRecordsLens.Store(key, []int{-10, 0, 5, 16, 21, 22, 64, maxPlaintext + 23})
		GlobalMaxCSSMsgCount.Store(key, 32)
		t.Cleanup(func() {
			GlobalPostHandshakeRecordsLens.Delete(key)
			GlobalMaxCSSMsgCount.Delete(key)
			detectEntries.Delete(key)
		})

		c, err := dialRealityTestClient(t, fix.addr, fix.pubKey, fix.shortID, origin.certPool, time.Now(), makeDeterministicSeed(31), []string{"http/1.1"})
		if err != nil {
			t.Fatalf("handshake with malformed lengths failed: %v", err)
		}
		defer c.uConn.Close()

		var srvConn *Conn
		select {
		case srvConn = <-fix.accepted:
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for server Conn")
		}
		defer srvConn.Close()

		if srvConn.MaxUselessRecords != 32 {
			t.Fatalf("expected MaxUselessRecords=32, got %d", srvConn.MaxUselessRecords)
		}
		go func() {
			_, _ = srvConn.Write([]byte("no-panic-ok"))
		}()
		buf := make([]byte, 32)
		n, err := c.uConn.Read(buf)
		if err != nil || string(buf[:n]) != "no-panic-ok" {
			t.Fatalf("expected clean app data after skipping invalid lens, got %q err=%v", string(buf[:n]), err)
		}
	})

	t.Run("cold_start_bounded_wait_and_ctx_cancel", func(t *testing.T) {
		origWait := detectWaitTimeout
		detectWaitTimeout = 200 * time.Millisecond
		t.Cleanup(func() { detectWaitTimeout = origWait })

		hangingKey := "127.0.0.1:1 coldstart.test 1"
		entry := &detectEntry{
			readyCh:    make(chan struct{}),
			refreshing: true,
		}
		detectEntries.Store(hangingKey, entry)
		t.Cleanup(func() { detectEntries.Delete(hangingKey) })

		start := time.Now()
		lens, maxCCS := getDetectResult(context.Background(), &Config{Dest: "127.0.0.1:1"}, hangingKey, "coldstart.test", 1)
		elapsed := time.Since(start)
		if elapsed > 1*time.Second {
			t.Fatalf("cold start blocked too long: %v (must not stall 5s)", elapsed)
		}
		if len(lens) != 0 || maxCCS != 0 {
			t.Fatalf("expected empty result while hanging, got lens=%v maxCCS=%d", lens, maxCCS)
		}

		// Context cancellation should return immediately.
		cancelCtx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
		defer cancel()
		start = time.Now()
		_, _ = getDetectResult(cancelCtx, &Config{Dest: "127.0.0.1:1"}, hangingKey, "coldstart.test", 1)
		if elapsed = time.Since(start); elapsed > 150*time.Millisecond {
			t.Fatalf("ctx cancel did not interrupt waitDetectReady quickly: %v", elapsed)
		}
	})

	t.Run("failure_auto_refresh_dedup_and_ccs_no_leak", func(t *testing.T) {
		origDial := detectDialTimeout
		origHS := detectHandshakeTimeout
		origFirst := detectPostHandshakeFirstTimeout
		origIdle := detectPostHandshakeIdleTimeout
		origTotal := detectPostHandshakeTotalTimeout
		origCCS := detectCCSProbeWait
		origRetry := detectRetryInterval
		origRefresh := detectRefreshInterval

		detectDialTimeout = 300 * time.Millisecond
		detectHandshakeTimeout = 2 * time.Second
		detectPostHandshakeFirstTimeout = 100 * time.Millisecond
		detectPostHandshakeIdleTimeout = 40 * time.Millisecond
		detectPostHandshakeTotalTimeout = 300 * time.Millisecond
		detectCCSProbeWait = 60 * time.Millisecond
		detectRetryInterval = 80 * time.Millisecond
		detectRefreshInterval = 30 * time.Minute

		t.Cleanup(func() {
			detectDialTimeout = origDial
			detectHandshakeTimeout = origHS
			detectPostHandshakeFirstTimeout = origFirst
			detectPostHandshakeIdleTimeout = origIdle
			detectPostHandshakeTotalTimeout = origTotal
			detectCCSProbeWait = origCCS
			detectRetryInterval = origRetry
			detectRefreshInterval = origRefresh
		})

		origin := startMockOriginServer(t)

		var (
			failDial    atomic.Bool
			dialCounter atomic.Int32
		)
		failDial.Store(true)

		var netDialer net.Dialer
		cfg := &Config{
			Type:        "tcp",
			Dest:        origin.addr,
			ServerNames: map[string]bool{testMockSNI: true},
			RootCAs:     origin.certPool,
			DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
				dialCounter.Add(1)
				if failDial.Load() {
					return nil, errors.New("simulated target down")
				}
				return netDialer.DialContext(ctx, network, address)
			},
		}

		for alpn := range 3 {
			k := detectKey(origin.addr, testMockSNI, alpn)
			detectEntries.Delete(k)
			GlobalPostHandshakeRecordsLens.Delete(k)
			GlobalMaxCSSMsgCount.Delete(k)
			t.Cleanup(func() {
				detectEntries.Delete(k)
				GlobalPostHandshakeRecordsLens.Delete(k)
				GlobalMaxCSSMsgCount.Delete(k)
			})
		}

		// Simulate hot-reload calling DetectPostHandshakeRecordsLens 10 times concurrently.
		for i := 0; i < 10; i++ {
			DetectPostHandshakeRecordsLens(cfg)
		}

		waitRefreshDone := func() {
			dl := time.Now().Add(3 * time.Second)
			for time.Now().Before(dl) {
				allIdle := true
				for alpn := range 3 {
					k := detectKey(origin.addr, testMockSNI, alpn)
					if raw, ok := detectEntries.Load(k); ok {
						e := raw.(*detectEntry)
						e.mu.Lock()
						if e.refreshing || !e.readyClosed {
							allIdle = false
						}
						e.mu.Unlock()
					}
				}
				if allIdle {
					return
				}
				time.Sleep(10 * time.Millisecond)
			}
			t.Fatal("timed out waiting for probe refreshing flags to clear")
		}

		key1 := detectKey(origin.addr, testMockSNI, 1)
		rawEntry, ok := detectEntries.Load(key1)
		if !ok {
			t.Fatal("expected detectEntry to be registered")
		}
		entry := rawEntry.(*detectEntry)
		select {
		case <-entry.readyCh:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for initial failed probe readyCh")
		}
		// Since readyCh now unblocks as soon as probePostHandshakeRecords finishes,
		// wait for the background CCS probe goroutines to finish before flipping failDial.
		waitRefreshDone()

		// Each of 3 ALPN keys runs 2 probes (NST+CCS) = 6 dials total despite 10 rapid calls.
		if dials := dialCounter.Load(); dials > 6 {
			t.Fatalf("expected hot-reload dedup (<=6 dials for 3 ALPNs), got %d dials", dials)
		}
		entry.mu.Lock()
		wasFailed := entry.lastFailed
		entry.mu.Unlock()
		if !wasFailed {
			t.Fatal("expected lastFailed=true when target dial failed")
		}

		// Bring target back up and wait for retry backoff interval.
		failDial.Store(false)
		time.Sleep(100 * time.Millisecond)

		// Trigger lazy refresh via getDetectResult.
		_, _ = getDetectResult(context.Background(), cfg, key1, testMockSNI, 1)

		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			_, lensValid, maxCCS, ccsValid := entry.snapshot()
			if lensValid && ccsValid && maxCCS == 16 {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		_, lensValid, maxCCS, ccsValid := entry.snapshot()
		if !lensValid || !ccsValid || maxCCS != 16 {
			t.Fatalf("expected auto-refresh recovery with lensValid=true ccsValid=true maxCCS=16, got lensValid=%v ccsValid=%v maxCCS=%d", lensValid, ccsValid, maxCCS)
		}

		// Wait until all refresh probe goroutines finish clearing refreshing flags
		// before swapping package-level detectNow under -race.
		waitRefreshDone()

		// Verify a healthy 0-NST target does NOT beacon every detectRetryInterval (15s),
		// and only refreshes after detectRefreshInterval (30m).
		origNow := detectNow
		var simMu sync.Mutex
		simTime := time.Now()
		detectNow = func() time.Time {
			simMu.Lock()
			defer simMu.Unlock()
			return simTime
		}
		t.Cleanup(func() { detectNow = origNow })

		entry.mu.Lock()
		entry.updatedAt = simTime
		entry.lens = []int{}
		entry.lensValid = true
		entry.ccsValid = true
		entry.lastFailed = false
		entry.mu.Unlock()

		dialsAfterRecovery := dialCounter.Load()

		// Advance simulated clock past retry interval (e.g. +20s > 15s retry, < 30m refresh).
		simMu.Lock()
		simTime = simTime.Add(20 * time.Second)
		simMu.Unlock()

		_, _ = getDetectResult(context.Background(), cfg, key1, testMockSNI, 1)
		time.Sleep(50 * time.Millisecond)
		if got := dialCounter.Load(); got != dialsAfterRecovery {
			t.Fatalf("healthy 0-NST target must not re-probe after retry interval (20s < 30m): dials before=%d after=%d", dialsAfterRecovery, got)
		}

		// Advance simulated clock past normal refresh interval (+31m > 30m) -> MUST refresh.
		simMu.Lock()
		simTime = simTime.Add(31 * time.Minute)
		simMu.Unlock()

		_, _ = getDetectResult(context.Background(), cfg, key1, testMockSNI, 1)
		deadline = time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			if dialCounter.Load() > dialsAfterRecovery {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		if got := dialCounter.Load(); got <= dialsAfterRecovery {
			t.Fatalf("expected healthy 0-NST target to refresh after 30m interval, dials stayed %d", got)
		}
		waitRefreshDone()

		// Verify CCSDetectConn cleanly stops its reader goroutine even when peer never alerts.
		clientPipe, serverPipe := net.Pipe()
		defer serverPipe.Close()
		serverDrainDone := make(chan struct{})
		go func() {
			defer close(serverDrainDone)
			_, _ = io.Copy(io.Discard, serverPipe)
		}()
		ccsConn := &CCSDetectConn{
			Conn: clientPipe,
			Key:  "ccs-noleak-test",
		}
		t.Cleanup(func() { GlobalMaxCSSMsgCount.Delete("ccs-noleak-test") })
		if _, err := ccsConn.Write(CCSMsg); err != nil {
			t.Fatalf("CCSDetectConn.Write failed: %v", err)
		}
		val, ok := GlobalMaxCSSMsgCount.Load("ccs-noleak-test")
		if !ok || val.(int) != math.MaxInt {
			t.Fatalf("expected MaxInt when server ignores all CCS probes, got %v (ok=%v)", val, ok)
		}
		_ = clientPipe.Close()
		<-serverDrainDone
	})
}

func TestNoGoArithmeticRecordSizingOnFirst10KBWrite(t *testing.T) {
	origin := startMockOriginServer(t)
	fix := startRealityServerFixture(t, origin, nil)

	key := detectKey(origin.addr, testMockSNI, 1)
	GlobalPostHandshakeRecordsLens.Store(key, []int{})
	GlobalMaxCSSMsgCount.Store(key, 16)
	t.Cleanup(func() {
		GlobalPostHandshakeRecordsLens.Delete(key)
		GlobalMaxCSSMsgCount.Delete(key)
		detectEntries.Delete(key)
	})

	c, err := dialRealityTestClient(t, fix.addr, fix.pubKey, fix.shortID, origin.certPool, time.Now(), makeDeterministicSeed(55), []string{"http/1.1"})
	if err != nil {
		t.Fatalf("REALITY handshake failed: %v", err)
	}
	defer c.uConn.Close()

	var srvConn *Conn
	select {
	case srvConn = <-fix.accepted:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for server Conn")
	}
	defer srvConn.Close()

	// Snapshot offset in recorded server->client wire bytes right after handshake.
	preOffset := len(c.recorder.ReadBytes())

	// 1. Write 10KB payload in the very first Write call after handshake.
	payload10K := bytes.Repeat([]byte("R"), 10*1024)
	writeDone := make(chan error, 1)
	go func() {
		_, werr := srvConn.Write(payload10K)
		writeDone <- werr
	}()

	got10K := make([]byte, len(payload10K))
	if _, err := io.ReadFull(c.uConn, got10K); err != nil {
		t.Fatalf("read 10KB from REALITY client: %v", err)
	}
	if err := <-writeDone; err != nil {
		t.Fatalf("server Write 10KB failed: %v", err)
	}
	if !bytes.Equal(got10K, payload10K) {
		t.Fatal("10KB payload mismatch")
	}

	wireAfter10K := c.recorder.ReadBytes()[preOffset:]
	recLens := parseTLSAppRecordWireLens(t, wireAfter10K)
	// Expected single TLS 1.3 record: 5 (header) + 10240 (plaintext) + 1 (inner type) + 16 (GCM tag) = 10262.
	expectedWireLen := 5 + len(payload10K) + 1 + 16
	if len(recLens) != 1 || recLens[0] != expectedWireLen {
		t.Fatalf("expected 1 single TLS record of %d bytes (no 1208/2416 Go arithmetic slicing), got record lens: %v", expectedWireLen, recLens)
	}
	for _, rl := range recLens {
		if rl == 1208 || rl == 2394 || rl == 2416 || rl == 3580 || rl == 3624 {
			t.Fatalf("detected Go arithmetic record size fingerprint: %d in %v", rl, recLens)
		}
	}

	// 2. Write 24KB payload: must respect TLS 1.3 maxPlaintext (16384), producing [16384+22, 8192+22].
	offset2 := len(c.recorder.ReadBytes())
	payload24K := bytes.Repeat([]byte("X"), 24*1024)
	go func() {
		_, werr := srvConn.Write(payload24K)
		writeDone <- werr
	}()
	got24K := make([]byte, len(payload24K))
	if _, err := io.ReadFull(c.uConn, got24K); err != nil {
		t.Fatalf("read 24KB from REALITY client: %v", err)
	}
	if err := <-writeDone; err != nil {
		t.Fatalf("server Write 24KB failed: %v", err)
	}
	if !bytes.Equal(got24K, payload24K) {
		t.Fatal("24KB payload mismatch")
	}
	recLens24K := parseTLSAppRecordWireLens(t, c.recorder.ReadBytes()[offset2:])
	want24K := []int{5 + maxPlaintext + 1 + 16, 5 + (len(payload24K) - maxPlaintext) + 1 + 16}
	if len(recLens24K) != 2 || recLens24K[0] != want24K[0] || recLens24K[1] != want24K[1] {
		t.Fatalf("expected 24KB split at maxPlaintext %v, got %v", want24K, recLens24K)
	}
}

func parseTLSAppRecordWireLens(t *testing.T, wire []byte) []int {
	t.Helper()
	var lens []int
	for len(wire) > 0 {
		if len(wire) < 5 {
			t.Fatalf("truncated TLS record header: %d bytes remaining", len(wire))
		}
		recLen := int(binary.BigEndian.Uint16(wire[3:5]))
		total := 5 + recLen
		if len(wire) < total {
			t.Fatalf("truncated TLS record payload: want %d have %d", total, len(wire))
		}
		if wire[0] == byte(recordTypeApplicationData) {
			lens = append(lens, total)
		}
		wire = wire[total:]
	}
	return lens
}

func TestHandshakeTimeoutAndDeadlineCleared(t *testing.T) {
	origin := startMockOriginServer(t)
	fix := startRealityServerFixture(t, origin, func(cfg *Config) {
		cfg.PreAuthHandshakeTimeout = 450 * time.Millisecond
		cfg.HandshakeTimeout = 150 * time.Millisecond
	})

	// Verify Config.Clone copies DialTimeout and PreAuthHandshakeTimeout.
	cfgToClone := &Config{
		DialTimeout:             3 * time.Second,
		PreAuthHandshakeTimeout: 45 * time.Second,
		HandshakeTimeout:        6 * time.Second,
	}
	clonedCfg := cfgToClone.Clone()
	if clonedCfg.DialTimeout != 3*time.Second || clonedCfg.PreAuthHandshakeTimeout != 45*time.Second || clonedCfg.HandshakeTimeout != 6*time.Second {
		t.Fatalf("Config.Clone did not preserve timeout fields: %+v", clonedCfg)
	}

	key := detectKey(origin.addr, testMockSNI, 1)
	GlobalPostHandshakeRecordsLens.Store(key, []int{})
	GlobalMaxCSSMsgCount.Store(key, 16)
	t.Cleanup(func() {
		GlobalPostHandshakeRecordsLens.Delete(key)
		GlobalMaxCSSMsgCount.Delete(key)
		detectEntries.Delete(key)
	})

	// 1. Pre-auth timing oracle check (R-1): waiting longer than HandshakeTimeout (150ms)
	// but shorter than PreAuthHandshakeTimeout (450ms) before sending ClientHello MUST NOT
	// be prematurely terminated at HandshakeTimeout!
	delayedProbe, err := net.DialTimeout("tcp", fix.addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial delayed pre-auth client: %v", err)
	}
	time.Sleep(240 * time.Millisecond) // > 150ms HandshakeTimeout, < 450ms PreAuthHandshakeTimeout
	tlsDelayed := gotls.Client(delayedProbe, &gotls.Config{
		ServerName: testMockSNI,
		RootCAs:    origin.certPool,
		MinVersion: gotls.VersionTLS13,
	})
	if err := tlsDelayed.Handshake(); err != nil {
		_ = delayedProbe.Close()
		t.Fatalf("pre-auth connection delayed > HandshakeTimeout was prematurely cut off (timing oracle): %v", err)
	}
	status, body, err := doHTTPGetOverConn(tlsDelayed)
	_ = tlsDelayed.Close()
	if err != nil || status != http.StatusOK || body != testMockOriginBody {
		t.Fatalf("delayed pre-auth fallback HTTP failed: status=%d body=%q err=%v", status, body, err)
	}

	// 2. Pre-auth safety cap: probe stalling past PreAuthHandshakeTimeout (450ms) IS cleaned up.
	slowConn, err := net.DialTimeout("tcp", fix.addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial slowloris: %v", err)
	}
	defer slowConn.Close()
	select {
	case serr := <-fix.srvErrs:
		if serr == nil {
			t.Fatal("expected error on PreAuthHandshakeTimeout expiry")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("slowloris connection was not timed out by PreAuthHandshakeTimeout")
	}

	// 3. Post-auth Phase 2 read timeout: client sends valid REALITY ClientHello, reads ServerHello,
	// then stalls before ClientFinished -> MUST terminate within HandshakeTimeout (~150ms).
	tplStall := buildRealityClientHelloTemplate(t, fix.pubKey, fix.shortID, time.Now(), []string{"http/1.1"})
	stallConn, err := net.DialTimeout("tcp", fix.addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial stall client: %v", err)
	}
	defer stallConn.Close()
	rec := make([]byte, 5+len(tplStall.rawHello))
	rec[0] = 22
	rec[1] = 3
	rec[2] = 1
	binary.BigEndian.PutUint16(rec[3:5], uint16(len(tplStall.rawHello)))
	copy(rec[5:], tplStall.rawHello)
	postAuthStart := time.Now()
	if _, err := stallConn.Write(rec); err != nil {
		t.Fatalf("write stall ClientHello: %v", err)
	}
	_ = stallConn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	drainBuf := make([]byte, 4096)
	_, _ = stallConn.Read(drainBuf)
	select {
	case serr := <-fix.srvErrs:
		if serr == nil {
			t.Fatal("expected error when client stalls before ClientFinished")
		}
		if elapsed := time.Since(postAuthStart); elapsed > 400*time.Millisecond {
			t.Fatalf("post-auth stall took %v, expected HandshakeTimeout (~150ms) instead of PreAuthHandshakeTimeout", elapsed)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("slow ClientFinished connection was not timed out by HandshakeTimeout")
	}

	// 4. Authenticated REALITY conn: deadline MUST be cleared so idle > HandshakeTimeout still works.
	c1, err := dialRealityTestClient(t, fix.addr, fix.pubKey, fix.shortID, origin.certPool, time.Now(), makeDeterministicSeed(61), []string{"http/1.1"})
	if err != nil {
		t.Fatalf("REALITY handshake failed: %v", err)
	}
	defer c1.uConn.Close()
	var srvConn *Conn
	select {
	case srvConn = <-fix.accepted:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for server Conn")
	}
	defer srvConn.Close()

	time.Sleep(250 * time.Millisecond) // > 150ms HandshakeTimeout
	go func() {
		buf := make([]byte, 16)
		n, rerr := srvConn.Read(buf)
		if rerr == nil {
			_, _ = srvConn.Write(buf[:n])
		}
	}()
	if _, err := c1.uConn.Write([]byte("still-alive")); err != nil {
		t.Fatalf("write after HandshakeTimeout failed: %v", err)
	}
	buf := make([]byte, 16)
	n, err := c1.uConn.Read(buf)
	if err != nil || string(buf[:n]) != "still-alive" {
		t.Fatalf("read after HandshakeTimeout failed: got %q err=%v", string(buf[:n]), err)
	}

	// 5. Fallback conn: deadline MUST be cleared so long-lived fallback to origin works.
	rawFallback, err := net.DialTimeout("tcp", fix.addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial fallback: %v", err)
	}
	tlsFallback := gotls.Client(rawFallback, &gotls.Config{
		ServerName: testMockSNI,
		RootCAs:    origin.certPool,
		MinVersion: gotls.VersionTLS13,
	})
	if err := tlsFallback.Handshake(); err != nil {
		_ = rawFallback.Close()
		t.Fatalf("fallback TLS handshake failed: %v", err)
	}
	defer tlsFallback.Close()

	time.Sleep(250 * time.Millisecond) // > 150ms HandshakeTimeout
	status, body, err = doHTTPGetOverConn(tlsFallback)
	if err != nil || status != http.StatusOK || body != testMockOriginBody {
		t.Fatalf("long-lived fallback HTTP failed after HandshakeTimeout: status=%d body=%q err=%v", status, body, err)
	}
}

type blockingWriteConn struct {
	net.Conn
	mu            sync.Mutex
	writeDeadline time.Time
	notifyCh      chan struct{}
}

func (b *blockingWriteConn) SetDeadline(t time.Time) error {
	_ = b.Conn.SetDeadline(t)
	return b.SetWriteDeadline(t)
}

func (b *blockingWriteConn) SetWriteDeadline(t time.Time) error {
	b.mu.Lock()
	b.writeDeadline = t
	ch := b.notifyCh
	b.notifyCh = make(chan struct{})
	b.mu.Unlock()
	if ch != nil {
		close(ch)
	}
	return nil
}

func (b *blockingWriteConn) Write(p []byte) (int, error) {
	for {
		b.mu.Lock()
		dl := b.writeDeadline
		ch := b.notifyCh
		b.mu.Unlock()

		if !dl.IsZero() {
			wait := time.Until(dl)
			if wait <= 0 {
				return 0, timeoutError{}
			}
			timer := time.NewTimer(wait)
			select {
			case <-timer.C:
				return 0, timeoutError{}
			case <-ch:
				timer.Stop()
			}
		} else {
			<-ch
		}
	}
}

func TestDialTimeoutAndPhase2WriteDeadline(t *testing.T) {
	// 1. DialTimeout bounds blackholed Dest dial (R-5).
	cClient, cServer := net.Pipe()
	defer cClient.Close()
	defer cServer.Close()

	privKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	cfg := &Config{
		Type:        "tcp",
		Dest:        "198.51.100.1:443",
		DialTimeout: 100 * time.Millisecond,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		},
		PrivateKey: privKey,
	}
	start := time.Now()
	_, err = Server(context.Background(), cServer, cfg)
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("expected error when Dest dial times out")
	}
	if elapsed > 800*time.Millisecond {
		t.Fatalf("expected Dest dial to fail within ~100ms DialTimeout, took %v", elapsed)
	}

	// 2. Phase 2 SetDeadline bounds stalled server flight / fake NST writes (R-5).
	origin := startMockOriginServer(t)
	var shortID [8]byte
	copy(shortID[:], []byte{1, 2, 3, 4, 5, 6, 7, 8})
	key := detectKey(origin.addr, testMockSNI, 1)
	GlobalPostHandshakeRecordsLens.Store(key, []int{64})
	GlobalMaxCSSMsgCount.Store(key, 16)
	t.Cleanup(func() {
		GlobalPostHandshakeRecordsLens.Delete(key)
		GlobalMaxCSSMsgCount.Delete(key)
		detectEntries.Delete(key)
	})

	var d net.Dialer
	srvCfg := &Config{
		DialContext:      d.DialContext,
		Type:             "tcp",
		Dest:             origin.addr,
		ServerNames:      map[string]bool{testMockSNI: true},
		PrivateKey:       privKey,
		MaxTimeDiff:      60 * time.Second,
		ShortIds:         map[[8]byte]bool{shortID: true},
		HandshakeTimeout: 120 * time.Millisecond,
		RootCAs:          origin.certPool,
	}

	pClient, pServer := net.Pipe()
	defer pClient.Close()
	bwConn := &blockingWriteConn{
		Conn:     pServer,
		notifyCh: make(chan struct{}),
	}

	tpl := buildRealityClientHelloTemplate(t, privKey.PublicKey().Bytes(), shortID, time.Now(), []string{"http/1.1"})
	rec := make([]byte, 5+len(tpl.rawHello))
	rec[0] = 22
	rec[1] = 3
	rec[2] = 1
	binary.BigEndian.PutUint16(rec[3:5], uint16(len(tpl.rawHello)))
	copy(rec[5:], tpl.rawHello)

	srvDone := make(chan error, 1)
	go func() {
		_, serr := Server(context.Background(), bwConn, srvCfg)
		srvDone <- serr
	}()
	if _, err := pClient.Write(rec); err != nil {
		t.Fatalf("write ClientHello to pipe: %v", err)
	}

	select {
	case serr := <-srvDone:
		if serr == nil {
			t.Fatal("expected Phase 2 write timeout error on stalled client write")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Phase 2 write did not time out within HandshakeTimeout")
	}
}

func TestReadyChUnblocksBeforeProbeMaxCCSAndSemaphoreBoundsBurst(t *testing.T) {
	t.Run("readyCh_unblocks_before_slow_ccs_probe", func(t *testing.T) {
		origFirst := detectPostHandshakeFirstTimeout
		origIdle := detectPostHandshakeIdleTimeout
		origTotal := detectPostHandshakeTotalTimeout
		origCCS := detectCCSProbeWait
		origWait := detectWaitTimeout

		detectPostHandshakeFirstTimeout = 60 * time.Millisecond
		detectPostHandshakeIdleTimeout = 30 * time.Millisecond
		detectPostHandshakeTotalTimeout = 150 * time.Millisecond
		detectCCSProbeWait = 400 * time.Millisecond
		detectWaitTimeout = 1500 * time.Millisecond
		t.Cleanup(func() {
			detectPostHandshakeFirstTimeout = origFirst
			detectPostHandshakeIdleTimeout = origIdle
			detectPostHandshakeTotalTimeout = origTotal
			detectCCSProbeWait = origCCS
			detectWaitTimeout = origWait
		})

		origin := startMockOriginServer(t)
		ccsRelease := make(chan struct{})
		var netDialer net.Dialer

		// Proxy in front of origin that passes normal NST probe traffic immediately,
		// while holding CCS burst probes (repeated CCSMsg) open until ccsRelease closes.
		rawLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen silent-ccs origin: %v", err)
		}
		defer rawLn.Close()
		go func() {
			for {
				rc, aerr := rawLn.Accept()
				if aerr != nil {
					return
				}
				go func(raw net.Conn) {
					defer raw.Close()
					// Perform standard TLS 1.3 handshake up to ServerFinished using a pipe + filtering proxy
					// that drops client CCS bursts (len == 12, 90, 96 of repeated CCSMsg) so server never alerts!
					backend, berr := net.Dial("tcp", origin.addr)
					if berr != nil {
						return
					}
					defer backend.Close()
					go func() {
						_, _ = io.Copy(raw, backend)
					}()
					buf := make([]byte, 16384)
					for {
						n, rerr := raw.Read(buf)
						if n > 0 {
							chunk := buf[:n]
							if len(chunk) >= 12 && bytes.Equal(chunk[:12], bytes.Repeat(CCSMsg, 2)) {
								// Swallow CCS probe payload and hold open until ccsRelease!
								<-ccsRelease
								return
							}
							if _, werr := backend.Write(chunk); werr != nil {
								return
							}
						}
						if rerr != nil {
							return
						}
					}
				}(rc)
			}
		}()

		cfg := &Config{
			DialContext: netDialer.DialContext,
			Type:        "tcp",
			Dest:        rawLn.Addr().String(),
			ServerNames: map[string]bool{testMockSNI: true},
			RootCAs:     origin.certPool,
		}
		slowKey := detectKey(cfg.Dest, testMockSNI, 1)
		t.Cleanup(func() {
			detectEntries.Delete(slowKey)
			GlobalPostHandshakeRecordsLens.Delete(slowKey)
			GlobalMaxCSSMsgCount.Delete(slowKey)
		})

		start := time.Now()
		_, maxCCS := getDetectResult(context.Background(), cfg, slowKey, testMockSNI, 1)
		elapsed := time.Since(start)
		close(ccsRelease)

		// NST probe finishes in ~60-150ms, whereas CCS probe was blocked on ccsRelease (and detectWaitTimeout=1.5s).
		if elapsed >= 900*time.Millisecond {
			t.Fatalf("getDetectResult waited %v for probeMaxCCS instead of unblocking when NST probe finished!", elapsed)
		}
		if maxCCS != 0 {
			t.Fatalf("expected maxCCS=0 while probeMaxCCS was still in-flight, got %d", maxCCS)
		}

		// Wait for probeMaxCCS cleanup to finish after ccsRelease closed.
		if rawEntry, ok := detectEntries.Load(slowKey); ok {
			e := rawEntry.(*detectEntry)
			dl := time.Now().Add(3 * time.Second)
			for time.Now().Before(dl) {
				e.mu.Lock()
				done := !e.refreshing
				e.mu.Unlock()
				if done {
					break
				}
				time.Sleep(10 * time.Millisecond)
			}
		}
	})

	t.Run("probe_semaphore_bounds_concurrent_dials", func(t *testing.T) {
		var (
			activeDials atomic.Int32
			peakDials   atomic.Int32
		)
		snis := map[string]bool{
			"s1.test": true,
			"s2.test": true,
			"s3.test": true,
			"s4.test": true,
		}
		dest := "127.0.0.1:9"
		for sni := range snis {
			for alpn := range 3 {
				k := detectKey(dest, sni, alpn)
				detectEntries.Delete(k)
				t.Cleanup(func() {
					detectEntries.Delete(k)
					GlobalPostHandshakeRecordsLens.Delete(k)
					GlobalMaxCSSMsgCount.Delete(k)
				})
			}
		}

		cfg := &Config{
			Type:        "tcp",
			Dest:        dest,
			ServerNames: snis,
			DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
				cur := activeDials.Add(1)
				for {
					prev := peakDials.Load()
					if cur <= prev || peakDials.CompareAndSwap(prev, cur) {
						break
					}
				}
				time.Sleep(25 * time.Millisecond)
				activeDials.Add(-1)
				return nil, errors.New("probe-sem-test-dial-fail")
			},
		}

		DetectPostHandshakeRecordsLens(cfg)

		// Wait for all 4 * 3 = 12 entries (24 probe goroutines) to finish.
		dl := time.Now().Add(5 * time.Second)
		for time.Now().Before(dl) {
			allDone := true
			for sni := range snis {
				for alpn := range 3 {
					raw, ok := detectEntries.Load(detectKey(dest, sni, alpn))
					if !ok {
						allDone = false
						continue
					}
					e := raw.(*detectEntry)
					e.mu.Lock()
					if e.refreshing || !e.readyClosed {
						allDone = false
					}
					e.mu.Unlock()
				}
			}
			if allDone {
				break
			}
			time.Sleep(15 * time.Millisecond)
		}

		if peak := peakDials.Load(); peak > maxConcurrentDetectProbes {
			t.Fatalf("probe concurrency exceeded maxConcurrentDetectProbes (%d): peak=%d", maxConcurrentDetectProbes, peak)
		}
	})

	t.Run("ccs_detect_timeout_does_not_false_alert", func(t *testing.T) {
		origCCS := detectCCSProbeWait
		detectCCSProbeWait = 40 * time.Millisecond
		t.Cleanup(func() { detectCCSProbeWait = origCCS })

		// Custom Conn whose Read immediately returns a local net.Error timeout without peer alert/EOF.
		cClient, cServer := net.Pipe()
		defer cClient.Close()
		defer cServer.Close()
		go func() {
			_, _ = io.Copy(io.Discard, cServer)
		}()

		timeoutReaderConn := &immediateReadTimeoutConn{Conn: cClient}
		var gotCCS int
		ccsConn := &CCSDetectConn{
			Conn: timeoutReaderConn,
			Key:  "ccs-timeout-non-alert",
			onResult: func(v int) {
				gotCCS = v
			},
		}
		if _, err := ccsConn.Write(CCSMsg); err != nil {
			t.Fatalf("CCSDetectConn.Write failed: %v", err)
		}
		if gotCCS != math.MaxInt {
			t.Fatalf("local read timeout falsely signaled alertCh: got maxCCS=%d, want MaxInt", gotCCS)
		}
	})
}

type immediateReadTimeoutConn struct {
	net.Conn
}

func (c *immediateReadTimeoutConn) Read(_ []byte) (int, error) {
	return 0, timeoutError{}
}

func TestPostHandshakeRecordsCappedAt8(t *testing.T) {
	origFirst := detectPostHandshakeFirstTimeout
	origIdle := detectPostHandshakeIdleTimeout
	origTotal := detectPostHandshakeTotalTimeout
	detectPostHandshakeFirstTimeout = 50 * time.Millisecond
	detectPostHandshakeIdleTimeout = 20 * time.Millisecond
	detectPostHandshakeTotalTimeout = 150 * time.Millisecond
	t.Cleanup(func() {
		detectPostHandshakeFirstTimeout = origFirst
		detectPostHandshakeIdleTimeout = origIdle
		detectPostHandshakeTotalTimeout = origTotal
	})

	// 1. Verify PostHandshakeRecordDetectConn.Read caps >8 records to maxPostHandshakeRecords (8).
	pClient, pServer := net.Pipe()
	defer pClient.Close()
	go func() {
		defer pServer.Close()
		var stream bytes.Buffer
		for i := 0; i < 20; i++ {
			rec := make([]byte, 40)
			rec[0] = 23
			rec[1] = 3
			rec[2] = 3
			binary.BigEndian.PutUint16(rec[3:5], uint16(len(rec)-5))
			stream.Write(rec)
		}
		_, _ = pServer.Write(stream.Bytes())
	}()

	var detected []int
	dConn := &PostHandshakeRecordDetectConn{
		Conn:    pClient,
		Key:     "cap-detect-test",
		CcsSent: true,
		onResult: func(lens []int) {
			detected = lens
		},
	}
	buf := make([]byte, 64)
	_, _ = dConn.Read(buf)
	if len(detected) != maxPostHandshakeRecords {
		t.Fatalf("expected detected post-handshake records capped at %d, got %d", maxPostHandshakeRecords, len(detected))
	}

	// 2. Verify reality.Server also caps emission at 8 even if GlobalPostHandshakeRecordsLens has 20 records
	// (preventing utls maxUselessRecords=16 'tls: too many ignored records' disconnect).
	origin := startMockOriginServer(t)
	fix := startRealityServerFixture(t, origin, nil)

	key := detectKey(origin.addr, testMockSNI, 1)
	manyLens := make([]int, 20)
	for i := range manyLens {
		manyLens[i] = 64
	}
	GlobalPostHandshakeRecordsLens.Store(key, manyLens)
	GlobalMaxCSSMsgCount.Store(key, 16)
	t.Cleanup(func() {
		GlobalPostHandshakeRecordsLens.Delete(key)
		GlobalMaxCSSMsgCount.Delete(key)
		detectEntries.Delete(key)
	})

	c, err := dialRealityTestClient(t, fix.addr, fix.pubKey, fix.shortID, origin.certPool, time.Now(), makeDeterministicSeed(88), []string{"http/1.1"})
	if err != nil {
		t.Fatalf("REALITY handshake failed with 20 cached NST lens: %v", err)
	}
	defer c.uConn.Close()

	var srvConn *Conn
	select {
	case srvConn = <-fix.accepted:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for server Conn")
	}
	defer srvConn.Close()

	go func() {
		_, _ = srvConn.Write([]byte("capped-nst-ok"))
	}()
	rbuf := make([]byte, 32)
	n, err := c.uConn.Read(rbuf)
	if err != nil || string(rbuf[:n]) != "capped-nst-ok" {
		t.Fatalf("client Read failed (utls ignored records overflow?): got %q err=%v", string(rbuf[:n]), err)
	}
}

type noCloseWriteConn struct {
	net.Conn
}

type closeTrackingListener struct {
	net.Listener
	onWrap func(net.Conn) net.Conn
}

func (l *closeTrackingListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	if l.onWrap != nil {
		return l.onWrap(c), nil
	}
	return c, nil
}

type closeTrackingConn struct {
	net.Conn
	closed atomic.Bool
}

func (c *closeTrackingConn) Close() error {
	c.closed.Store(true)
	return c.Conn.Close()
}

func TestNewListenerInFlightCloseNoLeakAndNonCloseWriteWrapper(t *testing.T) {
	t.Run("new_listener_close_closes_inflight_conn_without_panic", func(t *testing.T) {
		origin := startMockOriginServer(t)
		privKey, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("generate x25519 key: %v", err)
		}
		var shortID [8]byte
		copy(shortID[:], []byte{0xa1, 0xb2, 0xc3, 0xd4, 0xe5, 0xf6, 0x07, 0x18})

		key := detectKey(origin.addr, testMockSNI, 1)
		GlobalPostHandshakeRecordsLens.Store(key, []int{})
		GlobalMaxCSSMsgCount.Store(key, 16)
		t.Cleanup(func() {
			for alpn := range 3 {
				k := detectKey(origin.addr, testMockSNI, alpn)
				GlobalPostHandshakeRecordsLens.Delete(k)
				GlobalMaxCSSMsgCount.Delete(k)
				detectEntries.Delete(k)
			}
		})

		dialEntered := make(chan struct{})
		releaseDial := make(chan struct{})
		var dialOnce sync.Once
		var netDialer net.Dialer

		cfg := &Config{
			Type:        "tcp",
			Dest:        origin.addr,
			ServerNames: map[string]bool{testMockSNI: true},
			PrivateKey:  privKey,
			MaxTimeDiff: 60 * time.Second,
			ShortIds:    map[[8]byte]bool{shortID: true},
			RootCAs:     origin.certPool,
			DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
				// Only gate REALITY Server's Dest dial after client connects (skip background Detect probes by pre-seeding or gating once after listener ready).
				dialOnce.Do(func() {
					close(dialEntered)
					<-releaseDial
				})
				return netDialer.DialContext(ctx, network, address)
			},
		}
		// Pre-seed detectEntries as ready so NewListener's background DetectPostHandshakeRecordsLens doesn't consume dialOnce.
		for alpn := range 3 {
			k := detectKey(origin.addr, testMockSNI, alpn)
			ch := make(chan struct{})
			close(ch)
			detectEntries.Store(k, &detectEntry{
				readyCh:     ch,
				readyClosed: true,
				lens:        []int{},
				lensValid:   true,
				maxCCS:      16,
				ccsValid:    true,
				updatedAt:   time.Now(),
			})
		}

		rawLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		var tracked []*closeTrackingConn
		var trackedMu sync.Mutex
		wrapLn := &closeTrackingListener{
			Listener: rawLn,
			onWrap: func(c net.Conn) net.Conn {
				tc := &closeTrackingConn{Conn: c}
				trackedMu.Lock()
				tracked = append(tracked, tc)
				trackedMu.Unlock()
				return tc
			},
		}

		rl := NewListener(wrapLn, cfg)

		acceptErrCh := make(chan error, 1)
		go func() {
			c, aerr := rl.Accept()
			if c != nil {
				_ = c.Close()
			}
			acceptErrCh <- aerr
		}()

		clientDone := make(chan struct{})
		go func() {
			defer close(clientDone)
			res, cerr := dialRealityTestClient(t, rawLn.Addr().String(), privKey.PublicKey().Bytes(), shortID, origin.certPool, time.Now(), makeDeterministicSeed(91), []string{"http/1.1"})
			if cerr == nil && res != nil && res.uConn != nil {
				// Even if TLS handshake finished right before server closed rc, reading must immediately return EOF/error.
				_ = res.uConn.SetReadDeadline(time.Now().Add(time.Second))
				var b [8]byte
				_, _ = res.uConn.Read(b[:])
				_ = res.uConn.Close()
			}
		}()

		// Wait until in-flight connection is inside reality.Server(), then close NewListener!
		select {
		case <-dialEntered:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for in-flight Server() dial")
		}

		if err := rl.Close(); err != nil {
			t.Fatalf("rl.Close failed: %v", err)
		}
		select {
		case aerr := <-acceptErrCh:
			if aerr == nil {
				t.Fatal("expected rl.Accept() to return error after rl.Close()")
			}
		case <-time.After(2 * time.Second):
			t.Fatal("rl.Accept() did not unblock on rl.Close()")
		}

		// Now release the in-flight handshake so Server() finishes AFTER l.acceptDone is closed.
		close(releaseDial)
		<-clientDone

		dl := time.Now().Add(2 * time.Second)
		for time.Now().Before(dl) {
			trackedMu.Lock()
			allClosed := len(tracked) == 1 && tracked[0].closed.Load()
			trackedMu.Unlock()
			if allClosed {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		trackedMu.Lock()
		defer trackedMu.Unlock()
		if len(tracked) != 1 || !tracked[0].closed.Load() {
			t.Fatalf("expected in-flight server connection to be closed on listener shutdown without leak (count=%d)", len(tracked))
		}
	})

	t.Run("non_closewrite_wrapped_conn_no_panic_and_default_60s_timediff", func(t *testing.T) {
		origin := startMockOriginServer(t)
		privKey, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("generate key: %v", err)
		}
		var shortID [8]byte
		copy(shortID[:], []byte{9, 8, 7, 6, 5, 4, 3, 2})

		key := detectKey(origin.addr, testMockSNI, 1)
		GlobalPostHandshakeRecordsLens.Store(key, []int{})
		GlobalMaxCSSMsgCount.Store(key, 16)
		t.Cleanup(func() {
			GlobalPostHandshakeRecordsLens.Delete(key)
			GlobalMaxCSSMsgCount.Delete(key)
			detectEntries.Delete(key)
		})

		var d net.Dialer
		// Note MaxTimeDiff is intentionally left at 0 (default) to also verify R-8 default 60s enforcement!
		cfg := &Config{
			DialContext: d.DialContext,
			Type:        "tcp",
			Dest:        origin.addr,
			ServerNames: map[string]bool{testMockSNI: true},
			PrivateKey:  privKey,
			MaxTimeDiff: 0,
			ShortIds:    map[[8]byte]bool{shortID: true},
			RootCAs:     origin.certPool,
		}

		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		defer ln.Close()

		accepted := make(chan *Conn, 8)
		go func() {
			for {
				raw, aerr := ln.Accept()
				if aerr != nil {
					return
				}
				go func(c net.Conn) {
					// Wrap in noCloseWriteConn so c.(CloseWriteConn) is FALSE.
					wrapped := &noCloseWriteConn{Conn: c}
					if _, ok := any(wrapped).(CloseWriteConn); ok {
						panic("test bug: noCloseWriteConn must not implement CloseWriteConn")
					}
					rc, serr := Server(context.Background(), wrapped, cfg)
					if serr == nil {
						accepted <- rc
					}
				}(raw)
			}
		}()

		// 1) Valid REALITY handshake over non-CloseWriteConn wrapper succeeds without panic.
		res1, err := dialRealityTestClient(t, ln.Addr().String(), privKey.PublicKey().Bytes(), shortID, origin.certPool, time.Now(), makeDeterministicSeed(92), []string{"http/1.1"})
		if err != nil || !res1.realityAuthed {
			t.Fatalf("expected REALITY auth over non-CloseWriteConn wrapper, err=%v authed=%v", err, res1 != nil && res1.realityAuthed)
		}
		_ = res1.uConn.Close()
		select {
		case sc := <-accepted:
			_ = sc.Close()
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for wrapped REALITY server conn")
		}

		// 2) ClientHello with -90s timestamp against MaxTimeDiff==0 (!DisableAntiReplay) MUST be rejected
		// by default 60s window and cleanly fall back over non-CloseWriteConn without panic!
		resExpired, err := dialRealityTestClient(t, ln.Addr().String(), privKey.PublicKey().Bytes(), shortID, origin.certPool, time.Now().Add(-90*time.Second), makeDeterministicSeed(93), []string{"http/1.1"})
		if err != nil {
			t.Fatalf("expected silent fallback over non-CloseWriteConn wrapper, got err=%v", err)
		}
		defer resExpired.uConn.Close()
		if resExpired.realityAuthed || !resExpired.originVerified {
			t.Fatalf("expected MaxTimeDiff==0 default 60s rejection -> origin fallback, got realityAuthed=%v originVerified=%v", resExpired.realityAuthed, resExpired.originVerified)
		}
		status, body, err := doHTTPGetOverConn(resExpired.uConn)
		if err != nil || status != http.StatusOK || body != testMockOriginBody {
			t.Fatalf("fallback HTTP over non-CloseWriteConn failed: status=%d body=%q err=%v", status, body, err)
		}
	})
}

func TestVisionReflectionCompatibility(t *testing.T) {
	connType := reflect.TypeOf((*Conn)(nil)).Elem()

	inputField, ok := connType.FieldByName("input")
	if !ok {
		t.Fatal("Conn.input field missing (breaks vless.AccessTLSBuffers)")
	}
	if inputField.Type != reflect.TypeOf(bytes.Reader{}) {
		t.Fatalf("Conn.input type changed: got %v want bytes.Reader", inputField.Type)
	}

	rawInputField, ok := connType.FieldByName("rawInput")
	if !ok {
		t.Fatal("Conn.rawInput field missing (breaks vless.AccessTLSBuffers)")
	}
	if rawInputField.Type != reflect.TypeOf((*bytes.Buffer)(nil)) {
		t.Fatalf("Conn.rawInput type changed: got %v want *bytes.Buffer", rawInputField.Type)
	}

	// Ensure *net.TCPConn satisfies CloseWriteConn.
	var _ CloseWriteConn = (*net.TCPConn)(nil)
}

func TestStealthProfilePolymorphismAndEpochRotation(t *testing.T) {
	privA, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	privB, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	baseTime := time.Unix(1760000000, 0)
	cfgSharedKey := &Config{
		PrivateKey: privA,
		Dest:       "127.0.0.1:8443",
		ServerNames: map[string]bool{
			"sni-hk1.example.com": true,
			"sni-sg1.example.com": true,
		},
	}
	cfgOtherKey := &Config{
		PrivateKey:  privB,
		Dest:        "127.0.0.1:8443",
		ServerNames: map[string]bool{"sni-hk1.example.com": true},
	}

	// 1. Multi-SNI behind same PrivateKey/Relay (Topology 1) must derive distinct profiles.
	pSNI1 := deriveStealthProfile(cfgSharedKey, "sni-hk1.example.com", baseTime)
	pSNI2 := deriveStealthProfile(cfgSharedKey, "sni-sg1.example.com", baseTime)
	if pSNI1 == pSNI2 {
		t.Fatalf("expected distinct stealth profiles across SNIs, got identical %+v", pSNI1)
	}

	// 2. Different PrivateKey on same SNI must derive distinct profiles.
	pKeyB := deriveStealthProfile(cfgOtherKey, "sni-hk1.example.com", baseTime)
	if pSNI1 == pKeyB {
		t.Fatalf("expected distinct stealth profiles across PrivateKeys, got identical %+v", pSNI1)
	}

	// 3. Same 6-hour epoch is deterministic; +7 hours rotates profile automatically.
	pSameEpoch := deriveStealthProfile(cfgSharedKey, "sni-hk1.example.com", baseTime.Add(10*time.Minute))
	if pSNI1 != pSameEpoch {
		t.Fatalf("expected deterministic profile within 6h epoch")
	}
	pNextEpoch := deriveStealthProfile(cfgSharedKey, "sni-hk1.example.com", baseTime.Add(7*time.Hour))
	if pSNI1 == pNextEpoch {
		t.Fatalf("expected 6-hour epoch rotation to morph stealth profile, got identical %+v", pNextEpoch)
	}
}

func TestStealthH2BurstIdleWakeupAndZeroSteadyOverhead(t *testing.T) {
	origin := startMockOriginServer(t)

	var clockNano atomic.Int64
	clockNano.Store(time.Now().UnixNano())
	mockNow := func() time.Time {
		return time.Unix(0, clockNano.Load())
	}

	fix := startRealityServerFixture(t, origin, func(cfg *Config) {
		cfg.Time = mockNow
		cfg.EnableStealthShaping = true
	})

	c, err := dialRealityTestClient(t, fix.addr, fix.pubKey, fix.shortID, origin.certPool, mockNow(), makeDeterministicSeed(101), []string{"h2", "http/1.1"})
	if err != nil || !c.realityAuthed {
		t.Fatalf("REALITY handshake failed: err=%v authed=%v", err, c != nil && c.realityAuthed)
	}
	defer c.uConn.Close()

	var srvConn *Conn
	select {
	case srvConn = <-fix.accepted:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for server Conn")
	}
	defer srvConn.Close()

	writeAndMeasureWire := func(payload []byte) int {
		t.Helper()
		before := len(c.recorder.ReadBytes())
		errCh := make(chan error, 1)
		go func() {
			_, werr := srvConn.Write(payload)
			errCh <- werr
		}()
		got := make([]byte, len(payload))
		if _, rerr := io.ReadFull(c.uConn, got); rerr != nil {
			t.Fatalf("read payload (%dB): %v", len(payload), rerr)
		}
		if werr := <-errCh; werr != nil {
			t.Fatalf("write payload (%dB): %v", len(payload), werr)
		}
		if !bytes.Equal(got, payload) {
			t.Fatalf("decrypted payload mismatch for %dB write", len(payload))
		}
		recs := parseTLSAppRecordWireLens(t, c.recorder.ReadBytes()[before:])
		if len(recs) != 1 {
			t.Fatalf("expected 1 TLS record for %dB write, got %v", len(payload), recs)
		}
		return recs[0]
	}

	// 1. Initial burst shapes H2 control frame (48B), inner ServerHello (160B),
	// inner Certificate+Finished (1800B), and Go H2 4096B flush chunk.
	for _, size := range []int{48, 160, 1800, 4096} {
		payload := bytes.Repeat([]byte{byte(size)}, size)
		wireLen := writeAndMeasureWire(payload)
		rawUnpadded := 5 + size + 1 + 16
		if wireLen <= rawUnpadded {
			t.Fatalf("expected initial burst shaping on %dB write: wireLen=%d <= unpadded=%d", size, wireLen, rawUnpadded)
		}
	}

	// 2. Drain remaining initial burst at zero elapsed time; subsequent rapid writes
	// must incur 0 bytes of padding (zero steady-state streaming overhead).
	smallChunk := bytes.Repeat([]byte("S"), 512)
	unpadded512 := 5 + len(smallChunk) + 1 + 16
	sawZeroOverhead := false
	for i := 0; i < 20; i++ {
		if wl := writeAndMeasureWire(smallChunk); wl == unpadded512 {
			sawZeroOverhead = true
			break
		}
	}
	if !sawZeroOverhead {
		t.Fatal("expected burst window to drain to 0 padding during continuous back-to-back streaming")
	}

	// 3. Advance clock by 40ms (> max 28ms idleGapNs) to simulate a new multiplexed
	// H2 stream opening on an un-updated mode="auto" long-lived connection.
	clockNano.Add(int64(40 * time.Millisecond))
	innerSH := bytes.Repeat([]byte("H"), 180)
	wireWake := writeAndMeasureWire(innerSH)
	if wireWake <= 5+len(innerSH)+1+16 {
		t.Fatalf("expected H2 idle-gap wakeup to re-arm inner-handshake outer padding, got unpadded wireLen=%d", wireWake)
	}
}

func TestStealthH2FrameSliverHoldback(t *testing.T) {
	origin := startMockOriginServer(t)
	fix := startRealityServerFixture(t, origin, func(cfg *Config) {
		cfg.EnableStealthShaping = true
	})

	c, err := dialRealityTestClient(t, fix.addr, fix.pubKey, fix.shortID, origin.certPool, time.Now(), makeDeterministicSeed(102), []string{"h2", "http/1.1"})
	if err != nil || !c.realityAuthed {
		t.Fatalf("REALITY handshake failed: err=%v", err)
	}
	defer c.uConn.Close()

	var srvConn *Conn
	select {
	case srvConn = <-fix.accepted:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for server Conn")
	}
	defer srvConn.Close()

	// 16393 bytes = 9-byte HTTP/2 DATA frame header + 16384-byte H2 payload.
	// Without sliver holdback, greedy maxPlaintext slicing emits [16406, 31] (9B stub).
	h2FullFrame := make([]byte, 16384+9)
	_, _ = rand.Read(h2FullFrame)

	before := len(c.recorder.ReadBytes())
	errCh := make(chan error, 1)
	go func() {
		_, werr := srvConn.Write(h2FullFrame)
		errCh <- werr
	}()
	got := make([]byte, len(h2FullFrame))
	if _, err := io.ReadFull(c.uConn, got); err != nil {
		t.Fatalf("read 16393B H2 frame: %v", err)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("write 16393B H2 frame: %v", err)
	}
	if !bytes.Equal(got, h2FullFrame) {
		t.Fatal("16393B H2 frame payload mismatch")
	}

	recs := parseTLSAppRecordWireLens(t, c.recorder.ReadBytes()[before:])
	if len(recs) != 2 {
		t.Fatalf("expected 2 TLS records for 16393B write, got %v", recs)
	}
	for i, rl := range recs {
		if rl < 512+22 {
			t.Fatalf("record[%d] = %d bytes exposed a tiny H2 frame-header sliver in %v", i, rl, recs)
		}
	}
}

func TestRFC8449RecordSizeLimitEnforcement(t *testing.T) {
	// 1. Unit check: record_size_limit < 64 MUST be rejected per RFC 8449 §4.
	validCH := &clientHelloMsg{
		vers:               VersionTLS12,
		random:             make([]byte, 32),
		sessionId:          make([]byte, 32),
		cipherSuites:       []uint16{TLS_AES_128_GCM_SHA256},
		compressionMethods: []uint8{0},
		serverName:         testMockSNI,
		supportedVersions:  []uint16{VersionTLS13},
		recordSizeLimit:    512,
	}
	marshaledValid, err := validCH.marshalMsg(false)
	if err != nil {
		t.Fatalf("marshal validCH: %v", err)
	}
	var parsedValid clientHelloMsg
	if !parsedValid.unmarshal(marshaledValid) || parsedValid.recordSizeLimit != 512 {
		t.Fatalf("expected recordSizeLimit=512 parsed, got %d", parsedValid.recordSizeLimit)
	}

	invalidCH := *validCH
	invalidCH.recordSizeLimit = 63
	marshaledInvalid, err := invalidCH.marshalMsg(false)
	if err != nil {
		t.Fatalf("marshal invalidCH: %v", err)
	}
	var parsedInvalid clientHelloMsg
	if parsedInvalid.unmarshal(marshaledInvalid) {
		t.Fatal("expected record_size_limit=63 (<64) to be rejected by unmarshal")
	}

	// 2. E2E REALITY handshake + padded & multi-record writes with client record_size_limit = 512.
	origin := startMockOriginServer(t)
	fix := startRealityServerFixture(t, origin, func(cfg *Config) {
		cfg.EnableStealthShaping = true
	})

	rawConn, err := net.DialTimeout("tcp", fix.addr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	rec := &recordingConn{Conn: rawConn}
	authed := false
	var authKey []byte

	utlsCfg := &utls.Config{
		ServerName:             testMockSNI,
		InsecureSkipVerify:     true,
		SessionTicketsDisabled: true,
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			cert, perr := x509.ParseCertificate(rawCerts[0])
			if perr != nil {
				return perr
			}
			if pub, ok := cert.PublicKey.(ed25519.PublicKey); ok {
				h := hmac.New(sha512.New, authKey)
				h.Write(pub)
				if bytes.Equal(h.Sum(nil), cert.Signature) {
					authed = true
					return nil
				}
			}
			return errors.New("not reality authed")
		},
	}

	const clientRSL uint16 = 512
	uConn := utls.UClient(rec, utlsCfg, utls.HelloCustom)
	spec := &utls.ClientHelloSpec{
		CipherSuites: []uint16{
			utls.TLS_AES_128_GCM_SHA256,
			utls.TLS_AES_256_GCM_SHA384,
			utls.TLS_CHACHA20_POLY1305_SHA256,
		},
		CompressionMethods: []byte{0},
		Extensions: []utls.TLSExtension{
			&utls.SNIExtension{ServerName: testMockSNI},
			&utls.SupportedCurvesExtension{Curves: []utls.CurveID{utls.X25519, utls.CurveP256}},
			&utls.SupportedPointsExtension{SupportedPoints: []byte{0}},
			&utls.ALPNExtension{AlpnProtocols: []string{"h2", "http/1.1"}},
			&utls.SignatureAlgorithmsExtension{SupportedSignatureAlgorithms: []utls.SignatureScheme{
				utls.ECDSAWithP256AndSHA256,
				utls.Ed25519,
				utls.PSSWithSHA256,
			}},
			&utls.KeyShareExtension{KeyShares: []utls.KeyShare{{Group: utls.X25519}}},
			&utls.PSKKeyExchangeModesExtension{Modes: []uint8{utls.PskModeDHE}},
			&utls.SupportedVersionsExtension{Versions: []uint16{utls.VersionTLS13}},
			&utls.FakeRecordSizeLimitExtension{Limit: clientRSL},
		},
	}
	if err := uConn.ApplyPreset(spec); err != nil {
		_ = rawConn.Close()
		t.Fatalf("ApplyPreset: %v", err)
	}
	if err := uConn.BuildHandshakeState(); err != nil {
		_ = rawConn.Close()
		t.Fatalf("BuildHandshakeState: %v", err)
	}

	hello := uConn.HandshakeState.Hello
	hello.SessionId = make([]byte, 32)
	rawHello, err := hello.Marshal()
	if err != nil {
		_ = rawConn.Close()
		t.Fatalf("Marshal: %v", err)
	}
	hello.Raw = rawHello
	copy(hello.Raw[39:], hello.SessionId)
	hello.SessionId[0], hello.SessionId[1], hello.SessionId[2] = 1, 8, 24
	binary.BigEndian.PutUint32(hello.SessionId[4:], uint32(time.Now().Unix()))
	copy(hello.SessionId[8:], fix.shortID[:])

	pubKey, _ := ecdh.X25519().NewPublicKey(fix.pubKey)
	shared, err := uConn.HandshakeState.State13.KeyShareKeys.Ecdhe.ECDH(pubKey)
	if err != nil {
		_ = rawConn.Close()
		t.Fatalf("ECDH: %v", err)
	}
	authKey, _ = hkdf.Key(sha256.New, shared, hello.Random[:20], "REALITY", 32)
	block, _ := aes.NewCipher(authKey)
	aeadCipher, _ := cipher.NewGCM(block)
	aeadCipher.Seal(hello.SessionId[:0], hello.Random[20:], hello.SessionId[:16], hello.Raw)
	copy(hello.Raw[39:], hello.SessionId)

	if err := uConn.Handshake(); err != nil || !authed {
		_ = rawConn.Close()
		t.Fatalf("Handshake with record_size_limit=512 failed: err=%v authed=%v", err, authed)
	}
	defer uConn.Close()

	var srvConn *Conn
	select {
	case srvConn = <-fix.accepted:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for server Conn")
	}
	defer srvConn.Close()

	if srvConn.peerRecordSizeLimit != clientRSL {
		t.Fatalf("expected server peerRecordSizeLimit=%d, got %d", clientRSL, srvConn.peerRecordSizeLimit)
	}

	// Both a 200B burst-padded write (whose target bucket > 1000B) and a 2500B multi-record write
	// must strictly stay <= 5 + 512 + 16 = 533 wire bytes per TLS 1.3 record!
	maxAllowedWire := 5 + int(clientRSL) + 16
	for _, sz := range []int{80, 200, 500, 2500} {
		before := len(rec.ReadBytes())
		payload := bytes.Repeat([]byte{byte(sz)}, sz)
		errCh := make(chan error, 1)
		go func() {
			_, werr := srvConn.Write(payload)
			errCh <- werr
		}()
		got := make([]byte, sz)
		if _, rerr := io.ReadFull(uConn, got); rerr != nil {
			t.Fatalf("read %dB under record_size_limit=512: %v", sz, rerr)
		}
		if werr := <-errCh; werr != nil {
			t.Fatalf("write %dB under record_size_limit=512: %v", sz, werr)
		}
		if !bytes.Equal(got, payload) {
			t.Fatalf("payload mismatch for %dB", sz)
		}
		for _, wl := range parseTLSAppRecordWireLens(t, rec.ReadBytes()[before:]) {
			if wl > maxAllowedWire {
				t.Fatalf("RFC 8449 violation on %dB write: wire record %dB exceeds max %dB (record_size_limit=%d)", sz, wl, maxAllowedWire, clientRSL)
			}
		}
	}
}

func TestStealthTransportIsolationRawTCPvsNewListener(t *testing.T) {
	origin := startMockOriginServer(t)

	// 1. Direct Server() (used by tcp/hub.go for VLESS+TCP+xtls-rprx-vision+REALITY)
	// MUST NOT double-pad Vision's native single-MSS handshake packets by default.
	rawTCPFix := startRealityServerFixture(t, origin, nil)
	cRaw, err := dialRealityTestClient(t, rawTCPFix.addr, rawTCPFix.pubKey, rawTCPFix.shortID, origin.certPool, time.Now(), makeDeterministicSeed(105), []string{"h2", "http/1.1"})
	if err != nil || !cRaw.realityAuthed {
		t.Fatalf("raw TCP REALITY handshake failed: err=%v", err)
	}
	defer cRaw.uConn.Close()

	var srvRaw *Conn
	select {
	case srvRaw = <-rawTCPFix.accepted:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for raw TCP server Conn")
	}
	defer srvRaw.Close()

	visionPacket := bytes.Repeat([]byte("V"), 1150) // typical Vision single-MSS padded record
	beforeRaw := len(cRaw.recorder.ReadBytes())
	errCh := make(chan error, 1)
	go func() {
		_, werr := srvRaw.Write(visionPacket)
		errCh <- werr
	}()
	gotRaw := make([]byte, len(visionPacket))
	if _, err := io.ReadFull(cRaw.uConn, gotRaw); err != nil {
		t.Fatalf("read raw TCP Vision packet: %v", err)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("write raw TCP Vision packet: %v", err)
	}
	recsRaw := parseTLSAppRecordWireLens(t, cRaw.recorder.ReadBytes()[beforeRaw:])
	wantExactRaw := 5 + len(visionPacket) + 1 + 16
	if len(recsRaw) != 1 || recsRaw[0] != wantExactRaw {
		t.Fatalf("raw TCP+REALITY (Vision path) should emit exact %dB wire record without H2 double-padding, got %v", wantExactRaw, recsRaw)
	}

	// 2. NewListener() (used by splithttp/hub.go for VLESS+XHTTP+REALITY and grpc/hub.go)
	// MUST automatically enable polymorphic outer stealth shaping without extra config flags.
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	h2Cfg := rawTCPFix.config.Clone()
	h2Ln := NewListener(rawLn, h2Cfg)
	defer h2Ln.Close()

	acceptedH2 := make(chan net.Conn, 1)
	go func() {
		conn, aerr := h2Ln.Accept()
		if aerr == nil {
			acceptedH2 <- conn
		}
	}()

	cH2, err := dialRealityTestClient(t, rawLn.Addr().String(), rawTCPFix.pubKey, rawTCPFix.shortID, origin.certPool, time.Now(), makeDeterministicSeed(106), []string{"h2", "http/1.1"})
	if err != nil || !cH2.realityAuthed {
		t.Fatalf("NewListener REALITY handshake failed: err=%v", err)
	}
	defer cH2.uConn.Close()

	var srvH2 net.Conn
	select {
	case srvH2 = <-acceptedH2:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for NewListener Conn")
	}
	defer srvH2.Close()

	h2ControlFrame := bytes.Repeat([]byte("H"), 64)
	beforeH2 := len(cH2.recorder.ReadBytes())
	go func() {
		_, werr := srvH2.Write(h2ControlFrame)
		errCh <- werr
	}()
	gotH2 := make([]byte, len(h2ControlFrame))
	if _, err := io.ReadFull(cH2.uConn, gotH2); err != nil {
		t.Fatalf("read NewListener H2 packet: %v", err)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("write NewListener H2 packet: %v", err)
	}
	recsH2 := parseTLSAppRecordWireLens(t, cH2.recorder.ReadBytes()[beforeH2:])
	unpaddedH2 := 5 + len(h2ControlFrame) + 1 + 16
	if len(recsH2) != 1 || recsH2[0] <= unpaddedH2 {
		t.Fatalf("NewListener (XHTTP+REALITY path) must auto-enable outer stealth shaping: got %v <= unpadded %dB", recsH2, unpaddedH2)
	}
}
