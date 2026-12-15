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

	// Verify Config default ReplayCache window behavior.
	cfgZero := &Config{}
	if got := cfgZero.getReplayCache().Window(); got != 60*time.Second {
		t.Fatalf("expected default 60s replay window when MaxTimeDiff==0, got %v", got)
	}
	if got := cfgZero.getReplayCache().MaxEntriesPerShard(); got != defaultReplayMaxPerShard {
		t.Fatalf("expected default maxPerShard=%d, got %d", defaultReplayMaxPerShard, got)
	}
	cfg60 := &Config{MaxTimeDiff: 60 * time.Second}
	if got := cfg60.getReplayCache().Window(); got != 120*time.Second {
		t.Fatalf("expected 2*MaxTimeDiff (120s) replay window for positive clock skew coverage, got %v", got)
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

		key1 := detectKey(origin.addr, testMockSNI, 1)
		rawEntry, ok := detectEntries.Load(key1)
		if !ok {
			t.Fatal("expected detectEntry to be registered")
		}
		entry := rawEntry.(*detectEntry)
		select {
		case <-entry.readyCh:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for initial failed probe to finish")
		}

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

		// Wait until all initial/refresh probe goroutines finish clearing refreshing flags
		// before swapping package-level detectNow under -race.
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
		cfg.HandshakeTimeout = 150 * time.Millisecond
	})

	key := detectKey(origin.addr, testMockSNI, 1)
	GlobalPostHandshakeRecordsLens.Store(key, []int{})
	GlobalMaxCSSMsgCount.Store(key, 16)
	t.Cleanup(func() {
		GlobalPostHandshakeRecordsLens.Delete(key)
		GlobalMaxCSSMsgCount.Delete(key)
		detectEntries.Delete(key)
	})

	// 1. Slowloris probe stalls before ClientHello -> server terminates within HandshakeTimeout.
	slowConn, err := net.DialTimeout("tcp", fix.addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial slowloris: %v", err)
	}
	defer slowConn.Close()
	select {
	case serr := <-fix.srvErrs:
		if serr == nil {
			t.Fatal("expected error on slowloris timeout")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("slowloris connection was not timed out by HandshakeTimeout")
	}

	// 2. Slowloris probe sends valid REALITY ClientHello, reads ServerHello, then stalls before ClientFinished.
	tplStall := buildRealityClientHelloTemplate(t, fix.pubKey, fix.shortID, time.Now(), []string{"http/1.1"})
	stallConn, err := net.DialTimeout("tcp", fix.addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial stall client: %v", err)
	}
	defer stallConn.Close()
	// Wrap ClientHello in TLS record header {22, 3, 1, len_hi, len_lo}.
	rec := make([]byte, 5+len(tplStall.rawHello))
	rec[0] = 22
	rec[1] = 3
	rec[2] = 1
	binary.BigEndian.PutUint16(rec[3:5], uint16(len(tplStall.rawHello)))
	copy(rec[5:], tplStall.rawHello)
	if _, err := stallConn.Write(rec); err != nil {
		t.Fatalf("write stall ClientHello: %v", err)
	}
	// Drain server handshake response so server advances to readClientFinished(), then stall.
	_ = stallConn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	drainBuf := make([]byte, 4096)
	_, _ = stallConn.Read(drainBuf)
	select {
	case serr := <-fix.srvErrs:
		if serr == nil {
			t.Fatal("expected error when client stalls before ClientFinished")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("slow ClientFinished connection was not timed out by HandshakeTimeout")
	}

	// 3. Authenticated REALITY conn: deadline MUST be cleared so idle > HandshakeTimeout still works.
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

	// 3. Fallback conn: deadline MUST be cleared so long-lived fallback to origin works.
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
	status, body, err := doHTTPGetOverConn(tlsFallback)
	if err != nil || status != http.StatusOK || body != testMockOriginBody {
		t.Fatalf("long-lived fallback HTTP failed after HandshakeTimeout: status=%d body=%q err=%v", status, body, err)
	}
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
