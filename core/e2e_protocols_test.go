package core

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/apernet/quic-go"
	panel "github.com/wyx2685/v2node/api/v2board"
	"github.com/wyx2685/v2node/conf"
	_ "github.com/wyx2685/v2node/core/distro/all"
	"github.com/wyx2685/v2node/limiter"
	xdispatcher "github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/app/proxyman"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	xuuid "github.com/xtls/xray-core/common/uuid"
	"github.com/xtls/xray-core/core"
	coreConf "github.com/xtls/xray-core/infra/conf"
	"google.golang.org/protobuf/proto"
)

var e2eLimiterInitOnce sync.Once

func ensureE2ELimiterInit() {
	e2eLimiterInitOnce.Do(func() {
		limiter.Init()
	})
}

func freeTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("freeTCPPort failed: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func freeUDPPort(t *testing.T) int {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("freeUDPPort failed: %v", err)
	}
	port := pc.LocalAddr().(*net.UDPAddr).Port
	_ = pc.Close()
	return port
}

func startRawTCPEchoServer(t *testing.T) xnet.Destination {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("startRawTCPEchoServer listen failed: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				_, _ = io.Copy(c, c)
			}(conn)
		}
	}()

	port := ln.Addr().(*net.TCPAddr).Port
	return xnet.TCPDestination(xnet.IPAddress(net.ParseIP("127.0.0.1")), xnet.Port(port))
}

func startAsymmetricTCPServer(t *testing.T, wantUpBytes int, downPayload []byte) xnet.Destination {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("startAsymmetricTCPServer listen failed: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				_ = c.SetDeadline(time.Now().Add(10 * time.Second))
				upBuf := make([]byte, wantUpBytes)
				if _, err := io.ReadFull(c, upBuf); err != nil {
					return
				}
				_, _ = c.Write(downPayload)
			}(conn)
		}
	}()

	port := ln.Addr().(*net.TCPAddr).Port
	return xnet.TCPDestination(xnet.IPAddress(net.ParseIP("127.0.0.1")), xnet.Port(port))
}

func startUDPEchoServer(t *testing.T) *net.UDPAddr {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("startUDPEchoServer listen failed: %v", err)
	}
	t.Cleanup(func() { _ = pc.Close() })

	go func() {
		buf := make([]byte, 64*1024)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			reply := append([]byte("UDP-ECHO:"), buf[:n]...)
			_, _ = pc.WriteTo(reply, addr)
		}
	}()

	return pc.LocalAddr().(*net.UDPAddr)
}

func mustTempCertForDomains(t *testing.T, includeLoopbackIP bool, domains ...string) (certFile, keyFile, pinSHA256 string, tlsPair tls.Certificate) {
	t.Helper()
	dir := t.TempDir()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cn := "localhost"
	if len(domains) > 0 {
		cn = domains[0]
	}
	tmpl := &x509.Certificate{
		Version:               3,
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: cn},
		DNSNames:              domains,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
	}
	if includeLoopbackIP {
		tmpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	certFile = filepath.Join(dir, "cert.pem")
	keyFile = filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certFile, certPEM, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, keyPEM, 0600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(der)
	pinSHA256 = hex.EncodeToString(sum[:])
	tlsPair, err = tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return certFile, keyFile, pinSHA256, tlsPair
}

func makeRealSingboxAndClientECH(t *testing.T, outerSNI string) (singboxServerKeysB64, clientECHConfigListB64 string) {
	t.Helper()
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubBytes := priv.PublicKey().Bytes()
	privBytes := priv.Bytes()
	configID := byte(77)

	// RFC 9849 ECHConfigContents:
	// HpkeKeyConfig { config_id(1), kem_id=0x0020(2), public_key<32>(2+32), cipher_suites<4>(2+4: HKDF-SHA256 0x0001 + AES-128-GCM 0x0001) }
	// maximum_name_length(1), public_name(1+len), extensions(2)
	var body []byte
	body = append(body, configID)
	body = binary.BigEndian.AppendUint16(body, 0x0020) // DHKEM(X25519, HKDF-SHA256)
	body = binary.BigEndian.AppendUint16(body, uint16(len(pubBytes)))
	body = append(body, pubBytes...)
	body = binary.BigEndian.AppendUint16(body, 4)      // 1 HpkeSymmetricCipherSuite (4 bytes)
	body = binary.BigEndian.AppendUint16(body, 0x0001) // HKDF-SHA256
	body = binary.BigEndian.AppendUint16(body, 0x0001) // AES-128-GCM
	body = append(body, 0)                             // maximum_name_length
	body = append(body, byte(len(outerSNI)))
	body = append(body, outerSNI...)
	body = binary.BigEndian.AppendUint16(body, 0) // empty extensions

	var echConfig []byte
	echConfig = binary.BigEndian.AppendUint16(echConfig, 0xfe0d)
	echConfig = binary.BigEndian.AppendUint16(echConfig, uint16(len(body)))
	echConfig = append(echConfig, body...)

	var echConfigList []byte
	echConfigList = binary.BigEndian.AppendUint16(echConfigList, uint16(len(echConfig)))
	echConfigList = append(echConfigList, echConfig...)

	var singboxKeys []byte
	singboxKeys = append(singboxKeys, echConfigList...)
	singboxKeys = binary.BigEndian.AppendUint16(singboxKeys, 1) // num_keys = 1
	singboxKeys = append(singboxKeys, configID)
	singboxKeys = binary.BigEndian.AppendUint16(singboxKeys, uint16(len(privBytes)))
	singboxKeys = append(singboxKeys, privBytes...)

	return base64.StdEncoding.EncodeToString(singboxKeys), base64.StdEncoding.EncodeToString(echConfigList)
}

func makeRealityKeyPair(t *testing.T) (privB64, pubB64 string) {
	t.Helper()
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		t.Fatal(err)
	}
	raw[0] &= 248
	raw[31] &= 127
	raw[31] |= 64
	priv, err := ecdh.X25519().NewPrivateKey(raw[:])
	if err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(priv.Bytes()), base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes())
}

// attachLoopbackEchoRoute allows the V2Core server to proxy specifically to 127.0.0.1 (our local echo targets)
// via a targeted route_ip rule while leaving Default outbound's 0ms SSRF block intact for all other private IPs (e.g. 127.0.0.2).
func attachLoopbackEchoRoute(info *panel.NodeInfo) {
	loopbackFreedom := `{"protocol":"freedom","tag":"e2e_loopback_target"}`
	info.Common.Routes = append(info.Common.Routes, panel.Route{
		Id:          999,
		Action:      "route_ip",
		Match:       []string{"127.0.0.1/32"},
		ActionValue: &loopbackFreedom,
	})
}

func startLiveV2CoreNode(t *testing.T, info *panel.NodeInfo, users []panel.UserInfo) (*V2Core, *limiter.Limiter) {
	t.Helper()
	ensureE2ELimiterInit()
	attachLoopbackEchoRoute(info)

	if err := ValidateCoreConfig(conf.New(), []*panel.NodeInfo{info}); err != nil {
		t.Fatalf("ValidateCoreConfig(%s) failed: %v", info.Tag, err)
	}

	lim := limiter.AddLimiter(info.Type, info.Tag, users, make(map[int]int))
	t.Cleanup(func() { limiter.DeleteLimiter(info.Tag) })

	vc := New(conf.New())
	if err := vc.Start([]*panel.NodeInfo{info}); err != nil {
		t.Fatalf("V2Core.Start(%s) failed: %v", info.Tag, err)
	}
	t.Cleanup(func() { _ = vc.Close() })

	if err := vc.AddNode(info.Tag, info); err != nil {
		t.Fatalf("V2Core.AddNode(%s) failed: %v", info.Tag, err)
	}
	if len(users) > 0 {
		added, err := vc.AddUsers(&AddUsersParams{
			Tag:      info.Tag,
			Users:    users,
			NodeInfo: info,
		})
		if err != nil || added != len(users) {
			t.Fatalf("V2Core.AddUsers(%s) failed: added=%d want=%d err=%v", info.Tag, added, len(users), err)
		}
		if info.Type == "anytls" {
			// Upstream xray-core proxy/anytls batches AddUser updates with a 200ms debounce timer.
			time.Sleep(260 * time.Millisecond)
		}
	}
	return vc, lim
}

func startClientXrayInstance(t *testing.T, rawOutboundJSON string) *core.Instance {
	t.Helper()
	var outDetour coreConf.OutboundDetourConfig
	if err := json.Unmarshal([]byte(rawOutboundJSON), &outDetour); err != nil {
		t.Fatalf("unmarshal client outbound JSON failed: %v\nJSON:\n%s", err, rawOutboundJSON)
	}
	builtOut, err := outDetour.Build()
	if err != nil {
		t.Fatalf("build client outbound failed: %v\nJSON:\n%s", err, rawOutboundJSON)
	}
	logCfg := (&coreConf.LogConfig{LogLevel: "error"}).Build()
	policyCfg, _ := (&coreConf.PolicyConfig{
		Levels: map[uint32]*coreConf.Policy{
			0: {
				Handshake:      proto.Uint32(8),
				ConnectionIdle: proto.Uint32(30),
				UplinkOnly:     proto.Uint32(0),
				DownlinkOnly:   proto.Uint32(0),
			},
		},
	}).Build()
	cfg := &core.Config{
		App: []*serial.TypedMessage{
			serial.ToTypedMessage(logCfg),
			serial.ToTypedMessage(&xdispatcher.Config{}),
			serial.ToTypedMessage(&proxyman.InboundConfig{}),
			serial.ToTypedMessage(&proxyman.OutboundConfig{}),
			serial.ToTypedMessage(policyCfg),
		},
		Outbound: []*core.OutboundHandlerConfig{builtOut},
	}
	inst, err := core.New(cfg)
	if err != nil {
		t.Fatalf("core.New client failed: %v", err)
	}
	if err := inst.Start(); err != nil {
		t.Fatalf("client inst.Start failed: %v", err)
	}
	t.Cleanup(func() { _ = inst.Close() })
	return inst
}

func verifyClientTCPEcho(t *testing.T, client *core.Instance, dest xnet.Destination, size int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()

	conn, err := core.Dial(ctx, client, dest)
	if err != nil {
		t.Fatalf("core.Dial(%v) failed: %v", dest, err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(12 * time.Second))

	payload := make([]byte, size)
	if _, err := rand.Read(payload); err != nil {
		t.Fatal(err)
	}

	errCh := make(chan error, 1)
	go func() {
		_, wErr := conn.Write(payload)
		errCh <- wErr
	}()

	got := make([]byte, size)
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("io.ReadFull(%d bytes) failed: %v", size, err)
	}
	if wErr := <-errCh; wErr != nil {
		t.Fatalf("conn.Write(%d bytes) failed: %v", size, wErr)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("echoed TCP payload mismatch (%d bytes)", size)
	}
}

func verifyClientUDPEcho(t *testing.T, client *core.Instance, udpTarget *net.UDPAddr) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	pconn, err := core.DialUDP(ctx, client)
	if err != nil {
		t.Fatalf("core.DialUDP failed: %v", err)
	}
	defer func() { _ = pconn.Close() }()

	payload := make([]byte, 1200)
	if _, err := rand.Read(payload); err != nil {
		t.Fatal(err)
	}
	want := append([]byte("UDP-ECHO:"), payload...)

	type udpReadResult struct {
		data []byte
		err  error
	}
	resCh := make(chan udpReadResult, 1)
	go func() {
		buf := make([]byte, 8192)
		n, _, rErr := pconn.ReadFrom(buf)
		if rErr != nil {
			resCh <- udpReadResult{err: rErr}
			return
		}
		cp := make([]byte, n)
		copy(cp, buf[:n])
		resCh <- udpReadResult{data: cp}
	}()

	if _, err := pconn.WriteTo(payload, udpTarget); err != nil {
		t.Fatalf("pconn.WriteTo failed: %v", err)
	}

	select {
	case res := <-resCh:
		if res.err != nil {
			t.Fatalf("pconn.ReadFrom failed: %v", res.err)
		}
		if !bytes.Equal(res.data, want) {
			t.Fatalf("echoed UDP payload mismatch: got %d bytes, want %d bytes", len(res.data), len(want))
		}
	case <-time.After(6 * time.Second):
		t.Fatalf("UDP echo timed out after 6s")
	}
}

func startLocalTLS13OriginServer(t *testing.T, serverName string) (port int, certDER []byte, activeConns *atomic.Int32) {
	t.Helper()
	_, _, _, tlsPair := mustTempCertForDomains(t, true, serverName)
	certDER = tlsPair.Certificate[0]

	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{tlsPair},
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		NextProtos:   []string{"h2", "http/1.1"},
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", tlsCfg)
	if err != nil {
		t.Fatalf("startLocalTLS13OriginServer failed: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	var count atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			count.Add(1)
			go func(conn net.Conn) {
				defer func() {
					count.Add(-1)
					_ = conn.Close()
				}()
				_ = conn.SetDeadline(time.Now().Add(25 * time.Second))
				tc := conn.(*tls.Conn)
				if err := tc.Handshake(); err != nil {
					return
				}
				var reqBuf [1024]byte
				n, err := tc.Read(reqBuf[:])
				if n > 0 && strings.HasPrefix(string(reqBuf[:n]), "GET ") {
					_, _ = tc.Write([]byte("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 19\r\nConnection: close\r\n\r\nORIGIN-FALLBACK-OK\n"))
					return
				}
				if err != nil {
					return
				}
			}(c)
		}
	}()

	return ln.Addr().(*net.TCPAddr).Port, certDER, &count
}

// startClientHelloRecordingForwarder proxies TCP connections to targetAddr while capturing the first raw TLS ClientHello record.
func startClientHelloRecordingForwarder(t *testing.T, targetAddr string) (proxyPort int, getCapturedHello func() []byte) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	var mu sync.Mutex
	var captured []byte

	go func() {
		for {
			inConn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(clientConn net.Conn) {
				defer func() { _ = clientConn.Close() }()
				upConn, err := net.DialTimeout("tcp", targetAddr, 5*time.Second)
				if err != nil {
					return
				}
				defer func() { _ = upConn.Close() }()

				// Read first TLS record header (5 bytes) + body to capture exact ClientHello bytes.
				var hdr [5]byte
				if _, err := io.ReadFull(clientConn, hdr[:]); err == nil {
					recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
					body := make([]byte, recLen)
					if _, err := io.ReadFull(clientConn, body); err == nil {
						fullRecord := append(hdr[:], body...)
						mu.Lock()
						if len(captured) == 0 {
							captured = fullRecord
						}
						mu.Unlock()
						_, _ = upConn.Write(fullRecord)
					}
				}

				done := make(chan struct{})
				go func() {
					_, _ = io.Copy(upConn, clientConn)
					_ = upConn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
					close(done)
				}()
				_, _ = io.Copy(clientConn, upConn)
				<-done
			}(inConn)
		}
	}()

	return ln.Addr().(*net.TCPAddr).Port, func() []byte {
		mu.Lock()
		defer mu.Unlock()
		return append([]byte(nil), captured...)
	}
}

func TestE2EProtocolsAndAntiCensorship(t *testing.T) {
	echoDest := startRawTCPEchoServer(t)
	udpEchoAddr := startUDPEchoServer(t)

	t.Run("VLESS_REALITY_Vision_Fallback_AntiReplay_And_PreAuth8sNoTimingOracle", func(t *testing.T) {
		const realitySNI = "www.reality-origin.test"
		originPort, originDER, _ := startLocalTLS13OriginServer(t, realitySNI)
		privKey, pubKey := makeRealityKeyPair(t)
		serverPort := freeTCPPort(t)
		userUUID := "11111111-1111-1111-1111-111111111111"

		node := &panel.NodeInfo{
			Id:       101,
			Type:     "vless",
			Security: panel.Reality,
			Tag:      "e2e-vless-reality-vision",
			Common: &panel.CommonNode{
				Protocol:   "vless",
				ListenIP:   "127.0.0.1",
				ServerPort: serverPort,
				Network:    "tcp",
				Flow:       "xtls-rprx-vision",
				TlsSettings: panel.TlsSettings{
					Dest:        fmt.Sprintf("127.0.0.1:%d", originPort),
					ServerPort:  panel.FlexString(fmt.Sprintf("%d", originPort)),
					ServerNames: []string{realitySNI},
					ShortIds:    []string{"01234567"},
					PrivateKey:  privKey,
				},
			},
		}
		vc, _ := startLiveV2CoreNode(t, node, []panel.UserInfo{{Id: 1001, Uuid: userUUID}})

		// Route first authenticated client connection through recording forwarder to capture genuine wire ClientHello.
		realityAddr := fmt.Sprintf("127.0.0.1:%d", serverPort)
		proxyPort, getCapturedHello := startClientHelloRecordingForwarder(t, realityAddr)

		clientJSON := fmt.Sprintf(`{
			"protocol": "vless",
			"settings": {
				"address": "127.0.0.1",
				"port": %d,
				"id": %q,
				"flow": "xtls-rprx-vision",
				"encryption": "none"
			},
			"streamSettings": {
				"network": "tcp",
				"security": "reality",
				"realitySettings": {
					"serverName": %q,
					"fingerprint": "chrome",
					"publicKey": %q,
					"shortId": "01234567"
				}
			}
		}`, proxyPort, userUUID, realitySNI, pubKey)
		client := startClientXrayInstance(t, clientJSON)
		// Use request->response target (128 KiB up followed by 128 KiB down) matching real TLS/HTTP traffic flow
		// so upstream xray-core VisionReader and VisionWriter do not concurrently mutate non-atomic NumberOfPacketToFilter.
		visionDown := make([]byte, 128*1024)
		_, _ = rand.Read(visionDown)
		visionTarget := startAsymmetricTCPServer(t, 128*1024, visionDown)
		vCtx, vCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer vCancel()
		vConn, err := core.Dial(vCtx, client, visionTarget)
		if err != nil {
			t.Fatalf("Vision core.Dial failed: %v", err)
		}
		visionUp := make([]byte, 128*1024)
		_, _ = rand.Read(visionUp)
		if _, err := vConn.Write(visionUp); err != nil {
			_ = vConn.Close()
			t.Fatalf("Vision write failed: %v", err)
		}
		gotVisionDown := make([]byte, len(visionDown))
		if _, err := io.ReadFull(vConn, gotVisionDown); err != nil {
			_ = vConn.Close()
			t.Fatalf("Vision read failed: %v", err)
		}
		_ = vConn.Close()
		if !bytes.Equal(gotVisionDown, visionDown) {
			t.Fatalf("Vision downlink payload mismatch")
		}

		// Verify traffic accounting on Vision stream (SizeStatWriter outermost compatibility)
		traffic, _, err := vc.GetUserTrafficSlice(node.Tag, 0)
		if err != nil || len(traffic) != 1 || traffic[0].Upload < 128*1024 || traffic[0].Download < 128*1024 {
			t.Fatalf("unexpected Vision traffic accounting: %+v err=%v", traffic, err)
		}

		// 1) Unauthorized standard TLS client probe must transparently reach the real TLS 1.3 origin with origin cert.
		probeConn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", realityAddr, &tls.Config{
			ServerName:         realitySNI,
			InsecureSkipVerify: true,
			NextProtos:         []string{"http/1.1"},
		})
		if err != nil {
			t.Fatalf("unauthenticated TLS probe failed instead of falling back to origin: %v", err)
		}
		state := probeConn.ConnectionState()
		if len(state.PeerCertificates) == 0 || !bytes.Equal(state.PeerCertificates[0].Raw, originDER) {
			_ = probeConn.Close()
			t.Fatalf("expected REALITY fallback to serve authentic origin X.509 certificate")
		}
		_, _ = probeConn.Write([]byte("GET / HTTP/1.1\r\nHost: " + realitySNI + "\r\n\r\n"))
		respBytes, err := io.ReadAll(probeConn)
		_ = probeConn.Close()
		if err != nil || !strings.Contains(string(respBytes), "ORIGIN-FALLBACK-OK") {
			t.Fatalf("expected authentic origin HTTP body on fallback, got %q err=%v", string(respBytes), err)
		}

		// 2) Replaying the exact authenticated REALITY ClientHello bytes must NOT RST or send a TLS alert;
		// it must hit ReplayCache and silently forward to origin (which replies with TLS 0x16 ServerHello).
		capturedHello := getCapturedHello()
		if len(capturedHello) < 40 {
			t.Fatalf("expected captured REALITY ClientHello bytes, got %d bytes", len(capturedHello))
		}
		replayConn, err := net.DialTimeout("tcp", realityAddr, 5*time.Second)
		if err != nil {
			t.Fatalf("dial for replay check failed: %v", err)
		}
		_ = replayConn.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := replayConn.Write(capturedHello); err != nil {
			_ = replayConn.Close()
			t.Fatalf("write replayed ClientHello failed: %v", err)
		}
		var replyHdr [6]byte
		if _, err := io.ReadFull(replayConn, replyHdr[:]); err != nil {
			_ = replayConn.Close()
			t.Fatalf("replayed ClientHello caused abrupt close/RST instead of silent origin fallback: %v", err)
		}
		_ = replayConn.Close()
		if replyHdr[0] != 0x16 || replyHdr[5] != 0x02 {
			t.Fatalf("expected silent origin ServerHello (0x16,0x02) on replayed ClientHello, got record=0x%02x hs=0x%02x", replyHdr[0], replyHdr[5])
		}

		// 3) R-1 Timing Oracle Regression Check: pre-auth idle connection held >8.0s (8.5s) MUST NOT be dropped!
		slowRawConn, err := net.DialTimeout("tcp", realityAddr, 5*time.Second)
		if err != nil {
			t.Fatalf("dial for >8s pre-auth timing test failed: %v", err)
		}
		defer func() { _ = slowRawConn.Close() }()
		time.Sleep(8500 * time.Millisecond)

		slowTLS := tls.Client(slowRawConn, &tls.Config{
			ServerName:         realitySNI,
			InsecureSkipVerify: true,
			NextProtos:         []string{"http/1.1"},
		})
		_ = slowRawConn.SetDeadline(time.Now().Add(5 * time.Second))
		if err := slowTLS.Handshake(); err != nil {
			t.Fatalf("pre-auth connection held 8.5s was prematurely dropped (8s timing oracle!): %v", err)
		}
		_, _ = slowTLS.Write([]byte("GET / HTTP/1.1\r\nHost: " + realitySNI + "\r\n\r\n"))
		slowResp, err := io.ReadAll(slowTLS)
		if err != nil || !strings.Contains(string(slowResp), "ORIGIN-FALLBACK-OK") {
			t.Fatalf("expected clean origin response after 8.5s pre-auth delay, got %q err=%v", string(slowResp), err)
		}
	})

	t.Run("VLESS_PQ_MLKEM768X25519Plus", func(t *testing.T) {
		var pqSeed [64]byte
		if _, err := rand.Read(pqSeed[:]); err != nil {
			t.Fatal(err)
		}
		dk, err := mlkem.NewDecapsulationKey768(pqSeed[:])
		if err != nil {
			t.Fatal(err)
		}
		serverKeyPQ := base64.RawURLEncoding.EncodeToString(pqSeed[:])
		clientKeyPQ := base64.RawURLEncoding.EncodeToString(dk.EncapsulationKey().Bytes())
		serverPort := freeTCPPort(t)
		userUUID := "22222222-2222-2222-2222-222222222222"

		node := &panel.NodeInfo{
			Id:       102,
			Type:     "vless",
			Security: panel.None,
			Tag:      "e2e-vless-pq",
			Common: &panel.CommonNode{
				Protocol:   "vless",
				ListenIP:   "127.0.0.1",
				ServerPort: serverPort,
				Network:    "tcp",
				Encryption: "mlkem768x25519plus",
				EncryptionSettings: panel.EncSettings{
					Mode:          "native",
					Ticket:        "600s",
					ServerPadding: "100-200-500",
					PrivateKey:    serverKeyPQ,
				},
			},
		}
		startLiveV2CoreNode(t, node, []panel.UserInfo{{Id: 1002, Uuid: userUUID}})

		clientEnc := "mlkem768x25519plus.native.0rtt.100-200-500." + clientKeyPQ
		clientJSON := fmt.Sprintf(`{
			"protocol": "vless",
			"settings": {
				"address": "127.0.0.1",
				"port": %d,
				"id": %q,
				"encryption": %q
			},
			"streamSettings": {
				"network": "tcp"
			}
		}`, serverPort, userUUID, clientEnc)
		client := startClientXrayInstance(t, clientJSON)
		verifyClientTCPEcho(t, client, echoDest, 96*1024)
	})

	t.Run("VLESS_XHTTP_PaddingObfs_And_Trojan_XHTTP_Coalescer", func(t *testing.T) {
		// 1) VLESS + XHTTP (DispatchLink + asyncCoalesceWriter + xPaddingObfsMode)
		vlessPort := freeTCPPort(t)
		vlessUUID := "33333333-3333-3333-3333-333333333333"
		vlessNode := &panel.NodeInfo{
			Id:       103,
			Type:     "vless",
			Security: panel.None,
			Tag:      "e2e-vless-xhttp",
			Common: &panel.CommonNode{
				Protocol:   "vless",
				ListenIP:   "127.0.0.1",
				ServerPort: vlessPort,
				Network:    "xhttp",
				NetworkSettings: json.RawMessage(`{
					"path": "/xhttp-vless",
					"mode": "stream-up",
					"extra": {
						"xPaddingObfsMode": true,
						"xPaddingBytes": "120-360",
						"noGRPCHeader": true
					}
				}`),
			},
		}
		startLiveV2CoreNode(t, vlessNode, []panel.UserInfo{{Id: 1003, Uuid: vlessUUID}})

		vlessClientJSON := fmt.Sprintf(`{
			"protocol": "vless",
			"settings": {
				"address": "127.0.0.1",
				"port": %d,
				"id": %q,
				"encryption": "none"
			},
			"streamSettings": {
				"network": "splithttp",
				"splithttpSettings": {
					"path": "/xhttp-vless",
					"mode": "stream-up",
					"xPaddingObfsMode": true,
					"xPaddingBytes": "120-360",
					"noGRPCHeader": true
				}
			}
		}`, vlessPort, vlessUUID)
		vlessClient := startClientXrayInstance(t, vlessClientJSON)
		verifyClientTCPEcho(t, vlessClient, echoDest, 256*1024)

		// 2) Trojan + XHTTP (Dispatch getLink + coalesceTimeoutReader)
		trojanPort := freeTCPPort(t)
		trojanPass := "trojan-xhttp-secret-pass"
		trojanNode := &panel.NodeInfo{
			Id:       104,
			Type:     "trojan",
			Security: panel.None,
			Tag:      "e2e-trojan-xhttp",
			Common: &panel.CommonNode{
				Protocol:        "trojan",
				ListenIP:        "127.0.0.1",
				ServerPort:      trojanPort,
				Network:         "xhttp",
				NetworkSettings: json.RawMessage(`{"path":"/xhttp-trojan","mode":"packet-up"}`),
			},
		}
		startLiveV2CoreNode(t, trojanNode, []panel.UserInfo{{Id: 1004, Uuid: trojanPass}})

		trojanClientJSON := fmt.Sprintf(`{
			"protocol": "trojan",
			"settings": {
				"address": "127.0.0.1",
				"port": %d,
				"password": %q
			},
			"streamSettings": {
				"network": "splithttp",
				"splithttpSettings": {
					"path": "/xhttp-trojan",
					"mode": "packet-up"
				}
			}
		}`, trojanPort, trojanPass)
		trojanClient := startClientXrayInstance(t, trojanClientJSON)
		verifyClientTCPEcho(t, trojanClient, echoDest, 256*1024)
	})

	t.Run("Trojan_TLS_CustomECH_SingboxKeyNormalization", func(t *testing.T) {
		const outerSNI = "front.ech-outer.test"
		const innerSNI = "inner.ech-trojan.test"
		// Leaf cert is valid ONLY for innerSNI, with RejectUnknownSni=true: proves ECH decrypts inner ClientHello!
		certFile, keyFile, pinHash, _ := mustTempCertForDomains(t, false, innerSNI)
		singboxServerKeysB64, clientECHConfigListB64 := makeRealSingboxAndClientECH(t, outerSNI)
		serverPort := freeTCPPort(t)
		trojanPass := "trojan-ech-secret"

		node := &panel.NodeInfo{
			Id:       105,
			Type:     "trojan",
			Security: panel.Tls,
			Tag:      "e2e-trojan-ech",
			Common: &panel.CommonNode{
				Protocol:   "trojan",
				ListenIP:   "127.0.0.1",
				ServerPort: serverPort,
				Network:    "tcp",
				TlsSettings: panel.TlsSettings{
					CertMode: "file",
					Alpn:     []string{"h2", "http/1.1"},
					Ech:      "custom",
					EchKey:   singboxServerKeysB64,
				},
				CertInfo: &panel.CertInfo{
					CertMode:         "file",
					CertFile:         certFile,
					KeyFile:          keyFile,
					RejectUnknownSni: true,
				},
			},
		}
		startLiveV2CoreNode(t, node, []panel.UserInfo{{Id: 1005, Uuid: trojanPass}})

		// Without ECH, sending outerSNI must be rejected by RejectUnknownSni=true.
		plainProbe, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", fmt.Sprintf("127.0.0.1:%d", serverPort), &tls.Config{
			ServerName:         outerSNI,
			InsecureSkipVerify: true,
		})
		if err == nil {
			_ = plainProbe.Close()
			t.Fatalf("expected non-ECH probe with outerSNI=%s to be rejected by RejectUnknownSni", outerSNI)
		}

		// With real ECH, outer ClientHello carries outerSNI while encrypted inner ClientHello carries innerSNI -> succeeds!
		clientJSON := fmt.Sprintf(`{
			"protocol": "trojan",
			"settings": {
				"address": "127.0.0.1",
				"port": %d,
				"password": %q
			},
			"streamSettings": {
				"network": "tcp",
				"security": "tls",
				"tlsSettings": {
					"serverName": %q,
					"alpn": ["h2", "http/1.1"],
					"pinnedPeerCertSha256": %q,
					"echConfigList": %q
				}
			}
		}`, serverPort, trojanPass, innerSNI, pinHash, clientECHConfigListB64)
		client := startClientXrayInstance(t, clientJSON)
		verifyClientTCPEcho(t, client, echoDest, 64*1024)
	})

	t.Run("VMess_WebSocket", func(t *testing.T) {
		serverPort := freeTCPPort(t)
		vmessUUID := "44444444-4444-4444-4444-444444444444"
		node := &panel.NodeInfo{
			Id:       106,
			Type:     "vmess",
			Security: panel.None,
			Tag:      "e2e-vmess-ws",
			Common: &panel.CommonNode{
				Protocol:        "vmess",
				ListenIP:        "127.0.0.1",
				ServerPort:      serverPort,
				Network:         "ws",
				NetworkSettings: json.RawMessage(`{"path":"/vmess-ws","host":"ws.example.test"}`),
			},
		}
		startLiveV2CoreNode(t, node, []panel.UserInfo{{Id: 1006, Uuid: vmessUUID}})

		clientJSON := fmt.Sprintf(`{
			"protocol": "vmess",
			"settings": {
				"address": "127.0.0.1",
				"port": %d,
				"id": %q,
				"security": "aes-128-gcm"
			},
			"streamSettings": {
				"network": "ws",
				"wsSettings": {
					"path": "/vmess-ws",
					"host": "ws.example.test"
				}
			}
		}`, serverPort, vmessUUID)
		client := startClientXrayInstance(t, clientJSON)
		verifyClientTCPEcho(t, client, echoDest, 64*1024)
	})

	t.Run("Shadowsocks_AEAD_And_SS2022_TCP_And_UDP", func(t *testing.T) {
		// 1) Classic AEAD Shadowsocks (aes-256-gcm)
		ssPort := freeTCPPort(t)
		ssPass := "ss-aead-user-secret"
		ssNode := &panel.NodeInfo{
			Id:       107,
			Type:     "shadowsocks",
			Security: panel.None,
			Tag:      "e2e-ss-aead",
			Common: &panel.CommonNode{
				Protocol:   "shadowsocks",
				ListenIP:   "127.0.0.1",
				ServerPort: ssPort,
				Cipher:     "aes-256-gcm",
			},
		}
		startLiveV2CoreNode(t, ssNode, []panel.UserInfo{{Id: 1007, Uuid: ssPass}})

		ssClientJSON := fmt.Sprintf(`{
			"protocol": "shadowsocks",
			"settings": {
				"address": "127.0.0.1",
				"port": %d,
				"method": "aes-256-gcm",
				"password": %q
			}
		}`, ssPort, ssPass)
		ssClient := startClientXrayInstance(t, ssClientJSON)
		verifyClientTCPEcho(t, ssClient, echoDest, 64*1024)
		verifyClientUDPEcho(t, ssClient, udpEchoAddr)

		// 2) Shadowsocks 2022 (2022-blake3-aes-128-gcm) TCP + UDP
		ss22Port := freeTCPPort(t)
		var serverKeyRaw [16]byte
		if _, err := rand.Read(serverKeyRaw[:]); err != nil {
			t.Fatal(err)
		}
		serverKeyB64 := base64.StdEncoding.EncodeToString(serverKeyRaw[:])
		ss22UserUUID := "55555555-5555-5555-5555-555555555555"
		userKeyB64 := base64.StdEncoding.EncodeToString([]byte(ss22UserUUID[:16]))

		ss22Node := &panel.NodeInfo{
			Id:       108,
			Type:     "shadowsocks",
			Security: panel.None,
			Tag:      "e2e-ss2022",
			Common: &panel.CommonNode{
				Protocol:   "shadowsocks",
				ListenIP:   "127.0.0.1",
				ServerPort: ss22Port,
				Cipher:     "2022-blake3-aes-128-gcm",
				ServerKey:  serverKeyB64,
			},
		}
		startLiveV2CoreNode(t, ss22Node, []panel.UserInfo{{Id: 1008, Uuid: ss22UserUUID}})

		ss22ClientJSON := fmt.Sprintf(`{
			"protocol": "shadowsocks",
			"settings": {
				"address": "127.0.0.1",
				"port": %d,
				"method": "2022-blake3-aes-128-gcm",
				"password": %q
			}
		}`, ss22Port, serverKeyB64+":"+userKeyB64)
		ss22Client := startClientXrayInstance(t, ss22ClientJSON)
		verifyClientTCPEcho(t, ss22Client, echoDest, 64*1024)
		verifyClientUDPEcho(t, ss22Client, udpEchoAddr)
	})

	t.Run("Hysteria2_Salamander_Obfs_TCP_And_UDP", func(t *testing.T) {
		certFile, keyFile, pinHash, _ := mustTempCertForDomains(t, true, "hy2.example.test")
		hy2Port := freeUDPPort(t)
		hy2User := "66666666-6666-6666-6666-666666666666"
		const obfsPass = `hy2-salamander-"quoted"-secret`

		node := &panel.NodeInfo{
			Id:       109,
			Type:     "hysteria2",
			Security: panel.Tls,
			Tag:      "e2e-hysteria2",
			Common: &panel.CommonNode{
				Protocol:     "hysteria2",
				ListenIP:     "127.0.0.1",
				ServerPort:   hy2Port,
				UpMbps:       100,
				DownMbps:     100,
				Obfs:         "salamander",
				ObfsPassword: obfsPass,
				CertInfo: &panel.CertInfo{
					CertMode: "file",
					CertFile: certFile,
					KeyFile:  keyFile,
				},
			},
		}
		vc, _ := startLiveV2CoreNode(t, node, []panel.UserInfo{{Id: 1009, Uuid: hy2User}})

		obfsPassJSON, _ := json.Marshal(obfsPass)
		clientJSON := fmt.Sprintf(`{
			"protocol": "hysteria",
			"settings": {
				"version": 2,
				"address": "127.0.0.1",
				"port": %d
			},
			"streamSettings": {
				"network": "hysteria",
				"security": "tls",
				"tlsSettings": {
					"serverName": "hy2.example.test",
					"alpn": ["h3"],
					"pinnedPeerCertSha256": %q
				},
				"hysteriaSettings": {
					"version": 2,
					"auth": %q
				},
				"finalmask": {
					"udp": [
						{
							"type": "salamander",
							"settings": {
								"password": %s
							}
						}
					],
					"quicParams": {
						"congestion": "brutal",
						"brutalUp": "100mbps",
						"brutalDown": "100mbps"
					}
				}
			}
		}`, hy2Port, pinHash, hy2User, string(obfsPassJSON))
		client := startClientXrayInstance(t, clientJSON)
		verifyClientTCPEcho(t, client, echoDest, 64*1024)
		verifyClientUDPEcho(t, client, udpEchoAddr)
		_ = client.Close()

		// Wrong Salamander password must fail QUIC handshake, proving Salamander obfuscation is active on the wire.
		badClientJSON := strings.Replace(clientJSON, string(obfsPassJSON), `"wrong-salamander-key"`, 1)
		badClient := startClientXrayInstance(t, badClientJSON)
		badCtx, badCancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
		defer badCancel()
		if badConn, err := core.Dial(badCtx, badClient, echoDest); err == nil {
			_ = badConn.SetDeadline(time.Now().Add(400 * time.Millisecond))
			_, _ = badConn.Write([]byte("ping"))
			var one [4]byte
			_, rErr := io.ReadFull(badConn, one[:])
			_ = badConn.Close()
			if rErr == nil {
				t.Fatalf("expected Hysteria2 client with wrong Salamander password to fail")
			}
		}
		_ = badClient.Close()
		_ = vc.Close()
	})

	t.Run("TUIC_QUIC_Stream_And_Packet", func(t *testing.T) {
		certFile, keyFile, pinHash, _ := mustTempCertForDomains(t, true, "tuic.example.test")
		tuicPort := freeUDPPort(t)
		tuicUUID := "77777777-7777-7777-7777-777777777777"

		node := &panel.NodeInfo{
			Id:       110,
			Type:     "tuic",
			Security: panel.Tls,
			Tag:      "e2e-tuic",
			Common: &panel.CommonNode{
				Protocol:          "tuic",
				ListenIP:          "127.0.0.1",
				ServerPort:        tuicPort,
				CongestionControl: "bbr",
				ZeroRTTHandshake:  true,
				CertInfo: &panel.CertInfo{
					CertMode: "file",
					CertFile: certFile,
					KeyFile:  keyFile,
				},
			},
		}
		vc, _ := startLiveV2CoreNode(t, node, []panel.UserInfo{{Id: 1010, Uuid: tuicUUID}})

		// Upstream xray-core proxy/tuic/outbound.go is a stub ("TUIC outbound not fully implemented yet"),
		// so dial V2Core's live TUIC v5 server directly over real QUIC (quic-go) using RFC 5705 key export!
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()

		qconn, err := quic.DialAddr(ctx, fmt.Sprintf("127.0.0.1:%d", tuicPort), &tls.Config{
			ServerName:         "tuic.example.test",
			NextProtos:         []string{"h3"},
			InsecureSkipVerify: true,
			VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
				if len(rawCerts) == 0 {
					return fmt.Errorf("missing peer cert")
				}
				sum := sha256.Sum256(rawCerts[0])
				if hex.EncodeToString(sum[:]) != pinHash {
					return fmt.Errorf("unexpected TUIC cert pin")
				}
				return nil
			},
		}, &quic.Config{
			EnableDatagrams: true,
		})
		if err != nil {
			t.Fatalf("quic.DialAddr TUIC failed: %v", err)
		}
		defer func() { _ = qconn.CloseWithError(0, "done") }()

		// 1) TUIC v5 AUTHENTICATE unidirectional stream: [ver=5, cmd=0, uuid(16B), exportedToken(32B)]
		parsedUUID, err := xuuid.ParseString(tuicUUID)
		if err != nil {
			t.Fatal(err)
		}
		tlsState := qconn.ConnectionState().TLS
		token, err := tlsState.ExportKeyingMaterial(string(parsedUUID[:]), []byte(tuicUUID), 32)
		if err != nil {
			t.Fatalf("ExportKeyingMaterial failed: %v", err)
		}
		authUni, err := qconn.OpenUniStreamSync(ctx)
		if err != nil {
			t.Fatalf("OpenUniStreamSync failed: %v", err)
		}
		var authFrame bytes.Buffer
		authFrame.Write([]byte{0x05, 0x00})
		authFrame.Write(parsedUUID[:])
		authFrame.Write(token)
		if _, err := authUni.Write(authFrame.Bytes()); err != nil {
			t.Fatalf("write TUIC auth failed: %v", err)
		}
		_ = authUni.Close()

		// 2) TUIC v5 CONNECT bidirectional stream: [ver=5, cmd=1, addrType=0x01(IPv4), 127.0.0.1, port(2B)] + 64 KiB echo
		biStream, err := qconn.OpenStreamSync(ctx)
		if err != nil {
			t.Fatalf("OpenStreamSync failed: %v", err)
		}
		var connectHdr bytes.Buffer
		connectHdr.Write([]byte{0x05, 0x01, 0x01, 127, 0, 0, 1})
		_ = binary.Write(&connectHdr, binary.BigEndian, uint16(echoDest.Port))
		if _, err := biStream.Write(connectHdr.Bytes()); err != nil {
			t.Fatalf("write TUIC connect header failed: %v", err)
		}
		tcpPayload := make([]byte, 64*1024)
		_, _ = rand.Read(tcpPayload)
		wDone := make(chan error, 1)
		go func() {
			_, wErr := biStream.Write(tcpPayload)
			wDone <- wErr
		}()
		gotTCP := make([]byte, len(tcpPayload))
		if _, err := io.ReadFull(biStream, gotTCP); err != nil {
			t.Fatalf("TUIC stream io.ReadFull failed: %v", err)
		}
		if wErr := <-wDone; wErr != nil {
			t.Fatalf("TUIC stream write failed: %v", wErr)
		}
		_ = biStream.Close()
		if !bytes.Equal(gotTCP, tcpPayload) {
			t.Fatalf("TUIC TCP stream payload mismatch")
		}

		// 3) TUIC v5 PACKET native QUIC datagram: [ver=5, cmd=2, assocID(2B), pktID(2B), fragTotal=1, fragID=0, len(2B), IPv4+port(7B), data]
		udpPayload := make([]byte, 512)
		_, _ = rand.Read(udpPayload)
		var dgram bytes.Buffer
		dgram.Write([]byte{0x05, 0x02})
		_ = binary.Write(&dgram, binary.BigEndian, uint16(1))
		_ = binary.Write(&dgram, binary.BigEndian, uint16(1))
		dgram.Write([]byte{1, 0})
		_ = binary.Write(&dgram, binary.BigEndian, uint16(len(udpPayload)))
		dgram.Write([]byte{0x01, 127, 0, 0, 1})
		_ = binary.Write(&dgram, binary.BigEndian, uint16(udpEchoAddr.Port))
		dgram.Write(udpPayload)

		if err := qconn.SendDatagram(dgram.Bytes()); err != nil {
			t.Fatalf("TUIC SendDatagram failed: %v", err)
		}
		respDgram, err := qconn.ReceiveDatagram(ctx)
		if err != nil {
			t.Fatalf("TUIC ReceiveDatagram failed: %v", err)
		}
		if len(respDgram) < 17 || respDgram[0] != 0x05 || respDgram[1] != 0x02 {
			t.Fatalf("unexpected TUIC response datagram header: len=%d", len(respDgram))
		}
		respLen := int(binary.BigEndian.Uint16(respDgram[8:10]))
		wantUDP := append([]byte("UDP-ECHO:"), udpPayload...)
		if len(respDgram) < 17+respLen || !bytes.Equal(respDgram[17:17+respLen], wantUDP) {
			t.Fatalf("TUIC UDP datagram echo mismatch")
		}

		tuicTraffic, _, err := vc.GetUserTrafficSlice(node.Tag, 0)
		if err != nil || len(tuicTraffic) != 1 || tuicTraffic[0].Upload < 64*1024 || tuicTraffic[0].Download < 64*1024 {
			t.Fatalf("unexpected TUIC traffic accounting: %+v err=%v", tuicTraffic, err)
		}
	})

	t.Run("AnyTLS_PaddingScheme", func(t *testing.T) {
		certFile, keyFile, pinHash, _ := mustTempCertForDomains(t, true, "anytls.example.test")
		anytlsPort := freeTCPPort(t)
		anytlsPass := "88888888-8888-8888-8888-888888888888"

		node := &panel.NodeInfo{
			Id:       111,
			Type:     "anytls",
			Security: panel.Tls,
			Tag:      "e2e-anytls",
			Common: &panel.CommonNode{
				Protocol:      "anytls",
				ListenIP:      "127.0.0.1",
				ServerPort:    anytlsPort,
				Network:       "tcp",
				PaddingScheme: []string{"stop=8", "0=30-30", "1=100-400"},
				CertInfo: &panel.CertInfo{
					CertMode: "file",
					CertFile: certFile,
					KeyFile:  keyFile,
				},
			},
		}
		startLiveV2CoreNode(t, node, []panel.UserInfo{{Id: 1011, Uuid: anytlsPass}})

		clientJSON := fmt.Sprintf(`{
			"protocol": "anytls",
			"settings": {
				"address": "127.0.0.1",
				"port": %d,
				"password": %q
			},
			"streamSettings": {
				"network": "tcp",
				"security": "tls",
				"tlsSettings": {
					"serverName": "anytls.example.test",
					"alpn": ["h2", "http/1.1"],
					"pinnedPeerCertSha256": %q
				}
			}
		}`, anytlsPort, anytlsPass, pinHash)
		client := startClientXrayInstance(t, clientJSON)
		verifyClientTCPEcho(t, client, echoDest, 64*1024)
	})
}

func TestE2EV2BoardLifecycleAccountingKickDeviceAndSpeedLimits(t *testing.T) {
	echoDest := startRawTCPEchoServer(t)

	t.Run("AsymmetricTrafficAccounting_And_RollbackOnPushFailure", func(t *testing.T) {
		const upSize = 48 * 1024
		downPayload := make([]byte, 112*1024)
		_, _ = rand.Read(downPayload)
		asymDest := startAsymmetricTCPServer(t, upSize, downPayload)

		port := freeTCPPort(t)
		u := panel.UserInfo{Id: 2001, Uuid: "aaaaaaaa-1111-1111-1111-111111111111"}
		node := &panel.NodeInfo{
			Id:       201,
			Type:     "vless",
			Security: panel.None,
			Tag:      "e2e-v2board-accounting",
			Common: &panel.CommonNode{
				Protocol:   "vless",
				ListenIP:   "127.0.0.1",
				ServerPort: port,
				Network:    "tcp",
			},
		}
		vc, _ := startLiveV2CoreNode(t, node, []panel.UserInfo{u})

		client := startClientXrayInstance(t, fmt.Sprintf(`{
			"protocol": "vless",
			"settings": {"address": "127.0.0.1", "port": %d, "id": %q, "encryption": "none"}
		}`, port, u.Uuid))

		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		conn, err := core.Dial(ctx, client, asymDest)
		if err != nil {
			t.Fatalf("core.Dial failed: %v", err)
		}
		upPayload := make([]byte, upSize)
		_, _ = rand.Read(upPayload)
		if _, err := conn.Write(upPayload); err != nil {
			_ = conn.Close()
			t.Fatalf("write uplink failed: %v", err)
		}
		gotDown := make([]byte, len(downPayload))
		if _, err := io.ReadFull(conn, gotDown); err != nil {
			_ = conn.Close()
			t.Fatalf("read downlink failed: %v", err)
		}
		_ = conn.Close()
		if !bytes.Equal(gotDown, downPayload) {
			t.Fatalf("asymmetric downlink payload mismatch")
		}

		win := vc.ConsumeWindowTraffic(node.Tag)
		slice, rollbacks, err := vc.GetUserTrafficSlice(node.Tag, 0)
		if err != nil || len(slice) != 1 {
			t.Fatalf("expected 1 user traffic entry, got %+v err=%v", slice, err)
		}
		if slice[0].UID != u.Id || slice[0].Upload != upSize || slice[0].Download != int64(len(downPayload)) {
			t.Fatalf("expected exact Upload=%d Download=%d, got Upload=%d Download=%d", upSize, len(downPayload), slice[0].Upload, slice[0].Download)
		}
		if win[u.Id] != slice[0].Upload+slice[0].Download {
			t.Fatalf("expected window traffic %d == up+down %d", win[u.Id], slice[0].Upload+slice[0].Download)
		}

		// Harvest swapped counters to 0; simulate push failure -> RollbackUserTraffic must restore exact bytes.
		if empty, _, _ := vc.GetUserTrafficSlice(node.Tag, 0); len(empty) != 0 {
			t.Fatalf("expected empty slice immediately after harvest, got %+v", empty)
		}
		vc.RollbackUserTraffic(node.Tag, rollbacks)
		restored, _, err := vc.GetUserTrafficSlice(node.Tag, 0)
		if err != nil || len(restored) != 1 || restored[0].Upload != upSize || restored[0].Download != int64(len(downPayload)) {
			t.Fatalf("expected rollback to restore %d/%d, got %+v err=%v", upSize, len(downPayload), restored, err)
		}
	})

	t.Run("KickDeletedUserMidTransfer_PreserveSubThresholdBytes_And_BlockReconnect", func(t *testing.T) {
		port := freeTCPPort(t)
		u := panel.UserInfo{Id: 2002, Uuid: "bbbbbbbb-2222-2222-2222-222222222222"}
		node := &panel.NodeInfo{
			Id:       202,
			Type:     "trojan",
			Security: panel.None,
			Tag:      "e2e-v2board-kick",
			Common: &panel.CommonNode{
				Protocol:   "trojan",
				ListenIP:   "127.0.0.1",
				ServerPort: port,
				Network:    "tcp",
			},
		}
		vc, lim := startLiveV2CoreNode(t, node, []panel.UserInfo{u})
		client := startClientXrayInstance(t, fmt.Sprintf(`{
			"protocol": "trojan",
			"settings": {"address": "127.0.0.1", "port": %d, "password": %q}
		}`, port, u.Uuid))

		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		conn, err := core.Dial(ctx, client, echoDest)
		if err != nil {
			t.Fatalf("core.Dial failed: %v", err)
		}
		defer func() { _ = conn.Close() }()

		// Transfer 2048 bytes (well below 100 KB mintraffic threshold) and keep stream open!
		small := bytes.Repeat([]byte("K"), 2048)
		if _, err := conn.Write(small); err != nil {
			t.Fatalf("initial write failed: %v", err)
		}
		echoed := make([]byte, len(small))
		if _, err := io.ReadFull(conn, echoed); err != nil {
			t.Fatalf("initial read failed: %v", err)
		}

		// Start blocking read on open stream, then kick user via DelUsers + limiter.UpdateUser.
		severedCh := make(chan error, 1)
		go func() {
			var buf [64]byte
			_, rErr := conn.Read(buf[:])
			severedCh <- rErr
		}()

		if err := vc.DelUsers([]panel.UserInfo{u}, node.Tag, node); err != nil {
			t.Fatalf("DelUsers failed: %v", err)
		}
		lim.UpdateUser(node.Tag, nil, []panel.UserInfo{u}, nil)

		select {
		case rErr := <-severedCh:
			if rErr == nil {
				t.Fatalf("expected kicked active stream to terminate with error/EOF")
			}
		case <-time.After(1500 * time.Millisecond):
			t.Fatalf("active stream was NOT severed within 1.5s after DelUsers kick")
		}

		// Sub-threshold final bytes (~4096 B < 100,000 B mintraffic=100) MUST still be harvested via MarkDeleted!
		finalTraffic, _, err := vc.GetUserTrafficSlice(node.Tag, 100)
		if err != nil || len(finalTraffic) != 1 || finalTraffic[0].UID != u.Id || finalTraffic[0].Upload < 2048 || finalTraffic[0].Download < 2048 {
			t.Fatalf("expected MarkDeleted tombstone to preserve sub-threshold final bytes, got %+v err=%v", finalTraffic, err)
		}

		// Subsequent reconnect by deleted user must fail.
		reCtx, reCancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
		defer reCancel()
		if reConn, err := core.Dial(reCtx, client, echoDest); err == nil {
			_ = reConn.SetDeadline(time.Now().Add(1 * time.Second))
			_, _ = reConn.Write([]byte("probe"))
			var b [5]byte
			_, rErr := io.ReadFull(reConn, b[:])
			_ = reConn.Close()
			if rErr == nil {
				t.Fatalf("expected kicked user reconnect to be rejected")
			}
		}
	})

	t.Run("MultiCycleDeviceLimit_LongLivedActiveIP_And_DisconnectCleanup", func(t *testing.T) {
		port := freeTCPPort(t)
		u := panel.UserInfo{Id: 2003, Uuid: "cccccccc-3333-3333-3333-333333333333", DeviceLimit: 1}
		node := &panel.NodeInfo{
			Id:       203,
			Type:     "vless",
			Security: panel.None,
			Tag:      "e2e-v2board-devlimit",
			Common: &panel.CommonNode{
				Protocol:   "vless",
				ListenIP:   "0.0.0.0",
				ServerPort: port,
				Network:    "tcp",
			},
		}
		_, lim := startLiveV2CoreNode(t, node, []panel.UserInfo{u})

		clientIP1 := startClientXrayInstance(t, fmt.Sprintf(`{
			"sendThrough": "127.0.0.1",
			"protocol": "vless",
			"settings": {"address": "127.0.0.1", "port": %d, "id": %q, "encryption": "none"}
		}`, port, u.Uuid))
		clientIP2 := startClientXrayInstance(t, fmt.Sprintf(`{
			"sendThrough": "127.0.0.2",
			"protocol": "vless",
			"settings": {"address": "127.0.0.1", "port": %d, "id": %q, "encryption": "none"}
		}`, port, u.Uuid))

		// Open persistent connection from 127.0.0.1
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		conn1, err := core.Dial(ctx, clientIP1, echoDest)
		if err != nil {
			t.Fatalf("conn1 dial failed: %v", err)
		}
		chunk := []byte("keepalive-cycle-payload")
		if _, err := conn1.Write(chunk); err != nil {
			_ = conn1.Close()
			t.Fatalf("conn1 write cycle 1 failed: %v", err)
		}
		reply := make([]byte, len(chunk))
		if _, err := io.ReadFull(conn1, reply); err != nil {
			_ = conn1.Close()
			t.Fatalf("conn1 read cycle 1 failed: %v", err)
		}

		// Cycle 1, Cycle 2, and Cycle 3 WITHOUT reconnecting must keep reporting 127.0.0.1 online (G-4)!
		for cycle := 1; cycle <= 3; cycle++ {
			onlinePtr, err := lim.GetOnlineDevice()
			if err != nil || onlinePtr == nil || len(*onlinePtr) != 1 || (*onlinePtr)[0].UID != u.Id || (*onlinePtr)[0].IP != "127.0.0.1" {
				_ = conn1.Close()
				t.Fatalf("cycle %d: expected persistent conn 127.0.0.1 online, got %+v err=%v", cycle, onlinePtr, err)
			}
		}

		// While 127.0.0.1 is still open, second IP 127.0.0.2 must be rejected by DeviceLimit=1!
		ctx2, cancel2 := context.WithTimeout(context.Background(), 1500*time.Millisecond)
		defer cancel2()
		if conn2, err := core.Dial(ctx2, clientIP2, echoDest); err == nil {
			_ = conn2.SetDeadline(time.Now().Add(1 * time.Second))
			_, _ = conn2.Write([]byte("second-device"))
			var b [4]byte
			_, rErr := io.ReadFull(conn2, b[:])
			_ = conn2.Close()
			if rErr == nil {
				_ = conn1.Close()
				t.Fatalf("expected second IP 127.0.0.2 to be blocked by DeviceLimit=1 while 127.0.0.1 is active")
			}
		}

		// Close 127.0.0.1, roll idle cycles so active refcount + prev window clear, then 127.0.0.2 can connect!
		_ = conn1.Close()
		deadline := time.Now().Add(6 * time.Second)
		for time.Now().Before(deadline) {
			onlinePtr, _ := lim.GetOnlineDevice()
			if onlinePtr == nil || len(*onlinePtr) == 0 {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		if onlinePtr, _ := lim.GetOnlineDevice(); onlinePtr != nil && len(*onlinePtr) != 0 {
			t.Fatalf("expected 0 online devices after conn1 closed and rolled over, got %+v", *onlinePtr)
		}

		verifyClientTCPEcho(t, clientIP2, echoDest, 4096)
	})

	t.Run("LiveSpeedLimitUnthrottling_And_Instant0msSSRFBlock", func(t *testing.T) {
		port := freeTCPPort(t)
		// SpeedLimit = 1 Mbps (125,000 B/s)
		u := panel.UserInfo{Id: 2004, Uuid: "dddddddd-4444-4444-4444-444444444444", SpeedLimit: 1}
		node := &panel.NodeInfo{
			Id:       204,
			Type:     "vless",
			Security: panel.None,
			Tag:      "e2e-v2board-speed-ssrf",
			Common: &panel.CommonNode{
				Protocol:   "vless",
				ListenIP:   "127.0.0.1",
				ServerPort: port,
				Network:    "tcp",
			},
		}
		_, lim := startLiveV2CoreNode(t, node, []panel.UserInfo{u})
		client := startClientXrayInstance(t, fmt.Sprintf(`{
			"protocol": "vless",
			"settings": {"address": "127.0.0.1", "port": %d, "id": %q, "encryption": "none"}
		}`, port, u.Uuid))

		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		conn, err := core.Dial(ctx, client, echoDest)
		if err != nil {
			t.Fatalf("core.Dial failed: %v", err)
		}
		defer func() { _ = conn.Close() }()
		_ = conn.SetDeadline(time.Now().Add(15 * time.Second))

		sendAndRecv := func(n int) time.Duration {
			buf := make([]byte, n)
			_, _ = rand.Read(buf)
			got := make([]byte, n)
			start := time.Now()
			wDone := make(chan error, 1)
			go func() {
				_, wErr := conn.Write(buf)
				wDone <- wErr
			}()
			if _, rErr := io.ReadFull(conn, got); rErr != nil {
				t.Fatalf("throttled/unthrottled read(%d) failed: %v", n, rErr)
			}
			if wErr := <-wDone; wErr != nil {
				t.Fatalf("throttled/unthrottled write(%d) failed: %v", n, wErr)
			}
			return time.Since(start)
		}

		// Drain initial 125 KB token-bucket burst, then measure next 100 KB at 1 Mbps (~800ms expected).
		_ = sendAndRecv(140 * 1024)
		throttledElapsed := sendAndRecv(100 * 1024)
		if throttledElapsed < 500*time.Millisecond {
			t.Fatalf("expected 1 Mbps speed limit to throttle 100 KiB (>=500ms), took only %v", throttledElapsed)
		}

		// Dynamically remove speed limit (1 Mbps -> 0) WITHOUT closing conn (G-6)!
		lim.UpdateUser(node.Tag, nil, nil, []panel.UserInfo{{Id: u.Id, Uuid: u.Uuid, SpeedLimit: 0}})

		// Transfer 512 KiB (5x more bytes!) on the SAME open stream: at 1 Mbps this would take >4.1s; unthrottled <500ms!
		unthrottledElapsed := sendAndRecv(512 * 1024)
		if unthrottledElapsed > 800*time.Millisecond {
			t.Fatalf("expected live stream unthrottling (1 Mbps -> 0) to transfer 512 KiB in <800ms, took %v", unthrottledElapsed)
		}

		// G-9: Dialing non-exempt private IP 127.0.0.2 must be rejected in ~0ms by Default outbound's Delay:"0-0"
		// rather than hanging 30-90s in Xray's blockDuration() tarpit!
		ssrfStart := time.Now()
		ssrfDest := xnet.TCPDestination(xnet.IPAddress(net.ParseIP("127.0.0.2")), xnet.Port(80))
		ssrfConn, err := core.Dial(ctx, client, ssrfDest)
		if err == nil {
			_ = ssrfConn.SetDeadline(time.Now().Add(3 * time.Second))
			_, _ = ssrfConn.Write([]byte("GET / HTTP/1.1\r\n\r\n"))
			var one [1]byte
			_, rErr := ssrfConn.Read(one[:])
			_ = ssrfConn.Close()
			if rErr == nil {
				t.Fatalf("expected SSRF request to 127.0.0.2:80 to be blocked")
			}
		}
		if ssrfElapsed := time.Since(ssrfStart); ssrfElapsed > 2*time.Second {
			t.Fatalf("expected instant 0ms SSRF rejection (Delay 0-0), but blocked for %v", ssrfElapsed)
		}
	})
}

func startServerAppRecordSniffingProxy(t *testing.T, targetAddr string) (proxyPort int, snapshotAppRecordLens func() []int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	var mu sync.Mutex
	var appRecordLens []int

	go func() {
		for {
			clientConn, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			go func(cConn net.Conn) {
				defer func() { _ = cConn.Close() }()
				sConn, derr := net.DialTimeout("tcp", targetAddr, 5*time.Second)
				if derr != nil {
					return
				}
				defer func() { _ = sConn.Close() }()

				done := make(chan struct{})
				go func() {
					_, _ = io.Copy(sConn, cConn)
					_ = sConn.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
					close(done)
				}()

				var hdr [5]byte
				for {
					if _, rerr := io.ReadFull(sConn, hdr[:]); rerr != nil {
						break
					}
					recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
					if recLen < 0 || recLen > 20000 {
						break
					}
					body := make([]byte, recLen)
					if _, rerr := io.ReadFull(sConn, body); rerr != nil {
						break
					}
					if hdr[0] == 23 { // TLS 1.3 outer ApplicationData
						mu.Lock()
						appRecordLens = append(appRecordLens, 5+recLen)
						mu.Unlock()
					}
					full := append(hdr[:], body...)
					if _, werr := cConn.Write(full); werr != nil {
						break
					}
				}
				<-done
			}(clientConn)
		}
	}()

	return ln.Addr().(*net.TCPAddr).Port, func() []int {
		mu.Lock()
		defer mu.Unlock()
		return append([]int(nil), appRecordLens...)
	}
}

func TestE2EStealthXHTTPRealityLegacyAndUpdatedSubscribersCoexist(t *testing.T) {
	echoDest := startRawTCPEchoServer(t)
	udpEchoAddr := startUDPEchoServer(t)

	const realitySNI = "sni-stealth-xhttp.test"
	originPort, _, _ := startLocalTLS13OriginServer(t, realitySNI)
	privKey, pubKey := makeRealityKeyPair(t)
	serverPort := freeTCPPort(t)

	legacyUUID := "aaaaaaaa-1111-2222-3333-444444444444"
	updatedUUID := "bbbbbbbb-1111-2222-3333-444444444444"

	// Panel node is upgraded with polymorphic extra (mode="packet-up", narrowed xPaddingBytes,
	// lowered scMaxEachPostBytes, xmux rotation) AND rotated short_ids + legacy short_id.
	node := &panel.NodeInfo{
		Id:       269,
		Type:     "vless",
		Security: panel.Reality,
		Tag:      "e2e-stealth-xhttp-reality",
		Common: &panel.CommonNode{
			Protocol:   "vless",
			ListenIP:   "127.0.0.1",
			ServerPort: serverPort,
			Network:    "xhttp",
			NetworkSettings: json.RawMessage(`{
				"path": "/093km0edju8g",
				"mode": "packet-up",
				"extra": {
					"xPaddingBytes": "240-460",
					"scMaxEachPostBytes": "65536-131072",
					"scMinPostsIntervalMs": "10-25",
					"noGRPCHeader": true,
					"xmux": {
						"maxConcurrency": "8-16",
						"cMaxReuseTimes": "32-64",
						"hMaxRequestTimes": "120-240",
						"hMaxReusableSecs": "300-600"
					}
				}
			}`),
			TlsSettings: panel.TlsSettings{
				Dest:        fmt.Sprintf("127.0.0.1:%d", originPort),
				ServerPort:  panel.FlexString(fmt.Sprintf("%d", originPort)),
				ServerNames: []string{realitySNI},
				ShortId:     "01234567",           // held by un-updated subscribers
				ShortIds:    []string{"89abcdef"}, // newly rotated short_id
				PrivateKey:  privKey,
			},
		},
	}

	vc, lim := startLiveV2CoreNode(t, node, []panel.UserInfo{
		{Id: 2001, Uuid: legacyUUID},
		{Id: 2002, Uuid: updatedUUID},
	})

	sniffPort, snapshotRecords := startServerAppRecordSniffingProxy(t, fmt.Sprintf("127.0.0.1:%d", serverPort))

	// Client A: Un-updated legacy subscriber!
	// Uses {"path":"/093km0edju8g","mode":"auto"} (collapses to stream-one over REALITY),
	// legacy shortId "01234567", and xPaddingBytes "920-990" (outside panel's [240,460], inside legacy [100,1000]).
	legacyClientJSON := fmt.Sprintf(`{
		"protocol": "vless",
		"settings": {
			"address": "127.0.0.1",
			"port": %d,
			"id": %q,
			"encryption": "none"
		},
		"streamSettings": {
			"network": "splithttp",
			"security": "reality",
			"realitySettings": {
				"serverName": %q,
				"fingerprint": "chrome",
				"publicKey": %q,
				"shortId": "01234567"
			},
			"splithttpSettings": {
				"path": "/093km0edju8g",
				"mode": "auto",
				"xPaddingBytes": "920-990"
			}
		}
	}`, sniffPort, legacyUUID, realitySNI, pubKey)
	legacyClient := startClientXrayInstance(t, legacyClientJSON)

	// Client B: Updated subscriber with full polymorphic extra (mode="packet-up", rotated shortId "89abcdef").
	updatedClientJSON := fmt.Sprintf(`{
		"protocol": "vless",
		"settings": {
			"address": "127.0.0.1",
			"port": %d,
			"id": %q,
			"encryption": "none"
		},
		"streamSettings": {
			"network": "splithttp",
			"security": "reality",
			"realitySettings": {
				"serverName": %q,
				"fingerprint": "chrome",
				"publicKey": %q,
				"shortId": "89abcdef"
			},
			"splithttpSettings": {
				"path": "/093km0edju8g",
				"mode": "packet-up",
				"xPaddingBytes": "240-460",
				"scMaxEachPostBytes": "65536-131072",
				"scMinPostsIntervalMs": "10-25",
				"noGRPCHeader": true,
				"xmux": {
					"maxConcurrency": "8-16",
					"cMaxReuseTimes": "32-64",
					"hMaxRequestTimes": "120-240",
					"hMaxReusableSecs": "300-600"
				}
			}
		}
	}`, sniffPort, updatedUUID, realitySNI, pubKey)
	updatedClient := startClientXrayInstance(t, updatedClientJSON)

	// 1. Both un-updated legacy subscriber and updated subscriber transfer small bursts (spaced by
	// >35ms idle gap on multiplexed H2), 256 KiB bulk TCP, and XUDP over the SAME v2node inbound!
	verifyClientTCPEcho(t, legacyClient, echoDest, 512)
	time.Sleep(45 * time.Millisecond) // trigger H2 multiplexed stream idle-wakeup shaping
	verifyClientTCPEcho(t, legacyClient, echoDest, 1400)
	verifyClientTCPEcho(t, legacyClient, echoDest, 256*1024)
	verifyClientUDPEcho(t, legacyClient, udpEchoAddr)

	verifyClientTCPEcho(t, updatedClient, echoDest, 1024)
	verifyClientTCPEcho(t, updatedClient, echoDest, 256*1024)
	verifyClientUDPEcho(t, updatedClient, udpEchoAddr)

	// 2. Verify accurate per-UID V2Board traffic accounting and online user tracking for both subscribers.
	traffic, _, err := vc.GetUserTrafficSlice(node.Tag, 0)
	if err != nil {
		t.Fatalf("GetUserTrafficSlice failed: %v", err)
	}
	byUID := make(map[int]panel.UserTraffic, len(traffic))
	for _, ut := range traffic {
		byUID[ut.UID] = ut
	}
	for _, uid := range []int{2001, 2002} {
		ut, ok := byUID[uid]
		if !ok || ut.Upload < 256*1024 || ut.Download < 256*1024 {
			t.Fatalf("missing or incomplete traffic stats for UID %d: %+v (all=%+v)", uid, ut, traffic)
		}
	}
	onlinePtr, err := lim.GetOnlineDevice()
	if err != nil || onlinePtr == nil || len(*onlinePtr) < 2 {
		t.Fatalf("expected both legacy and updated users reported online, got %+v err=%v", onlinePtr, err)
	}

	// 3. Verify wire-level outer TLS 1.3 record invariants:
	//    - No RFC 8446 overflow (> 16406 wire bytes)
	//    - No 31-byte (9B H2 frame header + 22B TLS overhead) H2 16KiB frame-overflow stubs!
	recs := snapshotRecords()
	if len(recs) < 10 {
		t.Fatalf("expected captured server TLS 1.3 ApplicationData records, got %d", len(recs))
	}
	for i, wl := range recs {
		if wl > 5+16384+1+16 {
			t.Fatalf("wire record[%d] = %d exceeds TLS 1.3 max ciphertext", i, wl)
		}
		if wl == 5+9+1+16 {
			t.Fatalf("detected unmasked 31-byte H2 16KiB DATA frame-header sliver at record[%d]", i)
		}
	}
}
