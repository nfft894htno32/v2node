package reality

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pires/go-proxyproto"
	utls "github.com/refraction-networking/utls"
)

// Reality specific file, used for target detection.

var GlobalPostHandshakeRecordsLens sync.Map
var GlobalMaxCSSMsgCount sync.Map

var (
	detectDialTimeout               = 5 * time.Second
	detectHandshakeTimeout          = 5 * time.Second
	detectPostHandshakeFirstTimeout = 2 * time.Second
	detectPostHandshakeIdleTimeout  = 300 * time.Millisecond
	detectPostHandshakeTotalTimeout = 5 * time.Second
	detectCCSProbeWait              = 1 * time.Second
	detectWaitTimeout               = 1500 * time.Millisecond
	detectRefreshInterval           = 30 * time.Minute
	detectRetryInterval             = 15 * time.Second
	detectNow                       = time.Now
)

const (
	maxPostHandshakeDetectBytes = 64 * 1024
	maxPostHandshakeRecords     = 8
	maxConcurrentDetectProbes   = 4
	maxConcurrentCCSProbes      = 2
)

var (
	detectProbeSem    = make(chan struct{}, maxConcurrentDetectProbes)
	detectCCSProbeSem = make(chan struct{}, maxConcurrentCCSProbes)
)

type detectEntry struct {
	mu          sync.Mutex
	readyCh     chan struct{}
	readyClosed bool
	lens        []int
	lensValid   bool
	maxCCS      int
	ccsValid    bool
	updatedAt   time.Time
	lastFailed  bool
	refreshing  bool
}

type detectProbeConfig struct {
	dialContext        func(ctx context.Context, network, address string) (net.Conn, error)
	netType            string
	dest               string
	xver               byte
	rootCAs            *x509.CertPool
	insecureSkipVerify bool
}

var detectEntries sync.Map // map[string]*detectEntry

func detectKey(dest, sni string, alpn int) string {
	return dest + " " + sni + " " + strconv.Itoa(alpn)
}

func (e *detectEntry) isReady() bool {
	e.mu.Lock()
	ready := e.readyClosed
	e.mu.Unlock()
	return ready
}

func (e *detectEntry) snapshot() (lens []int, lensValid bool, maxCCS int, ccsValid bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.lensValid {
		lens = append([]int(nil), e.lens...)
	}
	return lens, e.lensValid, e.maxCCS, e.ccsValid
}

func (e *detectEntry) maybeStartRefresh(config *Config, key, sni string, alpn int) {
	e.mu.Lock()
	if e.refreshing {
		e.mu.Unlock()
		return
	}
	if e.readyClosed {
		interval := detectRefreshInterval
		if e.lastFailed || !e.lensValid || !e.ccsValid {
			interval = detectRetryInterval
		}
		if detectNow().Sub(e.updatedAt) < interval {
			e.mu.Unlock()
			return
		}
	}
	e.refreshing = true
	e.mu.Unlock()

	probeCfg := detectProbeConfig{
		dialContext:        config.DialContext,
		netType:            config.Type,
		dest:               config.Dest,
		xver:               config.Xver,
		rootCAs:            config.RootCAs,
		insecureSkipVerify: config.InsecureSkipVerify,
	}
	go runDetectProbe(e, probeCfg, key, sni, alpn)
}

func ensureDetectEntry(config *Config, key, sni string, alpn int) *detectEntry {
	val, _ := detectEntries.LoadOrStore(key, &detectEntry{
		readyCh: make(chan struct{}),
	})
	entry := val.(*detectEntry)
	entry.maybeStartRefresh(config, key, sni, alpn)
	return entry
}

func DetectPostHandshakeRecordsLens(config *Config) {
	if config == nil {
		return
	}
	for sni := range config.ServerNames {
		for alpn := range 3 { // 0, 1, 2
			key := detectKey(config.Dest, sni, alpn)
			ensureDetectEntry(config, key, sni, alpn)
		}
	}
}

func detectDial(ctx context.Context, dialFn func(context.Context, string, string) (net.Conn, error), network, addr string) (net.Conn, error) {
	if network == "" {
		network = "tcp"
	}
	if dialFn != nil {
		return dialFn(ctx, network, addr)
	}
	var d net.Dialer
	return d.DialContext(ctx, network, addr)
}

func detectClientParams(alpn int) (utls.ClientHelloID, []string) {
	fingerprint := utls.HelloChrome_Auto
	nextProtos := []string{"h2", "http/1.1"}
	if alpn != 2 {
		fingerprint = utls.HelloGolang
	}
	if alpn == 1 {
		nextProtos = []string{"http/1.1"}
	}
	if alpn == 0 {
		nextProtos = nil
	}
	return fingerprint, nextProtos
}

func runDetectProbe(entry *detectEntry, probeCfg detectProbeConfig, key, sni string, alpn int) {
	var (
		nstOK atomic.Bool
		ccsOK atomic.Bool
	)

	markNSTReady := func() {
		entry.mu.Lock()
		if !entry.lensValid {
			if _, exists := GlobalPostHandshakeRecordsLens.Load(key); !exists {
				GlobalPostHandshakeRecordsLens.Store(key, []int{})
			}
		}
		if !nstOK.Load() {
			entry.lastFailed = true
		}
		if !entry.readyClosed {
			entry.readyClosed = true
			close(entry.readyCh)
		}
		entry.mu.Unlock()
	}

	defer func() {
		entry.mu.Lock()
		if !entry.lensValid {
			if _, exists := GlobalPostHandshakeRecordsLens.Load(key); !exists {
				GlobalPostHandshakeRecordsLens.Store(key, []int{})
			}
		}
		entry.lastFailed = !(nstOK.Load() && ccsOK.Load())
		entry.updatedAt = detectNow()
		entry.refreshing = false
		if !entry.readyClosed {
			entry.readyClosed = true
			close(entry.readyCh)
		}
		entry.mu.Unlock()
	}()

	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		defer markNSTReady()
		lens, ok := probePostHandshakeRecords(probeCfg, key, sni, alpn)
		if ok {
			nstOK.Store(true)
			cloned := append([]int(nil), lens...)
			entry.mu.Lock()
			entry.lens = cloned
			entry.lensValid = true
			entry.mu.Unlock()
			GlobalPostHandshakeRecordsLens.Store(key, cloned)
		}
	}()

	go func() {
		defer wg.Done()
		maxCCS, ok := probeMaxCCS(probeCfg, key, sni, alpn)
		if ok {
			ccsOK.Store(true)
			entry.mu.Lock()
			entry.maxCCS = maxCCS
			entry.ccsValid = true
			entry.mu.Unlock()
			GlobalMaxCSSMsgCount.Store(key, maxCCS)
		}
	}()

	wg.Wait()
}

func probePostHandshakeRecords(probeCfg detectProbeConfig, key, sni string, alpn int) ([]int, bool) {
	detectProbeSem <- struct{}{}
	defer func() { <-detectProbeSem }()

	dialCtx, cancel := context.WithTimeout(context.Background(), detectDialTimeout)
	target, err := detectDial(dialCtx, probeCfg.dialContext, probeCfg.netType, probeCfg.dest)
	cancel()
	if err != nil {
		return nil, false
	}
	defer target.Close()

	_ = target.SetDeadline(time.Now().Add(detectHandshakeTimeout))
	if probeCfg.xver == 1 || probeCfg.xver == 2 {
		if _, err = proxyproto.HeaderProxyFromAddrs(probeCfg.xver, target.LocalAddr(), target.RemoteAddr()).WriteTo(target); err != nil {
			return nil, false
		}
	}

	var (
		detected []int
		gotRes   bool
	)
	detectConn := &PostHandshakeRecordDetectConn{
		Conn: target,
		Key:  key,
		onResult: func(lens []int) {
			detected = lens
			gotRes = true
		},
	}
	fingerprint, nextProtos := detectClientParams(alpn)
	uConn := utls.UClient(detectConn, &utls.Config{
		ServerName:         sni,
		NextProtos:         nextProtos,
		RootCAs:            probeCfg.rootCAs,
		InsecureSkipVerify: probeCfg.insecureSkipVerify,
	}, fingerprint)
	if err = uConn.Handshake(); err != nil {
		return nil, false
	}
	// Clear handshake deadline; PostHandshakeRecordDetectConn.Read manages bounded read deadlines.
	_ = target.SetDeadline(time.Time{})
	_, _ = io.Copy(io.Discard, uConn)
	if !gotRes {
		return nil, false
	}
	return detected, true
}

func probeMaxCCS(probeCfg detectProbeConfig, key, sni string, alpn int) (int, bool) {
	detectCCSProbeSem <- struct{}{}
	defer func() { <-detectCCSProbeSem }()
	detectProbeSem <- struct{}{}
	defer func() { <-detectProbeSem }()

	dialCtx, cancel := context.WithTimeout(context.Background(), detectDialTimeout)
	target, err := detectDial(dialCtx, probeCfg.dialContext, probeCfg.netType, probeCfg.dest)
	cancel()
	if err != nil {
		return 0, false
	}
	defer target.Close()

	_ = target.SetDeadline(time.Now().Add(detectHandshakeTimeout))
	if probeCfg.xver == 1 || probeCfg.xver == 2 {
		if _, err = proxyproto.HeaderProxyFromAddrs(probeCfg.xver, target.LocalAddr(), target.RemoteAddr()).WriteTo(target); err != nil {
			return 0, false
		}
	}

	var (
		detected int
		gotRes   bool
	)
	fingerprint, nextProtos := detectClientParams(alpn)
	conn := &CCSDetectConn{
		Conn: target,
		Key:  key,
		onResult: func(maxCCS int) {
			detected = maxCCS
			gotRes = true
		},
	}
	uConn := utls.UClient(conn, &utls.Config{
		ServerName:         sni,
		NextProtos:         nextProtos,
		RootCAs:            probeCfg.rootCAs,
		InsecureSkipVerify: probeCfg.insecureSkipVerify,
	}, fingerprint)
	_ = uConn.Handshake()
	if !gotRes || detected <= 0 {
		return 0, false
	}
	return detected, true
}

func waitDetectReady(ctx context.Context, readyCh <-chan struct{}) {
	select {
	case <-readyCh:
		return
	default:
	}
	timeout := detectWaitTimeout
	if timeout <= 0 {
		return
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-readyCh:
	case <-timer.C:
	case <-ctx.Done():
	}
}

func peekMaxCCS(key string) int {
	if val, ok := detectEntries.Load(key); ok {
		entry := val.(*detectEntry)
		_, _, maxCCS, ccsValid := entry.snapshot()
		if ccsValid && maxCCS > 0 {
			return maxCCS
		}
	}
	if rawCCS, ok := GlobalMaxCSSMsgCount.Load(key); ok {
		if v, ok := rawCCS.(int); ok && v > 0 {
			return v
		}
	}
	return 0
}

func getDetectResult(ctx context.Context, config *Config, key, sni string, alpn int) ([]int, int) {
	if ctx == nil {
		ctx = context.Background()
	}
	val, exists := detectEntries.Load(key)
	if !exists {
		if rawLens, ok := GlobalPostHandshakeRecordsLens.Load(key); ok {
			if lens, ok := rawLens.([]int); ok {
				maxCCS := 0
				if rawCCS, ok := GlobalMaxCSSMsgCount.Load(key); ok {
					if v, ok := rawCCS.(int); ok {
						maxCCS = v
					}
				}
				return lens, maxCCS
			}
		}
		val = ensureDetectEntry(config, key, sni, alpn)
	}
	entry := val.(*detectEntry)
	if !entry.isReady() {
		waitDetectReady(ctx, entry.readyCh)
	} else {
		entry.maybeStartRefresh(config, key, sni, alpn)
	}
	lens, lensValid, maxCCS, ccsValid := entry.snapshot()
	if !lensValid {
		if rawLens, ok := GlobalPostHandshakeRecordsLens.Load(key); ok {
			if v, ok := rawLens.([]int); ok {
				lens = v
			}
		}
	}
	if !ccsValid || maxCCS <= 0 {
		if rawCCS, ok := GlobalMaxCSSMsgCount.Load(key); ok {
			if v, ok := rawCCS.(int); ok && v > 0 {
				maxCCS = v
			}
		}
	}
	return lens, maxCCS
}

type PostHandshakeRecordDetectConn struct {
	net.Conn
	Key      string
	CcsSent  bool
	onResult func([]int)
}

func (c *PostHandshakeRecordDetectConn) Write(b []byte) (n int, err error) {
	if len(b) >= 3 && bytes.Equal(b[:3], []byte{20, 3, 3}) {
		c.CcsSent = true
	}
	return c.Conn.Write(b)
}

func (c *PostHandshakeRecordDetectConn) Read(b []byte) (n int, err error) {
	if !c.CcsSent {
		return c.Conn.Read(b)
	}
	overallDeadline := time.Now().Add(detectPostHandshakeTotalTimeout)
	var data []byte
	buf := make([]byte, 4096)
	for len(data) < maxPostHandshakeDetectBytes {
		now := time.Now()
		var readDeadline time.Time
		if len(data) == 0 {
			readDeadline = now.Add(detectPostHandshakeFirstTimeout)
		} else {
			readDeadline = now.Add(detectPostHandshakeIdleTimeout)
		}
		if readDeadline.After(overallDeadline) {
			readDeadline = overallDeadline
		}
		if !readDeadline.After(now) {
			break
		}
		_ = c.Conn.SetReadDeadline(readDeadline)
		rn, rerr := c.Conn.Read(buf)
		if rn > 0 {
			remaining := maxPostHandshakeDetectBytes - len(data)
			if rn > remaining {
				rn = remaining
			}
			data = append(data, buf[:rn]...)
		}
		if rerr != nil {
			break
		}
	}
	_ = c.Conn.SetReadDeadline(time.Time{})

	postHandshakeRecordsLens := []int{}
	for len(postHandshakeRecordsLens) < maxPostHandshakeRecords {
		if len(data) >= 5 && bytes.Equal(data[:3], []byte{23, 3, 3}) {
			length := int(binary.BigEndian.Uint16(data[3:5])) + 5
			// illegal data
			if length > len(data) {
				break
			}
			if length >= 22 && length <= maxPlaintext+22 {
				postHandshakeRecordsLens = append(postHandshakeRecordsLens, length)
			}
			data = data[length:]
		} else {
			break
		}
	}
	if c.onResult != nil {
		c.onResult(postHandshakeRecordsLens)
	} else {
		GlobalPostHandshakeRecordsLens.Store(c.Key, postHandshakeRecordsLens)
	}
	return 0, io.EOF
}

var CCSMsg = []byte{0x14, 0x3, 0x3, 0x0, 0x1, 0x1}

type CCSDetectConn struct {
	net.Conn
	Key      string
	probed   bool
	stopping atomic.Bool
	onResult func(int)
}

func (c *CCSDetectConn) Write(b []byte) (n int, err error) {
	if !c.probed && len(b) >= 3 && bytes.Equal(b[:3], []byte{20, 3, 3}) {
		c.probed = true
		c.stopping.Store(false)
		probeWait := detectCCSProbeWait
		if probeWait <= 0 {
			probeWait = time.Second
		}
		alertCh := make(chan struct{})
		var alertOnce sync.Once
		signalAlert := func() {
			alertOnce.Do(func() {
				close(alertCh)
			})
		}
		readerDone := make(chan struct{})
		_ = c.Conn.SetReadDeadline(time.Now().Add(4*probeWait + 2*time.Second))
		go func() {
			defer close(readerDone)
			buf := make([]byte, 512)
			for {
				rn, rerr := c.Conn.Read(buf)
				if c.stopping.Load() {
					return
				}
				if rn > 0 && buf[0] == 0x15 {
					signalAlert()
					return
				}
				if rerr != nil {
					var netErr net.Error
					if errors.As(rerr, &netErr) && netErr.Timeout() {
						return
					}
					signalAlert()
					return
				}
			}
		}()

		stopReader := func() {
			c.stopping.Store(true)
			_ = c.Conn.SetReadDeadline(time.Now())
			<-readerDone
			_ = c.Conn.SetReadDeadline(time.Time{})
			_ = c.Conn.SetWriteDeadline(time.Time{})
		}

		sendProbePayload := func(count int) bool {
			msg := bytes.Repeat(CCSMsg, count)
			_ = c.Conn.SetWriteDeadline(time.Now().Add(probeWait))
			if _, werr := c.Conn.Write(msg); werr != nil {
				return true
			}
			timer := time.NewTimer(probeWait)
			defer timer.Stop()
			select {
			case <-alertCh:
				return true
			case <-timer.C:
				return false
			}
		}

		var result int
		if sendProbePayload(2) {
			result = 1
		} else if sendProbePayload(15) {
			result = 16
		} else if sendProbePayload(16) {
			result = 32
		} else {
			result = math.MaxInt
		}
		stopReader()

		if c.onResult != nil {
			c.onResult(result)
		} else {
			GlobalMaxCSSMsgCount.Store(c.Key, result)
		}
		_ = c.Conn.SetWriteDeadline(time.Now().Add(probeWait))
		n, err = c.Conn.Write(b)
		_ = c.Conn.SetWriteDeadline(time.Time{})
		return n, err
	}
	return c.Conn.Write(b)
}
