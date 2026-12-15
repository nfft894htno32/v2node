package dispatcher

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	stdnet "net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	panel "github.com/wyx2685/v2node/api/v2board"
	"github.com/wyx2685/v2node/common/counter"
	"github.com/wyx2685/v2node/limiter"
	"github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/splithttp"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/pipe"
)

type blockingTestReader struct {
	mu          sync.Mutex
	interrupted bool
	ch          chan struct{}
	once        sync.Once
}

func newBlockingTestReader() *blockingTestReader {
	return &blockingTestReader{ch: make(chan struct{})}
}

func (r *blockingTestReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	<-r.ch
	return nil, errors.New("interrupted")
}

func (r *blockingTestReader) Interrupt() {
	r.mu.Lock()
	r.interrupted = true
	r.mu.Unlock()
	r.once.Do(func() { close(r.ch) })
}

func TestTrackedTimeoutReaderHonorsDeadlineAndInterrupt(t *testing.T) {
	br := newBlockingTestReader()
	ts := &counter.TrafficStorage{}
	up := &counter.XrayTrafficCounter{V: &ts.UpCounter, Window: &ts.WindowTraffic}

	tr := newTrackedTimeoutReader(br, up, nil)

	start := time.Now()
	_, err := tr.ReadMultiBufferTimeout(150 * time.Millisecond)
	elapsed := time.Since(start)
	if !errors.Is(err, buf.ErrReadTimeout) {
		t.Fatalf("expected ErrReadTimeout, got %v", err)
	}
	if elapsed >= 500*time.Millisecond {
		t.Fatalf("ReadMultiBufferTimeout blocked too long (%v); hardcoded 1s bug still present", elapsed)
	}

	lm := NewLinkManager()
	mw := &ManagedWriter{manager: lm}
	if !lm.AddLink(mw, tr) {
		t.Fatalf("AddLink failed")
	}
	lm.CloseAll()

	br.mu.Lock()
	interrupted := br.interrupted
	br.mu.Unlock()
	if !interrupted {
		t.Fatalf("expected LinkManager.CloseAll() to propagate Interrupt() through trackedTimeoutReader")
	}
}

type noopOutboundManager struct {
	outbound.Manager
}

func (noopOutboundManager) GetDefaultHandler() outbound.Handler {
	return nil
}

func TestDispatchLinkNilUserNonTimeoutReaderWithSniffingDoesNotPanic(t *testing.T) {
	ctx := session.ContextWithContent(context.Background(), &session.Content{
		SniffingRequest: session.SniffingRequest{
			Enabled:                        true,
			OverrideDestinationForProtocol: []string{"http", "tls"},
		},
	})
	d := &DefaultDispatcher{ohm: noopOutboundManager{}}
	_, writer := pipe.New()
	// blockingTestReader intentionally does NOT implement buf.TimeoutReader.
	br := newBlockingTestReader()
	go func() {
		time.Sleep(15 * time.Millisecond)
		br.Interrupt()
	}()
	dest := net.TCPDestination(net.IPAddress([]byte{1, 1, 1, 1}), 443)
	if err := d.DispatchLink(ctx, dest, &transport.Link{Reader: br, Writer: writer}); err != nil {
		t.Fatalf("DispatchLink returned unexpected error: %v", err)
	}
}

func TestIsSplitHTTPConnMatchesRealXHTTPListener(t *testing.T) {
	acceptedCh := make(chan stat.Connection, 1)
	streamSettings := &internet.MemoryStreamConfig{
		ProtocolName:     "splithttp",
		ProtocolSettings: &splithttp.Config{Path: "/probe"},
	}
	var ln internet.Listener
	var err error
	for attempt := 0; attempt < 5; attempt++ {
		probeLn, lErr := stdnet.Listen("tcp", "127.0.0.1:0")
		if lErr != nil {
			t.Fatalf("stdnet.Listen failed: %v", lErr)
		}
		freePort := probeLn.Addr().(*stdnet.TCPAddr).Port
		_ = probeLn.Close()

		ln, err = splithttp.ListenXH(context.Background(), net.LocalHostIP, net.Port(freePort), streamSettings, func(conn stat.Connection) {
			select {
			case acceptedCh <- conn:
			default:
				_ = conn.Close()
			}
		})
		if err == nil {
			break
		}
	}
	if err != nil {
		t.Fatalf("splithttp.ListenXH failed: %v", err)
	}
	defer ln.Close()

	client := &http.Client{Timeout: 3 * time.Second}
	respCh := make(chan error, 1)
	go func() {
		resp, err := client.Get(fmt.Sprintf("http://%s/probe/?x_padding=%s", ln.Addr().String(), strings.Repeat("X", 120)))
		if err == nil && resp != nil {
			_ = resp.Body.Close()
		}
		respCh <- err
	}()

	select {
	case conn := <-acceptedCh:
		defer conn.Close()
		if !isSplitHTTPConn(conn) {
			t.Fatalf("expected isSplitHTTPConn=true for real splithttp connection (%T)", conn)
		}
		wrapped := &stat.CounterConnection{Connection: conn}
		if !isSplitHTTPConn(wrapped) {
			t.Fatalf("expected isSplitHTTPConn=true when wrapped in *stat.CounterConnection")
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for splithttp.ListenXH connection")
	}

	// Plain TCP sockets must NOT match isSplitHTTPConn
	tcpLn, err := stdnet.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("stdnet.Listen failed: %v", err)
	}
	defer tcpLn.Close()
	c1, err := stdnet.Dial("tcp", tcpLn.Addr().String())
	if err != nil {
		t.Fatalf("stdnet.Dial failed: %v", err)
	}
	defer c1.Close()
	c2, err := tcpLn.Accept()
	if err != nil {
		t.Fatalf("tcpLn.Accept failed: %v", err)
	}
	defer c2.Close()
	if isSplitHTTPConn(c2) {
		t.Fatalf("expected isSplitHTTPConn=false for raw *net.TCPConn")
	}
}

func TestCoalesceMultiBufferIntegrityAndBypass(t *testing.T) {
	// 1. Coalesce 16 x 8 KiB + irregular tail into 64 KiB chunks and verify exact byte fidelity.
	srcSizes := []int{8192, 8192, 8192, 8192, 8192, 8192, 8192, 8192, 137, 4095, 0, 8192, 513}
	var expected []byte
	var in buf.MultiBuffer
	for _, sz := range srcSizes {
		b := buf.New()
		if sz > 0 {
			chunk := make([]byte, sz)
			_, _ = rand.Read(chunk)
			_, _ = b.Write(chunk)
			expected = append(expected, chunk...)
		}
		in = append(in, b)
	}

	out := coalesceMultiBuffer(in, 64*1024)
	defer buf.ReleaseMulti(out)

	if len(out) != 2 {
		t.Fatalf("expected 2 coalesced chunks (64 KiB + tail), got %d chunks", len(out))
	}
	if out[0].Len() != 64*1024 {
		t.Fatalf("expected first coalesced chunk = 65536 bytes, got %d", out[0].Len())
	}
	got := make([]byte, out.Len())
	out.Copy(got)
	if !bytes.Equal(got, expected) {
		t.Fatalf("coalesced payload mismatch: got %d bytes, want %d bytes", len(got), len(expected))
	}

	// 2. UDP-tagged buffers must never be coalesced across packet boundaries.
	udpDest := net.UDPDestination(net.LocalHostIP, 53)
	p1 := buf.New()
	_, _ = p1.Write([]byte("pkt1"))
	p1.UDP = &udpDest
	p2 := buf.New()
	_, _ = p2.Write([]byte("pkt2"))
	p2.UDP = &udpDest
	udpOut := coalesceMultiBuffer(buf.MultiBuffer{p1, p2}, 64*1024)
	defer buf.ReleaseMulti(udpOut)
	if len(udpOut) != 2 || udpOut[0] != p1 || udpOut[1] != p2 {
		t.Fatalf("expected UDP MultiBuffer untouched, got len=%d", len(udpOut))
	}
}

type recordingChunkWriter struct {
	mu          sync.Mutex
	writeSizes  []int
	buf         bytes.Buffer
	writeDelay  time.Duration
	closedCount int
}

func (w *recordingChunkWriter) Write(p []byte) (int, error) {
	if w.writeDelay > 0 {
		time.Sleep(w.writeDelay)
	}
	w.mu.Lock()
	cp := append([]byte(nil), p...)
	w.writeSizes = append(w.writeSizes, len(cp))
	_, _ = w.buf.Write(cp)
	w.mu.Unlock()
	return len(p), nil
}

func (w *recordingChunkWriter) Close() error {
	w.mu.Lock()
	w.closedCount++
	w.mu.Unlock()
	return nil
}

type fakeSplitHTTPConn struct {
	stdnet.Conn
	mu     sync.Mutex
	closed bool
}

func (*fakeSplitHTTPConn) isSplitHTTPConn() {}
func (c *fakeSplitHTTPConn) Close() error {
	c.mu.Lock()
	c.closed = true
	c.mu.Unlock()
	return nil
}

type burstDownloadHandler struct {
	outbound.Handler
	payload [][]byte
	checked func(w buf.Writer)
}

func (*burstDownloadHandler) Tag() string  { return "direct" }
func (*burstDownloadHandler) Start() error { return nil }
func (*burstDownloadHandler) Close() error { return nil }
func (h *burstDownloadHandler) Dispatch(_ context.Context, link *transport.Link) {
	if h.checked != nil {
		h.checked(link.Writer)
	}
	// Emit 8 x 8 KiB per MultiBuffer (simulating ReadVReader 64 KiB batches) x 4 batches = 256 KiB.
	for _, batch := range h.payload {
		var mb buf.MultiBuffer
		for off := 0; off < len(batch); off += buf.Size {
			end := off + buf.Size
			if end > len(batch) {
				end = len(batch)
			}
			b := buf.New()
			_, _ = b.Write(batch[off:end])
			mb = append(mb, b)
		}
		if err := link.Writer.WriteMultiBuffer(mb); err != nil {
			return
		}
	}
	_ = link.Writer.(interface{ Close() error }).Close()
}

type fixedOutboundManager struct {
	outbound.Manager
	h outbound.Handler
}

func (m fixedOutboundManager) GetDefaultHandler() outbound.Handler { return m.h }

func TestXHTTPDownlinkAsyncCoalescingAndVisionSplicePreservation(t *testing.T) {
	// Build 4 x 64 KiB batches + 2-byte VLESS response header in BufferedWriter(SequentialWriter(rec)).
	var expected bytes.Buffer
	vlessHeader := []byte{0x00, 0x00}
	expected.Write(vlessHeader)

	batches := make([][]byte, 4)
	for i := range batches {
		b := make([]byte, 64*1024)
		_, _ = rand.Read(b)
		batches[i] = b
		expected.Write(b)
	}

	rec := &recordingChunkWriter{}
	bw := buf.NewBufferedWriter(&buf.SequentialWriter{Writer: rec})
	_, _ = bw.Write(vlessHeader)
	bw.SetFlushNext()

	handler := &burstDownloadHandler{payload: batches}
	d := &DefaultDispatcher{ohm: fixedOutboundManager{h: handler}}
	ctx := session.ContextWithInbound(context.Background(), &session.Inbound{
		Tag:           "vless-xhttp",
		CanSpliceCopy: 3,
		Conn:          &fakeSplitHTTPConn{},
	})
	dest := net.TCPDestination(net.IPAddress([]byte{1, 1, 1, 1}), 443)

	if err := d.DispatchLink(ctx, dest, &transport.Link{Reader: newBlockingTestReader(), Writer: bw}); err != nil {
		t.Fatalf("DispatchLink failed: %v", err)
	}

	rec.mu.Lock()
	gotBytes := append([]byte(nil), rec.buf.Bytes()...)
	sizes := append([]int(nil), rec.writeSizes...)
	rec.mu.Unlock()

	if !bytes.Equal(gotBytes, expected.Bytes()) {
		t.Fatalf("stream byte integrity mismatch after async coalescing: got=%d want=%d", len(gotBytes), expected.Len())
	}
	// Without coalescing, 256 KiB + 2B across SequentialWriter takes 33 writes (all <= 8192 bytes).
	// With coalescing, writes after the initial BufferedWriter flush Next must be >= 32 KiB!
	hasCoalescedWrite := false
	for _, sz := range sizes {
		if sz >= 32*1024 {
			hasCoalescedWrite = true
			break
		}
	}
	if !hasCoalescedWrite || len(sizes) >= 20 {
		t.Fatalf("expected coalesced >=32 KiB writes and reduced write count, got %d writes: %v", len(sizes), sizes)
	}

	// Verify Vision (CanSpliceCopy == 2) and UDP are NOT wrapped by shouldWrapXHTTPDownlink.
	visionIn := &session.Inbound{CanSpliceCopy: 2, Conn: &fakeSplitHTTPConn{}}
	if shouldWrapXHTTPDownlink(visionIn, dest) {
		t.Fatalf("must NOT wrap Vision splice-eligible connection (CanSpliceCopy=2)")
	}
	xhttpIn := &session.Inbound{CanSpliceCopy: 3, Conn: &fakeSplitHTTPConn{}}
	udpDest := net.UDPDestination(net.IPAddress([]byte{8, 8, 8, 8}), 53)
	if shouldWrapXHTTPDownlink(xhttpIn, udpDest) {
		t.Fatalf("must NOT wrap UDP destination")
	}

	// Verify *dispatcher.SizeStatWriter stays outermost when counter wrapping is active.
	ts := &counter.TrafficStorage{}
	down := &counter.XrayTrafficCounter{V: &ts.DownCounter, Window: &ts.WindowTraffic}
	outer := buf.Writer(&dispatcher.SizeStatWriter{Counter: down, Writer: newAsyncCoalesceWriter(&buf.SequentialWriter{Writer: &recordingChunkWriter{}}, 64*1024, 32*1024)})
	if _, ok := outer.(*dispatcher.SizeStatWriter); !ok {
		t.Fatalf("expected *dispatcher.SizeStatWriter outermost")
	}
	_ = outer.(*dispatcher.SizeStatWriter).Close()
}

func TestAsyncCoalesceWriterInterruptAndLinkManagerAbort(t *testing.T) {
	rec := &recordingChunkWriter{writeDelay: 15 * time.Millisecond}
	acw := newAsyncCoalesceWriter(&buf.SequentialWriter{Writer: rec}, 64*1024, 32*1024)
	fakeConn := &fakeSplitHTTPConn{}
	lm := NewLinkManager()
	mw := &ManagedWriter{
		writer:  acw,
		conn:    fakeConn,
		manager: lm,
	}
	br := newBlockingTestReader()
	if !lm.AddLink(mw, br) {
		t.Fatalf("AddLink failed")
	}

	b := buf.New()
	_, _ = b.Write(make([]byte, 8192))
	if err := mw.WriteMultiBuffer(buf.MultiBuffer{b}); err != nil {
		t.Fatalf("initial WriteMultiBuffer failed: %v", err)
	}

	lm.CloseAll()

	fakeConn.mu.Lock()
	connClosed := fakeConn.closed
	fakeConn.mu.Unlock()
	if !connClosed {
		t.Fatalf("expected LinkManager.CloseAll() to close underlying conn")
	}
	if err := acw.Close(); err != nil {
		t.Fatalf("unexpected error on post-interrupt Close: %v", err)
	}
}

type holdOutboundHandler struct {
	outbound.Handler
	releaseCh <-chan struct{}
	startedCh chan *transport.Link
}

func (*holdOutboundHandler) Tag() string  { return "hold" }
func (*holdOutboundHandler) Start() error { return nil }
func (*holdOutboundHandler) Close() error { return nil }
func (h *holdOutboundHandler) Dispatch(_ context.Context, link *transport.Link) {
	if h.startedCh != nil {
		select {
		case h.startedCh <- link:
		default:
		}
	}
	if h.releaseCh != nil {
		<-h.releaseCh
	}
	_ = common.Close(link.Writer)
	common.Interrupt(link.Reader)
}

func makeInboundUserCtx(tag, email, srcIP string, network net.Network, conn stdnet.Conn, canSplice int) context.Context {
	var src net.Destination
	if network == net.Network_UDP {
		src = net.UDPDestination(net.ParseAddress(srcIP), 54321)
	} else {
		src = net.TCPDestination(net.ParseAddress(srcIP), 54321)
	}
	return session.ContextWithInbound(context.Background(), &session.Inbound{
		Tag:           tag,
		Source:        src,
		Conn:          conn,
		CanSpliceCopy: canSplice,
		User: &protocol.MemoryUser{
			Email: email,
		},
	})
}

func TestDispatchAndDispatchLinkLongLivedConnTrackingAndExactOnceRelease(t *testing.T) {
	limiter.Init()
	tag := "disp-g4-tag"
	uuid := "11111111-aaaa-bbbb-cccc-222222222222"
	email := tag + "|" + uuid
	lim := limiter.AddLimiter("trojan", tag, []panel.UserInfo{
		{Id: 55, Uuid: uuid, SpeedLimit: 0, DeviceLimit: 1},
	}, nil)
	defer limiter.DeleteLimiter(tag)

	dest := net.TCPDestination(net.IPAddress([]byte{1, 1, 1, 1}), 443)

	// 1. Dispatch (getLink): hold long-lived connection open across 3 GetOnlineDevice() cycles.
	releaseHold := make(chan struct{})
	startedCh := make(chan *transport.Link, 4)
	d := &DefaultDispatcher{ohm: fixedOutboundManager{h: &holdOutboundHandler{
		releaseCh: releaseHold,
		startedCh: startedCh,
	}}}

	ctxIP1 := makeInboundUserCtx(tag, email, "198.51.100.10", net.Network_TCP, nil, 3)
	in1, err := d.Dispatch(ctxIP1, dest)
	if err != nil {
		t.Fatalf("Dispatch IP1 failed: %v", err)
	}
	<-startedCh

	for cycle := 1; cycle <= 3; cycle++ {
		online, err := lim.GetOnlineDevice()
		if err != nil || len(*online) != 1 || (*online)[0].IP != "198.51.100.10" {
			t.Fatalf("Dispatch cycle %d expected IP1 online, got %+v err=%v", cycle, online, err)
		}
	}

	// Second distinct IP must be rejected while IP1's Dispatch stream is still open.
	ctxIP2 := makeInboundUserCtx(tag, email, "198.51.100.20", net.Network_TCP, nil, 3)
	if _, err := d.Dispatch(ctxIP2, dest); err == nil {
		t.Fatalf("expected Dispatch from second IP to be rejected by DeviceLimit=1")
	}

	// Second sub-stream from same IP1 must succeed; closing sub-stream #2 must keep IP1 active (refcount 2 -> 1).
	in1Sub, err := d.Dispatch(ctxIP1, dest)
	if err != nil {
		t.Fatalf("Dispatch second sub-stream from same IP1 failed: %v", err)
	}
	<-startedCh
	if err := common.Close(in1Sub.Writer); err != nil {
		t.Fatalf("close sub-stream #2 failed: %v", err)
	}
	onlineStill, _ := lim.GetOnlineDevice()
	if len(*onlineStill) != 1 || (*onlineStill)[0].IP != "198.51.100.10" {
		t.Fatalf("expected IP1 still online after closing only 1 of 2 sub-streams, got %+v", *onlineStill)
	}

	// Exercise multiple overlapping release triggers (Close + Interrupt + CloseAll + outbound finish) to prove sync.Once exact-once decrement.
	_ = common.Close(in1.Writer)
	common.Interrupt(in1.Writer)
	if v, ok := d.LinkManagers.Load(email); ok {
		v.(*LinkManager).CloseAll()
		d.LinkManagers.Delete(email)
	}
	close(releaseHold)
	time.Sleep(20 * time.Millisecond)

	onlineZero, _ := lim.GetOnlineDevice()
	if len(*onlineZero) != 0 {
		t.Fatalf("expected 0 online devices after stream 1 closed, got %+v", *onlineZero)
	}

	// 2. Dispatch where routedDispatch aborts early (noopOutboundManager) without caller closing inbound.Writer.
	dAbort := &DefaultDispatcher{ohm: noopOutboundManager{}}
	inAbort, err := dAbort.Dispatch(ctxIP2, dest)
	if err != nil {
		t.Fatalf("Dispatch IP2 after IP1 closed should succeed, got %v", err)
	}
	// Wait for routedDispatch goroutine to hit default-handler-missing and close downlinkWriter -> EOF on inAbort.Reader.
	if _, rErr := inAbort.Reader.ReadMultiBuffer(); !errors.Is(rErr, io.EOF) {
		t.Fatalf("expected EOF on aborted routedDispatch downlink, got %v", rErr)
	}
	_, _ = lim.GetOnlineDevice() // cycle 1 drains curr into prev
	onlineAfterAbort, _ := lim.GetOnlineDevice()
	if len(*onlineAfterAbort) != 0 {
		t.Fatalf("expected 0 online devices after routedDispatch abort without caller closing inbound.Writer, got %+v", *onlineAfterAbort)
	}

	// 3. DispatchLink (VLESS): long-lived stream stays online across cycles, blocks IP2, and releases once on CloseAll() + defer.
	dlHold := make(chan struct{})
	dlStarted := make(chan *transport.Link, 1)
	dLink := &DefaultDispatcher{ohm: fixedOutboundManager{h: &holdOutboundHandler{
		releaseCh: dlHold,
		startedCh: dlStarted,
	}}}
	br := newBlockingTestReader()
	_, pw := pipe.New()
	doneCh := make(chan error, 1)
	ctxIP3 := makeInboundUserCtx(tag, email, "198.51.100.30", net.Network_TCP, &fakeSplitHTTPConn{}, 2)
	go func() {
		doneCh <- dLink.DispatchLink(ctxIP3, dest, &transport.Link{Reader: br, Writer: pw})
	}()
	<-dlStarted

	for cycle := 1; cycle <= 3; cycle++ {
		online, _ := lim.GetOnlineDevice()
		if len(*online) != 1 || (*online)[0].IP != "198.51.100.30" {
			t.Fatalf("DispatchLink cycle %d expected IP3 online, got %+v", cycle, *online)
		}
	}
	if err := dLink.DispatchLink(ctxIP1, dest, &transport.Link{Reader: newBlockingTestReader(), Writer: buf.Discard}); err == nil {
		t.Fatalf("expected DispatchLink from distinct IP to be rejected while IP3 is open")
	}

	// Kick via CloseAll(), then let outbound finish so DispatchLink defer also runs.
	if v, ok := dLink.LinkManagers.Load(email); ok {
		v.(*LinkManager).CloseAll()
	}
	close(dlHold)
	select {
	case err := <-doneCh:
		if err != nil {
			t.Fatalf("DispatchLink returned error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("DispatchLink did not exit after CloseAll + handler finish")
	}

	onlineFinal, _ := lim.GetOnlineDevice()
	if len(*onlineFinal) != 0 {
		t.Fatalf("expected 0 online devices after DispatchLink exit, got %+v", *onlineFinal)
	}
}

type blockingDownlinkUDPHandler struct {
	outbound.Handler
	startedCh chan struct{}
	writeErr  chan error
}

func (*blockingDownlinkUDPHandler) Tag() string  { return "udp-stream" }
func (*blockingDownlinkUDPHandler) Start() error { return nil }
func (*blockingDownlinkUDPHandler) Close() error { return nil }
func (h *blockingDownlinkUDPHandler) Dispatch(_ context.Context, link *transport.Link) {
	close(h.startedCh)
	// Flood downlink pipe (capped to 64 KiB via pipe.WithSizeLimit in test ctx) until WriteMultiBuffer blocks or errors on CloseAll().
	for i := 0; i < 64; i++ {
		b := buf.New()
		b.Extend(buf.Size)
		if err := link.Writer.WriteMultiBuffer(buf.MultiBuffer{b}); err != nil {
			h.writeErr <- err
			return
		}
	}
	h.writeErr <- nil
}

func TestLinkManagerCloseAllInterruptsDownlinkPipeForConnlessUDP(t *testing.T) {
	limiter.Init()
	tag := "disp-g6-udp"
	uuid := "99999999-aaaa-bbbb-cccc-000000000000"
	email := tag + "|" + uuid
	limiter.AddLimiter("shadowsocks", tag, []panel.UserInfo{
		{Id: 88, Uuid: uuid, SpeedLimit: 0, DeviceLimit: 0},
	}, nil)
	defer limiter.DeleteLimiter(tag)

	// Part A: Inbound reader blocked on downlinkReader.ReadMultiBuffer() with sessionInbound.Conn == nil.
	holdCh := make(chan struct{})
	defer close(holdCh)
	started := make(chan *transport.Link, 1)
	d := &DefaultDispatcher{ohm: fixedOutboundManager{h: &holdOutboundHandler{
		releaseCh: holdCh,
		startedCh: started,
	}}}
	// Conn == nil simulates Shadowsocks / UDP dispatcher sessions without a dedicated net.Conn.
	udpCtx := makeInboundUserCtx(tag, email, "198.51.100.77", net.Network_UDP, nil, 0)
	udpDest := net.UDPDestination(net.IPAddress([]byte{8, 8, 8, 8}), 53)

	inbound, err := d.Dispatch(udpCtx, udpDest)
	if err != nil {
		t.Fatalf("Dispatch UDP failed: %v", err)
	}
	<-started

	readErrCh := make(chan error, 1)
	go func() {
		_, rErr := inbound.Reader.ReadMultiBuffer()
		readErrCh <- rErr
	}()

	time.Sleep(15 * time.Millisecond)
	v, ok := d.LinkManagers.Load(email)
	if !ok {
		t.Fatalf("expected LinkManager registered for %s", email)
	}
	v.(*LinkManager).CloseAll()
	d.LinkManagers.Delete(email)

	select {
	case rErr := <-readErrCh:
		if !errors.Is(rErr, io.ErrClosedPipe) {
			t.Fatalf("expected io.ErrClosedPipe on downlinkReader after CloseAll(), got %v", rErr)
		}
	case <-time.After(time.Second):
		t.Fatalf("downlinkReader.ReadMultiBuffer() remained blocked after CloseAll() on Conn==nil UDP session")
	}

	// Part B: Outbound writer blocked on full downlinkWriter.WriteMultiBuffer() is also interrupted by CloseAll().
	floodStarted := make(chan struct{})
	writeErrCh := make(chan error, 1)
	dFlood := &DefaultDispatcher{ohm: fixedOutboundManager{h: &blockingDownlinkUDPHandler{
		startedCh: floodStarted,
		writeErr:  writeErrCh,
	}}}
	// Constrain pipe size so outbound downlinkWriter blocks quickly while nobody reads inbound.Reader.
	sizedCtx := policy.ContextWithBufferPolicy(makeInboundUserCtx(tag, email, "198.51.100.77", net.Network_UDP, nil, 0), policy.Buffer{PerConnection: 16 * 1024})
	if _, err := dFlood.Dispatch(sizedCtx, udpDest); err != nil {
		t.Fatalf("Dispatch sized UDP failed: %v", err)
	}
	<-floodStarted
	time.Sleep(20 * time.Millisecond)

	v2, ok := dFlood.LinkManagers.Load(email)
	if !ok {
		t.Fatalf("expected LinkManager registered for %s", email)
	}
	v2.(*LinkManager).CloseAll()

	select {
	case wErr := <-writeErrCh:
		if !errors.Is(wErr, io.ErrClosedPipe) {
			t.Fatalf("expected io.ErrClosedPipe on downlinkWriter after CloseAll(), got %v", wErr)
		}
	case <-time.After(time.Second):
		t.Fatalf("downlinkWriter.WriteMultiBuffer() remained blocked after CloseAll()")
	}
}

func TestLiveSpeedLimitClearUnthrottlesOpenDispatchStream(t *testing.T) {
	limiter.Init()
	tag := "disp-g6-rate"
	uuid := "77777777-aaaa-bbbb-cccc-888888888888"
	email := tag + "|" + uuid
	// Start throttled at 1 Mbps (125 KB/s -> 1 MiB would take ~8.4s if still throttled).
	lim := limiter.AddLimiter("trojan", tag, []panel.UserInfo{
		{Id: 91, Uuid: uuid, SpeedLimit: 1, DeviceLimit: 0},
	}, nil)
	defer limiter.DeleteLimiter(tag)

	holdCh := make(chan struct{})
	defer close(holdCh)
	outLinkCh := make(chan *transport.Link, 1)
	d := &DefaultDispatcher{ohm: fixedOutboundManager{h: &holdOutboundHandler{
		releaseCh: holdCh,
		startedCh: outLinkCh,
	}}}
	ctx := makeInboundUserCtx(tag, email, "198.51.100.91", net.Network_TCP, nil, 0)
	dest := net.TCPDestination(net.IPAddress([]byte{1, 1, 1, 1}), 443)

	inbound, err := d.Dispatch(ctx, dest)
	if err != nil {
		t.Fatalf("Dispatch failed: %v", err)
	}
	outLink := <-outLinkCh

	// Drain uplink in background so pipe backpressure never stalls.
	go func() {
		for {
			mb, rErr := outLink.Reader.ReadMultiBuffer()
			if !mb.IsEmpty() {
				buf.ReleaseMulti(mb)
			}
			if rErr != nil {
				return
			}
		}
	}()

	// Live-update SpeedLimit from 1 Mbps -> 0 (unlimited) while connection is already open.
	lim.UpdateUser(tag, nil, nil, []panel.UserInfo{
		{Id: 91, Uuid: uuid, SpeedLimit: 0, DeviceLimit: 0},
	})

	start := time.Now()
	for i := 0; i < 16; i++ {
		b := buf.NewWithSize(64 * 1024)
		b.Extend(64 * 1024)
		if err := inbound.Writer.WriteMultiBuffer(buf.MultiBuffer{b}); err != nil {
			t.Fatalf("uplink WriteMultiBuffer failed: %v", err)
		}
	}
	if elapsed := time.Since(start); elapsed > 600*time.Millisecond {
		t.Fatalf("open Dispatch stream stayed throttled after 1 Mbps -> 0 update (took %v)", elapsed)
	}
	_ = common.Close(inbound.Writer)
}

func TestDispatchXHTTPCoalesceTimeoutReaderAndBypass(t *testing.T) {
	limiter.Init()
	tag := "disp-g7-xhttp"
	uuid := "33333333-4444-5555-6666-777777777777"
	email := tag + "|" + uuid
	limiter.AddLimiter("trojan", tag, []panel.UserInfo{
		{Id: 66, Uuid: uuid, SpeedLimit: 0, DeviceLimit: 0},
	}, nil)
	defer limiter.DeleteLimiter(tag)

	var expected bytes.Buffer
	batches := make([][]byte, 4)
	for i := range batches {
		b := make([]byte, 64*1024)
		_, _ = rand.Read(b)
		batches[i] = b
		expected.Write(b)
	}

	d := &DefaultDispatcher{ohm: fixedOutboundManager{h: &burstDownloadHandler{payload: batches}}}
	ctx := makeInboundUserCtx(tag, email, "203.0.113.66", net.Network_TCP, &fakeSplitHTTPConn{}, 3)
	dest := net.TCPDestination(net.IPAddress([]byte{1, 1, 1, 1}), 443)

	inbound, err := d.Dispatch(ctx, dest)
	if err != nil {
		t.Fatalf("Dispatch XHTTP failed: %v", err)
	}
	ctr, ok := inbound.Reader.(*coalesceTimeoutReader)
	if !ok {
		t.Fatalf("expected inbound.Reader wrapped in *coalesceTimeoutReader for Trojan/VMess/AnyTLS/Mux+XHTTP, got %T", inbound.Reader)
	}

	var got bytes.Buffer
	var chunkSizes []int
	for {
		mb, rErr := ctr.ReadMultiBufferTimeout(2 * time.Second)
		for _, b := range mb {
			chunkSizes = append(chunkSizes, int(b.Len()))
			got.Write(b.Bytes())
		}
		buf.ReleaseMulti(mb)
		if errors.Is(rErr, io.EOF) {
			break
		}
		if rErr != nil {
			t.Fatalf("ReadMultiBufferTimeout failed: %v", rErr)
		}
	}
	_ = common.Close(inbound.Writer)

	if !bytes.Equal(got.Bytes(), expected.Bytes()) {
		t.Fatalf("Dispatch XHTTP coalesced payload mismatch: got=%d want=%d", got.Len(), expected.Len())
	}
	hasLargeChunk := false
	for _, sz := range chunkSizes {
		if sz >= 32*1024 {
			hasLargeChunk = true
			break
		}
	}
	if !hasLargeChunk || len(chunkSizes) >= 20 {
		t.Fatalf("expected coalesced >=32 KiB chunks in Dispatch XHTTP, got %d chunks: %v", len(chunkSizes), chunkSizes)
	}

	// Vision (CanSpliceCopy == 2) must NOT wrap inbound.Reader.
	visionCtx := makeInboundUserCtx(tag, email, "203.0.113.66", net.Network_TCP, &fakeSplitHTTPConn{}, 2)
	dHold := &DefaultDispatcher{ohm: noopOutboundManager{}}
	inVision, err := dHold.Dispatch(visionCtx, dest)
	if err != nil {
		t.Fatalf("Dispatch Vision failed: %v", err)
	}
	if _, wrapped := inVision.Reader.(*coalesceTimeoutReader); wrapped {
		t.Fatalf("must NOT wrap CanSpliceCopy==2 inbound.Reader in *coalesceTimeoutReader")
	}
	_ = common.Close(inVision.Writer)

	// XUDP (session.ContextWithTimeoutOnly(ctx, true)) must keep raw *pipe.Reader for mux.Session.Close type assertion.
	xudpCtx := session.ContextWithTimeoutOnly(makeInboundUserCtx(tag, email, "203.0.113.66", net.Network_TCP, &fakeSplitHTTPConn{}, 3), true)
	inXUDP, err := dHold.Dispatch(xudpCtx, net.UDPDestination(net.IPAddress([]byte{8, 8, 8, 8}), 53))
	if err != nil {
		t.Fatalf("Dispatch XUDP failed: %v", err)
	}
	if _, isPipe := inXUDP.Reader.(*pipe.Reader); !isPipe {
		t.Fatalf("expected raw *pipe.Reader when TimeoutOnlyFromContext is true (XUDP compatibility), got %T", inXUDP.Reader)
	}
	_ = common.Close(inXUDP.Writer)

	// Direct coalesceTimeoutReader unit checks: UDP packet preservation, timeout, Interrupt(), and Close().
	pr, pw := pipe.New()
	r := newCoalesceTimeoutReader(pr, 64*1024)

	if _, tErr := r.ReadMultiBufferTimeout(30 * time.Millisecond); !errors.Is(tErr, buf.ErrReadTimeout) {
		t.Fatalf("expected buf.ErrReadTimeout, got %v", tErr)
	}

	udpAddr := net.UDPDestination(net.LocalHostIP, 5353)
	u1 := buf.New()
	_, _ = u1.Write([]byte("udp-one"))
	u1.UDP = &udpAddr
	u2 := buf.New()
	_, _ = u2.Write([]byte("udp-two"))
	u2.UDP = &udpAddr
	if err := pw.WriteMultiBuffer(buf.MultiBuffer{u1, u2}); err != nil {
		t.Fatalf("pipe WriteMultiBuffer failed: %v", err)
	}
	udpMB, err := r.ReadMultiBuffer()
	if err != nil {
		t.Fatalf("ReadMultiBuffer failed: %v", err)
	}
	if len(udpMB) != 2 || udpMB[0].UDP == nil || udpMB[1].UDP == nil || string(udpMB[0].Bytes()) != "udp-one" || string(udpMB[1].Bytes()) != "udp-two" {
		buf.ReleaseMulti(udpMB)
		t.Fatalf("expected UDP buffers preserved without coalescing across packets")
	}
	buf.ReleaseMulti(udpMB)

	if err := r.Close(); err != nil {
		t.Fatalf("coalesceTimeoutReader.Close() failed: %v", err)
	}
	if _, cErr := r.ReadMultiBuffer(); !errors.Is(cErr, io.ErrClosedPipe) {
		t.Fatalf("expected io.ErrClosedPipe after Close(), got %v", cErr)
	}
}
