package dispatcher

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	stdnet "net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/wyx2685/v2node/common/counter"
	"github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/outbound"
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
