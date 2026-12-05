package dispatcher

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/wyx2685/v2node/common/counter"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/transport"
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
