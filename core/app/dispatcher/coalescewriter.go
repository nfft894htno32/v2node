package dispatcher

import (
	stdnet "net"
	"reflect"
	"strings"
	"sync"
	"time"

	"github.com/wyx2685/v2node/common/sysmem"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/pipe"
)

const maxBytesPoolChunkSize = 128 * 1024

// splitHTTPConnMarker lets unit tests exercise the XHTTP downlink path
// without constructing splithttp's unexported splitConn struct.
type splitHTTPConnMarker interface {
	isSplitHTTPConn()
}

func unwrapInboundConn(c stdnet.Conn) stdnet.Conn {
	for c != nil {
		if sc, ok := c.(*stat.CounterConnection); ok {
			c = sc.Connection
			continue
		}
		break
	}
	return c
}

func isSplitHTTPConn(c stdnet.Conn) bool {
	c = unwrapInboundConn(c)
	if c == nil {
		return false
	}
	if _, ok := c.(splitHTTPConnMarker); ok {
		return true
	}
	t := reflect.TypeOf(c)
	if t.Kind() == reflect.Ptr {
		elem := t.Elem()
		return elem.Name() == "splitConn" && strings.HasSuffix(elem.PkgPath(), "/transport/internet/splithttp")
	}
	return false
}

func shouldWrapXHTTPDownlink(sessionInbound *session.Inbound, destination net.Destination) bool {
	if destination.Network != net.Network_TCP || sessionInbound == nil {
		return false
	}
	// Preserve Vision raw splice (CanSpliceCopy == 1 or 2) untouched.
	if sessionInbound.CanSpliceCopy != 3 {
		return false
	}
	return isSplitHTTPConn(sessionInbound.Conn)
}

func xhttpDownlinkParamsForRAM(mem uint64, policyPerConn int32) (queueLimit int32, maxChunk int32) {
	switch {
	case mem > 0 && mem <= 384<<20:
		queueLimit = 64 * 1024
		maxChunk = 32 * 1024
	case mem > 0 && mem <= 768<<20:
		queueLimit = 256 * 1024
		maxChunk = 64 * 1024
	default:
		queueLimit = 512 * 1024
		maxChunk = 128 * 1024
	}
	if policyPerConn < 0 {
		queueLimit = -1
	} else if policyPerConn > queueLimit {
		queueLimit = policyPerConn
	}
	return queueLimit, maxChunk
}

// coalesceMultiBuffer merges multiple small TCP *buf.Buffer slices (typically 8 KiB each)
// into larger bytespool-backed *buf.Buffer chunks (32..128 KiB, multiples of 16 KiB H2/TLS frames)
// so SequentialWriter -> httpServerConn.Write emits full 16 KiB DATA/TLS frames with far fewer
// HTTP/2 handler-to-serveG channel round-trips and Flush() calls.
// Packet-tagged buffers (b.UDP != nil) and single-buffer batches bypass copying completely.
func coalesceMultiBuffer(mb buf.MultiBuffer, maxChunk int32) buf.MultiBuffer {
	if maxChunk > maxBytesPoolChunkSize {
		maxChunk = maxBytesPoolChunkSize
	}
	if len(mb) <= 1 || maxChunk <= buf.Size {
		return mb
	}
	for _, b := range mb {
		if b != nil && b.UDP != nil {
			return mb
		}
	}

	total := mb.Len()
	if total == 0 {
		return buf.ReleaseMulti(mb)
	}

	nonEmpty := 0
	for _, b := range mb {
		if !b.IsEmpty() {
			nonEmpty++
		}
	}
	if nonEmpty <= 1 {
		return mb
	}

	numOut := int((total + maxChunk - 1) / maxChunk)
	out := make(buf.MultiBuffer, 0, numOut)

	rem := total
	var dst *buf.Buffer
	for i, src := range mb {
		if src.IsEmpty() {
			src.Release()
			mb[i] = nil
			continue
		}
		data := src.Bytes()
		for len(data) > 0 {
			if dst == nil {
				allocSize := rem
				if allocSize > maxChunk {
					allocSize = maxChunk
				}
				dst = buf.NewWithSize(allocSize)
			}
			avail := maxChunk - dst.Len()
			if avail > dst.Available() {
				avail = dst.Available()
			}
			toCopy := int(avail)
			if toCopy > len(data) {
				toCopy = len(data)
			}
			_, _ = dst.Write(data[:toCopy])
			data = data[toCopy:]
			rem -= int32(toCopy)

			if dst.Len() >= maxChunk || dst.IsFull() || rem == 0 {
				out = append(out, dst)
				dst = nil
			}
		}
		src.Release()
		mb[i] = nil
	}
	if dst != nil {
		if dst.IsEmpty() {
			dst.Release()
		} else {
			out = append(out, dst)
		}
	}
	return out
}

var (
	_ buf.Writer           = (*asyncCoalesceWriter)(nil)
	_ common.Closable      = (*asyncCoalesceWriter)(nil)
	_ common.Interruptible = (*asyncCoalesceWriter)(nil)
)

type asyncCoalesceWriter struct {
	inner    buf.Writer
	pReader  *pipe.Reader
	pWriter  *pipe.Writer
	maxChunk int32
	doneCh   chan struct{}

	errMu sync.Mutex
	err   error
}

func newAsyncCoalesceWriter(inner buf.Writer, queueLimit, maxChunk int32) *asyncCoalesceWriter {
	if maxChunk <= 0 {
		maxChunk = 64 * 1024
	}
	if maxChunk > maxBytesPoolChunkSize {
		maxChunk = maxBytesPoolChunkSize
	}
	var opts []pipe.Option
	if queueLimit >= 0 {
		opts = []pipe.Option{pipe.WithSizeLimit(queueLimit)}
	} else {
		opts = []pipe.Option{pipe.WithoutSizeLimit()}
	}
	pr, pw := pipe.New(opts...)
	w := &asyncCoalesceWriter{
		inner:    inner,
		pReader:  pr,
		pWriter:  pw,
		maxChunk: maxChunk,
		doneCh:   make(chan struct{}),
	}
	go w.run()
	return w
}

func (d *DefaultDispatcher) newXHTTPDownlinkWriter(inner buf.Writer) *asyncCoalesceWriter {
	var policyPerConn int32
	if d.policy != nil {
		policyPerConn = d.policy.ForLevel(0).Buffer.PerConnection
	}
	queueLimit, maxChunk := xhttpDownlinkParamsForRAM(sysmem.TotalBytes(), policyPerConn)
	return newAsyncCoalesceWriter(inner, queueLimit, maxChunk)
}

func (w *asyncCoalesceWriter) recordErr(err error) {
	if err == nil {
		return
	}
	w.errMu.Lock()
	if w.err == nil {
		w.err = err
	}
	w.errMu.Unlock()
}

func (w *asyncCoalesceWriter) loadErr() error {
	w.errMu.Lock()
	err := w.err
	w.errMu.Unlock()
	return err
}

func (w *asyncCoalesceWriter) run() {
	defer close(w.doneCh)
	for {
		mb, err := w.pReader.ReadMultiBuffer()
		if !mb.IsEmpty() {
			coalesced := coalesceMultiBuffer(mb, w.maxChunk)
			if wErr := w.inner.WriteMultiBuffer(coalesced); wErr != nil {
				w.recordErr(wErr)
				w.pReader.Interrupt()
				_ = common.Close(w.inner)
				return
			}
		}
		if err != nil {
			if cErr := common.Close(w.inner); cErr != nil {
				w.recordErr(cErr)
			}
			return
		}
	}
}

func (w *asyncCoalesceWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	if mb.IsEmpty() {
		return nil
	}
	if err := w.loadErr(); err != nil {
		buf.ReleaseMulti(mb)
		return err
	}
	if err := w.pWriter.WriteMultiBuffer(mb); err != nil {
		if prev := w.loadErr(); prev != nil {
			return prev
		}
		return err
	}
	return nil
}

func (w *asyncCoalesceWriter) Close() error {
	_ = w.pWriter.Close()
	<-w.doneCh
	return w.loadErr()
}

func (w *asyncCoalesceWriter) Interrupt() {
	w.pReader.Interrupt()
}

var (
	_ buf.TimeoutReader    = (*coalesceTimeoutReader)(nil)
	_ common.Interruptible = (*coalesceTimeoutReader)(nil)
	_ common.Closable      = (*coalesceTimeoutReader)(nil)
)

// coalesceTimeoutReader is a zero-goroutine downlink MultiBuffer coalescer for
// Dispatch (getLink) sessions over XHTTP (Trojan/VMess/AnyTLS/Mux+XHTTP).
type coalesceTimeoutReader struct {
	raw      buf.TimeoutReader
	maxChunk int32
}

func newCoalesceTimeoutReader(raw buf.TimeoutReader, maxChunk int32) *coalesceTimeoutReader {
	if maxChunk <= 0 {
		maxChunk = 64 * 1024
	}
	if maxChunk > maxBytesPoolChunkSize {
		maxChunk = maxBytesPoolChunkSize
	}
	return &coalesceTimeoutReader{
		raw:      raw,
		maxChunk: maxChunk,
	}
}

func (d *DefaultDispatcher) newXHTTPDownlinkReader(raw buf.TimeoutReader) *coalesceTimeoutReader {
	var policyPerConn int32
	if d.policy != nil {
		policyPerConn = d.policy.ForLevel(0).Buffer.PerConnection
	}
	_, maxChunk := xhttpDownlinkParamsForRAM(sysmem.TotalBytes(), policyPerConn)
	return newCoalesceTimeoutReader(raw, maxChunk)
}

func (r *coalesceTimeoutReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	mb, err := r.raw.ReadMultiBuffer()
	if !mb.IsEmpty() {
		mb = coalesceMultiBuffer(mb, r.maxChunk)
	}
	return mb, err
}

func (r *coalesceTimeoutReader) ReadMultiBufferTimeout(d time.Duration) (buf.MultiBuffer, error) {
	mb, err := r.raw.ReadMultiBufferTimeout(d)
	if !mb.IsEmpty() {
		mb = coalesceMultiBuffer(mb, r.maxChunk)
	}
	return mb, err
}

func (r *coalesceTimeoutReader) Interrupt() {
	common.Interrupt(r.raw)
}

func (r *coalesceTimeoutReader) Close() error {
	r.Interrupt()
	return common.Close(r.raw)
}
