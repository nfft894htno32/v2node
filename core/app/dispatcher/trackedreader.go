package dispatcher

import (
	"time"

	"github.com/wyx2685/v2node/common/rate"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/features/stats"
)

var (
	_ buf.TimeoutReader    = (*trackedTimeoutReader)(nil)
	_ common.Interruptible = (*trackedTimeoutReader)(nil)
)

// trackedTimeoutReader delegates ReadMultiBufferTimeout to buf.TimeoutWrapperReader
// so Sniffer deadlines (e.g. 200ms) are respected while counting uplink bytes
// and optionally pacing uplink throughput without breaking Interrupt().
type trackedTimeoutReader struct {
	raw     buf.Reader
	twr     buf.TimeoutWrapperReader
	limiter *rate.DynamicBucket
}

func newTrackedTimeoutReader(reader buf.Reader, upCounter stats.Counter, limiter *rate.DynamicBucket) *trackedTimeoutReader {
	return &trackedTimeoutReader{
		raw: reader,
		twr: buf.TimeoutWrapperReader{
			Reader:  reader,
			Counter: upCounter,
		},
		limiter: limiter,
	}
}

func (r *trackedTimeoutReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	mb, err := r.twr.ReadMultiBuffer()
	if r.limiter != nil && !mb.IsEmpty() {
		if bucket := r.limiter.Get(); bucket != nil {
			bucket.Wait(int64(mb.Len()))
		}
	}
	return mb, err
}

func (r *trackedTimeoutReader) ReadMultiBufferTimeout(d time.Duration) (buf.MultiBuffer, error) {
	mb, err := r.twr.ReadMultiBufferTimeout(d)
	if r.limiter != nil && !mb.IsEmpty() {
		if bucket := r.limiter.Get(); bucket != nil {
			bucket.Wait(int64(mb.Len()))
		}
	}
	return mb, err
}

func (r *trackedTimeoutReader) Interrupt() {
	common.Interrupt(r.raw)
}

func (r *trackedTimeoutReader) Close() error {
	return common.Close(r.raw)
}
