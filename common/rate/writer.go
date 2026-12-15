package rate

import (
	"sync/atomic"
	"time"

	"github.com/juju/ratelimit"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
)

type Writer struct {
	writer  buf.Writer
	limiter *DynamicBucket
}

type DynamicBucket struct {
	rate atomic.Int64
	v    atomic.Pointer[ratelimit.Bucket]
}

func newSmoothBucket(rateBytesPerSec int64) *ratelimit.Bucket {
	if rateBytesPerSec <= 0 {
		rateBytesPerSec = 1
	}
	// 20ms refill interval (50 Hz) avoids 1 Hz burst/stall traffic-shaping fingerprints.
	quantum := rateBytesPerSec / 50
	if quantum < 1 {
		quantum = 1
	}
	burst := rateBytesPerSec / 10
	if rateBytesPerSec >= 64*1024 && burst < 64*1024 {
		burst = 64 * 1024
	} else if burst < 4*1024 {
		burst = 4 * 1024
	}
	if burst < quantum {
		burst = quantum
	}
	return ratelimit.NewBucketWithQuantum(20*time.Millisecond, burst, quantum)
}

func NewDynamicBucket(rate int64) *DynamicBucket {
	d := &DynamicBucket{}
	d.rate.Store(rate)
	d.v.Store(newSmoothBucket(rate))
	return d
}

func (d *DynamicBucket) Get() *ratelimit.Bucket {
	return d.v.Load()
}

func (d *DynamicBucket) Rate() int64 {
	return d.rate.Load()
}

func (d *DynamicBucket) Update(rate int64) {
	if rate <= 0 {
		d.Clear()
		return
	}
	if d.rate.Load() == rate {
		return
	}
	d.v.Store(newSmoothBucket(rate))
	d.rate.Store(rate)
}

func (d *DynamicBucket) Clear() {
	d.v.Store(nil)
	d.rate.Store(0)
}

// UserSpeedLimiter holds independent uplink and downlink rate buckets for a user.
type UserSpeedLimiter struct {
	rate atomic.Int64
	Up   *DynamicBucket
	Down *DynamicBucket
}

func NewUserSpeedLimiter(rate int64) *UserSpeedLimiter {
	u := &UserSpeedLimiter{
		Up:   NewDynamicBucket(rate),
		Down: NewDynamicBucket(rate),
	}
	u.rate.Store(rate)
	return u
}

func (u *UserSpeedLimiter) Rate() int64 {
	return u.rate.Load()
}

func (u *UserSpeedLimiter) Update(rate int64) {
	if rate <= 0 {
		u.Clear()
		return
	}
	if u.rate.Load() == rate {
		return
	}
	u.Up.Update(rate)
	u.Down.Update(rate)
	u.rate.Store(rate)
}

func (u *UserSpeedLimiter) Clear() {
	u.Up.Clear()
	u.Down.Clear()
	u.rate.Store(0)
}

func NewRateLimitWriter(writer buf.Writer, limiter *DynamicBucket) buf.Writer {
	return &Writer{
		writer:  writer,
		limiter: limiter,
	}
}

func (w *Writer) Close() error {
	return common.Close(w.writer)
}

func (w *Writer) Interrupt() {
	common.Interrupt(w.writer)
}

func (w *Writer) WriteMultiBuffer(mb buf.MultiBuffer) error {
	if w.limiter != nil && !mb.IsEmpty() {
		if bucket := w.limiter.Get(); bucket != nil {
			bucket.Wait(int64(mb.Len()))
		}
	}
	return w.writer.WriteMultiBuffer(mb)
}
