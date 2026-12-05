package counter

import (
	"sync"
	"sync/atomic"
)

type TrafficCounter struct {
	Counters sync.Map
}

type TrafficStorage struct {
	UID           atomic.Int64
	UpCounter     atomic.Int64
	DownCounter   atomic.Int64
	WindowTraffic atomic.Int64
	Deleted       atomic.Bool
}

func NewTrafficCounter() *TrafficCounter {
	return &TrafficCounter{}
}

func (c *TrafficCounter) GetCounter(uuid string) *TrafficStorage {
	if cts, ok := c.Counters.Load(uuid); ok {
		return cts.(*TrafficStorage)
	}
	newStorage := &TrafficStorage{}
	if cts, loaded := c.Counters.LoadOrStore(uuid, newStorage); loaded {
		return cts.(*TrafficStorage)
	}
	return newStorage
}

func (c *TrafficCounter) GetCounterWithUID(uuid string, uid int) *TrafficStorage {
	cts := c.GetCounter(uuid)
	if uid > 0 && cts.UID.Load() != int64(uid) {
		cts.UID.Store(int64(uid))
	}
	if cts.Deleted.Load() {
		cts.Deleted.Store(false)
	}
	return cts
}

func (c *TrafficCounter) GetUpCount(uuid string) int64 {
	if cts, ok := c.Counters.Load(uuid); ok {
		return cts.(*TrafficStorage).UpCounter.Load()
	}
	return 0
}

func (c *TrafficCounter) GetDownCount(uuid string) int64 {
	if cts, ok := c.Counters.Load(uuid); ok {
		return cts.(*TrafficStorage).DownCounter.Load()
	}
	return 0
}

func (c *TrafficCounter) Len() int {
	length := 0
	c.Counters.Range(func(_, _ interface{}) bool {
		length++
		return true
	})
	return length
}

func (c *TrafficCounter) Reset(uuid string) {
	if cts, ok := c.Counters.Load(uuid); ok {
		cts.(*TrafficStorage).UpCounter.Store(0)
		cts.(*TrafficStorage).DownCounter.Store(0)
		cts.(*TrafficStorage).WindowTraffic.Store(0)
	}
}

func (c *TrafficCounter) Delete(uuid string) {
	c.Counters.Delete(uuid)
}

func (c *TrafficCounter) MarkDeleted(uuid string) {
	v, ok := c.Counters.Load(uuid)
	if !ok {
		return
	}
	ts := v.(*TrafficStorage)
	if ts.UpCounter.Load() == 0 && ts.DownCounter.Load() == 0 {
		c.Counters.Delete(uuid)
		return
	}
	ts.Deleted.Store(true)
}

func (c *TrafficCounter) Rx(uuid string, n int) {
	cts := c.GetCounter(uuid)
	cts.DownCounter.Add(int64(n))
	if n > 0 {
		cts.WindowTraffic.Add(int64(n))
	}
}

func (c *TrafficCounter) Tx(uuid string, n int) {
	cts := c.GetCounter(uuid)
	cts.UpCounter.Add(int64(n))
	if n > 0 {
		cts.WindowTraffic.Add(int64(n))
	}
}
