package reality

import (
	"math"
	"sync"
	"time"
)

const (
	replayCacheShardCount    = 16
	defaultReplayWindow      = 60 * time.Second
	replayClockSlewMargin    = 2 * time.Second
	defaultReplayMaxPerShard = 8192 // 16 * 8192 = 131072 entries per generation
)

type replayShard struct {
	mu        sync.Mutex
	curr      map[[32]byte]struct{}
	prev      map[[32]byte]struct{}
	rotatedAt time.Time
}

// ReplayCache is a 16-shard, dual-generation exact anti-replay cache keyed by
// the 32-byte AEAD-authenticated ClientHello SessionId.
//
// It spawns zero background goroutines: each shard lazily rotates its active
// generation on access using monotonic elapsed time. When a shard reaches its
// per-generation hard capacity limit and cannot rotate yet, CheckAndRecord
// fails closed (returns false) so the server never OOMs and never accepts a
// potential replay.
type ReplayCache struct {
	window      time.Duration
	doubleWin   time.Duration
	maxPerShard int
	nowFn       func() time.Time
	shards      [replayCacheShardCount]replayShard
}

// NewReplayCache creates a new ReplayCache with the given generation rotation
// window and per-shard hard capacity limit. Non-positive values fall back to
// safe defaults (60s window, 8192 entries per shard / 131072 total).
func NewReplayCache(window time.Duration, maxEntriesPerShard int) *ReplayCache {
	return newReplayCacheWithClock(window, maxEntriesPerShard, time.Now)
}

func newReplayCacheWithClock(window time.Duration, maxEntriesPerShard int, nowFn func() time.Time) *ReplayCache {
	if window <= 0 {
		window = defaultReplayWindow
	}
	if maxEntriesPerShard <= 0 {
		maxEntriesPerShard = defaultReplayMaxPerShard
	}
	if nowFn == nil {
		nowFn = time.Now
	}
	doubleWin := time.Duration(math.MaxInt64)
	if window <= math.MaxInt64/2 {
		doubleWin = window * 2
	}
	return &ReplayCache{
		window:      window,
		doubleWin:   doubleWin,
		maxPerShard: maxEntriesPerShard,
		nowFn:       nowFn,
	}
}

// Window returns the configured generation rotation window.
func (r *ReplayCache) Window() time.Duration {
	if r == nil {
		return 0
	}
	return r.window
}

// MaxEntriesPerShard returns the configured per-shard hard capacity limit.
func (r *ReplayCache) MaxEntriesPerShard() int {
	if r == nil {
		return 0
	}
	return r.maxPerShard
}

// CheckAndRecord checks whether key has already been seen in the current or
// previous generation, and records it if unseen and within capacity.
//
// Returns true if key is fresh and was recorded; returns false if key is a
// replay or if the target shard is at hard capacity (Fail-Closed).
func (r *ReplayCache) CheckAndRecord(key [32]byte) bool {
	if r == nil {
		return false
	}

	s := &r.shards[key[0]&(replayCacheShardCount-1)]

	s.mu.Lock()
	defer s.mu.Unlock()

	now := r.nowFn()

	// Lazy dual-generation rotation based on monotonic elapsed time.
	if s.rotatedAt.IsZero() {
		s.rotatedAt = now
	} else {
		elapsed := now.Sub(s.rotatedAt)
		if elapsed >= r.doubleWin {
			s.prev = nil
			s.curr = nil
			s.rotatedAt = now
		} else if elapsed >= r.window {
			if len(s.curr) > 0 {
				s.prev = s.curr
			} else {
				s.prev = nil
			}
			s.curr = nil
			s.rotatedAt = now
		}
	}

	// Exact replay check across both active generations.
	if _, exists := s.curr[key]; exists {
		return false
	}
	if _, exists := s.prev[key]; exists {
		return false
	}

	// Hard capacity enforcement: if rotation above did not free space, fail closed.
	if len(s.curr) >= r.maxPerShard {
		return false
	}

	if s.curr == nil {
		s.curr = make(map[[32]byte]struct{})
	}
	s.curr[key] = struct{}{}
	return true
}

func (c *Config) getReplayCache() *ReplayCache {
	if c.ReplayCache != nil {
		return c.ReplayCache
	}
	if rc := c.defaultReplayCache.Load(); rc != nil {
		return rc
	}
	window := c.MaxTimeDiff
	if window <= 0 {
		window = defaultReplayWindow
	}
	if window <= (math.MaxInt64-replayClockSlewMargin)/2 {
		// Timestamp validation checks |now - ClientTime| <= maxTimeDiff
		// (defaulting to defaultReplayWindow when MaxTimeDiff <= 0), which
		// spans 2*maxTimeDiff under positive client clock skew. Using
		// 2*maxTimeDiff + 2s clock-slew safety margin as the per-generation
		// rotation window guarantees every accepted key stays in (curr U prev)
		// for at least 2*maxTimeDiff + 2s.
		window = window*2 + replayClockSlewMargin
	} else {
		window = time.Duration(math.MaxInt64)
	}
	rc := NewReplayCache(window, defaultReplayMaxPerShard)
	if c.defaultReplayCache.CompareAndSwap(nil, rc) {
		return rc
	}
	return c.defaultReplayCache.Load()
}
