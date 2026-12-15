package limiter

import (
	"fmt"
	"sync"
	"testing"
	"time"

	panel "github.com/wyx2685/v2node/api/v2board"
	"github.com/wyx2685/v2node/common/rate"
	"github.com/xtls/xray-core/common/buf"
)

func TestDynamicSpeedLimitExpiryDoesNotDeleteUser(t *testing.T) {
	Init()
	tag := "node-test-1"
	uuid := "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
	l := AddLimiter("vless", tag, []panel.UserInfo{
		{Id: 42, Uuid: uuid, SpeedLimit: 0, DeviceLimit: 2},
	}, nil)

	if err := l.UpdateDynamicSpeedLimit(tag, uuid, 20, time.Now().Add(-2*time.Second)); err != nil {
		t.Fatalf("UpdateDynamicSpeedLimit failed: %v", err)
	}

	uid, sl, reject := l.CheckLimit(tag+"|"+uuid, "1.1.1.1", true)
	if reject || uid != 42 || sl != nil {
		t.Fatalf("expired dynamic limit should fall back to base rule (unlimited), got uid=%d sl=%v reject=%v", uid, sl, reject)
	}

	// Second check must still authorize the user (never deleted!)
	uid2, _, reject2 := l.CheckLimit(tag+"|"+uuid, "1.1.1.1", true)
	if reject2 || uid2 != 42 {
		t.Fatalf("user unexpectedly deleted after dynamic limit expiry")
	}
}

func TestDeviceLimitBurstAndRolloverAndCGNAT(t *testing.T) {
	Init()
	tag := "node-test-2"
	u1 := "11111111-1111-1111-1111-111111111111"
	u2 := "22222222-2222-2222-2222-222222222222"
	l := AddLimiter("vless", tag, []panel.UserInfo{
		{Id: 10, Uuid: u1, DeviceLimit: 1},
		{Id: 20, Uuid: u2, DeviceLimit: 1},
	}, map[int]int{})

	// u1 connects from IP1 -> allowed
	if _, _, reject := l.CheckLimit(tag+"|"+u1, "203.0.113.10", true); reject {
		t.Fatalf("first IP should be allowed")
	}
	// u1 connects again from IP1 -> allowed
	if _, _, reject := l.CheckLimit(tag+"|"+u1, "::ffff:203.0.113.10", true); reject {
		t.Fatalf("same IPv4-mapped IP should be allowed")
	}
	// u1 tries second IP in the same window -> MUST be blocked immediately
	if _, _, reject := l.CheckLimit(tag+"|"+u1, "203.0.113.11", true); !reject {
		t.Fatalf("second distinct IP exceeding DeviceLimit=1 must be rejected immediately")
	}
	// CGNAT: u2 connects from exact same IP as u1 -> MUST be isolated and allowed
	if _, _, reject := l.CheckLimit(tag+"|"+u2, "203.0.113.10", true); reject {
		t.Fatalf("different UID behind CGNAT IP must not collide")
	}

	// Simulate report rollover even before panel aliveList updates
	online, err := l.GetOnlineDevice()
	if err != nil || len(*online) != 2 {
		t.Fatalf("expected 2 online records, got %+v err=%v", online, err)
	}
	// u1 reconnects from same IP1 after rollover -> must still be allowed (even if panel says alive=1)
	l.SetAliveList(map[int]int{10: 1, 20: 1})
	if _, _, reject := l.CheckLimit(tag+"|"+u1, "203.0.113.10", true); reject {
		t.Fatalf("returning IP1 after rollover should stay allowed")
	}
	// u1 connects from new IP3 -> blocked because aliveIP=1 >= DeviceLimit=1
	if _, _, reject := l.CheckLimit(tag+"|"+u1, "203.0.113.99", true); !reject {
		t.Fatalf("new IP3 must be rejected when DeviceLimit=1 is occupied")
	}
}

func TestLimiterConcurrencyRace(t *testing.T) {
	Init()
	tag := "node-race"
	users := make([]panel.UserInfo, 20)
	for i := range users {
		users[i] = panel.UserInfo{
			Id:          100 + i,
			Uuid:        fmt.Sprintf("uuid-%d", i),
			SpeedLimit:  (i % 4) * 10,
			DeviceLimit: 2,
		}
	}
	l := AddLimiter("trojan", tag, users, map[int]int{100: 1})

	var wg sync.WaitGroup
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for step := 0; step < 50; step++ {
				u := users[(id+step)%len(users)]
				ip := fmt.Sprintf("10.0.%d.%d", id%3, step%3)
				l.CheckLimit(tag+"|"+u.Uuid, ip, true)
			}
		}(g)
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for step := 0; step < 30; step++ {
			l.SetAliveList(map[int]int{100: step % 3, 101: 1})
			_, _ = l.GetOnlineDevice()
			_ = l.UpdateDynamicSpeedLimit(tag, users[1].Uuid, 50, time.Now().Add(time.Minute))
			l.UpdateUser(tag, nil, nil, []panel.UserInfo{{Id: 102, Uuid: users[2].Uuid, SpeedLimit: 15, DeviceLimit: 3}})
		}
	}()
	wg.Wait()
}

func TestDeviceLimitEnforcedOnUDPAndUIDDistinction(t *testing.T) {
	Init()
	tag := "node-udp-1"
	u1 := "aaaaaaaa-1111-2222-3333-444444444444"
	l := AddLimiter("hysteria2", tag, []panel.UserInfo{
		{Id: 77, Uuid: u1, DeviceLimit: 1},
	}, nil)

	// UDP / QUIC / non-TCP traffic must still track IPs against DeviceLimit.
	if uid, _, reject := l.CheckLimit(tag+"|"+u1, "198.51.100.1", false); reject || uid != 77 {
		t.Fatalf("first UDP IP should pass with uid=77, got uid=%d reject=%v", uid, reject)
	}
	if uid, sl, reject := l.CheckLimit(tag+"|"+u1, "198.51.100.2", false); !reject || uid != 77 || sl != nil {
		t.Fatalf("second distinct UDP IP must be rejected with uid=77, got uid=%d sl=%v reject=%v", uid, sl, reject)
	}
	// Unknown user must be rejected with uid=0 so dispatcher closes inbound connection immediately.
	if uid, sl, reject := l.CheckLimit(tag+"|unknown-user", "198.51.100.1", false); !reject || uid != 0 || sl != nil {
		t.Fatalf("unknown user must return (0, nil, true), got (%d, %v, %v)", uid, sl, reject)
	}
}

func TestLongLivedConnOnlineTrackingDeviceLimitAndGC(t *testing.T) {
	Init()
	tag := "node-long-lived"
	u1 := "11111111-2222-3333-4444-555555555555"
	l := AddLimiter("vless", tag, []panel.UserInfo{
		{Id: 10, Uuid: u1, DeviceLimit: 1},
	}, nil)

	// Guard checks on invalid uid / empty IP must be safe no-ops.
	l.AcquireConn(0, "203.0.113.1")
	l.AcquireConn(-5, "203.0.113.1")
	l.AcquireConn(10, "")
	l.AcquireConn(10, "::ffff:")
	l.ReleaseConn(0, "203.0.113.1")
	l.ReleaseConn(10, "")
	l.ReleaseConn(10, "::ffff:")
	l.ReleaseConn(10, "203.0.113.1")

	// Open a single long-lived stream from IP1 (using IPv4-mapped form on AcquireConn to verify normalization).
	uid, _, reject := l.CheckLimit(tag+"|"+u1, "203.0.113.10", true)
	if reject || uid != 10 {
		t.Fatalf("initial CheckLimit failed: uid=%d reject=%v", uid, reject)
	}
	l.AcquireConn(uid, "::ffff:203.0.113.10")

	// Across 4 consecutive report cycles with NO new sub-streams, IP1 must stay online (deduplicated to 1 record).
	for cycle := 1; cycle <= 4; cycle++ {
		online, err := l.GetOnlineDevice()
		if err != nil {
			t.Fatalf("cycle %d GetOnlineDevice error: %v", cycle, err)
		}
		if len(*online) != 1 || (*online)[0].UID != 10 || (*online)[0].IP != "203.0.113.10" {
			t.Fatalf("cycle %d expected [{UID:10 IP:203.0.113.10}], got %+v", cycle, *online)
		}
	}

	// While IP1 is still active on Cycle 5 (even with panel aliveList == 0):
	// 1) A distinct IP2 must be rejected by DeviceLimit=1.
	if _, _, rej := l.CheckLimit(tag+"|"+u1, "203.0.113.99", true); !rej {
		t.Fatalf("second IP must be rejected while long-lived connection on IP1 remains open")
	}
	// 2) Additional sub-streams from the same IP1 must stay allowed (even if panel aliveList reports > DeviceLimit).
	l.SetAliveList(map[int]int{10: 3})
	if _, _, rej := l.CheckLimit(tag+"|"+u1, "::ffff:203.0.113.10", true); rej {
		t.Fatalf("sub-stream from already-active IP1 must never be falsely rejected")
	}
	l.SetAliveList(map[int]int{})
	l.AcquireConn(uid, "203.0.113.10")
	l.ReleaseConn(uid, "203.0.113.10")

	// Close the last remaining stream on IP1 (and test extra ReleaseConn guard).
	l.ReleaseConn(uid, "::ffff:203.0.113.10")
	l.ReleaseConn(uid, "203.0.113.10")

	// Since curr is nil in this cycle and active is now empty, next GetOnlineDevice reports 0 and GCs l.online[10].
	onlineAfterClose, err := l.GetOnlineDevice()
	if err != nil || len(*onlineAfterClose) != 0 {
		t.Fatalf("expected 0 online devices after long-lived conn closed, got %+v err=%v", onlineAfterClose, err)
	}
	l.onlineMu.RLock()
	remOnline := len(l.online)
	l.onlineMu.RUnlock()
	if remOnline != 0 {
		t.Fatalf("expected l.online map to be garbage-collected to 0 entries, got %d", remOnline)
	}

	// Also verify short-lived open+close within the same cycle reports once, then GCs on the next idle cycle.
	if _, _, rej := l.CheckLimit(tag+"|"+u1, "203.0.113.99", true); rej {
		t.Fatalf("new IP2 should be allowed after IP1 disconnected and rolled over")
	}
	l.AcquireConn(uid, "203.0.113.99")
	l.ReleaseConn(uid, "203.0.113.99")

	c1, _ := l.GetOnlineDevice()
	if len(*c1) != 1 || (*c1)[0].IP != "203.0.113.99" {
		t.Fatalf("expected short-lived IP2 reported once at end of active cycle, got %+v", *c1)
	}
	c2, _ := l.GetOnlineDevice()
	if len(*c2) != 0 {
		t.Fatalf("expected 0 online devices on subsequent idle cycle, got %+v", *c2)
	}
	l.onlineMu.RLock()
	remOnline2 := len(l.online)
	l.onlineMu.RUnlock()
	if remOnline2 != 0 {
		t.Fatalf("expected l.online GC after short-lived rollover cycle, got %d", remOnline2)
	}
}

func TestLiveSpeedLimitClearOnModifyDeleteAddNodeLimitAndDynExpiry(t *testing.T) {
	Init()
	tag := "node-speed-clear"
	u1 := "aaaaaaaa-0000-0000-0000-000000000001"
	l := AddLimiter("vless", tag, []panel.UserInfo{
		{Id: 1, Uuid: u1, SpeedLimit: 1, DeviceLimit: 0}, // 1 Mbps = 125 KB/s
	}, nil)

	_, sl, reject := l.CheckLimit(tag+"|"+u1, "10.0.0.1", true)
	if reject || sl == nil {
		t.Fatalf("expected initial throttled UserSpeedLimiter, got sl=%v reject=%v", sl, reject)
	}
	if sl.Up.Get() == nil || sl.Down.Get() == nil || sl.Rate() != 125000 {
		t.Fatalf("unexpected initial bucket state: rate=%d up=%v down=%v", sl.Rate(), sl.Up.Get(), sl.Down.Get())
	}

	// Modify user 1 Mbps -> 0 (unlimited): existing *DynamicBucket held by open connections must immediately Clear().
	l.UpdateUser(tag, nil, nil, []panel.UserInfo{
		{Id: 1, Uuid: u1, SpeedLimit: 0, DeviceLimit: 0},
	})
	if sl.Rate() != 0 || sl.Up.Get() != nil || sl.Down.Get() != nil {
		t.Fatalf("expected Clear() on 1 Mbps -> 0 modification, got rate=%d up=%v down=%v", sl.Rate(), sl.Up.Get(), sl.Down.Get())
	}

	// Writing 1 MiB through an already-constructed RateLimitWriter holding sl.Down must NOT stall (~8s at 1 Mbps).
	rw := rate.NewRateLimitWriter(buf.Discard, sl.Down)
	start := time.Now()
	for i := 0; i < 16; i++ {
		b := buf.NewWithSize(64 * 1024)
		b.Extend(64 * 1024)
		if err := rw.WriteMultiBuffer(buf.MultiBuffer{b}); err != nil {
			t.Fatalf("WriteMultiBuffer failed: %v", err)
		}
	}
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("expected unthrottled write after Clear(), took %v", elapsed)
	}

	// Node-level speed limit 50 Mbps -> 0 must also Clear() live speed limiters for unlimited users.
	l.SetNodeSpeedLimit(50)
	_, slNode, _ := l.CheckLimit(tag+"|"+u1, "10.0.0.1", true)
	if slNode == nil || slNode.Down.Get() == nil {
		t.Fatalf("expected node-level speed limiter active")
	}
	l.SetNodeSpeedLimit(0)
	if slNode.Rate() != 0 || slNode.Up.Get() != nil || slNode.Down.Get() != nil {
		t.Fatalf("expected SetNodeSpeedLimit(0) to Clear() live speed limiter")
	}

	// Dynamic speed limit expiry back to 0 base limit must Clear() previously issued limiter.
	if err := l.UpdateDynamicSpeedLimit(tag, u1, 10, time.Now().Add(time.Minute)); err != nil {
		t.Fatalf("UpdateDynamicSpeedLimit failed: %v", err)
	}
	_, slDyn, _ := l.CheckLimit(tag+"|"+u1, "10.0.0.1", true)
	if slDyn == nil || slDyn.Down.Get() == nil {
		t.Fatalf("expected dynamic speed limiter active")
	}
	if err := l.UpdateDynamicSpeedLimit(tag, u1, 10, time.Now().Add(-2*time.Second)); err != nil {
		t.Fatalf("UpdateDynamicSpeedLimit expire failed: %v", err)
	}
	_, slAfterExp, rej := l.CheckLimit(tag+"|"+u1, "10.0.0.1", true)
	if rej || slAfterExp != nil {
		t.Fatalf("expected nil limiter after dynamic expiry, got sl=%v rej=%v", slAfterExp, rej)
	}
	if slDyn.Rate() != 0 || slDyn.Up.Get() != nil || slDyn.Down.Get() != nil {
		t.Fatalf("expected expired dynamic limiter to Clear() existing bucket")
	}

	// Delete user must Clear() live speed limiter; re-add reset must also Clear().
	l.UpdateUser(tag, nil, nil, []panel.UserInfo{{Id: 1, Uuid: u1, SpeedLimit: 25}})
	_, slDel, _ := l.CheckLimit(tag+"|"+u1, "10.0.0.1", true)
	if slDel == nil || slDel.Up.Get() == nil {
		t.Fatalf("expected limiter before delete")
	}
	l.UpdateUser(tag, nil, []panel.UserInfo{{Id: 1, Uuid: u1}}, nil)
	if slDel.Rate() != 0 || slDel.Up.Get() != nil || slDel.Down.Get() != nil {
		t.Fatalf("expected deleted user's speed limiter to be cleared")
	}

	l.UpdateUser(tag, []panel.UserInfo{{Id: 1, Uuid: u1, SpeedLimit: 30}}, nil, nil)
	_, slAdd, _ := l.CheckLimit(tag+"|"+u1, "10.0.0.1", true)
	if slAdd == nil || slAdd.Down.Get() == nil {
		t.Fatalf("expected limiter after re-add")
	}
	l.UpdateUser(tag, []panel.UserInfo{{Id: 1, Uuid: u1, SpeedLimit: 0}}, nil, nil)
	if slAdd.Rate() != 0 || slAdd.Up.Get() != nil || slAdd.Down.Get() != nil {
		t.Fatalf("expected added reset to Clear() stale speed limiter")
	}
}

func TestAcquireReleaseAcrossGetOnlineDeviceCyclesRace(t *testing.T) {
	Init()
	tag := "node-acquire-release-race"
	users := make([]panel.UserInfo, 12)
	for i := range users {
		users[i] = panel.UserInfo{
			Id:          200 + i,
			Uuid:        fmt.Sprintf("race-uuid-%d", i),
			SpeedLimit:  (i % 3) * 20,
			DeviceLimit: 2,
		}
	}
	l := AddLimiter("vless", tag, users, nil)

	stopPoller := make(chan struct{})
	var pollerWG sync.WaitGroup
	pollerWG.Add(1)
	go func() {
		defer pollerWG.Done()
		step := 0
		for {
			select {
			case <-stopPoller:
				return
			default:
				_, _ = l.GetOnlineDevice()
				// Toggle user 0 speed limit between 50 Mbps and 0 unlimited concurrently.
				speed := 0
				if step%2 == 0 {
					speed = 50
				}
				l.UpdateUser(tag, nil, nil, []panel.UserInfo{
					{Id: users[0].Id, Uuid: users[0].Uuid, SpeedLimit: speed, DeviceLimit: 2},
				})
				step++
				time.Sleep(time.Millisecond)
			}
		}
	}()

	var workersWG sync.WaitGroup
	for g := 0; g < 24; g++ {
		workersWG.Add(1)
		go func(id int) {
			defer workersWG.Done()
			for iter := 0; iter < 80; iter++ {
				u := users[(id+iter)%len(users)]
				ip := fmt.Sprintf("198.51.100.%d", (id%3)+1)
				if iter%2 == 0 {
					ip = "::ffff:" + ip
				}
				uid, sl, reject := l.CheckLimit(tag+"|"+u.Uuid, ip, iter%3 != 0)
				if !reject {
					l.AcquireConn(uid, ip)
					if sl != nil {
						_ = sl.Up.Get()
						_ = sl.Down.Get()
					}
					if iter%5 == 0 {
						time.Sleep(time.Millisecond)
					}
					l.ReleaseConn(uid, ip)
				}
			}
		}(g)
	}

	workersWG.Wait()
	close(stopPoller)
	pollerWG.Wait()

	// Drain rollover cycle + idle GC cycle: all connections were released, so online map must drain to 0.
	_, _ = l.GetOnlineDevice()
	finalOnline, err := l.GetOnlineDevice()
	if err != nil {
		t.Fatalf("final GetOnlineDevice failed: %v", err)
	}
	if len(*finalOnline) != 0 {
		t.Fatalf("expected 0 online users after all workers released, got %+v", *finalOnline)
	}
	l.onlineMu.RLock()
	leakedStates := len(l.online)
	l.onlineMu.RUnlock()
	if leakedStates != 0 {
		t.Fatalf("expected 0 userOnlineState entries after idle GC, got %d", leakedStates)
	}
}
