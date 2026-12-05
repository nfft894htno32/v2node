package limiter

import (
	"fmt"
	"sync"
	"testing"
	"time"

	panel "github.com/wyx2685/v2node/api/v2board"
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
