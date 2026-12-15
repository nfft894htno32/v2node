package limiter

import (
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	panel "github.com/wyx2685/v2node/api/v2board"
	"github.com/wyx2685/v2node/common/rate"
)

var limitLock sync.RWMutex
var limiter = map[string]*Limiter{}

func Init() {
	limitLock.Lock()
	limiter = map[string]*Limiter{}
	limitLock.Unlock()
}

type userRule struct {
	uid         int32
	speedLimit  int32
	deviceLimit int32
}

type dynLimit struct {
	speedLimit int32
	expireUnix int64
}

type userOnlineState struct {
	mu       sync.RWMutex
	curr     map[string]struct{}
	prev     map[string]struct{}
	active   map[string]int
	newLocal int
	dead     bool
}

type Limiter struct {
	Nodetype     string // Initial node protocol
	SpeedLimit   int    // Node speed limit in Mbps
	rulesMu      sync.RWMutex
	rules        map[string]userRule // Key: UUID
	dynRules     map[string]dynLimit // Key: UUID (allocated lazily when used)
	speedLimiter sync.Map            // Key: UUID, value: *rate.UserSpeedLimiter
	aliveList    atomic.Pointer[map[int]int]
	onlineMu     sync.RWMutex
	online       map[int]*userOnlineState // Key: UID
	noSourceUDP  atomic.Bool
	nodeLimit    atomic.Int64
}

func extractUUIDKey(taguuid string) string {
	if idx := strings.IndexByte(taguuid, '|'); idx >= 0 {
		return taguuid[idx+1:]
	}
	return taguuid
}

func AddLimiter(nodetype string, tag string, users []panel.UserInfo, aliveList map[int]int) *Limiter {
	rules := make(map[string]userRule, len(users))
	for i := range users {
		rules[users[i].Uuid] = userRule{
			uid:         int32(users[i].Id),
			speedLimit:  int32(users[i].SpeedLimit),
			deviceLimit: int32(users[i].DeviceLimit),
		}
	}
	l := &Limiter{
		Nodetype: nodetype,
		rules:    rules,
		online:   make(map[int]*userOnlineState),
	}
	l.noSourceUDP.Store(nodetype == "hysteria2" || nodetype == "tuic")
	l.SetAliveList(aliveList)
	limitLock.Lock()
	limiter[tag] = l
	limitLock.Unlock()
	return l
}

func GetLimiter(tag string) (*Limiter, error) {
	limitLock.RLock()
	info, ok := limiter[tag]
	limitLock.RUnlock()
	if !ok {
		return nil, errors.New("not found")
	}
	return info, nil
}

func DeleteLimiter(tag string) {
	limitLock.Lock()
	delete(limiter, tag)
	limitLock.Unlock()
}

func (l *Limiter) SetNodeType(nodetype string) {
	l.noSourceUDP.Store(nodetype == "hysteria2" || nodetype == "tuic")
}

func (l *Limiter) SetNodeSpeedLimit(mbps int) {
	l.nodeLimit.Store(int64(mbps))
	nowUnix := time.Now().Unix()
	l.rulesMu.Lock()
	l.SpeedLimit = mbps
	l.speedLimiter.Range(func(k, v interface{}) bool {
		uuid := k.(string)
		rule, ok := l.rules[uuid]
		if !ok {
			if loaded, ok := l.speedLimiter.LoadAndDelete(uuid); ok {
				loaded.(*rate.UserSpeedLimiter).Clear()
			}
			return true
		}
		effSpeed := int(rule.speedLimit)
		if l.dynRules != nil {
			if dyn, dok := l.dynRules[uuid]; dok {
				if dyn.expireUnix == 0 || nowUnix < dyn.expireUnix {
					effSpeed = determineSpeedLimit(effSpeed, int(dyn.speedLimit))
				} else {
					delete(l.dynRules, uuid)
				}
			}
		}
		limitBytes := int64(determineSpeedLimit(mbps, effSpeed)) * 1000000 / 8
		if limitBytes > 0 {
			v.(*rate.UserSpeedLimiter).Update(limitBytes)
		} else if loaded, ok := l.speedLimiter.LoadAndDelete(uuid); ok {
			loaded.(*rate.UserSpeedLimiter).Clear()
		}
		return true
	})
	l.rulesMu.Unlock()
}

func (l *Limiter) clearAndDeleteSpeedLimiter(uuid string) {
	if v, loaded := l.speedLimiter.LoadAndDelete(uuid); loaded {
		v.(*rate.UserSpeedLimiter).Clear()
	}
}

func (l *Limiter) SetAliveList(m map[int]int) {
	if m == nil {
		return
	}
	copied := make(map[int]int, len(m))
	for k, v := range m {
		copied[k] = v
	}
	l.aliveList.Store(&copied)
}

func (l *Limiter) getAliveIP(uid int) int {
	p := l.aliveList.Load()
	if p == nil {
		return 0
	}
	return (*p)[uid]
}

func (l *Limiter) UpdateUser(tag string, added []panel.UserInfo, deleted []panel.UserInfo, modified []panel.UserInfo) {
	addedUIDs := make(map[int]struct{}, len(added))
	for i := range added {
		addedUIDs[added[i].Id] = struct{}{}
	}
	for i := range modified {
		addedUIDs[modified[i].Id] = struct{}{}
	}

	var deletedUIDs []int
	l.rulesMu.Lock()
	for i := range deleted {
		uuid := deleted[i].Uuid
		delete(l.rules, uuid)
		if l.dynRules != nil {
			delete(l.dynRules, uuid)
		}
		l.clearAndDeleteSpeedLimiter(uuid)
		if _, kept := addedUIDs[deleted[i].Id]; !kept {
			deletedUIDs = append(deletedUIDs, deleted[i].Id)
		}
	}
	nodeLimit := int(l.nodeLimit.Load())
	if nodeLimit == 0 {
		nodeLimit = l.SpeedLimit
	}
	for i := range modified {
		uuid := modified[i].Uuid
		r := l.rules[uuid]
		r.uid = int32(modified[i].Id)
		r.speedLimit = int32(modified[i].SpeedLimit)
		r.deviceLimit = int32(modified[i].DeviceLimit)
		l.rules[uuid] = r

		effSpeed := modified[i].SpeedLimit
		if l.dynRules != nil {
			if dyn, ok := l.dynRules[uuid]; ok {
				if dyn.expireUnix == 0 || time.Now().Unix() < dyn.expireUnix {
					effSpeed = determineSpeedLimit(effSpeed, int(dyn.speedLimit))
				} else {
					delete(l.dynRules, uuid)
				}
			}
		}
		limitBytes := int64(determineSpeedLimit(nodeLimit, effSpeed)) * 1000000 / 8
		if limitBytes > 0 {
			if v, ok := l.speedLimiter.Load(uuid); ok {
				v.(*rate.UserSpeedLimiter).Update(limitBytes)
			} else {
				sl := rate.NewUserSpeedLimiter(limitBytes)
				actual, _ := l.speedLimiter.LoadOrStore(uuid, sl)
				actual.(*rate.UserSpeedLimiter).Update(limitBytes)
			}
		} else {
			l.clearAndDeleteSpeedLimiter(uuid)
		}
	}
	for i := range added {
		uuid := added[i].Uuid
		l.rules[uuid] = userRule{
			uid:         int32(added[i].Id),
			speedLimit:  int32(added[i].SpeedLimit),
			deviceLimit: int32(added[i].DeviceLimit),
		}
		if l.dynRules != nil {
			delete(l.dynRules, uuid)
		}
		l.clearAndDeleteSpeedLimiter(uuid)
	}
	l.rulesMu.Unlock()

	if len(deletedUIDs) > 0 {
		l.onlineMu.Lock()
		for _, uid := range deletedUIDs {
			if st := l.online[uid]; st != nil {
				st.mu.Lock()
				st.dead = true
				st.mu.Unlock()
				delete(l.online, uid)
			}
		}
		l.onlineMu.Unlock()
	}
}

func (l *Limiter) UpdateDynamicSpeedLimit(tag, uuid string, limit int, expire time.Time) error {
	key := extractUUIDKey(uuid)
	l.rulesMu.Lock()
	defer l.rulesMu.Unlock()
	if _, ok := l.rules[key]; !ok {
		return errors.New("not found")
	}
	if l.dynRules == nil {
		l.dynRules = make(map[string]dynLimit)
	}
	l.dynRules[key] = dynLimit{
		speedLimit: int32(limit),
		expireUnix: expire.Unix(),
	}
	return nil
}

func (l *Limiter) getOrCreateOnlineState(uid int) *userOnlineState {
	l.onlineMu.RLock()
	st := l.online[uid]
	l.onlineMu.RUnlock()
	if st != nil {
		return st
	}
	l.onlineMu.Lock()
	st = l.online[uid]
	if st == nil {
		st = &userOnlineState{
			curr: make(map[string]struct{}, 2),
		}
		l.online[uid] = st
	}
	l.onlineMu.Unlock()
	return st
}

func (l *Limiter) AcquireConn(uid int, ip string) {
	if l == nil || uid <= 0 {
		return
	}
	ip = strings.TrimPrefix(ip, "::ffff:")
	if ip == "" {
		return
	}
	for {
		st := l.getOrCreateOnlineState(uid)
		st.mu.Lock()
		if st.dead {
			st.mu.Unlock()
			continue
		}
		if st.active == nil {
			st.active = make(map[string]int, 2)
		}
		st.active[ip]++
		st.mu.Unlock()
		return
	}
}

func (l *Limiter) ReleaseConn(uid int, ip string) {
	if l == nil || uid <= 0 {
		return
	}
	ip = strings.TrimPrefix(ip, "::ffff:")
	if ip == "" {
		return
	}
	l.onlineMu.RLock()
	st := l.online[uid]
	l.onlineMu.RUnlock()
	if st == nil {
		return
	}
	st.mu.Lock()
	if st.active != nil {
		if cnt := st.active[ip] - 1; cnt > 0 {
			st.active[ip] = cnt
		} else {
			delete(st.active, ip)
		}
	}
	st.mu.Unlock()
}

func (l *Limiter) checkAndTrackIP(uid int, ip string, deviceLimit int) bool {
	for {
		st := l.getOrCreateOnlineState(uid)
		st.mu.RLock()
		dead := st.dead
		_, inCurr := st.curr[ip]
		inActive := st.active[ip] > 0
		st.mu.RUnlock()
		if dead {
			continue
		}
		if inCurr || inActive {
			return false
		}

		st.mu.Lock()
		if st.dead {
			st.mu.Unlock()
			continue
		}
		if _, ok := st.curr[ip]; ok || st.active[ip] > 0 {
			st.mu.Unlock()
			return false
		}
		if st.curr == nil {
			st.curr = make(map[string]struct{}, 2)
		}

		aliveIP := l.getAliveIP(uid)
		baseCount := aliveIP
		if len(st.prev) > baseCount {
			baseCount = len(st.prev)
		}
		extraActive := 0
		activeNow := len(st.curr)
		for aip, cnt := range st.active {
			if cnt <= 0 {
				continue
			}
			if _, inC := st.curr[aip]; !inC {
				activeNow++
				if _, inP := st.prev[aip]; !inP {
					extraActive++
				}
			}
		}
		_, wasPrev := st.prev[ip]
		if deviceLimit > 0 {
			if wasPrev {
				if aliveIP > deviceLimit || activeNow >= deviceLimit {
					st.mu.Unlock()
					return true
				}
			} else {
				if baseCount+st.newLocal+extraActive >= deviceLimit {
					st.mu.Unlock()
					return true
				}
			}
		}
		st.curr[ip] = struct{}{}
		if !wasPrev {
			st.newLocal++
		}
		st.mu.Unlock()
		return false
	}
}

func (l *Limiter) CheckLimit(taguuid string, ip string, noUDPsource bool) (uid int, sl *rate.UserSpeedLimiter, Reject bool) {
	uuid := extractUUIDKey(taguuid)
	nowUnix := time.Now().Unix()
	var expiredDyn bool

	l.rulesMu.RLock()
	rule, ok := l.rules[uuid]
	if !ok {
		l.rulesMu.RUnlock()
		return 0, nil, true
	}
	uid = int(rule.uid)
	userLimit := int(rule.speedLimit)
	deviceLimit := int(rule.deviceLimit)
	if l.dynRules != nil {
		if dyn, dok := l.dynRules[uuid]; dok {
			if dyn.expireUnix != 0 && nowUnix >= dyn.expireUnix {
				expiredDyn = true
			} else {
				userLimit = determineSpeedLimit(userLimit, int(dyn.speedLimit))
			}
		}
	}
	l.rulesMu.RUnlock()

	if expiredDyn {
		l.rulesMu.Lock()
		if l.dynRules != nil {
			if dyn, dok := l.dynRules[uuid]; dok && dyn.expireUnix != 0 && nowUnix >= dyn.expireUnix {
				delete(l.dynRules, uuid)
			}
		}
		l.rulesMu.Unlock()
	}

	ip = strings.TrimPrefix(ip, "::ffff:")
	if ip != "" {
		if l.checkAndTrackIP(uid, ip, deviceLimit) {
			return uid, nil, true
		}
	}

	nodeLimit := int(l.nodeLimit.Load())
	if nodeLimit == 0 {
		nodeLimit = l.SpeedLimit
	}
	limitBytes := int64(determineSpeedLimit(nodeLimit, userLimit)) * 1000000 / 8
	if limitBytes > 0 {
		if v, ok := l.speedLimiter.Load(uuid); ok {
			sl = v.(*rate.UserSpeedLimiter)
			if sl.Rate() != limitBytes {
				sl.Update(limitBytes)
			}
			return uid, sl, false
		}
		created := rate.NewUserSpeedLimiter(limitBytes)
		actual, _ := l.speedLimiter.LoadOrStore(uuid, created)
		sl = actual.(*rate.UserSpeedLimiter)
		if sl.Rate() != limitBytes {
			sl.Update(limitBytes)
		}
		return uid, sl, false
	}
	if _, ok := l.speedLimiter.Load(uuid); ok {
		l.clearAndDeleteSpeedLimiter(uuid)
	}
	return uid, nil, false
}

func (l *Limiter) GetOnlineDevice() (*[]panel.OnlineUser, error) {
	type snapshot struct {
		uid int
		st  *userOnlineState
	}

	l.onlineMu.RLock()
	items := make([]snapshot, 0, len(l.online))
	for uid, st := range l.online {
		items = append(items, snapshot{uid: uid, st: st})
	}
	l.onlineMu.RUnlock()

	onlineUser := make([]panel.OnlineUser, 0)
	var idleUIDs []int

	for _, item := range items {
		item.st.mu.Lock()
		unionCap := len(item.st.curr) + len(item.st.active)
		var nextPrev map[string]struct{}
		if unionCap > 0 {
			nextPrev = make(map[string]struct{}, unionCap)
			for ip := range item.st.curr {
				nextPrev[ip] = struct{}{}
			}
			for ip, cnt := range item.st.active {
				if cnt > 0 {
					nextPrev[ip] = struct{}{}
				}
			}
			for ip := range nextPrev {
				onlineUser = append(onlineUser, panel.OnlineUser{UID: item.uid, IP: ip})
			}
		}
		item.st.prev = nextPrev
		item.st.curr = nil
		item.st.newLocal = 0
		isIdle := len(item.st.prev) == 0 && len(item.st.active) == 0
		item.st.mu.Unlock()
		if isIdle {
			idleUIDs = append(idleUIDs, item.uid)
		}
	}

	if len(idleUIDs) > 0 {
		l.onlineMu.Lock()
		for _, uid := range idleUIDs {
			st := l.online[uid]
			if st == nil {
				continue
			}
			st.mu.Lock()
			idle := len(st.curr) == 0 && len(st.prev) == 0 && len(st.active) == 0
			if idle {
				st.dead = true
				delete(l.online, uid)
			}
			st.mu.Unlock()
		}
		l.onlineMu.Unlock()
	}

	return &onlineUser, nil
}

type UserIpList struct {
	Uid    int      `json:"Uid"`
	IpList []string `json:"Ips"`
}
