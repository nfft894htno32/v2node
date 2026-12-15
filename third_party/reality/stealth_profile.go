package reality

import (
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"math/bits"
	"slices"
	"strings"
	"time"
)

const (
	stealthEpochSeconds      int64 = 6 * 3600 // 6-hour polymorphic profile rotation
	stealthMaxShapedPayload  int   = 6144     // records > 6 KiB are treated as bulk transfers (0 padding)
	stealthTinyHeaderMax     int   = 256      // H2 control frames (SETTINGS/PING/WINDOW_UPDATE) & short headers
	stealthMediumSwitchPoint int   = 3584     // boundary below Go net/http H2 4096B bufferedWriter flushes
	stealthSliverThreshold   int   = 512      // avoids [16384, 9] H2 16KiB DATA frame header-overflow stubs
	rfc8449MinRecordLimit    int   = 64       // RFC 8449 §4 minimum RecordSizeLimit
)

// stealthProfile holds deterministic per-(PrivateKey, SNI, Dest, 6h-epoch)
// outer TLS 1.3 shaping parameters so each node/SNI produces an independent,
// time-evolving statistical distribution without modifying clients.
type stealthProfile struct {
	initialBurst    int
	wakeupBurst     int
	idleGapNs       int64
	tinyBase        int
	tinyHalfSpan    int
	medBucketA      int
	medSpanA        int
	medBucketB      int
	medSpanB        int
	medWeightA      uint8
	medFallbackBase int
	medFallbackSpan int
	h2FlushAddBase  int
	h2FlushAddSpan  int
	sliverHoldBase  int
	sliverHoldSpan  int
	prngKey         [22]byte
}

func deriveStealthProfile(cfg *Config, sni string, now time.Time) stealthProfile {
	var ikm []byte
	if cfg != nil && cfg.PrivateKey != nil {
		ikm = cfg.PrivateKey.Bytes()
	}
	if len(ikm) == 0 {
		ikm = make([]byte, 32)
	}

	effectiveSNI := strings.ToLower(strings.TrimSpace(sni))
	if effectiveSNI == "" && cfg != nil && len(cfg.ServerNames) > 0 {
		names := make([]string, 0, len(cfg.ServerNames))
		for k, ok := range cfg.ServerNames {
			if ok && k != "" {
				names = append(names, strings.ToLower(strings.TrimSpace(k)))
			}
		}
		slices.Sort(names)
		effectiveSNI = strings.Join(names, ",")
	}

	dest := ""
	if cfg != nil {
		dest = strings.ToLower(strings.TrimSpace(cfg.Dest))
	}

	var epochSalt [8]byte
	epoch := uint64(now.Unix() / stealthEpochSeconds)
	binary.BigEndian.PutUint64(epochSalt[:], epoch)

	info := "v2node-reality-stealth-v1|" + effectiveSNI + "|" + dest
	mat, err := hkdf.Key(sha256.New, ikm, epochSalt[:], info, 48)
	if err != nil || len(mat) < 48 {
		mat = make([]byte, 48)
	}

	var p stealthProfile
	p.initialBurst = 10 + int(mat[0]%7)                           // [10, 16] records
	p.wakeupBurst = 6 + int(mat[1]%6)                             // [6, 11] records
	p.idleGapNs = (14 + int64(mat[2]%15)) * int64(time.Millisecond) // [14ms, 28ms]

	p.tinyBase = 168 + int(binary.BigEndian.Uint16(mat[4:6])%257) // [168, 424]
	p.tinyHalfSpan = 48 + int(mat[6]%113)                         // [48, 160]

	p.medBucketA = 1120 + int(binary.BigEndian.Uint16(mat[8:10])%769)  // [1120, 1888]
	p.medSpanA = 64 + int(mat[10]%161)                                 // [64, 224]
	p.medBucketB = 2320 + int(binary.BigEndian.Uint16(mat[12:14])%1409) // [2320, 3728]
	p.medSpanB = 96 + int(mat[14]%225)                                 // [96, 320]
	p.medWeightA = 77 + (mat[15] % 103)                                // [77, 179] (~30%-70%)
	p.medFallbackBase = 112 + int(mat[16]%161)                         // [112, 272]
	p.medFallbackSpan = 48 + int(mat[17]%129)                          // [48, 176]

	p.h2FlushAddBase = 96 + int(binary.BigEndian.Uint16(mat[18:20])%289) // [96, 384]
	p.h2FlushAddSpan = 64 + int(mat[20]%193)                             // [64, 256]

	p.sliverHoldBase = 640 + int(binary.BigEndian.Uint16(mat[22:24])%769) // [640, 1408]
	p.sliverHoldSpan = 128 + int(binary.BigEndian.Uint16(mat[24:26])%513) // [128, 640]

	copy(p.prngKey[:], mat[26:48])
	return p
}

func effectiveMaxContentPlaintext(peerRecordSizeLimit uint16) int {
	limit := maxPlaintext
	if peerRecordSizeLimit >= uint16(rfc8449MinRecordLimit) {
		// RFC 8449 §4: in TLS 1.3, RecordSizeLimit bounds TLSInnerPlaintext
		// (content + 1-byte encrypted ContentType + zero padding).
		if peerMax := int(peerRecordSizeLimit) - 1; peerMax < limit {
			limit = peerMax
		}
	}
	return limit
}

// connStealthState tracks per-connection outer TLS 1.3 shaping state.
// All methods ending in Locked require c.out.Mutex to be held.
type connStealthState struct {
	profile             stealthProfile
	rng                 [4]uint64
	maxContentPlaintext int
	burstRemaining      int
	lastAppWriteNano    int64
	nowFn               func() time.Time
}

func (c *Conn) initStealthShaper(cfg *Config, sni string, peerRecordSizeLimit uint16) {
	if cfg == nil || !cfg.EnableStealthShaping || cfg.DisableStealthShaping {
		return
	}
	nowFn := time.Now
	if cfg.Time != nil {
		nowFn = cfg.Time
	}
	now := nowFn()
	prof := deriveStealthProfile(cfg, sni, now)

	seedIKM := make([]byte, 0, len(prof.prngKey)+len(c.AuthKey)+8)
	seedIKM = append(seedIKM, prof.prngKey[:]...)
	seedIKM = append(seedIKM, c.AuthKey...)
	var tsBuf [8]byte
	binary.BigEndian.PutUint64(tsBuf[:], uint64(now.UnixNano()))
	seedIKM = append(seedIKM, tsBuf[:]...)

	seedBytes, err := hkdf.Key(sha256.New, seedIKM, c.ClientShortId[:], "v2node-reality-conn-rng-v1", 32)
	if err != nil || len(seedBytes) < 32 {
		seedBytes = make([]byte, 32)
		seedBytes[0] = 0x9e
	}

	st := &connStealthState{
		profile:             prof,
		maxContentPlaintext: effectiveMaxContentPlaintext(peerRecordSizeLimit),
		burstRemaining:      prof.initialBurst,
		nowFn:               nowFn,
	}
	st.rng[0] = binary.LittleEndian.Uint64(seedBytes[0:8])
	st.rng[1] = binary.LittleEndian.Uint64(seedBytes[8:16])
	st.rng[2] = binary.LittleEndian.Uint64(seedBytes[16:24])
	st.rng[3] = binary.LittleEndian.Uint64(seedBytes[24:32])
	if (st.rng[0] | st.rng[1] | st.rng[2] | st.rng[3]) == 0 {
		st.rng[0] = 0x9e3779b97f4a7c15
	}

	c.out.Lock()
	c.stealth = st
	c.out.Unlock()
}

func (s *connStealthState) nextUint64Locked() uint64 {
	res := bits.RotateLeft64(s.rng[1]*5, 7) * 9
	t := s.rng[1] << 17
	s.rng[2] ^= s.rng[0]
	s.rng[3] ^= s.rng[1]
	s.rng[1] ^= s.rng[2]
	s.rng[0] ^= s.rng[3]
	s.rng[2] ^= t
	s.rng[3] = bits.RotateLeft64(s.rng[3], 45)
	return res
}

func (s *connStealthState) randNLocked(n int) int {
	if n <= 1 {
		return 0
	}
	hi, _ := bits.Mul64(s.nextUint64Locked(), uint64(n))
	return int(hi)
}

// bellJitterLocked returns a discrete triangular (bell-shaped) random integer
// in [0, 2*halfSpan], avoiding flat uniform-padding histograms and fixed byte-alignment.
func (s *connStealthState) bellJitterLocked(halfSpan int) int {
	if halfSpan <= 0 {
		return 0
	}
	return s.randNLocked(halfSpan+1) + s.randNLocked(halfSpan+1)
}

// avoidTailSliverLocked prevents greedy maxPayload slicing from emitting tiny
// [16384, 9] H2 DATA-frame header overflow stubs without adding extra bytes.
func (s *connStealthState) avoidTailSliverLocked(totalLen, maxPayload int) int {
	if totalLen <= maxPayload || maxPayload < 4096 {
		return maxPayload
	}
	rem := totalLen - maxPayload
	if rem <= 0 || rem >= stealthSliverThreshold {
		return maxPayload
	}
	hold := s.profile.sliverHoldBase + s.bellJitterLocked(s.profile.sliverHoldSpan)
	if half := maxPayload / 2; hold > half {
		hold = half
	}
	if hold <= 0 || hold >= maxPayload {
		return maxPayload
	}
	return maxPayload - hold
}

// nextPaddingLocked computes the RFC 8446 §5.4 outer zero-padding length for an
// application-data TLS 1.3 record, re-arming automatically after H2 stream idle gaps.
func (s *connStealthState) nextPaddingLocked(payloadLen int) int {
	nowNano := s.nowFn().UnixNano()
	if s.lastAppWriteNano != 0 && nowNano-s.lastAppWriteNano >= s.profile.idleGapNs {
		if s.burstRemaining < s.profile.wakeupBurst {
			s.burstRemaining = s.profile.wakeupBurst
		}
	}
	s.lastAppWriteNano = nowNano

	if payloadLen <= 0 || payloadLen > stealthMaxShapedPayload {
		if s.burstRemaining > 0 {
			s.burstRemaining--
		}
		return 0
	}
	if s.burstRemaining <= 0 {
		return 0
	}
	s.burstRemaining--

	var pad int
	switch {
	case payloadLen <= stealthTinyHeaderMax:
		target := s.profile.tinyBase + s.bellJitterLocked(s.profile.tinyHalfSpan)
		if target > payloadLen {
			pad = target - payloadLen
		} else {
			pad = 24 + s.bellJitterLocked(36)
		}
	case payloadLen <= stealthMediumSwitchPoint:
		chooseA := uint8(s.nextUint64Locked()>>56) < s.profile.medWeightA
		if chooseA && payloadLen < s.profile.medBucketA {
			target := s.profile.medBucketA + s.bellJitterLocked(s.profile.medSpanA)
			pad = target - payloadLen
		} else if payloadLen < s.profile.medBucketB {
			target := s.profile.medBucketB + s.bellJitterLocked(s.profile.medSpanB)
			pad = target - payloadLen
		} else {
			pad = s.profile.medFallbackBase + s.bellJitterLocked(s.profile.medFallbackSpan)
		}
	default:
		// Dissolve Go net/http HTTP/2 4096-byte bufferedWriter flush spikes.
		pad = s.profile.h2FlushAddBase + s.bellJitterLocked(s.profile.h2FlushAddSpan)
	}

	maxPad := s.maxContentPlaintext - payloadLen
	if maxPad <= 0 || pad <= 0 {
		return 0
	}
	if pad > maxPad {
		pad = maxPad
	}
	return pad
}
