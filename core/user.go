package core

import (
	"context"
	"encoding/base64"
	"fmt"
	"strings"
	"time"

	log "github.com/sirupsen/logrus"
	panel "github.com/wyx2685/v2node/api/v2board"
	"github.com/wyx2685/v2node/common/counter"
	"github.com/wyx2685/v2node/common/format"
	"github.com/wyx2685/v2node/core/app/dispatcher"
	"github.com/xtls/xray-core/common/protocol"
	xuuid "github.com/xtls/xray-core/common/uuid"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/proxy/anytls"
	hyaccount "github.com/xtls/xray-core/proxy/hysteria/account"
	"github.com/xtls/xray-core/proxy/shadowsocks"
	"github.com/xtls/xray-core/proxy/shadowsocks_2022"
	"github.com/xtls/xray-core/proxy/trojan"
	"github.com/xtls/xray-core/proxy/tuic"
	"github.com/xtls/xray-core/proxy/vless"
	"github.com/xtls/xray-core/proxy/vmess"
)

type TrafficRollback struct {
	Email    string
	UID      int
	Upload   int64
	Download int64
	Deleted  bool
}

func (v *V2Core) GetUserManager(tag string) (proxy.UserManager, error) {
	if v.ihm == nil {
		return nil, fmt.Errorf("inbound manager not initialized")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	handler, err := v.ihm.GetHandler(ctx, tag)
	if err != nil {
		return nil, fmt.Errorf("no such inbound tag: %s", err)
	}
	inboundInstance, ok := handler.(proxy.GetInbound)
	if !ok {
		return nil, fmt.Errorf("handler %s is not implement proxy.GetInbound", tag)
	}
	userManager, ok := inboundInstance.GetInbound().(proxy.UserManager)
	if !ok {
		return nil, fmt.Errorf("handler %s is not implement proxy.UserManager", tag)
	}
	return userManager, nil
}

func (vc *V2Core) DelUsers(users []panel.UserInfo, tag string, _ *panel.NodeInfo) error {
	if len(users) == 0 {
		return nil
	}
	userManager, err := vc.GetUserManager(tag)
	if err != nil {
		return fmt.Errorf("get user manager error: %s", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	var tc *counter.TrafficCounter
	if vc.dispatcher != nil {
		if v, ok := vc.dispatcher.Counter.Load(tag); ok {
			tc = v.(*counter.TrafficCounter)
		}
	}

	for i := range users {
		userEmail := format.UserTag(tag, users[i].Uuid)
		if err := userManager.RemoveUser(ctx, userEmail); err != nil {
			log.WithFields(log.Fields{"tag": tag, "user": userEmail, "err": err}).Debug("RemoveUser returned non-fatal error")
		}
		if tc != nil {
			tc.MarkDeleted(userEmail)
		}
		if vc.dispatcher != nil {
			if v, ok := vc.dispatcher.LinkManagers.Load(userEmail); ok {
				lm := v.(*dispatcher.LinkManager)
				lm.CloseAll()
				vc.dispatcher.LinkManagers.Delete(userEmail)
			}
		}
	}
	return nil
}

func (vc *V2Core) GetUserTrafficSlice(tag string, mintraffic int) ([]panel.UserTraffic, []TrafficRollback, error) {
	if vc.dispatcher == nil {
		return nil, nil, nil
	}
	v, ok := vc.dispatcher.Counter.Load(tag)
	if !ok {
		return nil, nil, nil
	}
	c := v.(*counter.TrafficCounter)
	minBytes := int64(mintraffic) * 1000
	var trafficSlice []panel.UserTraffic
	var rollbacks []TrafficRollback

	c.Counters.Range(func(key, value interface{}) bool {
		email := key.(string)
		ts := value.(*counter.TrafficStorage)
		up := ts.UpCounter.Load()
		down := ts.DownCounter.Load()
		isDeleted := ts.Deleted.Load()
		if up+down > minBytes || (isDeleted && up+down > 0) {
			uid := int(ts.UID.Load())
			if uid == 0 {
				if isDeleted {
					c.Delete(email)
				}
				return true
			}
			swappedUp := ts.UpCounter.Swap(0)
			swappedDown := ts.DownCounter.Swap(0)
			if swappedUp == 0 && swappedDown == 0 {
				if isDeleted && ts.UpCounter.Load() == 0 && ts.DownCounter.Load() == 0 {
					c.Delete(email)
				}
				return true
			}
			trafficSlice = append(trafficSlice, panel.UserTraffic{
				UID:      uid,
				Upload:   swappedUp,
				Download: swappedDown,
			})
			rollbacks = append(rollbacks, TrafficRollback{
				Email:    email,
				UID:      uid,
				Upload:   swappedUp,
				Download: swappedDown,
				Deleted:  isDeleted,
			})
			if isDeleted && ts.UpCounter.Load() == 0 && ts.DownCounter.Load() == 0 {
				c.Delete(email)
			}
		} else if isDeleted && up == 0 && down == 0 {
			c.Delete(email)
		}
		return true
	})

	if len(trafficSlice) == 0 {
		return nil, nil, nil
	}
	return trafficSlice, rollbacks, nil
}

func (vc *V2Core) RollbackUserTraffic(tag string, rollbacks []TrafficRollback) {
	if vc.dispatcher == nil || len(rollbacks) == 0 {
		return
	}
	v, ok := vc.dispatcher.Counter.Load(tag)
	if !ok {
		v, _ = vc.dispatcher.Counter.LoadOrStore(tag, counter.NewTrafficCounter())
	}
	c := v.(*counter.TrafficCounter)
	for _, rb := range rollbacks {
		ts := c.GetCounterWithUID(rb.Email, rb.UID)
		if rb.Upload != 0 {
			ts.UpCounter.Add(rb.Upload)
		}
		if rb.Download != 0 {
			ts.DownCounter.Add(rb.Download)
		}
		if rb.Deleted {
			ts.Deleted.Store(true)
		}
	}
}

func (vc *V2Core) ConsumeWindowTraffic(tag string) map[int]int64 {
	if vc.dispatcher == nil {
		return nil
	}
	v, ok := vc.dispatcher.Counter.Load(tag)
	if !ok {
		return nil
	}
	c := v.(*counter.TrafficCounter)
	result := make(map[int]int64)
	c.Counters.Range(func(_, value interface{}) bool {
		ts := value.(*counter.TrafficStorage)
		w := ts.WindowTraffic.Swap(0)
		if w > 0 {
			if uid := int(ts.UID.Load()); uid > 0 {
				result[uid] += w
			}
		}
		return true
	})
	return result
}

func (v *V2Core) AddUsers(p *AddUsersParams) (added int, err error) {
	if len(p.Users) == 0 {
		return 0, nil
	}
	man, err := v.GetUserManager(p.Tag)
	if err != nil {
		return 0, fmt.Errorf("get user manager error: %s", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	for i := range p.Users {
		u := &p.Users[i]
		mUser, buildErr := buildMemoryUser(p.Tag, u, p.NodeInfo)
		if buildErr != nil {
			log.WithFields(log.Fields{"tag": p.Tag, "uid": u.Id, "err": buildErr}).Warn("Skip invalid user during AddUsers")
			continue
		}
		if err = man.AddUser(ctx, mUser); err != nil {
			if strings.Contains(err.Error(), "already exists") {
				_ = man.RemoveUser(ctx, mUser.Email)
				if retryErr := man.AddUser(ctx, mUser); retryErr != nil {
					return added, retryErr
				}
			} else {
				return added, err
			}
		}
		added++
	}
	return added, nil
}

func buildMemoryUser(tag string, u *panel.UserInfo, info *panel.NodeInfo) (*protocol.MemoryUser, error) {
	email := format.UserTag(tag, u.Uuid)
	var acc protocol.Account
	var err error

	switch info.Type {
	case "vmess":
		id, err := xuuid.ParseString(u.Uuid)
		if err != nil {
			return nil, fmt.Errorf("invalid vmess uuid: %w", err)
		}
		acc = &vmess.MemoryAccount{
			ID:       protocol.NewID(id),
			Security: protocol.SecurityType_AUTO,
		}
	case "vless":
		id, err := xuuid.ParseString(u.Uuid)
		if err != nil {
			return nil, fmt.Errorf("invalid vless uuid: %w", err)
		}
		acc = &vless.MemoryAccount{
			ID:   protocol.NewID(id),
			Flow: info.Common.Flow,
		}
	case "trojan":
		acc, err = (&trojan.Account{Password: u.Uuid}).AsAccount()
	case "shadowsocks":
		if info.Common.ServerKey == "" {
			acc, err = (&shadowsocks.Account{
				Password:   u.Uuid,
				CipherType: getCipherFromString(info.Common.Cipher),
			}).AsAccount()
		} else {
			keyLength := 32
			if info.Common.Cipher == "2022-blake3-aes-128-gcm" {
				keyLength = 16
			}
			if len(u.Uuid) < keyLength {
				return nil, fmt.Errorf("shadowsocks 2022 user key shorter than %d bytes", keyLength)
			}
			acc, err = (&shadowsocks_2022.Account{
				Key: base64.StdEncoding.EncodeToString([]byte(u.Uuid[:keyLength])),
			}).AsAccount()
		}
	case "hysteria2":
		acc, err = (&hyaccount.Account{Auth: u.Uuid}).AsAccount()
	case "tuic":
		acc, err = (&tuic.Account{Uuid: u.Uuid, Password: u.Uuid}).AsAccount()
	case "anytls":
		acc, err = (&anytls.Account{Password: u.Uuid}).AsAccount()
	default:
		return nil, fmt.Errorf("unsupported node type: %s", info.Type)
	}
	if err != nil {
		return nil, err
	}
	return &protocol.MemoryUser{
		Level:   0,
		Email:   email,
		Account: acc,
	}, nil
}

func getCipherFromString(c string) shadowsocks.CipherType {
	switch strings.ToLower(c) {
	case "aes-128-gcm", "aead_aes_128_gcm":
		return shadowsocks.CipherType_AES_128_GCM
	case "aes-256-gcm", "aead_aes_256_gcm":
		return shadowsocks.CipherType_AES_256_GCM
	case "chacha20-poly1305", "aead_chacha20_poly1305", "chacha20-ietf-poly1305":
		return shadowsocks.CipherType_CHACHA20_POLY1305
	case "xchacha20-poly1305", "aead_xchacha20_poly1305", "xchacha20-ietf-poly1305":
		return shadowsocks.CipherType_XCHACHA20_POLY1305
	default:
		return shadowsocks.CipherType_UNKNOWN
	}
}
