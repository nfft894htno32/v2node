package panel

import (
	"bytes"
	"context"
	stdjson "encoding/json"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/vmihailenco/msgpack/v5"
)

var ErrUserListNotModified = errors.New("user list not modified")

type OnlineUser struct {
	UID int
	IP  string
}

type UserInfo struct {
	Id          int    `json:"id" msgpack:"id"`
	Uuid        string `json:"uuid" msgpack:"uuid"`
	SpeedLimit  int    `json:"speed_limit" msgpack:"speed_limit"`
	DeviceLimit int    `json:"device_limit" msgpack:"device_limit"`
}

type UserListBody struct {
	Users []UserInfo `json:"users" msgpack:"users"`
}

type AliveMap struct {
	Alive map[int]int `json:"alive"`
}

func (a *AliveMap) UnmarshalJSON(data []byte) error {
	var raw struct {
		Alive stdjson.RawMessage `json:"alive"`
	}
	if err := stdjson.Unmarshal(data, &raw); err != nil {
		return err
	}
	trimmed := bytes.TrimSpace(raw.Alive)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) || bytes.Equal(trimmed, []byte("[]")) {
		a.Alive = make(map[int]int)
		return nil
	}
	var m map[int]int
	if err := stdjson.Unmarshal(trimmed, &m); err != nil {
		return err
	}
	if m == nil {
		m = make(map[int]int)
	}
	a.Alive = m
	return nil
}

// GetUserList pulls users from v2board. Returns ErrUserListNotModified on HTTP 304.
func (c *Client) GetUserList(ctx context.Context) ([]UserInfo, error) {
	const path = "/api/v1/server/UniProxy/user"

	for attempt := 0; attempt < 2; attempt++ {
		c.stateMu.Lock()
		etag := c.userEtag
		c.stateMu.Unlock()

		req := c.newRequest(ctx).
			SetHeader("X-Response-Format", "msgpack").
			SetDoNotParseResponse(true)
		if etag != "" {
			req.SetHeader("If-None-Match", etag)
		}

		r, err := req.Get(path)
		if err != nil {
			return nil, err
		}
		if r == nil || r.RawResponse == nil {
			return nil, fmt.Errorf("received nil response or raw response")
		}

		if r.StatusCode() == 401 && c.ensureLegacyFallbackIfNeeded(r) {
			_ = r.RawResponse.Body.Close()
			continue
		}

		if r.StatusCode() == 304 {
			_ = r.RawResponse.Body.Close()
			return nil, ErrUserListNotModified
		}

		if r.StatusCode() != 200 {
			errBody, _ := io.ReadAll(io.LimitReader(r.RawResponse.Body, 512))
			_ = r.RawResponse.Body.Close()
			return nil, fmt.Errorf("get user list failed with status %d: %s", r.StatusCode(), truncateBytes(errBody, 200))
		}

		users := make([]UserInfo, 0)
		ct := r.Header().Get("Content-Type")
		if strings.Contains(ct, "application/x-msgpack") {
			userlist := &UserListBody{}
			decoder := msgpack.NewDecoder(r.RawResponse.Body)
			err := decoder.Decode(userlist)
			_ = r.RawResponse.Body.Close()
			if err != nil {
				return nil, fmt.Errorf("decode user list error: %w", err)
			}
			if userlist.Users != nil {
				users = userlist.Users
			}
		} else {
			dec := jsontext.NewDecoder(r.RawResponse.Body)
			openTok, err := dec.ReadToken()
			if err != nil {
				_ = r.RawResponse.Body.Close()
				return nil, fmt.Errorf("decode user list error: %w", err)
			}
			if openTok.Kind() != '{' {
				_ = r.RawResponse.Body.Close()
				return nil, fmt.Errorf("decode user list error: expected JSON object")
			}
			foundUsers := false
			sawTokenNull := false
			var panelMsg string
			for dec.PeekKind() != '}' {
				keyTok, err := dec.ReadToken()
				if err != nil {
					_ = r.RawResponse.Body.Close()
					return nil, fmt.Errorf("decode user list error: %w", err)
				}
				key := keyTok.String()
				if key == "users" {
					foundUsers = true
					break
				}
				val, err := dec.ReadValue()
				if err != nil {
					_ = r.RawResponse.Body.Close()
					return nil, fmt.Errorf("decode user list error: %w", err)
				}
				if bytes.Contains(val, []byte("token is null")) {
					sawTokenNull = true
				}
				if key == "message" || key == "error" {
					var s string
					if stdjson.Unmarshal(val, &s) == nil && s != "" {
						panelMsg = s
					}
				}
			}
			if !foundUsers {
				_, _ = io.Copy(io.Discard, io.LimitReader(r.RawResponse.Body, 4096))
				_ = r.RawResponse.Body.Close()
				if sawTokenNull && c.activateLegacyFallbackForRequest(r.Request) {
					continue
				}
				if panelMsg != "" {
					return nil, fmt.Errorf("decode user list error: panel rejected request: %s", panelMsg)
				}
				return nil, fmt.Errorf(`decode user list error: missing "users" field`)
			}
			tok, err := dec.ReadToken()
			if err != nil {
				_ = r.RawResponse.Body.Close()
				return nil, fmt.Errorf("decode user list error: %w", err)
			}
			if tok.Kind() == 'n' {
				_, _ = io.Copy(io.Discard, io.LimitReader(r.RawResponse.Body, 4096))
				_ = r.RawResponse.Body.Close()
				c.stateMu.Lock()
				c.userEtag = r.Header().Get("ETag")
				c.stateMu.Unlock()
				return users, nil
			}
			if tok.Kind() != '[' {
				_ = r.RawResponse.Body.Close()
				return nil, fmt.Errorf(`decode user list error: expected "users" array`)
			}
			for dec.PeekKind() != ']' {
				val, err := dec.ReadValue()
				if err != nil {
					_ = r.RawResponse.Body.Close()
					return nil, fmt.Errorf("decode user list error: read user object: %w", err)
				}
				var u UserInfo
				if err := json.Unmarshal(val, &u); err != nil {
					_ = r.RawResponse.Body.Close()
					return nil, fmt.Errorf("decode user list error: unmarshal user error: %w", err)
				}
				users = append(users, u)
			}
			_, _ = io.Copy(io.Discard, io.LimitReader(r.RawResponse.Body, 4096))
			_ = r.RawResponse.Body.Close()
		}

		c.stateMu.Lock()
		c.userEtag = r.Header().Get("ETag")
		c.stateMu.Unlock()
		return users, nil
	}

	return nil, fmt.Errorf("get user list failed after auth fallback")
}

// GetUserAlive fetches the alive_ip count for users.
func (c *Client) GetUserAlive(ctx context.Context) (map[int]int, error) {
	const path = "/api/v1/server/UniProxy/alivelist"

	for attempt := 0; attempt < 2; attempt++ {
		r, err := c.newRequest(ctx).
			ForceContentType("application/json").
			Get(path)
		if err != nil {
			return nil, err
		}
		if r == nil {
			return nil, fmt.Errorf("received nil response")
		}
		if r.RawBody() != nil {
			_ = r.RawBody().Close()
		}
		if c.ensureLegacyFallbackIfNeeded(r) {
			continue
		}
		if r.StatusCode() != 200 {
			return nil, fmt.Errorf("get user alive failed with status %d: %s", r.StatusCode(), truncateBytes(r.Body(), 200))
		}
		var aliveMap AliveMap
		if err := stdjson.Unmarshal(r.Body(), &aliveMap); err != nil {
			return nil, fmt.Errorf("unmarshal user alive list error: %w", err)
		}
		return aliveMap.Alive, nil
	}

	return nil, fmt.Errorf("get user alive failed after auth fallback")
}

type UserTraffic struct {
	UID      int
	Upload   int64
	Download int64
}

func checkPanelWriteResponse(body []byte) error {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil
	}
	var statusResp struct {
		Status  string `json:"status"`
		Error   string `json:"error"`
		Message string `json:"message"`
	}
	if err := stdjson.Unmarshal(trimmed, &statusResp); err != nil {
		return nil
	}
	if statusResp.Status == "fail" || statusResp.Error != "" {
		msg := statusResp.Error
		if msg == "" {
			msg = statusResp.Message
		}
		if msg == "" {
			msg = truncateBytes(trimmed, 200)
		}
		return fmt.Errorf("panel rejected request: %s", msg)
	}
	return nil
}

// ReportUserTraffic reports user traffic to panel.
func (c *Client) ReportUserTraffic(ctx context.Context, userTraffic []UserTraffic) error {
	data := make(map[int][]int64, len(userTraffic))
	for i := range userTraffic {
		u := userTraffic[i]
		if cur, ok := data[u.UID]; ok {
			cur[0] += u.Upload
			cur[1] += u.Download
		} else {
			data[u.UID] = []int64{u.Upload, u.Download}
		}
	}
	const path = "/api/v1/server/UniProxy/push"
	for attempt := 0; attempt < 2; attempt++ {
		r, err := c.newRequest(ctx).
			SetBody(data).
			ForceContentType("application/json").
			Post(path)
		if err != nil {
			return err
		}
		if r == nil {
			return fmt.Errorf("report traffic received nil response")
		}
		if r.RawBody() != nil {
			_ = r.RawBody().Close()
		}
		if c.ensureLegacyFallbackIfNeeded(r) {
			continue
		}
		if r.StatusCode() < 200 || r.StatusCode() >= 300 {
			return fmt.Errorf("report traffic failed with status %d: %s", r.StatusCode(), truncateBytes(r.Body(), 200))
		}
		return checkPanelWriteResponse(r.Body())
	}
	return fmt.Errorf("report traffic failed after auth fallback")
}

func (c *Client) ReportNodeOnlineUsers(ctx context.Context, data *map[int][]string) error {
	const path = "/api/v1/server/UniProxy/alive"
	for attempt := 0; attempt < 2; attempt++ {
		r, err := c.newRequest(ctx).
			SetBody(data).
			ForceContentType("application/json").
			Post(path)
		if err != nil {
			return err
		}
		if r == nil {
			return fmt.Errorf("report online users received nil response")
		}
		if r.RawBody() != nil {
			_ = r.RawBody().Close()
		}
		if c.ensureLegacyFallbackIfNeeded(r) {
			continue
		}
		if r.StatusCode() < 200 || r.StatusCode() >= 300 {
			return fmt.Errorf("report online users failed with status %d: %s", r.StatusCode(), truncateBytes(r.Body(), 200))
		}
		return checkPanelWriteResponse(r.Body())
	}
	return fmt.Errorf("report online users failed after auth fallback")
}
