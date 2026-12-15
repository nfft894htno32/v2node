package panel

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-resty/resty/v2"
	"github.com/sirupsen/logrus"
	"github.com/wyx2685/v2node/conf"
)

// Client communicates with the panel API for a single node.
type Client struct {
	client            *resty.Client
	APIHost           string
	Token             string
	NodeId            int
	stateMu           sync.Mutex
	nodeEtag          string
	userEtag          string
	responseBodyHash  string
	legacyTokenActive atomic.Bool
}

func New(c *conf.NodeConfig) (*Client, error) {
	client := resty.New()
	retryCount := conf.DefaultNodeRetryCount
	if c.RetryCount != nil {
		retryCount = *c.RetryCount
	}
	client.SetRetryCount(retryCount)
	client.SetHeader("User-Agent", fmt.Sprintf("v2node go-resty/%s (https://github.com/go-resty/resty)", resty.Version))
	if c.Key != "" {
		client.SetHeader("X-Server-Token", c.Key)
		client.SetAuthToken(c.Key)
	}
	if c.Timeout > 0 {
		client.SetTimeout(time.Duration(c.Timeout) * time.Second)
	} else {
		client.SetTimeout(time.Duration(conf.DefaultNodeTimeout) * time.Second)
	}
	client.OnError(func(req *resty.Request, err error) {
		var v *resty.ResponseError
		if errors.As(err, &v) {
			logrus.Error(v.Err)
		}
	})
	client.SetBaseURL(c.APIHost)
	params := map[string]string{
		"node_type": "v2node",
		"node_id":   strconv.Itoa(c.NodeID),
	}
	client.SetQueryParams(params)
	p := &Client{
		client:  client,
		Token:   c.Key,
		APIHost: c.APIHost,
		NodeId:  c.NodeID,
	}
	if c.LegacyTokenQuery && c.Key != "" {
		p.legacyTokenActive.Store(true)
	}
	return p, nil
}

func (c *Client) newRequest(ctx context.Context) *resty.Request {
	req := c.client.R().SetContext(ctx)
	if c.legacyTokenActive.Load() && c.Token != "" {
		req.SetQueryParam("token", c.Token)
	}
	return req
}

func (c *Client) activateLegacyFallbackForRequest(req *resty.Request) bool {
	if c.Token == "" {
		return false
	}
	if req != nil && req.QueryParam.Get("token") != "" {
		return false
	}
	if c.legacyTokenActive.CompareAndSwap(false, true) {
		logrus.WithField("node_id", c.NodeId).Warn("Panel rejected header token auth, falling back to query token parameter")
	}
	return c.legacyTokenActive.Load()
}

func (c *Client) ensureLegacyFallbackIfNeeded(r *resty.Response) bool {
	if r == nil || c.Token == "" {
		return false
	}
	needFallback := r.StatusCode() == 401
	if !needFallback && r.StatusCode() == 200 && len(r.Body()) > 0 {
		body := r.Body()
		if bytes.Contains(body, []byte(`"token is null"`)) {
			needFallback = true
		}
	}
	if !needFallback {
		return false
	}
	return c.activateLegacyFallbackForRequest(r.Request)
}

func truncateBytes(b []byte, maxLen int) string {
	b = bytes.TrimSpace(b)
	if len(b) <= maxLen {
		return string(b)
	}
	return string(b[:maxLen]) + "..."
}
