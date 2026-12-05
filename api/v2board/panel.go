package panel

import (
	"bytes"
	"errors"
	"fmt"
	"strconv"
	"sync"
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
	legacyTokenMu     sync.Mutex
	legacyTokenActive bool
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
	if c.LegacyTokenQuery && c.Key != "" {
		params["token"] = c.Key
	}
	client.SetQueryParams(params)
	return &Client{
		client:            client,
		Token:             c.Key,
		APIHost:           c.APIHost,
		NodeId:            c.NodeID,
		legacyTokenActive: c.LegacyTokenQuery,
	}, nil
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
	c.legacyTokenMu.Lock()
	defer c.legacyTokenMu.Unlock()
	if c.legacyTokenActive {
		return false
	}
	c.legacyTokenActive = true
	c.client.SetQueryParam("token", c.Token)
	logrus.WithField("node_id", c.NodeId).Warn("Panel rejected header token auth, falling back to query token parameter")
	return true
}

func truncateBytes(b []byte, maxLen int) string {
	b = bytes.TrimSpace(b)
	if len(b) <= maxLen {
		return string(b)
	}
	return string(b[:maxLen]) + "..."
}
