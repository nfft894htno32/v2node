package node

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"
	panel "github.com/wyx2685/v2node/api/v2board"
	"github.com/wyx2685/v2node/common/task"
	"github.com/wyx2685/v2node/conf"
	"github.com/wyx2685/v2node/core"
	"github.com/wyx2685/v2node/limiter"
)

type Controller struct {
	mu                      sync.Mutex
	server                  *core.V2Core
	apiClient               *panel.Client
	tag                     string
	limiter                 *limiter.Limiter
	userList                []panel.UserInfo
	prevReportedUIDs        map[int]struct{}
	conf                    *conf.NodeConfig
	info                    *panel.NodeInfo
	certHash                [32]byte
	hasCertHash             bool
	nodeInfoMonitorPeriodic *task.Task
	userReportPeriodic      *task.Task
	renewCertPeriodic       *task.Task
}

// NewController returns a Node controller with default parameters.
func NewController(api *panel.Client, conf *conf.NodeConfig, info *panel.NodeInfo) *Controller {
	return &Controller{
		apiClient: api,
		info:      info,
		conf:      conf,
	}
}

// Start implements starting this node controller and registering it in core.
func (c *Controller) Start(x *core.V2Core) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.server = x
	var err error
	node := c.info
	if node == nil {
		c.info, err = c.apiClient.GetNodeInfo(context.Background())
		if err != nil {
			return fmt.Errorf("get node info error: %s", err)
		}
		node = c.info
	}

	users, err := c.apiClient.GetUserList(context.Background())
	if err != nil {
		return fmt.Errorf("get user list error: %s", err)
	}
	if users == nil {
		users = make([]panel.UserInfo, 0)
	}
	c.userList = users

	aliveMap, err := c.apiClient.GetUserAlive(context.Background())
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return fmt.Errorf("failed to get user alive list: %s", err)
		}
		log.WithFields(log.Fields{"tag": node.Tag, "err": err}).Warn("Failed to fetch initial alive list, starting with empty map")
		aliveMap = make(map[int]int)
	}
	c.tag = node.Tag

	c.limiter = limiter.AddLimiter(c.info.Type, c.tag, c.userList, aliveMap)
	if node.Security == panel.Tls {
		if err = c.requestCertLocked(); err != nil {
			limiter.DeleteLimiter(c.tag)
			return fmt.Errorf("request cert error: %s", err)
		}
	}

	if err = c.server.AddNode(c.tag, node); err != nil {
		limiter.DeleteLimiter(c.tag)
		return fmt.Errorf("add new node error: %s", err)
	}

	if len(c.userList) > 0 {
		added, err := c.server.AddUsers(&core.AddUsersParams{
			Tag:      c.tag,
			Users:    c.userList,
			NodeInfo: node,
		})
		if err != nil {
			_ = c.server.DelNode(c.tag)
			limiter.DeleteLimiter(c.tag)
			return fmt.Errorf("add users error: %s", err)
		}
		log.WithField("tag", c.tag).Infof("Added %d new users", added)
	} else {
		log.WithField("tag", c.tag).Info("Started node with 0 users")
	}

	c.info = node
	c.startTasks(node)
	return nil
}

var errInboundPreserved = errors.New("previous inbound preserved")

func needsRenewTask(node *panel.NodeInfo) bool {
	if node == nil || node.Security != panel.Tls || node.Common == nil || node.Common.CertInfo == nil {
		return false
	}
	switch node.Common.CertInfo.CertMode {
	case "none", "", "file", "self", "remote":
		return false
	default:
		return true
	}
}

func (c *Controller) restoreCertStateLocked(info *panel.NodeInfo, prevHash [32]byte, prevHasHash bool) {
	c.info = info
	if info != nil && info.Security == panel.Tls {
		c.recordCertHashLocked()
		if !c.hasCertHash && prevHasHash {
			c.certHash = prevHash
			c.hasCertHash = prevHasHash
		}
	} else {
		c.hasCertHash = false
	}
}

func (c *Controller) rollbackInboundLocked(oldInfo *panel.NodeInfo, prevHash [32]byte, prevHasHash bool, needDelNew bool) error {
	c.restoreCertStateLocked(oldInfo, prevHash, prevHasHash)
	if oldInfo == nil {
		return errors.New("previous node info is nil")
	}
	if needDelNew {
		_ = c.server.DelNode(c.tag)
	}
	var rbErr error
	for attempt := 0; attempt < 3; attempt++ {
		if attempt > 0 {
			time.Sleep(50 * time.Millisecond)
		}
		rbErr = c.server.AddNode(c.tag, oldInfo)
		if rbErr == nil {
			break
		}
		// Xray-core proxyman.InboundManager registers taggedHandler before handler.Start(),
		// leaving the tag behind when Start() fails (e.g. port bind error). Clean it up before retry.
		_ = c.server.DelNode(c.tag)
	}
	if rbErr != nil {
		return fmt.Errorf("re-add previous inbound: %w", rbErr)
	}
	if c.limiter != nil {
		c.limiter.SetNodeType(oldInfo.Type)
	}
	if len(c.userList) > 0 {
		if _, err := c.server.AddUsers(&core.AddUsersParams{
			Tag:      c.tag,
			Users:    c.userList,
			NodeInfo: oldInfo,
		}); err != nil {
			return fmt.Errorf("re-add users to previous inbound: %w", err)
		}
	}
	return nil
}

// reloadInboundLocked must be called with c.mu held. It hot-reloads only this node's inbound handler.
func (c *Controller) reloadInboundLocked(newInfo *panel.NodeInfo) error {
	if c.server == nil {
		return errors.New("core not initialized")
	}
	if newInfo == nil {
		return fmt.Errorf("%w: new node info is nil", errInboundPreserved)
	}
	oldInfo := c.info
	oldCertHash := c.certHash
	oldHasCertHash := c.hasCertHash
	c.info = newInfo

	if newInfo.Security == panel.Tls {
		if err := c.requestCertLocked(); err != nil {
			c.restoreCertStateLocked(oldInfo, oldCertHash, oldHasCertHash)
			return fmt.Errorf("%w: request cert error: %w", errInboundPreserved, err)
		}
	}

	if err := core.ValidateCoreConfig(nil, []*panel.NodeInfo{newInfo}); err != nil {
		c.restoreCertStateLocked(oldInfo, oldCertHash, oldHasCertHash)
		return fmt.Errorf("%w: validate updated inbound error: %w", errInboundPreserved, err)
	}

	if newInfo.Security != panel.Tls {
		c.hasCertHash = false
	}

	if err := c.server.DelNode(c.tag); err != nil {
		c.restoreCertStateLocked(oldInfo, oldCertHash, oldHasCertHash)
		return fmt.Errorf("del old inbound error: %w", err)
	}

	var addErr error
	for attempt := 0; attempt < 3; attempt++ {
		if attempt > 0 {
			time.Sleep(50 * time.Millisecond)
		}
		addErr = c.server.AddNode(c.tag, newInfo)
		if addErr == nil {
			break
		}
		// Clean up any half-registered handler tag left in Xray-core InboundManager when Start() failed.
		_ = c.server.DelNode(c.tag)
	}
	if addErr != nil {
		if rbErr := c.rollbackInboundLocked(oldInfo, oldCertHash, oldHasCertHash, false); rbErr != nil {
			return fmt.Errorf("add updated inbound error: %w (rollback failed: %v)", addErr, rbErr)
		}
		return fmt.Errorf("%w: add updated inbound error: %w (rolled back to previous inbound)", errInboundPreserved, addErr)
	}

	if c.limiter != nil {
		c.limiter.SetNodeType(newInfo.Type)
	}
	if len(c.userList) > 0 {
		if _, err := c.server.AddUsers(&core.AddUsersParams{
			Tag:      c.tag,
			Users:    c.userList,
			NodeInfo: newInfo,
		}); err != nil {
			if rbErr := c.rollbackInboundLocked(oldInfo, oldCertHash, oldHasCertHash, true); rbErr != nil {
				return fmt.Errorf("re-add users error: %w (rollback failed: %v)", err, rbErr)
			}
			return fmt.Errorf("%w: re-add users error: %w (rolled back to previous inbound)", errInboundPreserved, err)
		}
	}

	if c.nodeInfoMonitorPeriodic != nil {
		c.nodeInfoMonitorPeriodic.UpdateInterval(newInfo.PullInterval)
	}
	if c.userReportPeriodic != nil {
		c.userReportPeriodic.UpdateInterval(newInfo.PushInterval)
	}
	if needsRenewTask(newInfo) {
		if c.renewCertPeriodic == nil {
			c.renewCertPeriodic = &task.Task{
				Name:     "renewCertTask",
				Interval: 24 * time.Hour,
				Execute:  c.renewCertTask,
				ReloadCh: c.server.ReloadCh,
			}
			_ = c.renewCertPeriodic.Start(true)
		}
	} else if c.renewCertPeriodic != nil {
		c.renewCertPeriodic.Close()
		c.renewCertPeriodic = nil
	}

	log.WithField("tag", c.tag).Info("Hot-reloaded single node inbound")
	return nil
}

// Close stops periodic tasks, flushes pending traffic, and removes the inbound handler.
func (c *Controller) Close() error {
	c.mu.Lock()
	nodeMonitor := c.nodeInfoMonitorPeriodic
	userReport := c.userReportPeriodic
	renewCert := c.renewCertPeriodic
	c.nodeInfoMonitorPeriodic = nil
	c.userReportPeriodic = nil
	c.renewCertPeriodic = nil
	c.mu.Unlock()

	if nodeMonitor != nil {
		nodeMonitor.Close()
	}
	if userReport != nil {
		userReport.Close()
	}
	if renewCert != nil {
		renewCert.Close()
	}

	c.mu.Lock()
	canFlush := c.server != nil && c.limiter != nil
	c.mu.Unlock()

	if canFlush {
		flushCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = c.flushTraffic(flushCtx)
		cancel()
	}

	c.mu.Lock()
	tag := c.tag
	srv := c.server
	c.server = nil
	c.limiter = nil
	c.mu.Unlock()

	if tag != "" {
		limiter.DeleteLimiter(tag)
	}
	if srv == nil || tag == "" {
		return nil
	}
	err := srv.DelNode(tag)
	if err != nil {
		return fmt.Errorf("del node error: %s", err)
	}
	return nil
}
