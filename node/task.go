package node

import (
	"context"
	"errors"
	"reflect"
	"time"

	log "github.com/sirupsen/logrus"
	panel "github.com/wyx2685/v2node/api/v2board"
	"github.com/wyx2685/v2node/common/task"
	vCore "github.com/wyx2685/v2node/core"
)

func (c *Controller) startTasks(node *panel.NodeInfo) {
	c.nodeInfoMonitorPeriodic = &task.Task{
		Name:     "nodeInfoMonitor",
		Interval: node.PullInterval,
		Execute:  c.nodeInfoMonitor,
		ReloadCh: c.server.ReloadCh,
	}
	c.userReportPeriodic = &task.Task{
		Name:     "reportUserTrafficTask",
		Interval: node.PushInterval,
		Execute:  c.reportUserTrafficTask,
		ReloadCh: c.server.ReloadCh,
	}
	log.WithField("tag", c.tag).Info("Start monitor node status")
	_ = c.nodeInfoMonitorPeriodic.Start(false)
	log.WithField("tag", c.tag).Info("Start report node status")
	_ = c.userReportPeriodic.Start(false)
	if needsRenewTask(node) {
		c.renewCertPeriodic = &task.Task{
			Name:     "renewCertTask",
			Interval: time.Hour * 24,
			Execute:  c.renewCertTask,
			ReloadCh: c.server.ReloadCh,
		}
		log.WithField("tag", c.tag).Info("Start renew cert")
		_ = c.renewCertPeriodic.Start(true)
	}
}

func (c *Controller) triggerFullReload() {
	if c.server != nil && c.server.ReloadCh != nil {
		select {
		case c.server.ReloadCh <- struct{}{}:
		default:
		}
	} else {
		log.Error("Reload channel is nil")
	}
}

func (c *Controller) nodeInfoMonitor(ctx context.Context) error {
	// 1. Check panel node config changes outside controller mutex
	newN, err := c.apiClient.GetNodeInfo(ctx)
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return err
		}
		log.WithFields(log.Fields{
			"tag": c.tag,
			"err": err,
		}).Error("Get node info failed")
		return nil
	}
	if newN != nil {
		log.WithField("tag", c.tag).Info("Got updated node info")
		c.mu.Lock()
		canHotReload := c.info != nil && c.info.Common != nil && newN.Common != nil && newN.Tag == c.tag && reflect.DeepEqual(c.info.Common.Routes, newN.Common.Routes)
		var hotErr error
		if canHotReload {
			hotErr = c.reloadInboundLocked(newN)
		}
		c.mu.Unlock()

		if !canHotReload {
			c.apiClient.ResetNodeETag()
			c.triggerFullReload()
			return nil
		}
		if hotErr != nil {
			c.apiClient.ResetNodeETag()
			if errors.Is(hotErr, errInboundPreserved) {
				log.WithFields(log.Fields{"tag": c.tag, "err": hotErr}).Error("Single-node hot reload failed; keeping previous inbound active")
				return nil
			}
			log.WithFields(log.Fields{"tag": c.tag, "err": hotErr}).Warn("Single-node hot reload and rollback failed, triggering full reload")
			c.triggerFullReload()
			return nil
		}
	} else {
		log.WithField("tag", c.tag).Debug("Node info no change")
		// 2. Detect external certificate updates on disk (e.g. file/dns/http cert replacement)
		c.mu.Lock()
		if c.checkCertFileUpdatedLocked() {
			log.WithField("tag", c.tag).Info("Detected on-disk certificate update, reloading inbound")
			c.reloadCertInboundLocked()
		}
		c.mu.Unlock()
	}

	// 3. Check user list updates (distinguishing HTTP 304 from 200 OK empty list)
	var newU []panel.UserInfo
	pulledUsers, err := c.apiClient.GetUserList(ctx)
	if err != nil {
		if errors.Is(err, panel.ErrUserListNotModified) {
			log.WithField("tag", c.tag).Debug("User list no change (304)")
		} else if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return err
		} else {
			log.WithFields(log.Fields{
				"tag": c.tag,
				"err": err,
			}).Error("Get user list failed")
			return nil
		}
	} else {
		if pulledUsers == nil {
			pulledUsers = make([]panel.UserInfo, 0)
		}
		newU = pulledUsers
	}

	// 4. Refresh panel alive list independently so DeviceLimit stays accurate even when user list is 304
	newA, aliveErr := c.apiClient.GetUserAlive(ctx)
	if aliveErr != nil {
		if errors.Is(aliveErr, context.Canceled) || errors.Is(aliveErr, context.DeadlineExceeded) {
			return aliveErr
		}
		log.WithFields(log.Fields{
			"tag": c.tag,
			"err": aliveErr,
		}).Warn("Get alive list failed, keeping previous alive cache")
	} else if newA != nil {
		c.limiter.SetAliveList(newA)
	}

	if newU == nil {
		return nil
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	deleted, added, modified := compareUserList(c.userList, newU)
	if len(deleted) == 0 && len(added) == 0 && len(modified) == 0 {
		c.userList = newU
		return nil
	}

	// Update limiter BEFORE removing users from inbound so kicked/reset users cannot race new streams
	c.limiter.UpdateUser(c.tag, added, deleted, modified)

	if len(deleted) > 0 {
		if err = c.server.DelUsers(deleted, c.tag, c.info); err != nil {
			c.apiClient.ResetUserETag()
			log.WithFields(log.Fields{
				"tag": c.tag,
				"err": err,
			}).Error("Delete users failed")
			return nil
		}
	}
	if len(added) > 0 {
		if _, err = c.server.AddUsers(&vCore.AddUsersParams{
			Tag:      c.tag,
			NodeInfo: c.info,
			Users:    added,
		}); err != nil {
			c.apiClient.ResetUserETag()
			log.WithFields(log.Fields{
				"tag": c.tag,
				"err": err,
			}).Error("Add users failed")
			return nil
		}
	}
	c.userList = newU
	log.WithField("tag", c.tag).Infof("%d user deleted, %d user added, %d user modified", len(deleted), len(added), len(modified))
	return nil
}
