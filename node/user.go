package node

import (
	"context"
	"errors"

	log "github.com/sirupsen/logrus"
	panel "github.com/wyx2685/v2node/api/v2board"
)

func (c *Controller) reportUserTrafficTask(ctx context.Context) error {
	return c.flushTraffic(ctx)
}

func (c *Controller) flushTraffic(ctx context.Context) error {
	c.mu.Lock()
	var reportmin = 0
	var devicemin = 0
	if c.info != nil && c.info.Common != nil && c.info.Common.BaseConfig != nil {
		reportmin = c.info.Common.BaseConfig.NodeReportMinTraffic
		devicemin = c.info.Common.BaseConfig.DeviceOnlineMinTraffic
	}
	tag := c.tag
	srv := c.server
	lim := c.limiter
	prevUIDs := c.prevReportedUIDs
	c.mu.Unlock()

	if srv == nil || lim == nil {
		return nil
	}

	userTraffic, rollbacks, _ := srv.GetUserTrafficSlice(tag, reportmin)
	windowBytes := srv.ConsumeWindowTraffic(tag)

	if len(userTraffic) > 0 {
		if err := c.apiClient.ReportUserTraffic(ctx, userTraffic); err != nil {
			srv.RollbackUserTraffic(tag, rollbacks)
			log.WithFields(log.Fields{
				"tag": tag,
				"err": err,
			}).Warn("Report user traffic failed, rolled back counters")
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				return err
			}
		} else {
			log.WithField("tag", tag).Infof("Report %d users traffic", len(userTraffic))
		}
	}

	if onlineDevice, err := lim.GetOnlineDevice(); err != nil {
		log.WithFields(log.Fields{
			"tag": tag,
			"err": err,
		}).Info("Get online device failed")
	} else {
		minOnlineBytes := int64(devicemin) * 1000
		data := make(map[int][]string)
		nextReportedUIDs := make(map[int]struct{})
		reportedCount := 0
		for _, online := range *onlineDevice {
			if minOnlineBytes > 0 && windowBytes[online.UID] < minOnlineBytes {
				continue
			}
			data[online.UID] = append(data[online.UID], online.IP)
			nextReportedUIDs[online.UID] = struct{}{}
			reportedCount++
		}
		// Actively clear panel alive_ip slot for users who became offline since previous cycle
		for uid := range prevUIDs {
			if _, stillOnline := data[uid]; !stillOnline {
				data[uid] = []string{}
			}
		}

		if len(data) != 0 {
			if err := c.apiClient.ReportNodeOnlineUsers(ctx, &data); err != nil {
				log.WithFields(log.Fields{
					"tag": tag,
					"err": err,
				}).Info("Report online users failed")
				if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
					return err
				}
			} else {
				c.mu.Lock()
				c.prevReportedUIDs = nextReportedUIDs
				c.mu.Unlock()
			}
		} else {
			c.mu.Lock()
			c.prevReportedUIDs = nextReportedUIDs
			c.mu.Unlock()
		}
		if len(*onlineDevice) > 0 || reportedCount > 0 {
			log.WithField("tag", tag).Infof("Total %d online users, %d Reported", len(*onlineDevice), reportedCount)
		}
	}

	return nil
}

func compareUserList(old, new []panel.UserInfo) (deleted, added, modified []panel.UserInfo) {
	oldMap := make(map[string]panel.UserInfo, len(old))
	for _, u := range old {
		oldMap[u.Uuid] = u
	}

	for _, u := range new {
		if o, ok := oldMap[u.Uuid]; !ok {
			added = append(added, u)
		} else {
			if o.Id != u.Id || o.SpeedLimit != u.SpeedLimit || o.DeviceLimit != u.DeviceLimit {
				modified = append(modified, u)
			}
			delete(oldMap, u.Uuid)
		}
	}

	for _, o := range oldMap {
		deleted = append(deleted, o)
	}

	return deleted, added, modified
}
