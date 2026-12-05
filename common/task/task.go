package task

import (
	"context"
	"errors"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"
)

type Task struct {
	Name     string
	Interval time.Duration
	Execute  func(context.Context) error
	Access   sync.RWMutex
	Running  bool
	ReloadCh chan struct{}
	Stop     chan struct{}
	cancel   context.CancelFunc
}

func (t *Task) effectiveInterval() time.Duration {
	t.Access.RLock()
	interval := t.Interval
	t.Access.RUnlock()
	if interval <= 0 {
		return 60 * time.Second
	}
	return interval
}

func (t *Task) UpdateInterval(interval time.Duration) {
	if interval <= 0 {
		interval = 60 * time.Second
	}
	t.Access.Lock()
	t.Interval = interval
	t.Access.Unlock()
}

func (t *Task) Start(first bool) error {
	t.Access.Lock()
	if t.Running {
		t.Access.Unlock()
		return nil
	}
	t.Running = true
	stopCh := make(chan struct{})
	t.Stop = stopCh
	baseCtx, cancel := context.WithCancel(context.Background())
	t.cancel = cancel
	t.Access.Unlock()

	go func() {
		interval := t.effectiveInterval()
		timer := time.NewTimer(interval)
		defer timer.Stop()

		if first {
			if err := t.executeOnce(baseCtx, interval); err != nil {
				return
			}
			interval = t.effectiveInterval()
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			timer.Reset(interval)
		}

		for {
			select {
			case <-timer.C:
			case <-stopCh:
				return
			}

			if err := t.executeOnce(baseCtx, interval); err != nil {
				if baseCtx.Err() == nil {
					log.Errorf("Task %s execution error: %v", t.Name, err)
				}
				return
			}

			interval = t.effectiveInterval()
			timer.Reset(interval)
		}
	}()

	return nil
}

func (t *Task) executeOnce(baseCtx context.Context, interval time.Duration) error {
	timeout := min(3*interval, 5*time.Minute)
	if timeout < 15*time.Second {
		timeout = 15 * time.Second
	}
	ctx, cancel := context.WithTimeout(baseCtx, timeout)
	defer cancel()

	err := t.Execute(ctx)
	if err == nil {
		return nil
	}
	if baseCtx.Err() != nil {
		return baseCtx.Err()
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		log.Warnf("Task %s execution timed out, will retry next interval", t.Name)
		return nil
	}
	return err
}

func (t *Task) safeStop() {
	t.Access.Lock()
	if t.Running {
		t.Running = false
		if t.cancel != nil {
			t.cancel()
			t.cancel = nil
		}
		close(t.Stop)
	}
	t.Access.Unlock()
}

func (t *Task) Close() {
	t.safeStop()
	log.Warningf("Task %s stopped", t.Name)
}
