package conf

import (
	"fmt"
	"path/filepath"
	"time"

	"github.com/fsnotify/fsnotify"
	log "github.com/sirupsen/logrus"
)

func (p *Conf) Watch(filePath string, reload func()) error {
	absPath, err := filepath.Abs(filePath)
	if err != nil {
		absPath = filepath.Clean(filePath)
	} else {
		absPath = filepath.Clean(absPath)
	}
	watchDir := filepath.Dir(absPath)

	watcher, err := fsnotify.NewWatcher()
	if err != nil {
		return fmt.Errorf("new watcher error: %s", err)
	}
	if err = watcher.Add(watchDir); err != nil {
		_ = watcher.Close()
		return fmt.Errorf("watch config dir error: %s", err)
	}

	go func() {
		defer watcher.Close()
		var debounceTimer *time.Timer
		var timerCh <-chan time.Time

		for {
			select {
			case e, ok := <-watcher.Events:
				if !ok {
					return
				}
				if filepath.Clean(e.Name) != absPath {
					continue
				}
				if !e.Has(fsnotify.Write) && !e.Has(fsnotify.Create) && !e.Has(fsnotify.Rename) {
					continue
				}
				if debounceTimer == nil {
					debounceTimer = time.NewTimer(2 * time.Second)
					timerCh = debounceTimer.C
				} else {
					if !debounceTimer.Stop() {
						select {
						case <-debounceTimer.C:
						default:
						}
					}
					debounceTimer.Reset(2 * time.Second)
				}
			case <-timerCh:
				timerCh = nil
				debounceTimer = nil
				log.Info("Config file changed, validating before reload...")
				candidate := New()
				if err := candidate.LoadFromPath(absPath); err != nil {
					log.WithField("err", err).Warn("Ignore invalid config change")
					continue
				}
				reload()
			case err, ok := <-watcher.Errors:
				if !ok {
					return
				}
				if err != nil {
					log.WithField("err", err).Warn("File watcher error")
				}
			}
		}
	}()

	return nil
}
