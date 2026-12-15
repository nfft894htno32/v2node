package dispatcher

import (
	"net"
	sync "sync"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
)

type ManagedWriter struct {
	writer         buf.Writer
	downlinkReader buf.Reader
	downlinkWriter buf.Writer
	conn           net.Conn
	manager        *LinkManager
	releaseOnce    sync.Once
	onRelease      func()
}

func (w *ManagedWriter) Release() {
	if w == nil {
		return
	}
	w.releaseOnce.Do(func() {
		if w.onRelease != nil {
			w.onRelease()
		}
	})
}

func (w *ManagedWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	return w.writer.WriteMultiBuffer(mb)
}

func (w *ManagedWriter) Close() error {
	if w.manager != nil {
		w.manager.RemoveWriter(w)
	}
	w.Release()
	return common.Close(w.writer)
}

func (w *ManagedWriter) Interrupt() {
	if w.manager != nil {
		w.manager.RemoveWriter(w)
	}
	w.Release()
	common.Interrupt(w.writer)
}

type managedDownlinkWriter struct {
	writer  buf.Writer
	managed *ManagedWriter
}

func (w *managedDownlinkWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	return w.writer.WriteMultiBuffer(mb)
}

func (w *managedDownlinkWriter) Close() error {
	if w.managed != nil {
		if w.managed.manager != nil {
			w.managed.manager.RemoveWriter(w.managed)
		}
		w.managed.Release()
	}
	return common.Close(w.writer)
}

func (w *managedDownlinkWriter) Interrupt() {
	if w.managed != nil {
		if w.managed.manager != nil {
			w.managed.manager.RemoveWriter(w.managed)
		}
		w.managed.Release()
	}
	common.Interrupt(w.writer)
}

type LinkManager struct {
	links  map[*ManagedWriter]buf.Reader
	mu     sync.RWMutex
	closed bool
}

func NewLinkManager() *LinkManager {
	return &LinkManager{
		links: make(map[*ManagedWriter]buf.Reader),
	}
}

func (m *LinkManager) AddLink(writer *ManagedWriter, reader buf.Reader) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return false
	}
	if m.links == nil {
		m.links = make(map[*ManagedWriter]buf.Reader)
	}
	m.links[writer] = reader
	return true
}

func (m *LinkManager) RemoveWriter(writer *ManagedWriter) {
	m.mu.Lock()
	if !m.closed {
		delete(m.links, writer)
		if len(m.links) == 0 {
			m.links = nil
		}
	}
	m.mu.Unlock()
	writer.Release()
}

func (m *LinkManager) CloseAll() {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return
	}
	m.closed = true

	links := m.links
	m.links = nil
	m.mu.Unlock()

	for w, r := range links {
		w.Release()
		common.Interrupt(w.writer)
		common.Interrupt(r)
		if w.downlinkWriter != nil {
			common.Interrupt(w.downlinkWriter)
		}
		if w.downlinkReader != nil {
			common.Interrupt(w.downlinkReader)
		}
		if w.conn != nil {
			_ = w.conn.Close()
		}
	}
}
