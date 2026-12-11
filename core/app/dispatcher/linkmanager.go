package dispatcher

import (
	"net"
	sync "sync"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
)

type ManagedWriter struct {
	writer  buf.Writer
	conn    net.Conn
	manager *LinkManager
}

func (w *ManagedWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	return w.writer.WriteMultiBuffer(mb)
}

func (w *ManagedWriter) Close() error {
	if w.manager != nil {
		w.manager.RemoveWriter(w)
	}
	return common.Close(w.writer)
}

func (w *ManagedWriter) Interrupt() {
	if w.manager != nil {
		w.manager.RemoveWriter(w)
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
	defer m.mu.Unlock()
	if !m.closed {
		delete(m.links, writer)
		if len(m.links) == 0 {
			m.links = nil
		}
	}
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
		common.Interrupt(w.writer)
		common.Interrupt(r)
		if w.conn != nil {
			_ = w.conn.Close()
		}
	}
}
