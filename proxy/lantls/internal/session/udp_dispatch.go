package session

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/xtls/xray-core/proxy/lantls/internal/metrics"
	"github.com/xtls/xray-core/proxy/lantls/internal/protocol"
)

const (
	// Bound both concurrent DNS/socket operations and queued datagrams.
	// A worker exists only while its association has queued or active work.
	maxUDPDispatchWorkers  = 8
	maxUDPDispatchQueue    = 8
	defaultUDPWriteTimeout = 2 * time.Second
)

type udpDispatch struct {
	target      protocol.Address
	association *UDPAssociation // pin the first socket for this batch
	queue       [][]byte
	ctx         context.Context
	cancel      context.CancelFunc
	closeAt     time.Time // guarded by manager.mu
	closeTimer  *time.Timer
}

// dispatchFrame is called only by the session reader. Keep local server UDP
// I/O off the reader so a slow target cannot block unrelated TCP frames.
// Protocol validation (including an association's immutable target) is still
// synchronous and fatal where it was before.
func (s *Session) dispatchFrame(frame *protocol.Frame) error {
	if frame != nil && frame.Command == protocol.CmdUDP {
		if m := s.udpManager.Load(); m != nil && m.role == udpRoleServer {
			return m.enqueueServerDatagram(frame)
		}
	}
	return s.handleFrame(frame)
}

func (m *UDPManager) enqueueServerDatagram(frame *protocol.Frame) error {
	if frame == nil || frame.Command != protocol.CmdUDP || frame.StreamID == protocol.ControlStreamID {
		return ErrUDPInvalidFrame
	}
	// A payload that fails to decode is a protocol error, not a
	// drop: it is returned uncounted (see udpDropReasonFor).
	target, data, err := DecodeUDPDatagram(frame.Payload)
	if err != nil {
		return err
	}
	if m.oversized(len(data)) {
		m.session.counters.IncUDPDatagramDroppedReason(metrics.UDPDropOversizedOrInvalid, metrics.UDPDropRequest)
		return nil
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed || m.ctx.Err() != nil || m.drained != nil {
		m.session.counters.IncUDPDatagramDroppedReason(metrics.UDPDropSessionClosing, metrics.UDPDropRequest)
		return nil
	}
	id := frame.StreamID
	d := m.dispatch[id]
	if m.retiring[id] != nil || m.closeErrors[id] || (d != nil && !d.closeAt.IsZero()) {
		m.session.counters.IncUDPDatagramDroppedReason(metrics.UDPDropAssociationRetiring, metrics.UDPDropRequest)
		return nil
	}
	assoc := m.associations[id]
	if assoc != nil && !sameUDPAddress(assoc.target, target) {
		m.session.counters.IncUDPDatagramDroppedReason(metrics.UDPDropOversizedOrInvalid, metrics.UDPDropRequest)
		return ErrUDPAddressMismatch
	}
	if d != nil {
		if !sameUDPAddress(d.target, target) {
			m.session.counters.IncUDPDatagramDroppedReason(metrics.UDPDropOversizedOrInvalid, metrics.UDPDropRequest)
			return ErrUDPAddressMismatch
		}
		if len(d.queue) == maxUDPDispatchQueue {
			m.session.counters.IncUDPDatagramDroppedReason(metrics.UDPDropQueueFull, metrics.UDPDropRequest)
			return nil
		}
		d.queue = append(d.queue, append([]byte(nil), data...))
		return nil
	}
	if len(m.dispatch) >= maxUDPDispatchWorkers {
		m.session.counters.IncUDPDatagramDroppedReason(metrics.UDPDropWorkersFull, metrics.UDPDropRequest)
		return nil
	}
	if assoc == nil {
		switch {
		case m.atAssociationLimit():
			m.session.counters.IncUDPDatagramDroppedReason(metrics.UDPDropAssociationLimit, metrics.UDPDropRequest)
			return nil
		case time.Since(m.session.createdAt) >= m.session.maxLifetime:
			m.session.counters.IncUDPDatagramDroppedReason(metrics.UDPDropSessionClosing, metrics.UDPDropRequest)
			return nil
		case true:
			if reason, ok := m.claimInboundLocked(id); !ok {
				m.session.counters.IncUDPDatagramDroppedReason(reason, metrics.UDPDropRequest)
				return nil
			}
		}
	}
	if m.dispatch == nil {
		m.dispatch = make(map[uint32]*udpDispatch)
	}
	d = &udpDispatch{target: target, association: assoc, queue: [][]byte{append([]byte(nil), data...)}}
	d.ctx, d.cancel = context.WithCancel(m.ctx)
	m.dispatch[id] = d
	// Add under m.mu, so Close cannot start Wait concurrently with a new Add.
	m.wg.Add(1)
	go m.runUDPDispatch(id, d)
	return nil
}

func (m *UDPManager) runUDPDispatch(id uint32, d *udpDispatch) {
	defer m.wg.Done()
	for {
		m.mu.Lock()
		// A read failure or idle sweep can retire the socket while a
		// successful write is returning. Never redial for its backlog.
		if m.closed || d.ctx.Err() != nil || len(d.queue) == 0 ||
			(d.association != nil && m.associations[id] != d.association) {
			m.finishUDPDispatchLocked(id, d)
			m.mu.Unlock()
			m.session.wakeDrain()
			return
		}
		data := d.queue[0]
		d.queue[0] = nil
		d.queue = d.queue[1:]
		m.mu.Unlock()

		var err error
		if d.association == nil {
			d.association, err = m.createServerAssociationContext(d.ctx, id, d.target)
		}
		if err == nil {
			// CLOSE may have arrived during DNS. Bound the remainder of
			// this entire batch, not each datagram independently.
			m.mu.RLock()
			closeAt := d.closeAt
			m.mu.RUnlock()
			err = d.ctx.Err()
			if err == nil {
				err = d.association.writeDatagramUntil(data, closeAt)
			}
			if err != nil {
				m.removeAssociation(d.association)
			}
		}
		clear(data)
		if err != nil {
			m.session.counters.IncUDPDatagramDroppedReason(m.dispatchDropReason(err), metrics.UDPDropRequest)
			// This should be impossible for a normal wire caller (the
			// queue binds the target), but preserve protocol-error semantics.
			if errors.Is(err, ErrUDPAddressMismatch) {
				m.session.fail(fmt.Errorf("UDP dispatch: %w", err))
			}
			// Do not replay queued datagrams after a failed dial or write.
			// They may be stale; a later arriving datagram can start fresh.
			m.mu.Lock()
			m.finishUDPDispatchLocked(id, d)
			m.mu.Unlock()
			m.session.wakeDrain()
			return
		} else {
			m.session.counters.IncUDPDatagramsReceived()
		}
	}
}

// dispatchDropReason attributes a failed dispatch worker step. A
// context error means the batch was cut short externally: the
// manager context when the whole session is going away, otherwise
// the per-dispatch context, which only the CLOSE seal cancels.
// Every other failure shares the HandleFrame classification.
func (m *UDPManager) dispatchDropReason(err error) metrics.UDPDropReason {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		if m.ctx.Err() != nil {
			return metrics.UDPDropSessionClosing
		}
		return metrics.UDPDropAssociationRetiring
	}
	return udpDropReasonFor(err)
}

// finishUDPDispatchLocked accounts for abandoned queued datagrams and
// releases their buffers. Caller holds m.mu.
func (m *UDPManager) finishUDPDispatchLocked(id uint32, d *udpDispatch) {
	for _, data := range d.queue {
		clear(data)
		m.session.counters.IncUDPDatagramDroppedReason(metrics.UDPDropBacklogDiscarded, metrics.UDPDropRequest)
	}
	d.queue = nil
	delete(m.dispatch, id)
	if d.closeTimer != nil {
		d.closeTimer.Stop()
	}
	d.cancel()
	if !d.closeAt.IsZero() && !m.closed {
		m.retireSocketLocked(id)
	} else if m.associations[id] == nil && m.retiring[id] == nil {
		m.releaseInboundLocked(id, false)
	}
	if len(m.dispatch) == 0 && m.drained != nil {
		close(m.drained)
	}
}

// On a frame-boundary EOF the sole reader can no longer submit new work.
// Wait for accepted writes, not idle sockets or replies. Limit the entire
// batch to one write deadline. Close and transport failures still cancel it.
func (m *UDPManager) drainOnEOF() {
	if m == nil || m.role != udpRoleServer {
		return
	}
	m.mu.Lock()
	if m.closed || len(m.dispatch) == 0 {
		m.mu.Unlock()
		return
	}
	if m.drained == nil {
		m.drained = make(chan struct{})
	}
	drained := m.drained
	m.mu.Unlock()
	timer := time.NewTimer(defaultUDPWriteTimeout)
	defer timer.Stop()
	select {
	case <-drained:
	case <-m.ctx.Done():
	case <-timer.C:
	}
}

// hasWork includes in-flight UDP jobs, not just established sockets. The
// session drain must not finish in the gap between dequeue and socket creation.
func (m *UDPManager) hasWork() bool {
	if m == nil {
		return false
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.associations) != 0 || len(m.dispatch) != 0 || len(m.retiring) != 0
}
