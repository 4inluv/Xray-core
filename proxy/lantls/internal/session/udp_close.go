package session

import (
	"context"
	"errors"
	"net"
	"time"

	"github.com/xtls/xray-core/proxy/lantls/internal/metrics"
	"github.com/xtls/xray-core/proxy/lantls/internal/protocol"
)

// A generation is (authenticated session, monotonically allocated odd ID).
// Close and ACK share the original per-ID FIFO. Neither carries a destination
// or a second ID, and neither can reach a TCP FIN/RST handler.
const udpCloseAckTimeout = 3 * time.Second

var ErrUDPCloseUnconfirmed = errors.New("UDP socket release not confirmed")

func (s *Session) udpCloseEnabled(role udpManagerRole) bool {
	return s != nil && s.udpCloseRole.Load() == uint32(role)
}

// Called with Session.mu, after marking the association closed. A Send that
// passed the queue's final done check already owns queue.mu, so CLOSE lands
// after it. All other concurrent sends wake up and fail without enqueueing.
// Control enqueue is bounded and never waits for transport I/O or queue space.
func (s *Session) closeClientUDPLocked(id uint32) {
	s.clientUDP--
	defer s.notifyPoolLocked()
	if s.closed || !s.udpCloseEnabled(udpRoleClient) {
		return
	}
	if err := s.sendFrame(s.ctx, &protocol.Frame{Command: protocol.CmdUDPClose, StreamID: id}); err != nil {
		s.udpUnconfirmed++
		return
	}
	if s.udpWaiting == nil {
		s.udpWaiting = make(map[uint32]*time.Timer)
	}
	// Transfer the active slot to an outstanding close without making
	// space visible. An ACK cannot race publication under Session.mu.
	s.udpWaiting[id] = time.AfterFunc(udpCloseAckTimeout, func() { s.endUDPClose(id, false) })
}

// Unknown, duplicate and late ACKs never change capacity. A failed close
// leaves one charged slot and quarantines this transport for new UDP.
// Existing streams continue on it. Never replay a datagram,
// close an unrelated stream, or assume the peer reclaimed the socket.
func (s *Session) endUDPClose(id uint32, confirmed bool) {
	s.mu.Lock()
	timer := s.udpWaiting[id]
	if timer != nil {
		delete(s.udpWaiting, id)
		timer.Stop()
		if !confirmed {
			s.udpUnconfirmed++
		}
		s.notifyPoolLocked()
	}
	s.mu.Unlock()
	if timer != nil {
		s.wakeDrain()
	}
}

// The direct manager API has no pool to wait for an ACK. Wait only for a
// pending handoff, with no locks held and the same deadline as OpenUDP.
// A pool reservation, by contrast, is never held while waiting here.
func (m *UDPManager) retryAfterUDPClose(ctx context.Context, target protocol.Address) (*UDPAssociation, error) {
	ctx, cancel := context.WithTimeout(ctx, udpAcquireTimeout)
	defer cancel()
	s := m.session
	for {
		s.mu.Lock()
		_, err := s.admissionLocked()
		if err == ErrSessionCapacity && len(s.udpWaiting) != 0 {
			if s.udpSlotChanged == nil {
				s.udpSlotChanged = make(chan struct{})
			}
			wake := s.udpSlotChanged
			s.mu.Unlock()
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-m.ctx.Done():
				return nil, ErrUDPManagerClosed
			case <-wake:
			}
		} else {
			s.mu.Unlock()
			if err != nil {
				return nil, err
			}
		}
		assoc, err := m.openClient(ctx, target, nil)
		if err != ErrSessionCapacity {
			return assoc, err
		}
	}
}

func (s *Session) canFinishWrites() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.streams) == 0 && len(s.udpWaiting) == 0
}

func (s *Session) handleUDPCloseFrame(f *protocol.Frame) error {
	if err := f.Validate(s.frameCeilingValue()); err != nil {
		return err
	}
	// Even IDs, wrong directions and unnegotiated frames have no
	// authority. A syntactically valid control must never reset TCP.
	if f.StreamID&1 == 0 {
		return nil
	}
	if f.Command == protocol.CmdUDPCloseAck {
		if s.udpCloseEnabled(udpRoleClient) {
			s.endUDPClose(f.StreamID, true)
		}
		return nil
	}
	if s.udpCloseEnabled(udpRoleServer) {
		if m := s.udpManager.Load(); m != nil && m.role == udpRoleServer {
			m.closeInbound(f.StreamID)
		}
	}
	return nil
}

// Two bits per possible client ID, allocated only after the first accepted
// UDP frame. The negotiated lifetime budget bounds the table (128 bytes
// at the default 512 IDs, 250000 bytes at the protocol maximum). An idle
// socket may be rebuilt after an ordinary read failure, a closed ID cannot.
const (
	udpUnknown byte = iota
	udpIdle
	udpActive
	udpRetired
)

func (s *Session) udpStateLocked(id uint32) byte {
	if id&1 == 0 || int(id>>3) >= len(s.udpStates) {
		return udpUnknown
	}
	return s.udpStates[id>>3] >> (id & 6) & 3
}

func (s *Session) setUDPStateLocked(id uint32, state byte) {
	if s.udpStates == nil {
		s.udpStates = make([]byte, (min(s.reuseLimit, int(MaxReuseLimit))+3)/4)
	}
	i, shift := id>>3, id&6
	s.udpStates[i] = s.udpStates[i]&^(3<<shift) | state<<shift
}

func (s *Session) validUDPGenerationLocked(id uint32) bool {
	if id&1 == 0 || int(id>>1) >= min(s.reuseLimit, int(MaxReuseLimit)) || s.streams[id] != nil {
		return false
	}
	_, tcp := s.retired[id]
	return !tcp
}

// Claim before starting DNS so concurrent TCP SYNs, UDP workers and
// closing sockets cannot all acquire the same last slot. Lock order
// remains manager -> session, never the reverse.
//
// On failure the returned reason attributes the refusal to exactly
// one drop category: a retired generation, an invalid generation
// (even ID, beyond the negotiated reuse range, or owned by a TCP
// stream), the association ceiling, or the session-level admission
// failure mapped through udpDropReasonFor. The checks and the state
// transition happen in the same order and under the same locks as
// before; only the attribution is new.
func (m *UDPManager) claimInboundLocked(id uint32) (metrics.UDPDropReason, bool) {
	s := m.session
	if !s.udpCloseEnabled(udpRoleServer) {
		return 0, true
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	state := s.udpStateLocked(id)
	switch {
	case state == udpRetired:
		return metrics.UDPDropAssociationRetiring, false
	case !s.validUDPGenerationLocked(id):
		return metrics.UDPDropOversizedOrInvalid, false
	case m.maxAssociations > 0 && s.serverUDP >= m.maxAssociations:
		return metrics.UDPDropAssociationLimit, false
	case state == udpActive:
		// The generation is already claimed and its socket is being
		// created or torn down elsewhere.
		return metrics.UDPDropAssociationRetiring, false
	}
	if _, err := s.admissionLocked(); err != nil && !(err == ErrSessionReuseLimit && state == udpIdle) {
		return udpDropReasonFor(err), false
	}
	if state == udpUnknown {
		s.totalStreams++
	}
	s.serverUDP++
	s.setUDPStateLocked(id, udpActive)
	return 0, true
}

// A close for an unused ID is an idempotent no-op. ACK it without
// allocating state (a client may have opened but never sent). A TCP ID
// never receives an ACK. Duplicate CLOSEs cannot double-release a slot.
func (m *UDPManager) releaseInboundLocked(id uint32, retire bool) {
	s := m.session
	if !s.udpCloseEnabled(udpRoleServer) || m.closeErrors[id] {
		return
	}
	s.mu.Lock()
	if !s.validUDPGenerationLocked(id) {
		s.mu.Unlock()
		return
	}
	state := s.udpStateLocked(id)
	if state == udpActive {
		s.serverUDP--
		s.setUDPStateLocked(id, udpIdle)
	}
	if retire && state != udpUnknown {
		s.setUDPStateLocked(id, udpRetired)
	}
	s.mu.Unlock()
	if retire && !m.closed {
		// Loss of a control enqueue is covered by the client's deadline.
		// This stream's already-queued replies precede ACK in the FIFO.
		_ = s.sendFrame(m.ctx, &protocol.Frame{Command: protocol.CmdUDPCloseAck, StreamID: id})
	}
}

func (m *UDPManager) closeInbound(id uint32) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed || m.ctx.Err() != nil || m.closeErrors[id] {
		return
	}
	if d := m.dispatch[id]; d != nil {
		if d.closeAt.IsZero() {
			// Seal the FIFO, including an active initial dial. Only work
			// accepted before CLOSE may run within this shared deadline.
			d.closeAt = time.Now().Add(defaultUDPWriteTimeout)
			d.closeTimer = time.AfterFunc(defaultUDPWriteTimeout, d.cancel)
		}
		return
	}
	m.retireSocketLocked(id)
}

// A single reaper per manager closes idle sockets outside the shared
// reader. All entries, including blocked Close calls, continue to occupy
// serverUDP until completion. No goroutine is created for an unknown ID.
func (m *UDPManager) retireSocketLocked(id uint32) {
	if closing := m.retiring[id]; closing != nil {
		closing.confirm = true
		return
	}
	a := m.associations[id]
	if a == nil {
		m.releaseInboundLocked(id, true)
		return
	}
	a.mu.Lock()
	a.markClosedLocked()
	a.mu.Unlock()
	delete(m.associations, id)
	m.queueUDPRetireLocked(a, true)
}

type udpRetirement struct {
	association *UDPAssociation
	confirm     bool // protected by manager.mu, even during socket Close
}

func (m *UDPManager) queueUDPRetireLocked(a *UDPAssociation, confirm bool) {
	if m.retiring == nil {
		m.retiring = make(map[uint32]*udpRetirement)
	}
	m.retiring[a.streamID] = &udpRetirement{a, confirm}
	if len(m.retiring) == 1 {
		m.wg.Add(1)
		go m.reapUDP()
	}
}

// DNS can complete at the same time as the dispatch deadline. If a
// freshly dialed socket fails to close before registration, its owner
// must not acknowledge the close either. Called outside manager.mu.
func (m *UDPManager) discardUnpublished(id uint32, conn net.Conn) {
	if err := conn.Close(); err != nil && !errors.Is(err, net.ErrClosed) && m.session.udpCloseEnabled(udpRoleServer) {
		m.mu.Lock()
		m.markCloseErrorLocked(id)
		m.mu.Unlock()
	}
}

func (m *UDPManager) markCloseErrorLocked(id uint32) {
	if m.closeErrors == nil {
		m.closeErrors = make(map[uint32]bool)
	}
	m.closeErrors[id] = true
}

func (m *UDPManager) reapUDP() {
	defer m.wg.Done()
	for {
		m.mu.Lock()
		var item *udpRetirement
		for _, entry := range m.retiring {
			item = entry
			break
		}
		m.mu.Unlock()
		a := item.association
		err := a.abort()
		m.mu.Lock()
		delete(m.retiring, a.streamID)
		if err == nil || errors.Is(err, net.ErrClosed) {
			if m.dispatch[a.streamID] == nil {
				m.releaseInboundLocked(a.streamID, item.confirm)
			}
		} else {
			// No positive acknowledgement after uncertain local teardown.
			// Keep the failed ID charged and never reopen it on this session.
			m.markCloseErrorLocked(a.streamID)
		}
		last := len(m.retiring) == 0
		m.mu.Unlock()
		m.session.wakeDrain()
		if last {
			return
		}
	}
}
