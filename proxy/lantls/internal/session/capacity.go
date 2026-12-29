package session

import (
	"context"
	"time"

	"github.com/xtls/xray-core/proxy/lantls/internal/protocol"
)

// Client admission is serialized by Session.mu. Pool.mu and UDPManager.mu
// may each precede Session.mu, never the other way around. A session does
// not need to lock its UDP manager to count occupied client slots.
func (s *Session) admissionLocked() (int, error) {
	pending, limit := 0, s.maxStreams
	if e := s.poolEntry; e != nil {
		pending = int(e.reservations.Load())
		limit = min(limit, e.limit)
	}
	used := len(s.streams) + s.clientUDP + len(s.udpWaiting) + s.udpUnconfirmed + s.serverUDP + pending
	switch {
	case s.closed:
		return used, ErrSessionClosed
	case s.draining.Load() || time.Since(s.createdAt) >= s.maxLifetime:
		return used, ErrSessionExpired
	case used >= limit:
		return used, ErrSessionCapacity
	case s.totalStreams+pending >= s.reuseLimit:
		return used, ErrSessionReuseLimit
	}
	return used, nil
}

// reuseBudget reports the session's negotiated cumulative stream
// budget and how much of it admission would charge against: the
// consumed total plus this pool entry's pending reservations, the
// same terms admissionLocked enforces. ok is false for a closed,
// draining or lifetime-expired session, whose remaining budget is
// unusable.
func (s *Session) reuseBudget() (limit, used int, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.draining.Load() || time.Since(s.createdAt) >= s.maxLifetime {
		return 0, 0, false
	}
	used = s.totalStreams
	if e := s.poolEntry; e != nil {
		used += int(e.reservations.Load())
	}
	return s.reuseLimit, used, true
}

// A pool reservation is consumed exactly once, even on failure. The caller
// registers the TCP or UDP stream before releasing Session.mu. A SYN waiting
// for its reply is already a stream and no longer a reservation.
func (s *Session) allocateIDLocked(ctx context.Context, reservation *sessionEntry) (uint32, error) {
	if reservation != nil {
		reservation.releaseLocked()
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if _, err := s.admissionLocked(); err != nil {
		return 0, err
	}
	id := s.nextStreamID
	if id == 0 || id > protocol.MaxStreamID-2 {
		return 0, ErrStreamIDExhausted
	}
	s.nextStreamID += 2
	s.totalStreams++
	return id, nil
}

// All mutations of reservations are under the owning session's lock.
// The atomic read is also used by the pool's diagnostic counter.
func (e *sessionEntry) reserveLocked() error {
	if _, err := e.session.admissionLocked(); err != nil {
		return err
	}
	e.reservations.Add(1)
	e.lastUsed.Store(time.Now().UnixNano())
	return nil
}

func (e *sessionEntry) reserve() error {
	e.session.mu.Lock()
	defer e.session.mu.Unlock()
	return e.reserveLocked()
}

func (e *sessionEntry) releaseLocked() {
	if e.reservations.Load() > 0 {
		e.reservations.Add(-1)
		e.session.notifyPoolLocked()
	}
}

// Wake acquisition without taking Pool.mu from inside the session lock.
func (s *Session) notifyPoolLocked() {
	if s.udpSlotChanged != nil {
		close(s.udpSlotChanged)
		s.udpSlotChanged = nil
	}
	if e := s.poolEntry; e != nil {
		e.lastUsed.Store(time.Now().UnixNano())
		select {
		case e.notify <- struct{}{}:
		default:
		}
	}
}
