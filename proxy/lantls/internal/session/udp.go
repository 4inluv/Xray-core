package session

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/xtls/xray-core/proxy/lantls/internal/egress"
	"github.com/xtls/xray-core/proxy/lantls/internal/metrics"
	"github.com/xtls/xray-core/proxy/lantls/internal/protocol"
)

const (
	DefaultUDPIdleTimeout = 60 * time.Second
	MaxUDPDatagramSize    = 65507
	DefaultUDPQueueSize   = 64
	UDPReadBufferSize     = MaxUDPDatagramSize
)

var (
	ErrUDPManagerClosed = errors.New(
		"UDP manager is closed",
	)

	ErrUDPAssociationClosed = errors.New(
		"UDP association is closed",
	)

	ErrUDPInvalidFrame = errors.New(

		"invalid UDP frame",
	)

	ErrUDPInvalidDatagram = errors.New(
		"invalid UDP datagram",
	)

	ErrUDPAddressMismatch = errors.New(
		"UDP destination address mismatch",
	)

	ErrUDPAssociationExists = errors.New(
		"UDP association already exists",
	)

	ErrUDPAssociationNotFound = errors.New(
		"UDP association not found",
	)

	ErrUDPQueueFull = errors.New(
		"UDP receive queue is full",
	)
)

type udpManagerRole uint8

const (
	udpRoleServer udpManagerRole = iota + 1
	udpRoleClient
)

// UDPManager manages UDP associations multiplexed over a Session.
type UDPManager struct {
	session *Session

	role            udpManagerRole
	idleTimeout     time.Duration
	maxAssociations int
	maxDatagramSize int

	ctx    context.Context
	cancel context.CancelFunc

	mu sync.RWMutex

	associations map[uint32]*UDPAssociation
	// dispatch is bounded per session and initialized lazily on first use.
	dispatch    map[uint32]*udpDispatch
	drained     chan struct{} // sealed on peer EOF, closed when dispatch is empty
	retiring    map[uint32]*udpRetirement
	closeErrors map[uint32]bool

	closed bool

	closeOnce sync.Once
	wg        sync.WaitGroup
}

// UDPAssociation represents one UDP destination mapped to one
// logical stream ID.
//
// Server-side associations own a connected UDP socket.
//
// Client-side associations receive returned datagrams through
// the recv channel.
type UDPAssociation struct {
	manager *UDPManager

	streamID uint32
	target   protocol.Address

	conn net.Conn

	recv chan []byte

	mu sync.RWMutex

	closed bool
	done   chan struct{} // guarded by mu; closed exactly once

	lastActivity time.Time

	writeMu sync.Mutex

	closeOnce sync.Once

	// abortOnce is separate from closeOnce: Close() calls
	// removeAssociation, which calls abort(); sharing one
	// sync.Once across that nested call deadlocks (found by
	// udp_panic_regression_test.go, 2026-12-18).
	abortOnce sync.Once
	abortErr  error
}

// NewUDPServerManager creates a server-side UDP forwarding manager.
func NewUDPServerManager(
	session *Session,
	idleTimeout time.Duration,
) (*UDPManager, error) {
	return newUDPManager(
		session,
		udpRoleServer,
		idleTimeout,
	)
}

// NewUDPClientManager returns the session-owned client manager. SOCKS5
// relays share it and must close only their own associations. The first
// caller supplies the idle timeout for explicit manager-wide sweeps.
func NewUDPClientManager(
	session *Session,
	idleTimeout time.Duration,
) (*UDPManager, error) {
	return newUDPManager(
		session,
		udpRoleClient,
		idleTimeout,
	)
}

// newUDPManager initializes the manager.
func newUDPManager(
	session *Session,
	role udpManagerRole,
	idleTimeout time.Duration,
) (*UDPManager, error) {
	if session == nil {
		return nil, errors.New(

			"UDP session cannot be nil",
		)
	}

	if idleTimeout <= 0 {
		return nil, errors.New(
			"UDP idle timeout must be positive",
		)
	}

	if role != udpRoleServer &&
		role != udpRoleClient {
		return nil, errors.New(
			"invalid UDP manager role",
		)
	}

	session.mu.Lock()
	defer session.mu.Unlock()
	if session.closed {
		return nil, ErrSessionClosed
	}
	if session.draining.Load() || time.Since(session.createdAt) >= session.maxLifetime {
		return nil, ErrSessionExpired
	}
	if negotiated := session.udpCloseRole.Load(); negotiated != 0 && negotiated != uint32(role) {
		return nil, errors.New("UDP manager role differs from negotiated session role")
	}
	if current := session.udpManager.Load(); current != nil {
		if current.role != role {
			return nil, errors.New("session already has a different UDP manager role")
		}
		if current.ctx.Err() != nil {
			return nil, ErrUDPManagerClosed
		}
		return current, nil
	}
	ctx, cancel := context.WithCancel(session.ctx)

	manager := &UDPManager{
		session:     session,
		role:        role,
		idleTimeout: idleTimeout,

		ctx:    ctx,
		cancel: cancel,

		associations: make(
			map[uint32]*UDPAssociation,
		),
	}

	// Route incoming CmdUDP frames for this session to this
	// manager. Without this, responses are silently dropped by
	// the session frame dispatcher.
	session.udpManager.Store(manager)

	return manager, nil

}

// OpenClient creates a new client-side UDP association.
//
// The returned stream ID is allocated from the same stream ID
// namespace used by TCP streams.
//
// No explicit SYN frame is sent. The first UDP frame creates
// the server-side association.
func (m *UDPManager) OpenClient(
	ctx context.Context,
	target protocol.Address,
) (*UDPAssociation, error) {
	if m == nil {
		return nil, ErrUDPManagerClosed
	}

	if ctx == nil {
		return nil, errors.New(
			"context cannot be nil",
		)
	}

	if m.role != udpRoleClient {
		return nil, errors.New(
			"OpenClient is only available on client managers",
		)
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	if err := target.Validate(); err != nil {
		return nil, err
	}

	assoc, err := m.openClient(ctx, target, nil)
	if err != ErrSessionCapacity || !m.session.udpCloseEnabled(udpRoleClient) {
		return assoc, err
	}
	return m.retryAfterUDPClose(ctx, target)
}

// The manager protects routing. Only the session lock protects capacity.
// Never acquire the manager lock from a session critical section.
func (m *UDPManager) openClient(ctx context.Context, target protocol.Address, reservation *sessionEntry) (*UDPAssociation, error) {
	s := m.session
	// Unlike TCP there is no SYNACK to fence the first UDP datagram.
	// Never send it under unconfirmed cached limits. Wait without
	// holding either lock and revalidate the reservation on conversion.
	if s.settingsConfirm != nil {
		select {
		case <-s.settingsConfirm:
		case <-ctx.Done():
		case <-m.ctx.Done():
		}
		// The wait ends on either outcome: a FAILED
		// negotiation (e.g. the authoritative settings carry
		// no V2 and the session is being torn down for a
		// legacy redial) must not admit a UDP allocation in
		// the window before the teardown lands. The pool
		// reservation is settled here like on every other
		// exit path — exactly once (rework round 2, P1-4:
		// this early return used to leak it, permanently
		// charging the session's admission budget).
		if s.negoState.Load() == negoFailed {
			if reservation != nil {
				s.mu.Lock()
				reservation.releaseLocked()
				s.mu.Unlock()
			}
			return nil, ErrSessionClosed
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	s.mu.Lock()
	if m.closed || m.ctx.Err() != nil || s.udpManager.Load() != m {
		if reservation != nil {
			reservation.releaseLocked()
		}
		s.mu.Unlock()
		return nil, ErrUDPManagerClosed
	}
	if s.udpUnconfirmed != 0 {
		if reservation != nil {
			reservation.releaseLocked()
		}
		s.mu.Unlock()
		return nil, ErrUDPCloseUnconfirmed
	}
	streamID, err := s.allocateIDLocked(ctx, reservation)
	if err != nil {
		s.mu.Unlock()
		return nil, err
	}
	s.clientUDP++
	s.udpIssued++
	s.mu.Unlock()

	association := &UDPAssociation{
		manager:  m,
		streamID: streamID,
		target:   target,

		recv: make(
			chan []byte,
			DefaultUDPQueueSize,
		),

		lastActivity: time.Now(),
	}

	m.associations[streamID] = association

	return association, nil
}

// udpLocalError marks failures confined to a single datagram or association.
// Direct callers retain the cause. The session dispatcher can keep reading.
type udpLocalError struct{ error }

func (e *udpLocalError) Unwrap() error { return e.error }

// HandleFrame dispatches an incoming UDP frame.
//
// Server managers forward datagrams to remote UDP destinations.
//
// Client managers deliver returned datagrams to the corresponding
// UDP association.
func (m *UDPManager) HandleFrame(
	frame *protocol.Frame,
) error {
	if m == nil {
		return ErrUDPManagerClosed
	}

	if frame == nil ||
		frame.Command != protocol.CmdUDP ||
		frame.StreamID == protocol.ControlStreamID {
		return ErrUDPInvalidFrame
	}

	if m.role == udpRoleServer && m.session.udpCloseEnabled(udpRoleServer) {
		return m.enqueueServerDatagram(frame)
	}
	// A payload that fails to decode is a protocol error, not a
	// drop: it is returned uncounted (see udpDropReasonFor).
	target, datagram, err := DecodeUDPDatagram(
		frame.Payload,
	)
	if err != nil {
		return err
	}

	if m.role == udpRoleServer {
		if m.oversized(len(datagram)) {
			m.session.counters.IncUDPDatagramDroppedReason(metrics.UDPDropOversizedOrInvalid, metrics.UDPDropRequest)
			return nil
		}
		err = m.handleServerDatagram(frame.StreamID, target, datagram)
	} else {
		err = m.handleClientDatagram(frame.StreamID, target, datagram)
	}
	if err != nil {
		m.countFrameDrop(err)
		if errors.Is(err, ErrUDPAddressMismatch) {
			return err
		}
		return &udpLocalError{err}
	}
	m.session.counters.IncUDPDatagramsReceived()
	return nil
}

// udpDropReasonFor maps a UDP handling failure to the single drop
// reason it is accounted under. It is the only classification used
// by both the direct HandleFrame path (countFrameDrop) and the
// dispatch worker path (udpDispatchDropReason), so the mapping
// cannot drift between them.
//
// Malformed frames are deliberately not classified here: a payload
// that fails DecodeUDPDatagram is a protocol error, returned to the
// session dispatcher (which may fail the session), and is never
// counted as a per-datagram drop under any of the nine reasons.
func udpDropReasonFor(err error) metrics.UDPDropReason {
	switch {
	case errors.Is(err, ErrUDPAddressMismatch), errors.Is(err, ErrUDPInvalidDatagram):
		return metrics.UDPDropOversizedOrInvalid
	case errors.Is(err, ErrSessionExpired), errors.Is(err, ErrSessionClosed),
		errors.Is(err, ErrSessionReuseLimit), errors.Is(err, ErrUDPManagerClosed):
		// A session that is closed, past its lifetime or out of
		// reuse budget admits no new associations; the drop is
		// attributed to the session closing for new work.
		return metrics.UDPDropSessionClosing
	case errors.Is(err, ErrSessionCapacity):
		return metrics.UDPDropAssociationLimit
	case errors.Is(err, ErrUDPAssociationNotFound), errors.Is(err, ErrUDPAssociationClosed):
		return metrics.UDPDropAssociationRetiring
	case errors.Is(err, ErrUDPQueueFull):
		return metrics.UDPDropQueueFull
	default:
		return metrics.UDPDropDialOrWriteError
	}
}

// countFrameDrop attributes a datagram dropped while handling an
// incoming frame to a reason. Server managers were processing a
// request toward the target; client managers were processing a
// reply toward the local application.
func (m *UDPManager) countFrameDrop(err error) {
	direction := metrics.UDPDropRequest
	if m.role == udpRoleClient {
		direction = metrics.UDPDropReply
	}
	m.session.counters.IncUDPDatagramDroppedReason(udpDropReasonFor(err), direction)
}

// Called with m.mu held. Keep the session ceiling even when the
// configured UDP limit is larger.
func (m *UDPManager) atAssociationLimit() bool {
	m.session.mu.Lock()
	limit := m.session.maxStreams
	m.session.mu.Unlock()
	return len(m.associations) >= limit ||
		m.maxAssociations > 0 && len(m.associations) >= m.maxAssociations
}

func (m *UDPManager) oversized(n int) bool {
	return m.maxDatagramSize > 0 && n > m.maxDatagramSize
}

// handleServerDatagram creates or reuses a remote UDP socket.
func (m *UDPManager) handleServerDatagram(
	streamID uint32,
	target protocol.Address,
	datagram []byte,
) error {
	m.mu.RLock()

	if m.closed {
		m.mu.RUnlock()
		return ErrUDPManagerClosed
	}

	association := m.associations[streamID]

	m.mu.RUnlock()

	if association == nil {
		var err error

		association, err = m.createServerAssociation(
			streamID,
			target,
		)
		if err != nil {
			return err
		}
	} else if !sameUDPAddress(
		association.target,
		target,
	) {
		return ErrUDPAddressMismatch
	}

	if err := association.writeDatagram(datagram); err != nil {
		m.removeAssociation(association)
		return err
	}
	return nil
}

// createServerAssociation creates a connected UDP socket.
//
// Duplicate creation is handled safely when multiple UDP frames
// for the same stream arrive concurrently.
func (m *UDPManager) createServerAssociation(
	streamID uint32,
	target protocol.Address,
) (*UDPAssociation, error) {
	return m.createServerAssociationContext(m.ctx, streamID, target)
}

func (m *UDPManager) createServerAssociationContext(ctx context.Context, streamID uint32, target protocol.Address) (*UDPAssociation, error) {
	if err := target.Validate(); err != nil {
		return nil, err
	}

	m.mu.Lock()

	if m.closed {
		m.mu.Unlock()
		return nil, ErrUDPManagerClosed
	}

	if existing := m.associations[streamID]; existing != nil {
		m.mu.Unlock()

		if !sameUDPAddress(existing.target, target) {
			return nil, ErrUDPAddressMismatch
		}

		return existing, nil
	}

	if time.Since(m.session.createdAt) >= m.session.maxLifetime {
		m.mu.Unlock()
		return nil, ErrSessionExpired
	}

	if m.atAssociationLimit() {

		m.mu.Unlock()
		return nil, ErrSessionCapacity
	}

	m.mu.Unlock()

	dialer := &net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
	}

	conn, err := egress.DialContext(ctx, dialer, "udp", target)
	if err != nil {
		return nil, fmt.Errorf(
			"dial UDP destination %s: %w",
			target.String(),
			err,
		)
	}

	association := &UDPAssociation{
		manager: m,
		target:  target,
		conn:    conn,

		streamID: streamID,

		recv: make(
			chan []byte,
			DefaultUDPQueueSize,
		),

		lastActivity: time.Now(),
	}

	m.mu.Lock()

	if m.closed || ctx.Err() != nil {
		m.mu.Unlock()
		m.discardUnpublished(streamID, conn)
		return nil, ErrUDPManagerClosed
	}

	if existing := m.associations[streamID]; existing != nil {
		m.mu.Unlock()

		m.discardUnpublished(streamID, conn)

		if !sameUDPAddress(existing.target, target) {
			return nil, ErrUDPAddressMismatch
		}

		return existing, nil
	}

	// DNS or dialing may have crossed the absolute expiry boundary.
	if time.Since(m.session.createdAt) >= m.session.maxLifetime {
		m.mu.Unlock()
		m.discardUnpublished(streamID, conn)
		return nil, ErrSessionExpired
	}

	// Another dial may have filled the last slot while m.mu was released.
	if m.atAssociationLimit() {
		m.mu.Unlock()
		m.discardUnpublished(streamID, conn)
		return nil, ErrSessionCapacity
	}
	m.associations[streamID] = association

	m.wg.Add(1)

	m.mu.Unlock()

	go association.serverReadLoop()

	return association, nil
}

// handleClientDatagram delivers a response to the matching
// client-side association.
func (m *UDPManager) handleClientDatagram(

	streamID uint32,
	target protocol.Address,
	datagram []byte,
) error {
	m.mu.RLock()

	if m.closed {
		m.mu.RUnlock()
		return ErrUDPManagerClosed
	}

	association := m.associations[streamID]

	m.mu.RUnlock()

	if association == nil {
		return ErrUDPAssociationNotFound
	}

	if !sameUDPAddress(
		association.target,
		target,
	) {
		return ErrUDPAddressMismatch
	}

	return association.deliver(datagram)
}

// serverReadLoop receives datagrams from the remote UDP endpoint
// and returns them through the authenticated TLS session.
func (a *UDPAssociation) serverReadLoop() {
	if a == nil {
		return
	}

	// Snapshot the conn once. Close/abort never nil the field
	// (they close the conn instead), and this loop must never
	// dereference a.conn racily: a nil here caused the
	// 2026-12-18 08:57 server panic.
	conn := a.conn
	if conn == nil {
		return
	}

	defer a.manager.wg.Done()

	defer a.manager.removeAssociation(a)

	buffer := make([]byte, UDPReadBufferSize)

	defer clear(buffer)

	for {
		if err := conn.SetReadDeadline(
			time.Now().Add(a.manager.idleTimeout),
		); err != nil {
			return
		}

		n, err := conn.Read(buffer)

		if err != nil {
			if timeoutErr, ok := err.(net.Error); ok &&
				timeoutErr.Timeout() {
				return
			}

			if errors.Is(err, net.ErrClosed) ||
				errors.Is(err, io.EOF) {
				return
			}

			return
		}

		if n <= 0 || n > MaxUDPDatagramSize || a.manager.oversized(n) {
			a.manager.session.counters.IncUDPDatagramDroppedReason(metrics.UDPDropOversizedOrInvalid, metrics.UDPDropReply)
			continue
		}

		a.touch()

		payload, err := EncodeUDPDatagram(
			a.target,

			buffer[:n],
		)
		if err != nil {
			return
		}

		frame := &protocol.Frame{
			Command:  protocol.CmdUDP,
			StreamID: a.streamID,
			Payload:  payload,
		}

		// A reply blocked behind a full TLS queue must also be woken
		// when this individual socket is swept or replaced.
		if err := a.manager.session.sendFrameUntil(a.manager.ctx, a.manager.associationDone(a), frame); err != nil {
			a.manager.session.counters.IncUDPDatagramDroppedReason(metrics.UDPDropReplySendFailed, metrics.UDPDropReply)
			return
		}

		a.manager.session.counters.IncUDPDatagramsSent()
	}
}

// Send sends one UDP datagram to the association's destination.
//
// Datagram boundaries are preserved. One call produces exactly
// one UDP frame.
func (a *UDPAssociation) Send(
	ctx context.Context,
	datagram []byte,
) error {
	if a == nil {
		return ErrUDPAssociationClosed
	}

	if ctx == nil {
		return errors.New(
			"context cannot be nil",
		)

	}

	if len(datagram) == 0 ||
		len(datagram) > MaxUDPDatagramSize {
		return ErrUDPInvalidDatagram
	}

	if a.manager.role != udpRoleClient {
		return errors.New(
			"Send is only available on client associations",
		)
	}

	if err := ctx.Err(); err != nil {
		return err
	}

	a.mu.RLock()

	closed := a.closed

	a.mu.RUnlock()

	if closed {
		return ErrUDPAssociationClosed
	}

	payload, err := EncodeUDPDatagram(
		a.target,
		datagram,
	)
	if err != nil {
		return err
	}

	frame := &protocol.Frame{
		Command: protocol.CmdUDP,

		StreamID: a.streamID,
		Payload:  payload,
	}

	if err := a.manager.session.sendFrameUntil(ctx, a.manager.associationDone(a), frame); err != nil {
		if errors.Is(err, ErrStreamClosed) {
			return ErrUDPAssociationClosed
		}
		return fmt.Errorf(
			"send UDP frame: %w",
			err,
		)
	}

	a.touch()

	return nil
}

// Receive waits for one complete UDP datagram.
//
// The returned slice belongs to the caller and can be modified.
func (a *UDPAssociation) Receive(
	ctx context.Context,
) ([]byte, error) {
	if a == nil {
		return nil, ErrUDPAssociationClosed
	}

	if ctx == nil {
		return nil, errors.New(
			"context cannot be nil",
		)
	}

	select {
	case data := <-a.recv:

		a.touch()

		return data, nil

	case <-a.manager.ctx.Done():
		return nil, ErrUDPManagerClosed

	case <-a.manager.session.done:
		return nil, ErrSessionClosed

	case <-ctx.Done():
		return nil, ctx.Err()

	case <-a.manager.associationDone(a):
		return nil, ErrUDPAssociationClosed
	}
}

// deliver queues one incoming UDP datagram.
func (a *UDPAssociation) deliver(
	datagram []byte,
) error {
	if a == nil {
		return ErrUDPAssociationClosed
	}

	if len(datagram) == 0 ||
		len(datagram) > MaxUDPDatagramSize {
		return ErrUDPInvalidDatagram
	}

	copyData := append([]byte(nil), datagram...)

	a.mu.Lock()

	if a.closed {
		a.mu.Unlock()

		clear(copyData)

		return ErrUDPAssociationClosed
	}

	a.lastActivity = time.Now()
	// This send is nonblocking. Keep it atomic with the closed check so
	// Close cannot drain recv before a late sender deposits its copy.
	defer a.mu.Unlock()
	select {
	case a.recv <- copyData:
		return nil

	case <-a.manager.ctx.Done():
		clear(copyData)
		return ErrUDPManagerClosed

	default:
		clear(copyData)
		return ErrUDPQueueFull
	}
}

// writeDatagram writes one datagram to the connected UDP socket.
func (a *UDPAssociation) writeDatagram(datagram []byte) error {
	return a.writeDatagramUntil(datagram, time.Time{})
}

func (a *UDPAssociation) writeDatagramUntil(datagram []byte, closeAt time.Time) error {
	if a == nil {
		return ErrUDPAssociationClosed
	}

	if len(datagram) == 0 ||
		len(datagram) > MaxUDPDatagramSize {
		return ErrUDPInvalidDatagram
	}

	a.writeMu.Lock()

	defer a.writeMu.Unlock()

	a.mu.RLock()

	closed := a.closed

	conn := a.conn

	a.mu.RUnlock()

	if closed || conn == nil {
		return ErrUDPAssociationClosed
	}

	// UDP socket backpressure must not pin an association indefinitely.
	deadline := time.Now().Add(defaultUDPWriteTimeout)
	if !closeAt.IsZero() && closeAt.Before(deadline) {
		deadline = closeAt
	}
	if err := conn.SetWriteDeadline(deadline); err != nil {
		return err
	}
	n, err := conn.Write(datagram)
	if err != nil {
		return fmt.Errorf(
			"write remote UDP datagram: %w",
			err,
		)
	}

	if n != len(datagram) {
		return io.ErrShortWrite
	}

	a.touch()

	return nil
}

// touch updates the association's idle timestamp.
func (a *UDPAssociation) touch() {
	if a == nil {
		return
	}

	a.mu.Lock()

	if !a.closed {
		a.lastActivity = time.Now()
	}

	a.mu.Unlock()
}

// LastActivity returns the last activity time.
func (a *UDPAssociation) LastActivity() time.Time {
	if a == nil {
		return time.Time{}
	}

	a.mu.RLock()
	defer a.mu.RUnlock()

	return a.lastActivity
}

// Session returns the owner of this association.
func (a *UDPAssociation) Session() *Session {
	if a == nil || a.manager == nil {
		return nil
	}
	return a.manager.session
}

// StreamID returns the association's logical stream ID.
func (a *UDPAssociation) StreamID() uint32 {
	if a == nil {
		return 0
	}

	return a.streamID
}

// Destination returns the associated UDP destination.
func (a *UDPAssociation) Destination() protocol.Address {
	if a == nil {
		return protocol.Address{}
	}

	return a.target
}

// Close stops local delivery immediately. On negotiated sessions it
// initiates an asynchronous CLOSE. The pool retains the slot until ACK or
// quarantines the transport for new UDP after the acknowledgement deadline.
func (a *UDPAssociation) Close() error {
	if a == nil {
		return nil
	}

	a.closeOnce.Do(func() {
		a.mu.Lock()

		a.markClosedLocked()
		a.mu.Unlock()

		a.manager.removeAssociation(a)

		for {
			select {
			case data := <-a.recv:
				clear(data)

			default:
				return
			}
		}
	})

	return nil
}

// abort terminates an association without recursively removing it.

func (a *UDPAssociation) abort() error {
	if a == nil {
		return nil
	}

	a.abortOnce.Do(func() {
		a.mu.Lock()

		a.markClosedLocked()

		conn := a.conn

		a.mu.Unlock()

		if conn != nil {
			a.abortErr = conn.Close()
		}
	})
	return a.abortErr
}

// detachLocked checks identity and (for sweeps) last activity atomically
// with closing the association. Socket Close runs outside both locks.
func (m *UDPManager) detachLocked(a *UDPAssociation, cutoff time.Time) bool {
	if m.associations[a.streamID] != a {
		return false
	}
	a.mu.Lock()
	if !cutoff.IsZero() && a.lastActivity.After(cutoff) {
		a.mu.Unlock()
		return false
	}
	a.markClosedLocked()
	a.mu.Unlock()
	delete(m.associations, a.streamID)
	if m.role == udpRoleClient {
		m.session.mu.Lock()
		m.session.closeClientUDPLocked(a.streamID)
		m.session.mu.Unlock()
	} else if m.session.udpCloseEnabled(udpRoleServer) {
		// An independently failing read loop can race an explicit CLOSE.
		// Keep the generation charged until socket teardown completes.
		m.queueUDPRetireLocked(a, false)
	}
	return true
}

func (m *UDPManager) removeAssociation(a *UDPAssociation) {
	if m == nil || a == nil {
		return
	}
	m.mu.Lock()
	removed := m.detachLocked(a, time.Time{})
	m.mu.Unlock()
	if removed {
		m.session.wakeDrain()
	}
	// Negotiated server teardown belongs to the reaper. Never make
	// the read/write worker wait on a slow socket close.
	if !m.session.udpCloseEnabled(udpRoleServer) {
		a.abort()
	}
}

// markClosedLocked transitions the association and wakes all receivers. Caller
// holds a.mu. Lazily-created done channels also support test fixtures.
func (a *UDPAssociation) markClosedLocked() {
	if a.closed {
		return
	}
	a.closed = true
	if a.done != nil {
		close(a.done)
	}
}

func (m *UDPManager) associationDone(a *UDPAssociation) <-chan struct{} {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.done == nil {
		a.done = make(chan struct{})
		if a.closed {
			close(a.done)
		}
	}
	return a.done
}

// SweepIdle removes associations that have been idle longer
// than the configured idle timeout.
//
// This method can be called periodically by a maintenance loop.
func (m *UDPManager) SweepIdle() int {
	if m == nil {
		return 0
	}

	cutoff := time.Now().Add(-m.idleTimeout)
	var stale []*UDPAssociation
	m.mu.Lock()
	for _, a := range m.associations {
		if m.detachLocked(a, cutoff) {
			stale = append(stale, a)
		}
	}
	m.mu.Unlock()
	if len(stale) != 0 {
		m.session.wakeDrain()
	}
	if !m.session.udpCloseEnabled(udpRoleServer) {
		for _, a := range stale {
			a.abort()
		}
	}
	return len(stale)
}

// Count returns the number of active UDP associations.
func (m *UDPManager) Count() int {
	if m == nil {
		return 0
	}

	m.mu.RLock()
	defer m.mu.RUnlock()

	return len(m.associations)
}

// Close closes all UDP associations and terminates the manager.
func (m *UDPManager) Close() error {
	if m == nil {
		return nil
	}

	m.closeOnce.Do(func() {
		m.mu.Lock()

		m.closed = true

		associations := make(

			[]*UDPAssociation,
			0,
			len(m.associations),
		)

		for _, association := range m.associations {
			// The last reaper Add is under m.mu, before Wait below.
			m.detachLocked(association, time.Time{})
			if !m.session.udpCloseEnabled(udpRoleServer) {
				associations = append(associations, association)
			}
		}
		if m.role == udpRoleClient {
			s := m.session
			s.mu.Lock()
			s.udpManager.CompareAndSwap(m, nil)
			s.mu.Unlock()
		}
		m.mu.Unlock()
		m.session.wakeDrain()

		m.cancel()

		for _, association := range associations {
			association.abort()
		}

		m.wg.Wait()
	})

	return nil
}

// EncodeUDPDatagram encodes one UDP datagram.
//
// Format:
//
//	Address + Datagram
//
// The address uses the SOCKS5-compatible encoding implemented
// by protocol.EncodeAddress.
func EncodeUDPDatagram(

	target protocol.Address,
	datagram []byte,
) ([]byte, error) {
	if err := target.Validate(); err != nil {
		return nil, err
	}

	if len(datagram) == 0 ||
		len(datagram) > MaxUDPDatagramSize {
		return nil, ErrUDPInvalidDatagram
	}

	addressBytes, err := protocol.EncodeAddress(target)
	if err != nil {
		return nil, err
	}

	if len(addressBytes)+len(datagram) >
		16<<20 {
		return nil, ErrUDPInvalidDatagram
	}

	payload := make(
		[]byte,
		0,
		len(addressBytes)+len(datagram),
	)

	payload = append(payload, addressBytes...)
	payload = append(payload, datagram...)

	return payload, nil
}

// udpDatagramLen returns the length of the real datagram carried
// by an encoded UDP payload, excluding the address header (7 bytes
// for IPv4, 19 for IPv6, len(host)+4 for a domain). It returns 0
// for a payload that is not a well-formed encoded datagram.
func udpDatagramLen(payload []byte) int {
	_, datagram, err := DecodeUDPDatagram(payload)
	if err != nil {
		return 0
	}
	return len(datagram)
}

// DecodeUDPDatagram decodes an address-prefixed UDP datagram.
func DecodeUDPDatagram(
	payload []byte,

) (protocol.Address, []byte, error) {
	if len(payload) < 1 {
		return protocol.Address{},
			nil,
			ErrUDPInvalidFrame
	}

	var addressLength int

	switch payload[0] {
	case protocol.AddressTypeIPv4:
		addressLength = 1 + 4 + 2

	case protocol.AddressTypeIPv6:
		addressLength = 1 + 16 + 2

	case protocol.AddressTypeDomain:
		if len(payload) < 2 {
			return protocol.Address{},
				nil,
				ErrUDPInvalidFrame
		}

		domainLength := int(payload[1])

		if domainLength < 1 ||
			domainLength > protocol.MaxDomainLength {
			return protocol.Address{},
				nil,
				ErrUDPInvalidFrame
		}

		addressLength = 1 + 1 + domainLength + 2

	default:
		return protocol.Address{},
			nil,

			ErrUDPInvalidFrame
	}

	if len(payload) <= addressLength {
		return protocol.Address{},
			nil,
			ErrUDPInvalidDatagram
	}

	target, err := protocol.DecodeAddress(
		payload[:addressLength],
	)
	if err != nil {
		return protocol.Address{},
			nil,
			fmt.Errorf(
				"decode UDP destination: %w",
				err,
			)
	}

	datagram := payload[addressLength:]

	if len(datagram) > MaxUDPDatagramSize {
		return protocol.Address{},
			nil,
			ErrUDPInvalidDatagram
	}

	return target, datagram, nil
}

// sameUDPAddress compares two normalized UDP destinations.
func sameUDPAddress(
	a protocol.Address,
	b protocol.Address,
) bool {

	if a.Port != b.Port {
		return false
	}

	hostA := strings.ToLower(a.Host)
	hostB := strings.ToLower(b.Host)

	ipA := net.ParseIP(hostA)
	ipB := net.ParseIP(hostB)

	if ipA != nil && ipB != nil {
		return ipA.Equal(ipB)
	}

	return hostA == hostB
}
