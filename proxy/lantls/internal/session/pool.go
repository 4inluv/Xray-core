// AUTO-SYNCED FILE — DO NOT EDIT IN THIS REPOSITORY.
//
// Mirrored from the lantls main repository (internal/session/pool.go) by
// scripts/sync-xray-mirror.sh. Edit the main repository and
// re-run the sync; CI in both repositories verifies that
// this copy matches its source (see MIRROR-MANIFEST in the
// mirrored config package).

package session

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/proxy/lantls/internal/config"
	"github.com/xtls/xray-core/proxy/lantls/internal/protocol"
)

const (
	maxOpenAttempts   = 2
	udpAcquireTimeout = 5 * time.Second
	udpControlGrace   = 10 * time.Millisecond

	// The pool size defaults are defined once in the config
	// package (config.DefaultPoolMinSessions and companions)
	// and aliased here, so the pool's own defaults, the
	// client configuration defaults and the xray adapter
	// share a single definition.
	DefaultMinWarmSessions      = config.DefaultPoolMinSessions
	DefaultMaxSessions          = config.DefaultPoolMaxSessions
	DefaultMaxStreamsPerSession = config.DefaultPoolMaxStreamsPerSession
	DefaultPoolIdleTimeout      = 300 * time.Second
	DefaultPoolCheckInterval    = 5 * time.Second
	DefaultPoolWaitInterval     = 200 * time.Millisecond

	// reusePrebuildDivisor sets the pre-build reserve threshold: when
	// every pooled session has at most reuseLimit/divisor streams of
	// its negotiated reuse budget left, maintenance speculatively
	// dials one replacement so new streams are not forced into a
	// synchronous dial at the moment the budget runs out.
	reusePrebuildDivisor = 8
)

var (
	ErrPoolClosed = errors.New(
		"session pool is closed",
	)

	ErrPoolAtCapacity = errors.New(
		"session pool capacity reached",
	)

	ErrPoolNoSession = errors.New(
		"no available session",
	)

	ErrPoolInvalidConfig = errors.New(
		"invalid session pool configuration",
	)
)

// SessionFactory creates a new authenticated session.
//
// The factory must perform the complete connection procedure:
// TLS handshake, authentication, Settings negotiation and
// session initialization.
//
// A returned session must already be authenticated and usable.
type SessionFactory func(
	context.Context,
) (*Session, error)

// SessionPoolConfig configures the client-side session pool.
type SessionPoolConfig struct {
	// MinWarmSessions is the number of sessions maintained
	// during normal operation.
	//
	// It is a retention floor, not a fill guarantee: unless
	// prewarm is enabled the pool starts empty, sessions are
	// dialed on demand, and a drained pool is not topped back
	// up to this level in the background. The value bounds
	// how far idle-session reclamation may shrink the pool
	// and — with prewarm enabled — how many sessions are
	// dialed at startup.
	//
	// Allowed range: 1-64 (not above MaxSessions).
	MinWarmSessions int

	// MaxSessions bounds sessions available for allocation or being
	// created. At most MaxSessions additional transports can be in
	// graceful retirement until their final flush or hard deadline.
	//
	// Allowed range: MinWarmSessions-64.
	MaxSessions int

	// MaxStreamsPerSession limits concurrent logical streams
	// allocated by this pool.
	MaxStreamsPerSession int

	// IdleTimeout controls how long an excess idle session
	// may remain unused.
	IdleTimeout time.Duration

	// CheckInterval controls maintenance frequency.
	CheckInterval time.Duration

	// WaitInterval controls how frequently acquisition retries

	// when all sessions are temporarily occupied.
	WaitInterval time.Duration
}

// DefaultSessionPoolConfig returns the recommended configuration.
func DefaultSessionPoolConfig() SessionPoolConfig {
	return SessionPoolConfig{
		MinWarmSessions:      DefaultMinWarmSessions,
		MaxSessions:          DefaultMaxSessions,
		MaxStreamsPerSession: DefaultMaxStreamsPerSession,
		IdleTimeout:          DefaultPoolIdleTimeout,
		CheckInterval:        DefaultPoolCheckInterval,
		WaitInterval:         DefaultPoolWaitInterval,
	}
}

// Validate checks the pool configuration.
func (c SessionPoolConfig) Validate() error {
	if c.MinWarmSessions < 1 ||
		c.MinWarmSessions > 64 {
		return fmt.Errorf(
			"%w: MinWarmSessions must be between 1 and 64",
			ErrPoolInvalidConfig,
		)
	}

	if c.MaxSessions < c.MinWarmSessions ||
		c.MaxSessions > 64 {
		return fmt.Errorf(
			"%w: MaxSessions must be between MinWarmSessions and 64",
			ErrPoolInvalidConfig,
		)
	}

	if c.MaxStreamsPerSession < 1 ||
		uint32(c.MaxStreamsPerSession) > MaxNegotiatedStreams {
		return fmt.Errorf(

			"%w: invalid MaxStreamsPerSession",
			ErrPoolInvalidConfig,
		)
	}

	if c.IdleTimeout <= 0 {
		return fmt.Errorf(
			"%w: IdleTimeout must be positive",
			ErrPoolInvalidConfig,
		)
	}

	if c.CheckInterval <= 0 {
		return fmt.Errorf(
			"%w: CheckInterval must be positive",
			ErrPoolInvalidConfig,
		)
	}

	if c.WaitInterval <= 0 {
		return fmt.Errorf(
			"%w: WaitInterval must be positive",
			ErrPoolInvalidConfig,
		)
	}

	return nil
}

// TrafficClass describes the scheduling class of a stream.
type TrafficClass uint8

const (
	TrafficInteractive TrafficClass = iota
	TrafficBulk
)

// sessionEntry stores a session and its pool scheduling metadata.
type sessionEntry struct {
	id uint64

	session *Session
	limit   int
	notify  chan struct{}

	// reservations counts streams selected by the pool but
	// not yet reflected in Session.Load().
	//
	// This prevents concurrent callers from over-allocating
	// the same session.
	reservations atomic.Int64

	lastUsed atomic.Int64

	createdAt time.Time
}

// SessionPool maintains multiple authenticated TLS sessions.
type SessionPool struct {
	cfg     SessionPoolConfig
	factory SessionFactory

	ctx    context.Context
	cancel context.CancelFunc

	mu sync.Mutex

	entries map[uint64]*sessionEntry

	nextID uint64

	creating   int
	nextGrowth time.Time // rate-limit speculative expansion under p.mu
	retiring   int       // detached sessions still flushing or draining
	prewarm    bool

	closed bool

	notify chan struct{}

	closeOnce sync.Once

	wg sync.WaitGroup

	lastCreateError atomic.Value
}

// NewSessionPool creates a session pool.
//
// It starts the maintenance goroutine but does not block on
// establishing network connections.
//
// Warmup is optional. Both TCP and UDP can open the first session.
func NewSessionPool(
	parent context.Context,
	factory SessionFactory,
	cfg SessionPoolConfig,
) (*SessionPool, error) {
	if parent == nil {
		return nil, errors.New(
			"session pool context cannot be nil",
		)
	}

	if factory == nil {
		return nil, errors.New(
			"session factory cannot be nil",
		)
	}

	if err := cfg.Validate(); err != nil {
		return nil, err
	}

	ctx, cancel := context.WithCancel(parent)

	p := &SessionPool{
		cfg:     cfg,
		factory: factory,

		ctx:    ctx,
		cancel: cancel,

		entries: make(
			map[uint64]*sessionEntry,
		),

		notify: make(chan struct{}, 1),
	}

	p.wg.Add(1)

	go p.maintenanceLoop()

	return p, nil
}

// NewDefaultSessionPool creates a pool using default settings.
func NewDefaultSessionPool(
	parent context.Context,
	factory SessionFactory,
) (*SessionPool, error) {
	return NewSessionPool(
		parent,
		factory,
		DefaultSessionPoolConfig(),
	)
}

// signal wakes goroutines waiting for pool state changes.
func (p *SessionPool) signal() {
	select {
	case p.notify <- struct{}{}:

	default:
	}
}

// createSession creates and registers one authenticated session.
//
// reserve controls whether the new session immediately receives
// a stream reservation.
func (p *SessionPool) createSession(
	ctx context.Context,
	reserve bool,
) (*sessionEntry, error) {
	if p == nil {
		return nil, ErrPoolClosed
	}

	p.mu.Lock()

	if p.closed {
		p.mu.Unlock()
		return nil, ErrPoolClosed
	}

	if len(p.entries)+p.creating >= p.cfg.MaxSessions {
		p.mu.Unlock()
		return nil, ErrPoolAtCapacity
	}

	p.creating++

	p.mu.Unlock()

	return p.finishCreate(ctx, reserve)
}

// finishCreate owns a slot already charged to creating under p.mu.
// Foreground and background dials share registration and cleanup.
func (p *SessionPool) finishCreate(ctx context.Context, reserve bool) (*sessionEntry, error) {
	dialCtx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(p.ctx, cancel)
	session, err := p.factory(dialCtx)
	stop()
	cancel()

	if err != nil {
		p.mu.Lock()

		p.creating--

		p.mu.Unlock()

		p.signal()

		p.lastCreateError.Store(err.Error())

		return nil, fmt.Errorf(
			"create authenticated session: %w",
			err,
		)
	}

	if session == nil {
		p.mu.Lock()

		p.creating--

		p.mu.Unlock()

		p.signal()

		return nil, errors.New(
			"session factory returned nil session",
		)
	}

	if !session.Healthy() {
		_ = session.Close()

		p.mu.Lock()

		p.creating--

		p.mu.Unlock()

		p.signal()

		return nil, ErrSessionClosed
	}

	now := time.Now()

	entry := &sessionEntry{
		session: session, limit: p.cfg.MaxStreamsPerSession, notify: p.notify,
		createdAt: now,
	}

	entry.lastUsed.Store(now.UnixNano())

	p.mu.Lock()

	p.creating--

	if p.closed {
		p.mu.Unlock()

		_ = session.Close()

		p.signal()

		return nil, ErrPoolClosed
	}

	if len(p.entries) >= p.cfg.MaxSessions {
		p.mu.Unlock()

		_ = session.Close()

		p.signal()

		return nil, ErrPoolAtCapacity
	}

	p.nextID++

	entry.id = p.nextID

	session.mu.Lock()
	if session.poolEntry != nil {
		session.mu.Unlock()
		p.mu.Unlock()
		p.signal()
		return nil, errors.New("session factory returned a session already registered with a pool")
	}
	session.poolEntry = entry
	if reserve {
		if err := entry.reserveLocked(); err != nil {
			session.poolEntry = nil
			session.mu.Unlock()
			p.mu.Unlock()
			p.signal()
			_ = session.Close()
			return nil, err
		}
	}
	session.mu.Unlock()
	p.entries[entry.id] = entry

	p.mu.Unlock()

	p.signal()

	return entry, nil
}

// Warmup establishes the minimum number of authenticated sessions.
//
// The function returns an error if any required session cannot
// be established.
//
// Successful warmup enables periodic replenishment of the minimum.
func (p *SessionPool) Warmup(
	ctx context.Context,
) error {
	if p == nil {
		return ErrPoolClosed
	}

	if ctx == nil {
		return errors.New(
			"context cannot be nil",
		)
	}

	for {
		p.mu.Lock()

		if p.closed {
			p.mu.Unlock()
			return ErrPoolClosed
		}

		current := len(p.entries) + p.creating

		if current >= p.cfg.MinWarmSessions {
			p.prewarm = true
			p.mu.Unlock()
			return nil
		}

		p.mu.Unlock()

		if err := ctx.Err(); err != nil {
			return err
		}

		_, err := p.createSession(ctx, false)
		if err != nil {
			return fmt.Errorf(
				"session pool warmup: %w",
				err,
			)
		}
	}
}

// load takes an internally consistent snapshot, including the latest
// authoritative limits on an optimistically negotiated connection.
func (p *SessionPool) load(e *sessionEntry, udp bool) (int, bool) {
	if e == nil || e.session == nil {
		return 0, false
	}
	s := e.session
	s.mu.Lock()
	defer s.mu.Unlock()
	used, err := s.admissionLocked()
	// Avoid an unconfirmed close or possible legacy socket pressure.
	if udp && s.avoidNewUDPLocked() {
		return used, false
	}
	return used, err == nil && used < p.cfg.MaxStreamsPerSession
}

// Old peers keep sockets until their idle timeout. Negotiated sessions
// can safely reuse a released slot after ACK, regardless of ID count.
func (s *Session) avoidNewUDPLocked() bool {
	return s.udpUnconfirmed != 0 || (!s.udpCloseEnabled(udpRoleClient) && s.udpIssued >= s.maxStreams)
}

// Inspect availability and transitions together under each Session.mu.
// A CLOSE or ACK can race the initial selection. Never combine a stale
// "full" result and a later "no pending ACKs" result from that session.
func (p *SessionPool) udpTransitionLocked() (ready, pending, active bool) {
	for _, e := range p.entries {
		s := e.session
		s.mu.Lock()
		used, err := s.admissionLocked()
		ready = ready || err == nil && used < p.cfg.MaxStreamsPerSession && !s.avoidNewUDPLocked()
		pending = pending || len(s.udpWaiting) != 0
		active = active || err == ErrSessionCapacity && s.clientUDP > 0 && s.udpCloseEnabled(udpRoleClient) &&
			s.udpUnconfirmed == 0 && s.totalStreams < s.reuseLimit
		s.mu.Unlock()
	}
	return
}

func (p *SessionPool) available(e *sessionEntry) bool {
	_, ok := p.load(e, false)
	return ok
}

// Caller holds p.mu. Both classes balance count and outstanding send debt.
func (p *SessionPool) selectEntryLocked(_ TrafficClass) *sessionEntry {
	return p.selectSlotLocked(false)
}

func (p *SessionPool) selectSlotLocked(udp bool) *sessionEntry {
	entry, _, _ := p.candidateLocked(udp)
	return entry
}

const streamWeight = 256 << 10

// writeStallThreshold marks a session as congested when it holds
// queued frames but its writer has not completed a flush for this
// long: the transport is in loss recovery (retransmit/RTO), so new
// streams placed here would queue behind the stall.
const writeStallThreshold = 300 * time.Millisecond

// Treat one stream's scheduling weight or half a small send window as
// pressure. The byte queue also includes UDP, which consumes no v2 credit.
// No flow or queue lock is held while acquiring Session.mu.
func (s *Session) tcpPressure() (debt int64, busy bool) {
	queued := s.queue.bytes()
	if queued > 0 {
		if last := s.lastFlushOK.Load(); last > 0 &&
			time.Since(time.Unix(0, last)) > writeStallThreshold {
			busy = true
		}
	}
	f := s.flow
	if !f.enabled {
		return queued, busy || queued >= streamWeight
	}
	f.mu.Lock()
	debt = int64(f.sendWindow - f.sendLeft)
	busy = busy || f.sendLeft <= f.sendWindow/2
	f.mu.Unlock()
	debt = max(debt, queued)
	return debt, busy || debt >= streamWeight
}

// Prefer a low-backlog TCP candidate even if a congested session has
// fewer streams. Keep UDP's existing selection and admission policy.
func (p *SessionPool) candidateLocked(udp bool) (*sessionEntry, int, bool) {
	var selected *sessionEntry
	var best int64
	var count int
	const (
		ready = iota
		congested
	)
	var bestRank int
	for _, entry := range p.entries {
		used, ok := p.load(entry, udp)
		if !ok {
			continue
		}
		var debt int64
		rank := ready
		if udp {
			debt = entry.session.UnacknowledgedBytes()
		} else {
			var busy bool
			s := entry.session
			debt, busy = s.tcpPressure()
			if busy {
				rank = congested
			}
		}
		score := int64(used)*streamWeight + debt
		if selected == nil || rank < bestRank || rank == bestRank && (score < best || score == best && entry.id < selected.id) {
			selected, best, count, bestRank = entry, score, used, rank
		}
	}
	return selected, count, bestRank == congested
}

// Caller holds p.mu. Charge the slot before starting the goroutine, so
// concurrent requests, maintenance and Close all observe the same budget.
// Speculation is single-flight, rate limited and independent of the short
// CONNECT context, which is cancelled immediately after a successful open.
func (p *SessionPool) growLocked() {
	now := time.Now()
	if p.closed || p.ctx.Err() != nil || p.creating != 0 || len(p.entries) >= p.cfg.MaxSessions || now.Before(p.nextGrowth) {
		return
	}
	p.nextGrowth = now.Add(p.cfg.WaitInterval)
	p.creating++
	p.wg.Add(1)
	go func() {
		defer p.wg.Done()
		ctx, cancel := context.WithTimeout(p.ctx, 10*time.Second)
		defer cancel()
		_, _ = p.finishCreate(ctx, false)
	}()
}

// acquire reserves one session for an outgoing logical stream.
func (p *SessionPool) acquire(ctx context.Context, class TrafficClass) (*sessionEntry, error) {
	return p.acquireSlot(ctx, class, false, 0)
}

// UDP prefers an existing session, grows the pool on demand and sheds a
// packet when all available slots are occupied. TCP retains its wait policy.
func (p *SessionPool) acquireSlot(ctx context.Context, class TrafficClass, udp bool, localGrace time.Duration) (*sessionEntry, error) {
	if p == nil {
		return nil, ErrPoolClosed
	}

	if ctx == nil {
		return nil, errors.New(
			"context cannot be nil",
		)
	}

	if class != TrafficInteractive &&
		class != TrafficBulk {
		return nil, errors.New(
			"invalid traffic class",
		)
	}

	var graceDeadline time.Time
	failures := 0
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		if err := p.ctx.Err(); err != nil {
			return nil, ErrPoolClosed
		}

		p.mu.Lock()

		if p.closed {
			p.mu.Unlock()
			return nil, ErrPoolClosed
		}

		entry, used, congested := p.candidateLocked(udp)
		if entry == nil {
			// A closed or idle exhausted session should not hold the last
			// pool slot until the maintenance tick.
			p.pruneLocked(time.Now(), udp)
		}
		canCreate := len(p.entries)+p.creating < p.cfg.MaxSessions
		if udp && entry == nil && !canCreate && p.creating == 0 {
			// The peer may already have swept old IDs. If a busy session
			// is our only option, do not disrupt its live TCP/UDP traffic.
			candidate := p.selectEntryLocked(class)
			if used, ok := p.load(candidate, false); ok && used > 0 &&
				!candidate.session.udpCloseEnabled(udpRoleClient) {
				entry = candidate
			}
		}
		// A healthy low-backlog session can carry the request immediately.
		// Keep the existing isolation dial when every candidate is congested.
		if entry != nil && (udp || !canCreate || !congested) {
			if err := entry.reserve(); err != nil {
				p.mu.Unlock()
				continue
			}
			// Grow as soon as the chosen session already carries a
			// stream: this stream is served immediately, and the
			// spare is dialed in the background so the later streams
			// of a burst find it registered (or at least dialing)
			// instead of piling onto the first session.
			if !udp && canCreate && used >= 1 {
				p.growLocked()
			}
			p.mu.Unlock()
			return entry, nil
		}
		wait := p.cfg.WaitInterval
		if udp && !canCreate && p.creating == 0 && p.retiring < p.cfg.MaxSessions {
			ready, pending, active := p.udpTransitionLocked()
			if ready {
				p.mu.Unlock()
				continue
			}
			if !pending {
				// A SOCKS control EOF and another relay's first datagram
				// arrive on different sockets. Give the EOF handler a
				// bounded scheduling window, woken by capacity changes.
				if graceDeadline.IsZero() {
					graceDeadline = time.Now().Add(localGrace)
				}
				wait = min(wait, time.Until(graceDeadline))
				if !active || wait <= 0 {
					p.mu.Unlock()
					return nil, ErrPoolAtCapacity
				}
			}
		}
		if canCreate {
			p.mu.Unlock()
			newEntry, err := p.createSession(ctx, true)
			if err == nil {
				return newEntry, nil
			}
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			if p.ctx.Err() != nil || errors.Is(err, ErrPoolClosed) {
				return nil, ErrPoolClosed
			}

			// A concurrent dial may have succeeded. Prefer a usable session
			// over retrying, including when expanding a busy pool failed.
			p.mu.Lock()
			if p.closed {
				p.mu.Unlock()
				return nil, ErrPoolClosed
			}
			entry = p.selectSlotLocked(udp)
			if entry != nil && entry.reserve() == nil {
				p.mu.Unlock()
				return entry, nil
			}
			p.mu.Unlock()

			failures++
			if failures >= maxOpenAttempts {
				return nil, err
			}
			// createSession itself signals notify on failure. Waiting on it
			// here would immediately dial again.
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-p.ctx.Done():
				return nil, ErrPoolClosed
			case <-time.After(p.cfg.WaitInterval):
			}
			continue
		}

		p.mu.Unlock()

		timer := time.NewTimer(wait)

		select {
		case <-ctx.Done():
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}

			return nil, ctx.Err()

		case <-p.ctx.Done():
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}

			}

			return nil, ErrPoolClosed

		case <-p.notify:
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}

		case <-timer.C:
		}
	}
}

// release cancels a reservation that did not reach a session open.
func (p *SessionPool) release(entry *sessionEntry) {
	if p == nil || entry == nil {
		return
	}
	entry.session.mu.Lock()
	entry.releaseLocked()
	entry.session.mu.Unlock()
}

// OpenStream opens a TCP stream using the selected session.
//
// The least-loaded session is selected for interactive traffic.
// Both traffic classes use the same capacity accounting.
func (p *SessionPool) OpenStream(
	ctx context.Context,
	destination protocol.Address,
) (*Stream, error) {
	return p.OpenStreamWithClass(
		ctx,
		destination,
		TrafficInteractive,
	)
}

// OpenBulkStream opens a TCP stream assigned to the bulk traffic class.
func (p *SessionPool) OpenBulkStream(
	ctx context.Context,
	destination protocol.Address,
) (*Stream, error) {
	return p.OpenStreamWithClass(
		ctx,
		destination,
		TrafficBulk,
	)
}

// OpenStreamWithClass opens a stream using a specified traffic class.
func (p *SessionPool) OpenStreamWithClass(

	ctx context.Context,
	destination protocol.Address,
	class TrafficClass,
) (*Stream, error) {
	if err := destination.Validate(); err != nil {
		return nil, err
	}

	for attempt := 1; ; attempt++ {
		entry, err := p.acquire(ctx, class)
		if err != nil {
			return nil, err
		}

		stream, openErr := entry.session.openStream(ctx, destination, entry)

		if openErr == nil {
			// INVARIANT (no replay): a stream that was
			// returned successfully is never retried or
			// replaced by the pool, however it fails later.
			// With local optimistic open the caller may
			// already have sent business data on it before
			// any server acknowledgement, and re-sending
			// that data on a fresh stream could deliver it
			// twice. Failures of returned streams surface to
			// the caller, never to this retry loop; the loop
			// below only ever sees opens that returned an
			// error, which by construction have not carried
			// caller data (the caller never saw the stream).
			return stream, nil
		}

		if errors.Is(openErr, ErrSessionClosed) ||
			errors.Is(openErr, ErrSessionExpired) ||
			errors.Is(openErr, ErrSessionCapacity) ||
			errors.Is(openErr, ErrSessionReuseLimit) {

			p.recoverOpenFailure(entry, openErr)

			if err := ctx.Err(); err != nil {
				return nil, err
			}

			if attempt >= maxOpenAttempts {
				return nil, openErr
			}
			continue
		}

		return nil, openErr
	}
}

// recoverOpenFailure must not close an otherwise healthy multiplexed
// connection because a concurrent open used the last available slot.
func (p *SessionPool) recoverOpenFailure(entry *sessionEntry, err error) {
	switch {
	case errors.Is(err, ErrSessionClosed):
		p.removeEntry(entry.id, true)
	case errors.Is(err, ErrSessionExpired), errors.Is(err, ErrSessionReuseLimit):
		// Prune retires expired connections or removes only fully idle
		// exhausted connections. Existing streams keep their connection.
		p.Prune()
	case errors.Is(err, ErrSessionCapacity):
		// Capacity is transient. Release already dropped the reservation,
		// so the next acquire can choose a different session or wait.
		p.signal()
	}
}

// SelectSession is a non-reserving snapshot. Use OpenUDP to create an
// association with capacity accounting and bounded reconnect.
func (p *SessionPool) SelectSession() (*Session, error) {
	if p == nil {
		return nil, ErrPoolClosed
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil, ErrPoolClosed
	}
	selected := p.selectEntryLocked(TrafficInteractive)
	if selected == nil {
		return nil, ErrPoolNoSession
	}
	selected.lastUsed.Store(time.Now().UnixNano())
	return selected.session, nil
}

// OpenUDP reserves a shared TCP/UDP slot. No datagram has been sent during
// these retries. The deadline bounds the entire acquisition and dial budget.
func (p *SessionPool) OpenUDP(ctx context.Context, target protocol.Address, idle time.Duration) (*UDPAssociation, error) {
	return p.openUDP(ctx, target, idle, 0)
}

// OpenFirstUDP is for an empty SOCKS relay. Existing mappings never wait
// behind this local scheduling grace. No packet has been enqueued yet.
func (p *SessionPool) OpenFirstUDP(ctx context.Context, target protocol.Address, idle time.Duration) (*UDPAssociation, error) {
	return p.openUDP(ctx, target, idle, udpControlGrace)
}

func (p *SessionPool) openUDP(ctx context.Context, target protocol.Address, idle, localGrace time.Duration) (*UDPAssociation, error) {
	if ctx == nil {
		return nil, errors.New("UDP context cannot be nil")
	}
	if err := target.Validate(); err != nil {
		return nil, err
	}
	if idle <= 0 {
		return nil, errors.New("UDP idle timeout must be positive")
	}
	ctx, cancel := context.WithTimeout(ctx, udpAcquireTimeout)
	defer cancel()
	for attempt := 1; ; attempt++ {
		e, err := p.acquireSlot(ctx, TrafficInteractive, true, localGrace)
		localGrace = 0
		if err != nil {
			return nil, err
		}
		m, err := NewUDPClientManager(e.session, idle)
		if err != nil {
			p.release(e)
		} else {
			var assoc *UDPAssociation
			assoc, err = m.openClient(ctx, target, e)
			if err == nil {
				return assoc, nil
			}
		}
		if !errors.Is(err, ErrSessionClosed) && !errors.Is(err, ErrSessionExpired) &&
			!errors.Is(err, ErrSessionCapacity) && !errors.Is(err, ErrSessionReuseLimit) &&
			!errors.Is(err, ErrUDPManagerClosed) && !errors.Is(err, ErrUDPCloseUnconfirmed) {
			return nil, err
		}
		p.recoverOpenFailure(e, err)
		if attempt >= maxOpenAttempts {
			return nil, err
		}
	}
}

// removeEntry removes one session from the pool.
//
// When closeSession is true, the underlying connection is closed.
func (p *SessionPool) removeEntry(
	id uint64,
	closeSession bool,
) {
	if p == nil {
		return
	}

	p.mu.Lock()

	entry := p.entries[id]

	if entry == nil {
		p.mu.Unlock()
		return
	}

	delete(p.entries, id)

	p.mu.Unlock()

	if closeSession {
		_ = entry.session.Close()
	}

	p.signal()
}

// Detach only after admission was fenced under Session.mu. The writer is
// the sole owner of its buffered bytes. Even an empty queue can have a PSH
// and FIN in a blocked Flush. Never call Close on that snapshot alone.
// Caller holds p.mu. Limit concurrent detached sessions to MaxSessions.
func (p *SessionPool) retireLocked(entry *sessionEntry) {
	delete(p.entries, entry.id)
	p.retiring++
	p.wg.Add(1)
	entry.session.wakeDrain()
	go func() {
		defer p.wg.Done()
		timer := time.NewTimer(sessionDrainGrace)
		defer timer.Stop()
		select {
		case <-entry.session.Done():
		case <-p.ctx.Done():
		case <-timer.C:
			entry.session.fail(ErrSessionExpired)
		}
		// Done is closed before the transport and its two loops exit.
		// Do not release a retirement slot while cleanup is still running.
		_ = entry.session.Close()
		p.mu.Lock()
		p.retiring--
		p.mu.Unlock()
		p.signal()
	}()
}

func (p *SessionPool) pruneLocked(now time.Time, needUDP bool) int {
	removed := 0
	for id, entry := range p.entries {
		s := entry.session
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			delete(p.entries, id)
			removed++
			continue
		}
		if p.retiring >= p.cfg.MaxSessions {
			s.mu.Unlock()
			continue
		}
		expired := now.Sub(s.createdAt) >= s.maxLifetime
		idle := len(s.streams) == 0 && s.clientUDP == 0 && len(s.udpWaiting) == 0 && entry.reservations.Load() == 0
		excess := len(p.entries) > p.cfg.MinWarmSessions &&
			now.Sub(time.Unix(0, entry.lastUsed.Load())) >= p.cfg.IdleTimeout
		// Rotate at most one idle, potentially saturated UDP transport
		// on demand, only when there is no room to grow the pool.
		rotate := needUDP && p.creating == 0 && len(p.entries) == p.cfg.MaxSessions &&
			s.avoidNewUDPLocked()
		retire := expired || idle && (excess || s.udpUnconfirmed != 0 || s.totalStreams >= s.reuseLimit || rotate)
		if retire {
			s.beginDrainLocked(expired)
		}
		s.mu.Unlock()
		if retire {
			p.retireLocked(entry)
			removed++
		}
	}
	return removed
}

// Prune returns the number removed from selection. Graceful retirement
// completes asynchronously after the writer has flushed the final frame.
func (p *SessionPool) Prune() int {
	if p == nil {
		return 0
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return 0
	}
	n := p.pruneLocked(time.Now(), false)
	if n > 0 {
		p.signal()
	}
	return n
}

// prebuildReuseLocked speculatively dials one replacement session
// when every pooled session is close to exhausting its negotiated
// stream-reuse budget and the pool still has a free slot. It never
// retires or drains the busy sessions themselves: they keep serving
// their existing streams and leave through the normal idle prune.
// Caller holds p.mu.
func (p *SessionPool) prebuildReuseLocked() {
	if p.closed || p.creating != 0 ||
		len(p.entries) == 0 || len(p.entries) >= p.cfg.MaxSessions {
		return
	}
	usable := false
	for _, entry := range p.entries {
		limit, used, ok := entry.session.reuseBudget()
		if !ok {
			continue
		}
		usable = true
		reserve := max(limit/reusePrebuildDivisor, 1)
		if limit-used > reserve {
			// At least one session still has ample budget; new
			// streams can land there, so a spare is not needed yet.
			return
		}
	}
	if !usable {
		return
	}
	p.growLocked()
}

// maintenanceLoop periodically checks session health and idle state.
func (p *SessionPool) maintenanceLoop() {
	defer p.wg.Done()

	ticker := time.NewTicker(
		p.cfg.CheckInterval,
	)
	defer ticker.Stop()

	for {
		select {
		case <-p.ctx.Done():
			return

		case <-ticker.C:
			p.Prune()
			p.mu.Lock()
			p.prebuildReuseLocked()
			p.mu.Unlock()
			// Known overlap, accepted: prebuildReuseLocked and the
			// prewarm refill below can both decide to dial around the
			// same tick. Capacity stays safe because every dial is
			// charged to p.creating under p.mu (growLocked inline,
			// createSession before dialing), so MaxSessions cannot be
			// exceeded; the worst case is one speculative session
			// dialed slightly earlier than the refill alone would
			// have dialed it. Pools that never enable prewarm (the
			// Xray client) only ever take the prebuild path.
			// Only pools explicitly warmed by the caller reconnect in the
			// background. At most one new dial per tick, outside p.mu.
			p.mu.Lock()
			refill := p.prewarm && !p.closed && len(p.entries)+p.creating < p.cfg.MinWarmSessions
			p.mu.Unlock()
			if refill {
				_, _ = p.createSession(p.ctx, false)
			}
		}
	}
}

// Count returns the number of sessions currently registered.
func (p *SessionPool) Count() int {
	if p == nil {
		return 0
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	return len(p.entries)
}

// CreatingCount returns the number of session factories
// currently executing.
func (p *SessionPool) CreatingCount() int {
	if p == nil {
		return 0
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	return p.creating
}

// ActiveStreamCount returns the number of active TCP streams in the pool.
func (p *SessionPool) ActiveStreamCount() int {
	if p == nil {
		return 0
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	total := 0

	for _, entry := range p.entries {
		total += entry.session.Load()
	}

	return total
}

// TotalReservationCount returns the number of pending stream
// allocations across all sessions.
func (p *SessionPool) TotalReservationCount() int64 {
	if p == nil {
		return 0
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	var total int64

	for _, entry := range p.entries {
		total += entry.reservations.Load()
	}

	return total
}

// LastCreateError returns the most recent session creation error.
//
// The returned value is nil if no creation has failed.
func (p *SessionPool) LastCreateError() error {
	if p == nil {
		return ErrPoolClosed

	}

	value := p.lastCreateError.Load()
	if value == nil {
		return nil
	}

	message, ok := value.(string)
	if !ok || message == "" {
		return nil
	}

	return errors.New(message)
}

// Healthy reports whether the pool is open and has at least
// one healthy session.
func (p *SessionPool) Healthy() bool {
	if p == nil {
		return false
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	if p.closed {
		return false
	}

	for _, entry := range p.entries {
		if entry.session.Healthy() {
			return true
		}
	}

	return false
}

// Close terminates the pool and closes all underlying sessions.
func (p *SessionPool) Close() error {
	if p == nil {
		return nil
	}

	p.closeOnce.Do(func() {
		p.mu.Lock()

		p.closed = true

		entries := make(
			[]*sessionEntry,
			0,
			len(p.entries),
		)

		for _, entry := range p.entries {
			entries = append(entries, entry)
		}

		clear(p.entries)

		p.mu.Unlock()

		p.cancel()

		p.signal()

		for _, entry := range entries {
			_ = entry.session.Close()
		}

		p.wg.Wait()
	})

	return nil
}
