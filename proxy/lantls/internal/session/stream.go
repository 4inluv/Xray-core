package session

import (
	"bufio"
	"bytes"
	"container/list"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/proxy/lantls/internal/config"
	"github.com/xtls/xray-core/proxy/lantls/internal/egress"
	"github.com/xtls/xray-core/proxy/lantls/internal/metrics"
	"github.com/xtls/xray-core/proxy/lantls/internal/protocol"
)

// pendingLimitOrDefault resolves a session's async pending
// stream budget: the configured value when the options carry
// one (the server's resolved session.open.max_pending_streams),
// else the mechanism default.
func pendingLimitOrDefault(limit int) int {
	if limit > 0 {
		return limit
	}
	return defaultMaxAsyncPendingStreams
}

var (
	ErrSessionClosed       = errors.New("session is closed")
	ErrSessionExpired      = errors.New("session lifetime exceeded")
	ErrSessionCapacity     = errors.New("session stream capacity reached")
	ErrSessionReuseLimit   = errors.New("session reuse limit reached")
	ErrStreamClosed        = errors.New("stream is closed")
	ErrStreamReset         = errors.New("stream was reset")
	ErrAsyncPendingTimeout = errors.New("async stream open timed out")
	ErrStreamAlreadyClosed = errors.New("stream write side is closed")
	ErrStreamIDExhausted   = errors.New("stream ID space exhausted")
	ErrIncomingRejected    = errors.New("incoming stream rejected")
)

const (
	defaultWriteQueueSize = 256
	sessionDrainGrace     = 30 * time.Second

	// Two-phase (async) stream establishment bounds. A stream
	// the accepting side has acknowledged with SYNACK Accepted
	// but not yet confirmed with CmdStreamConnected is pending:
	// at most defaultMaxAsyncPendingStreams of them may exist
	// per session (further SYNs fall back to the synchronous
	// path), and each must resolve within
	// defaultAsyncPendingTimeout (the egress dial timeout is
	// 10s; this leaves ample room for relay startup) or the
	// stream is reset and its buffered early data discarded.
	// The opener applies the same deadline to its second phase:
	// a stream whose CONNECTED (or RST) never arrives is reset
	// locally once it expires, so a lost terminal frame cannot
	// leave the opener waiting forever.
	//
	// The values are the configuration package's mechanism
	// constants (the pending count is the default of the
	// session.open.max_pending_streams key; the timeout is a
	// fixed mechanism parameter), aliased — not restated — so
	// the reference documentation generated from the config
	// package cannot drift from the runtime.
	defaultMaxAsyncPendingStreams = config.DefaultOpenMaxPendingStreams
	defaultAsyncPendingTimeout    = config.OpenPendingTimeoutSeconds * time.Second

	// maxAsyncPendingBufferedBytesPerStream caps how much
	// early data one pending stream may hold against the
	// session while its destination is still being dialed.
	// The negotiated windows are the steady-state bound, but
	// they are sized for established traffic (8MiB stream /
	// 16MiB session in production): without a sub-limit, a
	// burst of slow dials could pin the whole session window
	// in streams that may never connect, starving established
	// streams of credit. 256KiB per pending stream (32 streams
	// worst case = 8MiB, half the production session window)
	// is far above any real first flight (a TLS ClientHello or
	// an HTTP request is a few KiB) while keeping at least
	// half the session credit reserved for connected streams.
	// The opener enforces it on itself from the Accepted
	// transition until Connected through the per-stream
	// early-data allowance in the flow controller (see
	// flowState.reserve); a non-cooperative opener remains
	// bounded by the negotiated windows and the
	// receive-buffer caps.
	//
	// Scope note (rework round 2 documentation correction):
	// the 8MiB figure bounds ONLY the Accepted-phase data of
	// the at most 32 async pending slots. It is not a bound
	// on all unconfirmed data: streams in the LocalPending
	// phase whose SYNs take the synchronous path on the
	// accepting side (pending budget exhausted) also hold
	// unconfirmed data against the same session credit,
	// bounded per stream by the 64KiB optimistic hard cap
	// (maxOptimisticUnconfirmedBytes) and in aggregate by
	// the negotiated session window — a separate envelope.
	defaultMaxAsyncPendingBufferedBytes = config.OpenAcceptedStreamBufferBytes

	// maxOptimisticUnconfirmedBytes caps how much data one
	// stream may send in the local optimistic phase — after
	// its SYN, before any server acknowledgement. The binding
	// limit is always the peer's granted credit (authoritative
	// window, or the provisional window before the correction);
	// this hard cap applies on top of it because the
	// provisional window is not a lower bound for every legal
	// peer (V2Settings.Validate admits stream windows as small
	// as 1024 bytes) and because a stream the peer goes on to
	// reject wastes everything it sent: 64KiB — the
	// provisional stream window, deliberately the same
	// conservative value — covers a first flight by two orders
	// of magnitude while bounding the per-stream waste, and
	// 32 concurrent optimistic streams waste at most 2MiB,
	// one eighth of the production session window.
	maxOptimisticUnconfirmedBytes = config.OpenLocalPendingBufferBytes

	// maxRejectedStreamIDs is the soft bound of the accepting
	// side's rejected-stream record (see Session.rejected),
	// and rejectedStreamTTL is the minimum retention of an
	// entry. Eviction is time-and-capacity combined: an entry
	// may only be dropped once it is older than the TTL — far
	// beyond any plausible in-flight window for trailing
	// data — and the set is NEVER cleared wholesale. The
	// previous clear-on-full policy could forget a rejection
	// whose trailing PSH was still in flight; that PSH then
	// hit the unknown-stream path and failed the whole
	// session (rework round 2, P1-1). If the set is at the
	// bound with every entry still inside its TTL, it grows
	// past the bound instead of forgetting a live rejection;
	// growth is bounded by the SYN admission rate times the
	// TTL, and admission itself is capped by maxStreams churn.
	maxRejectedStreamIDs = 4096
	rejectedStreamTTL    = 5 * time.Minute
)

// Accepting-side two-phase stream states (Stream.acceptPhase).
const (
	asyncPhaseNone uint32 = iota
	asyncPhasePending
	asyncPhaseResolved
)

// Opening-side two-phase stream states (Stream.openPhase).
// The three establishment tiers are distinct success levels
// and must not be conflated by callers: LocalPending means
// the stream exists only locally (the peer has confirmed
// nothing — the SYN may still be in flight, or already
// refused); Accepted means the accepting side admitted the
// stream and is dialing; Connected means the destination
// connection is established.
const (
	openPhaseNone uint32 = iota
	openPhaseAwaitingSYNACK
	openPhaseLocalPending
	openPhaseAccepted
	openPhaseConnected
	openPhaseClosed
)

// Negotiation outcomes for an optimistic client session
// (Session.negoState). The state is stored before
// settingsConfirm is closed, in both directions.
const (
	negoPending int32 = iota
	negoConfirmed
	negoFailed
)

// IncomingStreamHandler handles an incoming logical TCP stream.
//
// The handler should establish the destination connection and start
// bidirectional copying before returning nil.
//
// It must not retain unbounded data in memory.
//
// On a session that negotiated two-phase (async) establishment
// the opener is acknowledged (SYNACK Accepted) before the
// handler runs; the handler contract is unchanged, only the
// acknowledgment timing moves. A handler error then reaches
// the opener as a stream reset instead of a SYNACK failure
// status.
type IncomingStreamHandler func(
	context.Context,
	*Stream,
	protocol.Address,
) error

type synResult struct {
	status uint8
	err    error
}

// Session represents one authenticated multiplexed TLS connection.
type Session struct {
	conn net.Conn

	maxFrameSize int
	maxStreams   int
	maxLifetime  time.Duration
	reuseLimit   int

	// frameCeiling is the effective frame-size ceiling used by
	// every send validation and read bound. It starts at
	// maxFrameSize; on an optimistic client session the
	// settings correction recomputes it from the local ceiling
	// the dial started with (localFrameCeiling) and the
	// authoritative peer advertisement, converging to exactly
	// the value a synchronous dial would have produced.
	frameCeiling      atomic.Int64
	localFrameCeiling int

	// sustainedPad is the live sustained-padding state, if the
	// negotiated padding mode uses it. It mirrors
	// options.sustained at construction; the settings
	// correction rebuilds it when the authoritative padding
	// mode differs from the one the session was created with,
	// so the write loop reads it atomically instead of through
	// options.
	sustainedPad atomic.Pointer[sustainedPadding]

	ctx    context.Context
	cancel context.CancelFunc

	// counters receives lifecycle metrics for this session.
	// It is nil unless the embedding server installs one via
	// SetCounters; all counter methods are nil-safe.
	counters *metrics.Counters

	done     chan struct{}
	draining atomic.Bool

	queue   *fairQueue
	flow    *flowState
	options sessionOptions
	retired map[uint32]struct{}

	// settingsMu guards options.peer, which is immutable for
	// every session except an optimistic client session: there
	// the server's authoritative settings arrive as a correction
	// after the session has started (see applyServerSettings).
	settingsMu sync.Mutex

	// settingsConfirm is non-nil only on optimistic client
	// sessions; it is closed once the negotiation outcome is
	// known, in either direction. The outcome itself lives in
	// negoState, which is always written BEFORE the channel is
	// closed, so a waiter that wakes on the channel can tell a
	// confirmed session from a failed one (a failed negotiation
	// must never admit traffic, even in the window before the
	// session's teardown becomes visible).
	settingsConfirm chan struct{}
	confirmOnce     sync.Once
	negoState       atomic.Int32

	// onServerSettings, when set, is invoked with the
	// authoritative server settings at the moment they are
	// applied (synchronously during negotiation, or by the
	// correction path on an optimistic session).
	onServerSettings func(ServerSettings)

	// onNegoUnconfirmedDeath, when set, is invoked exactly
	// once from the session teardown path if the session ends
	// while its negotiation outcome is still pending. It runs
	// synchronously before the session's Done channel closes,
	// so a pool redial triggered by the death is guaranteed to
	// observe whatever negotiation state the callback records
	// (the previous watcher-goroutine design could lose that
	// race and redial optimistically against a server that had
	// just rejected the optimistic flight).
	onNegoUnconfirmedDeath func()

	mu sync.Mutex

	streams map[uint32]*Stream
	pending map[uint32]chan synResult

	nextStreamID uint32
	totalStreams int
	// Client-side admission, including direct opens on a pooled session.
	poolEntry *sessionEntry
	clientUDP int
	udpIssued int // distinct client UDP IDs allocated on this transport

	// asyncOpen records whether this session negotiated
	// two-phase stream establishment. On the accepting side it
	// gates sending SYNACK Accepted / CmdStreamConnected; on
	// the opening side it is observational only — the opener
	// keys its behavior off the SYNACK status it receives,
	// which only an async-negotiated peer ever sends as
	// Accepted. Set before launch, or by applyServerSettings
	// on an optimistic client session.
	asyncOpen atomic.Bool

	// optimisticOpen records whether this session negotiated
	// local optimistic open (version 5): the opener may send
	// stream data before any acknowledgement. It is a separate
	// capability from asyncOpen — a peer can confirm two-phase
	// replies without tolerating pre-acknowledgement data. On
	// the accepting side it changes nothing (receive state is
	// built at SYN admission in every mode; what it certifies
	// is the rejected-stream trailing-data handling in
	// handlePSH). Set before launch, or by applyServerSettings
	// on an optimistic client session; provisional and cached
	// settings never carry it (see dialSessionOptimistic).
	optimisticOpen atomic.Bool

	// rejected records stream IDs this side refused at SYN
	// admission (accepting side), with the time of refusal,
	// so trailing frames of an optimistic opener — above all
	// PSH sent before the rejection could arrive — are
	// discarded per-stream instead of failing the session as
	// unknown-stream traffic. Guarded by mu; entries are
	// evicted only past rejectedStreamTTL (see
	// noteRejectedLocked) — never by wholesale clearing, so a
	// record still inside the late-data window cannot be
	// forgotten (rework round 2, P1-1).
	rejected map[uint32]time.Time

	// rejectedQueue is the rejection order behind the
	// rejected map: a time-ordered list holding exactly one
	// record per live map entry, with rejectedElems indexing
	// the records by stream ID. Refusing an already-recorded
	// ID refreshes its single record in place and moves it
	// to the back — it never appends a duplicate. The round 3
	// design appended one record per refusal call while the
	// map deduplicated by ID, so repeated refusals of one ID
	// (a peer retransmitting a refused SYN, say) grew the
	// queue without bound behind a one-entry map, and the
	// eviction walk — gated on the map reaching its bound —
	// never ran to reclaim even the expired history (rework
	// round 4, P1-2). With one record per ID the queue
	// length is bounded by the map length by construction:
	// len(queue) == len(rejected), always. Eviction consumes
	// the list from the front, which makes expiring old
	// rejections an amortized O(1) prefix drop instead of a
	// full-map scan on every insertion past the bound
	// (rework round 3, bonus P1: at the bound, a scan-per-
	// insert is quadratic in a sustained rejection stream).
	rejectedQueue *list.List
	rejectedElems map[uint32]*list.Element

	// provisionalSettings marks a client session created from
	// conservative provisional settings with no negotiation
	// cache behind it (cold-start Settings pipelining). The
	// correction path treats it specially when the server
	// turns out not to advertise V2 parameters at all.
	provisionalSettings bool

	// forwardGrace is the backstop bound on how long a
	// preserved stream's handler context may outlive its
	// session (see newStreamHandlerContext): when the
	// session ends, a preserved stream's relay finishes its
	// final writes to the destination on a lifecycle
	// independent of the session teardown, and its
	// completion retires the context at once — the grace
	// only cancels and reaps a relay that never finishes
	// (rework round 5, NEW-P1-5). It is a field so tests can
	// shrink it; production construction installs
	// sessionDrainGrace, the same bound the drain semantics
	// give a retiring session's streams to finish.
	forwardGrace time.Duration

	// Async open admission state, protected by mu: the number
	// of streams currently between Accepted and Connected on
	// this session (accepting side), and its bounds. The
	// bounds are fields so tests can shrink them; production
	// construction always installs the defaults above.
	asyncPending        int
	asyncPendingLimit   int
	asyncPendingTimeout time.Duration

	// Zero until this transport confirms UDP_CLOSE. The following maps,
	// counters and generation state are protected by mu.
	udpCloseOffered bool
	udpCloseRole    atomic.Uint32
	udpWaiting      map[uint32]*time.Timer
	udpSlotChanged  chan struct{} // allocated only for direct manager waiters
	udpUnconfirmed  int           // slots with an uncertain peer teardown
	serverUDP       int
	udpStates       []byte

	closed      bool
	terminalErr error

	incomingHandler IncomingStreamHandler

	codec *protocol.CommandCodec

	heartbeat      atomic.Pointer[HeartbeatController]
	padding        atomic.Pointer[PaddingState]
	paddingUpdates atomic.Pointer[PaddingUpdateController]
	udpManager     atomic.Pointer[UDPManager]

	createdAt time.Time

	lastActivity     atomic.Int64
	lastRealActivity atomic.Int64
	// lastFlushOK is the last time the writer pushed bytes to the
	// transport successfully. Pool placement reads it to spot a
	// session stalled on loss recovery even before its flow-control
	// debt grows.
	lastFlushOK atomic.Int64

	closeOnce sync.Once
	closeErr  error

	wg sync.WaitGroup
}

// Stream represents one logical TCP stream.
//
// A Stream implements io.ReadWriteCloser and supports half-close
// through CloseWrite.
type Stream struct {
	id      uint32
	session *Session

	recv       bytes.Buffer
	recvNotify chan struct{}
	ready      chan struct{}
	readyOnce  sync.Once
	// connected closes when stream establishment is fully
	// confirmed: together with ready for a synchronous open,
	// or on CmdStreamConnected for a two-phase (async) open,
	// whose ready closes earlier, at SYNACK Accepted.
	connected     chan struct{}
	connectedOnce sync.Once
	// acceptPhase is the accepting side's two-phase state for
	// an incoming stream (asyncPhase* values). The terminal
	// transition out of asyncPhasePending is claimed by
	// compare-and-swap: exactly one of handler completion,
	// the pending deadline, or stream removal wins it and
	// performs the terminal actions, so a stream can never be
	// confirmed and reset by two paths at once.
	acceptPhase atomic.Uint32
	// established records that the accepting side's handler
	// has returned success: establishment is over and a relay
	// owns the stream's forwarding. It is the ACCEPTING side's
	// completion record only — an opening-side stream has no
	// handler and never sets it; its equivalent record is
	// openPhaseConnected. Lifecycle predicates must consult
	// establishmentComplete, never this field alone (rework
	// round 6, NEW-P0-3). It separates the handler
	// context's four lifecycles (see newStreamHandlerContext):
	// before establishment, stream removal cancels the context
	// to stop an in-flight dial; after it, a removal caused by
	// the normal both-FIN drain must NOT cancel it — the relay
	// may still hold data it read from the stream and has not
	// finished writing to the destination, and cancelling
	// would close the destination connection mid-write and
	// silently truncate the tail (rework round 3, NEW-P0-1).
	established atomic.Bool
	// rstClaimed arbitrates the stream's terminal RST: the
	// first terminal path to claim it is the only one that
	// puts an RST on the wire for this stream. The pending
	// deadline, the handler-failure path, the opener deadline
	// and Stream.Close can all reach the terminal transition
	// concurrently; the accept-phase claim orders the state
	// machine, and this claim orders the frame itself, so
	// their interleavings emit exactly one RST (rework
	// round 2, P0-3).
	rstClaimed atomic.Bool
	// openPhase is the opening side's two-phase state for an
	// outgoing stream (openPhase* values). It is transitioned
	// only by the read loop while handling SYNACK / CONNECTED,
	// never by the goroutine blocked in OpenStream, so a
	// CONNECTED that arrives immediately after its SYNACK is
	// validated against the state the SYNACK already set.
	openPhase atomic.Uint32
	// Establishment bookkeeping, guarded by the owning
	// session's mu: the pending deadline timer (accepting
	// side), the handler context cancel and its stream-done
	// hook (accepting side), and the second-phase deadline
	// timer (opening side).
	pendingTimer  *time.Timer
	pendingCancel context.CancelFunc
	pendingStop   func() bool
	openTimer     *time.Timer
	// preserveCancel is the completion hook for a stream
	// whose forwarding was preserved past its session's end
	// (see Session.newStreamHandlerContext): armed by the
	// handler-context bridge at the session's end, it
	// releases the handler context the moment the stream
	// reaches its terminal state, so forwarding completion —
	// not the forward-grace timer — retires the context
	// (rework round 5, NEW-P1-5). Guarded by mu, consumed by
	// abort.
	preserveCancel context.CancelFunc
	// pendingBuffered is this stream's contribution to the
	// session's async-pending-buffered gauge: early-data bytes
	// delivered while the stream's establishment was still
	// unresolved and not yet consumed. It is guarded by
	// st.mu — deliver adds under it, consumeLocked settles
	// under it, and releasePendingBuffered zeroes it at the
	// terminal transition under it — so the gauge settles
	// atomically with the phase change and always returns to
	// zero (rework round 2, P1-3).
	pendingBuffered int
	// These counters are protected by session.flow.mu.
	sendLeft, recvLeft, recvConsumed int
	// earlyDataCap bounds how many bytes this stream may send
	// before its establishment completes (0 = unbounded): the
	// local optimistic hard cap while LocalPending, then the
	// Accepted-phase sub-limit until Connected. earlyDataSent
	// counts bytes reserved against it. Both are guarded by
	// session.flow.mu and transitioned only by the read loop
	// (see flowState.reserve / setEarlyDataCap).
	earlyDataCap, earlyDataSent int

	done      chan struct{}
	remoteEOF chan struct{}

	mu sync.Mutex

	localClosed  bool
	remoteClosed bool

	resetErr error

	writeGate chan struct{}

	closeOnce sync.Once
	abortOnce sync.Once
	eofOnce   sync.Once
}

// NewSession creates a multiplexed session over an established
// authenticated connection.
//
// maxFrameSize is the maximum permitted frame payload size.
//
// maxStreams limits concurrently active streams.
//

// maxLifetime stops new opens. Existing streams have up to sessionDrainGrace to finish.
//
// reuseLimit limits the total number of streams created during
// this session's lifetime.
func NewSession(
	conn net.Conn,
	maxFrameSize int,
	maxStreams int,
	maxLifetime time.Duration,
	reuseLimit int,
) (*Session, error) {
	return newSession(conn, nil, maxFrameSize, maxStreams, maxLifetime, reuseLimit)
}

// NewSessionWithCodec creates a session that uses a deployment-specific
// command codec for its frame serialization.
func NewSessionWithCodec(
	conn net.Conn,
	codec *protocol.CommandCodec,
	maxFrameSize int,
	maxStreams int,
	maxLifetime time.Duration,
	reuseLimit int,
) (*Session, error) {
	return newSession(conn, codec, maxFrameSize, maxStreams, maxLifetime, reuseLimit)
}

func newSession(
	conn net.Conn,
	codec *protocol.CommandCodec,
	maxFrameSize int,
	maxStreams int,
	maxLifetime time.Duration,
	reuseLimit int,
) (*Session, error) {
	session, err := newConfiguredSession(conn, codec, maxFrameSize, maxStreams, maxLifetime, reuseLimit, defaultSessionOptions(maxFrameSize))
	if err != nil {
		return nil, err
	}
	session.launch()
	return session, nil
}

func newConfiguredSession(conn net.Conn, codec *protocol.CommandCodec, maxFrameSize, maxStreams int,
	maxLifetime time.Duration, reuseLimit int, options sessionOptions) (*Session, error) {
	if conn == nil {
		return nil, errors.New("session connection cannot be nil")
	}

	if codec == nil {
		codec = protocol.IdentityCommandCodec()
	}

	if maxFrameSize < 1024 ||
		maxFrameSize > 16<<20 {
		return nil, errors.New("invalid maximum frame size")
	}

	if maxStreams < 1 {
		return nil, errors.New("maximum stream count must be positive")
	}

	if maxLifetime <= 0 {
		return nil, errors.New("maximum session lifetime must be positive")
	}

	if reuseLimit < 1 {
		return nil, errors.New("session reuse limit must be positive")
	}

	ctx, cancel := context.WithCancel(context.Background())

	now := time.Now()

	s := &Session{

		conn:         conn,
		codec:        codec,
		maxFrameSize: maxFrameSize,
		maxStreams:   maxStreams,
		maxLifetime:  maxLifetime,
		reuseLimit:   reuseLimit,

		ctx:    ctx,
		cancel: cancel,

		done: make(chan struct{}),

		queue:   newFairQueue(maxStreams),
		flow:    newFlowState(options),
		options: options,
		retired: make(map[uint32]struct{}),

		streams: make(map[uint32]*Stream),
		pending: make(map[uint32]chan synResult),

		asyncPendingLimit:   pendingLimitOrDefault(options.asyncPendingLimit),
		asyncPendingTimeout: defaultAsyncPendingTimeout,
		forwardGrace:        sessionDrainGrace,

		nextStreamID: 1,

		createdAt: now,
	}

	s.frameCeiling.Store(int64(maxFrameSize))
	if options.sustained != nil {
		s.sustainedPad.Store(options.sustained)
	}

	s.lastActivity.Store(now.UnixNano())
	s.lastRealActivity.Store(now.UnixNano())
	return s, nil
}

// frameCeiling returns the session's effective frame-size
// ceiling (see the field comment on Session). Sessions built
// by hand (tests, partial fixtures) that never passed through
// newConfiguredSession fall back to the plain field.
func (s *Session) frameCeilingValue() int {
	if v := s.frameCeiling.Load(); v > 0 {
		return int(v)
	}
	return s.maxFrameSize
}

// confirmSettings records a successful negotiation outcome and
// wakes negotiation waiters. The state is stored before the
// channel closes so no waiter can observe the wake without the
// outcome.
func (s *Session) confirmSettings() {
	s.negoState.Store(negoConfirmed)
	s.confirmOnce.Do(func() {
		close(s.settingsConfirm)
	})
}

// failSettings records a failed negotiation outcome and wakes
// negotiation waiters, with the same store-before-close
// ordering as confirmSettings.
func (s *Session) failSettings() {
	s.negoState.Store(negoFailed)
	s.confirmOnce.Do(func() {
		close(s.settingsConfirm)
	})
}

// SetCounters installs the metrics counters for this session.
//
// It must be called before launch. Passing nil disables metrics
// for the session.
func (s *Session) SetCounters(c *metrics.Counters) {
	if s == nil {
		return
	}

	s.counters = c
}

// Launch only after the negotiated options, handlers and controllers have been
// installed; fast peers may send SYN as soon as Settings negotiation completes.
func (s *Session) launch() {
	s.counters.IncSessionsOpened()
	s.counters.AddActiveSessions(1)

	s.wg.Add(2)
	go s.readLoop()
	go s.writeLoop()
	go s.expiryLoop()
}

// SetIncomingStreamHandler installs the handler for remote SYN frames.

func (s *Session) SetIncomingStreamHandler(
	handler IncomingStreamHandler,
) error {
	if s == nil {
		return errors.New("session is nil")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return ErrSessionClosed
	}

	s.incomingHandler = handler

	return nil
}

// SetHeartbeatController attaches the heartbeat controller that
// drives keepalive for this session.
func (s *Session) SetHeartbeatController(h *HeartbeatController) {
	if s != nil {
		s.heartbeat.Store(h)
	}
}

// SetPaddingState attaches the padding state used to shape the
// first application packets of this session.
func (s *Session) SetPaddingState(p *PaddingState) {
	if s != nil {
		s.padding.Store(p)
	}
}

// SetPaddingUpdateController attaches the controller that accepts
// padding scheme updates for this session.
func (s *Session) SetPaddingUpdateController(c *PaddingUpdateController) {
	if s != nil {
		s.paddingUpdates.Store(c)
	}
}

// AttachUDPManager attaches the UDP association manager that
// handles CmdUDP frames for this session.
func (s *Session) AttachUDPManager(m *UDPManager) {
	if s != nil && m != nil && m.session == s {
		m.mu.RLock()
		defer m.mu.RUnlock()
		s.mu.Lock()
		defer s.mu.Unlock()
		if !s.closed && !m.closed {
			s.udpManager.CompareAndSwap(nil, m)
		}
	}
}

// isClosed reports whether session teardown has begun.
func (s *Session) isClosed() bool {
	if s == nil {
		return true
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	return s.closed
}

// Healthy reports whether the session transport is usable.
func (s *Session) Healthy() bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return !s.closed && !s.draining.Load() && time.Since(s.createdAt) < s.maxLifetime
}

// Load returns the TCP stream count. Admission also accounts for UDP and reservations.
func (s *Session) Load() int {
	if s == nil {
		return 0
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	return len(s.streams)
}

// CanOpenStream reports whether another stream can be allocated.
func (s *Session) CanOpenStream() bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.admissionLocked()
	return err == nil
}

// CreatedAt returns the session creation time.
func (s *Session) CreatedAt() time.Time {
	if s == nil {
		return time.Time{}
	}

	return s.createdAt
}

// TotalStreams returns the number of streams created during
// this session's lifetime.
func (s *Session) TotalStreams() int {
	if s == nil {
		return 0
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	return s.totalStreams
}

// Done returns a channel closed when the session terminates.
func (s *Session) Done() <-chan struct{} {
	if s == nil {
		ch := make(chan struct{})
		close(ch)
		return ch
	}

	return s.done
}

// sendFrame queues a frame for serialized transmission.
func (s *Session) sendFrame(ctx context.Context, frame *protocol.Frame) error {
	return s.sendFrameUntil(ctx, nil, frame)
}

func (s *Session) sendFrameUntil(ctx context.Context, done <-chan struct{}, frame *protocol.Frame) error {
	if s == nil {
		return ErrSessionClosed
	}
	if ctx == nil {
		return errors.New("frame context cannot be nil")
	}
	if frame == nil {
		return protocol.ErrInvalidFrame
	}
	if err := frame.Validate(s.frameCeilingValue()); err != nil {
		return err
	}
	return s.queue.enqueue(ctx, s.done, done, frame)
}

// writeLoop is the only goroutine allowed to write protocol frames
// to the underlying connection.
func (s *Session) writeLoop() {
	defer s.wg.Done()
	writer := bufio.NewWriterSize(s.conn, s.options.relayBuffer)
	var timer *time.Timer
	var tick <-chan time.Time
	// The chaff timer runs whenever the session carries idle
	// parameters, even if sustained padding is not (yet) the
	// negotiated mode: on an optimistic client session the
	// settings correction can switch sustained padding on or
	// off after launch, and the tick re-reads the live state.
	if s.options.idleMax > 0 {
		timer = time.NewTimer(chaffInterval(0, s.options.idleMin, s.options.idleMax))
		tick = timer.C
		defer timer.Stop()
	}
	write := func(frame *protocol.Frame) error {
		if err := s.codec.WriteFrame(writer, frame, s.frameCeilingValue()); err != nil {
			return err
		}

		s.counters.IncFramesSent()

		switch frame.Command {
		case protocol.CmdPSH:
			s.counters.AddBytesSent(uint64(len(frame.Payload)))

		case protocol.CmdUDP:
			// Business bytes only: the encoded address header is
			// protocol overhead, not datagram payload.
			s.counters.AddUDPPayloadBytesSent(uint64(udpDatagramLen(frame.Payload)))

		case protocol.CmdWaste:
			s.counters.IncPaddingFramesSent()
			s.counters.AddPaddingBytesSent(uint64(len(frame.Payload)))
		}

		return nil
	}
	flush := func() bool {
		if err := writer.Flush(); err != nil {
			s.fail(fmt.Errorf("flush session frames: %w", err))
			return false
		}
		s.lastFlushOK.Store(time.Now().UnixNano())
		return true
	}
	writeWaste := func(frames []*protocol.Frame, idle bool) bool {
		for _, f := range frames {
			if err := write(f); err != nil {
				s.fail(fmt.Errorf("write padding: %w", err))
				return false
			}
			// The aggregate padding counters are updated by write;
			// the idle/active split is only known at this call site.
			if idle {
				s.counters.IncPaddingIdleFramesSent()
				s.counters.AddPaddingIdleBytesSent(uint64(len(f.Payload)))
			} else {
				s.counters.IncPaddingActiveFramesSent()
				s.counters.AddPaddingActiveBytesSent(uint64(len(f.Payload)))
			}
		}
		return true
	}
	for {
		if stopped(s.done) {
			return
		}
		frame, wake := s.queue.pop()
		if frame == nil {
			// Only the writer knows that the final FIN and any buffered
			// data have reached the transport. Recheck the queue last.
			if s.draining.Load() && s.canFinishWrites() && !s.udpManager.Load().hasWork() && !s.queue.hasPending() {
				if flush() {
					s.fail(ErrSessionExpired)
				}
				return
			}
			select {
			case <-s.done:
				return
			case <-wake:
				continue
			case <-tick:
				idleFor := time.Since(time.Unix(0, s.lastRealActivity.Load()))
				if pad := s.sustainedPad.Load(); pad != nil && !s.queue.hasPending() && idleFor >= s.options.idleMin {
					if !writeWaste(pad.chaff(s.options.chaffSize, s.frameCeilingValue()), true) || !flush() {
						return
					}
				}
				timer.Reset(chaffInterval(idleFor, s.options.idleMin, s.options.idleMax))
				continue
			}
		}
		if err := write(frame); err != nil {
			s.fail(fmt.Errorf("write session frame: %w", err))
			return
		}
		if frame.IsDataFrame() {
			s.lastRealActivity.Store(time.Now().UnixNano())
		}
		if pad := s.sustainedPad.Load(); pad != nil {
			if frame.IsDataFrame() {
				pad.credit(len(frame.Payload))
				if size, err := FrameWireSize(frame.StreamID, len(frame.Payload)); err == nil {
					if !writeWaste(pad.pad(size, s.frameCeilingValue()), false) {
						return
					}
				}
			}
		} else if ps := s.padding.Load(); ps != nil {
			if size, err := FrameWireSize(frame.StreamID, len(frame.Payload)); err == nil {
				if waste, _, _, err := ps.PadApplicationPacket(size, min(s.frameCeilingValue(), MaxPaddingSize)); err == nil {
					if !writeWaste(waste, false) {
						return
					}
				}
			}
		}
		// Burst coalescing (design v0.4 section 4, v0.5 F4):
		// flush only once the queue has drained. Frames that are
		// already waiting are written into the same buffered
		// flush, so a cross-stream burst leaves as a small number
		// of full TLS records instead of one record per frame,
		// while a lone frame still flushes immediately and pays
		// no added latency. This is also what makes TLS record
		// sizes load-dependent: small when idle, up to the 16KiB
		// record maximum under load.
		// UDP capacity handoff has an ACK deadline. Flush both ends of
		// that exchange even with a continuous backlog on other IDs.
		handoff := frame.Command == protocol.CmdUDPClose || frame.Command == protocol.CmdUDPCloseAck
		if (handoff || !s.queue.hasPending()) && !flush() {
			return
		}
		s.lastActivity.Store(time.Now().UnixNano())
	}
}

// readLoop continuously reads frames and dispatches them
// to their corresponding logical streams.
func (s *Session) readLoop() {
	defer s.wg.Done()
	reader := bufio.NewReaderSize(s.conn, s.options.relayBuffer)

	for {
		frame, err := s.codec.ReadFrame(
			reader,
			s.frameCeilingValue(),
		)

		if err != nil {
			// Only EOF between complete frames is graceful. Truncated
			// headers can wrap io.EOF and must take the failure path.
			if err == io.EOF {
				s.udpManager.Load().drainOnEOF()
				s.fail(io.EOF)
			} else {
				// A local teardown (heartbeat failure, session
				// expiry, server shutdown) closes the connection
				// under the blocked read, and the error that
				// wakes readLoop is then an echo of our own
				// close, not a peer protocol violation. Counting
				// it would report one phantom protocol error for
				// every locally closed session, so only errors
				// observed while the session is still open are
				// counted.
				if !s.isClosed() && !errors.Is(err, net.ErrClosed) {
					s.counters.IncProtocolErrors()
				}

				s.fail(fmt.Errorf(
					"read session frame: %w",
					err,
				))
			}

			return
		}

		s.counters.IncFramesReceived()

		if frame.Command == protocol.CmdPSH {
			s.counters.AddBytesReceived(uint64(len(frame.Payload)))
		}

		s.lastActivity.Store(time.Now().UnixNano())
		if frame.IsDataFrame() {
			s.lastRealActivity.Store(time.Now().UnixNano())
		}

		if err := s.dispatchFrame(frame); err != nil {
			s.fail(fmt.Errorf(
				"handle session frame: %w",
				err,
			))

			return
		}
	}
}

// handleFrame dispatches an incoming frame.
func (s *Session) handleFrame(
	frame *protocol.Frame,
) error {
	if frame == nil {
		return protocol.ErrInvalidFrame
	}

	switch frame.Command {

	case protocol.CmdWaste:
		// Padding frames carry no information.
		return nil

	case protocol.CmdUpdatePaddingScheme:
		if c := s.paddingUpdates.Load(); c != nil {
			// The controller atomically applies the new scheme to
			// the PaddingState shared with the write loop. A failed
			// update never terminates the session.
			_ = c.ApplyFrame(frame)
		}

		return nil

	case protocol.CmdSYN:
		return s.handleIncomingSYN(frame)

	case protocol.CmdSYNACK:
		return s.handleSYNACK(frame)

	case protocol.CmdStreamConnected:
		return s.handleStreamConnected(frame)

	case protocol.CmdPSH:
		return s.handlePSH(frame)

	case protocol.CmdWindowUpdate:
		return s.applyWindowUpdate(frame)

	case protocol.CmdFIN:
		return s.handleFIN(frame)

	case protocol.CmdRST:
		return s.handleRST(frame)

	case protocol.CmdHeartRequest, protocol.CmdHeartResponse:
		if hb := s.heartbeat.Load(); hb != nil {
			return hb.HandleFrame(frame, func(f *protocol.Frame) error {
				return s.sendFrame(s.ctx, f)
			})
		}

		if frame.Command == protocol.CmdHeartRequest {
			response, err := protocol.NewHeartResponse(frame)
			if err != nil {
				return err
			}

			return s.sendFrame(s.ctx, response)
		}

		return nil

	case protocol.CmdSettings:
		// Settings negotiation is handled during session setup.
		return nil

	case protocol.CmdServerSettings:
		// On an optimistic client session the server's
		// authoritative settings arrive here, after launch, and
		// replace the cached parameters the session was created
		// with. Frame order guarantees this is processed before
		// any SYNACK, so no stream data can precede the
		// correction. On every other session the frame is
		// unexpected and ignored, as before.
		if s.settingsConfirm == nil || stopped(s.settingsConfirm) {
			return nil
		}

		return s.applyServerSettings(frame)

	case protocol.CmdUDPClose, protocol.CmdUDPCloseAck:
		return s.handleUDPCloseFrame(frame)

	case protocol.CmdUDP:
		if m := s.udpManager.Load(); m != nil {
			err := m.HandleFrame(frame)
			var local *udpLocalError
			if errors.As(err, &local) {
				return nil
			}
			return err
		}

		return nil

	default:
		return fmt.Errorf(
			"unsupported session command: %s",
			frame.Command,
		)
	}
}

// OpenStream creates a new logical TCP stream.
//
// The operation waits for a matching SYNACK before returning.
// On a session that negotiated two-phase (async) establishment
// the SYNACK may carry the Accepted status: OpenStream then
// returns as soon as the accepting side has admitted the
// stream, the stream is immediately writable (early data,
// bounded by the negotiated flow-control credit), and the
// destination connection is confirmed asynchronously by
// CmdStreamConnected — or fails asynchronously with a stream
// reset if it cannot be established. Callers that need the
// fully established state use Stream.WaitConnected. When the
// peer does not negotiate async open, the SYNACK carries the
// final status exactly as before.
func (s *Session) OpenStream(
	ctx context.Context,
	destination protocol.Address,
) (*Stream, error) {
	if s == nil {
		return nil, ErrSessionClosed
	}

	if ctx == nil {
		return nil, errors.New("stream context cannot be nil")
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	if err := destination.Validate(); err != nil {
		return nil, err
	}

	return s.openStream(ctx, destination, nil)
}

// Callers validate ctx and destination before taking a reservation.
func (s *Session) openStream(ctx context.Context, destination protocol.Address, reservation *sessionEntry) (*Stream, error) {
	s.mu.Lock()
	streamID, err := s.allocateIDLocked(ctx, reservation)
	if err != nil {
		s.mu.Unlock()
		return nil, err
	}
	stream := newStream(s, streamID)

	responseCh := make(chan synResult, 1)

	s.streams[streamID] = stream
	s.pending[streamID] = responseCh

	s.counters.IncStreamsOpened()
	s.counters.AddActiveStreams(1)

	// Local optimistic open requires this session's own
	// authoritative optimistic_open confirmation (never a
	// cached or provisional value) and the flow-control
	// exchange that bounds pre-acknowledgement data. The
	// phase is registered before the SYN is sent; every later
	// transition happens in the read loop (handleSYNACK /
	// handleStreamConnected), never here, so a CONNECTED that
	// arrives immediately after its SYNACK is validated
	// against the state the SYNACK already set.
	optimistic := s.optimisticOpen.Load() && s.flow.enabled
	if optimistic {
		stream.openPhase.Store(openPhaseLocalPending)
		stream.earlyDataCap = maxOptimisticUnconfirmedBytes
	} else {
		stream.openPhase.Store(openPhaseAwaitingSYNACK)
	}

	s.mu.Unlock()

	frame, err := protocol.NewSYN(
		streamID,
		destination,
	)
	if err != nil {
		s.removeStream(streamID)
		return nil, err
	}

	if err := s.sendFrame(ctx, frame); err != nil {
		s.removeStream(streamID)
		stream.abort(err)

		return nil, fmt.Errorf(
			"send SYN: %w",
			err,
		)
	}

	if optimistic {
		// Local optimistic open: the stream exists locally
		// from this moment and OpenStream returns without
		// waiting for any server frame. This is the weakest
		// of the three success tiers (see openPhase): the
		// peer has confirmed nothing — admission refusal,
		// policy denial and target failure can no longer be
		// reported as an OpenStream error or a SOCKS reply
		// code and instead surface as a reset on the returned
		// stream. Writes are bounded by the peer's credit
		// and the optimistic hard cap (reserve). The
		// unconfirmed-phase deadline runs from here, so a
		// SYNACK that never arrives cannot hang the stream
		// either.
		stream.markReady()
		s.startOpenTimer(stream)
		return stream, nil
	}

	select {
	case result := <-responseCh:
		if result.err != nil {
			stream.abort(result.err)
			s.removeStream(streamID)

			return nil, result.err
		}

		switch result.status {
		case protocol.SYNACKStatusOK, protocol.SYNACKStatusAccepted:
			// The read loop already performed the phase
			// transition (and, for Accepted, armed the
			// second-phase deadline and the early-data
			// sub-limit) before forwarding the result.
			return stream, nil
		}

		stream.abort(ErrIncomingRejected)
		s.removeStream(streamID)

		return nil, ErrIncomingRejected

	case <-stream.done:
		// A reset (or local teardown) beat the SYNACK: wake
		// immediately with the stream's terminal error
		// instead of waiting out the caller's context.
		err := stream.resetError()
		s.removeStream(streamID)

		return nil, err

	case <-ctx.Done():
		_ = stream.Close()
		return nil, ctx.Err()

	case <-s.done:
		s.removeStream(streamID)
		stream.abort(ErrSessionClosed)

		return nil, ErrSessionClosed
	}
}

// newStream creates a logical stream with bounded receive buffering.
func newStream(session *Session, id uint32) *Stream {
	st := &Stream{id: id, session: session, recvNotify: make(chan struct{}), ready: make(chan struct{}),
		connected: make(chan struct{}),
		done:      make(chan struct{}), remoteEOF: make(chan struct{}), writeGate: make(chan struct{}, 1)}
	st.writeGate <- struct{}{}
	if session.flow.enabled {
		st.sendLeft = session.peerSettings().StreamWindow
		st.recvLeft = session.options.local.StreamWindow
	}
	return st
}

// peerSettings returns the peer's currently applied V2 settings.
// The value is fixed at construction for all sessions except
// optimistic client sessions, where the server's correction
// replaces it once.
func (s *Session) peerSettings() *V2Settings {
	s.settingsMu.Lock()
	defer s.settingsMu.Unlock()

	return s.options.peer
}

// resetError returns the error the stream was aborted with,
// or ErrStreamClosed when it ended without one.
func (st *Stream) resetError() error {
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.resetErr != nil {
		return st.resetErr
	}
	return ErrStreamClosed
}

// startOpenTimer arms the unconfirmed-phase deadline for an
// outgoing stream (idempotent). The deadline covers both the
// local optimistic phase (no acknowledgement yet) and the
// Accepted phase (no CONNECTED yet): a terminal frame that
// never arrives must not leave the opener waiting forever.
func (s *Session) startOpenTimer(stream *Stream) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if stream.openTimer == nil {
		id := stream.id
		stream.openTimer = time.AfterFunc(
			s.asyncPendingTimeout,
			func() { s.expireUnconfirmedOpen(id) },
		)
	}
}

func (s *Session) stopOpenTimer(stream *Stream) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if stream.openTimer != nil {
		stream.openTimer.Stop()
		stream.openTimer = nil
	}
}

// expireUnconfirmedOpen tears down an outgoing stream whose
// establishment did not complete within the deadline, from
// either unconfirmed phase. The phase compare-and-swap is
// the terminal claim: a SYNACK or CONNECTED processed in the
// same instant wins or loses exactly once, and a stream that
// reached Connected is never reset by a late timer.
func (s *Session) expireUnconfirmedOpen(id uint32) {
	s.mu.Lock()
	stream := s.streams[id]
	s.mu.Unlock()

	if stream == nil {
		return
	}

	for {
		phase := stream.openPhase.Load()
		if phase != openPhaseLocalPending && phase != openPhaseAccepted {
			return
		}
		if stream.openPhase.CompareAndSwap(phase, openPhaseClosed) {
			break
		}
	}

	// The reset lets the peer reclaim its side promptly.
	// Delivery follows the unified rule (sendTerminalRST):
	// winning the claim owns the terminal signal, so a reset
	// that cannot be queued terminates the session instead
	// of leaving the peer to wait out its own deadlines
	// against a stream this side has already abandoned.
	s.sendTerminalRST(stream)

	stream.abort(ErrAsyncPendingTimeout)
	s.removeStream(id)
}

// claimTerminalRST wins the right to send this stream's one
// terminal RST. See Stream.rstClaimed.
func (st *Stream) claimTerminalRST() bool {
	return st.rstClaimed.CompareAndSwap(false, true)
}

// sendTerminalRST claims the stream's one terminal RST and
// queues it for delivery. Winning the claim makes the caller
// the owner of the stream's terminal signal, and ownership
// carries the delivery duty: if the frame cannot even be
// queued, no other path will ever signal the peer — the
// claim arbitration guarantees that — so the failure
// converges deterministically on session termination, the
// one outcome the peer is guaranteed to observe. Every claim
// site takes this same responsibility (rework round 4,
// P1-1: the round 3 fix attached the duty only to the
// pending-claim-winning Stream.Close path, leaving the
// claim and the duty able to come apart under other
// concurrent terminal interleavings). Returns true when the
// RST was queued; false when the claim was already owned by
// another path (which then owns delivery) or delivery failed
// (and the session is terminating).
func (s *Session) sendTerminalRST(stream *Stream) bool {
	if !stream.claimTerminalRST() {
		return false
	}

	reset, err := protocol.NewRST(stream.id)
	if err == nil {
		err = s.sendFrame(s.ctx, reset)
	}

	if err != nil {
		s.fail(fmt.Errorf(
			"send terminal reset for stream %d: %w",
			stream.id, err,
		))
		return false
	}

	return true
}

func (st *Stream) markReady() { st.readyOnce.Do(func() { close(st.ready) }) }

func (st *Stream) markConnected() {
	st.connectedOnce.Do(func() { close(st.connected) })
}

// Connected reports whether stream establishment has been
// fully confirmed. For a synchronous open it becomes true
// when OpenStream returns; for a two-phase (async) open it
// becomes true when the accepting side confirms the
// destination connection, which may be after OpenStream has
// already returned at the Accepted phase.
func (st *Stream) Connected() bool {
	if st == nil {
		return false
	}
	return stopped(st.connected)
}

// WaitConnected blocks until stream establishment is fully
// confirmed, the stream or session ends, or ctx is done.
// When the confirmation and a close signal are ready at the
// same time, the confirmation wins deterministically: the
// establishment did complete, and reporting failure for it
// would misstate the outcome.
func (st *Stream) WaitConnected(ctx context.Context) error {
	if st == nil {
		return ErrStreamClosed
	}
	if ctx == nil {
		return errors.New("stream context cannot be nil")
	}
	if st.Connected() {
		return nil
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-st.done:
		if st.Connected() {
			return nil
		}
		return ErrStreamClosed
	case <-st.session.done:
		if st.Connected() {
			return nil
		}
		return ErrSessionClosed
	case <-st.connected:
		return nil
	}
}

func (st *Stream) waitReady(ctx context.Context) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-st.done:
		return ErrStreamClosed
	case <-st.session.done:
		return ErrSessionClosed
	case <-st.ready:
		return nil
	}
}

func (st *Stream) lockWrite(ctx context.Context) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-st.done:
		return ErrStreamClosed
	case <-st.session.done:
		return ErrSessionClosed
	case <-st.writeGate:
		return nil
	}
}

func (st *Stream) unlockWrite() { st.writeGate <- struct{}{} }

// rejectedRecord is one entry of the session's rejection
// queue (see Session.rejectedQueue): a refused stream ID and
// the time of its most recent refusal. There is exactly one
// record per recorded ID.
type rejectedRecord struct {
	id uint32
	at time.Time
}

// noteRejectedLocked records a stream ID refused at SYN
// admission (s.mu held). See Session.rejected for the
// retention rules: at the soft bound, only entries older
// than rejectedStreamTTL are evicted; a fresh rejection is
// always recorded, even if that grows the set past the
// bound, because forgetting it could turn its trailing data
// into a session-fatal unknown-stream error (P1-1).
//
// A repeated refusal of an already-recorded ID refreshes
// that ID's single queue record and moves it to the back of
// the queue; it never appends a second record, so the queue
// holds exactly one record per live map entry and its length
// is bounded by the map length no matter how often one ID
// is refused (rework round 4, P1-2).
//
// Eviction walks the rejection queue from its front —
// records sit in refusal-time order, so every expired entry
// forms a prefix — instead of scanning the whole map on
// every insertion past the bound (rework round 3, bonus
// P1). The walk stops at the first still-fresh record; if
// nothing at the front has expired, the set grows past the
// bound exactly as before.
func (s *Session) noteRejectedLocked(id uint32) {
	if s.rejected == nil {
		s.rejected = make(map[uint32]time.Time)
		s.rejectedQueue = list.New()
		s.rejectedElems = make(map[uint32]*list.Element)
	}
	now := time.Now()
	if len(s.rejected) >= maxRejectedStreamIDs {
		cutoff := now.Add(-rejectedStreamTTL)
		for {
			front := s.rejectedQueue.Front()
			if front == nil {
				break
			}
			record := front.Value.(rejectedRecord)
			if !record.at.Before(cutoff) {
				break
			}
			s.rejectedQueue.Remove(front)
			delete(s.rejectedElems, record.id)
			// Drop the map entry only if it still carries
			// THIS refusal's time. With one record per ID
			// the record IS the map entry's time, so this
			// is a consistency guard, not a load-bearing
			// check as it was when duplicate records
			// existed.
			if at, ok := s.rejected[record.id]; ok && at.Equal(record.at) {
				delete(s.rejected, record.id)
			}
		}
	}
	if elem, ok := s.rejectedElems[id]; ok {
		// Refresh: update the ID's one record in place and
		// move it behind everything refused earlier.
		elem.Value = rejectedRecord{id: id, at: now}
		s.rejectedQueue.MoveToBack(elem)
	} else {
		s.rejectedElems[id] = s.rejectedQueue.PushBack(
			rejectedRecord{id: id, at: now},
		)
	}
	s.rejected[id] = now
}

// isRejectedLocked reports whether id was refused at SYN
// admission (s.mu held).
func (s *Session) isRejectedLocked(id uint32) bool {
	_, ok := s.rejected[id]
	return ok
}

// handleIncomingSYN processes a remotely initiated stream.
func (s *Session) handleIncomingSYN(
	frame *protocol.Frame,
) error {
	destination, err := protocol.ParseSYN(frame)
	if err != nil {
		return err
	}

	s.mu.Lock()

	if s.closed {
		s.mu.Unlock()
		return ErrSessionClosed
	}

	_, exists := s.streams[frame.StreamID]
	_, retired := s.retired[frame.StreamID]
	if exists || retired {
		s.mu.Unlock()

		return fmt.Errorf(
			"duplicate stream ID: %d",
			frame.StreamID,
		)
	}

	if _, err := s.admissionLocked(); err != nil || s.udpStateLocked(frame.StreamID) != udpUnknown {
		// No receive state is created for a refused stream.
		// An optimistic opener may already have data in
		// flight behind its SYN; record the refusal so that
		// data is discarded per-stream (handlePSH) instead of
		// failing the session as an unknown stream.
		s.noteRejectedLocked(frame.StreamID)
		s.mu.Unlock()

		response, _ := protocol.NewSYNACK(
			frame.StreamID,
			protocol.SYNACKStatusRejected,
		)

		if response != nil {
			return s.sendFrame(s.ctx, response)
		}

		return ErrSessionCapacity
	}

	handler := s.incomingHandler

	if handler == nil {
		s.noteRejectedLocked(frame.StreamID)
		s.mu.Unlock()

		response, _ := protocol.NewSYNACK(
			frame.StreamID,
			protocol.SYNACKStatusRejected,
		)

		if response != nil {
			return s.sendFrame(s.ctx, response)
		}

		return ErrIncomingRejected
	}

	stream := newStream(s, frame.StreamID)

	s.streams[frame.StreamID] = stream
	s.totalStreams++

	s.counters.IncStreamsOpened()
	s.counters.AddActiveStreams(1)

	// Every admitted stream's handler runs under a
	// stream-scoped context (see newStreamHandlerContext) —
	// the two-phase path and the synchronous fallback alike.
	// The fallback used to receive the bare session context,
	// so a fallback stream removed mid-dial (peer reset,
	// local close) left its dial running until the session
	// ended (rework round 2, P1-2).
	handlerCtx := s.newStreamHandlerContext(stream)

	// Two-phase admission: with async open negotiated and the
	// pending budget not exhausted, the stream is acknowledged
	// immediately and the handler completes the establishment
	// in the background. Otherwise the stream takes the
	// synchronous path below, exactly as before.
	useAsync := false
	if s.asyncOpen.Load() && s.asyncPending < s.asyncPendingLimit {
		s.asyncPending++
		stream.acceptPhase.Store(asyncPhasePending)
		stream.pendingTimer = time.AfterFunc(
			s.asyncPendingTimeout,
			func() { s.expireAsyncPending(frame.StreamID) },
		)
		// Only dials admitted on the two-phase path count
		// toward async_dials_active (see egress.MarkAsyncDial).
		handlerCtx = egress.MarkAsyncDial(handlerCtx)
		useAsync = true
	}

	s.mu.Unlock()

	if useAsync {
		accepted, err := protocol.NewSYNACK(
			frame.StreamID,
			protocol.SYNACKStatusAccepted,
		)
		if err != nil {
			stream.abort(err)
			s.removeStream(frame.StreamID)
			return nil
		}
		if err := s.sendFrame(s.ctx, accepted); err != nil {
			// The Accepted frame is a must-deliver
			// establishment confirmation: the opener keys its
			// whole second phase off it. If it cannot even be
			// queued, silently dropping the stream leaves a
			// v4 opener waiting for a frame that will never
			// arrive until its own deadline fires — so this
			// takes the same deterministic convergence as a
			// failed CONNECTED/RST (rework round 2, P0-5):
			// terminate the session, the one outcome the
			// opener is guaranteed to observe.
			s.fail(fmt.Errorf(
				"send SYNACK Accepted for stream %d: %w",
				frame.StreamID, err,
			))
			stream.abort(err)
			s.removeStream(frame.StreamID)
			return nil
		}

		go s.completeAsyncOpen(stream, handlerCtx, handler, destination)

		return nil
	}

	// The destination connection is established outside the
	// session read loop so one slow dial cannot block other streams.
	go func() {
		err := handler(
			handlerCtx,
			stream,
			destination,
		)

		if err == nil {
			// Establishment succeeded: the handler's relay
			// owns forwarding now, and a later both-FIN
			// removal must not cancel its context
			// (NEW-P0-1).
			stream.markEstablished()
		}

		if stopped(stream.done) {
			return
		}

		status := protocol.SYNACKStatusOK

		if errors.Is(err, egress.ErrDenied) {
			status = protocol.SYNACKStatusRejected
		} else if err != nil {
			status = protocol.SYNACKStatusFailed
		}

		response, buildErr := protocol.NewSYNACK(
			frame.StreamID,
			status,
		)

		if buildErr != nil {
			stream.abort(buildErr)
			s.removeStream(frame.StreamID)
			return
		}

		if sendErr := s.sendFrame(
			s.ctx,
			response,
		); sendErr != nil {
			// The synchronous SYNACK is likewise a
			// must-deliver establishment confirmation
			// (P0-5): if it cannot be queued, the opener
			// waits on a reply that will never come, so the
			// failure converges on session termination.
			s.fail(fmt.Errorf(
				"send SYNACK for stream %d: %w",
				frame.StreamID, sendErr,
			))
			stream.abort(sendErr)
			s.removeStream(frame.StreamID)
			return
		}

		if err != nil {
			stream.abort(err)
			s.removeStream(frame.StreamID)
		} else {
			stream.markReady()
			stream.markConnected()
		}
	}()

	return nil
}

// newStreamHandlerContext builds the stream-scoped context an
// incoming stream's handler runs under (s.mu held; the result
// is stored on the stream for the removal path).
//
// The context serves four distinct lifecycles, which must not
// be conflated (rework round 3, NEW-P0-1):
//
//   - Dial cancellation: while establishment is in flight
//     (handler not yet returned), removing the stream cancels
//     the context so the dial stops (cancelPendingDial, from
//     removeStream / shutdown).
//   - Abnormal termination: aborting the stream (peer reset,
//     deadline, local close, teardown) closes stream.done,
//     whose bridge below cancels the context, so a relay
//     blocked writing to the destination is interrupted
//     promptly.
//   - Normal half-close: one direction's FIN changes nothing
//     here; the relay half-closes the other endpoint itself.
//   - Forwarding completion: once the handler has returned
//     success (Stream.established) and both directions have
//     FIN-closed with the receive buffer drained, removing
//     the stream from the table is pure bookkeeping — the
//     receive buffer being empty means the data was TAKEN,
//     not that it was WRITTEN to the destination. Removal
//     therefore skips cancelPendingDial in exactly that state
//     (see removeStream), and the relay finishes its last
//     write and its destination CloseWrite on its own
//     lifetime; its completion closes the stream, which
//     releases this context through the same bridge.
//
// A successful handler return by itself does NOT cancel the
// context — the handler's relay derives its lifetime from it,
// so cancelling on success would kill the forwarding it just
// started. The deadline path cancels indirectly by aborting
// the stream, which fires the stream-done hook.
//
// Session-level retirement follows the same separation
// (rework round 4, P0-1): the context is NOT parented to the
// session context, because session teardown — reuse
// rotation, drain finish, a peer's graceful EOF, Close —
// would otherwise cancel it at the exact moment the relay
// may still owe the destination a final write of data it
// already read from the stream, closing the destination
// mid-write and silently truncating the tail even though
// the stream itself drained normally (the round 3 fix
// covered stream-table removal; session teardown still
// truncated, 30/30 in the gate review). Instead the bridge
// below is the context's only cancellation conduit, and it
// splits the session end by the preservation predicate (see
// teardownPreservesForwarding): a stream still being
// established is cancelled with the session — immediately,
// on every teardown shape (rework round 5, NEW-P1-3) — and
// so is an established stream whose clean chain cannot be
// proved (NEW-P1-4). A preserved stream's forwarding
// completion lives on a lifecycle independent of the
// session teardown: its completion closes the stream, which
// retires the context at once through the bridge's watcher
// — the forwardGrace timer is only the backstop that
// cancels and reaps a relay still parked after the grace
// (NEW-P1-5).
func (s *Session) newStreamHandlerContext(stream *Stream) context.Context {
	var cancel context.CancelFunc
	// Deliberately NOT derived from the session context:
	// session teardown must not propagate into an
	// established stream's relay (see the lifecycle notes
	// above). The bridge goroutine below is the context's
	// only cancellation conduit. The VALUES of the session
	// context still flow — above all the egress policy the
	// server scopes to the authenticated session
	// (egress.WithPolicy): dropping them would leave the
	// handler with a zero policy that denies every dial.
	handlerCtx, cancel := context.WithCancel(context.WithoutCancel(s.ctx))
	stream.pendingCancel = cancel
	// Bridge the stream's done channel into the handler
	// context: aborting the stream (deadline, peer reset,
	// removal) cancels the dial. pendingStop detaches the
	// bridge once the stream resolves, so a confirmed
	// stream's relay — which derives its lifetime from
	// handlerCtx — is never cancelled by it afterwards. The
	// session-done case splits by the preservation
	// predicate: a stream the predicate does not preserve —
	// still being established, or established without a
	// provable clean chain — is cancelled with the session
	// at once; a preserved stream keeps its completion
	// lifecycle past the session's end, watched for its
	// stream-done with the forwardGrace timer as backstop
	// only, so a normally retiring session cannot truncate
	// the relay's final write (rework round 4, P0-1; round
	// 5, NEW-P1-3/4/5).
	bridgeCtx, bridgeStop := context.WithCancel(context.Background())
	stream.pendingStop = func() bool {
		bridgeStop()
		return true
	}
	go func() {
		select {
		case <-stream.done:
			cancel()
		case <-bridgeCtx.Done():
		case <-s.done:
			if !s.teardownPreservesForwarding(stream) {
				cancel()
				return
			}
			// Preserved: the relay owns completion on a
			// lifecycle independent of the session. Its
			// completion closes the stream, and that
			// terminal transition — not the grace timer —
			// is this context's normal retirement: the
			// completion hook armed on the stream below
			// fires the cancellation the moment the
			// stream aborts or is closed (Stream.Close
			// funnels through abort), whenever that lands
			// relative to the session's end. The timer is
			// only the backstop for a relay that never
			// finishes, and a hook that already fired
			// makes its later firing a no-op. (Rework
			// round 5, NEW-P1-5: the round 4 bridge armed
			// a bare AfterFunc here and nothing else, so
			// a completion landing after the session
			// ended closed a stream nobody was listening
			// to and the context waited out the whole
			// grace — ~30s in production — despite
			// forwarding having finished. The hook is a
			// stream-side callback rather than a watcher
			// goroutine precisely so no goroutine stays
			// parked on the stream past the session's
			// end: the drain tests' synctest bubbles
			// treat a parked goroutine as a deadlock,
			// and a leaked watcher per preserved stream
			// would be the same leak in production
			// clothing.)
			grace := s.forwardGrace
			if grace <= 0 {
				grace = sessionDrainGrace
			}
			time.AfterFunc(grace, cancel)
			stream.armPreserveCancel(cancel)
		}
	}()
	return handlerCtx
}

// resolveAsyncPending claims the terminal transition of a
// pending two-phase stream and releases its establishment
// slot. Exactly one caller wins the claim — handler
// completion, the pending deadline, and stream removal all
// race for it — and only the winner performs terminal actions
// (sending CONNECTED or RST, aborting the stream). The
// deadline timer is stopped here; a timer callback that
// already started simply loses the claim and does nothing, so
// a stream that completed at the deadline's edge can never be
// reset after it was confirmed.
func (s *Session) resolveAsyncPending(stream *Stream) bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.claimAsyncPendingLocked(stream)
}

// claimAsyncPendingLocked is resolveAsyncPending for callers
// already holding s.mu. It never cancels the handler's
// stream-scoped context: the handler-completion path claims
// through here too, and its relay derives its lifetime from
// that context. Cancellation is the removal path's separate
// step (cancelPendingDial), and the timeout path reaches it
// through stream abort, whose done channel fires the same
// cancellation hook.
func (s *Session) claimAsyncPendingLocked(stream *Stream) bool {
	if !stream.acceptPhase.CompareAndSwap(asyncPhasePending, asyncPhaseResolved) {
		return false
	}

	if s.asyncPending > 0 {
		s.asyncPending--
	}
	if stream.pendingTimer != nil {
		stream.pendingTimer.Stop()
		stream.pendingTimer = nil
	}

	return true
}

// releasePendingBuffered settles a resolved pending stream's
// remaining contribution to the pending-bytes gauge. It
// subtracts the stream's pendingBuffered ledger — not the
// receive buffer's current length: the ledger is the exact
// set of bytes deliver charged to the gauge and consumption
// has not yet settled, all under st.mu, so the settlement is
// atomic with respect to deliver and consumeLocked and the
// gauge returns to exactly zero. (Reading recv.Len() here
// raced with abort's buffer discard: bytes the abort had
// already thrown away were never subtracted, leaving a
// permanent residue — rework round 2, P1-3.) Called on every
// terminal path — confirmation, handler failure, deadline,
// local close, teardown.
func (s *Session) releasePendingBuffered(stream *Stream) {
	stream.mu.Lock()
	buffered := stream.pendingBuffered
	stream.pendingBuffered = 0
	stream.mu.Unlock()
	if buffered > 0 {
		s.counters.AddAsyncPendingBufferedBytes(int64(-buffered))
	}
}

// markEstablished records that the accepting side's handler
// returned success for this stream: establishment is over and
// the handler's relay owns forwarding from here on. Called on
// both admission paths (synchronous and two-phase).
func (stream *Stream) markEstablished() {
	stream.established.Store(true)
}

// establishmentComplete reports whether this stream's
// establishment completed, judged by the record of the side
// that owns the stream (rework round 6, NEW-P0-3):
//
//   - Accepting side (incoming stream): the handler returned
//     success — Stream.established.
//   - Opening side (outgoing stream): the stream reached the
//     confirmed open phase — openPhaseConnected, the terminal
//     success phase of every admission path (synchronous
//     SYNACK OK, two-phase CONNECTED, and an optimistic
//     stream confirmed by SYNACK OK all land there; Accepted
//     and LocalPending are NOT completion).
//
// The two records are role-disjoint — an incoming stream's
// openPhase never leaves openPhaseNone, an outgoing stream
// never sets established — so consulting both is exact, not
// a heuristic. Rounds 3–5 keyed the preservation predicates
// (gracefulDrained, teardownPreservesForwarding) on
// established alone, a field only the accepting side ever
// sets: on a client session the predicate could never hold,
// so a normal server retirement aborted outgoing streams
// whose download had fully arrived — confirmed, both
// directions FIN-closed, never reset — and abort discarded
// the unread receive buffer (gate review: 0 of 65536 bytes
// readable on all three open paths; the pre-round-6 code
// read them in full). The role audit behind this fix is
// recorded in design §11.8: every other phase/counter the
// two roles share is already keyed to its own role's record
// (acceptPhase and the pending gauges are accepting-side
// only, openPhase and the early-data cap are opening-side
// only, the FIN/reset state both predicates combine with
// this check is role-neutral).
func (stream *Stream) establishmentComplete() bool {
	if stream == nil {
		return false
	}
	if stream.established.Load() {
		return true
	}
	return stream.openPhase.Load() == openPhaseConnected
}

// gracefulDrained reports whether the stream reached the
// normal end of its data plane: its establishment completed
// (by its own role's record — see establishmentComplete),
// both directions FIN-closed, the receive buffer is fully
// drained and the stream was never aborted. Removal in this
// state must not cancel the handler context (see
// newStreamHandlerContext): the relay may still be writing
// the last bytes it read from the stream to the destination,
// and the cancellation would close that connection mid-write.
// Every other removal — mid-dial, aborted, reset — keeps the
// cancellation, so a dial in flight or a relay on a dead
// stream is still stopped promptly.
func (stream *Stream) gracefulDrained() bool {
	if stream == nil || !stream.establishmentComplete() {
		return false
	}
	stream.mu.Lock()
	defer stream.mu.Unlock()
	return stream.resetErr == nil && stream.localClosed &&
		stream.remoteClosed && stream.recv.Len() == 0
}

// teardownPreservesForwarding reports whether a stream's
// forwarding survives the session's end on its own lifecycle
// (completion then retires it, the forward grace bounds it).
// The round 4 predicate preserved too much, in both of its
// branches (rework round 5, NEW-P1-3 / NEW-P1-4):
//
//   - It preserved UNESTABLISHED streams whenever the
//     session ended on a clean transport EOF after the
//     peer's FIN. A stream still inside its dial has no
//     relay and nothing to drain with; preserving it left
//     the dial running after the session was gone — up to
//     the whole forward grace — and whether the dial died
//     with the session depended on the race between the
//     FIN/EOF landing and the dial completing (gate
//     review: 10/10). Session termination now cancels every
//     unestablished stream's dial context immediately, on
//     every teardown shape, and starts no new dials.
//   - For established streams it never asked whether the
//     half-close chain had actually completed, so an
//     abnormal EOF teardown — peer FIN'd, but the local
//     direction never closed and the relay still mid-flight
//     in both directions — was misjudged as a clean
//     retirement and the forwarding waited out the grace
//     instead of being cancelled promptly.
//
// Preservation therefore requires the provable clean chain:
// the stream's establishment completed — judged by its own
// role's record (establishmentComplete; rework round 6,
// NEW-P0-3: rounds 3–5 asked only the accepting side's
// record, so an outgoing stream could never qualify and a
// retiring server silently discarded a client's fully
// buffered download) — it was never reset, and either its
// data plane reached the normal both-FIN drained end
// (gracefulDrained), or the session is ending on a natural
// read-end EOF with BOTH directions FIN-closed — the peer's
// FIN received (its input is complete: nothing more can
// ever arrive) and the local FIN sent (the relay already
// closed the stream's write side, so nothing is owed to the
// peer either). What preservation MEANS is role-shaped too:
// for an incoming stream the handler context survives so
// its relay can finish writing to the destination; for an
// outgoing stream there is no handler context — the stream
// is simply not aborted at teardown, so the receive buffer
// survives for the application to drain on its own
// schedule (bounded, as ever, by the negotiated windows),
// while a stream that was reset, never confirmed, or whose
// FIN chain is incomplete keeps the prompt abort unchanged. The
// receive buffer is deliberately NOT required to be empty:
// at a real rotation teardown on the rig the upload stream
// measurably still holds its full payload in the buffer —
// the relay goroutine has not been scheduled into its
// first read yet — and requiring it drained would
// reintroduce exactly the round 4 truncation (the relay
// consumes those already-delivered bytes within the grace,
// or the grace reaps it). Anything else — hard error,
// reset, an open local direction, a peer that vanished
// mid-stream — preserves nothing, and cancellation stays
// prompt. The one caller that holds s.mu (shutdown's
// sweep) passes the terminal error it already captured;
// the bridge reads it under the lock itself.
func (s *Session) teardownPreservesForwarding(stream *Stream) bool {
	s.mu.Lock()
	err := s.terminalErr
	s.mu.Unlock()
	return s.teardownPreservesForwardingErr(stream, err)
}

func (s *Session) teardownPreservesForwardingErr(stream *Stream, terminalErr error) bool {
	if stream == nil || !stream.establishmentComplete() {
		return false
	}
	if stream.gracefulDrained() {
		return true
	}
	// The EOF test is deliberately the read loop's strict
	// one — equality with io.EOF, not errors.Is. readLoop
	// classifies only an EOF arriving between complete
	// frames as graceful; a truncated frame header surfaces
	// as an error that WRAPS io.EOF (the codec wraps the
	// varint reader's bare EOF in "read stream ID: %w", and
	// readLoop wraps again) and takes the failure path
	// there. This branch is the not-yet-drained one, so
	// judging it by the looser errors.Is misclassified a
	// header-truncated teardown as a natural retirement and
	// preserved a stream the read loop had already judged
	// abnormal (rework round 7, NEW-P1-6: normal EOF
	// preserved 10/10, header truncation also preserved
	// 10/10, payload truncation correctly not). The
	// already-drained branch above
	// (gracefulDrained) needs no terminal classification
	// and is unchanged.
	if terminalErr != io.EOF || !stream.RemoteClosed() {
		return false
	}
	stream.mu.Lock()
	defer stream.mu.Unlock()
	return stream.resetErr == nil && stream.localClosed
}

// cancelPendingDial stops a claimed-or-losing pending
// stream's handler context and its stream-done hook. Called
// by stream removal, where the stream is gone for good and a
// dial still in flight must stop. Idempotent.
func (stream *Stream) cancelPendingDial() {
	if stream.pendingStop != nil {
		stream.pendingStop()
		stream.pendingStop = nil
	}
	if stream.pendingCancel != nil {
		stream.pendingCancel()
		stream.pendingCancel = nil
	}
}

// completeAsyncOpen runs the incoming-stream handler for a
// stream that has already been acknowledged with SYNACK
// Accepted and reports the establishment outcome: a
// CmdStreamConnected frame on success, a stream reset on
// failure. The opener has already been told the stream is
// admitted, so a destination that cannot be reached can no
// longer be reported through a SYNACK status or a SOCKS reply
// code; the reset is the only remaining signal, and no
// automatic retry is attempted anywhere on this path (early
// data may already have been written toward the target by an
// overlapping implementation, so re-sending it blindly would
// be unsafe).
//
// Terminal-frame delivery is part of the contract: if the
// CONNECTED or RST frame cannot even be queued, the opener
// would wait forever for an outcome that will never arrive,
// so the failure terminates the whole session instead — the
// one outcome the opener is guaranteed to observe.
func (s *Session) completeAsyncOpen(
	stream *Stream,
	handlerCtx context.Context,
	handler IncomingStreamHandler,
	destination protocol.Address,
) {
	s.counters.AddAsyncHandlers(1)
	defer s.counters.AddAsyncHandlers(-1)

	err := handler(
		handlerCtx,
		stream,
		destination,
	)

	if err == nil {
		// Establishment succeeded: the handler's relay owns
		// forwarding now, and a later both-FIN removal must
		// not cancel its context (NEW-P0-1).
		stream.markEstablished()
	}

	if err != nil {
		if !s.resolveAsyncPending(stream) {
			// The deadline or a peer reset resolved the
			// stream first; its terminal actions already
			// ran. A relay the handler may have started
			// just before failing sees the aborted stream
			// and winds down on its own.
			return
		}
		s.releasePendingBuffered(stream)
		s.sendTerminalRST(stream)
		stream.abort(err)
		s.removeStream(stream.id)
		return
	}

	if !s.resolveAsyncPending(stream) {
		// The stream was reset at the deadline or by the peer
		// while the handler completed. The relay the handler
		// started copies on an aborted stream and winds down;
		// no confirmation may be sent for it now.
		return
	}

	// The stream is confirmed: its remaining buffered early
	// data leaves the pending-bytes gauge (later consumption
	// is ordinary stream traffic, no longer establishment
	// backlog).
	s.releasePendingBuffered(stream)

	connected, buildErr := protocol.NewStreamConnected(stream.id)
	if buildErr != nil {
		stream.abort(buildErr)
		s.removeStream(stream.id)
		return
	}

	// Enqueue the confirmation before releasing the stream's
	// writers: the confirmation must precede any data this
	// side sends on the stream.
	if sendErr := s.sendFrame(s.ctx, connected); sendErr != nil {
		s.fail(fmt.Errorf(
			"send stream connected for stream %d: %w",
			stream.id, sendErr,
		))
		stream.abort(sendErr)
		s.removeStream(stream.id)
		return
	}

	stream.markReady()
	stream.markConnected()
}

// expireAsyncPending resets a stream whose destination
// connection was not established within the pending deadline.
// Early data buffered for it is discarded with the stream; it
// was never forwarded, because the handler only starts
// relaying after a successful dial. Aborting the stream also
// cancels the handler's stream-scoped context (via the
// stream-done hook installed at admission), so a hung dial is
// actually interrupted, not merely disowned.
func (s *Session) expireAsyncPending(id uint32) {
	s.mu.Lock()
	stream := s.streams[id]
	s.mu.Unlock()

	if stream == nil || !s.resolveAsyncPending(stream) {
		return
	}

	s.releasePendingBuffered(stream)

	s.sendTerminalRST(stream)

	stream.abort(ErrAsyncPendingTimeout)
	s.removeStream(id)
}

// handleSYNACK completes a pending stream-opening operation.
// All opening-side phase transitions happen here, in the read
// loop — never in the goroutine blocked in OpenStream — so a
// CONNECTED that the read loop processes immediately after
// this SYNACK is validated against the state set here.
func (s *Session) handleSYNACK(

	frame *protocol.Frame,
) error {
	status, err := protocol.ParseSYNACK(frame)
	if err != nil {
		return err
	}

	s.mu.Lock()

	responseCh, exists := s.pending[frame.StreamID]
	stream := s.streams[frame.StreamID]

	if !exists {
		_, retired := s.retired[frame.StreamID]
		s.mu.Unlock()
		if retired {
			return nil
		}
		return fmt.Errorf(
			"unexpected SYNACK for stream %d",
			frame.StreamID,
		)
	}

	delete(s.pending, frame.StreamID)

	s.mu.Unlock()

	if stream == nil {
		// The opener already removed the stream locally; its
		// waiter is gone and the result has no consumer.
		return nil
	}

	// Every transition below is a compare-and-swap raced
	// against the unconfirmed-phase deadline
	// (expireUnconfirmedOpen): the deadline may already have
	// terminated the stream locally (phase Closed, stream on
	// its way out of the table) while this SYNACK was in
	// flight. A legal confirmation that loses that race is
	// swallowed under retired-stream semantics — it must not
	// resurrect the stream, and it must not be escalated
	// into a session failure that would take healthy streams
	// down with it (rework round 2, P0-2). A confirmation
	// that arrives in any other unexpected phase — a true
	// duplicate, an illegal transition, a phase the local
	// side never entered — remains a protocol error.
	switch status {
	case protocol.SYNACKStatusOK:
		// Final status: legal from the synchronous wait and
		// from LocalPending (the accepting side processed
		// this SYN synchronously — e.g. its pending budget
		// was exhausted — so the optimistic stream completes
		// in one phase after all).
		//
		// The OK status is a business-write release exactly
		// like Accepted — markReady below unblocks the
		// opener's writers — so it stands behind the same
		// authoritative-confirmation gate (rework round 3,
		// NEW-P0-2; the round 2 P0-4 gate covered only
		// Accepted, and an early OK on an unconfirmed
		// session released writes against cached parameters
		// the server has not agreed to for this session).
		// Sessions without a settings correction in flight
		// (settingsConfirm == nil — plain synchronous
		// negotiation included) keep the existing behaviour.
		if s.settingsConfirm != nil && s.negoState.Load() != negoConfirmed {
			return fmt.Errorf(
				"SYNACK OK before authoritative settings confirmed for stream %d",
				frame.StreamID,
			)
		}
		for {
			phase := stream.openPhase.Load()
			if phase == openPhaseClosed {
				return nil
			}
			if phase != openPhaseAwaitingSYNACK && phase != openPhaseLocalPending {
				return fmt.Errorf(
					"SYNACK OK in invalid open phase %d for stream %d",
					phase, frame.StreamID,
				)
			}
			if stream.openPhase.CompareAndSwap(phase, openPhaseConnected) {
				break
			}
		}
		s.stopOpenTimer(stream)
		s.setEarlyDataCap(stream, 0)
		stream.markReady()
		stream.markConnected()

	case protocol.SYNACKStatusAccepted:
		// First-phase status: legal only when this session
		// negotiated two-phase open — and, on a session whose
		// authoritative settings arrive as a correction, only
		// once that correction has actually been applied. The
		// asyncOpen flag alone is not proof: it can be
		// inherited from the negotiation cache before this
		// session's own confirmation lands, and an Accepted
		// that predates the confirmation would admit a stream
		// against parameters the server has not agreed to for
		// this session (rework round 2, P0-4). A peer sending
		// it without that confirmation is broken or hostile;
		// the session cannot trust its state machine after
		// this.
		if !s.asyncOpen.Load() {
			return fmt.Errorf(
				"SYNACK Accepted without negotiated async open for stream %d",
				frame.StreamID,
			)
		}
		if s.settingsConfirm != nil && s.negoState.Load() != negoConfirmed {
			return fmt.Errorf(
				"SYNACK Accepted before authoritative settings confirmed for stream %d",
				frame.StreamID,
			)
		}
		for {
			phase := stream.openPhase.Load()
			if phase == openPhaseClosed {
				return nil
			}
			if phase != openPhaseAwaitingSYNACK && phase != openPhaseLocalPending {
				return fmt.Errorf(
					"SYNACK Accepted in invalid open phase %d for stream %d",
					phase, frame.StreamID,
				)
			}
			if stream.openPhase.CompareAndSwap(phase, openPhaseAccepted) {
				// From here the Accepted-phase sub-limit
				// replaces the optimistic hard cap; bytes
				// already sent count against it (see
				// reserve).
				s.setEarlyDataCap(stream, defaultMaxAsyncPendingBufferedBytes)
				if phase == openPhaseAwaitingSYNACK {
					s.startOpenTimer(stream)
				}
				break
			}
		}
		stream.markReady()

	default:
		// Failed / Rejected: a final refusal.
		if stream.openPhase.Load() == openPhaseClosed {
			// The local deadline already terminated the
			// stream; the refusal changes nothing.
			return nil
		}
		if stream.openPhase.Load() == openPhaseLocalPending {
			// The stream was already returned to the caller,
			// so the refusal cannot travel back as an
			// OpenStream error: it surfaces as a reset on
			// the stream (the documented optimistic
			// failure semantics).
			if !stream.openPhase.CompareAndSwap(openPhaseLocalPending, openPhaseClosed) {
				// The deadline claimed the stream in the
				// same instant; its teardown already ran.
				return nil
			}
			s.stopOpenTimer(stream)
			stream.abort(ErrIncomingRejected)
			s.removeStream(frame.StreamID)
			return nil
		}
	}

	responseCh <- synResult{
		status: status,
	}

	return nil
}

// handleStreamConnected completes the second phase of a
// two-phase (async) stream open: the accepting side has
// established the destination connection. The confirmation is
// valid only for an opener stream that passed through
// Accepted; anything else — a confirmation that skips
// Accepted, one for a synchronous stream, a duplicate — is a
// protocol violation, not a no-op, because silently accepting
// it would let a confused peer mark unestablished streams
// connected. (A confirmation for a stream the opener already
// retired keeps the existing late-frame tolerance.)
func (s *Session) handleStreamConnected(
	frame *protocol.Frame,
) error {
	if err := protocol.ParseStreamConnected(frame); err != nil {
		return err
	}

	s.mu.Lock()
	stream := s.streams[frame.StreamID]
	_, retired := s.retired[frame.StreamID]
	s.mu.Unlock()

	if stream == nil {
		if retired {
			// The opener already gave up on the stream and
			// reset it while the confirmation was in flight.
			return nil
		}
		return fmt.Errorf(
			"CONNECTED references unknown stream %d",
			frame.StreamID,
		)
	}

	if !stream.openPhase.CompareAndSwap(openPhaseAccepted, openPhaseConnected) {
		if stream.openPhase.Load() == openPhaseClosed {
			// The local unconfirmed-phase deadline
			// terminated the stream while this confirmation
			// was in flight. The confirmation is legal but
			// late: swallow it under retired-stream
			// semantics instead of escalating it into a
			// session failure (rework round 2, P0-2).
			return nil
		}
		return fmt.Errorf(
			"CONNECTED in invalid open phase %d for stream %d",
			stream.openPhase.Load(), frame.StreamID,
		)
	}

	s.stopOpenTimer(stream)
	s.setEarlyDataCap(stream, 0)
	stream.markConnected()

	return nil
}

// handlePSH delivers data to the corresponding logical stream.
func (s *Session) handlePSH(frame *protocol.Frame) error {
	s.mu.Lock()
	stream := s.streams[frame.StreamID]
	_, retired := s.retired[frame.StreamID]
	rejected := s.isRejectedLocked(frame.StreamID)
	s.mu.Unlock()
	if stream == nil {
		if retired || rejected {
			// Retired: late data for a stream that existed.
			// Rejected: an optimistic opener's data that was
			// already in flight when this side refused its
			// SYN. Both are discarded per-stream — with the
			// session credit accounting discardLatePSH
			// enforces — and never escalate to a session
			// failure.
			return s.discardLatePSH(len(frame.Payload))
		}
		return fmt.Errorf("PSH references unknown stream %d", frame.StreamID)
	}
	if stream.openPhase.Load() == openPhaseClosed {
		// The stream was terminated locally (deadline,
		// cancellation) but has not left the table yet; data
		// the peer sent before learning that is late data
		// under retired-stream semantics, discarded
		// per-stream like the stream == nil case above
		// (rework round 2, P0-2).
		return s.discardLatePSH(len(frame.Payload))
	}
	if err := stream.checkInboundPhase("PSH"); err != nil {
		return err
	}
	return stream.deliver(frame.Payload)
}

// checkInboundPhase rejects data-phase frames that arrive
// before an outgoing stream's establishment completed. The
// accepting side sends nothing on a stream before its
// CONNECTED (it is enqueued before the relay starts), so a
// PSH or FIN in an unconfirmed phase means a broken or
// hostile peer. Incoming streams have no open phase and pass
// unconditionally, as do WINDOW_UPDATEs (not routed here):
// the accepting side legitimately returns credit for early
// data before CONNECTED.
func (st *Stream) checkInboundPhase(kind string) error {
	switch st.openPhase.Load() {
	case openPhaseAwaitingSYNACK, openPhaseLocalPending, openPhaseAccepted:
		return fmt.Errorf(
			"%s before CONNECTED for stream %d",
			kind, st.id,
		)
	}
	return nil
}

// handleFIN performs a remote half-close.
func (s *Session) handleFIN(
	frame *protocol.Frame,
) error {
	s.mu.Lock()
	stream := s.streams[frame.StreamID]
	_, retired := s.retired[frame.StreamID]
	rejected := s.isRejectedLocked(frame.StreamID)
	s.mu.Unlock()

	if stream == nil {
		if retired || rejected {
			return nil
		}
		return fmt.Errorf(
			"FIN references unknown stream %d",
			frame.StreamID,
		)
	}

	if stream.openPhase.Load() == openPhaseClosed {
		// Locally terminated, not yet removed from the
		// table: a late FIN under retired-stream semantics
		// (rework round 2, P0-2).
		return nil
	}

	if err := stream.checkInboundPhase("FIN"); err != nil {
		return err
	}

	stream.markRemoteEOF()

	if stream.isFullyClosed() {
		s.removeStream(frame.StreamID)
	}

	return nil
}

// handleRST resets a logical stream.

func (s *Session) handleRST(
	frame *protocol.Frame,
) error {
	s.mu.Lock()
	stream := s.streams[frame.StreamID]
	_, retired := s.retired[frame.StreamID]
	rejected := s.isRejectedLocked(frame.StreamID)
	s.mu.Unlock()

	if stream == nil {
		if retired || rejected || s.flow.enabled {
			return nil
		}
		return fmt.Errorf(
			"RST references unknown stream %d",
			frame.StreamID,
		)
	}

	s.counters.IncStreamsReset()

	stream.abort(ErrStreamReset)
	s.removeStream(frame.StreamID)

	return nil
}

// removeStream removes a stream and its pending request.
func (s *Session) removeStream(id uint32) {
	if s == nil {
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if stream, exists := s.streams[id]; exists {
		s.retired[id] = struct{}{}
		s.notifyPoolLocked()

		if stream != nil {
			// A still-pending establishment loses its slot
			// here. Its handler context is cancelled — the
			// stream is gone, so a dial still in flight must
			// stop — EXCEPT when the stream reached the
			// normal end of its data plane (establishment
			// complete by its role's record, both FINs,
			// buffer drained, never aborted):
			// that removal is bookkeeping for a relay that
			// may still be writing its last-read bytes to
			// the destination, and cancelling would close
			// the destination mid-write and silently
			// truncate the tail (rework round 3, NEW-P0-1;
			// see gracefulDrained).
			s.claimAsyncPendingLocked(stream)
			if !stream.gracefulDrained() {
				stream.cancelPendingDial()
			}
			if stream.openTimer != nil {
				stream.openTimer.Stop()
				stream.openTimer = nil
			}
			stream.openPhase.Store(openPhaseClosed)
		}

		s.counters.IncStreamsClosed()
		s.counters.AddActiveStreams(-1)
	}
	delete(s.streams, id)
	delete(s.pending, id)
	if len(s.streams) == 0 {
		s.wakeDrain()
	}
}

// wakeDrain lets an idle writer recheck completion after the last removal.
func (s *Session) wakeDrain() {
	if s != nil && s.draining.Load() {
		s.queue.mu.Lock()
		s.queue.notifyWriterLocked()
		s.queue.mu.Unlock()
	}
}

// Pool retirement and the absolute expiry timer can race. Fence new
// admissions under the same lock and count absolute expiration only once.
func (s *Session) beginDrainLocked(expired bool) {
	if !s.draining.Load() {
		s.draining.Store(true)
		if expired {
			s.counters.IncSessionsExpired()
		}
	}
}

// expiryLoop uses absolute deadlines. New opens check the same age even
// if this goroutine has not been scheduled yet.
func (s *Session) expiryLoop() {
	expiry := s.createdAt.Add(s.maxLifetime)
	timer := time.NewTimer(time.Until(expiry))
	defer timer.Stop()
	select {
	case <-s.done:
		return
	case <-timer.C:
	}
	s.mu.Lock()
	s.beginDrainLocked(true)
	s.mu.Unlock()
	s.wakeDrain()
	timer.Reset(time.Until(expiry.Add(sessionDrainGrace)))
	select {
	case <-s.done:
		return
	case <-timer.C:
		s.fail(ErrSessionExpired)
	}
}

// fail terminates the entire session.
func (s *Session) fail(err error) {
	if s == nil {
		return
	}

	s.mu.Lock()

	if s.terminalErr == nil {
		s.terminalErr = err
	}

	s.mu.Unlock()

	// fail is called from the session's own read/write loops,
	// which Close waits on; it must only perform the teardown
	// step and never wait for the goroutines to exit.
	s.shutdown()
}

// shutdown performs the idempotent session teardown exactly
// once: it aborts all streams, fails pending opens, cancels the
// session context and closes the underlying connection. It does
// not wait for the session goroutines to exit, so it is safe to
// call from within them.
func (s *Session) shutdown() {
	s.closeOnce.Do(func() {
		s.counters.IncSessionsClosed()
		s.counters.AddActiveSessions(-1)

		s.mu.Lock()

		s.closed = true
		for _, timer := range s.udpWaiting {
			timer.Stop()
		}
		s.udpWaiting = nil
		s.notifyPoolLocked()

		reason := s.terminalErr
		totalStreams := s.totalStreams

		for id, stream := range s.streams {
			if stream != nil {
				// Session teardown is a terminal path like
				// any other and goes through the same
				// arbitration (rework round 2, P0-3): claim
				// any still-pending establishment so its slot
				// is released, its deadline stopped and its
				// handler context cancelled through the one
				// lifecycle — deleting the stream from the
				// table directly used to leave the pending
				// count (and a live dial) behind.
				s.claimAsyncPendingLocked(stream)
				s.releasePendingBuffered(stream)
				// Forwarding survival at teardown goes
				// through the one predicate the
				// handler-context bridge also uses (see
				// teardownPreservesForwarding): a stream
				// whose establishment completed (by its
				// own role's record) and whose clean chain
				// is provable — gracefully drained, or a
				// natural EOF with both directions
				// FIN-closed and the stream never reset —
				// keeps its handler context and is not
				// aborted, because its relay may still be
				// writing data it already read from the
				// stream to the destination, and cancelling
				// here closes that connection mid-write
				// and silently truncates the tail (for an
				// outgoing stream the same non-abort is
				// what lets the application drain a fully
				// buffered download past the session's
				// end — rework round 6, NEW-P0-3; rework
				// round 4, P0-1: at reuse rotation this
				// fired on the server session's EOF
				// teardown while the relay was still
				// inside the target's delayed read,
				// delivering 0 or partial uploads). The
				// relay finishes, hits EOF, and closes the
				// stream itself, which retires the context
				// at once; a relay that never finishes is
				// bounded by the forward grace. Every
				// other stream — above all one still being
				// established, whose dial must die with
				// the session (rework round 5, NEW-P1-3),
				// and an established one whose half-close
				// chain never completed (NEW-P1-4) — keeps
				// the prompt cancellation and abort,
				// unchanged.
				preserve := s.teardownPreservesForwardingErr(stream, reason)
				if !preserve {
					stream.cancelPendingDial()
				}
				if stream.openTimer != nil {
					stream.openTimer.Stop()
					stream.openTimer = nil
				}
				stream.openPhase.Store(openPhaseClosed)

				if !preserve {
					stream.abort(ErrSessionClosed)
				}

				s.counters.AddActiveStreams(-1)
			}

			delete(s.streams, id)
		}

		for id, responseCh := range s.pending {
			select {
			case responseCh <- synResult{
				err: ErrSessionClosed,
			}:
			default:
			}

			delete(s.pending, id)
		}

		s.mu.Unlock()

		// Underlying network errors can contain both endpoint addresses.
		// Keep the original error for callers, never interpolate it here.
		log.Printf(
			"session closed: reason=%s lifetime=%s streams=%d",
			LogReason(reason),
			time.Since(s.createdAt).Round(time.Millisecond),
			totalStreams,
		)

		s.cancel()

		// A negotiation that never resolved must publish its
		// fallback state before Done wakes the pool's redial:
		// the redial reads the recorded state (cache dropped,
		// or cold-start failure marked) and takes the
		// synchronous path instead of repeating the optimistic
		// flight against a server that may have rejected it.
		if s.onNegoUnconfirmedDeath != nil && s.settingsConfirm != nil &&
			s.negoState.Load() == negoPending {
			s.onNegoUnconfirmedDeath()
		}

		close(s.done)
		s.queue.release()
		if m := s.udpManager.Load(); m != nil && m.role == udpRoleClient {
			_ = m.Close()
		}
		s.closeErr = s.conn.Close()
	})
}

// Close terminates the session and releases all logical streams.
//
// It performs the teardown and then waits for the session
// goroutines to exit. It must not be called from the session's
// own read/write loops (they use shutdown via fail instead).
func (s *Session) Close() error {
	if s == nil {
		return nil
	}

	s.shutdown()

	s.wg.Wait()

	return s.closeErr
}

// Read implements io.Reader.
func (st *Stream) Read(p []byte) (int, error) {
	if st == nil {
		return 0, ErrStreamClosed
	}
	if len(p) == 0 {
		return 0, nil
	}
	for {
		st.mu.Lock()
		if st.resetErr != nil {
			err := st.resetErr
			st.mu.Unlock()
			return 0, err
		}
		if st.recv.Len() > 0 {
			n, _ := st.recv.Read(p)
			empty := st.recv.Len() == 0
			if empty {
				st.recv = bytes.Buffer{}
			}
			terminal := empty && st.remoteClosed
			st.session.consumeLocked(st, n, terminal)
			remove := terminal && st.localClosed
			st.mu.Unlock()
			if remove {
				st.session.removeStream(st.id)
			}
			return n, nil
		}
		if st.remoteClosed {
			st.mu.Unlock()
			return 0, io.EOF
		}
		notify := st.recvNotify
		st.mu.Unlock()
		select {
		case <-notify:
		case <-st.remoteEOF:
		case <-st.done:
		case <-st.session.done:
			// EOF and session shutdown can wake the same read. Recheck
			// buffered data before reporting a transport closure.
			if !st.RemoteClosed() {
				return 0, ErrSessionClosed
			}
		}
	}
}

// Write implements io.Writer.
//
// Large writes are divided into frames no larger than the
// configured maximum frame payload.
func (st *Stream) Write(p []byte) (int, error) {
	if st == nil {
		return 0, ErrStreamClosed
	}
	return st.WriteContext(st.session.ctx, p)
}

// WriteContext allows a caller to cancel a write blocked on stream/session
// credit or queue capacity. Ordinary Write retains the existing io.Writer API.
func (st *Stream) WriteContext(ctx context.Context, p []byte) (int, error) {
	if st == nil {
		return 0, ErrStreamClosed
	}
	if ctx == nil {
		return 0, errors.New("nil write context")
	}
	if len(p) == 0 {
		return 0, nil
	}
	if err := st.waitReady(ctx); err != nil {
		return 0, err
	}
	if err := st.lockWrite(ctx); err != nil {
		return 0, err
	}
	// Register as an active sender only now, serialized by the write
	// gate: writers on the same stream take the gate in turn, so no
	// writer can clear another's mark. The mark is cleared before the
	// gate is released (defer order below), so the next writer on this
	// stream registers into a clean state. The mark covers the whole
	// call, including blocks on credit or queue capacity.
	st.session.queue.beginWrite(st.id)
	defer st.unlockWrite()
	defer st.session.queue.endWrite(st.id)
	st.mu.Lock()
	closed, reset := st.localClosed, st.resetErr
	st.mu.Unlock()
	if reset != nil {
		return 0, reset
	}
	if closed {
		return 0, ErrStreamAlreadyClosed
	}
	written := 0
	for written < len(p) {
		want := min(len(p)-written, st.session.dataFrameLimit())
		n, err := st.session.reserve(ctx, st, want)
		if err != nil {
			return written, err
		}
		frame, err := protocol.NewPSH(st.id, p[written:written+n])
		if err == nil {
			err = st.session.queue.enqueue(ctx, st.session.done, st.done, frame)
		}
		if err != nil {
			st.session.refund(st, n)
			return written, err
		}
		written += n
	}
	return written, nil
}

// CloseWrite sends FIN and closes only the local write direction.
//
// The read direction remains available until the remote endpoint
// also closes its write direction.
func (st *Stream) CloseWrite() error {
	if st == nil {
		return ErrStreamClosed
	}
	if err := st.waitReady(st.session.ctx); err != nil {
		return err
	}
	if err := st.lockWrite(st.session.ctx); err != nil {
		return err
	}
	defer st.unlockWrite()
	st.mu.Lock()
	if st.resetErr != nil {
		err := st.resetErr
		st.mu.Unlock()
		return err
	}
	if st.localClosed {
		st.mu.Unlock()
		return nil
	}
	// FIN is a nonblocking control enqueue. Publish the half-close
	// atomically with it so a simultaneous FIN cannot retire us early.
	frame, err := protocol.NewFIN(st.id)
	if err == nil {
		err = st.session.sendFrame(st.session.ctx, frame)
	}
	st.localClosed = true
	st.mu.Unlock()
	if err != nil {
		st.abort(err)
		st.session.removeStream(st.id)
		return err
	}
	if st.isFullyClosed() {
		st.session.removeStream(st.id)
	}
	return nil
}

// Close implements io.Closer.
//
// Unlike CloseWrite, Close sends RST and immediately terminates
// both directions.
func (st *Stream) Close() error {
	if st == nil {
		return nil
	}
	var sendErr error
	st.closeOnce.Do(func() {
		// A stream still in two-phase establishment first
		// goes through the terminal claim (rework round 2,
		// P0-3): winning it makes this close the establishment
		// arbiter (slot released here, buffered gauge settled
		// here); losing it means the deadline or the handler
		// owns the establishment outcome. Independently, the
		// RST below is gated by the per-stream terminal-RST
		// claim (Stream.claimTerminalRST): whichever terminal
		// path — this close, the pending deadline, the
		// handler-failure path — claims it first sends the
		// stream's only RST, so no interleaving of close and
		// deadline can put [SYNACK RST RST] on the wire. A
		// stream whose handler succeeded never has its RST
		// claimed by the establishment paths, so a normal
		// close still sends it.
		if st.acceptPhase.Load() == asyncPhasePending {
			if st.session.resolveAsyncPending(st) {
				st.session.releasePendingBuffered(st)
			}
		}
		st.mu.Lock()
		alreadyReset := st.resetErr != nil
		graceful := st.localClosed && st.remoteClosed
		st.mu.Unlock()
		// Abort first to wake a writer blocked on credit or queue capacity.
		st.abort(ErrStreamClosed)
		if !alreadyReset && !graceful && st.claimTerminalRST() {
			// Serialize RST behind already-queued data and never wait for
			// credit. The current writer observes st.done and releases gate.
			select {
			case <-st.session.done:
				sendErr = ErrSessionClosed
			case <-st.writeGate:
				frame, err := protocol.NewRST(st.id)
				if err == nil {
					err = st.session.sendFrame(st.session.ctx, frame)
				}
				sendErr = err
				if err != nil {
					// This close won the stream's terminal-
					// RST claim, so the RST it just failed to
					// queue is the stream's ONLY terminal
					// signal: the rstClaimed arbitration
					// means no other path will ever send one.
					// Returning the error and dropping the
					// stream locally would leave the peer
					// waiting out its full deadline against a
					// live session, so the claim owner takes
					// the unified delivery responsibility
					// (sendTerminalRST): terminate the
					// session, the one outcome the peer is
					// guaranteed to observe. Round 3 attached
					// this duty only when the close had also
					// won the establishment claim; the claim
					// and the duty must not come apart —
					// under other terminal interleavings a
					// close can own the RST without owning
					// the establishment claim (rework round
					// 4, P1-1).
					st.session.fail(fmt.Errorf(
						"send stream reset for stream %d: %w",
						st.id, err,
					))
				}
				st.unlockWrite()
			}
		}
		st.session.removeStream(st.id)
	})
	return sendErr
}

// deliver places incoming data into the bounded receive queue.
func (st *Stream) deliver(data []byte) error {
	if st == nil {
		return ErrStreamClosed
	}
	n := len(data)
	if n == 0 {
		return nil
	}
	s := st.session
	f := s.flow
	if n > s.options.streamBuffer || n > s.options.sessionBuffer {
		return fmt.Errorf("PSH exceeds receive buffer limit")
	}
	for {
		st.mu.Lock()
		if st.resetErr != nil {
			st.mu.Unlock()
			return s.discardLatePSH(n)
		}
		if st.remoteClosed {
			st.mu.Unlock()
			return fmt.Errorf("PSH after FIN")
		}
		f.mu.Lock()
		if f.enabled && (n > st.recvLeft || n > f.recvLeft) {
			f.mu.Unlock()
			st.mu.Unlock()
			return fmt.Errorf("peer exceeded receive credit")
		}
		if st.recv.Len()+n <= s.options.streamBuffer && f.buffered+n <= s.options.sessionBuffer {
			if f.enabled {
				st.recvLeft -= n
				f.recvLeft -= n
			}
			f.buffered += n
			f.mu.Unlock()
			_, err := st.recv.Write(data)
			if st.acceptPhase.Load() == asyncPhasePending {
				// Early data buffered against an unresolved
				// establishment counts toward the pending
				// backlog gauge until it is consumed or the
				// stream resolves (see releasePendingBuffered).
				// The per-stream ledger is updated under the
				// same st.mu that consumeLocked and
				// releasePendingBuffered settle under, so a
				// byte is added exactly once and settled
				// exactly once (P1-3).
				st.pendingBuffered += n
				s.counters.AddAsyncPendingBufferedBytes(int64(n))
			}
			close(st.recvNotify)
			st.recvNotify = make(chan struct{})
			st.mu.Unlock()
			return err
		}
		if f.enabled {
			f.mu.Unlock()
			st.mu.Unlock()
			return fmt.Errorf("receive buffer exhausted despite negotiated credit")
		}
		// Legacy has no window updates: retain blocking backpressure,
		// enforcing the actual byte limits rather than a frame count.
		wait := f.changed
		f.mu.Unlock()
		st.mu.Unlock()
		select {
		case <-wait:
		case <-st.done:
		case <-s.done:
			return ErrSessionClosed
		}
	}
}

// markRemoteEOF marks the remote write direction as closed.
func (st *Stream) markRemoteEOF() {
	if st == nil {
		return
	}

	st.eofOnce.Do(func() {
		st.mu.Lock()
		st.remoteClosed = true
		if st.recv.Len() == 0 {
			st.session.consumeLocked(st, 0, true)
		}
		st.mu.Unlock()

		close(st.remoteEOF)
	})
}

// abort terminates both directions of a stream.
//
// It uses its own Once: Close runs inside closeOnce and calls
// abort, and sync.Once is not reentrant, so sharing one Once
// between them deadlocks.
func (st *Stream) abort(err error) {
	if st == nil {
		return
	}

	st.abortOnce.Do(func() {
		st.mu.Lock()

		st.resetErr = err
		st.localClosed = true
		st.remoteClosed = true
		n := st.recv.Len()
		st.recv = bytes.Buffer{}
		st.session.consumeLocked(st, n, true)
		st.mu.Unlock()

		st.eofOnce.Do(func() {
			close(st.remoteEOF)
		})

		close(st.done)

		// A preserved stream's completion hook fires here:
		// abort is the funnel every terminal transition
		// passes through (Stream.Close calls abort), so
		// this is where forwarding completion retires the
		// handler context when the stream outlived its
		// session (rework round 5, NEW-P1-5). The hook is
		// taken under mu after done is closed, which pairs
		// with armPreserveCancel's check under the same
		// lock: either the hook was stored before this
		// take and is consumed here, or done was already
		// closed when the hook was armed and the arming
		// side cancelled immediately — the cancellation
		// cannot fall between the two.
		st.mu.Lock()
		hook := st.preserveCancel
		st.preserveCancel = nil
		st.mu.Unlock()
		if hook != nil {
			hook()
		}
	})
}

// armPreserveCancel registers the completion hook that
// releases a preserved stream's handler context at the
// stream's terminal transition (see the preserveCancel
// field). If the stream already reached its terminal state
// — its relay completed before the session-end bridge got
// to arm the hook — the cancellation fires immediately
// instead of being stored for an abort that already ran.
func (st *Stream) armPreserveCancel(cancel context.CancelFunc) {
	st.mu.Lock()
	select {
	case <-st.done:
		st.mu.Unlock()
		cancel()
		return
	default:
	}
	st.preserveCancel = cancel
	st.mu.Unlock()
}

// isFullyClosed reports whether both stream directions are closed.
func (st *Stream) isFullyClosed() bool {
	if st == nil {
		return true
	}

	st.mu.Lock()
	defer st.mu.Unlock()

	return st.localClosed && st.remoteClosed && st.recv.Len() == 0
}

// ID returns the logical stream ID.
func (st *Stream) ID() uint32 {
	if st == nil {
		return 0
	}

	return st.id
}

// LocalClosed reports whether the local write direction is closed.
func (st *Stream) LocalClosed() bool {
	if st == nil {
		return true
	}

	st.mu.Lock()
	defer st.mu.Unlock()

	return st.localClosed
}

// RemoteClosed reports whether the remote write direction is closed.
func (st *Stream) RemoteClosed() bool {
	if st == nil {
		return true
	}

	st.mu.Lock()
	defer st.mu.Unlock()

	return st.remoteClosed
}

// Session returns the owning session.
func (st *Stream) Session() *Session {
	if st == nil {
		return nil
	}

	return st.session
}
