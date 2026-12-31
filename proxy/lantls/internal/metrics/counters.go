package metrics

import (
	"sync"
	"sync/atomic"
)

// Counters contains process-wide metrics.
//
// Counters must not be copied after first use.
// Use *Counters throughout the application.
//
// All fields are private to ensure that updates go through
// atomic operations.
type Counters struct {
	// Connection metrics.
	acceptedConnections atomic.Uint64
	rejectedConnections atomic.Uint64
	egressDenied        atomic.Uint64
	fallbackConnections atomic.Uint64
	activeConnections   atomic.Int64

	// Authentication metrics.
	authenticationSuccesses atomic.Uint64
	authenticationFailures  atomic.Uint64

	nonceReplays atomic.Uint64

	// Session metrics.
	sessionsOpened  atomic.Uint64
	sessionsClosed  atomic.Uint64
	sessionsExpired atomic.Uint64
	activeSessions  atomic.Int64

	// Stream metrics.
	streamsOpened atomic.Uint64
	streamsClosed atomic.Uint64
	streamsReset  atomic.Uint64
	activeStreams atomic.Int64

	// Async (two-phase) stream-open observability. These are
	// gauges, not event counters: handlers currently running
	// on the accepting side, egress dials currently in
	// flight, and early-data bytes currently buffered against
	// streams whose establishment has not resolved. They exist
	// so resource bounds during slow-dial bursts can be proven
	// from readings instead of inferred from after-the-fact
	// probes.
	// Each gauge is paired with an interval peak: the maximum
	// value the gauge reached since the previous summary
	// snapshot took (and re-seeded) it. The gauges themselves
	// move at millisecond scale while the summary interval is
	// hundreds of seconds, so a point-in-time read almost never
	// catches a transient; the peaks make async activity
	// visible in the summary without changing the gauges'
	// semantics. A gauge and its peak form one gaugeGroup:
	// adjusting, peak recording and the summary take/re-seed
	// are serialized by the group's own mutex, so the three
	// operations are linearizable against each other (see
	// gaugeGroup). Snapshot reads them non-destructively;
	// SnapshotForSummary takes them (see its doc). Synced from
	// the lantls repository; the client never emits summaries,
	// so the peaks are inert on this side.
	asyncHandlers        gaugeGroup
	asyncDials           gaugeGroup
	asyncPendingBuffered gaugeGroup

	// Frame metrics.
	framesReceived atomic.Uint64
	framesSent     atomic.Uint64
	protocolErrors atomic.Uint64

	// Traffic metrics.
	bytesReceived atomic.Uint64
	bytesSent     atomic.Uint64

	// UDP metrics.
	udpDatagramsReceived atomic.Uint64
	udpDatagramsSent     atomic.Uint64
	udpDatagramsDropped  atomic.Uint64
	udpDatagramDrops     [udpDropReasonCount][2]atomic.Uint64
	udpPayloadBytesSent  atomic.Uint64

	// Padding metrics. The idle/active split separates timer-driven
	// chaff (idle) from data-triggered rounding (active); the legacy
	// totals below remain the sum of both.
	paddingFramesSent       atomic.Uint64
	paddingBytesSent        atomic.Uint64
	paddingIdleFramesSent   atomic.Uint64
	paddingIdleBytesSent    atomic.Uint64
	paddingActiveFramesSent atomic.Uint64
	paddingActiveBytesSent  atomic.Uint64

	// Heartbeat metrics.
	heartbeatsSent     atomic.Uint64
	heartbeatsReceived atomic.Uint64
	heartbeatFailures  atomic.Uint64
}

// Snapshot represents a point-in-time metrics snapshot.
//
// Individual fields are atomically loaded. The complete snapshot
// is not a globally transactional view: concurrent updates may
// occur between individual field reads.
type Snapshot struct {
	// Connection metrics.
	AcceptedConnections uint64 `json:"accepted_connections"`
	EgressDenied        uint64 `json:"egress_denied"`
	RejectedConnections uint64 `json:"rejected_connections"`
	FallbackConnections uint64 `json:"fallback_connections"`
	ActiveConnections   int64  `json:"active_connections"`

	// Authentication metrics.
	AuthenticationSuccesses uint64 `json:"authentication_successes"`
	AuthenticationFailures  uint64 `json:"authentication_failures"`
	NonceReplays            uint64 `json:"nonce_replays"`

	// Session metrics.
	SessionsOpened  uint64 `json:"sessions_opened"`
	SessionsClosed  uint64 `json:"sessions_closed"`
	SessionsExpired uint64 `json:"sessions_expired"`
	ActiveSessions  int64  `json:"active_sessions"`

	// Stream metrics.
	StreamsOpened uint64 `json:"streams_opened"`
	StreamsClosed uint64 `json:"streams_closed"`
	StreamsReset  uint64 `json:"streams_reset"`
	ActiveStreams int64  `json:"active_streams"`

	// Async stream-open gauges (see Counters).
	AsyncHandlersActive       int64 `json:"async_handlers_active"`
	AsyncDialsActive          int64 `json:"async_dials_active"`
	AsyncPendingBufferedBytes int64 `json:"async_pending_buffered_bytes"`

	// Interval peaks of the three gauges above: the maximum
	// each gauge reached since the previous summary snapshot.
	// A plain Snapshot reports the peak observed so far in the
	// current interval; SnapshotForSummary takes and re-seeds
	// them (see its doc). Always emitted, zero included, so the
	// summary line shape is constant.
	AsyncHandlersPeak             int64 `json:"async_handlers_peak"`
	AsyncDialsPeak                int64 `json:"async_dials_peak"`
	AsyncPendingBufferedBytesPeak int64 `json:"async_pending_buffered_bytes_peak"`

	// Frame metrics.
	FramesReceived uint64 `json:"frames_received"`
	FramesSent     uint64 `json:"frames_sent"`
	ProtocolErrors uint64 `json:"protocol_errors"`

	// Traffic metrics.
	BytesReceived uint64 `json:"bytes_received"`

	BytesSent uint64 `json:"bytes_sent"`

	// UDP metrics.
	UDPDatagramsReceived uint64 `json:"udp_datagrams_received"`
	UDPDatagramsSent     uint64 `json:"udp_datagrams_sent"`
	UDPDatagramsDropped  uint64 `json:"udp_datagrams_dropped"`
	UDPPayloadBytesSent  uint64 `json:"udp_payload_bytes_sent"`

	// Per-reason UDP drop attribution; only non-zero entries are
	// emitted. Direction is "request" (toward the target) or
	// "reply" (toward the client).
	UDPDropCounts []DropCount `json:"udp_drop_counts,omitempty"`

	// Padding metrics.
	PaddingFramesSent       uint64 `json:"padding_frames_sent"`
	PaddingBytesSent        uint64 `json:"padding_bytes_sent"`
	PaddingIdleFramesSent   uint64 `json:"padding_idle_frames_sent"`
	PaddingIdleBytesSent    uint64 `json:"padding_idle_bytes_sent"`
	PaddingActiveFramesSent uint64 `json:"padding_active_frames_sent"`
	PaddingActiveBytesSent  uint64 `json:"padding_active_bytes_sent"`

	// Heartbeat metrics.
	HeartbeatsSent     uint64 `json:"heartbeats_sent"`
	HeartbeatsReceived uint64 `json:"heartbeats_received"`
	HeartbeatFailures  uint64 `json:"heartbeat_failures"`
}

// UDPDropReason classifies why a UDP datagram was dropped.
type UDPDropReason uint8

const (
	UDPDropQueueFull UDPDropReason = iota
	UDPDropWorkersFull
	UDPDropAssociationLimit
	UDPDropSessionClosing
	UDPDropAssociationRetiring
	UDPDropDialOrWriteError
	UDPDropBacklogDiscarded
	UDPDropOversizedOrInvalid
	UDPDropReplySendFailed

	udpDropReasonCount
)

var udpDropReasonNames = [udpDropReasonCount]string{
	UDPDropQueueFull:           "queue_full",
	UDPDropWorkersFull:         "workers_full",
	UDPDropAssociationLimit:    "association_limit",
	UDPDropSessionClosing:      "session_expired_or_closing",
	UDPDropAssociationRetiring: "association_retiring",
	UDPDropDialOrWriteError:    "dial_or_write_error",
	UDPDropBacklogDiscarded:    "backlog_discarded",
	UDPDropOversizedOrInvalid:  "oversized_or_invalid",
	UDPDropReplySendFailed:     "reply_send_failed",
}

// UDPDropDirection distinguishes datagrams travelling toward the
// target (request) from datagrams travelling back to the client
// (reply).
type UDPDropDirection uint8

const (
	UDPDropRequest UDPDropDirection = iota
	UDPDropReply

	udpDropDirectionCount
)

var udpDropDirectionNames = [udpDropDirectionCount]string{
	UDPDropRequest: "request",
	UDPDropReply:   "reply",
}

// DropCount pairs a drop reason and direction with a cumulative count.
type DropCount struct {
	Reason    string `json:"reason"`
	Direction string `json:"direction"`
	Count     uint64 `json:"count"`
}

// maxInt64 is the maximum representable signed 64-bit integer.
const maxInt64 = int64(^uint64(0) >> 1)

// increment increments a counter if the receiver is not nil.
func increment(counter *atomic.Uint64) {
	counter.Add(1)
}

// addCounter adds n to a counter.
func addCounter(counter *atomic.Uint64, n uint64) {
	if n == 0 {
		return
	}

	counter.Add(n)
}

// clampGaugeValue computes the result of adjusting a
// non-negative gauge by delta, clamped to [0, MaxInt64]. The
// clamp avoids negative active-resource counts when cleanup
// operations race with shutdown or duplicate callbacks.
func clampGaugeValue(current, delta int64) int64 {
	switch {
	case delta > 0:
		if current > maxInt64-delta {
			return maxInt64
		}

		return current + delta

	case delta < 0:
		if delta == -maxInt64-1 {
			return 0
		} else if current < -delta {
			return 0
		}

		return current + delta

	default:
		return current
	}
}

// adjustGauge adjusts a non-negative gauge and returns the
// resulting value, clamped as clampGaugeValue describes.
func adjustGauge(
	gauge *atomic.Int64,
	delta int64,
) int64 {
	if delta == 0 {
		return gauge.Load()
	}

	for {
		current := gauge.Load()

		next := clampGaugeValue(current, delta)

		if gauge.CompareAndSwap(current, next) {
			return next
		}

	}
}

// gaugeGroup couples one async gauge with its interval peak
// under a single short mutex: one synchronization domain per
// group, never shared across groups.
//
// Adjusting the gauge, recording the value it reached into the
// peak, and taking/re-seeding the peak for a summary are all
// performed inside this one critical section, so they are
// linearizable: every adjustment is ordered entirely before or
// entirely after any take. A take therefore returns the maximum
// level the gauge held at any point since the previous take,
// and the peak it leaves behind starts from exactly the level
// in effect at the take — no adjustment that linearized before
// the take can be overwritten by the re-seed, and none that
// linearizes after it can be attributed to the interval that
// just closed.
//
// The critical section covers only O(1) arithmetic on the two
// values; the mutex is never held across a caller's slow path,
// and the call sites (stream open/close accounting) stay a
// single short call.
type gaugeGroup struct {
	mu    sync.Mutex
	value int64
	peak  int64
}

// asyncGaugeTakeHook, when non-nil, is invoked by
// gaugeGroup.take while the group mutex is held, before the
// peak is read. It exists so tests can deterministically
// interleave a racing adjustment with a summary take (see
// async_peak_boundary_test.go); it is nil outside tests and
// must never be set by production code.
var asyncGaugeTakeHook func()

// adjust applies delta to the gauge, records the resulting
// value into the interval peak, and returns the result.
func (g *gaugeGroup) adjust(delta int64) int64 {
	g.mu.Lock()
	defer g.mu.Unlock()

	g.value = clampGaugeValue(g.value, delta)

	if g.value > g.peak {
		g.peak = g.value
	}

	return g.value
}

// get returns the current gauge value and the interval peak
// observed so far, without disturbing either.
func (g *gaugeGroup) get() (value, peak int64) {
	g.mu.Lock()
	defer g.mu.Unlock()

	return g.value, g.peak
}

// take returns the current gauge value and the interval peak,
// and re-seeds the peak with the gauge's current value, all in
// the group's one critical section: the next interval starts
// from exactly the level in effect at this take.
func (g *gaugeGroup) take() (value, peak int64) {
	g.mu.Lock()
	defer g.mu.Unlock()

	if asyncGaugeTakeHook != nil {
		asyncGaugeTakeHook()
	}

	value = g.value
	peak = g.peak
	g.peak = g.value

	return value, peak
}

// IncAcceptedConnections records an accepted TCP connection.
func (c *Counters) IncAcceptedConnections() {
	if c == nil {
		return
	}

	increment(&c.acceptedConnections)
}

// IncEgressDenied records one rejected TCP or UDP destination.
func (c *Counters) IncEgressDenied() {
	if c != nil {
		increment(&c.egressDenied)
	}
}

// IncRejectedConnections records a rejected connection.
func (c *Counters) IncRejectedConnections() {
	if c == nil {
		return
	}

	increment(&c.rejectedConnections)
}

// IncFallbackConnections records a connection switched to fallback.
func (c *Counters) IncFallbackConnections() {
	if c == nil {
		return
	}

	increment(&c.fallbackConnections)
}

// AddActiveConnections adjusts the active connection gauge.
func (c *Counters) AddActiveConnections(delta int64) {
	if c == nil {
		return
	}

	adjustGauge(&c.activeConnections, delta)

}

// IncAuthenticationSuccesses records a successful authentication.
func (c *Counters) IncAuthenticationSuccesses() {
	if c == nil {
		return
	}

	increment(&c.authenticationSuccesses)
}

// IncAuthenticationFailures records a failed authentication.
func (c *Counters) IncAuthenticationFailures() {
	if c == nil {
		return
	}

	increment(&c.authenticationFailures)
}

// IncNonceReplays records a detected nonce replay.
func (c *Counters) IncNonceReplays() {
	if c == nil {
		return
	}

	increment(&c.nonceReplays)
}

// IncSessionsOpened records a newly established session.
func (c *Counters) IncSessionsOpened() {
	if c == nil {
		return
	}

	increment(&c.sessionsOpened)
}

// IncSessionsClosed records a terminated session.
func (c *Counters) IncSessionsClosed() {
	if c == nil {
		return
	}

	increment(&c.sessionsClosed)
}

// IncSessionsExpired records a session closed because of its lifetime.
func (c *Counters) IncSessionsExpired() {
	if c == nil {
		return
	}

	increment(&c.sessionsExpired)
}

// AddActiveSessions adjusts the active session gauge.
func (c *Counters) AddActiveSessions(delta int64) {
	if c == nil {
		return
	}

	adjustGauge(&c.activeSessions, delta)
}

// IncStreamsOpened records a newly established logical stream.
func (c *Counters) IncStreamsOpened() {
	if c == nil {
		return
	}

	increment(&c.streamsOpened)
}

// IncStreamsClosed records a normally closed logical stream.
func (c *Counters) IncStreamsClosed() {
	if c == nil {
		return
	}

	increment(&c.streamsClosed)
}

// IncStreamsReset records a stream terminated by RST.
func (c *Counters) IncStreamsReset() {
	if c == nil {
		return
	}

	increment(&c.streamsReset)
}

// AddActiveStreams adjusts the active stream gauge.
func (c *Counters) AddActiveStreams(delta int64) {
	if c == nil {
		return
	}

	adjustGauge(&c.activeStreams, delta)
}

// AddAsyncHandlers adjusts the gauge of two-phase stream-open
// handlers currently running on the accepting side.
func (c *Counters) AddAsyncHandlers(delta int64) {
	if c == nil {
		return
	}

	c.asyncHandlers.adjust(delta)
}

// AddAsyncDials adjusts the gauge of async-open establishment
// dials currently in flight (DNS plus connection attempts),
// across all sessions. Scope: only dials admitted on the
// two-phase path count (the egress policy carries the mark —
// see egress.MarkAsyncDial); synchronous-fallback and UDP
// dials are deliberately excluded (rework round 2 gauge-scope
// correction).
func (c *Counters) AddAsyncDials(delta int64) {
	if c == nil {
		return
	}

	c.asyncDials.adjust(delta)
}

// AddAsyncPendingBufferedBytes adjusts the gauge of early-data
// bytes currently buffered against unresolved two-phase
// streams.
func (c *Counters) AddAsyncPendingBufferedBytes(delta int64) {
	if c == nil {
		return
	}

	c.asyncPendingBuffered.adjust(delta)
}

// IncFramesReceived records an incoming protocol frame.
func (c *Counters) IncFramesReceived() {
	if c == nil {
		return
	}

	increment(&c.framesReceived)
}

// IncFramesSent records an outgoing protocol frame.

func (c *Counters) IncFramesSent() {
	if c == nil {
		return
	}

	increment(&c.framesSent)
}

// IncProtocolErrors records a malformed or invalid protocol frame.
func (c *Counters) IncProtocolErrors() {
	if c == nil {
		return
	}

	increment(&c.protocolErrors)
}

// AddBytesReceived adds received traffic bytes.
func (c *Counters) AddBytesReceived(n uint64) {
	if c == nil {
		return
	}

	addCounter(&c.bytesReceived, n)
}

// AddBytesSent adds transmitted traffic bytes.
func (c *Counters) AddBytesSent(n uint64) {
	if c == nil {
		return
	}

	addCounter(&c.bytesSent, n)
}

// IncUDPDatagramsReceived records an incoming UDP datagram.
func (c *Counters) IncUDPDatagramsReceived() {

	if c == nil {
		return
	}

	increment(&c.udpDatagramsReceived)
}

// IncUDPDatagramsSent records an outgoing UDP datagram.
func (c *Counters) IncUDPDatagramsSent() {
	if c == nil {
		return
	}

	increment(&c.udpDatagramsSent)
}

// IncUDPDatagramsDropped records a dropped UDP datagram.
func (c *Counters) IncUDPDatagramsDropped() {
	if c == nil {
		return
	}

	increment(&c.udpDatagramsDropped)
}

// IncUDPDatagramDroppedReason records a dropped UDP datagram under a
// specific reason and direction, and also counts it toward the
// aggregate dropped total.
func (c *Counters) IncUDPDatagramDroppedReason(reason UDPDropReason, direction UDPDropDirection) {
	if c == nil {
		return
	}
	if reason >= udpDropReasonCount || direction >= udpDropDirectionCount {
		return
	}

	increment(&c.udpDatagramsDropped)
	increment(&c.udpDatagramDrops[reason][direction])
}

// AddUDPPayloadBytesSent adds real UDP datagram bytes carried by
// sent frames, excluding the encoded address header. Together with
// the TCP payload total it completes the business-byte denominator
// that padding overhead is measured against.
func (c *Counters) AddUDPPayloadBytesSent(n uint64) {
	if c == nil {
		return
	}

	addCounter(&c.udpPayloadBytesSent, n)
}

// udpDropCounts returns the non-zero per-reason drop counts ordered
// by reason, then direction.
func (c *Counters) udpDropCounts() []DropCount {
	var out []DropCount
	for reason := UDPDropReason(0); reason < udpDropReasonCount; reason++ {
		for direction := UDPDropDirection(0); direction < udpDropDirectionCount; direction++ {
			if n := c.udpDatagramDrops[reason][direction].Load(); n > 0 {
				out = append(out, DropCount{
					Reason:    udpDropReasonNames[reason],
					Direction: udpDropDirectionNames[direction],
					Count:     n,
				})
			}
		}
	}
	return out
}

// IncPaddingFramesSent records an outgoing Waste frame.
func (c *Counters) IncPaddingFramesSent() {
	if c == nil {
		return
	}

	increment(&c.paddingFramesSent)
}

// AddPaddingBytesSent adds transmitted padding bytes.
func (c *Counters) AddPaddingBytesSent(n uint64) {
	if c == nil {

		return
	}

	addCounter(&c.paddingBytesSent, n)
}

// IncPaddingIdleFramesSent records an outgoing timer-driven chaff frame.
func (c *Counters) IncPaddingIdleFramesSent() {
	if c == nil {
		return
	}

	increment(&c.paddingIdleFramesSent)
}

// AddPaddingIdleBytesSent adds transmitted chaff payload bytes.
func (c *Counters) AddPaddingIdleBytesSent(n uint64) {
	if c == nil {
		return
	}

	addCounter(&c.paddingIdleBytesSent, n)
}

// IncPaddingActiveFramesSent records an outgoing Waste frame produced
// by data-triggered rounding.
func (c *Counters) IncPaddingActiveFramesSent() {
	if c == nil {
		return
	}

	increment(&c.paddingActiveFramesSent)
}

// AddPaddingActiveBytesSent adds transmitted rounding payload bytes.
func (c *Counters) AddPaddingActiveBytesSent(n uint64) {
	if c == nil {
		return
	}

	addCounter(&c.paddingActiveBytesSent, n)
}

// IncHeartbeatsSent records an outgoing heartbeat request.
func (c *Counters) IncHeartbeatsSent() {
	if c == nil {
		return
	}

	increment(&c.heartbeatsSent)
}

// IncHeartbeatsReceived records an incoming heartbeat response.
func (c *Counters) IncHeartbeatsReceived() {
	if c == nil {
		return
	}

	increment(&c.heartbeatsReceived)
}

// IncHeartbeatFailures records a heartbeat timeout or failure.
func (c *Counters) IncHeartbeatFailures() {
	if c == nil {
		return
	}

	increment(&c.heartbeatFailures)
}

// Snapshot returns the current metrics snapshot.
//
// A nil receiver returns a zero-valued snapshot.
func (c *Counters) Snapshot() Snapshot {

	if c == nil {
		return Snapshot{}
	}

	handlersValue, handlersPeak := c.asyncHandlers.get()
	dialsValue, dialsPeak := c.asyncDials.get()
	bufferedValue, bufferedPeak := c.asyncPendingBuffered.get()

	return Snapshot{
		AcceptedConnections: c.acceptedConnections.Load(),
		RejectedConnections: c.rejectedConnections.Load(),
		EgressDenied:        c.egressDenied.Load(),
		FallbackConnections: c.fallbackConnections.Load(),
		ActiveConnections:   c.activeConnections.Load(),

		AuthenticationSuccesses: c.authenticationSuccesses.Load(),
		AuthenticationFailures:  c.authenticationFailures.Load(),
		NonceReplays:            c.nonceReplays.Load(),

		SessionsOpened:  c.sessionsOpened.Load(),
		SessionsClosed:  c.sessionsClosed.Load(),
		SessionsExpired: c.sessionsExpired.Load(),
		ActiveSessions:  c.activeSessions.Load(),

		StreamsOpened: c.streamsOpened.Load(),
		StreamsClosed: c.streamsClosed.Load(),
		StreamsReset:  c.streamsReset.Load(),
		ActiveStreams: c.activeStreams.Load(),

		AsyncHandlersActive:       handlersValue,
		AsyncDialsActive:          dialsValue,
		AsyncPendingBufferedBytes: bufferedValue,

		AsyncHandlersPeak:             handlersPeak,
		AsyncDialsPeak:                dialsPeak,
		AsyncPendingBufferedBytesPeak: bufferedPeak,

		FramesReceived: c.framesReceived.Load(),
		FramesSent:     c.framesSent.Load(),
		ProtocolErrors: c.protocolErrors.Load(),

		BytesReceived: c.bytesReceived.Load(),
		BytesSent:     c.bytesSent.Load(),

		UDPDatagramsReceived: c.udpDatagramsReceived.Load(),
		UDPDatagramsSent:     c.udpDatagramsSent.Load(),
		UDPDatagramsDropped:  c.udpDatagramsDropped.Load(),
		UDPPayloadBytesSent:  c.udpPayloadBytesSent.Load(),
		UDPDropCounts:        c.udpDropCounts(),

		PaddingFramesSent:       c.paddingFramesSent.Load(),
		PaddingBytesSent:        c.paddingBytesSent.Load(),
		PaddingIdleFramesSent:   c.paddingIdleFramesSent.Load(),
		PaddingIdleBytesSent:    c.paddingIdleBytesSent.Load(),
		PaddingActiveFramesSent: c.paddingActiveFramesSent.Load(),
		PaddingActiveBytesSent:  c.paddingActiveBytesSent.Load(),

		HeartbeatsSent:     c.heartbeatsSent.Load(),
		HeartbeatsReceived: c.heartbeatsReceived.Load(),
		HeartbeatFailures:  c.heartbeatFailures.Load(),
	}
}

// SnapshotForSummary returns a snapshot for periodic summary
// emission. It behaves like Snapshot except for the three async
// interval peaks: each peak field carries the maximum its gauge
// reached since the previous SnapshotForSummary call, and the
// stored peak is re-seeded with the gauge's current value so
// the next interval starts from the level in effect at this
// boundary. For each group the gauge value reported here is
// read in the same critical section as its take, so the two
// are consistent at the boundary.
//
// Re-seeding with the current value (rather than zero) is
// deliberate: the peak means "the highest level in effect during
// the interval", and a gauge that stays elevated across a
// boundary — exactly the stuck-handler residue these gauges
// exist to expose — must keep reporting that elevation in every
// interval it spans. Resetting to zero would hide a sustained
// level in any interval where the gauge never rises further.
//
// The take is linearizable against adjustments (see gaugeGroup):
// an adjustment is ordered entirely before or entirely after
// the take, so the interval a spike is attributed to is exactly
// the one in which its adjustment linearized, and the re-seed
// can never overwrite a peak recorded by an adjustment that
// linearized before the take. (An earlier implementation read
// the gauge and swapped the peak as two separate atomic steps;
// an adjustment landing between them had its recorded peak
// overwritten by the stale re-seed, so a level sustained for a
// whole following interval could report a peak of zero. The
// per-group mutex is the correction; see
// async_peak_boundary_test.go.)
//
// A nil receiver returns a zero-valued snapshot.
func (c *Counters) SnapshotForSummary() Snapshot {
	if c == nil {
		return Snapshot{}
	}

	snap := c.Snapshot()

	snap.AsyncHandlersActive, snap.AsyncHandlersPeak =
		c.asyncHandlers.take()
	snap.AsyncDialsActive, snap.AsyncDialsPeak =
		c.asyncDials.take()
	snap.AsyncPendingBufferedBytes, snap.AsyncPendingBufferedBytesPeak =
		c.asyncPendingBuffered.take()

	return snap
}
