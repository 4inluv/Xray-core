package metrics

import (
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
)

// newGauge creates an atomic gauge initialized to initial.
func newGauge(initial int64) *atomic.Int64 {
	gauge := &atomic.Int64{}
	gauge.Store(initial)
	return gauge
}

func TestCountersSnapshot(t *testing.T) {
	var c Counters

	// Connections.
	c.IncAcceptedConnections()
	c.IncAcceptedConnections()
	c.IncRejectedConnections()
	c.IncFallbackConnections()
	c.AddActiveConnections(3)
	c.AddActiveConnections(-1)

	// Authentication.
	c.IncAuthenticationSuccesses()
	c.IncAuthenticationSuccesses()
	c.IncAuthenticationFailures()
	c.IncNonceReplays()

	// Sessions.
	c.IncSessionsOpened()
	c.IncSessionsClosed()
	c.IncSessionsExpired()
	c.AddActiveSessions(2)

	// Streams.
	c.IncStreamsOpened()
	c.IncStreamsOpened()
	c.IncStreamsClosed()
	c.IncStreamsReset()
	c.AddActiveStreams(4)
	c.AddActiveStreams(-2)

	// Frames.
	c.IncFramesReceived()
	c.IncFramesSent()
	c.IncProtocolErrors()

	// Traffic.
	c.AddBytesReceived(1024)
	c.AddBytesSent(2048)

	// UDP.
	c.IncUDPDatagramsReceived()
	c.IncUDPDatagramsSent()
	c.IncUDPDatagramsDropped()

	// Padding.
	c.IncPaddingFramesSent()

	c.AddPaddingBytesSent(512)

	// Heartbeat.
	c.IncHeartbeatsSent()
	c.IncHeartbeatsReceived()
	c.IncHeartbeatFailures()

	got := c.Snapshot()

	want := Snapshot{
		AcceptedConnections: 2,
		RejectedConnections: 1,
		FallbackConnections: 1,
		ActiveConnections:   2,

		AuthenticationSuccesses: 2,
		AuthenticationFailures:  1,
		NonceReplays:            1,

		SessionsOpened:  1,
		SessionsClosed:  1,
		SessionsExpired: 1,
		ActiveSessions:  2,

		StreamsOpened: 2,
		StreamsClosed: 1,
		StreamsReset:  1,
		ActiveStreams: 2,

		FramesReceived: 1,
		FramesSent:     1,
		ProtocolErrors: 1,

		BytesReceived: 1024,
		BytesSent:     2048,

		UDPDatagramsReceived: 1,

		UDPDatagramsSent:    1,
		UDPDatagramsDropped: 1,

		PaddingFramesSent: 1,
		PaddingBytesSent:  512,

		HeartbeatsSent:     1,
		HeartbeatsReceived: 1,
		HeartbeatFailures:  1,
	}

	if !reflect.DeepEqual(got, want) {
		t.Fatalf("unexpected snapshot:\ngot:   %+v\nwant: %+v", got, want)
	}
}

func TestCountersNilReceiver(t *testing.T) {
	var c *Counters

	// Every public update method must tolerate a nil receiver.
	c.IncAcceptedConnections()
	c.IncRejectedConnections()
	c.IncFallbackConnections()
	c.AddActiveConnections(1)

	c.IncAuthenticationSuccesses()
	c.IncAuthenticationFailures()
	c.IncNonceReplays()

	c.IncSessionsOpened()
	c.IncSessionsClosed()
	c.IncSessionsExpired()
	c.AddActiveSessions(1)

	c.IncStreamsOpened()
	c.IncStreamsClosed()
	c.IncStreamsReset()

	c.AddActiveStreams(1)

	c.IncFramesReceived()
	c.IncFramesSent()
	c.IncProtocolErrors()

	c.AddBytesReceived(100)
	c.AddBytesSent(100)

	c.IncUDPDatagramsReceived()
	c.IncUDPDatagramsSent()
	c.IncUDPDatagramsDropped()
	c.IncUDPDatagramDroppedReason(UDPDropQueueFull, UDPDropRequest)
	c.AddUDPPayloadBytesSent(100)

	c.IncPaddingFramesSent()
	c.AddPaddingBytesSent(100)
	c.IncPaddingIdleFramesSent()
	c.AddPaddingIdleBytesSent(100)
	c.IncPaddingActiveFramesSent()
	c.AddPaddingActiveBytesSent(100)

	c.IncHeartbeatsSent()
	c.IncHeartbeatsReceived()
	c.IncHeartbeatFailures()

	if got := c.Snapshot(); !reflect.DeepEqual(got, Snapshot{}) {
		t.Fatalf("nil receiver returned non-zero snapshot: %+v", got)
	}
}

func TestAdjustGauge(t *testing.T) {
	tests := []struct {
		name     string
		initial  int64
		delta    int64
		expected int64
	}{
		{
			name:     "increment from zero",
			initial:  0,
			delta:    1,
			expected: 1,
		},
		{
			name:     "increment",
			initial:  10,
			delta:    5,
			expected: 15,
		},
		{
			name:     "decrement",
			initial:  10,
			delta:    -5,
			expected: 5,
		},
		{
			name:     "decrement to zero",
			initial:  5,
			delta:    -5,
			expected: 0,
		},
		{
			name:     "underflow protection",
			initial:  2,
			delta:    -10,
			expected: 0,
		},
		{
			name:     "negative maximum delta",
			initial:  100,
			delta:    -maxInt64 - 1,
			expected: 0,
		},
		{
			name:     "overflow protection",
			initial:  maxInt64 - 1,
			delta:    10,
			expected: maxInt64,
		},

		{
			name:     "already at maximum",
			initial:  maxInt64,
			delta:    1,
			expected: maxInt64,
		},
		{
			name:     "zero delta",
			initial:  10,
			delta:    0,
			expected: 10,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var gauge = newGauge(tt.initial)

			adjustGauge(gauge, tt.delta)

			if got := gauge.Load(); got != tt.expected {
				t.Fatalf(
					"unexpected gauge value: got %d, want %d",
					got,
					tt.expected,
				)
			}
		})
	}
}

func TestConcurrentCounters(t *testing.T) {
	const (
		workers    = 32
		iterations = 1000
		bytesEach  = uint64(64)
	)

	var c Counters
	var wg sync.WaitGroup

	wg.Add(workers)

	for i := 0; i < workers; i++ {
		go func() {
			defer wg.Done()

			for j := 0; j < iterations; j++ {
				c.IncAcceptedConnections()
				c.AddBytesReceived(bytesEach)

				c.AddActiveConnections(1)
				c.AddActiveConnections(-1)

				c.IncStreamsOpened()
				c.IncStreamsClosed()

				c.AddActiveStreams(1)
				c.AddActiveStreams(-1)
			}
		}()
	}

	wg.Wait()

	got := c.Snapshot()

	expectedOperations := uint64(workers * iterations)

	if got.AcceptedConnections != expectedOperations {
		t.Errorf(
			"accepted connections: got %d, want %d",
			got.AcceptedConnections,
			expectedOperations,
		)
	}

	expectedBytes := expectedOperations * bytesEach

	if got.BytesReceived != expectedBytes {
		t.Errorf(
			"bytes received: got %d, want %d",
			got.BytesReceived,
			expectedBytes,
		)
	}

	if got.StreamsOpened != expectedOperations {
		t.Errorf(
			"streams opened: got %d, want %d",
			got.StreamsOpened,
			expectedOperations,
		)
	}

	if got.StreamsClosed != expectedOperations {
		t.Errorf(
			"streams closed: got %d, want %d",
			got.StreamsClosed,
			expectedOperations,
		)
	}

	if got.ActiveConnections != 0 {
		t.Errorf(
			"active connections: got %d, want 0",
			got.ActiveConnections,
		)
	}

	if got.ActiveStreams != 0 {

		t.Errorf(
			"active streams: got %d, want 0",
			got.ActiveStreams,
		)
	}
}

func TestGaugeConcurrentUpdates(t *testing.T) {
	const (
		workers    = 64
		iterations = 2000
	)

	var c Counters
	var wg sync.WaitGroup

	wg.Add(workers)

	for i := 0; i < workers; i++ {
		go func() {
			defer wg.Done()

			for j := 0; j < iterations; j++ {
				c.AddActiveSessions(1)
			}
		}()
	}

	wg.Wait()

	expected := int64(workers * iterations)

	if got := c.Snapshot().ActiveSessions; got != expected {
		t.Fatalf(
			"active sessions: got %d, want %d",
			got,
			expected,
		)
	}

	wg.Add(workers)

	for i := 0; i < workers; i++ {
		go func() {
			defer wg.Done()

			for j := 0; j < iterations; j++ {
				c.AddActiveSessions(-1)
			}
		}()
	}

	wg.Wait()

	if got := c.Snapshot().ActiveSessions; got != 0 {
		t.Fatalf(
			"active sessions after cleanup: got %d, want 0",
			got,
		)
	}
}

func TestGaugeNeverBecomesNegative(t *testing.T) {
	var c Counters

	c.AddActiveConnections(-1)
	c.AddActiveSessions(-100)
	c.AddActiveStreams(-1000)

	got := c.Snapshot()

	if got.ActiveConnections != 0 {
		t.Errorf("active connections became negative: %d",
			got.ActiveConnections)

	}

	if got.ActiveSessions != 0 {
		t.Errorf("active sessions became negative: %d", got.ActiveSessions)
	}

	if got.ActiveStreams != 0 {
		t.Errorf("active streams became negative: %d", got.ActiveStreams)
	}
}

func TestAddZeroBytes(t *testing.T) {
	var c Counters

	c.AddBytesReceived(0)
	c.AddBytesSent(0)
	c.AddPaddingBytesSent(0)

	got := c.Snapshot()

	if got.BytesReceived != 0 {
		t.Errorf("bytes received: got %d, want 0", got.BytesReceived)
	}

	if got.BytesSent != 0 {
		t.Errorf("bytes sent: got %d, want 0", got.BytesSent)
	}

	if got.PaddingBytesSent != 0 {
		t.Errorf("padding bytes sent: got %d, want 0", got.PaddingBytesSent)
	}
}

func TestCountersUDPDropReasonsAndPaddingSplit(t *testing.T) {
	var c Counters

	c.IncUDPDatagramDroppedReason(UDPDropQueueFull, UDPDropRequest)
	c.IncUDPDatagramDroppedReason(UDPDropQueueFull, UDPDropRequest)
	c.IncUDPDatagramDroppedReason(UDPDropReplySendFailed, UDPDropReply)
	c.IncUDPDatagramDroppedReason(udpDropReasonCount, UDPDropRequest) // out of range: ignored

	c.IncPaddingFramesSent()
	c.AddPaddingBytesSent(64)
	c.IncPaddingIdleFramesSent()
	c.AddPaddingIdleBytesSent(64)
	c.IncPaddingActiveFramesSent()
	c.AddPaddingActiveBytesSent(128)
	c.AddUDPPayloadBytesSent(1000)

	snap := c.Snapshot()
	if snap.UDPDatagramsDropped != 3 {
		t.Fatalf("aggregate dropped = %d, want 3", snap.UDPDatagramsDropped)
	}
	want := []DropCount{
		{Reason: "queue_full", Direction: "request", Count: 2},
		{Reason: "reply_send_failed", Direction: "reply", Count: 1},
	}
	if !reflect.DeepEqual(snap.UDPDropCounts, want) {
		t.Fatalf("drop counts = %+v, want %+v", snap.UDPDropCounts, want)
	}
	if snap.PaddingIdleFramesSent != 1 || snap.PaddingIdleBytesSent != 64 ||
		snap.PaddingActiveFramesSent != 1 || snap.PaddingActiveBytesSent != 128 {
		t.Fatalf("padding split = %+v", snap)
	}
	if snap.UDPPayloadBytesSent != 1000 {
		t.Fatalf("udp payload bytes = %d, want 1000", snap.UDPPayloadBytesSent)
	}
}
