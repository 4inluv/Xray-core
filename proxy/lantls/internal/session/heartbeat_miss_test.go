package session

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/proxy/lantls/internal/metrics"
	"github.com/xtls/xray-core/proxy/lantls/internal/protocol"
)

// TestHeartbeatMissLimitDefaultsAndValidation pins the default
// miss limit and the accepted range for SetMissLimit.
func TestHeartbeatMissLimitDefaultsAndValidation(t *testing.T) {
	h := NewDefaultHeartbeatController()

	if got := h.MissLimit(); got != DefaultHeartbeatMissLimit {
		t.Fatalf(
			"default miss limit = %d, want %d",
			got, DefaultHeartbeatMissLimit,
		)
	}

	if err := h.SetMissLimit(0); err == nil {
		t.Fatal("SetMissLimit(0) succeeded, want error")
	}

	if err := h.SetMissLimit(maxHeartbeatMissLimit + 1); err == nil {
		t.Fatal("SetMissLimit above maximum succeeded, want error")
	}

	if err := h.SetMissLimit(5); err != nil {
		t.Fatalf("SetMissLimit(5): %v", err)
	}

	if got := h.MissLimit(); got != 5 {
		t.Fatalf("miss limit after set = %d, want 5", got)
	}
}

// TestHeartbeatRunFailsAfterConsecutiveMissLimit verifies that
// Run gives up exactly when the consecutive timeout count
// reaches the miss limit: every timeout is counted, and no
// earlier timeout terminates the run.
func TestHeartbeatRunFailsAfterConsecutiveMissLimit(t *testing.T) {
	h, err := NewHeartbeatController(
		time.Millisecond, time.Millisecond, 10*time.Millisecond,
	)
	if err != nil {
		t.Fatal(err)
	}

	if err := h.SetMissLimit(3); err != nil {
		t.Fatal(err)
	}

	counters := &metrics.Counters{}
	h.SetCounters(counters)

	var sends atomic.Int32

	send := func(*protocol.Frame) error {
		sends.Add(1)

		return nil
	}

	done := make(chan error, 1)

	go func() {
		done <- h.Run(context.Background(), send)
	}()

	select {
	case err := <-done:
		if !errors.Is(err, ErrHeartbeatTimeout) {
			t.Fatalf("Run error = %v, want heartbeat timeout", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not give up after the miss limit")
	}

	if got := sends.Load(); got != 3 {
		t.Fatalf("heartbeats sent = %d, want 3 (the miss limit)", got)
	}

	if got := counters.Snapshot().HeartbeatFailures; got != 3 {
		t.Fatalf("heartbeat failures = %d, want 3", got)
	}
}

// TestHeartbeatRunToleratesMissesBelowLimit verifies that
// isolated timeouts below the miss limit do not terminate Run:
// after two misses a successful heartbeat resets the count and
// the run continues until its context is canceled.
func TestHeartbeatRunToleratesMissesBelowLimit(t *testing.T) {
	h, err := NewHeartbeatController(
		time.Millisecond, time.Millisecond, 10*time.Millisecond,
	)
	if err != nil {
		t.Fatal(err)
	}

	counters := &metrics.Counters{}
	h.SetCounters(counters)

	var sends atomic.Int32

	send := func(frame *protocol.Frame) error {
		if sends.Add(1) < 3 {
			// The first two heartbeats go unanswered.
			return nil
		}

		response, err := protocol.NewHeartResponse(frame)
		if err != nil {
			return err
		}

		return h.HandleFrame(
			response,
			func(*protocol.Frame) error { return nil },
		)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan error, 1)

	go func() {
		done <- h.Run(ctx, send)
	}()

	deadline := time.Now().Add(10 * time.Second)

	for sends.Load() < 5 {
		if time.Now().After(deadline) {
			t.Fatal("Run stopped before recovering from two misses")
		}

		time.Sleep(time.Millisecond)
	}

	cancel()

	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run error = %v, want context canceled", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not return after context cancel")
	}

	if got := counters.Snapshot().HeartbeatFailures; got != 2 {
		t.Fatalf("heartbeat failures = %d, want 2", got)
	}
}

// TestHeartbeatLateResponseAfterTimeout verifies that a
// response arriving after its heartbeat timed out is accepted
// as a (late) answer instead of failing with a mismatch, while
// a response for a heartbeat that was never sent is still a
// mismatch.
func TestHeartbeatLateResponseAfterTimeout(t *testing.T) {
	h, err := NewHeartbeatController(
		time.Millisecond, time.Millisecond, 10*time.Millisecond,
	)
	if err != nil {
		t.Fatal(err)
	}

	counters := &metrics.Counters{}
	h.SetCounters(counters)

	var request *protocol.Frame

	send := func(frame *protocol.Frame) error {
		request = frame

		return nil
	}

	err = h.SendHeartbeat(context.Background(), send)
	if !errors.Is(err, ErrHeartbeatTimeout) {
		t.Fatalf("SendHeartbeat error = %v, want timeout", err)
	}

	response, err := protocol.NewHeartResponse(request)
	if err != nil {
		t.Fatal(err)
	}

	if err := h.HandleFrame(response, send); err != nil {
		t.Fatalf("late response rejected: %v", err)
	}

	snapshot := counters.Snapshot()

	if snapshot.HeartbeatFailures != 1 {
		t.Fatalf("heartbeat failures = %d, want 1", snapshot.HeartbeatFailures)
	}

	if snapshot.HeartbeatsReceived != 1 {
		t.Fatalf(
			"heartbeats received = %d, want 1 (the late answer)",
			snapshot.HeartbeatsReceived,
		)
	}

	unknown, err := protocol.NewHeartRequest()
	if err != nil {
		t.Fatal(err)
	}

	unknownResponse, err := protocol.NewHeartResponse(unknown)
	if err != nil {
		t.Fatal(err)
	}

	if err := h.HandleFrame(unknownResponse, send); !errors.Is(
		err, ErrHeartbeatMismatch,
	) {
		t.Fatalf(
			"unknown response error = %v, want mismatch",
			err,
		)
	}
}
