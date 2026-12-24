package metrics

import (
	"context"
	"testing"
	"time"
)

func TestLogSummariesEmitsSnapshots(t *testing.T) {
	var c Counters

	c.IncAcceptedConnections()
	c.IncSessionsOpened()
	c.AddActiveSessions(1)

	ctx, cancel := context.WithCancel(context.Background())

	emissions := make(chan Snapshot, 16)

	done := make(chan struct{})

	go func() {
		defer close(done)

		LogSummaries(ctx, &c, 5*time.Millisecond, func(s Snapshot) {
			emissions <- s
		})
	}()

	select {
	case snap := <-emissions:
		if snap.AcceptedConnections != 1 {
			t.Fatalf(
				"accepted_connections = %d, want 1",
				snap.AcceptedConnections,
			)
		}

		if snap.SessionsOpened != 1 || snap.ActiveSessions != 1 {
			t.Fatalf(
				"sessions opened/active = %d/%d, want 1/1",
				snap.SessionsOpened,
				snap.ActiveSessions,
			)
		}

	case <-time.After(2 * time.Second):
		t.Fatal("no summary emitted within deadline")
	}

	cancel()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("summary logger did not stop after cancel")
	}
}

func TestLogSummariesDisabled(t *testing.T) {
	ctx := context.Background()

	called := false

	emit := func(Snapshot) { called = true }

	// Non-positive interval disables the logger.
	LogSummaries(ctx, &Counters{}, 0, emit)

	// Nil counters disables the logger.
	LogSummaries(ctx, nil, time.Millisecond, emit)

	// Nil emit function must not panic.
	LogSummaries(ctx, &Counters{}, time.Millisecond, nil)

	if called {
		t.Fatal("emit called while logger disabled")
	}
}
