package metrics

import (
	"sync/atomic"
	"testing"
	"time"
)

// Deterministic boundary regression tests for the async gauge
// interval peaks.
//
// The original peak implementation (bb16fc7) took a peak by
// reading the gauge and swapping the stored peak as two
// separate atomic steps. An adjustment landing between the two
// steps recorded its peak and then had it overwritten by the
// take's stale re-seed: a level that stayed in effect for the
// whole following interval could report a peak of zero, and a
// spike that had already drained could be re-reported from the
// stale seed. The gate reproduced that loss deterministically.
//
// These tests construct exactly that interleaving instead of
// hoping a stress run hits it: asyncGaugeTakeHook pauses the
// summary take inside the target group's critical section
// (after the previous implementation would have read the gauge,
// before its swap), and the racing adjustment is launched
// against the paused take. On the corrected implementation the
// adjustment is serialized behind the group mutex and cannot
// land until the take completes; the assertions below pin the
// resulting attribution. On the previous implementation the
// same test file fails to build (the hook and the gaugeGroup
// synchronization domain do not exist); with the hook shimmed
// into the old take between its load and its swap, the rise
// and rise-and-fall cells fail at runtime — see the logbook
// rework entry for the recorded discrimination runs.

type asyncGaugeSpec struct {
	name string
	unit int64
	// invocation is the 1-based order in which
	// SnapshotForSummary takes this group (handlers, dials,
	// buffered); the hook counts takes to find its target.
	invocation int64
	add        func(c *Counters, delta int64)
	gauge      func(s Snapshot) int64
	peak       func(s Snapshot) int64
}

var asyncGaugeSpecs = []asyncGaugeSpec{
	{
		name:       "handlers",
		unit:       1,
		invocation: 1,
		add:        func(c *Counters, delta int64) { c.AddAsyncHandlers(delta) },
		gauge:      func(s Snapshot) int64 { return s.AsyncHandlersActive },
		peak:       func(s Snapshot) int64 { return s.AsyncHandlersPeak },
	},
	{
		name:       "dials",
		unit:       1,
		invocation: 2,
		add:        func(c *Counters, delta int64) { c.AddAsyncDials(delta) },
		gauge:      func(s Snapshot) int64 { return s.AsyncDialsActive },
		peak:       func(s Snapshot) int64 { return s.AsyncDialsPeak },
	},
	{
		name:       "buffered",
		unit:       4096,
		invocation: 3,
		add:        func(c *Counters, delta int64) { c.AddAsyncPendingBufferedBytes(delta) },
		gauge:      func(s Snapshot) int64 { return s.AsyncPendingBufferedBytes },
		peak:       func(s Snapshot) int64 { return s.AsyncPendingBufferedBytesPeak },
	},
}

// driveTakeRace runs one SnapshotForSummary on its own
// goroutine, pauses it inside the target group's take via
// asyncGaugeTakeHook, launches race as the racing adjustment
// against the paused take, and returns the take's snapshot once
// both sides have completed.
func driveTakeRace(
	t *testing.T,
	c *Counters,
	targetInvocation int64,
	race func(),
) Snapshot {
	t.Helper()

	entered := make(chan struct{})
	release := make(chan struct{})

	var hookCalls atomic.Int64

	asyncGaugeTakeHook = func() {
		if hookCalls.Add(1) == targetInvocation {
			close(entered)
			<-release
		}
	}

	defer func() { asyncGaugeTakeHook = nil }()

	taken := make(chan Snapshot, 1)

	go func() { taken <- c.SnapshotForSummary() }()

	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatal("summary take never reached the target group")
	}

	attempting := make(chan struct{})
	done := make(chan struct{})

	go func() {
		close(attempting)
		race()
		close(done)
	}()

	<-attempting

	// On the corrected implementation the racing adjustment is
	// serialized behind the group mutex, so it cannot complete
	// while the take is paused, and this wait runs to its bound.
	// On the previous implementation it completes immediately.
	// Either way the take is released once the outcome is known;
	// the bound only separates the two cases, it does not decide
	// correctness — the assertions on the returned and following
	// peaks do.
	select {
	case <-done:
	case <-time.After(500 * time.Millisecond):
	}

	close(release)

	var snap Snapshot

	select {
	case snap = <-taken:
	case <-time.After(10 * time.Second):
		t.Fatal("summary take never completed")
	}

	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("racing adjustment never completed")
	}

	return snap
}

// TestAsyncPeakBoundaryRiseRacingTake is the gate's reproduced
// loss, made deterministic: a rise lands exactly on the summary
// boundary. The take must attribute the rise to the interval it
// linearized in, and the level — which then stays in effect —
// must be reported by every following take. The previous
// implementation reported the rise in the racing take and then
// zero for the whole interval the level was sustained.
func TestAsyncPeakBoundaryRiseRacingTake(t *testing.T) {
	for _, spec := range asyncGaugeSpecs {
		t.Run(spec.name, func(t *testing.T) {
			var c Counters

			u := spec.unit

			first := driveTakeRace(t, &c, spec.invocation, func() {
				spec.add(&c, 2*u)
			})

			if got := spec.peak(first); got != 0 {
				t.Errorf("racing take peak = %d, want 0 "+
					"(the rise is serialized after the take)", got)
			}

			if got := spec.gauge(first); got != 0 {
				t.Errorf("racing take gauge = %d, want 0", got)
			}

			second := c.SnapshotForSummary()

			if got := spec.peak(second); got != 2*u {
				t.Errorf("following take peak = %d, want %d "+
					"(sustained level must not be lost)", got, 2*u)
			}

			third := c.SnapshotForSummary()

			if got := spec.peak(third); got != 2*u {
				t.Errorf("sustained take peak = %d, want %d", got, 2*u)
			}

			if got := spec.gauge(c.Snapshot()); got != 2*u {
				t.Errorf("final gauge = %d, want %d", got, 2*u)
			}
		})
	}
}

// TestAsyncPeakBoundaryRiseAndFallRacingTake is the mirror
// interleaving: a spike rises and fully drains against the
// paused take. The take must report the level in effect at its
// own boundary, the spike must be attributed to the interval it
// linearized in (the following one), and no stale seed may
// re-report a level afterwards. The previous implementation
// reported the spike in the racing take and then re-reported
// the stale boundary level in the following interval, in which
// nothing was ever in effect.
func TestAsyncPeakBoundaryRiseAndFallRacingTake(t *testing.T) {
	for _, spec := range asyncGaugeSpecs {
		t.Run(spec.name, func(t *testing.T) {
			var c Counters

			u := spec.unit

			spec.add(&c, 1*u)

			first := driveTakeRace(t, &c, spec.invocation, func() {
				spec.add(&c, 4*u)
				spec.add(&c, -5*u)
			})

			if got := spec.peak(first); got != 1*u {
				t.Errorf("racing take peak = %d, want %d "+
					"(the level in effect at the boundary)", got, 1*u)
			}

			second := c.SnapshotForSummary()

			if got := spec.peak(second); got != 5*u {
				t.Errorf("following take peak = %d, want %d "+
					"(the spike linearized in this interval)", got, 5*u)
			}

			third := c.SnapshotForSummary()

			if got := spec.peak(third); got != 0 {
				t.Errorf("drained take peak = %d, want 0 "+
					"(no stale re-report)", got)
			}

			if got := spec.gauge(c.Snapshot()); got != 0 {
				t.Errorf("final gauge = %d, want 0", got)
			}
		})
	}
}

// TestAsyncPeakBoundarySustainedAcrossBoundary pins the
// re-seed semantics without any race: a level held constant
// across summary boundaries reports its level in every interval
// it spans.
func TestAsyncPeakBoundarySustainedAcrossBoundary(t *testing.T) {
	for _, spec := range asyncGaugeSpecs {
		t.Run(spec.name, func(t *testing.T) {
			var c Counters

			u := spec.unit

			spec.add(&c, 2*u)

			for i := 0; i < 3; i++ {
				if got := spec.peak(c.SnapshotForSummary()); got != 2*u {
					t.Fatalf("take %d peak = %d, want %d (sustained level)",
						i, got, 2*u)
				}
			}
		})
	}
}

// TestAsyncPeakBoundaryDrainAfterBoundary pins the drain side
// of the re-seed semantics: an interval that began at an
// elevated level still reports that level after the gauge
// drains mid-interval, and the interval after that reports
// zero.
func TestAsyncPeakBoundaryDrainAfterBoundary(t *testing.T) {
	for _, spec := range asyncGaugeSpecs {
		t.Run(spec.name, func(t *testing.T) {
			var c Counters

			u := spec.unit

			spec.add(&c, 2*u)

			if got := spec.peak(c.SnapshotForSummary()); got != 2*u {
				t.Fatalf("first take peak = %d, want %d", got, 2*u)
			}

			spec.add(&c, -2*u)

			if got := spec.peak(c.SnapshotForSummary()); got != 2*u {
				t.Fatalf("draining take peak = %d, want %d "+
					"(the interval began at that level)", got, 2*u)
			}

			if got := spec.peak(c.SnapshotForSummary()); got != 0 {
				t.Fatalf("drained take peak = %d, want 0", got)
			}
		})
	}
}
