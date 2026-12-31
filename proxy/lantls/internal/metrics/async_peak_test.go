package metrics

import (
	"encoding/json"
	"strings"
	"sync"
	"testing"
)

// TestAsyncPeaksRetainSpikeAfterGaugeFalls drives each async
// gauge up and back to zero inside one summary interval and
// checks that the peak fields still carry the spike: the whole
// point of the interval peaks is that a point-in-time read (the
// gauges here) misses exactly this shape.
func TestAsyncPeaksRetainSpikeAfterGaugeFalls(t *testing.T) {
	var c Counters

	c.AddAsyncHandlers(3)
	c.AddAsyncDials(2)
	c.AddAsyncPendingBufferedBytes(131072)

	c.AddAsyncHandlers(-3)
	c.AddAsyncDials(-2)
	c.AddAsyncPendingBufferedBytes(-131072)

	snap := c.Snapshot()

	if snap.AsyncHandlersActive != 0 ||
		snap.AsyncDialsActive != 0 ||
		snap.AsyncPendingBufferedBytes != 0 {
		t.Fatalf("gauges = %d/%d/%d, want 0/0/0",
			snap.AsyncHandlersActive,
			snap.AsyncDialsActive,
			snap.AsyncPendingBufferedBytes)
	}

	if snap.AsyncHandlersPeak != 3 ||
		snap.AsyncDialsPeak != 2 ||
		snap.AsyncPendingBufferedBytesPeak != 131072 {
		t.Fatalf("peaks = %d/%d/%d, want 3/2/131072",
			snap.AsyncHandlersPeak,
			snap.AsyncDialsPeak,
			snap.AsyncPendingBufferedBytesPeak)
	}

	// A plain Snapshot is non-destructive: a second read must
	// report the same peaks.
	again := c.Snapshot()

	if again.AsyncHandlersPeak != 3 ||
		again.AsyncDialsPeak != 2 ||
		again.AsyncPendingBufferedBytesPeak != 131072 {
		t.Fatalf("second Snapshot peaks = %d/%d/%d, want 3/2/131072",
			again.AsyncHandlersPeak,
			again.AsyncDialsPeak,
			again.AsyncPendingBufferedBytesPeak)
	}
}

// TestAsyncPeaksTakenAndReseededBySummarySnapshot checks the
// summary take: the first SnapshotForSummary reports the spike,
// and the stored peaks are re-seeded with the gauges' current
// values (zero here), so the next summary reports zero peaks.
func TestAsyncPeaksTakenAndReseededBySummarySnapshot(t *testing.T) {
	var c Counters

	c.AddAsyncHandlers(4)
	c.AddAsyncPendingBufferedBytes(65536)
	c.AddAsyncHandlers(-4)
	c.AddAsyncPendingBufferedBytes(-65536)

	first := c.SnapshotForSummary()

	if first.AsyncHandlersPeak != 4 ||
		first.AsyncPendingBufferedBytesPeak != 65536 {
		t.Fatalf("first summary peaks = %d/%d, want 4/65536",
			first.AsyncHandlersPeak,
			first.AsyncPendingBufferedBytesPeak)
	}

	second := c.SnapshotForSummary()

	if second.AsyncHandlersPeak != 0 ||
		second.AsyncDialsPeak != 0 ||
		second.AsyncPendingBufferedBytesPeak != 0 {
		t.Fatalf("second summary peaks = %d/%d/%d, want 0/0/0",
			second.AsyncHandlersPeak,
			second.AsyncDialsPeak,
			second.AsyncPendingBufferedBytesPeak)
	}
}

// TestAsyncPeaksReseedKeepsSustainedLevel checks the re-seed
// choice: a gauge still elevated at the summary boundary is
// seeded into the next interval at that level, so a sustained
// (e.g. stuck) elevation reports its level in every interval it
// spans instead of disappearing once it stops rising.
func TestAsyncPeaksReseedKeepsSustainedLevel(t *testing.T) {
	var c Counters

	c.AddAsyncHandlers(2)

	if got := c.SnapshotForSummary().AsyncHandlersPeak; got != 2 {
		t.Fatalf("first summary peak = %d, want 2", got)
	}

	// No further adjustment: the level is sustained, not new.
	if got := c.SnapshotForSummary().AsyncHandlersPeak; got != 2 {
		t.Fatalf("sustained summary peak = %d, want 2", got)
	}

	c.AddAsyncHandlers(-2)

	// The interval began at level 2, so its peak is still 2;
	// the interval after that starts from zero.
	if got := c.SnapshotForSummary().AsyncHandlersPeak; got != 2 {
		t.Fatalf("falling summary peak = %d, want 2", got)
	}

	if got := c.SnapshotForSummary().AsyncHandlersPeak; got != 0 {
		t.Fatalf("drained summary peak = %d, want 0", got)
	}
}

// TestAsyncPeaksConcurrentAdjustAndTake hammers the gauges and
// the summary take concurrently; under -race it pins the atomic
// discipline of the adjust/record/take trio.
func TestAsyncPeaksConcurrentAdjustAndTake(t *testing.T) {
	var c Counters

	const workers = 8
	const burst = 5
	const rounds = 200

	stop := make(chan struct{})

	var takerWG sync.WaitGroup

	takerWG.Add(1)

	go func() {
		defer takerWG.Done()

		for {
			select {
			case <-stop:
				return
			default:
				_ = c.SnapshotForSummary()
			}
		}
	}()

	var wg sync.WaitGroup

	for w := 0; w < workers; w++ {
		wg.Add(1)

		go func() {
			defer wg.Done()

			for r := 0; r < rounds; r++ {
				c.AddAsyncHandlers(burst)
				c.AddAsyncDials(1)
				c.AddAsyncPendingBufferedBytes(4096)
				c.AddAsyncPendingBufferedBytes(-4096)
				c.AddAsyncDials(-1)
				c.AddAsyncHandlers(-burst)
			}
		}()
	}

	wg.Wait()
	close(stop)
	takerWG.Wait()

	snap := c.Snapshot()

	if snap.AsyncHandlersActive != 0 ||
		snap.AsyncDialsActive != 0 ||
		snap.AsyncPendingBufferedBytes != 0 {
		t.Fatalf("gauges after drain = %d/%d/%d, want 0/0/0",
			snap.AsyncHandlersActive,
			snap.AsyncDialsActive,
			snap.AsyncPendingBufferedBytes)
	}

	// The first take after the drain consumes whatever spike
	// the racing taker had not yet taken (its value is not
	// constrained); it re-seeds from the drained gauge, so the
	// take right after it must report zero — no stale peak may
	// survive a take once everything has drained.
	_ = c.SnapshotForSummary()

	if got := c.SnapshotForSummary().AsyncHandlersPeak; got != 0 {
		t.Fatalf("handlers peak after drain take = %d, want 0", got)
	}
}

// TestAsyncPeakFieldsAlwaysEmitted pins the summary line shape:
// the peak fields are present even when zero (no omitempty), so
// log parsers can rely on them.
func TestAsyncPeakFieldsAlwaysEmitted(t *testing.T) {
	var c Counters

	data, err := json.Marshal(c.SnapshotForSummary())
	if err != nil {
		t.Fatalf("marshal snapshot: %v", err)
	}

	for _, field := range []string{
		`"async_handlers_peak":0`,
		`"async_dials_peak":0`,
		`"async_pending_buffered_bytes_peak":0`,
	} {
		if !strings.Contains(string(data), field) {
			t.Fatalf("summary JSON missing %s: %s", field, data)
		}
	}

	c.AddAsyncDials(7)
	c.AddAsyncDials(-7)

	data, err = json.Marshal(c.SnapshotForSummary())
	if err != nil {
		t.Fatalf("marshal snapshot: %v", err)
	}

	if !strings.Contains(string(data), `"async_dials_peak":7`) {
		t.Fatalf("summary JSON missing dials peak 7: %s", data)
	}
}
