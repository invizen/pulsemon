package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

// --- m1: storm summary retry is a single batch, never N per-entry goroutines ---

// TestStormSummaryTotalFailureRetriesOnce: when the whole coalesced summary
// fails on all providers, the retry must be exactly ONE batch re-offer (not
// one goroutine per entry — N goroutines re-entering sendAlert/stormAdmit,
// ceil(N/10) cascading waves). With a dead endpoint the whole batch fails;
// the retry fires once (one extra POST), then stops.
func TestStormSummaryTotalFailureRetriesOnce(t *testing.T) {
	var (
		mu    sync.Mutex
		count int
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		count++
		mu.Unlock()
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	db := newTestDB(t)
	pw := NewProbeWorker(db)
	defer pw.StopAlerts()
	if err := db.SetSetting("google_chat_url", srv.URL); err != nil {
		t.Fatalf("set google_chat_url: %v", err)
	}
	pw.reloadAlertSettings()

	// Shorten the retry delays for the test: jitter uses recoveryRetryDelay
	// as its base, and in-band delivery attempts must fail fast so the batch
	// retry completes inside the closure (a deferred transport restore races
	// any goroutine still in the retry loop).
	oldDelay := recoveryRetryDelay
	oldRetries := alertRetryDelays
	recoveryRetryDelay = 20 * time.Millisecond
	alertRetryDelays = nil
	defer func() {
		recoveryRetryDelay = oldDelay
		alertRetryDelays = oldRetries
	}()

	var entries []stormEntry
	for i := 0; i < 3; i++ {
		id := fmt.Sprintf("s%d", i)
		entries = append(entries, stormEntry{id: id, name: id, target: "127.0.0.1", oldState: "up", state: "error"})
		pw.mu.Lock()
		pw.sensors[id] = &ProbeState{id: id, lastStatus: "error"}
		pw.mu.Unlock()
	}

	withPlainTransport(t, func() { // loopback httptest vs the SSRF blocklist
		pw.deliverStormSummary(entries, stormDirOutage, false)
		// Poll until the 1 immediate + 1 batch-retry POST have landed, then
		// settle briefly so no retry goroutine is in flight when the deferred
		// transport restore runs.
		deadline := time.Now().Add(5 * time.Second)
		for {
			mu.Lock()
			c := count
			mu.Unlock()
			if c >= 2 || time.Now().After(deadline) {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		// Wait for the retry goroutine to fully exit so the deferred
		// transport/delay restores can't race its in-band retry loop.
		done := make(chan struct{})
		go func() {
			pw.alertWG.Wait()
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("storm summary retry goroutine did not drain in 5s")
		}
	})

	mu.Lock()
	defer mu.Unlock()
	// 1 immediate attempt + 1 batch retry = 2 total POSTs. The old
	// per-entry path would have produced 1 + N (3) = 4.
	if count != 2 {
		t.Fatalf("POST count = %d, want 2 (1 batch attempt + 1 batch retry)", count)
	}
}
