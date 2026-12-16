package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestStormShutdownArmedTimerDoesNotStallPreDrain(t *testing.T) {
	withPlainTransport(t, func() {
		db := newTestDB(t)
		pw := NewProbeWorker(db)
		defer pw.stopCancel()
		var hits atomic.Int32
		relay := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		defer relay.Close()
		pw.alertCfg.Store(&alertSettings{
			maintenance: false,
			scope:       "all",
			filter:      map[string]bool{},
			realertMin:  30,
			dests:       []dest{{p: providerList[0], url: relay.URL}},
		})
		oBudget, oWindow := stormBudget, stormWindow
		defer func() { stormBudget, stormWindow = oBudget, oWindow }()
		stormBudget = 0                // everything queues (and arms the flush)
		stormWindow = 10 * time.Minute // due FAR beyond the pre-drain
		if pw.stormAdmit("s1", "n1", "192.0.2.1", "up", "error", 0, false) {
			t.Fatal("budget 0 must queue the alert, not admit it")
		}
		oldPre, oldClean := shutdownPreDrain, shutdownCleanupDrain
		shutdownPreDrain, shutdownCleanupDrain = 500*time.Millisecond, 300*time.Millisecond
		t.Cleanup(func() { shutdownPreDrain, shutdownCleanupDrain = oldPre, oldClean })

		buf := captureLogTo(t)
		start := time.Now()
		shutdownAlerts(pw)
		elapsed := time.Since(start)

		if hits.Load() != 1 {
			t.Fatalf("relay hits = %d, want 1 — the shutdown flush must deliver the pending summary", hits.Load())
		}
		if s := buf.String(); strings.Contains(s, "drain timed out") {
			t.Fatalf("pre-drain timed out (%v) — the armed storm timer held alertWG: %q", elapsed, s)
		}
		if elapsed > 400*time.Millisecond {
			t.Fatalf("shutdownAlerts took %v — an armed timer stalled the pre-drain", elapsed)
		}
	})
}

// ---- consolidated from m18_storm_batch_test.go ----

// m18: the storm paths batch their status re-check (SensorStatusesFor +
// in-memory preference) instead of a per-entry currentStatus point
// query, and currentStatus survives a nil db instead of panicking the
// alert goroutine.
// History: docs/DECISIONS.md -> m-batch-20261214-m18-storm-batch-status.
func TestM18StormBatchStatus(t *testing.T) {
	src := readSource(t, "alerts_storm.go")
	if !strings.Contains(src, "SensorStatusesFor") {
		t.Fatal("storm paths never batch the status read")
	}
	if strings.Contains(src, "pw.currentStatus(pw.stopCtx, e.id)") {
		t.Fatal("per-entry currentStatus fallback still present")
	}

	// currentStatus with a nil db: error, not panic.
	pw := &ProbeWorker{}
	if _, err := pw.currentStatus(nil, "ghost"); err == nil {
		t.Fatal("nil-db currentStatus returned no error")
	}

	// currentStatus itself keeps the nil-db guard.
	psrc := readSource(t, "probe.go")
	if !strings.Contains(psrc, "if pw.db == nil {") {
		t.Fatal("currentStatus nil-db guard missing")
	}
}

// ---- consolidated from m20_storm_mention_test.go ----

// m20: the storm summary mention neutralizer (\u200b insertion) applies
// to DISCORD ONLY — on Google Chat it corrupts copy-pasteable URLs
// containing @here/@everyone (the single Google Chat card omits it).
// History: docs/DECISIONS.md -> m-batch-20261214-m20-storm-mention-scope.
func TestM20StormMentionScope(t *testing.T) {
	entries := []stormEntry{
		{id: "a", name: "db@here", target: "https://host/x", oldState: "up", state: "error"},
	}
	chat := stormSummaryMarkdown(entries, 0, stormDirOutage, false)
	if strings.Contains(chat, "\u200b") {
		t.Fatal("Google Chat storm summary carries \\u200b mention neutralization")
	}
	if !strings.Contains(chat, "db@here") {
		t.Fatal("Google Chat summary lost the name")
	}
	discord := stormSummaryMarkdown(entries, 0, stormDirOutage, true)
	if !strings.Contains(discord, "\u200b") {
		t.Fatal("Discord storm summary missing mention neutralization")
	}
}
