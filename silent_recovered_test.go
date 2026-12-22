// silent_recovered_test.go — pins for MAJ-5: a recovery inside a DND
// window for an outage that had ALREADY alerted before the window opened
// owes one "recovered" card at the exit edge — the chat must not say
// "error" for a healthy host indefinitely (the README's promise). The
// inverse (a swallowed outage owes nothing) stays pinned by
// TestSilentSuppressedReplayRecoveredGetsNothing in silent_replay_test.go.
// History: docs/DECISIONS.md → silent-recovered-replay
package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestSilentRecoveredReplayDeliversOneCard(t *testing.T) {
	withPlainTransport(t, func() {
		noRetrySleep(t)
		db := fcDB(t)
		pw := NewProbeWorker(db)
		setRealertMin(t, db, pw, 0)
		fcSensor(t, db, "srr1", "dnd-prewindow", "active")
		var hits atomic.Int32
		var body atomic.Value
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			var p map[string]any
			json.NewDecoder(r.Body).Decode(&p)
			body.Store(p["content"])
			w.WriteHeader(200)
		}))
		defer srv.Close()
		fcProviders(t, db, map[string]string{"discord": srv.URL})
		pw.reloadAlertSettings()
		ctx := context.Background()

		// The sensor errored and its outage alert went out BEFORE the
		// window (alert_state stamped; the derived row the replay reads).
		pw.setAlertState(ctx, "srr1", "error", time.Now().UTC())
		if _, err := db.Exec(`UPDATE sensors SET status = 'error' WHERE id = 'srr1'`); err != nil {
			t.Fatal(err)
		}

		// The window opens.
		if err := db.SetSetting("silent_active", "1"); err != nil {
			t.Fatal(err)
		}
		pw.reloadAlertSettings()

		// The sensor recovers inside the window — doProbe's mark path:
		// shouldMarkSilentRecovered gates the shape, markSilentRecovered
		// records it (no-op only when the outage was swallowed).
		c := sensorConfig{id: "srr1", name: "dnd-prewindow", target: "10.0.0.1"}
		if !pw.shouldMarkSilentRecovered(ctx, c, "error", "up", false) {
			t.Fatal("pre-window outage recovery must be marked for replay")
		}
		pw.markSilentRecovered("srr1")
		if _, err := db.Exec(`UPDATE sensors SET status = 'up' WHERE id = 'srr1'`); err != nil {
			t.Fatal(err)
		}

		// The window ends: the exit edge replays.
		if err := db.SetSetting("silent_active", ""); err != nil {
			t.Fatal(err)
		}
		pw.reloadAlertSettings()
		pw.replaySilentSuppressed(ctx)
		pw.DrainAlerts(3 * time.Second)

		if got := hits.Load(); got != 1 {
			t.Fatalf("provider hits = %d, want exactly 1 recovered card", got)
		}
		content, _ := body.Load().(string)
		if !strings.Contains(content, "dnd-prewindow") || !strings.Contains(content, "recovered") {
			t.Fatalf("replayed card missing recovery content:\n%s", content)
		}
	})
}

// TestSilentRecoveredMarkGating: the mark fires only for the alertable
// recovery shapes inside a silent window — blind, non-up, maintenance-era
// and out-of-scope sensors owe nothing.
func TestSilentRecoveredMarkGating(t *testing.T) {
	db := fcDB(t)
	pw := NewProbeWorker(db)
	c := sensorConfig{id: "srg1", name: "gate-rec", target: "10.0.0.1", tags: []string{"web"}}
	if err := db.SetSetting("silent_active", "1"); err != nil {
		t.Fatal(err)
	}
	pw.reloadAlertSettings()
	ctx := context.Background()
	if !pw.shouldMarkSilentRecovered(ctx, c, "error", "up", false) {
		t.Fatal("in-scope error→up recovery inside DND must be marked")
	}
	// Maintenance era: probes are paused; nothing owed.
	if err := db.SetSetting("maintenance_mode", "1"); err != nil {
		t.Fatal(err)
	}
	pw.reloadAlertSettings()
	if pw.shouldMarkSilentRecovered(ctx, c, "error", "up", false) {
		t.Fatal("maintenance-era recovery must not be marked")
	}
	if err := db.SetSetting("maintenance_mode", "0"); err != nil {
		t.Fatal(err)
	}
	// Out of routing scope.
	if err := db.SetSetting("alert_scope", "sensors"); err != nil {
		t.Fatal(err)
	}
	if err := db.SetSetting("alert_filter", `["other"]`); err != nil {
		t.Fatal(err)
	}
	pw.reloadAlertSettings()
	if pw.shouldMarkSilentRecovered(ctx, c, "error", "up", false) {
		t.Fatal("out-of-scope recovery must not be marked")
	}
	// Positive control.
	if err := db.SetSetting("alert_filter", `["srg1"]`); err != nil {
		t.Fatal(err)
	}
	pw.reloadAlertSettings()
	if !pw.shouldMarkSilentRecovered(ctx, c, "error", "up", false) {
		t.Fatal("in-scope filter must mark again")
	}
	// Non-owed shapes: never marked.
	if pw.shouldMarkSilentRecovered(ctx, c, "up", "up", false) ||
		pw.shouldMarkSilentRecovered(ctx, c, "error", "error", false) ||
		pw.shouldMarkSilentRecovered(ctx, c, "error", "up", true) {
		t.Fatal("non-up / blind shapes must not mark")
	}
}

// TestMarkSilentRecoveredNoOpWhenSuppressed: the narrowing — a recovery
// whose outage transition was swallowed owes nothing (nobody was told
// about the outage); an unsuppressed id marks.
func TestMarkSilentRecoveredNoOpWhenSuppressed(t *testing.T) {
	db := fcDB(t)
	pw := NewProbeWorker(db)
	pw.markSilentSuppressed("x1")
	pw.markSilentRecovered("x1")
	pw.alertMemMu.Lock()
	_, ok := pw.silentRecovered["x1"]
	pw.alertMemMu.Unlock()
	if ok {
		t.Fatal("swallowed outage must not owe a recovery card (markSilentRecovered no-op)")
	}
	pw.markSilentRecovered("x2")
	pw.alertMemMu.Lock()
	ok = pw.silentRecovered["x2"]
	pw.alertMemMu.Unlock()
	if !ok {
		t.Fatal("pre-window outage recovery must mark")
	}
}
