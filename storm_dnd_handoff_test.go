// storm_dnd_handoff_test.go — pins for MAJ-10: a transition queued in a
// storm, a delayed retry, or the per-sensor FIFO when DND starts is handed
// off to the silent-replay sets instead of being dropped — the exit edge
// replays it, the same contract deliverCanaryDigest applies to still-down
// sensors. Maintenance and canary silences keep their own semantics (no
// replay / digest handoff). History: docs/DECISIONS.md →
// dnd-queued-transition-handoff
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

func TestStormOutageSwallowedByDNDReplaysAtExit(t *testing.T) {
	withPlainTransport(t, func() {
		noRetrySleep(t)
		db := fcDB(t)
		pw := NewProbeWorker(db)
		setRealertMin(t, db, pw, 0)
		fcSensor(t, db, "sdh1", "storm-swallow", "active")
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

		// Queue the outage transition directly into the bucket (bypassing
		// the arm path, which would leave a flush-timer job in alertWG
		// this pin does not need to join).
		e := stormEntry{id: "sdh1", name: "storm-swallow", target: "10.0.0.1", oldState: "up", state: "error", rttMs: 1}
		pw.stormMu.Lock()
		b := &pw.storms[stormDirOutage]
		b.queueIdx = map[string]int{}
		b.queue = appendStormEntry(b.queue, b.queueIdx, e)
		armedAt := b.windowStart
		pw.stormMu.Unlock()

		// The window opens before the flush fires: the flush must hand
		// the queued outage off, not drop it.
		if err := db.SetSetting("silent_active", "1"); err != nil {
			t.Fatal(err)
		}
		pw.reloadAlertSettings()
		pw.flushStorm(stormDirOutage, armedAt)
		if got := hits.Load(); got != 0 {
			t.Fatalf("storm summary delivered during DND: hits=%d", got)
		}
		if !pw.hasSilentSuppressed() {
			t.Fatal("queued outage not handed off for replay")
		}

		// The window ends: the exit edge replays the swallowed outage
		// (the sensor is still down — the card belongs).
		if _, err := db.Exec(`UPDATE sensors SET status = 'error' WHERE id = 'sdh1'`); err != nil {
			t.Fatal(err)
		}
		if err := db.SetSetting("silent_active", ""); err != nil {
			t.Fatal(err)
		}
		pw.reloadAlertSettings()
		pw.replaySilentSuppressed(ctx)
		pw.DrainAlerts(3 * time.Second)

		if got := hits.Load(); got != 1 {
			t.Fatalf("provider hits = %d, want exactly 1 replayed outage card", got)
		}
		content, _ := body.Load().(string)
		if !strings.Contains(content, "storm-swallow") {
			t.Fatalf("replayed card missing sensor name:\n%s", content)
		}
	})
}

func TestRetryRecoverySwallowedByDNDReplaysAtExit(t *testing.T) {
	withPlainTransport(t, func() {
		noRetrySleep(t)
		db := fcDB(t)
		pw := NewProbeWorker(db)
		setRealertMin(t, db, pw, 0)
		fcSensor(t, db, "sdh2", "retry-swallow", "active")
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

		// The outage alerted BEFORE the window (the derived row the
		// replay's recovered card rides on).
		pw.setAlertState(ctx, "sdh2", "error", time.Now().UTC())
		if _, err := db.Exec(`UPDATE sensors SET status = 'error' WHERE id = 'sdh2'`); err != nil {
			t.Fatal(err)
		}

		// The window opens; the sensor recovers inside it and its retry
		// is scheduled. DND swallows the retry at fire time: the handoff
		// must mark it, not drop it.
		if err := db.SetSetting("silent_active", "1"); err != nil {
			t.Fatal(err)
		}
		pw.reloadAlertSettings()
		if _, err := db.Exec(`UPDATE sensors SET status = 'up' WHERE id = 'sdh2'`); err != nil {
			t.Fatal(err)
		}
		pw.scheduleRecoveryRetry("sdh2", "retry-swallow", "10.0.0.2", "error", "up", 1.0)
		pw.DrainAlerts(5 * time.Second)
		if got := hits.Load(); got != 0 {
			t.Fatalf("recovery delivered during DND: hits=%d", got)
		}
		if !pw.hasSilentSuppressed() {
			t.Fatal("swallowed recovery not handed off for replay")
		}

		// The window ends: the exit edge replays the recovery.
		if err := db.SetSetting("silent_active", ""); err != nil {
			t.Fatal(err)
		}
		pw.reloadAlertSettings()
		pw.replaySilentSuppressed(ctx)
		pw.DrainAlerts(3 * time.Second)

		if got := hits.Load(); got != 1 {
			t.Fatalf("provider hits = %d, want exactly 1 replayed recovery card", got)
		}
		content, _ := body.Load().(string)
		if !strings.Contains(content, "retry-swallow") || !strings.Contains(content, "recovered") {
			t.Fatalf("replayed card missing recovery content:\n%s", content)
		}
	})
}

// TestDNDHandoffCoversEveryDropSite: the handoff rides every cited drop
// path — storm flush, storm summary (direct + retry), the error/recovery
// retry gates, and the per-sensor FIFO — and the helper fires only when
// silent is the SOLE gate.
func TestDNDHandoffCoversEveryDropSite(t *testing.T) {
	sites := []struct{ file, fn string }{
		{"alerts_storm.go", "func (pw *ProbeWorker) flushStorm("},
		{"alerts_storm.go", "func (pw *ProbeWorker) deliverStormSummary("},
		{"alerts_storm.go", "func (pw *ProbeWorker) scheduleStormSummaryRetry("},
		{"alerts_state.go", "func (pw *ProbeWorker) scheduleErrorRetry("},
		{"alerts_state.go", "func (pw *ProbeWorker) scheduleRecoveryRetry("},
		{"alerts_transport.go", "func (pw *ProbeWorker) sendWebhookDeliver("},
	}
	for _, s := range sites {
		src := readSource(t, s.file)
		i := strings.Index(src, s.fn)
		if i < 0 {
			t.Fatalf("%s: %s not found", s.file, s.fn)
		}
		rest := src[i:]
		body := rest
		if j := strings.Index(rest[1:], "\nfunc "); j >= 0 {
			body = rest[:j+1]
		}
		if !strings.Contains(body, "handoffSilentDrops(") {
			t.Errorf("%s: %s has no DND handoff", s.file, s.fn)
		}
	}
	srcH := readSource(t, "alerts_state.go")
	if !strings.Contains(srcH, "!s.silent || s.maintenance || s.canarySilent") {
		t.Error("handoffSilentDrops does not gate on DND-only (silent as sole gate)")
	}
}
