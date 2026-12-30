package main

import (
	"strings"
	"testing"
	"time"
)

// Re-alert storms swallowed by DND must NOT hand off for replay: a
// re-alert repeats an already-delivered transition, and the
// outage==false handoff would mark every queued sensor RECOVERED —
// at DND exit the replay fires a bogus "up -> error" outage card
// (or, after a history reset, a false "recovered" card). Same rule
// sendWebhookDeliver already enforces.
// History: docs/DECISIONS.md -> realert-storm-dnd-no-handoff

func TestRealertStormFlushNoHandoff(t *testing.T) {
	arms := []struct {
		name     string
		dir      stormDir
		wantMark bool
	}{
		{"realert", stormDirRealert, false},
		{"outage control", stormDirOutage, true},
		{"recovery control", stormDirRecovery, true},
	}
	for _, arm := range arms {
		t.Run(arm.name, func(t *testing.T) {
			withPlainTransport(t, func() {
				noRetrySleep(t)
				db := fcDB(t)
				pw := NewProbeWorker(db)
				setRealertMin(t, db, pw, 0)
				fcSensor(t, db, "rs1", "realert-swallow", "active")
				e := stormEntry{id: "rs1", name: "realert-swallow", target: "10.0.0.1", oldState: "error", state: "error", rttMs: 1}
				// Queue directly into the direction's bucket (same
				// fixture discipline as the existing DND handoff pin).
				pw.stormMu.Lock()
				b := &pw.storms[arm.dir]
				b.queueIdx = map[string]int{}
				b.queue = appendStormEntry(b.queue, b.queueIdx, e)
				armedAt := b.windowStart
				pw.stormMu.Unlock()
				if err := db.SetSetting("silent_active", "1"); err != nil {
					t.Fatal(err)
				}
				pw.reloadAlertSettings()
				pw.flushStorm(arm.dir, armedAt)
				if got := pw.hasSilentSuppressed(); got != arm.wantMark {
					t.Fatalf("dir=%v: handed off = %v, want %v", arm.dir, got, arm.wantMark)
				}
			})
		})
	}
}

func TestRealertStormSummaryNoHandoff(t *testing.T) {
	newEntries := func(id, name string) []stormEntry {
		return []stormEntry{{id: id, name: name, target: "10.0.0.2", oldState: "error", state: "error", rttMs: 1}}
	}

	t.Run("deliver direct", func(t *testing.T) {
		withPlainTransport(t, func() {
			db := fcDB(t)
			pw := NewProbeWorker(db)
			setRealertMin(t, db, pw, 0)
			fcSensor(t, db, "rs2", "realert-summary", "active")
			if err := db.SetSetting("silent_active", "1"); err != nil {
				t.Fatal(err)
			}
			pw.reloadAlertSettings()
			entries := newEntries("rs2", "realert-summary")
			pw.deliverStormSummary(entries, stormDirRealert, false)
			if pw.hasSilentSuppressed() {
				t.Fatal("re-alert summary swallowed by DND handed off for replay")
			}
			// Control: the outage direction still hands off.
			pw.deliverStormSummary(entries, stormDirOutage, false)
			if !pw.hasSilentSuppressed() {
				t.Fatal("outage summary swallowed by DND did not hand off")
			}
		})
	})

	t.Run("delayed retry", func(t *testing.T) {
		withPlainTransport(t, func() {
			noRetrySleep(t)
			db := fcDB(t)
			pw := NewProbeWorker(db)
			setRealertMin(t, db, pw, 0)
			fcSensor(t, db, "rs3", "realert-retry", "active")
			if err := db.SetSetting("silent_active", "1"); err != nil {
				t.Fatal(err)
			}
			pw.reloadAlertSettings()
			entries := newEntries("rs3", "realert-retry")
			pw.scheduleStormSummaryRetry(entries, stormDirRealert)
			pw.DrainAlerts(5 * time.Second)
			if pw.hasSilentSuppressed() {
				t.Fatal("re-alert storm retry swallowed by DND handed off for replay")
			}
			// Control: the outage direction still hands off.
			pw.scheduleStormSummaryRetry(entries, stormDirOutage)
			pw.DrainAlerts(5 * time.Second)
			if !pw.hasSilentSuppressed() {
				t.Fatal("outage storm retry swallowed by DND did not hand off")
			}
		})
	})
}

// TestRealertStormHandoffGuardedAtEverySite: the guard rides every
// cited storm drop site (the finding enumerates three).
func TestRealertStormHandoffGuardedAtEverySite(t *testing.T) {
	sites := []struct{ file, fn string }{
		{"alerts_storm.go", "func (pw *ProbeWorker) flushStorm("},
		{"alerts_storm.go", "func (pw *ProbeWorker) deliverStormSummary("},
		{"alerts_storm.go", "func (pw *ProbeWorker) scheduleStormSummaryRetry("},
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
		if !strings.Contains(body, "dir != stormDirRealert") {
			t.Errorf("%s: %s has no re-alert handoff guard", s.file, s.fn)
		}
	}
}
