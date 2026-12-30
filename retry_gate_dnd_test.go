package main

import (
	"strings"
	"testing"
	"time"
)

// A delayed retry that wakes during DND hands off for replay ONLY when
// DND is the SOLE reason it cannot fire. A sensor deleted, paused,
// flapped back, or out of scope gets a DROP verdict — handing off
// would insert a ghost mark into the replay sets, and at the DND exit
// edge the replay fires a bogus "up -> error" outage card (or a false
// "recovered" card after a history reset).
// History: docs/DECISIONS.md -> retry-gate-dnd-sole-handoff

func TestAlertRetryGateVerdicts(t *testing.T) {
	db := fcDB(t)
	pw := NewProbeWorker(db)
	defer pw.StopAlerts()
	insertStormSensor(t, db, "rg1")
	if _, err := db.Exec(`UPDATE sensors SET status = 'error' WHERE id = 'rg1'`); err != nil {
		t.Fatal(err)
	}
	setScopeFilter(t, db, pw, "all", `[]`)
	pw.reloadAlertSettings()

	if got := pw.alertRetryGate("rg1", "error"); got != retryGateAllow {
		t.Errorf("healthy sensor: verdict = %d, want allow", got)
	}

	// DND sole: silenced (the handoff-owed case).
	if err := db.SetSetting("silent_active", "1"); err != nil {
		t.Fatal(err)
	}
	pw.reloadAlertSettings()
	if got := pw.alertRetryGate("rg1", "error"); got != retryGateSilenced {
		t.Errorf("DND sole: verdict = %d, want silenced", got)
	}
	if err := db.SetSetting("silent_active", ""); err != nil {
		t.Fatal(err)
	}
	pw.reloadAlertSettings()

	// Paused: drop, NOT silenced.
	if _, err := db.Exec(`UPDATE sensors SET state = 'paused' WHERE id = 'rg1'`); err != nil {
		t.Fatal(err)
	}
	if got := pw.alertRetryGate("rg1", "error"); got != retryGateDrop {
		t.Errorf("paused: verdict = %d, want drop", got)
	}
	if _, err := db.Exec(`UPDATE sensors SET state = 'active' WHERE id = 'rg1'`); err != nil {
		t.Fatal(err)
	}

	// Flap-back: status moved on (the newer transition owns the chat).
	if got := pw.alertRetryGate("rg1", "up"); got != retryGateDrop {
		t.Errorf("flap-back: verdict = %d, want drop", got)
	}

	// Out of scope: drop (scope is checked BEFORE alertsEnabled, so a
	// DND window cannot launder an excluded sensor into a replay mark).
	setScopeFilter(t, db, pw, "sensors", `["other"]`)
	pw.reloadAlertSettings()
	if got := pw.alertRetryGate("rg1", "error"); got != retryGateDrop {
		t.Errorf("out-of-scope: verdict = %d, want drop", got)
	}
	// Ordering discriminator: out-of-scope AND DND -> drop, not
	// silenced (the handoff must not ride a DND window over an
	// excluded sensor).
	if err := db.SetSetting("silent_active", "1"); err != nil {
		t.Fatal(err)
	}
	pw.reloadAlertSettings()
	if got := pw.alertRetryGate("rg1", "error"); got != retryGateDrop {
		t.Errorf("out-of-scope + DND: verdict = %d, want drop", got)
	}
	if err := db.SetSetting("silent_active", ""); err != nil {
		t.Fatal(err)
	}
	pw.reloadAlertSettings()
	setScopeFilter(t, db, pw, "all", `[]`)
	pw.reloadAlertSettings()

	// Deleted: no row.
	if _, err := db.Exec(`DELETE FROM sensors WHERE id = 'rg1'`); err != nil {
		t.Fatal(err)
	}
	if got := pw.alertRetryGate("rg1", "error"); got != retryGateDrop {
		t.Errorf("deleted: verdict = %d, want drop", got)
	}
}

func TestRetryDNDGhostNoHandoff(t *testing.T) {
	// Error direction: a retry whose sensor PAUSED during DND wakes
	// with a drop verdict — no ghost mark.
	t.Run("error paused", func(t *testing.T) {
		withPlainTransport(t, func() {
			noRetrySleep(t)
			db := fcDB(t)
			pw := NewProbeWorker(db)
			setRealertMin(t, db, pw, 0)
			fcSensor(t, db, "rg2", "ghost-error", "paused")
			if _, err := db.Exec(`UPDATE sensors SET status = 'error' WHERE id = 'rg2'`); err != nil {
				t.Fatal(err)
			}
			if err := db.SetSetting("silent_active", "1"); err != nil {
				t.Fatal(err)
			}
			pw.reloadAlertSettings()
			pw.scheduleErrorRetry("rg2", "ghost-error", "10.0.0.1", "up", "error", 1.0)
			pw.DrainAlerts(5 * time.Second)
			if pw.hasSilentSuppressed() {
				t.Fatal("paused sensor's DND-era retry handed off (ghost mark)")
			}
		})
	})

	// Recovery direction: the same drop rule.
	t.Run("recovery paused", func(t *testing.T) {
		withPlainTransport(t, func() {
			noRetrySleep(t)
			db := fcDB(t)
			pw := NewProbeWorker(db)
			setRealertMin(t, db, pw, 0)
			fcSensor(t, db, "rg3", "ghost-recovery", "paused")
			if _, err := db.Exec(`UPDATE sensors SET status = 'up' WHERE id = 'rg3'`); err != nil {
				t.Fatal(err)
			}
			if err := db.SetSetting("silent_active", "1"); err != nil {
				t.Fatal(err)
			}
			pw.reloadAlertSettings()
			pw.scheduleRecoveryRetry("rg3", "ghost-recovery", "10.0.0.2", "error", "up", 1.0)
			pw.DrainAlerts(5 * time.Second)
			if pw.hasSilentSuppressed() {
				t.Fatal("paused sensor's DND-era recovery retry handed off (ghost mark)")
			}
		})
	})

	// Control: a LIVE in-scope sensor during DND still hands off —
	// the guard narrows the handoff, it does not remove it.
	t.Run("live control", func(t *testing.T) {
		withPlainTransport(t, func() {
			noRetrySleep(t)
			db := fcDB(t)
			pw := NewProbeWorker(db)
			setRealertMin(t, db, pw, 0)
			fcSensor(t, db, "rg4", "live-error", "active")
			if _, err := db.Exec(`UPDATE sensors SET status = 'error' WHERE id = 'rg4'`); err != nil {
				t.Fatal(err)
			}
			if err := db.SetSetting("silent_active", "1"); err != nil {
				t.Fatal(err)
			}
			pw.reloadAlertSettings()
			pw.scheduleErrorRetry("rg4", "live-error", "10.0.0.3", "up", "error", 1.0)
			pw.DrainAlerts(5 * time.Second)
			if !pw.hasSilentSuppressed() {
				t.Fatal("live sensor's DND-swallowed retry did not hand off")
			}
		})
	})
}

// TestRetrySitesUseVerdictGate: both cited retry sites drive the
// verdict gate (the finding enumerates exactly these two).
func TestRetrySitesUseVerdictGate(t *testing.T) {
	sites := []struct{ fn string }{
		{"func (pw *ProbeWorker) scheduleErrorRetry("},
		{"func (pw *ProbeWorker) scheduleRecoveryRetry("},
	}
	src := readSource(t, "alerts_state.go")
	for _, s := range sites {
		i := strings.Index(src, s.fn)
		if i < 0 {
			t.Fatalf("%s not found", s.fn)
		}
		rest := src[i:]
		body := rest
		if j := strings.Index(rest[1:], "\nfunc "); j >= 0 {
			body = rest[:j+1]
		}
		if !strings.Contains(body, "alertRetryGate(") {
			t.Errorf("%s: does not drive alertRetryGate", s.fn)
		}
		if !strings.Contains(body, "retryGateSilenced") {
			t.Errorf("%s: no silenced branch", s.fn)
		}
		if !strings.Contains(body, "handoffSilentDrops(") {
			t.Errorf("%s: no handoff in the silenced branch", s.fn)
		}
	}
}
