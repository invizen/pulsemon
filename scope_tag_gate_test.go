package main

// TestAlertRetryMayFireScopeGatesTagRead, TestStormEntryAlertableScopeGate
// and TestSilentReplayScopeGatesTagRead pin the external-review fix: the
// three fire-time alert gates consult sensor tags ONLY under alert_scope
// "tags". Under "all"/"sensors" the tag read is skipped and shouldAlert
// is evaluated with nil tags — a transient tag-read failure must NOT fail
// open for ID-excluded sensors. The "tags" scope keeps the documented
// fail-open (a missed recovery is worse than a spurious one).
// History: docs/DECISIONS.md -> scope-gated-tag-reads

import (
	"context"
	"errors"
	"testing"
	"time"

	"pulsemon/internal/store"
)

func setScopeFilter(t *testing.T, db *store.Store, pw *ProbeWorker, scope, filter string) {
	t.Helper()
	if err := db.SetSetting("alert_scope", scope); err != nil {
		t.Fatal(err)
	}
	if err := db.SetSetting("alert_filter", filter); err != nil {
		t.Fatal(err)
	}
	pw.reloadAlertSettings()
}

func TestAlertRetryMayFireScopeGatesTagRead(t *testing.T) {
	db := fcDB(t)
	pw := NewProbeWorker(db)
	defer pw.StopAlerts()
	insertStormSensor(t, db, "s1")
	if _, err := db.Exec(`UPDATE sensors SET status = 'error' WHERE id = 's1'`); err != nil {
		t.Fatal(err)
	}
	setScopeFilter(t, db, pw, "sensors", `["other"]`)

	// Baseline (tags table alive): s1 excluded by the ID filter.
	if pw.alertRetryMayFire("s1", "error") {
		t.Error("baseline: excluded sensor passed the sensors-scope gate")
	}

	// Discriminator: tag read fails (table dropped). Pre-fix the gate
	// skipped shouldAlert on the error and failed OPEN; post-fix the
	// scope check is tag-independent and suppresses.
	if _, err := db.Exec(`DROP TABLE sensor_tags`); err != nil {
		t.Fatal(err)
	}
	if pw.alertRetryMayFire("s1", "error") {
		t.Error("tag-read failure failed open under sensors scope — excluded sensor passed")
	}

	// Control: "all" scope ignores tags entirely.
	setScopeFilter(t, db, pw, "all", `[]`)
	if !pw.alertRetryMayFire("s1", "error") {
		t.Error("all-scope control: sensor suppressed")
	}

	// Control: "tags" scope keeps the documented fail-open on a tag-read
	// error.
	setScopeFilter(t, db, pw, "tags", `["any"]`)
	if !pw.alertRetryMayFire("s1", "error") {
		t.Error("tags-scope fail-open control: suppressed on tag-read error")
	}
}

func TestStormEntryAlertableScopeGate(t *testing.T) {
	db := fcDB(t)
	pw := NewProbeWorker(db)
	defer pw.StopAlerts()
	setScopeFilter(t, db, pw, "sensors", `["other"]`)
	rc := stormRecheck{tagsErr: errors.New("injected tag-read failure")}
	if pw.stormEntryAlertable("s1", rc) {
		t.Error("tag-read failure failed open under sensors scope — entry kept")
	}
	setScopeFilter(t, db, pw, "all", `[]`)
	if !pw.stormEntryAlertable("s1", rc) {
		t.Error("all-scope control: entry dropped")
	}
}

func TestSilentReplayScopeGatesTagRead(t *testing.T) {
	withPlainTransport(t, func() {
		noRetrySleep(t)
		db := fcDB(t)
		pw := NewProbeWorker(db)
		defer pw.StopAlerts()
		setRealertMin(t, db, pw, 0)
		insertStormSensor(t, db, "srs")
		srv, _ := statusServer(t, 200)
		fcProviders(t, db, map[string]string{"discord": srv.URL})
		setScopeFilter(t, db, pw, "sensors", `["other"]`)
		if _, err := db.Exec(`DROP TABLE sensor_tags`); err != nil {
			t.Fatal(err)
		}
		if err := db.SetSetting("silent_active", "1"); err != nil {
			t.Fatal(err)
		}
		pw.reloadAlertSettings()
		if _, err := db.Exec(`UPDATE sensors SET status = 'error' WHERE id = 'srs'`); err != nil {
			t.Fatal(err)
		}
		pw.markSilentSuppressed("srs")
		if err := db.SetSetting("silent_active", ""); err != nil {
			t.Fatal(err)
		}
		pw.reloadAlertSettings()
		pw.replaySilentSuppressed(context.Background())
		pw.DrainAlerts(3 * time.Second)
		var n int
		if err := db.QueryRow(`SELECT COUNT(*) FROM alert_state WHERE sensor_id = 'srs'`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != 0 {
			t.Error("excluded sensor replayed under sensors scope despite tag-read failure — fail-open leak")
		}
	})

	// Control: in-scope sensor under the same failing-tags conditions
	// still replays (the gate suppresses only out-of-scope sensors).
	withPlainTransport(t, func() {
		noRetrySleep(t)
		db := fcDB(t)
		pw := NewProbeWorker(db)
		defer pw.StopAlerts()
		setRealertMin(t, db, pw, 0)
		insertStormSensor(t, db, "srs")
		srv, _ := statusServer(t, 200)
		fcProviders(t, db, map[string]string{"discord": srv.URL})
		setScopeFilter(t, db, pw, "sensors", `["srs"]`)
		if _, err := db.Exec(`DROP TABLE sensor_tags`); err != nil {
			t.Fatal(err)
		}
		if err := db.SetSetting("silent_active", "1"); err != nil {
			t.Fatal(err)
		}
		pw.reloadAlertSettings()
		if _, err := db.Exec(`UPDATE sensors SET status = 'error' WHERE id = 'srs'`); err != nil {
			t.Fatal(err)
		}
		pw.markSilentSuppressed("srs")
		if err := db.SetSetting("silent_active", ""); err != nil {
			t.Fatal(err)
		}
		pw.reloadAlertSettings()
		pw.replaySilentSuppressed(context.Background())
		pw.DrainAlerts(3 * time.Second)
		var n int
		if err := db.QueryRow(`SELECT COUNT(*) FROM alert_state WHERE sensor_id = 'srs'`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != 1 {
			t.Errorf("in-scope sensor alert_state rows = %d, want 1 (replay must proceed)", n)
		}
	})
}
