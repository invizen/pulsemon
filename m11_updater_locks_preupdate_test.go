package main

// M11 regression pins: the update locks must survive a --no-block restart
// dispatch until the spawning process dies, and the watchdog must never
// silently strand pulsemon.db.preupdate — the unhealthy path restores it
// (or KEEPS it 0600 when a restore is impossible: the manual-restore
// anchor, R1 follow-up adjudication), its early exits drop it, and the
// verifier's restore/rollback failures exit 1.
//
// The defect shape (2026-12-10 review, M11): handleUpdate deferred
// updateMu.Unlock()/lockFile.Close() at handler return — milliseconds
// after performRestart(d, true) returned, while the old server was still
// alive — releasing both locks and inviting a concurrent update to
// overwrite <exe>.prev (the unverified NEW binary) while the watchdog
// still needed it. And the watchdog's unhealthy path rolled back only the
// BINARY: pulsemon.db.preupdate (a full plaintext DB copy) was never
// restored nor deleted, its early exits stranded it, and
// verifySensorsIntactWatchdog had no return value, so a failed restore
// exited 0.
//
// Behavioral pins run on the gate box via the existing runWatchdog
// fixtures (unhealthyWatchdogFixture + the stubbed detectRestart/
// performRestart/serviceStateFn/stopForRestoreFn seams).

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// m11Backup writes a fake pre-update backup at the fixture's DB path.
func m11Backup(t *testing.T) string {
	t.Helper()
	bkp := preUpdateBackupPath()
	if err := os.WriteFile(bkp, []byte("PREUPDATE-DATA"), 0o600); err != nil {
		t.Fatal(err)
	}
	return bkp
}

// TestM11UnhealthyPathRestoresPreUpdateDB: the unhealthy path with a
// backup and a confirmed-stopped service must restore the DB from the
// backup, drop the (now redundant) backup, roll the binary back, and
// restart on the spawn-time bus — exit 0.
func TestM11UnhealthyPathRestoresPreUpdateDB(t *testing.T) {
	prev, dst := unhealthyWatchdogFixture(t)
	dbPath := os.Getenv("PULSEMON_DB")
	if err := os.WriteFile(dbPath, []byte("LIVE-DB"), 0o600); err != nil {
		t.Fatal(err)
	}
	bkp := m11Backup(t)

	var restarted []string
	oD, oP := detectRestart, performRestart
	oS, oStop := serviceStateFn, stopForRestoreFn
	detectRestart = func() string { return "" }
	performRestart = func(bus string, noBlock bool) error {
		restarted = append(restarted, bus)
		return nil
	}
	serviceStateFn = func(string) (string, error) { return "stopped", nil }
	stopForRestoreFn = func(string) error {
		t.Error("stopForRestoreFn must not run for a confirmed-stopped service")
		return nil
	}
	t.Cleanup(func() {
		detectRestart, performRestart = oD, oP
		serviceStateFn, stopForRestoreFn = oS, oStop
	})

	code := runWatchdog(prev, dst, "user", time.Second, 0)
	if code != 0 {
		t.Fatalf("exit = %d, want 0 (restore + rollback + restart all succeeded)", code)
	}
	if b, _ := os.ReadFile(dbPath); string(b) != "PREUPDATE-DATA" {
		t.Errorf("live DB = %q, want the restored pre-update snapshot", b)
	}
	if _, err := os.Stat(bkp); !os.IsNotExist(err) {
		t.Errorf("backup should be dropped after a successful restore (stat err = %v)", err)
	}
	if b, _ := os.ReadFile(dst); string(b) != "OLD" {
		t.Errorf("dst = %q, want OLD (rolled back)", b)
	}
	if len(restarted) != 1 || restarted[0] != "user" {
		t.Errorf("restarted = %v, want [user] (the spawn-time bus)", restarted)
	}
}

// TestM11UnhealthyPathKeepsBackupWhenRestoreImpossible: the service
// cannot be confirmed stopped (stop denied — the Windows VSA shape) —
// the backup must be KEPT (tightened to 0600) as the manual-restore
// anchor, the live DB untouched, and the binary rollback + restart still
// run.
//
// R1 follow-up (2026-12-10) inverted this pin's contract (was DROPPED):
// dropping interacted with M14's refuse-newer-schema guard — the binary
// rollback lands an OLD binary over a possibly forward-migrated DB, and
// with the backup gone the crash-loop has no recovery artifact. The kept
// copy adds no new exposure class (the live DB holds the same secrets in
// the same directory under the same ACL); 0600 keeps it owner-only.
func TestM11UnhealthyPathKeepsBackupWhenRestoreImpossible(t *testing.T) {
	prev, dst := unhealthyWatchdogFixture(t)
	dbPath := os.Getenv("PULSEMON_DB")
	if err := os.WriteFile(dbPath, []byte("LIVE-DB"), 0o600); err != nil {
		t.Fatal(err)
	}
	bkp := m11Backup(t)
	// Discriminator for the tighten-to-0600: start from a LOOSER mode so
	// the pin reds when the chmod is removed (the fixture writes 0600,
	// which would make a missing chmod invisible).
	if err := os.Chmod(bkp, 0o644); err != nil {
		t.Fatal(err)
	}

	var restarted []string
	oD, oP := detectRestart, performRestart
	oS, oStop := serviceStateFn, stopForRestoreFn
	detectRestart = func() string { return "" }
	performRestart = func(bus string, noBlock bool) error {
		restarted = append(restarted, bus)
		return nil
	}
	serviceStateFn = func(string) (string, error) { return "running", nil }
	stopForRestoreFn = func(string) error { return errors.New("stop denied (VSA integrity)") }
	t.Cleanup(func() {
		detectRestart, performRestart = oD, oP
		serviceStateFn, stopForRestoreFn = oS, oStop
	})

	code := runWatchdog(prev, dst, "user", time.Second, 0)
	if code != 0 {
		t.Fatalf("exit = %d, want 0 (the binary rollback + restart still run; only the DB restore was impossible)", code)
	}
	st, err := os.Stat(bkp)
	if err != nil {
		t.Fatalf("backup must be KEPT as the manual-restore anchor when the restore is impossible (stat err = %v)", err)
	}
	// The 0600 tighten is a POSIX contract: Go's os.Chmod on Windows maps
	// only the read-only bit, so stat reports 0666 regardless (Windows
	// secrets protection rides the ACL/icacls layer, out of this pin's
	// scope). The KEEP contract itself is platform-independent and is
	// asserted above (windows-triage-wave-2).
	if runtime.GOOS != "windows" {
		if perm := st.Mode().Perm(); perm != 0o600 {
			t.Errorf("kept backup mode = %o, want 0600 (the plaintext-secrets copy stays owner-only)", perm)
		}
	}
	if b, _ := os.ReadFile(dbPath); string(b) != "LIVE-DB" {
		t.Errorf("live DB = %q, want LIVE-DB untouched (no restore under a live writer)", b)
	}
	if b, _ := os.ReadFile(dst); string(b) != "OLD" {
		t.Errorf("dst = %q, want OLD (rolled back)", b)
	}
	if len(restarted) != 1 {
		t.Errorf("restarted = %v, want one restart attempt", restarted)
	}
}

// TestM11UnhealthyPathRestoreFailureExits1KeepsBackup: the service is
// confirmed stopped but restoreDatabaseFile fails (a non-empty dir at
// the -wal path — the m16 fail-before-rename trick): exit 1 (the box
// needs a human), the backup KEPT (the manual-restore anchor), the
// binary still rolled back.
func TestM11UnhealthyPathRestoreFailureExits1KeepsBackup(t *testing.T) {
	prev, dst := unhealthyWatchdogFixture(t)
	dbPath := os.Getenv("PULSEMON_DB")
	if err := os.WriteFile(dbPath, []byte("LIVE-DB"), 0o600); err != nil {
		t.Fatal(err)
	}
	bkp := m11Backup(t)
	walDir := dbPath + "-wal"
	if err := os.Mkdir(walDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(walDir, "frame"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}

	oD, oP := detectRestart, performRestart
	oS := serviceStateFn
	detectRestart = func() string { return "" }
	performRestart = func(string, bool) error { return nil }
	serviceStateFn = func(string) (string, error) { return "stopped", nil }
	t.Cleanup(func() { detectRestart, performRestart = oD, oP; serviceStateFn = oS })

	code := runWatchdog(prev, dst, "user", time.Second, 0)
	if code != 1 {
		t.Fatalf("exit = %d, want 1 (restore failed — the box needs a human)", code)
	}
	if _, err := os.Stat(bkp); err != nil {
		t.Errorf("backup must be KEPT for manual restore (stat err = %v)", err)
	}
	if b, _ := os.ReadFile(dst); string(b) != "OLD" {
		t.Errorf("dst = %q, want OLD (the binary rollback still runs)", b)
	}
}

// TestM11EarlyExitDropsPreUpdateBackup: the old-PID wait times out (the
// spawning server never died — the exact shape a failed performRestart
// produces): exit 1, the stranded backup dropped, the binary untouched
// (its health is not the new one's).
func TestM11EarlyExitDropsPreUpdateBackup(t *testing.T) {
	prev, dst := unhealthyWatchdogFixture(t)
	bkp := m11Backup(t)
	cmd := exec.Command("sleep", "30")
	if err := cmd.Start(); err != nil {
		t.Skipf("cannot spawn sleep: %v", err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _, _ = cmd.Process.Wait() })
	oT := wdOldProcTimeout
	wdOldProcTimeout = 150 * time.Millisecond
	t.Cleanup(func() { wdOldProcTimeout = oT })

	code := runWatchdog(prev, dst, "user", time.Second, cmd.Process.Pid)
	if code != 1 {
		t.Fatalf("exit = %d, want 1 (old server still alive)", code)
	}
	if _, err := os.Stat(bkp); !os.IsNotExist(err) {
		t.Errorf("early exit must drop the stranded backup (stat err = %v)", err)
	}
	if b, _ := os.ReadFile(dst); string(b) != "NEW" {
		t.Errorf("dst = %q, want NEW untouched (the early exit never touches the binary)", b)
	}
}

// TestM11HandleUpdateKeepsLocksUntilRestartSucceeds pins the handler
// side at source level (handleUpdate is an HTTP handler wired to the
// full install machinery — the behavioral surface is the watchdog, and
// the lock invariant it depends on is the contract): keepLocks must
// flip on a successful restart dispatch, the deferred unlocks must be
// guarded by it, and the FAILED-restart branch must drop the safety
// copy (this server keeps serving — no watchdog can ever run).
func TestM11HandleUpdateKeepsLocksUntilRestartSucceeds(t *testing.T) {
	api := readSource(t, "update_api.go")
	if !strings.Contains(api, "keepLocks = true") {
		t.Error("handleUpdate must set keepLocks = true after a successful performRestart dispatch")
	}
	if n := strings.Count(api, "if !keepLocks"); n != 1 {
		t.Errorf("the deferred lockFile close must be guarded by keepLocks exactly once (found %d guards, want 1 — the flock; updateMu is released at handler return because the flock already blocks every re-entry path)", n)
	}
	if strings.Contains(api, "defer lockFile.Close()") {
		t.Error("update_api.go still defers a bare lockFile.Close() — the flock must survive a --no-block dispatch until process exit (M11)")
	}
	iFail := strings.Index(api, "update restart failed after install")
	if iFail < 0 {
		t.Fatal("performRestart-failure branch not found")
	}
	if seg := api[iFail : iFail+700]; !strings.Contains(seg, "removeStalePreUpdateBackup()") {
		t.Error("the failed-restart branch must drop the stranded safety copy (M11)")
	}
}

// TestM11VerifierOutcomeGatesExitCode pins the verifier's bool return
// and its call-site gate: a restore/rollback failure must exit 1, every
// failure path must return false, and both early exits must drop the
// stranded backup.
func TestM11VerifierOutcomeGatesExitCode(t *testing.T) {
	wdb := readSource(t, "update_watchdog.go")
	if !strings.Contains(wdb, "func verifySensorsIntactWatchdog(db *store.Store, prevBin, dstBin, bus string) bool") {
		t.Error("verifySensorsIntactWatchdog must return bool (M11)")
	}
	if !strings.Contains(wdb, "if !verifySensorsIntactWatchdog(db, prev, dst, bus)") {
		t.Error("runWatchdog must gate its exit code on the verifier's outcome (M11)")
	}
	for _, anchor := range []string{"still alive after", "watchdog: update lock:"} {
		i := strings.Index(wdb, anchor)
		if i < 0 {
			t.Fatalf("early-exit anchor %q not found", anchor)
		}
		if seg := wdb[i : i+500]; !strings.Contains(seg, "removeStalePreUpdateBackup()") {
			t.Errorf("early exit %q does not drop the stranded backup (M11)", anchor)
		}
	}
	for _, anchor := range []string{
		`logLine("cannot stop the running service`,
		`logLine("refusing DB restore`,
		`logLine("DATABASE RESTORE FAILED`,
		`logLine("BINARY ROLLBACK FAILED`,
	} {
		i := strings.Index(wdb, anchor)
		if i < 0 {
			t.Fatalf("verifier failure anchor %q not found", anchor)
		}
		if seg := wdb[i : i+400]; !strings.Contains(seg, "return false") {
			t.Errorf("verifier failure path %q does not return false (M11)", anchor)
		}
	}
}
