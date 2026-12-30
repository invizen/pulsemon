package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"pulsemon/internal/store"
	"strconv"
	"strings"
	"time"
)

// runWatchdog is the detached post-restart guardian for the API's
// auto-restart path (I2): the server process dies WITH
// the service restart it triggers, so without a watchdog a broken new
// binary stays broken with no one to roll it back. The watchdog polls the
// same healthz targets the CLI uses (accepting ok OR degraded — see
// healthzPayloadOK), and on failure restores <prev> over <dst> and restarts
// the service.
//
// Exit codes: 0 = the new binary is healthy, or a rollback (and, when one
// was owed, the pre-update DB restore) completed successfully; 1 = the
// self-heal failed or could not complete (the box needs a human).
func runWatchdog(prev, dst, bus string, timeout time.Duration, oldPid int) int {
	if prev == "" || dst == "" {
		uErr("watchdog: --prev and --dst are required")
		return 1
	}
	// Guard order. The spawning server holds the update
	// flock until its own death (the restart we are guarding), and its
	// healthz answers with a VALID payload while it is still up. So the
	// old order — lock once, then poll — failed both ways: the single
	// LOCK_NB acquisition hit EWOULDBLOCK while the server was alive and
	// the watchdog exited 1 instantly (no guardian at all, silently:
	// detachSpawn nils stdio), and any fix that kept polling while the old
	// process lived would misread the OLD server as a healthy restart.
	// Therefore: wait for the old PID to exit, THEN acquire the lock (with
	// retries bounded to lockRetryBudget), THEN poll healthz.
	if oldPid > 0 && !waitForProcessExit(oldPid, wdOldProcTimeout) {
		uErr("watchdog: old server process " + strconv.Itoa(oldPid) +
			" still alive after " + wdOldProcTimeout.String() + "; exiting without touching the binary (its health is not the new one's)")
		// early exit — the spawning server never died (its restart
		// failed or hung), so no consumer will ever run: drop the safety
		// copy instead of stranding a full plaintext DB copy on disk.
		removeStalePreUpdateBackup()
		return 1
	}
	lockDeadline := time.Now().Add(lockRetryBudget)
	var lockFile *os.File
	for {
		var err error
		lockFile, err = acquireUpdateLock()
		if err == nil {
			break
		}
		if !errors.Is(err, errUpdateLockHeld) || !time.Now().Before(lockDeadline) {
			uErr("watchdog: update lock: " + err.Error())
			// same dead end as the old-PID timeout — this watchdog
			// will not run, so the safety copy must not be stranded.
			// (If a concurrent update holds the lock it writes its own
			// backup atomically; the worst case here is a skipped later
			// verification, never a wrong restore.)
			removeStalePreUpdateBackup()
			return 1
		}
		time.Sleep(200 * time.Millisecond)
	}
	defer lockFile.Close()

	// healthz is answered from a READ-ONLY handle — the service is
	// mid-activation (InitSchema holds the write lock for seconds) and a
	// read-write open here would block until the lock clears. Fail-open:
	// the watchdog's health check falls back to the default port (the
	// documented read-only-open contract).
	//
	// M17-4: a TRANSIENT BUSY-family open failure used to fall through
	// to the nil fallback silently: healthzTargets then lost the custom
	// listener_https_port and probed the default port, falsely rolling
	// back a HEALTHY custom-port TLS update. Retry BUSY codes briefly;
	// any other open error — a genuinely missing/corrupt DB — keeps the
	// documented fail-open (nil db + default targets).
	db, dbErr := openHealthzDB()
	for attempts := 0; db == nil && dbErr != nil && isSqliteBusyErr(dbErr) && attempts < openHealthzDBRetryLimit; attempts++ {
		time.Sleep(openHealthzDBRetryDelay)
		db, dbErr = openHealthzDB()
	}
	// M17-4: ONE poll answers healthz AND the sensor count
	// (waitSensorCount subsumes waitHealthyWithTimeout — same targets,
	// same payload check, plus the count). The old shape polled
	// healthz here and counted again INSIDE the verifier: a service
	// dying between the two polls made the verifier's !ok branch return
	// true — "the unhealthy path owns it" — with execution already past
	// the unhealthy branch, exiting 0 with no rollback and stranding
	// .preupdate. With the combined wait, an unanswered service lands
	// in the unhealthy branch below (restore + rollback), which is the
	// correct adjudication.
	//
	// Healthy is not the same as intact: the v1.1.19->v1.1.20 incident
	// left a HEALTHY service with its sensors wiped — the verifier is
	// the belt-and-suspenders check (DB restore + binary rollback if
	// the live sensor count dropped below the pre-update one), and it
	// reports its own outcome (a restore or rollback failure exits 1,
	// the box needs a human, instead of a silent 0).
	liveCount, ok, detail := restartSensorWait(db, timeout)
	if ok {
		uInfo("watchdog: service is healthy after restart (" + detail + ")")
		if !verifySensorsIntactWatchdog(db, prev, dst, bus, liveCount) {
			return 1
		}
		return 0
	}
	uErr("watchdog: service not healthy after restart (" + detail + "); restoring " + prev)
	if db != nil {
		db.Close()
	}
	// the unhealthy path must not strand pulsemon.db.preupdate
	// (a full plaintext copy of the DB secrets) silently, and rolling
	// the binary back over a DB the broken release migrated forward can
	// crash-loop the rolled-back binary. When a backup exists, restore
	// it under the same confirmed-stopped contract the verifier uses
	// (stop if needed, then re-read the state — a restore under a live
	// writer corrupts data). When the restore is IMPOSSIBLE, the backup
	// is KEPT (tightened to 0600) as the manual-restore anchor —
	// adjudicated: dropping it interacted with the
	// refuse-newer-schema guard (rolled-back OLD binary + forward-
	// migrated DB + no backup = crash-loop with no recovery artifact);
	// the same secrets already live in the live DB in the same
	// directory under the same ACL, so the kept copy adds no new
	// exposure class. The binary rollback + restart below run in every
	// case (the known-good binary is the best available state); an
	// incomplete DB restore exits 1.
	restoreIncomplete := false
	bkp := preUpdateBackupPath()
	if _, serr := os.Stat(bkp); serr == nil {
		state, sErr := serviceStateFn(bus)
		if state == "running" || state == "pending" {
			// A live (or in-transition) process may hold the DB: stop
			// it first. A denied stop falls into the confirmed-stopped
			// re-check below (the Windows VSA lacks SERVICE_STOP).
			_ = stopForRestoreFn(bus)
			state, sErr = serviceStateFn(bus)
		}
		if state == "stopped" && sErr == nil {
			if err := restoreDatabaseFile(bkp, healthzDBPath()); err != nil {
				uErr("watchdog: DATABASE RESTORE FAILED — restore " + bkp + " over the data DB manually (the backup was kept for that)")
				restoreIncomplete = true
			} else {
				uInfo("watchdog: pre-update database restored from " + bkp)
				// The live DB now IS the backup's content: drop the
				// redundant plaintext-secrets copy. (The verifier keeps
				// its copy as a manual re-restore anchor; here the
				// restore SUCCEEDED and the known-good pair is live.)
				if rerr := os.Remove(bkp); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
					uWarn("watchdog: restored pre-update backup " + bkp + " could not be removed: " + rerr.Error())
				}
			}
		} else {
			why := "state=" + strconv.Quote(state)
			if sErr != nil {
				why += ", err=" + sErr.Error()
			}
			// KEEP + loud log (see the block comment):
			// no restore under a live writer, but the copy stays as
			// the operator's recovery anchor — the rolled-back binary
			// may refuse a forward-migrated schema and this is
			// then the only artifact that matches it.
			uErr("watchdog: cannot confirm the service is stopped (" + why + ") — KEPT the pre-update backup " + bkp + " (0600) as the manual-restore anchor instead of restoring under a live writer; if the rolled-back binary refuses the database schema, stop the service and restore " + bkp + " over the data DB manually")
			// The owed DB restore could not be completed safely.
			// History: docs/DECISIONS.md → m17-watchdog-restore-exit-contract
			restoreIncomplete = true
			if cerr := os.Chmod(bkp, 0o600); cerr != nil {
				uWarn("watchdog: could not tighten the kept pre-update backup " + bkp + " to 0600: " + cerr.Error())
			}
		}
	}
	if err := rollbackBinaryFile(prev, dst); err != nil {
		uErr("watchdog: rollback failed: " + err.Error())
		return 1
	}
	uInfo("watchdog: previous binary restored to " + dst)
	// The SPAWN-TIME bus is authoritative for this restart: a broken
	// binary has crashed the service into activating/failed, where
	// detectRestart() (systemctl is-active) reports "" and a
	// detect-only restart would be skipped, leaving the monitor dead.
	// Detection is the fallback for a watchdog spawned without --bus
	// (an older version, or a manual run) — detection as the safe default.
	restartBus := bus
	if restartBus == "" {
		restartBus = detectRestart()
	}
	if restartBus != "" {
		// Blocking restart: the watchdog is an EXTERNAL process
		// (own scope cgroup on systemd hosts), not the service itself,
		// and it holds the update flock across this call — the restart
		// is confirmed complete before the lock is released, so a
		// concurrent CLI update cannot interleave with it. History:
		// docs/DECISIONS.md → m8-noblock-only-in-process.
		if err := performRestart(restartBus, false); err != nil {
			uErr("watchdog: restart after rollback failed: " + err.Error())
			return 1
		}
		uInfo("watchdog: service restarted with the previous binary")
	}
	if restoreIncomplete {
		// the DB restore was owed and failed — the box needs a
		// human (the binary rollback still ran; see the message above).
		return 1
	}
	return 0
}

// stopForRestoreFn stops the running service before the watchdog restores
// the pre-update DB and rolls the binary back: a live process must not have
// the DB open (the restore removes -wal/-shm and rewrites the file) nor be
// holding the binary image. Platform default (Linux): systemctl stop on the
// SPAWN-TIME bus (the bus the watchdog was launched with — re-detecting
// via detectRestartSystemd() reports "" for every transitional state, so a
// mid-activating/deactivating service was undetectable and the stop
// refused; the spawn-time bus is the one the service actually runs on).
// Windows overrides this in update_windows.go (SCM stop — best-effort for
// the VSA). Tests stub it.
var stopForRestoreFn = func(bus string) error {
	if bus == "" {
		return fmt.Errorf("no service bus known — refusing to stop a service we cannot address")
	}
	args := []string{"stop", "pulsemon"}
	if bus == "user" {
		args = append([]string{"--user"}, args...)
	}
	ctx, cancel := context.WithTimeout(context.Background(), restartTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, systemctlPath(), args...)
	// User-bus systemctl needs XDG_RUNTIME_DIR when the caller lacks it
	// (lingering user units). History: docs/DECISIONS.md →
	// user-bus-env-all-sites.
	if bus == "user" {
		cmd.Env = userBusEnv(cmd.Env)
	}
	cmd.WaitDelay = 2 * time.Second
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("stop pulsemon (%s bus): %v: %s", bus, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// serviceStateFn reports the live service state: "running", "stopped",
// "pending", or "" with an error. The watchdog's data-restore path must
// know whether a live process is holding the DB open BEFORE it rewrites
// the file (a restore under a live writer corrupts the data). Platform
// default (Linux): systemctl is-active on the SPAWN-TIME bus (the bus the
// watchdog was launched with). The pre-fix version re-detected the bus
// via detectRestartSystemd(), which exits non-zero for EVERY non-active
// state — so a service mid-activating/deactivating (both holding the DB:
// InitSchema, WAL flush) detected as "no bus" and was reported "stopped",
// letting the restore overwrite a live DB; a wedged/timeout bus did the
// same. Windows overrides in update_windows.go (SCM QueryServiceStatus
// with the VSA's proven query right — its START/STOP are integrity-denied,
// so the state is the only reliable signal of who holds the DB). Tests
// stub it.
//
// The contract is FAIL CLOSED: only a confirmed "inactive"/"failed" reads
// as "stopped". Transitional states read as "pending" (stop-first, then a
// confirmed-stopped re-check is required), and an unknown bus, empty
// output, timeout, or unrecognized state is "" + err — never "stopped".
var serviceStateFn = func(bus string) (string, error) {
	if bus == "" {
		// No spawn-time bus: we cannot address the service, so we cannot
		// confirm the DB is unheld. The watchdog's parent (the running
		// server) holds the DB open in every environment where the bus
		// is undetectable (non-systemd/Docker, a wedged bus, a service
		// mid-transition) — refuse, don't guess.
		return "", fmt.Errorf("no service bus known — cannot confirm the DB is unheld")
	}
	args := []string{"is-active", "pulsemon"}
	if bus == "user" {
		args = append([]string{"--user"}, args...)
	}
	ctx, cancel := context.WithTimeout(context.Background(), activeTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, systemctlPath(), args...)
	// User-bus systemctl needs XDG_RUNTIME_DIR when the caller lacks it
	// (lingering user units). History: docs/DECISIONS.md →
	// user-bus-env-all-sites.
	if bus == "user" {
		cmd.Env = userBusEnv(cmd.Env)
	}
	cmd.WaitDelay = 2 * time.Second
	out, err := cmd.CombinedOutput()
	state := strings.TrimSpace(string(out))
	// is-active exits non-zero for every non-active state but still
	// prints it: trust the printed state over the exit code.
	switch state {
	case "active":
		return "running", nil
	case "inactive", "failed":
		return "stopped", nil
	case "activating", "deactivating", "reloading":
		// Transitional: the process is (de)initializing and may hold the
		// DB open. "pending" makes the restore path stop-first and then
		// require a CONFIRMED stopped before the file is touched.
		return "pending", nil
	case "":
		// Empty output = timeout / wedged bus: no state at all.
		return "", fmt.Errorf("systemctl is-active (%s bus): no state (timeout?)", bus)
	default:
		return "", fmt.Errorf("systemctl is-active (%s bus): %v: %q", bus, err, state)
	}
}

// restartSensorWait is a seam over waitSensorCount so the verifier's test
// can stub it (a unit test must not poll a real port).
var restartSensorWait = func(db *store.Store, timeout time.Duration) (int, bool, string) {
	return waitSensorCount(db, timeout)
}

// restoreDatabaseFile replaces the live DB with a copy of backup (a
// consistent VACUUM INTO snapshot). The service is STOPPED when this runs,
// so nobody has the DB open. The copy is STREAMED to a temp file in the
// live file's directory (never read wholesale into RAM — the backup is
// hundreds of MB at the declared fleet) and fsynced + closed BEFORE any
// live -wal/-shm is removed or the live file is renamed into place: a
// copy/disk-full failure leaves the live WAL data intact instead of
// destroyed by a premature deletion, and the rename is atomic (the live
// path sees the old file whole or the new one whole, never a prefix).
// The live -wal/-shm files belong to the live DB's last session and must
// not replay over the restored file, so they are removed only after the
// staged temp file is complete and synced. The .preupdate backup survives
// either way.
func restoreDatabaseFile(backup, live string) error {
	// Preserve the live DB's owner across the rename. A sudo restore must not
	// leave the non-root service with a root-owned database it cannot open.
	wantUID, wantGID, haveOwner := binaryOwner(live)
	// Stage the copy completely (stream + Chmod + Sync + Close) BEFORE
	// touching the live -wal/-shm or the live file: a copy/disk-full error
	// must leave the live WAL data intact, not destroyed by a premature
	// deletion. Same-directory temp + atomic rename is what makes the swap
	// atomic: the live path sees the old file whole or the new one whole.
	src, err := os.Open(backup)
	if err != nil {
		return err
	}
	defer src.Close()
	tmp, err := os.CreateTemp(filepath.Dir(live), ".pulsemon-restore-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	// Every early return must Close before the deferred Remove runs: on
	// Windows an open handle makes the Remove a sharing violation and the
	// staged copy (a full DB with secrets) leaks.
	closed := false
	defer func() {
		if !closed {
			_ = tmp.Close()
		}
		_ = os.Remove(tmpName) // no-op after a successful rename
	}()
	if _, err = io.Copy(tmp, src); err != nil {
		return err
	}
	if err = tmp.Chmod(0o600); err != nil {
		return err
	}
	if haveOwner {
		if err = tmp.Chown(int(wantUID), int(wantGID)); err != nil {
			return fmt.Errorf("chown restored db: %w", err)
		}
	}
	if err = tmp.Sync(); err != nil {
		return err
	}
	closed = true
	// Checked against its OWN error — the previous shape tested the prior
	// step's (always-nil) result and swallowed flush/close failures.
	if cerr := tmp.Close(); cerr != nil {
		return cerr
	}
	// The staged temp file is complete and synced — only now may the live
	// -wal/-shm be removed (they replay over the snapshot otherwise) and the
	// temp file renamed into place.
	// Removal failures are fatal BEFORE the rename: a surviving
	// -wal would replay stale frames over the restored DB on the next
	// open. ErrNotExist is the normal case (no sidecars) and passes.
	if err := os.Remove(live + "-wal"); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove %s-wal before restore: %w", live, err)
	}
	if err := os.Remove(live + "-shm"); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove %s-shm before restore: %w", live, err)
	}
	return os.Rename(tmpName, live)
}

// verifySensorsIntactWatchdog is the post-restart data-integrity check the
// watchdog runs on the HEALTHY path (the belt-and-suspenders half of the
// self-update): the update wrote pulsemon.db.preupdate (a VACUUM INTO
// snapshot) BEFORE swapping the binary, so now that the service is back
// up, compare the live sensor count against the pre-update one. A
// shortfall means the update lost sensor data (the v1.1.19->v1.1.20
// "sensors wiped" incident: the binary swap raced a schema migration and
// the new schema lost rows). The only self-heal is restoring the pre-
// update DB and rolling the binary back to the known-good pair, then
// bringing the service up on it.
//
// It runs while the watchdog HOLDS the update lock (runWatchdog acquired
// it), so it cannot race the unhealthy-path rollback.
//
// SAFETY: the service is RUNNING when this runs (it answered healthz). A
// DB restore under a live writer corrupts the data, so the restore only
// proceeds when the service is stopped: a stopped service (the crash-loop
// case) is restored directly; a running service is stopped first, and a
// stop that is DENIED (the Windows VSA lacks SERVICE_STOP —
// integrity-enforced, see update_windows.go) means nothing is touched and
// the log carries exact manual-restore instructions. The data is safe in
// the backup either way.
//
// The watchdog is detached (no console, no inherited pipes), so uInfo/uErr
// would vanish: every finding also goes to pulsemon-watchdog.log next to
// the DB — the operator's only post-mortem record.
//
// the return value is the self-heal's outcome — false when a DB
// restore or binary rollback FAILED or could not proceed (stop denied,
// state unconfirmed): runWatchdog then exits 1 (the box needs a human).
// Clean skips (no backup, empty baseline, intact sensors) and completed
// self-heals return true. (M17-4: the live count arrives from the
// caller's combined waitSensorCount poll — an unanswered service never
// reaches the verifier; runWatchdog's unhealthy branch owns it.)
func verifySensorsIntactWatchdog(db *store.Store, prevBin, dstBin, bus string, liveCount int) bool {
	// Close the live handle on every exit path (the healthy path's restore
	// closes it even earlier, right after the live count is in hand, so the
	// -wal/-shm deletion and rename are not blocked by a live handle).
	if db != nil {
		defer db.Close()
	}
	dbPath := healthzDBPath()
	backup := filepath.Join(filepath.Dir(dbPath), "pulsemon.db.preupdate")
	logLine := func(format string, a ...any) {
		// Go forbids extra fixed args alongside a `s...` expansion (the
		// expansion must supply the ENTIRE variadic tail), so the
		// timestamp rides in the slice.
		args := append([]any{time.Now().Format(time.RFC3339)}, a...)
		line := fmt.Sprintf("%s watchdog: "+format+"\n", args...)
		f, err := os.OpenFile(filepath.Join(filepath.Dir(dbPath), "pulsemon-watchdog.log"),
			os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			return
		}
		defer f.Close()
		_, _ = f.WriteString(line)
	}

	if _, err := os.Stat(backup); err != nil {
		logLine("no pre-update backup at %s — sensor verification skipped", backup)
		return true
	}
	// Read-only: the verifier must never write to the safety copy, and a
	// read-write open would set journal_mode(WAL) and strand -wal/-shm
	// sidecars beside the snapshot (see store.NewStoreReadOnly).
	bst, err := store.NewStoreReadOnly(backup)
	if err != nil {
		logLine("cannot open pre-update backup (%v) — sensor verification skipped", err)
		return true
	}
	want, err := bst.SensorCount()
	bst.Close()
	if err != nil {
		logLine("cannot count sensors in pre-update backup (%v) — sensor verification skipped", err)
		return true
	}
	if want == 0 {
		logLine("no sensors in the pre-update backup — nothing to verify")
		// The backup is a full DB copy (secrets included) and this is
		// the healthy path's terminal point: nothing will consume it
		// An empty baseline carries no restore value anyway.
		if err := os.Remove(backup); err != nil && !errors.Is(err, os.ErrNotExist) {
			logLine("note: unused pre-update backup %s could not be removed (%v)", backup, err)
		}
		return true
	}

	// M17-4: the live sensor count arrives as a parameter from the
	// caller's combined waitSensorCount poll — the old internal
	// restartSensorWait here was the SECOND poll that let a service
	// dying between the two return "the unhealthy path owns it" PAST
	// the unhealthy branch (exit 0, no rollback, stranded .preupdate).
	// Close the live handle before the service can be stopped and the
	// staged backup renamed over the live path: a live handle makes the
	// -wal/-shm deletion and the rename fail on Windows (sharing violation)
	// and lets the deferred checkpoint on Linux target the unlinked inode.
	if db != nil {
		db.Close()
	}
	rest, reason := sensorRestoreDecision(liveCount, want, true)
	if !rest {
		logLine("sensors intact: %s", reason)
		// The update is VERIFIED: this snapshot has served its purpose, so
		// remove it. A surviving backup is the stale-baseline trap — months
		// later the operator may legitimately delete sensors, and a future
		// watchdog comparing the lower live count against THIS months-old
		// snapshot would declare data loss and restore it, wiping the
		// intervening months of config, users and history. The next update
		// writes a fresh snapshot atomically (BackupTo renames into place).
		if err := os.Remove(backup); err != nil {
			logLine("note: verified pre-update backup %s could not be removed (%v) — the next update replaces it atomically", backup, err)
		}
		return true
	}
	logLine("DATA LOSS after update: %s — restoring the pre-update DB and the previous binary", reason)

	// The restore is safe ONLY against a confirmed-stopped service: a
	// live (or transitional) process holds the DB open, and
	// restoreDatabaseFile removes -wal/-shm and renames over the file.
	state, sErr := serviceStateFn(bus)
	if state != "stopped" {
		if state == "running" || state == "pending" {
			// A live (or in-transition) process may hold the DB: stop
			// it first.
			if err := stopForRestoreFn(bus); err != nil {
				logLine("cannot stop the running service to restore the database (%v) — MANUAL ACTION REQUIRED: stop the pulsemon service, replace the data DB with the backup at %s, replace the service binary with %s, then start the service", err, backup, prevBin)
				return false
			}
		}
		// After a stop (or on any non-stopped state, undeterminable
		// ones included) the state must be CONFIRMED stopped before the
		// file is touched: systemctl stop returns only once the unit is
		// fully down, so a clean stop re-reads as "inactive" — anything
		// else means a writer may still be alive.
		state, sErr = serviceStateFn(bus)
		if sErr != nil || state != "stopped" {
			logLine("refusing DB restore: service state=%q err=%v — a live service would hold the DB open, so nothing was restored; check the pulsemon service, then restore the DB from %s and the binary from %s if needed", state, sErr, backup, prevBin)
			return false
		}
	}
	// state == "stopped" (confirmed): no live writer; safe to restore.
	if err := restoreDatabaseFile(backup, dbPath); err != nil {
		logLine("DATABASE RESTORE FAILED: %v — restore %s over the data DB manually", err, backup)
		return false
	}
	logLine("pre-update database restored from %s", backup)
	if err := rollbackBinaryFile(prevBin, dstBin); err != nil {
		logLine("BINARY ROLLBACK FAILED: %v — replace the service binary with %s manually", err, prevBin)
		return false
	}
	logLine("previous binary restored to %s", dstBin)
	// The SPAWN-TIME bus is authoritative here too: the service was just
	// stopped for the restore, so detectRestart() (is-active) reports ""
	// and a detect-only restart would hit the SYSTEM bus without --user —
	// failing on every user-bus install.
	restartBus := bus
	if restartBus == "" {
		restartBus = detectRestart()
	}
	if restartBus == "" {
		// A CLEAN stop does not trigger recovery actions (systemd
		// Restart=on-failure and SCM `sc failure` both stay quiet
		// after a clean stop) — returning true here exited 0 with
		// the monitor permanently down. Flag manual intervention.
		// History: docs/DECISIONS.md ->
		// m-batch-20261214-m21-restore-restart-false.
		logLine("no service bus known (none passed and none detected) — start the pulsemon service manually on the restored pair")
		return false
	}
	// Blocking restart: external process — the restart is confirmed
	// complete before the watchdog exits (and before the flock drops).
	// History: docs/DECISIONS.md → m8-noblock-only-in-process.
	if err := performRestart(restartBus, false); err != nil {
		// Same reasoning as the no-bus path above: the service is
		// STOPPED (we stopped it for the restore) and the restart
		// failed — recovery actions do not fire after a clean stop.
		// Exit 1 so systemd/journal flags manual intervention.
		// History: docs/DECISIONS.md ->
		// m-batch-20261214-m21-restore-restart-false.
		logLine("restart after restore: %v — start the pulsemon service manually on the restored pair", err)
		return false
	}
	logLine("service restarted on the restored database and previous binary")
	return true
}

// wdOldProcTimeout bounds the watchdog's wait for the SPAWNING server
// process to exit. runServer's structural worst-case clean shutdown sums
// to ~25s (5s HTTP drain + 10s worker + 5s maint sched + 3s alert
// pre-drain + 2s cleanup drain) PLUS the db.Close() WAL checkpoint, so
// 20s could abort a slow-but-clean shutdown, drop .preupdate, and leave
// the new binary unguarded. 45s matches the Windows value and
// reexecBindDeadline. lockRetryBudget bounds the wait for the update
// flock to be released by that dying server. Both are vars so tests can
// shrink them. History: docs/DECISIONS.md -> m-batch-20261214-m24-wdtimeout.
var (
	wdOldProcTimeout = 45 * time.Second
	// M17-4: the BUSY-family openHealthzDB retry budget — the startup
	// migration lock can outlive the initial open, and a nil-DB fallback
	// there silently loses the custom listener_https_port (a false
	// rollback of a healthy custom-port TLS update). Shrinkable for
	// tests; only SQLITE_BUSY-family codes retry (isSqliteBusyErr).
	openHealthzDBRetryLimit = 20
	openHealthzDBRetryDelay = 500 * time.Millisecond
	lockRetryBudget         = 10 * time.Second
)

// waitForProcessExit reports whether pid exited within timeout.
func waitForProcessExit(pid int, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for {
		if processGone(pid) {
			return true
		}
		if !time.Now().Before(deadline) {
			return false
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// watchdogTimeout is the health-poll budget for the restart watchdog,
// overridable via PULSEMON_WATCHDOG_TIMEOUT (Go duration, clamped to
// 5s..5m, invalid values warn and keep the 30s default). The hardcoded 30s
// can roll back a WORKING update on an
// install whose startup work — InitSchema, warmStats — legitimately takes
// longer on a very large DB; the operator can widen the window without a
// code change.
func watchdogTimeout() time.Duration {
	const def = 30 * time.Second
	v := os.Getenv("PULSEMON_WATCHDOG_TIMEOUT")
	if v == "" {
		return def
	}
	d, err := time.ParseDuration(v)
	if err != nil || d < 5*time.Second || d > 5*time.Minute {
		uWarn("ignoring invalid PULSEMON_WATCHDOG_TIMEOUT " + strconv.Quote(v) + " (want a Go duration between 5s and 5m0s) — using " + def.String())
		return def
	}
	return d
}

// watchdogSpawnTimeout bounds the synchronous systemd-run spawn: a wedged
// D-Bus/systemd-run must not hang handleUpdate (it holds updateMu + the
// update flock) and starve performRestart after the client already got
// its 202.
// History: docs/DECISIONS.md -> m-batch-20261214-m20-bounded-spawn.
var watchdogSpawnTimeout = 15 * time.Second

// spawnUpdateWatchdog detaches `pulsemon update --watchdog ...` (I2) so the
// API's auto-restart path keeps a guardian after this process dies. The
// watchdog polls healthz and rolls back to <exe>.prev if the new binary
// never comes up. --old-pid is us: the watchdog must not lock-acquire or
// health-poll until THIS process is gone.
//
// bus is the systemd bus detectRestart reported ("user"/"system"): on
// systemd the watchdog is spawned through `systemd-run` as a transient
// .service unit so it lives in its own cgroup — a plain detach (Setsid)
// keeps it inside pulsemon.service's cgroup, where KillMode=control-group
// (the default) kills it with the service on the very restart it was
// guarding. (The transient unit is NOT a --scope — see
// buildWatchdogCommand.)
func spawnUpdateWatchdog(exe, bus string) (func(), error) {
	// A UNIQUE unit name per spawn: an orphaned watchdog (performRestart
	// failed — this process lives on) waits out its old-PID timeout and
	// then removes .preupdate; a LATER update's fresh backup would be
	// that removal's target. A named unit lets the caller stop THIS
	// watchdog when the restart does not proceed.
	// History: docs/DECISIONS.md -> m-batch-20261214-m26-orphanwatchdog.
	unit := fmt.Sprintf("pulsemon-watchdog-%d-%d", os.Getpid(), time.Now().UnixNano())
	cmd := buildWatchdogCommand(exe, bus, unit)
	// systemd-run --no-block exits as soon as the transient unit's
	// start job is queued, so run it SYNCHRONOUSLY: dispatch is
	// complete when Run returns. The old Start() returned before
	// systemd-run had the unit registered at all, and an immediate
	// performRestart could SIGTERM the not-yet-detached watchdog
	// The plain (non-systemd) command IS the long-running
	// watchdog and must stay detached.
	if run := systemdRunPath(); run != "" && cmd.Path == run {
		// Bounded: every other systemctl call in the updater uses
		// CommandContext + WaitDelay; this one was the unbounded
		// exception (bare Run()). History: docs/DECISIONS.md ->
		// m-batch-20261214-m20-bounded-spawn.
		ctx, cancel := context.WithTimeout(context.Background(), watchdogSpawnTimeout)
		defer cancel()
		bcmd := exec.CommandContext(ctx, cmd.Path, cmd.Args[1:]...)
		// The re-wrap starts from a FRESH Cmd: buildWatchdogCommand's
		// userBusEnv injection rides on cmd.Env and dies here unless
		// copied — a lingering user unit spawning without
		// XDG_RUNTIME_DIR fails before any watchdog exists. History:
		// docs/DECISIONS.md → user-bus-env-all-sites.
		bcmd.Env = cmd.Env
		bcmd.WaitDelay = 2 * time.Second
		if err := bcmd.Run(); err != nil {
			return nil, err
		}
		return watchdogUnitStopper(unit, bus), nil
	}
	if err := detachSpawn(cmd); err != nil {
		return nil, err
	}
	// Plain detach: no unit to stop — kill the process directly.
	// detachSpawn has started cmd by the time it returns, so
	// cmd.Process is set.
	return func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
			// r-watchdog-reap: Kill without Wait leaves a <defunct>
			// zombie until this process exits (the stopper runs after
			// a failed performRestart — exactly when the parent lives
			// on). detachSpawn only Starts, so this Wait is the sole
			// reaper; run it off the stopper's path so the caller is
			// not blocked on the child's exit.
			go func() { _ = cmd.Wait() }()
		}
	}, nil
}

// watchdogUnitStopper stops a spawned transient unit best-effort:
// bounded like every other systemctl call in the updater, and a
// failure only means the orphan times out on its own (the old shape).
func watchdogUnitStopper(unit, bus string) func() {
	return func() {
		args := []string{"stop", unit}
		if bus == "user" {
			args = append([]string{"--user"}, args...)
		}
		ctx, cancel := context.WithTimeout(context.Background(), watchdogSpawnTimeout)
		defer cancel()
		// M17-1: systemctlPath(), not a bare "systemctl" — the
		// resolveSystemctl lookup keeps the $PATH-hijack protection the
		// restart paths have, and a test's fake-systemctl seam cannot be
		// bypassed by a host binary on PATH.
		c := exec.CommandContext(ctx, systemctlPath(), args...)
		// User-bus systemctl needs XDG_RUNTIME_DIR when the caller lacks
		// it. History: docs/DECISIONS.md → user-bus-env-all-sites.
		if bus == "user" {
			c.Env = userBusEnv(c.Env)
		}
		c.WaitDelay = 2 * time.Second
		if err := c.Run(); err != nil {
			fmt.Fprintf(os.Stderr, "pulsemon: stopping watchdog unit %s: %v\n", unit, err)
		}
	}
}

// buildWatchdogCommand returns the command that spawns the detached
// watchdog, factored out of spawnUpdateWatchdog so the spawn contract is
// testable without starting a process. Two invariants:
//
//  1. It executes <exe>.prev when that file exists — the binary at <exe>
//     is the one we JUST installed, i.e. possibly the broken one (wrong
//     arch, crash in init). Spawning IT to guard itself failed in exactly
//     the failure modes the watchdog exists for; the previous binary is
//     the known-good one that also carries a working `update watchdog`
//     implementation. No .prev (first update from a pre-.prev release)
//     falls back to <exe>: nothing to roll back to, but the spawn must
//     not fail for lack of a binary.
//
//  2. On systemd with a known bus it wraps the spawn in
//     `systemd-run [--user] --no-block --collect [--setenv=K=V ...] --`,
//     creating a transient .service unit in an independent cgroup that
//     `systemctl restart pulsemon` cannot kill (KillMode=control-group
//     kills only the unit's own cgroup). NOT `--scope` — systemd 259
//     rejects `--scope --no-block` with an immediate rc=1 (a scope
//     execvp's the binary in the caller's cgroup, so --no-block has
//     nothing to defer), which made the synchronous spawn fail BEFORE
//     any watchdog existed: the restart then proceeded with no guardian
//     and no DB backup. Without systemd-run (non-systemd host) the
//     plain command is returned and the caller's detach is all the
//     isolation there is.
//
//  3. The bus rides into the watchdog argv (--bus) as the AUTHORITATIVE
//     post-rollback restart target: at rollback time the service is
//     crashed (activating/failed) or stopped (the DB-restore path), so a
//     fresh detectRestart() there reports no bus and the restart is
//     lost. An empty bus (non-systemd host) keeps the argv shape
//     constant; the watchdog then falls back to detection.
func buildWatchdogCommand(exe, bus, unit string) *exec.Cmd {
	watchdogBin := exe + ".prev"
	if _, err := os.Stat(watchdogBin); err != nil {
		watchdogBin = exe
	}
	args := []string{"update", "watchdog",
		"--prev", exe + ".prev", "--dst", exe,
		"--bus", bus,
		"--timeout", watchdogTimeout().String(),
		"--old-pid", strconv.Itoa(os.Getpid())}
	if run := systemdRunPath(); bus != "" && run != "" {
		// a transient .service unit, NOT --scope. systemd 259
		// rejects `--scope --no-block` outright (immediate rc=1 —
		// verified on the gate box), so the old shape made this
		// synchronous spawn fail BEFORE any watchdog existed: the
		// restart then proceeded with no guardian and no DB backup.
		// A transient .service is what --no-block is designed for:
		// the start job is queued, systemd-run returns, and the
		// watchdog runs under its own unit cgroup (the property
		// `systemctl restart pulsemon` cannot reach it).
		// --collect garbage-collects the unit once the watchdog
		// exits.
		//
		// A transient unit inherits NOTHING from the caller's
		// environment, so the watcher's configuration env rides via
		// --setenv: without it the watchdog's healthz host/port and
		// DB path fall back to unit-file scans and defaults, which
		// miss a PULSEMON_ADDR/PULSEMON_DB the SERVER got from its
		// own environment. `--` ends the option scan so a binary
		// path can never be parsed as a flag.
		prefix := []string{"--no-block", "--collect", "--unit=" + unit}
		if bus == "user" {
			prefix = []string{"--user", "--no-block", "--collect", "--unit=" + unit}
		}
		for _, k := range []string{"PULSEMON_DB", "PULSEMON_ADDR", "PULSEMON_CERT", "PULSEMON_KEY"} {
			if v, ok := os.LookupEnv(k); ok {
				prefix = append(prefix, "--setenv="+k+"="+v)
			}
		}
		prefix = append(prefix, "--", watchdogBin)
		cmd := exec.Command(run, append(prefix, args...)...)
		// systemd-run --user reaches the user bus through the CALLER's
		// XDG_RUNTIME_DIR: a lingering user unit spawning without it
		// fails before any watchdog exists. History: docs/DECISIONS.md
		// → user-bus-env-all-sites.
		if bus == "user" {
			cmd.Env = userBusEnv(cmd.Env)
		}
		return cmd
	}
	return exec.Command(watchdogBin, args...)
}
