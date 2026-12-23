package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// handleRestart is the post-install restart decision, factored out of
// runUpdate so it can be tested in isolation without touching installBinary.
// That matters: installBinary renames the new binary over exe, and under
// `go test` exe is the cached test binary (/tmp/go-build.../pulsemon.test) —
// so the restart tests call handleRestart directly and never enter the
// install path (no fake payload ever lands on the test binary). Returns the
// exit code for this stage; runUpdate returns it.
func handleRestart(exe string, restart bool) int {
	// Container: the binary in the running image is unchanged; a rebuild is
	// required, not a restart.
	if exe == "/pulsemon" {
		if restart {
			uWarn("--restart ignored: container detected — the binary in the image is unchanged; rebuild with `docker compose up -d --build` (pulling the new release) to update.")
		} else {
			uWarn("container detected — the binary inside the image is unchanged; rebuild with `docker compose up -d --build` (pulling the new release) to update.")
		}
		return 0
	}

	// Default (no --restart): install-and-hint. Tell the operator how to
	// restart based on how the process is running — never auto-restart,
	// because the fleet is mixed and a bad new version must not take the
	// monitor down on its own.
	if !restart {
		if _, err := os.Stat("/run/systemd/system"); err == nil {
			uInfo("restart with: systemctl --user restart pulsemon   (system-wide install: sudo systemctl restart pulsemon)")
		} else {
			uWarn("restart the pulsemon process to pick up the new binary.")
		}
		return 0
	}

	// --restart: only auto-restart when we can confidently detect a live
	// systemd pulsemon service; otherwise fall back to the hint (never guess
	// a restart on a mixed fleet).
	d := detectRestart()
	if d == "" {
		if _, err := os.Stat("/run/systemd/system"); err == nil {
			uInfo("no live pulsemon service detected; restart with: systemctl --user restart pulsemon   (system-wide install: sudo systemctl restart pulsemon)")
		} else {
			uWarn("no live pulsemon service detected; restart the pulsemon process to pick up the new binary.")
		}
		return 0
	}
	uInfo("restarting pulsemon (" + d + " service)...")
	// M17-3: --restart performs automatic binary rollback on failure
	// (both paths below), so it CONSUMES the .preupdate safety copy: a
	// new binary that ran a forward schema migration before failing
	// waitHealthy must not roll back to an old binary that refuses
	// ver > schemaVersionHead (a bricked install). Write the snapshot
	// BEFORE the restart — best effort, the same contract as the API
	// path's backupPreUpdateForWatchdog (a failed backup degrades to
	// "no DB restore"). The success path removes it; the failure path
	// restores from it. (preUpdateBackupPath's "no consumer" premise
	// missed this path.)
	backupPreUpdateForWatchdog(nil)
	// Blocking restart: systemctl returns only once the old process
	// has exited, so the waitHealthy poll below cannot be answered by the
	// old binary still draining. History: docs/DECISIONS.md →
	// m8-noblock-only-in-process.
	if err := performRestart(d, false); err != nil {
		uErr("restart failed: " + err.Error())
		uErr("the new binary is installed but the service did not restart — check: " + journalHint(d))
		// M17-2: the old shape returned 1 here and skipped the rollback
		// entirely — the old service is DOWN with the new binary in
		// place (Windows StartService on a broken/wrong-arch exe after
		// the old service stopped, Linux ENOEXEC). Roll the pair back
		// before reporting.
		rollbackAfterFailedUpdate(exe, d)
		return 1
	}
	// Poll healthz to confirm the new binary actually came up. The new
	// process's port depends on its TLS config, which lives in the DB —
	// open it (same data volume; WAL allows a concurrent reader) so the
	// check can find a TLS-on-custom-port install. nil on failure: the
	// check then falls back to the default HTTPS port.
	db, _ := openHealthzDB() // fail-open: any open error falls back to the default port (the documented read-only-open contract)
	ok, detail := waitHealthy(db)
	// Close before any rollback: rollbackAfterFailedUpdate restores
	// pulsemon.db from .preupdate, and a handle held open across the
	// restore triggers Windows sharing violations (the watchdog closes
	// its own handle before restoring for exactly this reason).
	// History: docs/DECISIONS.md → update-db-handle-closed-before-rollback.
	if db != nil {
		db.Close()
	}
	if ok {
		uInfo("pulsemon is up and healthy after restart (" + detail + ")")
		// M17-3: the update took — consume the safety copy: a kept
		// copy is a second copy of every DB secret and a stale restore
		// baseline (the same adjudication the watchdog's verified path
		// applies).
		consumePreUpdateBackupAfterSuccess()
	} else {
		// The new binary is not answering: roll the install back to
		// <exe>.prev, restart once more, and report exit 1 (the update
		// did not take, even if the old binary comes back healthy).
		uErr("service restarted but is not answering healthz yet (" + detail + ")")
		rollbackAfterFailedUpdate(exe, d)
		return 1
	}
	return 0
}

// rollbackAfterFailedUpdate undoes a failed `pulsemon update --restart`:
// restore the .preupdate DB snapshot (confirmed-stopped contract), roll
// the binary back to <exe>.prev, restart once more, and report. BOTH
// failure paths call it (M17-2): performRestart failing (the old service
// stopped, the new binary in place — the old shape returned 1 here and
// skipped the rollback) and waitHealthy failing (the new binary does not
// answer). The caller returns 1 either way: the update did not take,
// even if the old binary comes back healthy.
func rollbackAfterFailedUpdate(exe, bus string) {
	// DB first: the binary rollback below restarts the service, and a
	// restore under a live writer corrupts — the same confirmed-stopped
	// ordering the watchdog's unhealthy path uses (stop if needed, then
	// re-read the state). An owed-but-impossible restore keeps the
	// backup as the manual anchor and the binary rollback STILL runs
	// (the watchdog's adjudication: the known-good binary is the best
	// available state; the box needs a human for the DB).
	restorePreUpdateBackupForRestart(bus)
	uErr("rolling back to the previous binary (" + exe + ".prev) and restarting...")
	// rollbackBinaryFile, not rollbackBinary: on Windows a
	// rename over the still-mapped image fails, and the platform
	// helper stops the service best-effort first — the same
	// primitive the watchdog's rollback sites use. On non-Windows
	// it is the same plain rename.
	if rerr := rollbackBinaryFile(exe+".prev", exe); rerr != nil {
		uErr("rollback failed: " + rerr.Error())
		uErr("check: " + journalHint(bus))
		return
	}
	// Blocking, same invariant as the restart above: the
	// post-rollback waitHealthy must not see the broken binary
	// still draining answer for it.
	if perr := performRestart(bus, false); perr != nil {
		uErr("restart after rollback failed: " + perr.Error())
		uErr("check: " + journalHint(bus))
		return
	}
	pdb, _ := openHealthzDB()
	if pdb != nil {
		defer pdb.Close()
	}
	if ok, detail := waitHealthy(pdb); ok {
		uInfo("rolled back to the previous binary; pulsemon is healthy again (" + detail + ")")
	} else {
		uErr("rolled back to the previous binary, but it is not answering healthz either (" + detail + ")")
		uErr("check: " + journalHint(bus))
	}
}

// restorePreUpdateBackupForRestart performs the confirmed-stopped
// .preupdate DB restore the watchdog's unhealthy path does, for the CLI
// --restart rollback (M17-3): stop the service if a live/transitional
// process holds the DB, confirm stopped, restore the snapshot over the
// live DB, drop the consumed backup. Returns true when a restore was OWED
// and could not complete — the backup is KEPT (0600) as the manual-restore
// anchor and the live DB is left untouched (a restore under a live writer
// corrupts data).
func restorePreUpdateBackupForRestart(bus string) bool {
	bkp := preUpdateBackupPath()
	if _, serr := os.Stat(bkp); serr != nil {
		return false // no backup: nothing owed
	}
	state, sErr := serviceStateFn(bus)
	if state == "running" || state == "pending" {
		// A live (or in-transition) process may hold the DB: stop it
		// first, then re-read the state (the watchdog's gate).
		_ = stopForRestoreFn(bus)
		state, sErr = serviceStateFn(bus)
	}
	if state != "stopped" || sErr != nil {
		why := "state=" + strconv.Quote(state)
		if sErr != nil {
			why += ", err=" + sErr.Error()
		}
		uErr("cannot confirm the service is stopped (" + why + ") — KEPT the pre-update backup " + bkp + " (0600) as the manual-restore anchor instead of restoring under a live writer; if the rolled-back binary refuses the database schema, stop the service and restore " + bkp + " over the data DB manually")
		if cerr := os.Chmod(bkp, 0o600); cerr != nil {
			uWarn("could not tighten the kept pre-update backup " + bkp + " to 0600: " + cerr.Error())
		}
		return true
	}
	if err := restoreDatabaseFile(bkp, healthzDBPath()); err != nil {
		uErr("DATABASE RESTORE FAILED (" + err.Error() + ") — the pre-update backup " + bkp + " was kept for a manual restore")
		return true
	}
	uInfo("pre-update database restored from " + bkp)
	if rerr := os.Remove(bkp); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
		uWarn("restored pre-update backup " + bkp + " could not be removed: " + rerr.Error())
	}
	return false
}

// consumePreUpdateBackupAfterSuccess drops the verified .preupdate safety
// copy (M17-3): the update took, so the snapshot has served its purpose —
// a kept copy is a second copy of every DB secret and a stale restore
// baseline (the same adjudication the watchdog's verified path applies).
func consumePreUpdateBackupAfterSuccess() {
	bkp := preUpdateBackupPath()
	if err := os.Remove(bkp); err != nil && !errors.Is(err, os.ErrNotExist) {
		uWarn("verified pre-update backup " + bkp + " could not be removed: " + err.Error())
	}
}

// handleRollbackRestart is the post-rollback restart decision for
// `pulsemon update rollback [--restart]`: the same auto-restart rule as
// handleRestart (only a confidently detected live systemd service), with
// the install-and-hint fallbacks otherwise.
func handleRollbackRestart(exe string, restart bool) int {
	if exe == "/pulsemon" {
		if restart {
			uWarn("--restart ignored: container detected — the binary in the image is unchanged; rebuild with `docker compose up -d --build` to pick up the previous binary.")
		} else {
			uWarn("container detected — the binary inside the image is unchanged; rebuild with `docker compose up -d --build` to pick up the previous binary.")
		}
		return 0
	}

	if !restart {
		if _, err := os.Stat("/run/systemd/system"); err == nil {
			uInfo("restart with: systemctl --user restart pulsemon   (system-wide install: sudo systemctl restart pulsemon)")
		} else {
			uWarn("restart the pulsemon process to pick up the previous binary.")
		}
		return 0
	}

	d := detectRestart()
	if d == "" {
		if _, err := os.Stat("/run/systemd/system"); err == nil {
			uInfo("no live pulsemon service detected; restart with: systemctl --user restart pulsemon   (system-wide install: sudo systemctl restart pulsemon)")
		} else {
			uWarn("no live pulsemon service detected; restart the pulsemon process to pick up the previous binary.")
		}
		return 0
	}
	uInfo("restarting pulsemon (" + d + " service)...")
	// Blocking restart: the waitHealthy below must not be answerable
	// by the old process still draining.
	if err := performRestart(d, false); err != nil {
		uErr("restart failed: " + err.Error())
		uErr("check: " + journalHint(d))
		return 1
	}
	db, _ := openHealthzDB() // fail-open: any open error falls back to the default port (the documented read-only-open contract)
	if db != nil {
		defer db.Close()
	}
	if ok, detail := waitHealthy(db); ok {
		uInfo("pulsemon is up and healthy after restart (" + detail + ")")
	} else {
		uErr("service restarted but is not answering healthz yet (" + detail + ")")
		uErr("check: " + journalHint(d))
		return 1
	}
	return 0
}

// detectRestart and performRestart are vars (not plain funcs) so tests can
// stub them: a unit test must NEVER run systemctl against the host it runs
// on. The real implementations shell out to systemctl; the stubs in
// update_test.go's harnesses just record what would have run.
//
// performRestart's noBlock argument: ONLY the in-process POST /api/update
// handler passes true (a blocking restart from inside the server deadlocks
// against its own shutdown). Every external caller (CLI restart,
// rollback restart, the watchdog) passes false so the restart is CONFIRMED
// complete before the caller acts on it — see runRestart. History:
// docs/DECISIONS.md → m8-noblock-only-in-process.
var (
	detectRestart  = detectRestartSystemd
	performRestart = func(bus string, noBlock bool) error { return runRestart(bus, noBlock) }
)

// apiAutoRestart reports whether the in-dashboard update (POST /api/update,
// which runs INSIDE the server process) may restart the service itself
// after the binary swap. systemd (the default): yes. Windows: NO — the
// service runs as its own virtual service account (NT SERVICE\Pulsemon),
// and that VSA cannot start/stop its own service (mandatory-integrity
// enforcement denies it even though the DACL grants START|STOP — probed
// live from the service's own token), so an in-process restart is
// impossible. The Windows in-dashboard update stages the verified binary
// and hands the operator the restart (restartServiceHint); an elevated
// console `pulsemon update --restart` keeps the full auto-restart path
// (a High-integrity token passes the SCM check). Windows overrides in
// update_windows.go.
var apiAutoRestart = true

// restartServiceHint is the operator-facing restart instruction carried in
// the "installed" (staged) update response. The systemd default is generic;
// Windows overrides in update_windows.go with the service name and its two
// restart paths (services.msc / Restart-Service).
var restartServiceHint = "the new binary is installed; restart the pulsemon service to pick it up"

// detectRestartSystemd reports which systemd bus the live pulsemon service runs
// on: "user" if a user-bus service is active, "system" if a system-bus service
// is active (root), else "" when no live service is confidently detectable.
// It probes the USER bus first (that's how install.sh installs it) and falls
// back to the system bus. Probing via is-active (exit code, not output) means
// root's nonexistent user bus and non-systemd hosts both report "" — the safe
// "don't guess a restart" answer.
// History: docs/DECISIONS.md -> r-healthcheck-no-systemctl,
// systemd-marker-dir-predicate
func detectRestartSystemd() string {
	// No systemd, no probes: inside a scratch container the Docker
	// healthcheck runs this every 30s, and the two is-active execs are
	// pure waste (they can only fail — there is no systemd to ask).
	// /run/systemd/system is the standard sd_booted marker: absent ==
	// not a systemd host, same "" answer, zero spawns. It is a DIRECTORY
	// on every systemd host, so the guard must stat with dirExists —
	// fileExists (the !IsDir predicate) would answer false for it and
	// permanently disable systemd detection.
	if !dirExists("/run/systemd/system") {
		return ""
	}
	if systemctlActive("user") {
		return "user"
	}
	if systemctlActive("system") {
		return "system"
	}
	return ""
}

// systemctlActive reports whether the pulsemon service is active on the given
// bus ("user" or "system"). `systemctl is-active` exits 0 only when active.
// Bounded by activeTimeout: systemctl talks to dbus, and a wedged bus
// must not stall `pulsemon update --restart` — an unanswered probe is treated
// as "no live service" and the safe hint is printed.
//
// User-bus env fallback: `systemctl --user` needs XDG_RUNTIME_DIR (or
// DBUS_SESSION_BUS_ADDRESS) to find the user bus. A service process can
// start without them (no login session), which made is-active fail and
// the in-dashboard update stage instead of restarting (v1.5.5, v1.6.0
// rolls). When XDG_RUNTIME_DIR is unset, derive /run/user/<uid> — the
// path systemd always uses — and pass it explicitly. systemctl then
// falls back to $XDG_RUNTIME_DIR/bus on its own.
func systemctlActive(bus string) bool {
	args := []string{"is-active", "pulsemon"}
	if bus == "user" {
		args = append([]string{"--user"}, args...)
	}
	ctx, cancel := context.WithTimeout(context.Background(), activeTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, systemctlPath(), args...)
	if bus == "user" {
		cmd.Env = userBusEnv(cmd.Env)
	}
	// is-active prints "active"/"inactive"/"failed"/"unknown"; we only care
	// about the exit code, so discard output.
	return cmd.Run() == nil
}

// userBusEnv returns the env for a `systemctl --user` invocation, injecting
// XDG_RUNTIME_DIR=/run/user/<uid> when the process has none (the
// service-process-no-session case). An explicitly set value is never
// overridden. in == nil means "inherit the process environment".
func userBusEnv(in []string) []string {
	if os.Getenv("XDG_RUNTIME_DIR") != "" {
		return in
	}
	env := in
	if env == nil {
		env = os.Environ()
	}
	return append(env, "XDG_RUNTIME_DIR=/run/user/"+strconv.Itoa(os.Getuid()))
}

// validRestartBus reports whether bus names a bus the restart paths
// understand: "user" or "system" (systemd) or "windows-service" (the
// Windows SCM). "" is accepted (no bus — the caller detects at runtime).
// The watchdog CLI validates --bus against this: a garbage value would
// be issued to systemctl for a unit that is not there.
func validRestartBus(bus string) bool {
	switch bus {
	case "", "user", "system", "windows-service":
		return true
	}
	return false
}

// runRestart restarts the pulsemon service on the given bus and waits for the
// command to return. Bounded by restartTimeout: systemctl restart can wait a
// while for the unit to settle (a slow or stuck service), and the bound keeps
// a wedged dbus from hanging the update indefinitely.
//
// noBlock selects the restart-job semantics, and ONLY the in-process
// POST /api/update handler may pass true: that handler runs INSIDE the server
// process, so a blocking restart would deadlock — systemctl waits for this
// process to stop while this process waits for systemctl). Every other
// caller (CLI restart, post-rollback restart, the watchdog) passes false and
// gets a restart that returns only when the job is COMPLETE: old process
// exited, new process starting. The old shape always passed --no-block, so
// `pulsemon update --restart` could report success on a healthz 200 from the
// OLD binary still draining (up to ~5s of shutdown grace) while the new
// binary crash-looped on startup — the automatic rollback never fired.
// History: docs/DECISIONS.md → m8-noblock-only-in-process.
//
// A `reset-failed` on the SAME bus runs first: a crash-looped broken binary
// trips StartLimitBurst, and until the failed state is reset the restart
// fails with "start-limit-hit" no matter how often it is retried — exactly
// the state the post-rollback restart faces. Best effort: on a healthy unit
// reset-failed is a no-op, and a reset failure must not block the restart.
func runRestart(bus string, noBlock bool) error {
	resetArgs := []string{"reset-failed", "pulsemon"}
	// --no-block ONLY for the in-process API handler (see above). The
	// blocking `systemctl restart pulsemon` returns when the job is
	// COMPLETE — old process gone, new one up — which is what every
	// caller's post-restart healthz poll relies on.
	restartArgs := []string{"restart"}
	if noBlock {
		restartArgs = append(restartArgs, "--no-block")
	}
	restartArgs = append(restartArgs, "pulsemon")
	if bus == "user" {
		resetArgs = append([]string{"--user"}, resetArgs...)
		restartArgs = append([]string{"--user"}, restartArgs...)
	}
	run := func(args []string) (string, error) {
		ctx, cancel := context.WithTimeout(context.Background(), restartTimeout)
		defer cancel()
		cmd := exec.CommandContext(ctx, systemctlPath(), args...)
		if bus == "user" {
			cmd.Env = userBusEnv(cmd.Env)
		}
		// If systemctl (or a wrapper) leaves a child holding the output
		// pipe, the context kill alone would not release CombinedOutput:
		// bound the wait too.
		cmd.WaitDelay = 2 * time.Second
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	// reset-failed first (see above); its result is deliberately
	// discarded — the restart below is the load-bearing call.
	_, _ = run(resetArgs)
	out, err := run(restartArgs)
	if err != nil {
		return fmt.Errorf("%v: %s", err, strings.TrimSpace(out))
	}
	return nil
}

// journalHint is the operator's next diagnostic step after a restart problem.
func journalHint(bus string) string {
	if bus == "user" {
		return "journalctl --user -u pulsemon"
	}
	if bus == "windows-service" {
		return "the Windows Event Log (Application) + %ProgramData%\\Pulsemon\\pulsemon-watchdog.log"
	}
	return "journalctl -u pulsemon"
}

// userUnitCandidates / systemUnitCandidates are the pulsemon systemd unit
// files per bus: the user unit (install.sh's default) then its drop-ins;
// the system unit then its drop-ins. systemd applies drop-ins after the
// main unit, so in the last-wins scan a drop-in overrides the unit it
// belongs to.
func userUnitCandidates() []string {
	var out []string
	if home, err := os.UserHomeDir(); err == nil {
		base := filepath.Join(home, ".config/systemd/user")
		out = append(out, filepath.Join(base, "pulsemon.service"))
		out = append(out, sortedDropIns(filepath.Join(base, "pulsemon.service.d"))...)
	}
	return out
}

// systemUnitDir is the system unit directory — a var so tests can inject a
// temp dir (/etc/systemd/system is not writable in tests).
var systemUnitDir = "/etc/systemd/system"

func systemUnitCandidates() []string {
	var out []string
	out = append(out, filepath.Join(systemUnitDir, "pulsemon.service"))
	out = append(out, sortedDropIns(filepath.Join(systemUnitDir, "pulsemon.service.d"))...)
	return out
}

// unitFileCandidates is the FULL scan order (used when no active bus is
// detectable): user scope first, then system scope.
func unitFileCandidates() []string {
	return append(userUnitCandidates(), systemUnitCandidates()...)
}

// sortedDropIns returns the <unit>.service.d/*.conf drop-in files sorted by
// name (systemd applies drop-ins in lexical order).
func sortedDropIns(dir string) []string {
	matches, err := filepath.Glob(filepath.Join(dir, "*.conf"))
	if err != nil {
		return nil
	}
	sort.Strings(matches)
	return matches
}

// unitEnvVar returns name's value from the pulsemon unit's Environment=
// lines: `pulsemon update --restart` runs from the operator's shell, which
// does NOT carry the unit's PULSEMON_ADDR / PULSEMON_DB — the post-restart
// healthz poll and the DB lookup then fell back to defaults, so a
// non-default-port install could never verify its own update. Shell env
// wins (callers check it first); this is the fallback. Parses systemd's
// Environment= shapes quote-aware (a value with spaces survives intact).
//
// Scope: the scan stops at the ACTIVE unit's bus.
// detectRestartSystemd prefers "user" (install.sh's default) over "system"
// when both buses report a live pulsemon — a flat last-wins scan across
// BOTH scopes let a system unit's Environment= silently override the user
// unit the restart actually targets (a priority inversion an earlier
// last-wins change introduced). With no active service detectable
// (detached run, non-systemd host, transitional state), the full
// last-wins scan is the fallback (the earlier behavior). Within a scope,
// last-wins across the main unit + its drop-ins matches systemd's override
// semantics. EnvironmentFile= lines remain out of scope (recorded residual
// in DECISIONS — the card's fix is the priority, not new parse surface).
func unitEnvVar(name string) string {
	switch detectRestart() {
	case "user":
		return unitEnvVarIn(name, userUnitCandidates())
	case "system":
		return unitEnvVarIn(name, systemUnitCandidates())
	}
	return unitEnvVarIn(name, unitFileCandidates())
}

// unitEnvVarIn is unitEnvVar's scan over an explicit candidate list.
func unitEnvVarIn(name string, paths []string) string {
	result := ""
	found := false
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(line)
			if !strings.HasPrefix(line, "Environment=") {
				continue
			}
			for _, kv := range envAssignments(strings.TrimPrefix(line, "Environment=")) {
				if kv[0] == name {
					// Last-wins: a later Environment= line, or a drop-in
					// scanned after the main unit, overrides earlier ones.
					result = kv[1]
					found = true
				}
			}
		}
	}
	if !found {
		return ""
	}
	return result
}

// envAssignments parses a systemd Environment= value into KEY/VALUE pairs,
// honoring single/double quoting so a value containing spaces
// (Environment=PULSEMON_DB="/opt/my db/app.db") is not torn apart the way
// strings.Fields would tear it. Quotes around the key, the value, or both
// are stripped.
func envAssignments(value string) [][2]string {
	var out [][2]string
	for _, tok := range splitUnquoted(value) {
		tok = strings.Trim(tok, `"'`)
		if tok == "" {
			continue
		}
		k, v, ok := strings.Cut(tok, "=")
		if !ok {
			continue
		}
		out = append(out, [2]string{strings.Trim(k, `"'`), strings.Trim(v, `"'`)})
	}
	return out
}

// splitUnquoted splits s on spaces/tabs that are not inside single or double
// quotes, keeping the quote characters in the tokens (envAssignments trims
// them). An unterminated quote runs to end-of-string.
func splitUnquoted(s string) []string {
	var out []string
	var cur strings.Builder
	var quote rune
	for _, r := range s {
		switch {
		case quote != 0:
			cur.WriteRune(r)
			if r == quote {
				quote = 0
			}
		case r == '\'' || r == '"':
			quote = r
			cur.WriteRune(r)
		case r == ' ' || r == '	':
			if cur.Len() > 0 {
				out = append(out, cur.String())
				cur.Reset()
			}
		default:
			cur.WriteRune(r)
		}
	}
	if cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out
}

// systemctlPath is the systemctl binary the updater/restart helpers execute.
// A var so tests can inject a fake: a unit test must NEVER run the host's real
// systemctl (it would restart a real pulsemon service on a dev/test box).
var systemctlPath = resolveSystemctl

// resolveSystemctl picks the systemctl binary. The fixed system locations win
// over $PATH so a writable directory early in PATH cannot substitute its own
// "systemctl"; PATH is only the fallback for unusual layouts (NixOS, containers).
func resolveSystemctl() string {
	for _, p := range []string{"/usr/bin/systemctl", "/bin/systemctl"} {
		if fi, err := os.Stat(p); err == nil && fi.Mode().IsRegular() {
			return p
		}
	}
	if p, err := exec.LookPath("systemctl"); err == nil {
		return p
	}
	return "systemctl"
}
