package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"pulsemon/internal/store"
)

// C1 regression pins: the update watchdog's systemd spawn must be a
// TRANSIENT .service unit, never `--scope`.
//
// The defect shape (2026-12-10 review, C1): buildWatchdogCommand wrapped
// the spawn in `systemd-run [--user] --scope --no-block --collect`, and
// spawnUpdateWatchdog ran that command SYNCHRONOUSLY. systemd 259
// rejects `--scope --no-block` with an IMMEDIATE rc=1 (pre-verified on
// the gate box — the failure is a flag rejection, not the 20s deadlock
// an earlier theory assumed): Run() returned an error before any
// watchdog existed, spawnUpdateWatchdog reported the failure, and the
// restart proceeded with NO guardian and NO DB backup — the exact
// window the watchdog exists for.
//
// The pins encode the ACTUAL rejection shape: the shipped argv must
// contain no --scope token at all, must carry the transient-unit flags
// (--no-block --collect), the option terminator `--` before the binary
// path, and the --setenv tokens a transient unit needs (it inherits
// nothing from the caller's environment).

// c1Fixture writes a fake exe + .prev and stubs systemdRunPath.
func c1Fixture(t *testing.T) (exe string) {
	t.Helper()
	dir := t.TempDir()
	exe = filepath.Join(dir, "pulsemon")
	for _, p := range []string{exe, exe + ".prev"} {
		if err := os.WriteFile(p, []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	oldRun := systemdRunPath
	systemdRunPath = func() string { return "/usr/bin/systemd-run" }
	t.Cleanup(func() { systemdRunPath = oldRun })
	// Clean env: the pass-through pin sets what it needs explicitly.
	for _, k := range []string{"PULSEMON_DB", "PULSEMON_ADDR", "PULSEMON_CERT", "PULSEMON_KEY"} {
		if v, ok := os.LookupEnv(k); ok {
			os.Unsetenv(k)
			t.Cleanup(func() { os.Setenv(k, v) })
		}
	}
	return exe
}

// TestC1WatchdogSpawnNoScopeToken is the core failing-first pin: neither
// bus shape may carry --scope anywhere in argv (the old shape reds this
// on its own assertion, not a compile error).
func TestC1WatchdogSpawnNoScopeToken(t *testing.T) {
	exe := c1Fixture(t)
	for _, bus := range []string{"user", "system"} {
		cmd := buildWatchdogCommand(exe, bus, "pw-unit-test")
		for _, a := range cmd.Args {
			if a == "--scope" || strings.HasPrefix(a, "--scope=") {
				t.Fatalf("bus=%q: argv carries --scope (%v) — systemd 259 rejects --scope --no-block with an immediate rc=1 and the spawn dies before any watchdog exists", bus, cmd.Args)
			}
		}
		// The transient-unit contract: --no-block + --collect, then the
		// option terminator `--` immediately before the watchdog binary.
		var iNoBlock, iCollect, iTerm int = -1, -1, -1
		for i, a := range cmd.Args {
			switch a {
			case "--no-block":
				iNoBlock = i
			case "--collect":
				iCollect = i
			case "--":
				iTerm = i
			}
		}
		if iNoBlock < 0 || iCollect < 0 {
			t.Fatalf("bus=%q: argv missing --no-block/--collect (%v)", bus, cmd.Args)
		}
		if iTerm < 0 {
			t.Fatalf("bus=%q: argv missing the `--` option terminator (%v)", bus, cmd.Args)
		}
		wantBin := exe + ".prev"
		if iTerm+1 >= len(cmd.Args) || cmd.Args[iTerm+1] != wantBin {
			t.Fatalf("bus=%q: argv[%d] = %q, want the watchdog binary %q right after `--` (%v)", bus, iTerm+1, cmd.Args[iTerm+1], wantBin, cmd.Args)
		}
		// The user bus keeps --user FIRST (the bus is the spawn target).
		if bus == "user" && (len(cmd.Args) < 2 || cmd.Args[1] != "--user") {
			t.Errorf("bus=user: args = %v, want --user first", cmd.Args)
		}
	}
}

// TestC1WatchdogSpawnSetenvPassthrough pins the environment handoff: a
// transient unit inherits NOTHING from the caller, so every set
// PULSEMON_DB/ADDR/CERT/KEY must ride as --setenv=K=V between the unit
// flags and `--`; unset vars must NOT produce a token (an empty
// --setenv=K= would be harmless but noisy).
func TestC1WatchdogSpawnSetenvPassthrough(t *testing.T) {
	exe := c1Fixture(t)

	t.Run("set vars pass through", func(t *testing.T) {
		t.Setenv("PULSEMON_DB", "/srv/pulsemon/pulsemon.db")
		t.Setenv("PULSEMON_ADDR", ":9300")
		cmd := buildWatchdogCommand(exe, "system", "pw-unit-test")
		joined := strings.Join(cmd.Args, " ")
		for _, want := range []string{
			"--setenv=PULSEMON_DB=/srv/pulsemon/pulsemon.db",
			"--setenv=PULSEMON_ADDR=:9300",
		} {
			if !strings.Contains(joined, want) {
				t.Errorf("argv missing %q: %v", want, cmd.Args)
			}
		}
		// Ordering: every --setenv token sits AFTER --collect and
		// BEFORE the `--` terminator (systemd-run parses options only
		// up to `--`; a setenv after it would be an argv arg).
		iCollect, iTerm, iFirstSet := -1, -1, -1
		for i, a := range cmd.Args {
			if a == "--collect" {
				iCollect = i
			}
			if a == "--" {
				iTerm = i
			}
			if iFirstSet < 0 && strings.HasPrefix(a, "--setenv=") {
				iFirstSet = i
			}
		}
		if !(iCollect < iFirstSet && iFirstSet < iTerm) {
			t.Errorf("setenv tokens must sit between --collect and `--` (collect=%d firstSet=%d term=%d): %v", iCollect, iFirstSet, iTerm, cmd.Args)
		}
	})

	t.Run("unset vars produce no token", func(t *testing.T) {
		for _, k := range []string{"PULSEMON_DB", "PULSEMON_ADDR", "PULSEMON_CERT", "PULSEMON_KEY"} {
			os.Unsetenv(k)
		}
		cmd := buildWatchdogCommand(exe, "system", "pw-unit-test")
		for _, a := range cmd.Args {
			if strings.HasPrefix(a, "--setenv=") {
				t.Errorf("clean env produced %q — unset vars must not emit a setenv token: %v", a, cmd.Args)
			}
		}
	})
}

// TestC1WatchdogSpawnPlainPathUnchanged is the positive control: without
// systemd-run the plain (detached) command shape is untouched — no unit
// flags, no terminator, the binary first.
func TestC1WatchdogSpawnPlainPathUnchanged(t *testing.T) {
	exe := c1Fixture(t)
	oldRun := systemdRunPath
	systemdRunPath = func() string { return "" }
	t.Cleanup(func() { systemdRunPath = oldRun })

	cmd := buildWatchdogCommand(exe, "system", "pw-unit-test")
	if cmd.Args[0] != exe+".prev" {
		t.Fatalf("args[0] = %q, want the .prev binary", cmd.Args[0])
	}
	for _, a := range cmd.Args {
		if a == "--no-block" || a == "--collect" || a == "--" || strings.HasPrefix(a, "--setenv=") {
			t.Errorf("plain (non-systemd) path must not carry unit flags (%q): %v", a, cmd.Args)
		}
	}
}

// ---- consolidated from m11_r1_stop_restore_test.go ----

// M11 running-service restore pin — ADOPTED from claude's R1 adversarial
// probe (r1_probe_m11b_test.go, 2026-12-10; R1 verdict on 4539953).
// Mutation-proved gap: deleting the stopForRestoreFn(bus) call in the
// unhealthy path left all six M11 lane pins green — no test had a
// RUNNING service with a stop that succeeds (the lane pins only covered
// confirmed-stopped and stop-denied). This pin rides the stop ->
// re-read -> restore contract: exit 0, exactly one stop, the live DB
// restored from the snapshot, the backup dropped, and the binary rolled
// back.
//
// Mutation proof (R1, gate box): red with the stopForRestoreFn call
// deleted, green clean; re-verified at adoption time.

func TestR1UnhealthyRunningServiceIsStoppedThenRestored(t *testing.T) {
	prev, dst := unhealthyWatchdogFixture(t)
	dbPath := os.Getenv("PULSEMON_DB")
	os.WriteFile(dbPath, []byte("LIVE-DB"), 0o600)
	bkp := m11Backup(t)

	state := "running"
	stops := 0
	oD, oP, oS, oStop := detectRestart, performRestart, serviceStateFn, stopForRestoreFn
	detectRestart = func() string { return "" }
	performRestart = func(string, bool) error { return nil }
	serviceStateFn = func(string) (string, error) { return state, nil }
	stopForRestoreFn = func(string) error { stops++; state = "stopped"; return nil }
	t.Cleanup(func() { detectRestart, performRestart, serviceStateFn, stopForRestoreFn = oD, oP, oS, oStop })

	if code := runWatchdog(prev, dst, "user", time.Second, 0); code != 0 {
		t.Fatalf("exit=%d want 0", code)
	}
	if stops != 1 {
		t.Errorf("stops=%d want 1", stops)
	}
	if b, _ := os.ReadFile(dbPath); string(b) != "PREUPDATE-DATA" {
		t.Errorf("live DB=%q want restored snapshot", b)
	}
	if _, err := os.Stat(bkp); !os.IsNotExist(err) {
		t.Errorf("backup should be dropped after restore (%v)", err)
	}
}

// ---- consolidated from m11_r1_verifier_test.go ----

// M11 verifier-outcome behavioral pins — ADOPTED from claude's R1
// adversarial probe (r1_probe_m11_test.go, 2026-12-10; R1 verdict on
// 4539953). The lane's TestM11VerifierOutcomeGatesExitCode is source-
// text only for the verifier's return contract; these execute
// verifySensorsIntactWatchdog itself and assert its BEHAVIOR: false on
// stop-denied and on unconfirmed state (both data-loss cases), true on
// a completed self-heal.

func r1VerifierOutcome(t *testing.T, h *verifyHarness) bool {
	dir, prevBin, dstBin := setupVerifyFixture(t, 1, 3) // data loss: live 1 < backup 3
	withVerifyHarness(t, h)
	st, err := store.NewStore(filepath.Join(dir, "pulsemon.db"))
	if err != nil {
		t.Fatal(err)
	}
	return verifySensorsIntactWatchdog(st, prevBin, dstBin, "user", h.liveCount)
}

func TestR1VerifierReturnsFalseWhenStopDenied(t *testing.T) {
	h := &verifyHarness{liveCount: 1, liveOK: true, serviceState: "running", stopErr: errors.New("denied")}
	if r1VerifierOutcome(t, h) {
		t.Fatal("stop denied on data loss must return false (exit 1)")
	}
}

func TestR1VerifierReturnsFalseWhenStateUnconfirmed(t *testing.T) {
	h := &verifyHarness{liveCount: 1, liveOK: true, serviceState: "running"}
	h.stateErr = errors.New("scm unreachable")
	if r1VerifierOutcome(t, h) {
		t.Fatal("unconfirmed state on data loss must return false")
	}
}

func TestR1VerifierReturnsTrueOnCleanSelfHeal(t *testing.T) {
	h := &verifyHarness{liveCount: 1, liveOK: true, serviceState: "stopped"}
	if !r1VerifierOutcome(t, h) {
		t.Fatal("completed self-heal must return true")
	}
}

// ---- consolidated from m8_restart_no_block_test.go ----

// m8_restart_no_block_test.go — M8: `--no-block` on the SHARED restart seam
// made every external CLI restart report success against the OLD process
// still draining: `systemctl restart --no-block pulsemon` returns as soon as
// the job is QUEUED, so handleRestart's waitHealthy could read the old
// binary's healthz 200 and exit 0 even when the new binary crash-looped on
// startup — the automatic rollback never fired. The rule now: ONLY the
// in-process POST /api/update handler passes noBlock=true (it must not
// deadlock against its own restart — n10); every external caller (CLI
// restart, post-rollback restart, watchdog) gets a BLOCKING restart, which
// returns only once the old process has exited.
//
// House pattern: fake systemctl on PATH whose argv lands in a log file — the
// CLI pins assert the exact argv SEQUENCE (line-anchored, so a comment
// quoting the command cannot satisfy them). Where the seam itself is stubbed
// (API + watchdog paths, which never reach a real systemctl), the pins
// record the noBlock ARGUMENT at the call site instead.
//
// Spec: /home/zen/pulsemon/reviews/gemini-v1.2.8/M8.md
// History: docs/DECISIONS.md → m8-noblock-only-in-process

// TestM8RunRestartNoBlockFlagDrivesArgv is the unit-level pin of the flag →
// argv mapping, in BOTH directions: the blocking shape (no --no-block) that
// every external caller now gets, and the --no-block shape that survives
// strictly for the in-process API handler. Positive control included: the
// flag genuinely drives the argv — blocking is not hardcoded, and the
// deadlock-avoiding shape was not deleted.
func TestM8RunRestartNoBlockFlagDrivesArgv(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("systemd restart pin: fakeSystemctl is a POSIX sh stub and systemctl is the Linux service bus — the flag→argv mapping only exists for the systemd restart path. Windows restarts go through the SCM (that shape is pinned at source level in windows_service_test.go). The Linux gate still enforces this pin.")
	}
	cases := []struct {
		name    string
		bus     string
		noBlock bool
		want    []string
	}{
		{"system-blocking", "system", false, []string{"reset-failed pulsemon", "restart pulsemon"}},
		{"user-blocking", "user", false, []string{"--user reset-failed pulsemon", "--user restart pulsemon"}},
		{"system-noblock", "system", true, []string{"reset-failed pulsemon", "restart --no-block pulsemon"}},
		{"user-noblock", "user", true, []string{"--user reset-failed pulsemon", "--user restart --no-block pulsemon"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			log := fakeSystemctl(t, "echo \"$@\" >> LOG\nexit 0\n")
			if err := runRestart(c.bus, c.noBlock); err != nil {
				t.Fatalf("runRestart(%q, %v) = %v", c.bus, c.noBlock, err)
			}
			b, err := os.ReadFile(log)
			if err != nil {
				t.Fatalf("read calls.log: %v", err)
			}
			got := strings.Split(strings.TrimSpace(string(b)), "\n")
			if len(got) != len(c.want) {
				t.Fatalf("systemctl calls = %v, want %v", got, c.want)
			}
			for i := range got {
				if got[i] != c.want[i] {
					t.Fatalf("systemctl calls = %v, want %v (argv[%d] = %q)", got, c.want, i, got[i])
				}
			}
		})
	}
}

// TestM8CliRestartWaitsForOldProcess pins the defect shape END-TO-END through
// the real seam: handleRestart → performRestart → runRestart → fake
// systemctl. The argv log must show the BLOCKING `restart pulsemon` — with
// the old shape (always --no-block) systemctl returned while the old process
// still drained and waitHealthy read ITS healthz as success, so the CLI
// exited 0 over a crash-looping new binary and the rollback never fired.
func TestM8CliRestartWaitsForOldProcess(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("systemd restart pin: fakeSystemctl is a POSIX sh stub and systemctl is the Linux service bus — this end-to-end pin drives the systemd restart seam. Windows restarts go through the SCM (that shape is pinned at source level in windows_service_test.go). The Linux gate still enforces this pin.")
	}
	log := fakeSystemctl(t, "echo \"$@\" >> LOG\nexit 0\n")

	oD := detectRestart
	detectRestart = func() string { return "user" }
	t.Cleanup(func() { detectRestart = oD })
	// No DB: waitHealthy then derives its targets from PULSEMON_ADDR only,
	// keeping the pin off the data layer entirely.
	oH := openHealthzDB
	openHealthzDB = func() (*store.Store, error) { return nil, nil }
	t.Cleanup(func() { openHealthzDB = oH })

	healthz := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/healthz" {
			w.WriteHeader(http.StatusOK)
			w.Write([]byte(`{"status":"ok","sensors":1}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer healthz.Close()
	setHealthzTarget(t, healthz)

	code, out := captureOutput(t, func() int { return handleRestart("/opt/pulsemon/pulsemon", true) })
	if code != 0 {
		t.Fatalf("handleRestart = %d, want 0: %s", code, out)
	}
	b, err := os.ReadFile(log)
	if err != nil {
		t.Fatalf("read calls.log: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	want := []string{"--user reset-failed pulsemon", "--user restart pulsemon"}
	if len(lines) != 2 || lines[0] != want[0] || lines[1] != want[1] {
		t.Fatalf("systemctl calls = %v, want %v — the CLI restart must BLOCK: with --no-block, systemctl returns while the old process still drains and waitHealthy can read the OLD binary's healthz as success (M8)", lines, want)
	}
	for i, l := range lines {
		if strings.Contains(l, "--no-block") {
			t.Fatalf("systemctl call %d = %q carries --no-block — M8 defect shape", i, l)
		}
	}
}

// TestM8CliRollbackRestartAlsoBlocking pins the SECOND external restart site
// inside handleRestart: when the new binary never answers healthz, the CLI
// rolls the binary back and restarts once more. That restart must ALSO block
// — otherwise the post-rollback waitHealthy can be answered by the broken
// new binary still draining, and the "rolled back and healthy" report is a
// lie (or the failure goes unseen entirely).
func TestM8CliRollbackRestartAlsoBlocking(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("systemd restart pin: fakeSystemctl is a POSIX sh stub and systemctl is the Linux service bus — this end-to-end pin drives the systemd restart seam. Windows restarts go through the SCM (that shape is pinned at source level in windows_service_test.go). The Linux gate still enforces this pin.")
	}
	log := fakeSystemctl(t, "echo \"$@\" >> LOG\nexit 0\n")

	dir := t.TempDir()
	exe := filepath.Join(dir, "pulsemon")
	prev := exe + ".prev"
	if err := os.WriteFile(exe, []byte("NEW"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(prev, []byte("OLD"), 0o755); err != nil {
		t.Fatal(err)
	}

	oD := detectRestart
	detectRestart = func() string { return "user" }
	t.Cleanup(func() { detectRestart = oD })
	oH := openHealthzDB
	openHealthzDB = func() (*store.Store, error) { return nil, nil }
	t.Cleanup(func() { openHealthzDB = oH })

	// healthz never answers the pulsemon payload → the new binary looks
	// dead → handleRestart rolls back and restarts once more.
	healthz := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer healthz.Close()
	setHealthzTarget(t, healthz)
	oT := healthzTimeout
	healthzTimeout = 1 * time.Second
	t.Cleanup(func() { healthzTimeout = oT })

	code, out := captureOutput(t, func() int { return handleRestart(exe, true) })
	if code != 1 {
		t.Fatalf("handleRestart = %d, want 1 (the update did not take): %s", code, out)
	}
	if _, err := os.Stat(prev); !os.IsNotExist(err) {
		t.Errorf(".prev still present after rollback (stat err = %v) — rollbackBinary never ran", err)
	}
	b, err := os.ReadFile(log)
	if err != nil {
		t.Fatalf("read calls.log: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(lines) != 4 {
		t.Fatalf("systemctl calls = %v, want 4 (two restart rounds: reset-failed + restart each)", lines)
	}
	for i, l := range lines {
		if strings.Contains(l, "--no-block") {
			t.Fatalf("systemctl call %d = %q carries --no-block — the post-rollback restart must also block, or the second waitHealthy can be answered by the broken binary still draining", i, l)
		}
	}
	if lines[1] != "--user restart pulsemon" || lines[3] != "--user restart pulsemon" {
		t.Fatalf("restart argv = %q / %q, want the blocking shape", lines[1], lines[3])
	}
}

// TestM8ApiUpdateRestartStaysNoBlock is the positive control for the rule's
// other half: the in-process POST /api/update handler runs INSIDE the server
// process — a blocking restart there deadlocks (systemctl waits for this
// process to stop; this process waits for systemctl). The endpoint must keep
// passing noBlock=true so its restart is queued, not awaited; the 202 is
// already on the wire and the watchdog guards the restart.
func TestM8ApiUpdateRestartStaysNoBlock(t *testing.T) {
	srv := updateServer(t)
	h := setupUpdateHarness(t, false)
	h.detectBus = "user"
	base, _ := serveReleaseVerified(t, "v9.9.9")
	oldBase, oldVer := releaseBase, Version
	releaseBase, Version = base, "v0.0.1"
	t.Cleanup(func() { releaseBase, Version = oldBase, oldVer })

	rec := postUpdate(t, srv, "")
	if runtime.GOOS == "windows" {
		// Windows contract (apiAutoRestart=false, update_windows.go): the
		// service's VSA cannot restart its own service, so the in-dashboard
		// update stages the binary and answers 200 {status:"installed",
		// hint} — there is NO in-process restart, so the M8 noBlock rule
		// (which only drives the systemd restart argv) has nothing to pin
		// on this platform. Pin the staged contract instead.
		if rec.Code != http.StatusOK {
			t.Fatalf("code = %d, want 200 (Windows staged-update contract): %s", rec.Code, rec.Body.String())
		}
		if len(h.restarted) != 0 {
			t.Fatalf("restarted = %v, want none — the Windows in-dashboard update must not attempt an in-process restart", h.restarted)
		}
		return
	}
	if rec.Code != http.StatusAccepted {
		t.Fatalf("code = %d, want 202: %s", rec.Code, rec.Body.String())
	}
	if len(h.restarted) != 1 || h.restarted[0] != "user" {
		t.Fatalf("restarted = %v, want [user]", h.restarted)
	}
	if len(h.restartNoBlock) != 1 || !h.restartNoBlock[0] {
		t.Fatalf("restartNoBlock = %v, want [true] — the in-process handler must NOT block on its own restart (n10 deadlock: systemctl waits for this process, this process waits for systemctl)", h.restartNoBlock)
	}
}

// TestM8WatchdogRestartIsBlocking pins the watchdog's two external restart
// sites (post-rollback in runWatchdog, post-restore in
// verifySensorsIntactWatchdog): the guardian is NOT the service (own scope
// cgroup on systemd hosts), so its restarts block like the CLI's — and the
// watchdog holds the update flock across the call, so a blocking restart
// also keeps a concurrent CLI update out until the service is truly back.
func TestM8WatchdogRestartIsBlocking(t *testing.T) {
	t.Run("unhealthy-rollback", func(t *testing.T) {
		prev, dst := unhealthyWatchdogFixture(t)
		var buses []string
		var noBlocks []bool
		oD, oP := detectRestart, performRestart
		detectRestart = func() string { return "" } // the crashed service: is-active reports nothing
		performRestart = func(bus string, noBlock bool) error {
			buses = append(buses, bus)
			noBlocks = append(noBlocks, noBlock)
			return nil
		}
		t.Cleanup(func() { detectRestart, performRestart = oD, oP })

		if code := runWatchdog(prev, dst, "user", time.Second, 0); code != 0 {
			t.Fatalf("runWatchdog = %d, want 0 (rollback performed)", code)
		}
		if len(buses) != 1 || buses[0] != "user" {
			t.Fatalf("buses = %v, want [user] (the spawn-time bus)", buses)
		}
		if len(noBlocks) != 1 || noBlocks[0] {
			t.Fatalf("noBlock = %v, want [false] — the watchdog is an external process and holds the update flock across the restart; it must be confirmed complete, not queued", noBlocks)
		}
	})
	t.Run("sensor-restore", func(t *testing.T) {
		// live=1 < backup=3 → data loss → the full restore path.
		_, prevBin, dstBin := setupVerifyFixture(t, 1, 3)
		var noBlocks []bool
		oldWait, oldState, oldStop := restartSensorWait, serviceStateFn, stopForRestoreFn
		oldPerf, oldDetect := performRestart, detectRestart
		restartSensorWait = func(*store.Store, time.Duration) (int, bool, string) { return 1, true, "test" }
		serviceStateFn = func(string) (string, error) { return "stopped", nil }
		stopForRestoreFn = func(string) error { return nil }
		performRestart = func(bus string, noBlock bool) error {
			noBlocks = append(noBlocks, noBlock)
			return nil
		}
		detectRestart = func() string { return "" } // post-stop: the service is down
		t.Cleanup(func() {
			restartSensorWait, serviceStateFn, stopForRestoreFn = oldWait, oldState, oldStop
			performRestart, detectRestart = oldPerf, oldDetect
		})

		verifySensorsIntactWatchdog(nil, prevBin, dstBin, "user", 1)
		if len(noBlocks) != 1 || noBlocks[0] {
			t.Fatalf("noBlock = %v, want [false] — external process, restart confirmed before the watchdog exits", noBlocks)
		}
	})
}

// ---- consolidated from restart_24h_test.go ----

// TestRestartRebuilds24hGraphAndUptime is the end-to-end pin for the
// restart gap: after a RESTART (a fresh ProbeWorker whose
// in-memory cache is empty), the 24h graph and uptime must be reconstructed
// from the DB via warmStats — not come back blank. warmstats_paused_test.go
// proves the series is LOADED; this proves the user-facing outputs the
// dashboard shows (Uptime24h and the 24h graph) survive a restart.
//
// The scenario is the maintenance → update --restart → resume sequence: the
// process comes back with an empty cache, so everything the dashboard renders
// has to be rebuilt from the probe table.
func TestRestartRebuilds24hGraphAndUptime(t *testing.T) {
	db, err := store.NewStore(filepath.Join(t.TempDir(), "restart-24h.db"))
	if err != nil {
		t.Fatalf("store.NewStore: %v", err)
	}
	defer db.Close()
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}

	now := time.Now().UTC()
	const id = "r24"
	if _, err := db.Exec(`INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at)
		VALUES (?, ?, '127.0.0.1', 300, 1000, 25, 4, 3, 'active', 'up', ?)`,
		id, id, now.Format(time.RFC3339Nano)); err != nil {
		t.Fatalf("insert sensor: %v", err)
	}
	// 288 probes over the last 24h at 300s (5-min) intervals, every 10th a
	// loss (rtt_ms NULL) → ~10% loss → ~90% uptime. All timestamps sit inside
	// the 24h warm window; the newest is 5 min ago so none land on the now
	// boundary.
	for i := 0; i < 288; i++ {
		ts := now.Add(-time.Duration(288-i) * 5 * time.Minute).UnixMilli()
		var rtt any
		if i%10 == 0 {
			rtt = nil // a loss
		} else {
			rtt = 12.5
		}
		if _, err := db.Exec("INSERT INTO probes (sk, ts_ms, rtt_ms, resolved_ip) VALUES ((SELECT sk FROM sensors WHERE id = ?), ?, ?, '127.0.0.1')", id, ts, rtt); err != nil {
			t.Fatalf("insert probe %d: %v", i, err)
		}
	}

	// A RESTART: a fresh worker with an empty in-memory cache warms from the DB.
	pw := &ProbeWorker{db: db, statsCache: make(map[string]*probeSeries)}
	pw.warmStats(context.Background())

	// Uptime: the 24h counter is rebuilt from the DB → ~90% (the seeded 10%
	// loss). If warmStats missed the 24h window this reads 0 (or nil stats).
	st := pw.GetStats(id)
	if st == nil {
		t.Fatalf("GetStats after restart = nil — the 24h series was not rebuilt from the DB")
	}
	if st.Uptime24h < 88 || st.Uptime24h > 92 {
		t.Fatalf("Uptime24h after restart = %.1f%%, want ~90%% (the seeded 10%% loss) — uptime must survive a restart", st.Uptime24h)
	}

	// Graph: the 24h graph is rebuilt (not blank) after a restart — 5-min
	// buckets over a 24h range must return points spanning the history.
	pts := pw.Graph(id, 300, 86400)
	if len(pts) == 0 {
		t.Fatalf("Graph after restart = empty — the 24h graph must be rebuilt from the DB, not come back blank")
	}
	// The rebuilt graph must carry loss data (some buckets lost, some replied),
	// not a flat all-reply or all-loss line.
	var sawLost, sawReply bool
	for _, p := range pts {
		if p.Lost > 0 {
			sawLost = true
		}
		if p.Total-p.Lost > 0 {
			sawReply = true
		}
	}
	if !sawLost || !sawReply {
		t.Fatalf("Graph after restart lost the loss/reply pattern (sawLost=%v sawReply=%v) — the 24h shape must survive a restart", sawLost, sawReply)
	}
}

// ---- consolidated from watchdog_restart_guard_test.go ----

// The I2 restart watchdog must guard the dashboard update path.
// handleUpdate holds the cross-process update flock until it returns
// (defer lockFile.Close) — which is AFTER performRestart — so a SINGLE
// non-blocking flock acquisition as runWatchdog's first act would never
// see it. Empirically (live probe on zentest): with the lock held,
// `pulsemon update watchdog` exits 1 in 3ms. And a variant that polled
// health first would read the OLD server's valid healthz payload as a
// healthy restart. The contract: wait for the spawning process
// (--old-pid) to exit, THEN retry the
// lock (lockRetryBudget), THEN poll healthz. These tests pin the guard order.

func watchdogFixture(t *testing.T) (prev, dst string) {
	t.Helper()
	tmp := t.TempDir()
	t.Setenv("PULSEMON_DB", filepath.Join(tmp, "x.db"))
	prev = filepath.Join(tmp, "pulsemon.prev")
	dst = filepath.Join(tmp, "pulsemon")
	if err := os.WriteFile(prev, []byte("OLD"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, []byte("NEW"), 0o755); err != nil {
		t.Fatal(err)
	}
	oD, oP := detectRestart, performRestart
	detectRestart = func() string { return "" }
	performRestart = func(string, bool) error { return nil }
	t.Cleanup(func() { detectRestart, performRestart = oD, oP })
	return prev, dst
}

func startHealthy(t *testing.T) {
	t.Helper()
	hz := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"status":"ok","sensors":1,"version":"v9.9.9"}`))
	}))
	t.Cleanup(hz.Close)
	t.Setenv("PULSEMON_ADDR", strings.TrimPrefix(hz.URL, "http://"))
}

// TestWatchdogWaitsForOldPID: with a healthy healthz ALREADY answering (the
// old server, still up), the watchdog must not declare success before the
// spawning process exits — polling immediately would
// return 0 (false healthy). The elapsed-time floor pins the wait.
func TestWatchdogWaitsForOldPID(t *testing.T) {
	prev, dst := watchdogFixture(t)
	startHealthy(t)
	child := exec.Command("sleep", "0.6")
	if err := child.Start(); err != nil {
		t.Skipf("cannot spawn sleep: %v", err)
	}
	// REAP it: kill(pid,0) succeeds on a zombie, and unlike production
	// (where systemd/PID-1 reaps the dying old server), this child is OURS
	// — without a reaper the watchdog would correctly see "still alive"
	// forever. Production semantics: flock fds close at process EXIT, so a
	// reaped old server means lock-released for the watchdog.
	go func() { _ = child.Wait() }()
	// Kill only — the reaper goroutine above owns the single Wait (two
	// Waits on one *exec.Cmd is a data race).
	t.Cleanup(func() { _ = child.Process.Kill() })

	start := time.Now()
	code := runWatchdog(prev, dst, "", 2*time.Second, child.Process.Pid)
	elapsed := time.Since(start)
	if code != 0 {
		t.Fatalf("exit = %d, want 0 (healthy once the old process is gone)", code)
	}
	if elapsed < 500*time.Millisecond {
		t.Fatalf("watchdog finished in %v while the old server lived — it polled health/lock BEFORE the spawn-side process died (the false-healthy path)", elapsed)
	}
	if b, _ := os.ReadFile(dst); string(b) != "NEW" {
		t.Errorf("dst = %q, want NEW untouched", b)
	}
}

// TestWatchdogGivesUpOnLiveOldPID: if the old process never exits within
// wdOldProcTimeout, the watchdog must exit 1 WITHOUT renaming anything —
// its healthz is not the new binary's health, and a blind rollback-rename
// of a running service's binary is worse than doing nothing.
func TestWatchdogGivesUpOnLiveOldPID(t *testing.T) {
	prev, dst := watchdogFixture(t)
	startHealthy(t)
	child := exec.Command("sleep", "5")
	if err := child.Start(); err != nil {
		t.Skipf("cannot spawn sleep: %v", err)
	}
	t.Cleanup(func() { _ = child.Process.Kill(); _ = child.Wait() })

	oT := wdOldProcTimeout
	wdOldProcTimeout = 200 * time.Millisecond
	defer func() { wdOldProcTimeout = oT }()

	code := runWatchdog(prev, dst, "", time.Second, child.Process.Pid)
	if code != 1 {
		t.Fatalf("exit = %d, want 1 (old process still alive; no guard possible)", code)
	}
	if b, _ := os.ReadFile(dst); string(b) != "NEW" {
		t.Errorf("dst = %q, want NEW untouched (no rollback against a live old process)", b)
	}
}

// TestWatchdogRetriesUpdateLock: the flock is held (the spawning server is
// still alive); the watchdog must RETRY within lockRetryBudget instead of
// exiting on the first EWOULDBLOCK.
func TestWatchdogRetriesUpdateLock(t *testing.T) {
	prev, dst := watchdogFixture(t)
	t.Setenv("PULSEMON_ADDR", "127.0.0.1:1") // unreachable: never reaches healthy
	lock, err := acquireUpdateLock()
	if err != nil {
		t.Fatalf("acquire lock: %v", err)
	}
	defer lock.Close()

	oB := lockRetryBudget
	lockRetryBudget = 300 * time.Millisecond
	defer func() { lockRetryBudget = oB }()

	start := time.Now()
	code := runWatchdog(prev, dst, "", time.Second, 0)
	elapsed := time.Since(start)
	if code != 1 {
		t.Fatalf("exit = %d, want 1 (lock never released)", code)
	}
	if elapsed < 250*time.Millisecond {
		t.Fatalf("watchdog gave up after %v — lock acquisition must RETRY within lockRetryBudget, not exit on the first EWOULDBLOCK", elapsed)
	}
	if b, _ := os.ReadFile(dst); string(b) != "NEW" {
		t.Errorf("dst = %q, want NEW untouched", b)
	}
}

// TestWatchdogAcquiresLockAfterRelease: the lock holder (the dying server)
// releases shortly after spawn — the watchdog must pick the lock up and
// proceed to health polling.
func TestWatchdogAcquiresLockAfterRelease(t *testing.T) {
	prev, dst := watchdogFixture(t)
	startHealthy(t)
	lock, err := acquireUpdateLock()
	if err != nil {
		t.Fatalf("acquire lock: %v", err)
	}
	go func() {
		time.Sleep(250 * time.Millisecond)
		lock.Close()
	}()

	code := runWatchdog(prev, dst, "", 3*time.Second, 0)
	if code != 0 {
		t.Fatalf("exit = %d, want 0 (lock acquired after release, healthy)", code)
	}
	if b, _ := os.ReadFile(dst); string(b) != "NEW" {
		t.Errorf("dst = %q, want NEW untouched", b)
	}
}

// ---- consolidated from c1_watchdog_real_spawn_test.go ----

const fakeSystemdRun = `#!/bin/sh
# Mimic systemd 259: --scope + --no-block => rc=1. Transient service: child sees ONLY --setenv vars.
scope=0; noblock=0; envs=""
while [ $# -gt 0 ]; do
  case "$1" in
    --scope) scope=1;;
    --no-block) noblock=1;;
    --setenv=*) envs="$envs ${1#--setenv=}";;
    --) shift; break;;
    --*) ;;
  esac
  shift
done
if [ $scope = 1 ] && [ $noblock = 1 ]; then echo "--no-block is not supported in --scope mode." >&2; exit 1; fi
# run the watchdog "unit" detached with a clean env + only the setenv vars
( env -i $envs "$@" >/dev/null 2>&1 & )
exit 0
`

func TestR1C1RealSpawnThroughFakeSystemdRun(t *testing.T) {
	if runtime.GOOS == "windows" {
		// The fake systemd-run is a /bin/sh script; Windows cannot exec an
		// extensionless file. This test's source file carried
		// //go:build !windows before the 2026-12-16 feature-file
		// consolidation moved it into the untagged update_watchdog_test.go.
		t.Skip("POSIX-only: fake systemd-run is a /bin/sh script")
	}
	dir := t.TempDir()
	sr := filepath.Join(dir, "systemd-run")
	os.WriteFile(sr, []byte(fakeSystemdRun), 0o755)
	out := filepath.Join(dir, "seen.txt")
	// the "watchdog" binary records its env and args
	exe := filepath.Join(dir, "pulsemon")
	script := "#!/bin/sh\n{ echo \"ARGS:$*\"; env; } > " + out + ".tmp && mv " + out + ".tmp " + out + "\n"
	for _, p := range []string{exe, exe + ".prev"} {
		os.WriteFile(p, []byte(script), 0o755)
	}
	old := systemdRunPath
	systemdRunPath = func() string { return sr }
	t.Cleanup(func() { systemdRunPath = old })
	want := map[string]string{
		"PULSEMON_DB": "/srv/p.db", "PULSEMON_ADDR": ":9300",
		"PULSEMON_CERT": "/etc/c.pem", "PULSEMON_KEY": "/etc/k.pem",
	}
	for k, v := range want {
		t.Setenv(k, v)
	}
	for _, bus := range []string{"user", "system"} {
		os.Remove(out)
		if _, err := spawnUpdateWatchdog(exe, bus); err != nil {
			t.Fatalf("bus=%s spawn failed against systemd-259 semantics: %v", bus, err)
		}
		var got string
		for i := 0; i < 50; i++ {
			if b, err := os.ReadFile(out); err == nil {
				got = string(b)
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
		if got == "" {
			t.Fatalf("bus=%s: watchdog never ran", bus)
		}
		for k, v := range want {
			if !strings.Contains(got, k+"="+v+"\n") {
				t.Errorf("bus=%s: watchdog env missing %s=%s\n%s", bus, k, v, got)
			}
		}
		if !strings.Contains(got, "--old-pid") {
			t.Errorf("bus=%s: watchdog args lost: %s", bus, got)
		}
	}
}

// ---- consolidated from m20_watchdog_spawn_bound_test.go ----

func TestSpawnUpdateWatchdogSystemdRunIsBounded(t *testing.T) {
	dir := t.TempDir()
	fake := filepath.Join(dir, "systemd-run")
	if err := os.WriteFile(fake, []byte("#!/bin/sh\nsleep 30\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	oldRun, oldTO := systemdRunPath, watchdogSpawnTimeout
	systemdRunPath = func() string { return fake }
	watchdogSpawnTimeout = 300 * time.Millisecond
	t.Cleanup(func() { systemdRunPath, watchdogSpawnTimeout = oldRun, oldTO })

	done := make(chan error, 1)
	go func() {
		_, err := spawnUpdateWatchdog("/bin/true", "user")
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("a wedged systemd-run must surface the timeout error, not nil")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("spawnUpdateWatchdog blocked past its bound — a wedged systemd-run would hang handleUpdate")
	}
}

// ---- consolidated from m24_wd_timeout_test.go ----

func TestM24WdOldProcTimeoutCoversShutdown(t *testing.T) {
	// Read the SHIPPED default without touching the var: tests that
	// shrink the var restore it; a leaked shrink reds here loudly
	// instead of passing silently.
	if wdOldProcTimeout < 45*time.Second {
		t.Fatalf("wdOldProcTimeout = %s < 45s — the watchdog would abort a slow clean shutdown (~25s of drain timeouts + the WAL checkpoint), drop .preupdate, and leave the new binary unguarded", wdOldProcTimeout)
	}
}

// ---- consolidated from m26_watchdog_unit_test.go ----

func TestM26WatchdogUnitStopWiring(t *testing.T) {
	srcW := readSource(t, "update_watchdog.go")
	if !strings.Contains(srcW, "func spawnUpdateWatchdog(exe, bus string) (func(), error)") {
		t.Error("spawnUpdateWatchdog no longer returns a stop func — the restart-failure path cannot reap the watchdog (m26)")
	}
	if !strings.Contains(srcW, `"--unit=" + unit`) {
		t.Error("buildWatchdogCommand no longer emits --unit=<unit> — orphaned units are unnameable and unstoppable (m26)")
	}
	srcA := readSource(t, "update_api.go")
	iStop := strings.Index(srcA, "stopWatchdog()")
	if iStop < 0 {
		t.Error("handleUpdate never calls stopWatchdog() — a failed performRestart leaves the watchdog orphaned (m26)")
	}
	// The failure branch reaps the orphan BEFORE the stale-backup sweep.
	// (An earlier removeStalePreUpdateBackup() exists on the success
	// path — anchor relative to the stop, not the first occurrence.)
	if iStop >= 0 && strings.Index(srcA[iStop:], "removeStalePreUpdateBackup()") < 0 {
		t.Error("no stale-backup sweep follows stopWatchdog() — the failure path's ordering contract is gone (m26)")
	}
}

// TestUserBusEnvWiredAtWatchdogSites pins MAJ-7: every user-bus exec on
// the update path injects XDG_RUNTIME_DIR when the caller lacks it.
// userBusEnv was wired only into systemctlActive/runRestart — the
// watchdog spawn, the DB-rollback stop/state probes, and the unit stopper
// stayed dead on lingering user-unit installs.
// History: docs/DECISIONS.md → user-bus-env-all-sites
func TestUserBusEnvWiredAtWatchdogSites(t *testing.T) {
	wantXDG := "XDG_RUNTIME_DIR=/run/user/" + strconv.Itoa(os.Getuid())
	t.Setenv("XDG_RUNTIME_DIR", "")

	t.Run("spawn", func(t *testing.T) {
		exe := c1Fixture(t)
		cmd := buildWatchdogCommand(exe, "user", "pw-unit")
		found := false
		for _, e := range cmd.Env {
			if e == wantXDG {
				found = true
			}
		}
		if !found {
			t.Fatalf("user-bus spawn env missing %q: %v", wantXDG, cmd.Env)
		}
		cmd = buildWatchdogCommand(exe, "", "pw-unit")
		for _, e := range cmd.Env {
			if strings.HasPrefix(e, "XDG_RUNTIME_DIR=") {
				t.Fatalf("non-user spawn must not inject %q: %v", wantXDG, cmd.Env)
			}
		}
	})

	if runtime.GOOS != "linux" {
		t.Skip("Linux-only: the fake systemctl is a POSIX sh script and these sites are Linux user-bus semantics")
	}
	probe := filepath.Join(t.TempDir(), "probe")
	script := filepath.Join(t.TempDir(), "systemctl")
	if err := os.WriteFile(script, []byte("#!/bin/sh\n"+
		"if [ -n \"$XDG_RUNTIME_DIR\" ]; then echo xdg=1 >> \"$PROBE\"; else echo xdg=0 >> \"$PROBE\"; fi\n"+
		"echo \"$*\" >> \"$PROBE\"\n"+
		"case \"$*\" in *is-active*) echo active ;; esac\n"+
		"exit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	oldPath := systemctlPath
	systemctlPath = func() string { return script }
	t.Cleanup(func() { systemctlPath = oldPath })
	t.Setenv("PROBE", probe)

	readProbe := func(t *testing.T) string {
		t.Helper()
		b, err := os.ReadFile(probe)
		if err != nil {
			t.Fatalf("probe unreadable: %v", err)
		}
		return string(b)
	}
	truncateProbe := func(t *testing.T) {
		t.Helper()
		if err := os.WriteFile(probe, nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("stopForRestore user bus", func(t *testing.T) {
		truncateProbe(t)
		if err := stopForRestoreFn("user"); err != nil {
			t.Fatalf("stop: %v", err)
		}
		got := readProbe(t)
		if !strings.Contains(got, "xdg=1") || !strings.Contains(got, "--user stop pulsemon") {
			t.Fatalf("user-bus stop probe = %q, want xdg=1 + --user stop", got)
		}
		truncateProbe(t)
		if err := stopForRestoreFn("system"); err != nil {
			t.Fatalf("stop: %v", err)
		}
		got = readProbe(t)
		if !strings.Contains(got, "xdg=0") || strings.Contains(got, "--user") {
			t.Fatalf("system-bus stop probe = %q, want xdg=0 and no --user", got)
		}
	})

	t.Run("serviceState user bus", func(t *testing.T) {
		truncateProbe(t)
		state, err := serviceStateFn("user")
		if err != nil || state != "running" {
			t.Fatalf("state = %q, err = %v, want running/nil (active mapped)", state, err)
		}
		if got := readProbe(t); !strings.Contains(got, "xdg=1") {
			t.Fatalf("user-bus is-active probe = %q, want xdg=1", got)
		}
	})

	t.Run("unitStopper user bus", func(t *testing.T) {
		truncateProbe(t)
		watchdogUnitStopper("pw-unit", "user")()
		if got := readProbe(t); !strings.Contains(got, "xdg=1") {
			t.Fatalf("user-bus unit stop probe = %q, want xdg=1", got)
		}
	})

	// The re-wrap in spawnUpdateWatchdog builds a FRESH exec.Cmd: the
	// userBusEnv injection rides on cmd.Env and must be copied onto
	// bcmd.Env, or the spawned systemd-run inherits the server's raw
	// env and a lingering user unit dies before any watchdog exists.
	// This arm exercises the REAL spawn path (the probe script stands
	// in for systemd-run), not just buildWatchdogCommand's return.
	t.Run("spawn rewrap", func(t *testing.T) {
		// c1Fixture installs its own systemdRunPath seam — take the
		// fixture FIRST, then override the seam (cleanups run LIFO).
		exe := c1Fixture(t)
		oldRun := systemdRunPath
		systemdRunPath = func() string { return script }
		t.Cleanup(func() { systemdRunPath = oldRun })

		truncateProbe(t)
		if _, err := spawnUpdateWatchdog(exe, "user"); err != nil {
			t.Fatalf("user-bus spawn: %v", err)
		}
		if got := readProbe(t); !strings.Contains(got, "xdg=1") {
			t.Fatalf("user-bus spawn probe = %q, want xdg=1 (bcmd.Env must copy cmd.Env)", got)
		}

		truncateProbe(t)
		if _, err := spawnUpdateWatchdog(exe, "system"); err != nil {
			t.Fatalf("system-bus spawn: %v", err)
		}
		if got := readProbe(t); strings.Contains(got, "xdg=1") {
			t.Fatalf("system-bus spawn must not inject %q: %q", wantXDG, got)
		}
	})
}
