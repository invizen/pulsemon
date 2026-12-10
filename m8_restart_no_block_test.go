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

package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"pulsemon/internal/store"
)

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
	openHealthzDB = func() *store.Store { return nil }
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
	openHealthzDB = func() *store.Store { return nil }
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

		verifySensorsIntactWatchdog(nil, prevBin, dstBin, "user")
		if len(noBlocks) != 1 || noBlocks[0] {
			t.Fatalf("noBlock = %v, want [false] — external process, restart confirmed before the watchdog exits", noBlocks)
		}
	})
}
