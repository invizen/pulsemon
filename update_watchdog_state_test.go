package main

// C4 pins: the watchdog's data-restore path must never touch the DB unless
// the service is CONFIRMED stopped. Pre-C4, serviceStateFn re-detected the
// bus via detectRestartSystemd() (is-active exit code only) and mapped
// "no bus", "activating", "deactivating", and empty/timeout output all to
// "stopped" — so a service mid-activation (holding the DB in InitSchema) or
// a wedged bus read as safe-to-restore, and restoreDatabaseFile deleted
// -wal/-shm and renamed the backup over a live DB.

import (
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	"pulsemon/internal/store"
)

// TestServiceStateLinuxMapping pins the real Linux serviceStateFn's state
// map against a fake systemctl: only a confirmed "inactive"/"failed" reads
// as "stopped"; transitional states read as "pending"; empty output,
// unknown states, and a missing bus fail closed ("" + err) and NEVER read
// as "stopped".
func TestServiceStateLinuxMapping(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux-only pin: this test maps the LINUX serviceStateFn's systemctl is-active output via the POSIX fake-systemctl stub. The Windows serviceStateFn queries the SCM (a real installed service); that shape is pinned at source level in windows_service_test.go. The Linux gate still enforces this pin.")
	}
	cases := []struct {
		name    string
		script  string
		bus     string
		want    string
		wantErr bool
	}{
		{"active", "echo active\nexit 0\n", "user", "running", false},
		{"inactive", "echo inactive\nexit 3\n", "user", "stopped", false},
		{"failed", "echo failed\nexit 3\n", "user", "stopped", false},
		{"activating", "echo activating\nexit 1\n", "user", "pending", false},
		{"deactivating", "echo deactivating\nexit 3\n", "user", "pending", false},
		{"reloading", "echo reloading\nexit 3\n", "user", "pending", false},
		{"empty-timeout", "exit 124\n", "user", "", true},
		{"unknown-state", "echo someotherstate\nexit 3\n", "user", "", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fakeSystemctl(t, tc.script)
			got, err := serviceStateFn(tc.bus)
			if (err != nil) != tc.wantErr {
				t.Fatalf("serviceStateFn(%q) err = %v, wantErr %v", tc.bus, err, tc.wantErr)
			}
			if got != tc.want {
				t.Fatalf("serviceStateFn(%q) = %q, want %q", tc.bus, got, tc.want)
			}
		})
	}

	// No spawn-time bus: fail closed WITHOUT probing systemctl at all —
	// the watchdog's parent (the running server) holds the DB open in
	// every environment where the bus is undetectable.
	t.Run("no-bus-fails-closed", func(t *testing.T) {
		log := fakeSystemctl(t, "echo active\nexit 0\n")
		got, err := serviceStateFn("")
		if err == nil {
			t.Fatal("serviceStateFn(\"\") must fail closed (no bus = cannot confirm the DB is unheld)")
		}
		if got != "" {
			t.Fatalf("state = %q, want \"\"", got)
		}
		if b, _ := os.ReadFile(log); len(b) != 0 {
			t.Fatalf("systemctl must not be invoked without a bus, got calls: %s", b)
		}
	})
}

// TestVerifySensorsRefusesRestoreWhenStopNotConfirmed pins the gate's
// post-stop re-check: a stop that "succeeds" but leaves the service NOT
// confirmed stopped (still transitional) must refuse the restore — a live
// writer still holds the DB.
func TestVerifySensorsRefusesRestoreWhenStopNotConfirmed(t *testing.T) {
	dir, prevBin, dstBin := setupVerifyFixture(t, 1, 3)

	oldWait, oldState, oldStop := restartSensorWait, serviceStateFn, stopForRestoreFn
	oldPerf, oldDetect := performRestart, detectRestart
	restartSensorWait = func(*store.Store, time.Duration) (int, bool, string) { return 1, true, "test" }
	// The service stays "pending" no matter what: the stop did not take.
	serviceStateFn = func(string) (string, error) { return "pending", nil }
	var stops int
	stopForRestoreFn = func(string) error { stops++; return nil }
	performRestart = func(string, bool) error { return nil }
	detectRestart = func() string { return "" }
	t.Cleanup(func() {
		restartSensorWait, serviceStateFn, stopForRestoreFn = oldWait, oldState, oldStop
		performRestart, detectRestart = oldPerf, oldDetect
	})

	verifySensorsIntactWatchdog(nil, prevBin, dstBin, "user")

	if n := liveSensorCount(t, dir); n != 1 {
		t.Errorf("live DB = %d sensors, want 1 (MUST be untouched — the stop was not confirmed stopped)", n)
	}
	if got, _ := os.ReadFile(dstBin); string(got) != "NEW" {
		t.Error("binary must NOT be rolled back when the stop is not confirmed")
	}
	if stops != 1 {
		t.Errorf("stops = %d, want 1 (the pending state must trigger a stop attempt)", stops)
	}
	if log := watchdogVerifyLog(t, dir); !strings.Contains(log, "refusing DB restore") {
		t.Errorf("log must record the refusal, got: %s", log)
	}
}

// TestVerifySensorsActivatingServiceNoRestore is the C4 end-to-end pin:
// the service is mid-activating (holding the DB in InitSchema) when the
// watchdog detects data loss. Pre-C4, detectRestartSystemd() reported ""
// for a non-active service, serviceStateFn read that as "stopped", and the
// restore overwrote the live DB. The fixed gate sees "pending", attempts
// the stop, the stop is refused (a service mid-activation is not stoppable
// on this path), and NOTHING is touched.
func TestVerifySensorsActivatingServiceNoRestore(t *testing.T) {
	dir, prevBin, dstBin := setupVerifyFixture(t, 1, 3)
	// The fake service: is-active prints "activating" (exit 1); stop is
	// refused (exit 1).
	fakeSystemctl(t, `echo "$@" >> LOG
if [ "$#" -ge 2 ] && [ "$2" = "stop" ]; then
  exit 1
fi
echo "activating"
exit 1
`)

	oldWait := restartSensorWait
	restartSensorWait = func(*store.Store, time.Duration) (int, bool, string) { return 1, true, "test" }
	t.Cleanup(func() { restartSensorWait = oldWait })

	verifySensorsIntactWatchdog(nil, prevBin, dstBin, "user")

	if n := liveSensorCount(t, dir); n != 1 {
		t.Errorf("live DB = %d sensors, want 1 (MUST be untouched — the service is mid-activation and holds the DB)", n)
	}
	if got, _ := os.ReadFile(dstBin); string(got) != "NEW" {
		t.Error("binary must NOT be rolled back while the service is mid-activation")
	}
	if log := watchdogVerifyLog(t, dir); !strings.Contains(log, "DATA LOSS") {
		t.Errorf("log must record the detected data loss, got: %s", log)
	}
}
