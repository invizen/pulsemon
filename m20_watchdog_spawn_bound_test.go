// m20_watchdog_spawn_bound_test.go — M20 pin: the synchronous
// systemd-run watchdog spawn is bounded (CommandContext + WaitDelay) —
// a wedged systemd-run must not hang handleUpdate (holding updateMu +
// the update flock) and starve performRestart.
package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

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
