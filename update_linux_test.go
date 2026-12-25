//go:build linux

package main

import (
	"bytes"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func fdCount(t *testing.T) int {
	t.Helper()
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Skipf("cannot read /proc/self/fd: %v", err)
	}
	return len(entries)
}

// TestInstallBinaryRootOwnedPreserved pins the ownership-restoration fix:
// when the destination was root-owned, the install must leave it root-owned.
// The previous "uid != 0 || gid != 0" guard skipped the chown for exactly
// this case, so a non-root updater (with CAP_CHOWN) updating a root-installed
// binary left it owned by the updater. The test makes dst root-owned first
// (skipping when chown(0,0) isn't allowed — e.g. plain non-root without the
// capability) and requires it to still be root-owned after install.
func TestInstallBinaryRootOwnedPreserved(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "src")
	dst := filepath.Join(dir, "dst")
	if err := os.WriteFile(src, []byte("payload\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, []byte("old\n"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(dst, 0, 0); err != nil {
		t.Skip("cannot chown dst to root; run as root or with CAP_CHOWN to exercise the root-owned path")
	}
	if err := installBinary(src, dst, ""); err != nil {
		t.Fatalf("installBinary: %v", err)
	}
	after, err := os.Stat(dst)
	if err != nil {
		t.Fatal(err)
	}
	stAfter, ok := after.Sys().(*syscall.Stat_t)
	if !ok {
		t.Fatal("no Stat_t sysinfo after install")
	}
	if stAfter.Uid != 0 || stAfter.Gid != 0 {
		t.Fatalf("root-owned binary not preserved: after=%d:%d, want 0:0", stAfter.Uid, stAfter.Gid)
	}
}

// TestInstallBinaryNoFDLeak pins the descriptor leak: the old mustOpen path
// left the source's *os.File unclosed on every install, so repeated installs
// accumulated open fds (reclaimed only by GC). Fifty installs must not grow
// the fd table by more than a small margin.
func TestInstallBinaryNoFDLeak(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "src")
	dst := filepath.Join(dir, "dst")
	if err := os.WriteFile(src, []byte("payload\n"), 0644); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(dst, []byte("old\n"), 0644)

	before := fdCount(t)
	for i := 0; i < 50; i++ {
		if err := installBinary(src, dst, ""); err != nil {
			t.Fatalf("install %d: %v", i, err)
		}
	}
	after := fdCount(t)
	if delta := after - before; delta > 5 {
		t.Fatalf("fd count grew by %d across 50 installs (leak): before=%d after=%d", delta, before, after)
	}
}

// ---- consolidated from reexec_fail_test.go ----

// TestRequestRestartBareNoKillOnReexecFailure locks the Major fix: when
// the bare-process re-exec fails, requestRestart must NOT SIGTERM itself
// (which left the monitor dead with no successor — a TLS settings change
// became a permanent outage on any fork/exec failure). It must instead
// report restarted=false with an actionable hint and leave killSelf
// untouched.
func TestRequestRestartBareNoKillOnReexecFailure(t *testing.T) {
	defer setRestartFnsForTest(reexec, func() { syscall.Kill(os.Getpid(), syscall.SIGTERM) })

	killed := false
	setRestartFnsForTest(func() error { return errors.New("fork: resource temporarily unavailable") }, func() { killed = true })

	// Force the bare-process default branch: not systemd-managed, not a
	// container.
	t.Setenv("SYSTEMD_EXEC_PID", "")

	out := requestRestart()
	if killed {
		t.Fatal("requestRestart SIGTERMed itself despite re-exec failure — the outage bug is back")
	}
	if out.restarted {
		t.Fatal("restarted=true must not be reported when re-exec failed")
	}
	if !strings.Contains(out.hint, "re-exec failed") {
		t.Fatalf("hint should explain the failed re-exec, got: %q", out.hint)
	}
}

// TestRequestRestartBareKillsOnReexecSuccess is the happy-path twin: a
// successful re-exec MUST still self-SIGTERM so the child can bind.
func TestRequestRestartBareKillsOnReexecSuccess(t *testing.T) {
	defer setRestartFnsForTest(reexec, func() { syscall.Kill(os.Getpid(), syscall.SIGTERM) })

	killed := false
	setRestartFnsForTest(func() error { return nil }, func() { killed = true })

	t.Setenv("SYSTEMD_EXEC_PID", "")

	out := requestRestart()
	if !killed {
		t.Fatal("successful re-exec must still self-SIGTERM so the child can take the port")
	}
	if !out.restarted {
		t.Fatal("restarted=true expected on the successful re-exec path")
	}
}

// ---- consolidated from restart_command_test.go ----

// Finding 23 (runRestartCommand ordering): the `pulsemon restart` subcommand
// ran the BLOCKING restartSystemdService() before checking isSystemdManaged().
// For a systemd-managed process that is a self-restart — systemctl would
// target this very process and hang on its stop phase. The fix checks
// isSystemdManaged() FIRST and takes the detached-helper branch. These pins
// lock the ordering (and the platform autoRestarts contract) via the two new
// side-effect seams.

// TestAutoRestartsLinux locks the platform contract: on Linux,
// requestRestart actually performs a restart (systemd helper / container
// SIGTERM / bare re-exec), so the TLS settings response may report
// "restarting": true. (On Windows this returns false — the service can't
// re-exec itself — and is pinned by the Windows build.)
func TestAutoRestartsLinux(t *testing.T) {
	if !autoRestarts() {
		t.Fatal("autoRestarts() on linux = false, want true")
	}
}

// TestRunRestartCommandSystemdManagedTakesHelperBranch locks the
// helper-branch-first order: when WE are the systemd service process, runRestartCommand must
// take the detached-helper branch FIRST and never reach the blocking
// self-restart. Running the blocking restartSystemdService() before the
// isSystemdManaged() check would let a systemd-managed process call systemctl on
// itself.
func TestRunRestartCommandSystemdManagedTakesHelperBranch(t *testing.T) {
	t.Setenv("SYSTEMD_EXEC_PID", "12345")

	helperCalled := false
	blockingCalled := false
	origHelper := startRestartHelperFn
	origBlocking := restartSystemdServiceFn
	startRestartHelperFn = func() error { helperCalled = true; return nil }
	restartSystemdServiceFn = func() error { blockingCalled = true; return nil }
	t.Cleanup(func() {
		startRestartHelperFn = origHelper
		restartSystemdServiceFn = origBlocking
	})

	if got := runRestartCommand(); got != dExit0 {
		t.Fatalf("runRestartCommand (systemd-managed) = %v, want dExit0", got)
	}
	if !helperCalled {
		t.Fatal("systemd-managed path did not take the detached-helper branch")
	}
	if blockingCalled {
		t.Fatal("systemd-managed path reached the blocking self-restart (the regression)")
	}
}

// TestRunRestartCommandExternalCallerBlocks locks the complementary path: an
// EXTERNAL caller (console, the detached helper) is NOT systemd-managed, so
// the blocking systemctl restart is the correct (and only) action.
func TestRunRestartCommandExternalCallerBlocks(t *testing.T) {
	t.Setenv("SYSTEMD_EXEC_PID", "")

	helperCalled := false
	blockingCalled := false
	origHelper := startRestartHelperFn
	origBlocking := restartSystemdServiceFn
	startRestartHelperFn = func() error { helperCalled = true; return nil }
	restartSystemdServiceFn = func() error { blockingCalled = true; return nil }
	t.Cleanup(func() {
		startRestartHelperFn = origHelper
		restartSystemdServiceFn = origBlocking
	})

	if got := runRestartCommand(); got != dExit0 {
		t.Fatalf("runRestartCommand (external) = %v, want dExit0", got)
	}
	if !blockingCalled {
		t.Fatal("external caller did not take the blocking systemctl branch")
	}
	if helperCalled {
		t.Fatal("external caller took the helper branch (it is not systemd-managed)")
	}
}

// TestRunRestartCommandHelperFailureReports locks that a helper spawn
// failure is reported (non-zero exit) rather than silently falling through
// to the blocking self-restart.
func TestRunRestartCommandHelperFailureReports(t *testing.T) {
	t.Setenv("SYSTEMD_EXEC_PID", "12345")

	blockingCalled := false
	origHelper := startRestartHelperFn
	origBlocking := restartSystemdServiceFn
	startRestartHelperFn = func() error { return errors.New("spawn failed") }
	restartSystemdServiceFn = func() error { blockingCalled = true; return nil }
	t.Cleanup(func() {
		startRestartHelperFn = origHelper
		restartSystemdServiceFn = origBlocking
	})

	if got := runRestartCommand(); got != dExit1 {
		t.Fatalf("runRestartCommand (helper failure) = %v, want dExit1", got)
	}
	if blockingCalled {
		t.Fatal("helper failure fell through to the blocking self-restart")
	}
}

// TestRequestRestartReapsHelper: the systemd path of
// requestRestart spawns a detached `pulsemon restart` helper with
// cmd.Start() — without a (detached) cmd.Wait(), a helper that exits
// (systemctl restart fails) lingers as a <defunct> zombie child until the
// server dies. Source-shape pin: the Wait goroutine sits after the Start in
// the isSystemdManaged case.
func TestRequestRestartReapsHelper(t *testing.T) {
	fn, ok := funcBody(stripGoComments(readSource(t, "listener_linux.go")), "requestRestart")
	if !ok {
		t.Fatal("requestRestart not found in listener_linux.go")
	}
	startAt := strings.Index(fn, "cmd.Start()")
	waitAt := strings.Index(fn, "go func() { _ = cmd.Wait() }()")
	if startAt < 0 || waitAt < 0 || waitAt < startAt {
		t.Fatalf("systemd path: cmd.Start at %d, detached cmd.Wait at %d; want the reap AFTER the start", startAt, waitAt)
	}
}

// ---- consolidated from update_restore_test.go ----

// These pins lock the restoreDatabaseFile contract: the watchdog's
// data-loss restore must STREAM
// the backup to a same-directory temp file and rename it into place —
// never read the whole database into RAM, never truncate the live file
// in place. This path runs only after the watchdog has ALREADY proved
// data loss, so a power failure mid-restore must not be able to turn a
// recoverable situation (the .preupdate backup is intact) into a
// truncated live DB.

// fileIno returns the file's inode (0 if the platform hides it).
func fileIno(t *testing.T, path string) uint64 {
	t.Helper()
	st, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat %s: %v", path, err)
	}
	return st.Sys().(*syscall.Stat_t).Ino
}

// writeTestFile writes content to path with 0600 and returns the inode.
func writeTestFile(t *testing.T, path string, content []byte) uint64 {
	t.Helper()
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
	return fileIno(t, path)
}

// TestRestoreDatabaseFileAtomicSwap is the happy-path pin: the live file
// ends up byte-identical to the backup, the stale -wal/-shm are removed,
// no temp file is left behind, and — the atomicity mechanism itself —
// the live file's INODE CHANGES (a rename swap installs a new file; the
// old in-place rewrite kept the same inode, which is what made a power
// loss mid-write leave a truncated live DB).
func TestRestoreDatabaseFileAtomicSwap(t *testing.T) {
	dir := t.TempDir()
	backup := filepath.Join(dir, "pulsemon.db.preupdate")
	live := filepath.Join(dir, "pulsemon.db")

	backupData := make([]byte, 1<<20) // 1 MiB — a real DB is far bigger
	if _, err := rand.Read(backupData); err != nil {
		t.Fatalf("rand: %v", err)
	}
	oldData := bytes.Repeat([]byte("old-live-db-bytes\n"), 4096)
	writeTestFile(t, backup, backupData)
	oldIno := writeTestFile(t, live, oldData)
	if err := os.WriteFile(live+"-wal", []byte("stale-wal"), 0o600); err != nil {
		t.Fatalf("write wal: %v", err)
	}
	if err := os.WriteFile(live+"-shm", []byte("stale-shm"), 0o600); err != nil {
		t.Fatalf("write shm: %v", err)
	}

	if err := restoreDatabaseFile(backup, live); err != nil {
		t.Fatalf("restoreDatabaseFile: %v", err)
	}

	got, err := os.ReadFile(live)
	if err != nil {
		t.Fatalf("read live after restore: %v", err)
	}
	if !bytes.Equal(got, backupData) {
		t.Fatalf("live file after restore = %d bytes, want byte-identical to the %d-byte backup", len(got), len(backupData))
	}
	for _, stale := range []string{live + "-wal", live + "-shm"} {
		if _, err := os.Stat(stale); !os.IsNotExist(err) {
			t.Errorf("stale %s survived the restore (it would replay over the snapshot): %v", stale, err)
		}
	}
	st, err := os.Stat(live)
	if err != nil {
		t.Fatalf("stat live after restore: %v", err)
	}
	if st.Sys().(*syscall.Stat_t).Ino == oldIno {
		t.Error("live file kept its inode after restore — the swap is in-place, not a rename (a power loss mid-write would truncate the live DB)")
	}
	if mode := st.Mode().Perm(); mode != 0o600 {
		t.Errorf("restored file mode = %o, want 0600 (the DB is owner-only data)", mode)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("readdir: %v", err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".pulsemon-restore-") {
			t.Errorf("temp file %s left behind by the restore", e.Name())
		}
	}
}

// TestRestoreDatabaseFileFailureLeavesLiveIntact is the atomicity pin:
// a restore that fails MID-COPY (here: the backup path is a directory —
// os.Open accepts it, the first read fails) must return an error with
// the live file byte- AND inode-identical to before. In the old
// ReadFile+WriteFile shape the live file was truncated in place before
// the copy completed, so any failure in the window left a truncated DB.
func TestRestoreDatabaseFileFailureLeavesLiveIntact(t *testing.T) {
	dir := t.TempDir()
	live := filepath.Join(dir, "pulsemon.db")
	liveData := bytes.Repeat([]byte("precious-live-data\n"), 8192)
	oldIno := writeTestFile(t, live, liveData)

	// A directory as the "backup": Open succeeds, the copy fails on the
	// first read — the failure lands inside the copy, after any temp
	// file has been created.
	if err := restoreDatabaseFile(dir, live); err == nil {
		t.Fatal("restore from a directory backup succeeded — the copy failure must surface")
	}

	got, err := os.ReadFile(live)
	if err != nil {
		t.Fatalf("live file unreadable after a failed restore: %v", err)
	}
	if !bytes.Equal(got, liveData) {
		t.Fatalf("live file after a FAILED restore = %d bytes, want the untouched %d bytes (a failed restore must not touch the live DB)", len(got), len(liveData))
	}
	st, err := os.Stat(live)
	if err != nil {
		t.Fatalf("stat live: %v", err)
	}
	if st.Sys().(*syscall.Stat_t).Ino != oldIno {
		t.Error("live file's inode changed during a FAILED restore — it was replaced even though the copy failed")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("readdir: %v", err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".pulsemon-restore-") {
			t.Errorf("temp file %s leaked from a failed restore", e.Name())
		}
	}
}

// TestRestoreDatabaseFileNoBulkRead is the source-level audit (precedent:
// TestAPIRoutesAllSessionWrapped): the function must stream (Open +
// CreateTemp + Rename) and must not read the backup wholesale — an
// os.ReadFile of a hundreds-of-MB database is the memory regression this
// fix removes, and it is the shape that pairs with in-place truncation.
func TestRestoreDatabaseFileNoBulkRead(t *testing.T) {
	src, err := os.ReadFile("update_watchdog.go") // restoreDatabaseFile moved there in the file split
	if err != nil {
		t.Fatalf("read update_watchdog.go: %v", err)
	}
	body := string(src)
	start := strings.Index(body, "func restoreDatabaseFile(")
	if start < 0 {
		t.Fatal("restoreDatabaseFile not found in update_watchdog.go")
	}
	end := strings.Index(body[start:], "\n}")
	if end < 0 {
		t.Fatal("restoreDatabaseFile body not found")
	}
	fn := body[start : start+end]
	if strings.Contains(fn, "os.ReadFile") {
		t.Error("restoreDatabaseFile reads the backup wholesale (os.ReadFile) — a hundreds-of-MB restore loads the whole DB into RAM")
	}
	for _, want := range []string{"os.CreateTemp", "os.Rename", "io.Copy"} {
		if !strings.Contains(fn, want) {
			t.Errorf("restoreDatabaseFile is missing %s — the stream-to-temp + rename swap is what makes the restore atomic", want)
		}
	}
	if !strings.Contains(fn, "Sync()") {
		t.Error("restoreDatabaseFile does not fsync the temp file before the rename — a power loss after the rename's metadata write but before the data hits disk would install a zero-length DB")
	}
}

// ---- consolidated from listener_linux_test.go ----
func TestRestartSystemdServiceUserBusGetsRuntimeDir(t *testing.T) {
	t.Setenv("XDG_RUNTIME_DIR", "")
	probe := filepath.Join(t.TempDir(), "probe")
	script := filepath.Join(t.TempDir(), "systemctl")
	if err := os.WriteFile(script, []byte("#!/bin/sh\n"+
		"if [ -n \"$XDG_RUNTIME_DIR\" ]; then echo xdg=1 >> \"$PROBE\"; else echo xdg=0 >> \"$PROBE\"; fi\n"+
		"echo \"$*\" >> \"$PROBE\"\n"+
		"exit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	oldPath := systemctlPath
	systemctlPath = func() string { return script }
	t.Cleanup(func() { systemctlPath = oldPath })
	t.Setenv("PROBE", probe)

	if err := restartSystemdService(); err != nil {
		t.Fatalf("restart: %v", err)
	}
	b, err := os.ReadFile(probe)
	if err != nil {
		t.Fatalf("probe unreadable: %v", err)
	}
	got := string(b)
	if !strings.Contains(got, "xdg=1") || !strings.Contains(got, "--user restart pulsemon") {
		t.Fatalf("user-bus restart probe = %q, want xdg=1 + --user restart", got)
	}
}
