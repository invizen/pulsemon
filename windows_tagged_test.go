//go:build windows

package main

import (
	"errors"
	"fmt"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// TestM12_WindowsBrokenSendErr pins the M12 Windows behavior: an
// invalidated datagram socket surfaces NATIVE Winsock errnos from
// windows.Sendto, and isBrokenSendErr must classify them Broken so the
// sensor cohort degrades to "warning" + healthz instead of flapping to
// false "error" outages.
//
// Runs on Windows; on the Linux gate it is COMPILE-verified via
// GOOS=windows GOARCH=amd64 go vet . (the Linux -race suite never
// compiles this file).
func TestM12_WindowsBrokenSendErr(t *testing.T) {
	// Positive controls: the Winsock errnos an invalidated socket produces,
	// bare and wrapped, plus the portable closed-conn sentinels.
	for name, err := range map[string]error{
		"WSAENOTSOCK":         windows.WSAENOTSOCK,
		"WSAEBADF":            windows.WSAEBADF,
		"WSANOTINITIALISED":   windows.WSANOTINITIALISED,
		"wrapped WSAENOTSOCK": &os.SyscallError{Syscall: "sendto", Err: windows.WSAENOTSOCK},
		"wrapped WSAEBADF":    fmt.Errorf("sendto: %w", windows.WSAEBADF),
		"net.ErrClosed":       net.ErrClosed,
		"os.ErrClosed":        os.ErrClosed,
	} {
		if !isBrokenSendErr(err) {
			t.Errorf("%s should be engine-broken on Windows", name)
		}
	}

	// Negative control: per-target Winsock errors stay a plain loss —
	// treating them as engine-broken would flag every sensor at once.
	for name, err := range map[string]error{
		"WSAECONNRESET":   windows.WSAECONNRESET,
		"WSAETIMEDOUT":    windows.WSAETIMEDOUT,
		"WSAEHOSTUNREACH": windows.WSAEHOSTUNREACH,
		"WSAEACCES":       windows.WSAEACCES,
	} {
		if isBrokenSendErr(err) {
			t.Errorf("%s classified as engine-broken; it is a per-target loss", name)
		}
	}

	// The premise of the defect, pinned: Go's EBADF/ENOTSOCK sentinels are
	// NOT the Winsock numbers Winsock returns — so the old direct-sentinel
	// shape provably could never match a real Winsock error on Windows.
	if syscall.Errno(windows.WSAENOTSOCK) == syscall.EBADF ||
		syscall.Errno(windows.WSAEBADF) == syscall.EBADF {
		t.Fatal("Winsock errno equals the EBADF sentinel — the M12 defect premise is wrong on this toolchain")
	}
}

// TestM6WindowsTransientRecvErrors pins the platform classifier used by
// both Windows receive loops, including the raw reader in ping.go.
func TestM6WindowsTransientRecvErrors(t *testing.T) {
	for _, err := range []error{
		windows.WSAECONNRESET,
		windows.WSAEMSGSIZE,
		windows.WSAENOBUFS,
		windows.WSAEINTR,
		windows.WSAEWOULDBLOCK,
		&os.SyscallError{Syscall: "recvfrom", Err: windows.WSAECONNRESET},
	} {
		if !isPlatformTransientRecvErr(err) {
			t.Errorf("%v should be transient and retryable", err)
		}
	}
	for _, err := range []error{windows.WSAENOTSOCK, windows.WSAETIMEDOUT, net.ErrClosed} {
		if isPlatformTransientRecvErr(err) {
			t.Errorf("%v must not be treated as a retryable receive error", err)
		}
	}
}

// ---- consolidated from windows_service_win_test.go ----

// These pins exercise the Windows restart seams. They COMPILE on the Linux
// gate box (GOOS=windows go vet) and RUN on the Windows QA box — the box
// suite cannot drive a live SCM from a test, so every seam is stubbed.

// TestRunRestartCommandNativeSCM pins the `pulsemon restart` subcommand:
// it drives the SCM through the seam (no powershell) with the service name
// const, and maps the outcome to the dispatch kinds.
func TestRunRestartCommandNativeSCM(t *testing.T) {
	old := restartServiceFn
	var got bool
	restartServiceFn = func() error { got = true; return nil }
	defer func() { restartServiceFn = old }()
	if k := runRestartCommand(); k != dExit0 {
		t.Fatalf("runRestartCommand() = %v, want dExit0", k)
	}
	if !got {
		t.Error("runRestartCommand must call the SCM restart seam")
	}
}

func TestRunRestartCommandFailure(t *testing.T) {
	old := restartServiceFn
	restartServiceFn = func() error { return errForTest }
	defer func() { restartServiceFn = old }()
	if k := runRestartCommand(); k != dExit1 {
		t.Fatalf("runRestartCommand() = %v on failure, want dExit1", k)
	}
}

// TestDetectRestartWindows pins the detector: a RUNNING service reports
// "windows-service", anything else (stopped, query failure) reports "" —
// the "no live service, install-and-hint" answer.
func TestDetectRestartWindows(t *testing.T) {
	old := scmStateFn
	defer func() { scmStateFn = old }()

	scmStateFn = func() (svc.State, error) { return svc.Running, nil }
	if d := detectRestartWindows(); d != "windows-service" {
		t.Errorf("running service: detectRestartWindows() = %q, want \"windows-service\"", d)
	}
	scmStateFn = func() (svc.State, error) { return svc.Stopped, nil }
	if d := detectRestartWindows(); d != "" {
		t.Errorf("stopped service: detectRestartWindows() = %q, want \"\"", d)
	}
	scmStateFn = func() (svc.State, error) { return 0, errForTest }
	if d := detectRestartWindows(); d != "" {
		t.Errorf("query failure: detectRestartWindows() = %q, want \"\"", d)
	}
}

// TestPerformRestartWindowsExternalOnly pins the staged-update contract:
// performRestartWindows is the EXTERNAL path only
// (an elevated console process — High-integrity tokens pass the SCM check)
// and always performs the synchronous stop→start. The in-service branch
// (self-restart via the SCM recovery action) is gone: the VSA cannot
// restart its own service (mandatory-integrity), and the in-dashboard
// update stages the binary instead of restarting (apiAutoRestart = false).
func TestPerformRestartWindowsExternalOnly(t *testing.T) {
	oldRestart := restartWindowsServiceFn
	var restarted bool
	restartWindowsServiceFn = func() error { restarted = true; return nil }
	defer func() { restartWindowsServiceFn = oldRestart }()
	if err := performRestartWindows("windows-service", false); err != nil {
		t.Fatalf("performRestartWindows: %v", err)
	}
	if !restarted {
		t.Error("performRestartWindows must perform the synchronous stop→start (the only remaining Windows restart path)")
	}
}

// TestWindowsUpdateStagedSeams pins the in-dashboard contract at the
// runtime seams: the Windows service cannot auto-restart from inside
// itself (the VSA's integrity wall), so the API must stage the binary and
// hand the operator the restart — apiAutoRestart is false and the hint
// names the Pulsemon service with its restart paths.
func TestWindowsUpdateStagedSeams(t *testing.T) {
	if apiAutoRestart {
		t.Error("apiAutoRestart must be false on Windows: the service's VSA cannot restart its own service (mandatory-integrity), so the in-dashboard update stages the binary")
	}
	if !strings.Contains(restartServiceHint, "Pulsemon") {
		t.Errorf("restartServiceHint must name the Pulsemon service: %q", restartServiceHint)
	}
}

// TestEnsureDataDirSidGrants pins the data-dir ACL grants at runtime:
// icacls must receive locale-independent SID grants (the English
// "Administrators" display name only resolves on English-locale Windows),
// each carrying the * prefix that forces SID interpretation, and a
// successful hardening leaves the dir in place.
func TestEnsureDataDirSidGrants(t *testing.T) {
	var granted []string
	oldICACLS, oldSID := runICACLS, currentUserSID
	runICACLS = func(dir string, grants ...string) (string, error) {
		granted = append(granted, grants...)
		return "ok", nil
	}
	currentUserSID = func() (string, error) { return "S-1-5-21-1111-2222-3333-1001", nil }
	t.Cleanup(func() { runICACLS, currentUserSID = oldICACLS, oldSID })

	dir := filepath.Join(t.TempDir(), "Pulsemon")
	t.Setenv("PULSEMON_DB", filepath.Join(dir, "pulsemon.db"))
	if err := ensureDataDir(); err != nil {
		t.Fatalf("ensureDataDir: %v", err)
	}
	if _, err := os.Stat(dir); err != nil {
		t.Errorf("the hardened dir must exist after a successful pass: %v", err)
	}
	// Both grants carry the * prefix: icacls resolves a bare S-1-5-... as a
	// domain\account name, so the owner grant must force SID interpretation
	// exactly like the well-known Administrators SID does.
	want := []string{"*S-1-5-32-544:(OI)(CI)F", "*S-1-5-21-1111-2222-3333-1001:(OI)(CI)F"}
	if len(granted) != len(want) {
		t.Fatalf("icacls grants = %v, want %v", granted, want)
	}
	for i := range want {
		if granted[i] != want[i] {
			t.Errorf("grant[%d] = %q, want %q (SID form, locale-independent)", i, granted[i], want[i])
		}
	}
}

// TestEnsureDataDirFailClosed pins the fail-closed half: a hardening
// failure must remove the dir it created — a leftover dir would make the
// next boot's os.Stat early-return skip the icacls pass forever, leaving
// the DB (bcrypt hashes + provider secrets) on the inherited
// BUILTIN\Users:(RX) ACL.
func TestEnsureDataDirFailClosed(t *testing.T) {
	oldICACLS, oldSID := runICACLS, currentUserSID
	runICACLS = func(dir string, grants ...string) (string, error) {
		return "access denied", errors.New("exit status 1")
	}
	currentUserSID = func() (string, error) { return "S-1-5-21-1111-2222-3333-1001", nil }
	t.Cleanup(func() { runICACLS, currentUserSID = oldICACLS, oldSID })

	dir := filepath.Join(t.TempDir(), "Pulsemon")
	t.Setenv("PULSEMON_DB", filepath.Join(dir, "pulsemon.db"))
	if err := ensureDataDir(); err == nil {
		t.Fatal("ensureDataDir must fail when the icacls hardening fails")
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Errorf("a failed hardening must remove the dir it created (stat err = %v, want not-exist) — a leftover dir skips the hardening on the next boot", err)
	}
}

// TestEnsureDataDirSidFailureCreatesNothing pins the ordering: the
// owner's SID is resolved before the dir exists, so a token failure
// plants no unhardened dir at all (and the icacls pass never runs).
func TestEnsureDataDirSidFailureCreatesNothing(t *testing.T) {
	oldICACLS, oldSID := runICACLS, currentUserSID
	runICACLS = func(dir string, grants ...string) (string, error) {
		t.Error("icacls must not run when the user SID cannot be resolved")
		return "", nil
	}
	currentUserSID = func() (string, error) { return "", errors.New("token failure") }
	t.Cleanup(func() { runICACLS, currentUserSID = oldICACLS, oldSID })

	dir := filepath.Join(t.TempDir(), "Pulsemon")
	t.Setenv("PULSEMON_DB", filepath.Join(dir, "pulsemon.db"))
	if err := ensureDataDir(); err == nil {
		t.Fatal("ensureDataDir must fail when the user SID cannot be resolved")
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Errorf("a SID failure must not create the dir (stat err = %v, want not-exist)", err)
	}
}
