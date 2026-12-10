package main

import (
	"net"
	"os"
	"strings"
	"syscall"
	"testing"
)

// TestM12_BrokenSendErrPlatformSeam pins the M12 split: platform errno
// matching lives in isPlatformBrokenSendErr (per-platform file), and the
// shared isBrokenSendErr keeps only the portable closed-conn checks.
//
// The defect shape this replaces: isBrokenSendErr matched syscall.EBADF /
// syscall.ENOTSOCK directly. On Windows those sentinels are synthetic
// APPLICATION_ERROR constants Winsock never returns, so an invalidated
// datagram socket was never classified Broken — every ICMP sensor flipped
// to false "error" outages instead of "warning" + healthz degraded.
//
// The Windows BEHAVIOR is pinned by m12_windows_broken_send_win_test.go
// (//go:build windows; compile-verified on the gate via
// GOOS=windows GOARCH=amd64 go vet .). This file pins, on every platform:
// the behavior of the seam as compiled here, and the source-level wiring
// that makes the Windows behavior test meaningful.
func TestM12_BrokenSendErrPlatformSeam(t *testing.T) {
	// Behavioral (this platform): the seam keeps classifying engine-level
	// errors. Positive controls.
	positives := map[string]error{
		"ErrClosed":   net.ErrClosed,
		"OsErrClosed": os.ErrClosed,
	}
	// Platform errnos come from the per-platform helper: Go's EBADF/ENOTSOCK
	// are synthetic on Windows (the very M12 defect), so the Windows build
	// uses the native Winsock errnos instead.
	for name, err := range platformBrokenSendErrs() {
		positives[name] = err
	}
	for name, err := range positives {
		if !isBrokenSendErr(err) {
			t.Errorf("%s should be engine-broken", name)
		}
	}
	// Negative control: per-target errors must stay a plain loss.
	for name, err := range map[string]error{
		"ENETUNREACH":  syscall.ENETUNREACH,
		"EHOSTUNREACH": syscall.EHOSTUNREACH,
		"EPERM":        syscall.EPERM,
	} {
		if isBrokenSendErr(err) {
			t.Errorf("%s classified as engine-broken; it is a per-target loss", name)
		}
	}

	// Structural: the shared checker must DELEGATE to the platform seam and
	// must not match the Linux sentinels itself (the defect shape).
	pingSrc := stripGoComments(readSource(t, "ping.go"))
	body, ok := funcBody(pingSrc, "isBrokenSendErr")
	if !ok {
		t.Fatal("ping.go: isBrokenSendErr not found")
	}
	if !strings.Contains(body, "isPlatformBrokenSendErr(err)") {
		t.Errorf("ping.go: isBrokenSendErr no longer delegates to isPlatformBrokenSendErr — " +
			"platform errno matching was inlined back into shared code (the M12 defect shape)")
	}
	if strings.Contains(body, "syscall.EBADF") || strings.Contains(body, "syscall.ENOTSOCK") {
		t.Errorf("ping.go: isBrokenSendErr matches syscall.EBADF/ENOTSOCK directly — " +
			"on Windows those are synthetic constants Winsock never returns (the M12 defect shape)")
	}

	// Structural: the Windows override must match the NATIVE Winsock errnos
	// windows.Sendto actually returns.
	winSrc := readSource(t, "ping_windows.go")
	wbody, ok := funcBody(winSrc, "isPlatformBrokenSendErr")
	if !ok {
		t.Fatal("ping_windows.go: isPlatformBrokenSendErr not found")
	}
	for _, want := range []string{"windows.WSAENOTSOCK", "windows.WSAEBADF", "windows.WSANOTINITIALISED"} {
		if !strings.Contains(wbody, want) {
			t.Errorf("ping_windows.go: isPlatformBrokenSendErr does not match %s — "+
				"an invalidated Winsock socket would go unclassified (the M12 defect shape)", want)
		}
	}

	// Structural: the Linux override exists and matches the Linux sentinels
	// (positive control for the seam on this platform's build).
	linSrc := stripGoComments(readSource(t, "ping_linux.go"))
	lbody, ok := funcBody(linSrc, "isPlatformBrokenSendErr")
	if !ok {
		t.Fatal("ping_linux.go: isPlatformBrokenSendErr not found")
	}
	if !strings.Contains(lbody, "syscall.EBADF") || !strings.Contains(lbody, "syscall.ENOTSOCK") {
		t.Errorf("ping_linux.go: isPlatformBrokenSendErr no longer matches EBADF/ENOTSOCK")
	}
}
