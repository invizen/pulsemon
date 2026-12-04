//go:build windows

package main

import (
	"fmt"
	"net"
	"os"
	"syscall"
	"testing"

	"golang.org/x/sys/windows"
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
