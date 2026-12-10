package main

import (
	"os"
	"syscall"
)

// platformBrokenSendErrs: the engine-level (socket handle gone) send errors
// this platform's net stack surfaces. Linux: the EBADF/ENOTSOCK errnos.
// Windows counterpart: platform_send_errs_windows_test.go (native Winsock
// errnos — Go's EBADF/ENOTSOCK are synthetic constants there; see M12).
func platformBrokenSendErrs() map[string]error {
	return map[string]error{
		"EBADF":         syscall.EBADF,
		"ENOTSOCK":      syscall.ENOTSOCK,
		"wrapped EBADF": &os.SyscallError{Syscall: "sendto", Err: syscall.EBADF},
	}
}

// platformBrokenSendErr is one representative engine-broken send error.
func platformBrokenSendErr() error { return syscall.EBADF }
