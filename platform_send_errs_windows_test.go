package main

import (
	"os"

	"golang.org/x/sys/windows"
)

// platformBrokenSendErrs: the engine-level send errors Winsock actually
// returns for an invalidated socket (see ping_windows.go
// isPlatformBrokenSendErr). Linux counterpart: platform_send_errs_linux_test.go.
func platformBrokenSendErrs() map[string]error {
	return map[string]error{
		"WSAENOTSOCK":         windows.WSAENOTSOCK,
		"WSAEBADF":            windows.WSAEBADF,
		"wrapped WSAENOTSOCK": &os.SyscallError{Syscall: "sendto", Err: windows.WSAENOTSOCK},
	}
}

// platformBrokenSendErr is one representative engine-broken send error.
func platformBrokenSendErr() error { return windows.WSAENOTSOCK }
