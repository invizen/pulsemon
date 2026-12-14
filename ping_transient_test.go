//go:build linux

package main

// M9 pins: the reader loops continue on known transient/per-packet
// receive errors instead of returning — a burst of them must not feed
// the supervisor's give-up streak (5 near-immediate returns bricked
// ICMP until restart).

import (
	"net"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// TestReaderContinuesOnTransientErrors: ENOBUFS forever. Pre-fix the
// reader returned on the first one; five near-immediate returns across
// restarts tripped readerGaveUp permanently. Post-fix the reader
// survives and keeps reading.
func TestReaderContinuesOnTransientErrors(t *testing.T) {
	var calls int32
	e := &Engine{done: make(chan struct{})}
	d := &linuxDgram{readFn: func(buf []byte) (int, net.Addr, error) {
		select {
		case <-e.done:
			return 0, nil, net.ErrClosed
		default:
		}
		atomic.AddInt32(&calls, 1)
		time.Sleep(time.Millisecond) // pace so the spin is testable, not hot
		return 0, nil, syscall.ENOBUFS
	}}
	e.dgram = d
	e.isDgram = true
	old := readerRestartDelay
	readerRestartDelay = 10 * time.Millisecond
	defer func() { readerRestartDelay = old }()

	e.run()
	time.Sleep(300 * time.Millisecond)
	if e.readerGaveUp.Load() {
		t.Fatal("reader gave up on transient ENOBUFS — a burst bricks ICMP until restart")
	}
	if got := atomic.LoadInt32(&calls); got < 10 {
		t.Fatalf("read calls = %d — the reader stopped on the transient error", got)
	}
	close(e.done)
}

// TestTransientRecvErrorsWiredInAllReaders: all three reader loops carry
// the transient-continue (the Windows path is compile-verified only —
// the gate box has no Windows host).
func TestTransientRecvErrorsWiredInAllReaders(t *testing.T) {
	for _, f := range []struct{ name, needle string }{
		{"ping.go", "errors.Is(err, syscall.ENOBUFS)"},
		{"ping_linux.go", "errors.Is(err, syscall.ENOBUFS)"},
		{"ping_windows.go", "windows.WSAENOBUFS"},
	} {
		src := readSource(t, f.name)
		if !strings.Contains(src, f.needle) {
			t.Fatalf("%s: transient-recv-error continue missing (%q)", f.name, f.needle)
		}
	}
}
