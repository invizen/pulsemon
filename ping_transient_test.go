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
// the platform classifier and the captured backoff argument. The Windows
// path is compile-verified only — the gate box has no Windows host.
func TestTransientRecvErrorsWiredInAllReaders(t *testing.T) {
	for _, f := range []string{"ping.go", "ping_linux.go", "ping_windows.go"} {
		src := readSource(t, f)
		if !strings.Contains(src, "if isPlatformTransientRecvErr(err) {") {
			t.Fatalf("%s: platform transient-recv classifier missing", f)
		}
		if !strings.Contains(src, "time.After(backoff)") {
			t.Fatalf("%s: reader does not use the captured backoff argument", f)
		}
	}
	linuxSrc := readSource(t, "ping_linux.go")
	if !strings.Contains(linuxSrc, "syscall.ENOBUFS") {
		t.Fatal("Linux transient classifier missing ENOBUFS")
	}
	windowsSrc := readSource(t, "ping_windows.go")
	for _, want := range []string{"windows.WSAECONNRESET", "windows.WSAEMSGSIZE", "windows.WSAENOBUFS", "windows.WSAEINTR", "windows.WSAEWOULDBLOCK"} {
		if !strings.Contains(windowsSrc, want) {
			t.Fatalf("Windows transient classifier missing %s", want)
		}
	}
}

// TestReaderSupervisorCapturesTransientBackoff proves the supervisor passes
// the value captured before spawn, even if tests change the package var right
// after starting the reader.
func TestReaderSupervisorCapturesTransientBackoff(t *testing.T) {
	old := transientReadBackoff
	transientReadBackoff = 7 * time.Millisecond
	e := &Engine{done: make(chan struct{})}
	got := make(chan time.Duration, 1)
	runReaderSupervisor(e, "test", func(backoff time.Duration) {
		got <- backoff
		close(e.done)
	})
	transientReadBackoff = time.Hour
	defer func() { transientReadBackoff = old }()
	select {
	case backoff := <-got:
		if backoff != 7*time.Millisecond {
			t.Fatalf("reader backoff = %v, want captured 7ms", backoff)
		}
	case <-time.After(time.Second):
		t.Fatal("supervised reader did not run")
	}
	e.wg.Wait()
}

// TestReaderUsesCapturedTransientBackoff exercises the real Linux reader:
// changing the package var after run must not affect an active reader. The
// old package-var read also trips the race detector here.
func TestReaderUsesCapturedTransientBackoff(t *testing.T) {
	old := transientReadBackoff
	transientReadBackoff = time.Millisecond
	e := &Engine{done: make(chan struct{})}
	var calls int32
	d := &linuxDgram{readFn: func(buf []byte) (int, net.Addr, error) {
		atomic.AddInt32(&calls, 1)
		return 0, nil, syscall.ENOBUFS
	}}
	e.dgram = d
	e.isDgram = true
	stopped := false
	stop := func() {
		if !stopped {
			close(e.done)
			stopped = true
		}
	}
	defer func() {
		stop()
		e.wg.Wait()
		transientReadBackoff = old
	}()
	e.run()
	transientReadBackoff = time.Hour
	deadline := time.Now().Add(200 * time.Millisecond)
	for atomic.LoadInt32(&calls) < 3 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if got := atomic.LoadInt32(&calls); got < 3 {
		t.Fatalf("reader calls = %d, want continued retries with captured 1ms backoff", got)
	}
	stop()
	e.wg.Wait()
}
