//go:build linux

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"golang.org/x/sys/unix"
	"log"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// TestFix_ICMPReaderRestartsAfterFatalError: a non-EINTR read error used to
// end the reader goroutine permanently, turning every later ICMP probe into
// a silent false loss. With the x/net/icmp netpoller-driven reader, a fatal
// ReadFrom error (not net.ErrClosed) causes the reader to return, and the
// supervisor loop in run() restarts it after readerRestartDelay.
func TestFix_ICMPReaderRestartsAfterFatalError(t *testing.T) {
	e, err := NewEngine(context.Background())
	if err != nil {
		t.Skipf("ICMP engine unavailable: %v", err)
	}
	defer e.Close()
	if !e.isDgram {
		t.Skip("datagram transport only")
	}
	old := readerRestartDelay
	readerRestartDelay = 20 * time.Millisecond
	defer func() { readerRestartDelay = old }()

	var calls int32
	d := e.dgram.(*linuxDgram)
	realRead := d.readFn
	d.readFn = func(buf []byte) (int, net.Addr, error) {
		n := atomic.AddInt32(&calls, 1)
		if n <= 2 {
			return 0, nil, unix.EIO // fatal for the reader
		}
		return realRead(buf)
	}
	e.run()
	deadline := time.Now().Add(3 * time.Second)
	// After 2 fatal errors, the supervisor restarts the reader, which makes
	// a 3rd read call (the real ReadFrom, which blocks waiting for data).
	// We only need to confirm the reader came back (3 calls) and is alive.
	for atomic.LoadInt32(&calls) < 3 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if atomic.LoadInt32(&calls) < 3 {
		t.Fatalf("reader did not come back after fatal errors (read calls=%d)", atomic.LoadInt32(&calls))
	}
	if atomic.LoadInt32(&e.readerAlive) != 1 {
		t.Fatal("reader not alive after restart")
	}
}

// ---- consolidated from n4_reader_supervisor_test.go ----

type n4SyncBuf struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *n4SyncBuf) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *n4SyncBuf) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// TestReaderSupervisorGivesUpAfterImmediateFailures: a reader whose reads
// all return immediately means a broken socket. The shared supervisor must
// stop after readerGiveUpStreak of them, record the give-up (readerGaveUp —
// EngineDead surfaces it to healthz), log it, and quit. The old per-platform
// loops had no cap: a dead socket restarted the reader once per
// readerRestartDelay forever, spamming the log.
func TestReaderSupervisorGivesUpAfterImmediateFailures(t *testing.T) {
	var calls int32
	d := &linuxDgram{readFn: func(buf []byte) (int, net.Addr, error) {
		atomic.AddInt32(&calls, 1)
		return 0, nil, errors.New("socket broken")
	}}
	e := &Engine{dgram: d, isDgram: true, done: make(chan struct{})}
	old := readerRestartDelay
	readerRestartDelay = 10 * time.Millisecond
	defer func() { readerRestartDelay = old }()

	var logBuf n4SyncBuf
	logOld := log.Writer()
	log.SetOutput(&logBuf)
	defer log.SetOutput(logOld)

	e.run()
	deadline := time.Now().Add(3 * time.Second)
	for !e.readerGaveUp.Load() && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if !e.readerGaveUp.Load() {
		t.Fatalf("reader did not give up after %d immediate failures (calls=%d)", readerGiveUpStreak, atomic.LoadInt32(&calls))
	}
	if got := atomic.LoadInt32(&calls); got != readerGiveUpStreak {
		t.Fatalf("read calls = %d, want exactly %d (no reads after give-up)", got, readerGiveUpStreak)
	}
	if atomic.LoadInt32(&e.readerAlive) != 0 {
		t.Fatal("readerAlive still 1 after give-up")
	}
	want := fmt.Sprintf("gave up after %d immediate failures", readerGiveUpStreak)
	if s := logBuf.String(); !strings.Contains(s, want) {
		t.Fatalf("give-up log line %q missing, got: %q", want, s)
	}
	// Let it sit: a resurrected reader would push calls past the cap.
	time.Sleep(100 * time.Millisecond)
	if got := atomic.LoadInt32(&calls); got != readerGiveUpStreak {
		t.Fatalf("reader resurrected after give-up (calls=%d)", got)
	}
	// Harmless if the supervisor already quit; stops a spinning one on failure.
	t.Cleanup(func() { close(e.done) })
}

// TestEngineDeadReflectsReaderGaveUp: EngineDead is the healthz surface for
// "ICMP cannot probe". A shared engine whose reader gave up must read dead,
// same as a failed open; a live engine with an alive reader must not.
func TestEngineDeadReflectsReaderGaveUp(t *testing.T) {
	sharedEngineMu.Lock()
	origInst, origErr := sharedEngineInst, sharedEngineErr
	sharedEngineMu.Unlock()
	t.Cleanup(func() {
		sharedEngineMu.Lock()
		sharedEngineInst, sharedEngineErr = origInst, origErr
		sharedEngineMu.Unlock()
	})

	live := &Engine{}
	sharedEngineMu.Lock()
	sharedEngineInst, sharedEngineErr = live, nil
	sharedEngineMu.Unlock()
	if EngineDead() {
		t.Fatal("EngineDead() = true for a live engine with an alive reader")
	}

	gaveUp := &Engine{}
	gaveUp.readerGaveUp.Store(true)
	sharedEngineMu.Lock()
	sharedEngineInst = gaveUp
	sharedEngineMu.Unlock()
	if !EngineDead() {
		t.Fatal("EngineDead() = false after the reader gave up, want true (silent failure mode must be healthz-visible)")
	}
}

// TestNewEngineSkipsRawFallbackOnCancelledContext: a cancelled ctx (shutdown
// racing the boot retry) must not spin up the raw fallback — the check has
// to come BEFORE newRawTransport, not merely exist somewhere in NewEngine.
func TestNewEngineSkipsRawFallbackOnCancelledContext(t *testing.T) {
	src := readSource(t, "ping.go")
	i := strings.Index(src, "func NewEngine(")
	if i < 0 {
		t.Fatal("NewEngine not found in ping.go")
	}
	end := strings.Index(src[i:], "// Mode reports")
	if end < 0 {
		t.Fatal("NewEngine end marker (\"// Mode reports\") not found")
	}
	body := src[i : i+end]
	k := strings.Index(body, "ctx.Err() != nil")
	m := strings.Index(body, "newRawTransport()")
	if k < 0 {
		t.Fatal("NewEngine: no ctx.Err() check before the raw fallback")
	}
	if m < 0 {
		t.Fatal("NewEngine: newRawTransport() call not found")
	}
	if k > m {
		t.Fatal("NewEngine: ctx.Err() check must come BEFORE the newRawTransport fallback")
	}
}

// TestReaderSupervisorWiring: all three readers run through the shared
// supervisor; the per-platform loops (and their restart logs) are gone.
func TestReaderSupervisorWiring(t *testing.T) {
	ping := readSource(t, "ping.go")
	if !strings.Contains(ping, `runReaderSupervisor(e, "raw", e.readRaw)`) {
		t.Fatal("ping.go: run() does not drive the raw reader through runReaderSupervisor")
	}
	for _, f := range []struct{ name, call string }{
		{"ping_linux.go", `runReaderSupervisor(e, "linux dgram"`},
		{"ping_windows.go", `runReaderSupervisor(e, "win dgram"`},
	} {
		src := readSource(t, f.name)
		if !strings.Contains(src, f.call) {
			t.Fatalf("%s: run() does not drive the reader through runReaderSupervisor", f.name)
		}
		if strings.Contains(src, "restarted after an unexpected stop") {
			t.Fatalf("%s: per-platform restart loop still present (supervisor moved to ping.go)", f.name)
		}
	}
}

// TestWinDgramParityPins: the Windows datagram parity items from N4 —
// WSAESOCKTNOSUPPORT in the fatal boot-error list, the To4 nil guard in
// send, and reply validation (type 0 + code 0 + our probe ID) in readDgram.
func TestWinDgramParityPins(t *testing.T) {
	wx := readSource(t, "ping_windows.go")
	for _, needle := range []string{
		"windows.WSAESOCKTNOSUPPORT,",
		"v4 := dst.To4()",
		"if v4 == nil {",
		"destination %v is not IPv4",
		"buf[0] == 0 && buf[1] == 0 && binary.BigEndian.Uint16(buf[4:]) == t.id", // m4: per-engine echo ID, not the shared constant
	} {
		if !strings.Contains(wx, needle) {
			t.Fatalf("ping_windows.go missing %q", needle)
		}
	}
}
