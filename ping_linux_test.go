//go:build linux

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/sys/unix"
)

// ---- consolidated from engine_close_linux_test.go ----
func TestEngineReaderSurvivesSignalInterrupt(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("SIGURG/EINTR behavior is Linux-specific here")
	}
	e, err := NewEngine(context.Background())
	if err != nil {
		t.Skipf("ICMP engine unavailable on this host: %v", err)
	}
	defer e.Close()
	e.run()

	// Warm-up: prove the reader is alive and delivering on loopback.
	if res := e.Ping(context.Background(), net.ParseIP("127.0.0.1"), 500*time.Millisecond); res.Lost {
		t.Skip("loopback ICMP not available here — cannot prove reader delivery")
	}

	// Storm SIGURG at the process as fast as possible, exactly like the Go
	// runtime does (async preemption fires SIGURG at a random thread). A
	// reader that dies on its first EINTR — the production v0.1.21 bug —
	// dies on the first SIGURG that lands in its poll().
	stop := make(chan struct{})
	go func() {
		for {
			select {
			case <-stop:
				return
			default:
			}
			syscall.Kill(os.Getpid(), syscall.SIGURG)
		}
	}()

	const pings = 1000
	lost, consecLost := 0, 0
	for i := 0; i < pings; i++ {
		if res := e.Ping(context.Background(), net.ParseIP("127.0.0.1"), 100*time.Millisecond); res.Lost {
			lost++
			consecLost++
			// 10 consecutive losses = the reader is gone (each loss costs the
			// full 100ms timeout); fail fast instead of burning the rest.
			if consecLost >= 10 {
				close(stop)
				t.Fatalf("reader died under SIGURG storm: %d/%d lost, then 10 consecutive losses (reader must survive EINTR)", lost, i+1)
			}
		} else {
			consecLost = 0
		}
	}
	close(stop)

	// Final proof: after the storm the reader still delivers.
	time.Sleep(50 * time.Millisecond)
	if res := e.Ping(context.Background(), net.ParseIP("127.0.0.1"), 500*time.Millisecond); res.Lost {
		t.Fatal("reader not delivering after SIGURG storm — it exited on EINTR")
	}
}

// ---- consolidated from icmp_reader_restart_test.go ----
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

// ---- consolidated from ping_recv_gap_test.go ----
func TestRecvToDeliverGapUnderLoad(t *testing.T) {
	const (
		nSensors = 500
		window   = 2 * time.Second
	)

	// One echo reply per sensor, distinct source IPs (the pending key is
	// seq+dst, so replies demux exactly like a real fleet).
	replies := make([][]byte, nSensors)
	srcs := make([]net.IP, nSensors)
	for i := range replies {
		ip := fmt.Sprintf("10.%d.%d.%d", i>>16&0xff, i>>8&0xff, i&0xff)
		srcs[i] = net.ParseIP(ip).To4()
		b, err := (&icmp.Message{
			Type: ipv4.ICMPTypeEchoReply, Code: 0,
			Body: &icmp.Echo{ID: 4242, Seq: i + 1, Data: probePayload},
		}).Marshal(nil)
		if err != nil {
			t.Fatalf("marshal reply %d: %v", i, err)
		}
		replies[i] = b
	}

	// Serve queue: the harness pushes the sensor indices it wants replies
	// for; readFn blocks on it exactly like a real socket blocking on
	// ReadFrom with no replies in flight.
	serveQ := make(chan int, nSensors)
	ready := make(chan int, nSensors)

	var t0 [nSensors]time.Time // reader-written, probe-i-read (ordering above)
	d := &linuxDgram{readFn: func(buf []byte) (int, net.Addr, error) {
		i, ok := <-serveQ
		if !ok {
			return 0, nil, fmt.Errorf("harness done")
		}
		t0[i] = time.Now() // the recvAt stand-in: ReadFrom just returned
		copy(buf, replies[i])
		return len(replies[i]), &net.UDPAddr{IP: srcs[i]}, nil
	}}

	e := &Engine{dgram: d, isDgram: true, done: make(chan struct{})}

	// Pre-insert the in-flight probes.
	pendingMu.Lock()
	chans := make([]chan time.Duration, nSensors)
	for i := 0; i < nSensors; i++ {
		chans[i] = make(chan time.Duration, 1)
		pending[mkKey(uint16(i+1), srcs[i])] = &pendingPing{start: time.Now(), ch: chans[i]}
	}
	pendingMu.Unlock()
	t.Cleanup(func() {
		close(e.done)
		close(serveQ)
		pendingMu.Lock()
		for i := range chans {
			delete(pending, mkKey(uint16(i+1), srcs[i]))
		}
		pendingMu.Unlock()
	})

	// GC pressure: churn the allocator so the window sees real GC cycles.
	gcDone := make(chan struct{})
	go func() {
		for {
			select {
			case <-gcDone:
				return
			default:
			}
			junk := make([]byte, 256*1024)
			junk[0]++
		}
	}()
	defer close(gcDone)

	// Per-probe stats (single writer each). Samples recorded only while
	// measuring is set: the first few hundred ms are the cold-start herd
	// (500 probe goroutines waking on their first replies), which is NOT
	// what a real fleet looks like — probes there are long-lived and the
	// reader nearly idle between replies. Steady state is the question.
	type stat struct {
		max   time.Duration
		count int
		sum   time.Duration
	}
	stats := make([]stat, nSensors)
	var measuring atomic.Bool
	time.AfterFunc(300*time.Millisecond, func() { measuring.Store(true) })

	var wg sync.WaitGroup
	for i := 0; i < nSensors; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			ch := chans[i]
			for {
				select {
				case <-ch:
				case <-time.After(2 * time.Second):
					return // window over (or starved): stop this probe
				}
				if measuring.Load() {
					g := time.Since(t0[i]) // t1 (deliver ran ~= now) - t0 (recv)
					if g > stats[i].max {
						stats[i].max = g
					}
					stats[i].sum += g
					stats[i].count++
				}
				// Next probe of this sensor: re-insert so the reader keeps
				// finding work and pendingMu keeps real-fleet contention.
				pendingMu.Lock()
				pending[mkKey(uint16(i+1), srcs[i])] = &pendingPing{start: time.Now(), ch: ch}
				pendingMu.Unlock()
				ready <- i
			}
		}(i)
	}

	// Seed the queue and keep it fed for the window.
	for i := 0; i < nSensors; i++ {
		serveQ <- i
	}
	deadline := time.Now().Add(window)
	go func() {
		for time.Now().Before(deadline) {
			select {
			case i := <-ready:
				select {
				case serveQ <- i:
				default:
				}
			case <-time.After(5 * time.Millisecond):
			}
		}
	}()

	e.run()
	time.Sleep(window)
	wg.Wait()

	// float64(time.Duration) is NANOSECONDS — display converts once.
	var sumMean, maxNs float64
	var served, withSamples int
	for i := range stats {
		if stats[i].count == 0 {
			continue
		}
		withSamples++
		served += stats[i].count
		sumMean += float64(stats[i].sum) / float64(stats[i].count)
		if float64(stats[i].max) > maxNs {
			maxNs = float64(stats[i].max)
		}
	}
	t.Logf("recv->deliver gap (steady state): probes=%d samples=%d max=%.3fms mean=%.3fms",
		nSensors, served, maxNs/1e6, (sumMean/float64(withSamples))/1e6)
	// Sanity only — the numbers above are the measurement.
	if served == 0 {
		t.Fatal("no samples collected")
	}
}

// ---- consolidated from ping_transient_test.go ----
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
