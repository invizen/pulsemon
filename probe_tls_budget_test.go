package main

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

// M2 (2026-12-10 review): the TLS handshake draws from the probe's ABSOLUTE
// remaining budget. Against a TCP-open / TLS-stalling listener a sensor with
// a short timeout must (a) return on schedule AND (b) release the dialConn
// goroutine's socket promptly — not ~probeTLSHandshakeTimeout (10s) later,
// which pile up at short intervals and saturate MaxConnsPerHost.

// stallListener accepts TCP and never speaks TLS. closedAt receives the time
// each accepted conn was observed closed by the client (Read -> EOF/err).
func stallListener(t *testing.T) (addr string, accepted *atomic.Int32, closed chan time.Time) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	accepted = new(atomic.Int32)
	closed = make(chan time.Time, 8)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			go func() {
				defer c.Close()
				buf := make([]byte, 512)
				for { // swallow the ClientHello, never answer, notice the close
					if _, err := c.Read(buf); err != nil {
						closed <- time.Now()
						return
					}
				}
			}()
		}
	}()
	return ln.Addr().String(), accepted, closed
}

func TestProbeTLSHandshakeBoundedByProbeBudget(t *testing.T) {
	addr, accepted, closed := stallListener(t)
	const timeout = 400 * time.Millisecond

	start := time.Now()
	res := probeHTTP(context.Background(), "https://"+addr+"/", timeout, newCertTracker())
	elapsed := time.Since(start)

	if !res.Lost {
		t.Fatalf("a TLS-stalling endpoint must be a loss, got %+v", res)
	}
	if elapsed > timeout+700*time.Millisecond {
		t.Fatalf("probeHTTP took %v with timeout %v: it must return on its own deadline", elapsed, timeout)
	}
	if accepted.Load() == 0 {
		t.Fatal("test broken: the listener never saw the TCP connect")
	}
	// The release half: the client side of the stalled handshake must be
	// CLOSED shortly after the probe budget, not held for the 10s default.
	select {
	case at := <-closed:
		if held := at.Sub(start); held > timeout+1500*time.Millisecond {
			t.Fatalf("stalled handshake socket held %v (probe timeout %v): the dialConn goroutine outlived the probe budget", held, timeout)
		}
	case <-time.After(timeout + 3*time.Second):
		t.Fatalf("socket still open %v after a %v probe: dialConn is parked in the 10s handshake cap", time.Since(start), timeout)
	}
}

// TestProbeDeadlineBudgetHelpers pins remainingProbeBudget's contract.
func TestProbeDeadlineBudgetHelpers(t *testing.T) {
	if d, err := remainingProbeBudget(context.Background(), 10*time.Second); err != nil || d != 10*time.Second {
		t.Fatalf("no deadline: got (%v, %v), want the cap", d, err)
	}
	soon := context.WithValue(context.Background(), probeDeadlineKey{}, time.Now().Add(250*time.Millisecond))
	if d, err := remainingProbeBudget(soon, 10*time.Second); err != nil || d <= 0 || d > 250*time.Millisecond {
		t.Fatalf("remaining budget = (%v, %v), want 0 < d <= 250ms", d, err)
	}
	if d, err := remainingProbeBudget(soon, 50*time.Millisecond); err != nil || d != 50*time.Millisecond {
		t.Fatalf("cap below remaining must win: (%v, %v)", d, err)
	}
	spent := context.WithValue(context.Background(), probeDeadlineKey{}, time.Now().Add(-time.Second))
	if _, err := remainingProbeBudget(spent, 10*time.Second); err == nil {
		t.Fatal("spent budget must error")
	}
	// Both dial hooks refuse outright once the budget is spent — a redirect
	// hop cannot start a fresh TCP + 10s TLS budget.
	if _, err := probeDial(spent, "tcp", "192.0.2.1:80"); err == nil {
		t.Fatal("probeDial with a spent budget must fail without dialing")
	}
	if _, err := probeDialTLS(spent, "tcp", "192.0.2.1:443"); err == nil {
		t.Fatal("probeDialTLS with a spent budget must fail without dialing")
	}
}
