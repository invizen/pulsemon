package main

// ping_ctx_loss_test.go — n1 pin: Ping's ctx.Done() arm distinguishes the
// two shapes of ctx loss. A DEADLINE expiry (production's ordinary loss:
// pingHost wraps every probe ctx with WithTimeout(start+timeout), and the
// reply timer starts only after DNS + send, so the deadline lands no
// later) returns the timer arm's CLEAN shape — {Lost: true}, no Error;
// callers read Error only under res.DNS, so the pre-fix shape's
// Error=DeadlineExceeded was set-and-dropped on every ordinary loss. A
// CANCELED ctx is the real caller-gone-away signal (shutdown / sensor
// removed or reconfigured) and KEEPS its Error — the fix must not flatten
// every ctx loss to clean. Harness: the mock-transport Engine of
// ping_timer_test.go (send succeeds, no reply ever lands).
// History: docs/DECISIONS.md → ping-deadline-loss-is-clean-loss

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"
)

// TestPingDeadlineLossIsClean: blackholed target, ctx deadline (20ms)
// expires long before the reply timer (1s timeout parameter) — the
// production ordering. The loss must be CLEAN: the timer arm's shape,
// no Error.
func TestPingDeadlineLossIsClean(t *testing.T) {
	e := &Engine{
		send: func(dst net.IP, seq uint16) error { return nil },
		mode: "mock",
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	res := e.Ping(ctx, net.ParseIP("10.6.6.6").To4(), 1*time.Second)
	if !res.Lost {
		t.Fatal("expected loss for blackholed target with expired deadline")
	}
	if res.Error != nil {
		t.Fatalf("deadline expiry is an ordinary loss (clean shape, like the timer arm); got Error: %v", res.Error)
	}
}

// TestPingCancelLossKeepsError: a canceled ctx is caller-gone-away — the
// Error must survive (regression guard against flattening every ctx loss).
func TestPingCancelLossKeepsError(t *testing.T) {
	e := &Engine{
		send: func(dst net.IP, seq uint16) error { return nil },
		mode: "mock",
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	res := e.Ping(ctx, net.ParseIP("10.6.6.6").To4(), 1*time.Second)
	if !res.Lost {
		t.Fatal("expected loss for canceled ctx")
	}
	if !errors.Is(res.Error, context.Canceled) {
		t.Fatalf("canceled ctx must keep its error; got: %v", res.Error)
	}
}
