package main

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"
)

// TestPingHostCancelledCtxNotBroken: the engine open fails because the
// caller's ctx is cancelled (a short-timeout pulse racing the boot
// retry). The result must be a clean Lost — no Broken flag, no
// probeErrCount bump — so the degraded-ICMP banner does not trip for a
// pulse that was merely cancelled.
func TestPingHostCancelledCtxNotBroken(t *testing.T) {
	orig := newEngineSeam
	newEngineSeam = func(context.Context) (*Engine, error) { return nil, context.Canceled }
	t.Cleanup(func() { newEngineSeam = orig })
	probeErrCount.Store(0)
	t.Cleanup(func() { probeErrCount.Store(0) })

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	res := pingHost(ctx, "127.0.0.1", time.Second, newDNSResolver())
	if res.Broken {
		t.Error("cancelled ctx during engine init classified as Broken — the ICMP banner would trip falsely")
	}
	if probeErrCount.Load() != 0 {
		t.Errorf("probeErrCount = %d for a cancelled pulse — the degraded banner would trip falsely", probeErrCount.Load())
	}
	if !res.Lost {
		t.Error("cancelled pulse should report Lost")
	}
}

// ---- consolidated from m14_ping_ctx_test.go ----

// m14: Engine.Ping returns immediately on an already-cancelled/expired
// ctx — no pending insert, no transmit, no probeErrCount reset — with
// the same result shapes the ctx.Done select arm produces.
// History: docs/DECISIONS.md -> m-batch-20261214-m14-ping-ctx-first.
func TestM14PingCtxFirst(t *testing.T) {
	e := &Engine{}
	ip := net.ParseIP("192.0.2.1")

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	// The early return must precede ALL work: no pending insert, no
	// probeErrCount reset. (The result shape alone cannot tell — the
	// ctx.Done select arm produces the same result after doing the
	// wasted work; and without the guard the nil e.send would panic.)
	probeErrCount.Store(7)
	n0 := len(pending)
	res := e.Ping(ctx, ip, time.Second)
	if probeErrCount.Load() != 7 {
		t.Fatalf("probeErrCount reset to %d on a cancelled ctx", probeErrCount.Load())
	}
	if len(pending) != n0 {
		t.Fatal("pending entry created on a cancelled ctx")
	}
	if !res.Lost {
		t.Fatal("cancelled ctx: expected loss")
	}
	if !errors.Is(res.Error, context.Canceled) {
		t.Fatalf("cancelled ctx: error = %v, want context.Canceled", res.Error)
	}

	// Deadline-expired ctx: the CLEAN loss shape (no Error), matching the
	// ctx.Done arm's deadline branch.
	ctx2, cancel2 := context.WithTimeout(context.Background(), -time.Second)
	defer cancel2()
	res2 := e.Ping(ctx2, ip, time.Second)
	if !res2.Lost {
		t.Fatal("expired ctx: expected loss")
	}
	if res2.Error != nil {
		t.Fatalf("expired ctx: error = %v, want clean loss", res2.Error)
	}
}
