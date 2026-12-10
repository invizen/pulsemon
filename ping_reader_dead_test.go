package main

import (
	"net"
	"sync/atomic"
	"testing"
	"time"
)

// TestPingReaderGaveUpIsBroken pins M1 (2026-12-10 review): once the reply
// reader has given up, sends may still succeed but no reply can ever arrive.
// Ping must short-circuit with Broken=true (so deriveStatus holds/degrades
// to warning instead of treating every ICMP sensor as 100% loss) — and must
// do so immediately, not after waiting out the timeout.
func TestPingReaderGaveUpIsBroken(t *testing.T) {
	var sends int32
	e := &Engine{
		send: func(net.IP, uint16) error { atomic.AddInt32(&sends, 1); return nil },
		mode: "mock",
	}
	e.readerGaveUp.Store(true)
	probeErrCount.Store(0)
	t.Cleanup(func() { probeErrCount.Store(0) })

	start := time.Now()
	res := e.Ping(t.Context(), net.ParseIP("10.6.6.6").To4(), 2*time.Second)
	if el := time.Since(start); el > 500*time.Millisecond {
		t.Fatalf("Ping waited %v on a dead reader; must return immediately", el)
	}
	if !res.Lost || !res.Broken {
		t.Fatalf("want Lost+Broken for a dead reader, got %+v", res)
	}
	if res.Error == nil {
		t.Fatal("Broken result must carry an error")
	}
	if probeErrCount.Load() == 0 {
		t.Fatal("probeErrCount not bumped: the broken-probe banner would stay clear")
	}
	if n := atomic.LoadInt32(&sends); n != 0 {
		t.Fatalf("sent %d echo requests on a dead reader", n)
	}
}

// Live reader still takes the normal path (regression guard for the gate).
func TestPingReaderAliveNotBroken(t *testing.T) {
	e := &Engine{send: func(net.IP, uint16) error { return nil }, mode: "mock"}
	res := e.Ping(t.Context(), net.ParseIP("10.6.6.7").To4(), 30*time.Millisecond)
	if res.Broken {
		t.Fatalf("live reader reported Broken: %+v", res)
	}
}
