package main

import (
	"context"
	"strings"
	"testing"
	"time"
)

// m17: probeTCP takes the injected resolver (pingHost's shape), rejects
// Atoi-legal-but-validator-illegal ports ("007") via strictPort BEFORE
// any DNS work, and classifies the dial deadline with errors.Is.
// History: docs/DECISIONS.md -> m-batch-20261214-m17-probetcp-parity.
func TestM17ProbeTcpParity(t *testing.T) {
	// strictPort rejects "007" (Atoi accepted it): the port error must
	// surface BEFORE any DNS/dial work — DNS=false proves the order.
	r := probeTCP(context.Background(), "nonexistent-host-pulsemon-test.invalid:007", time.Second, defaultDNS)
	if !r.Lost {
		t.Fatal("expected loss for illegal port form")
	}
	if r.DNS {
		t.Fatal("port check did not precede DNS — strictPort not enforced first")
	}
	if r.Err == nil || !strings.Contains(r.Err.Error(), "out of range") {
		t.Fatalf("error = %v, want port-out-of-range", r.Err)
	}

	// errors.Is (not ==) on the dial deadline classification.
	src := readSource(t, "tcp.go")
	if !strings.Contains(src, "errors.Is(derr, context.DeadlineExceeded)") {
		t.Fatal("dial deadline still classified with ==")
	}
	if strings.Contains(src, "ctx.Err() == context.DeadlineExceeded") {
		t.Fatal("old == comparison still present")
	}
}
