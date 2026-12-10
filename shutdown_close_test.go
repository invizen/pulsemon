package main

import (
	"os"
	"strings"
	"testing"
)

// n4: when srv.Shutdown's 5s drain budget expires, Shutdown returns the
// ctx error and leaves the active connections OPEN — a handler that
// ignores its request context (a stuck third-party dial) would then run
// past the shutdown while the process tears down the worker and the DB.
// The Shutdown error branch must force-close the stragglers with
// srv.Close(). Source-shape pin (the n5.2 precedent): driving a real
// 5s drain timeout in a unit test is a slow, flaky way to pin a
// one-line teardown order.
func TestShutdownForciblyClosesOnDrainTimeout(t *testing.T) {
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatalf("read main.go: %v", err)
	}
	s := string(src)
	i := strings.Index(s, "srv.Shutdown(shutdownCtx)")
	if i < 0 {
		t.Fatal("main.go: the srv.Shutdown(shutdownCtx) call is gone — the pin cannot locate the shutdown block")
	}
	// The shutdown block runs from the Shutdown call to the baseCancel
	// that follows it.
	block := s[i:]
	j := strings.Index(block, "baseCancel()")
	if j < 0 {
		t.Fatal("main.go: baseCancel() after the Shutdown call is gone — refusing to scan the rest of the file as the shutdown block")
	}
	block = block[:j]
	if !strings.Contains(block, "srv.Close()") {
		t.Fatal("the Shutdown timeout branch must srv.Close() the stragglers (Shutdown alone leaves active connections open past the drain budget)")
	}
}
