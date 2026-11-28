package main

import (
	"regexp"
	"testing"
)

// TestHealthzClientsCloseIdleConnections pins n5 sub-item 2: the two
// short-lived healthz poll clients (waitHealthyWithTimeout,
// waitSensorCount) must close their transport's idle TLS connections on
// the way out. A bare &http.Client{} keeps its idle conns until GC, so a
// poll run against a TLS port leaves a half-open TLS session on the box
// for an unbounded time.
//
// Source-shape pin, not behavioral: the old shape's idle conn is reaped
// by the GC eventually, so a "server observes the close" test is racy —
// the deferred call IS the fix. Line-anchored so a comment naming the
// call cannot satisfy the pin.
//
// History: docs/DECISIONS.md → n5-close-idle-connections.
func TestHealthzClientsCloseIdleConnections(t *testing.T) {
	src := readSource(t, "update_install.go")
	pat := regexp.MustCompile(`(?m)^\tdefer client\.CloseIdleConnections\(\)$`)
	matches := pat.FindAllString(src, -1)
	if len(matches) != 2 {
		t.Fatalf("want exactly 2 `defer client.CloseIdleConnections()` lines (waitHealthyWithTimeout + waitSensorCount), got %d", len(matches))
	}
}
