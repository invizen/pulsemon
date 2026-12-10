package main

import (
	"bytes"
	"context"
	"log"
	"net"
	"regexp"
	"strings"
	"testing"
	"time"
)

var staleLogRemainRe = regexp.MustCompile(`serving stale IP \S+ for up to (\S+) more`)

// TestStaleIPLogReportsRemainingBudgetNotNegative pins the nits-core fix:
// the "serving stale IP" line must report the REMAINING staleness budget
// (staleMax minus the time since the entry expired). The entry is already
// expired when this path runs, so the old time.Until(stale.expires) form was
// always <= 0 and logged "for up to -3m0s more".
//
// NOT parallel: it swaps the process-wide standard logger (the log-pin
// convention) — t.Parallel() siblings would leak lines into the buffer or
// have theirs swallowed.
func TestStaleIPLogReportsRemainingBudgetNotNegative(t *testing.T) {
	const target = "stale-log-remaining-pulsemon-test.invalid"
	staleIP := net.ParseIP("10.12.0.1").To4()
	const age = 3 * time.Minute // expired 3m ago, well inside the 10m window

	var buf bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&buf)
	defer log.SetOutput(prev)

	d := failResolver(t)
	seedDNSCache(d, target, staleIP, age)
	got, err := d.resolveICMP(context.Background(), target)
	if err != nil {
		t.Fatalf("stale fallback failed: %v", err)
	}
	if !got.Equal(staleIP) {
		t.Fatalf("got %v, want stale %v", got, staleIP)
	}

	out := buf.String()
	// Positive control: the line must actually have been emitted, or the
	// negative assertion below would pass vacuously.
	m := staleLogRemainRe.FindStringSubmatch(out)
	if m == nil {
		t.Fatalf("no 'serving stale IP ... for up to X more' line logged; log=%q", out)
	}
	if strings.Contains(out, "up to -") {
		t.Fatalf("stale-IP log reports a negative remaining budget: %q", out)
	}
	rem, perr := time.ParseDuration(m[1])
	if perr != nil {
		t.Fatalf("unparseable remaining %q: %v", m[1], perr)
	}
	// Remaining = staleMax(10m) - 3m = 7m, minus a little test elapsed time.
	if want := d.staleMax - age; rem > want || rem < want-30*time.Second {
		t.Fatalf("remaining budget %v, want ~%v (staleMax-age)", rem, want)
	}
}
