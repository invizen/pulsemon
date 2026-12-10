package main

import (
	"fmt"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

// m8 (2026-12-10 review): storm-summary bounds — per-line target cap,
// last-line footer reservation, queue dedupe/cap, and the fire-time
// paused / scope re-check on the (retry-capable) delivery path.

// TestStormSummaryLongTargetStillNamesSensors: validURL admits 2048-byte
// targets. Before the per-line cap one such entry alone blew Discord's
// 2000-char cap, so truncateSummaryLines emitted "… and N more" with ZERO
// sensor names.
func TestStormSummaryLongTargetStillNamesSensors(t *testing.T) {
	long := "https://example.com/" + strings.Repeat("a", 2000)
	entries := []stormEntry{
		{id: "big", name: "bigsensor", target: long, oldState: "up", state: "error"},
		{id: "small", name: "smallsensor", target: "10.0.0.2", oldState: "up", state: "error"},
	}
	for _, tc := range []struct {
		name string
		out  string
		max  int
	}{
		{"discord", stormSummaryMarkdown(entries, discordContentMax, stormDirOutage, true), discordContentMax},
		{"google_chat", stormSummaryMarkdown(entries, googleChatMax, stormDirOutage, false), googleChatMax},
		{"telegram", stormSummaryHTML(entries, telegramTextMax, stormDirOutage), telegramTextMax},
	} {
		if n := utf8.RuneCountInString(tc.out); n > tc.max {
			t.Errorf("%s: %d runes exceeds cap %d", tc.name, n, tc.max)
		}
		if !strings.Contains(tc.out, "bigsensor") || !strings.Contains(tc.out, "smallsensor") {
			t.Errorf("%s: summary lost sensor names:\n%s", tc.name, tc.out)
		}
		if strings.Contains(tc.out, "more") {
			t.Errorf("%s: everything fits once targets are capped, but got a footer:\n%s", tc.name, tc.out)
		}
	}
	if got := utf8.RuneCountInString(capStormTarget(long)); got != stormLineTargetMax {
		t.Errorf("capStormTarget = %d runes, want %d", got, stormLineTargetMax)
	}
}

// TestTruncateSummaryLinesNoFooterWhenAllFit: a body that fits EXACTLY must
// not be cut for a footer it does not need (the footer was reserved even for
// the last line).
func TestTruncateSummaryLinesNoFooterWhenAllFit(t *testing.T) {
	header := "header"
	lines := []string{"line-one", "line-two", "line-three"}
	full := truncateSummaryLines(header, lines, 0)
	max := utf8.RuneCountInString(full) // exact fit
	if got := truncateSummaryLines(header, lines, max); got != full {
		t.Fatalf("exact-fit body was cut:\n got: %q\nwant: %q", got, full)
	}
	// One rune less must still truncate, within the cap, with a footer.
	got := truncateSummaryLines(header, lines, max-1)
	if !strings.Contains(got, "more") || utf8.RuneCountInString(got) > max-1 {
		t.Fatalf("over-cap body must truncate within the cap with a footer: %q", got)
	}
}

// TestStormQueueDedupesAndCaps: a flapping sensor keeps ONE queue entry
// (latest wins, first-seen position), and the queue never exceeds the cap.
func TestStormQueueDedupesAndCaps(t *testing.T) {
	var q []stormEntry
	for i := 0; i < 50; i++ {
		st := "error"
		if i%2 == 1 {
			st = "up"
		}
		q = appendStormEntry(q, stormEntry{id: "flappy", name: "flappy", oldState: "x", state: st})
	}
	if len(q) != 1 || q[0].state != "up" {
		t.Fatalf("flapping sensor: queue=%+v, want 1 entry holding the latest state", q)
	}
	q = appendStormEntry(q, stormEntry{id: "other", state: "error"})
	if len(q) != 2 || q[0].id != "flappy" || q[1].id != "other" {
		t.Fatalf("first-seen order broken: %+v", q)
	}

	old := stormQueueMax
	stormQueueMax = 3
	defer func() { stormQueueMax = old }()
	q = nil
	for i := 0; i < 10; i++ {
		q = appendStormEntry(q, stormEntry{id: fmt.Sprintf("s%d", i), state: "error"})
	}
	if len(q) != 3 {
		t.Fatalf("queue len = %d, want cap 3", len(q))
	}
	// A known id still updates when the queue is full.
	q = appendStormEntry(q, stormEntry{id: "s0", state: "warning"})
	if len(q) != 3 || q[0].state != "warning" {
		t.Fatalf("full queue must still update a known sensor in place: %+v", q)
	}
}

// TestStormSummaryRechecksPausedAndScope: sensors paused or taken out of the
// routing scope between queueing and delivery (flush or retry) are not named.
func TestStormSummaryRechecksPausedAndScope(t *testing.T) {
	withPlainTransport(t, func() {
		pw, db, getBodies, cleanup := newStormTestWorker(t)
		defer cleanup()
		for _, id := range []string{"keep", "paused", "outscope"} {
			insertStormSensor(t, db, id)
		}
		if _, err := db.Exec(`UPDATE sensors SET status='error'`); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(`UPDATE sensors SET state='paused' WHERE id='paused'`); err != nil {
			t.Fatal(err)
		}
		cur := pw.alertSettings()
		pw.alertCfg.Store(&alertSettings{
			scope:      "sensors",
			filter:     map[string]bool{"keep": true, "paused": true},
			realertMin: cur.realertMin,
			dests:      cur.dests,
		})
		var entries []stormEntry
		for _, id := range []string{"keep", "paused", "outscope"} {
			entries = append(entries, stormEntry{id: id, name: id, target: "127.0.0.1", oldState: "up", state: "error"})
		}
		pw.deliverStormSummary(entries, stormDirOutage, false)
		deadline := time.Now().Add(3 * time.Second)
		for len(getBodies()) == 0 && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
		bodies := getBodies()
		if len(bodies) != 1 {
			t.Fatalf("deliveries = %d, want 1", len(bodies))
		}
		b := bodies[0]
		if !strings.Contains(b, "keep") {
			t.Errorf("in-scope active sensor missing:\n%s", b)
		}
		if strings.Contains(b, "paused") || strings.Contains(b, "outscope") {
			t.Errorf("paused / out-of-scope sensors must not be named:\n%s", b)
		}
		if !strings.Contains(b, "1 sensors") {
			t.Errorf("header must count only the surviving sensor:\n%s", b)
		}
	})
}
