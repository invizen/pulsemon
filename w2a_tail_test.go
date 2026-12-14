package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// W2-A tail pins: m11#4 scheduleAlertRetry logging, N2 Google Chat test
// markdown, parseRetryAfter fractional seconds, SMTP log hygiene.

func captureLogTo(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(prev) })
	return &buf
}

// m11#4: a failed backdate write is logged (setAlertState already logs its
// own failures); a write aborted by shutdown (stopCtx) stays silent.
func TestScheduleAlertRetryLogsWriteError(t *testing.T) {
	db := newTestDB(t)
	_ = db.SetSetting("realert_min", "30")
	pw := NewProbeWorker(db)
	if _, err := db.Exec(`DROP TABLE alert_state`); err != nil {
		t.Fatal(err)
	}
	buf := captureLogTo(t)
	pw.scheduleAlertRetry("s1", "error", time.Time{})
	if !strings.Contains(buf.String(), "alert: failed to schedule retry for s1") {
		t.Fatalf("write error not logged; log = %q", buf.String())
	}
}

func TestScheduleAlertRetryShutdownAbortIsSilent(t *testing.T) {
	db := newTestDB(t)
	_ = db.SetSetting("realert_min", "30")
	pw := NewProbeWorker(db)
	if _, err := db.Exec(`DROP TABLE alert_state`); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	pw.stopCtx = ctx
	cancel()
	buf := captureLogTo(t)
	pw.scheduleAlertRetry("s1", "error", time.Time{})
	if buf.Len() != 0 {
		t.Fatalf("shutdown abort must not log: %q", buf.String())
	}
}

// N2: the Google Chat test alert must use Google Chat markup (*bold*), not
// Discord's **bold**.
func TestGoogleChatTestAlertUsesGChatMarkup(t *testing.T) {
	db := newTestDB(t)
	var got string
	withPlainTransport(t, func() {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			b, _ := io.ReadAll(r.Body)
			var m map[string]any
			_ = json.Unmarshal(b, &m)
			got, _ = m["text"].(string)
			w.WriteHeader(200)
		}))
		defer srv.Close()
		if err := db.SetSetting("google_chat_url", srv.URL); err != nil {
			t.Fatal(err)
		}
		pw := NewProbeWorker(db)
		if ok, detail := pw.TestWebhook(context.Background(), "google_chat"); !ok {
			t.Fatalf("TestWebhook: %s", detail)
		}
	})
	if strings.Contains(got, "**") {
		t.Fatalf("Google Chat test alert carries Discord ** markup: %q", got)
	}
	if !strings.Contains(got, "*State*: *test*") {
		t.Fatalf("want the State line as *test*; got %q", got)
	}
}

// N2: Discord documents a FRACTIONAL Retry-After ("1.5") — Atoi missed it
// and fell back to the fixed schedule.
func TestParseRetryAfterFractionalSeconds(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		in   string
		want time.Duration
	}{
		{"1.5", 1500 * time.Millisecond},
		{" 0.25 ", 250 * time.Millisecond},
		{".5", 500 * time.Millisecond},
		{"999999.5", maxAlertRetryAfter},
		{"7", 7 * time.Second},
		// not a plain decimal -> fixed schedule
		{"NaN", 0}, {"Inf", 0}, {"+Inf", 0}, {"-1.5", 0}, {"1e3", 0},
		{"0x10", 0}, {"1.5.2", 0}, {".", 0}, {"1.5s", 0},
	} {
		if got := parseRetryAfter(c.in, now); got != c.want {
			t.Errorf("parseRetryAfter(%q) = %v, want %v", c.in, got, c.want)
		}
	}
}

// N2: no log line in alerts_transport.go may carry a bare `url` operand
// (for SMTP it is the operator's smtp_host) — it goes through logSafe like
// every other request/operator-supplied value (n9 log-forging guard).
func TestAlertTransportLogsSanitizeURL(t *testing.T) {
	src := readSource(t, "alerts_transport.go")
	for i, line := range strings.Split(src, "\n") {
		if strings.Contains(line, "log.Printf(") && strings.Contains(line, ", url") {
			t.Errorf("alerts_transport.go:%d logs a bare url: %s", i+1, strings.TrimSpace(line))
		}
	}
}
