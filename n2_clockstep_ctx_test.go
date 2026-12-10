package main

// Pins for finding N2 (clock-step and context-cancellation hygiene):
// final-recovery ordering by rowid, the stopCtx-bound alert-retry
// backdate, the disconnect-skippable login slow-down, and provider DNS
// validation bound to the caller's context.

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"pulsemon/internal/store"
)

// TestFinalRecoveryOrdersByIdNotTs reproduces the finding's failure: a
// backward NTP step makes the warning row carry a NEWER ts than the error
// row before it, so "ORDER BY ts DESC LIMIT 1 OFFSET 1" reads the warning
// row itself as the previous event and the final recovery is missed. The
// rowid ordering is immune because events is append-only.
func TestFinalRecoveryOrdersByIdNotTs(t *testing.T) {
	db := newTestDB(t)
	pw := NewProbeWorker(db)
	fcSensor(t, db, "s1", "s1", "active")
	mustExecN2(t, db, `INSERT INTO events (sensor_id, ts, from_status, to_status) VALUES ('s1', ?, 'error', 'warning')`, store.FormatTS(time.Now().Add(time.Hour)))
	mustExecN2(t, db, `INSERT INTO events (sensor_id, ts, from_status, to_status) VALUES ('s1', ?, 'warning', 'up')`, store.FormatTS(time.Now().Add(-time.Hour)))
	if !pw.finalRecoveryFromWarning(context.Background(), "s1", "warning", "up") {
		t.Fatal("ts-inverted fixture: ORDER BY id must still see the error->warning row (N2)")
	}
	// Control: a monotonic fixture answers the same under either ordering —
	// the pin cannot pass merely because id ordering is coarser.
	fcSensor(t, db, "s2", "s2", "active")
	mustExecN2(t, db, `INSERT INTO events (sensor_id, ts, from_status, to_status) VALUES ('s2', ?, 'error', 'warning')`, store.FormatTS(time.Now().Add(-2*time.Hour)))
	mustExecN2(t, db, `INSERT INTO events (sensor_id, ts, from_status, to_status) VALUES ('s2', ?, 'warning', 'up')`, store.FormatTS(time.Now().Add(-time.Hour)))
	if !pw.finalRecoveryFromWarning(context.Background(), "s2", "warning", "up") {
		t.Fatal("control: monotonic fixture must detect the final recovery")
	}
	// Control: up->warning->up flapping stays silent (the documented
	// contract: only the last error->warning->up is a final recovery).
	fcSensor(t, db, "s3", "s3", "active")
	mustExecN2(t, db, `INSERT INTO events (sensor_id, ts, from_status, to_status) VALUES ('s3', ?, 'up', 'warning')`, store.FormatTS(time.Now().Add(-2*time.Hour)))
	mustExecN2(t, db, `INSERT INTO events (sensor_id, ts, from_status, to_status) VALUES ('s3', ?, 'warning', 'up')`, store.FormatTS(time.Now().Add(-time.Hour)))
	if pw.finalRecoveryFromWarning(context.Background(), "s3", "warning", "up") {
		t.Fatal("control: up->warning->up flapping must stay silent")
	}
}

func mustExecN2(t *testing.T, db *store.Store, query string, args ...any) {
	t.Helper()
	if _, err := db.Exec(query, args...); err != nil {
		t.Fatalf("exec %s: %v", query, err)
	}
}

// TestScheduleAlertRetryWriteIsStopCtxBound pins that the backdate write
// carries stopCtx. The entry check (alertsEnabled/maintenance) cannot
// cover a cancel landing MID-statement; ExecContext aborts the write
// instead of racing db.Close() — the same hazard n9 guards on the sensor
// paths.
func TestScheduleAlertRetryWriteIsStopCtxBound(t *testing.T) {
	src := readSource(t, "alerts_state.go")
	fnIdx := strings.Index(src, "func (pw *ProbeWorker) scheduleAlertRetry(")
	if fnIdx < 0 {
		t.Fatal("scheduleAlertRetry not found in alerts_state.go")
	}
	body := src[fnIdx:]
	if end := strings.Index(body, "\n}\n"); end > 0 {
		body = body[:end]
	}
	if !strings.Contains(body, "ExecContext(pw.stopCtx") {
		t.Fatal("scheduleAlertRetry must write through ExecContext(pw.stopCtx) (N2)")
	}
	if strings.Contains(body, "pw.db.Exec(") {
		t.Fatal("scheduleAlertRetry still uses the context-less pw.db.Exec (N2)")
	}
}

// TestLoginSlowDownIsCtxSkippable pins that both slow-down sites select on
// the request context instead of sleeping unconditionally. The behavioral
// window (disconnect DURING the 200ms equalizer) is too flaky to pin
// directly — a pre-KDF cancel takes the existing refund path and never
// reaches the sleep, and a mid-sleep cancel is a ~200ms race — so this is
// source-shaped, with TestRejectedLoginIsSlowed (live client, elapsed >=
// loginSlowDown) as the behavioral control that the equalizer still fires.
func TestLoginSlowDownIsCtxSkippable(t *testing.T) {
	src := readSource(t, "auth_handlers.go")
	if n := strings.Count(src, "time.Sleep(loginSlowDown)"); n != 0 {
		t.Fatalf("auth_handlers.go still has %d bare time.Sleep(loginSlowDown) — the equalizer must be skippable on client disconnect (N2)", n)
	}
	if n := strings.Count(src, "case <-time.After(loginSlowDown):"); n != 2 {
		t.Fatalf("both slow-down sites (login + reauth) must select on the request context, found %d", n)
	}
}

// n2BlockingResolver stalls every lookup until the caller's context is
// done — the shape of a hung resolver at save time.
type n2BlockingResolver struct{}

func (n2BlockingResolver) LookupIP(ctx context.Context, network, host string) ([]net.IP, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

// TestSettingsPutProviderDNSHonorsRequestContext drives a settings PUT
// whose provider URL needs a DNS lookup, cancels the request mid-flight,
// and requires the handler to return promptly. With the old
// context.Background() bound the handler would sit the full 5s per-host
// cap regardless of the caller leaving.
func TestSettingsPutProviderDNSHonorsRequestContext(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	orig := webhookResolver
	webhookResolver = n2BlockingResolver{}
	t.Cleanup(func() { webhookResolver = orig })

	cctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	req := httptest.NewRequest(http.MethodPut, "/api/settings",
		strings.NewReader(`{"providers":[{"kind":"google_chat","url":"https://hang.test"}]}`))
	req = req.WithContext(cctx)
	rr := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		defer close(done)
		srv.handleSettingsPut(rr, req)
	}()
	time.Sleep(100 * time.Millisecond) // let the handler reach the DNS validation
	cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("handleSettingsPut outlived the canceled request ctx — provider DNS validation is not bound to r.Context() (N2)")
	}
}

// TestProviderDNSValidationThreadsCallerContext is the source-shape twin:
// no context.Background() 5s bound may remain in webhook.go, both DNS
// validators derive their cap from the caller, and both validateSettingsPut
// call sites thread r.Context().
func TestProviderDNSValidationThreadsCallerContext(t *testing.T) {
	wsrc := readSource(t, "webhook.go")
	if n := strings.Count(wsrc, "context.WithTimeout(context.Background(), 5*time.Second)"); n != 0 {
		t.Fatalf("webhook.go still bounds provider DNS with context.Background() (%d site(s)) — a settings PUT whose client left pins the resolver for the full 5s cap (N2)", n)
	}
	// m10: the 5s literal became webhookLookupTimeout (a test-shortenable var).
	if n := strings.Count(wsrc, "context.WithTimeout(ctx, 5*time.Second)") + strings.Count(wsrc, "context.WithTimeout(ctx, webhookLookupTimeout)"); n < 2 {
		t.Fatalf("validateWebhookURL/validateSMTPHost must derive their 5s cap from the CALLER context, found %d site(s)", n)
	}
	asrc := readSource(t, "api_settings.go")
	if n := strings.Count(asrc, "validateProviderUpdate(r.Context(),"); n != 2 {
		t.Fatalf("both validateSettingsPut provider call sites must thread r.Context(), found %d", n)
	}
}
