//go:build linux

package main

// m14b (linux): the TLS port save threads the request ctx — a cancelled
// ctx must fail the save (500) and leave the stored port alone; the live
// control saves. Needs newTLSTestServer (tls_race_test.go, //go:build
// linux) — split out of the untagged file so GOOS=windows vet stays
// green (same split as m16_tls_port_linux_test.go).

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestM14bTLSPortSaveCancelledCtxFailsLoud(t *testing.T) {
	srv, _ := newTLSTestServer(t)
	if err := srv.db.SetSetting("listener_https_port", "9299"); err != nil {
		t.Fatal(err)
	}
	putTLS := func(t *testing.T, body map[string]any, ctx context.Context) *httptest.ResponseRecorder {
		t.Helper()
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodPost, "/api/settings/tls", bytes.NewReader(b))
		req.Header.Set("Content-Type", "application/json")
		if ctx != nil {
			req = req.WithContext(ctx)
		}
		rec := httptest.NewRecorder()
		srv.handleTLSSettingsPut(rec, req)
		return rec
	}

	t.Run("cancelled-500-port-untouched", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		rec := putTLS(t, map[string]any{"port": 8443}, ctx)
		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("port-only PUT with cancelled ctx: %d, want 500: %s", rec.Code, rec.Body.String())
		}
		if got := srv.db.GetSetting("listener_https_port"); got != "9299" {
			t.Errorf("listener_https_port = %q after cancelled PUT; want the seeded 9299 — the save must not run on a hidden Background ctx", got)
		}
	})

	t.Run("live-200-port-saved", func(t *testing.T) {
		rec := putTLS(t, map[string]any{"port": 8443}, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("live-ctx port PUT: %d, want 200: %s", rec.Code, rec.Body.String())
		}
		if got := srv.db.GetSetting("listener_https_port"); got != "8443" {
			t.Errorf("listener_https_port = %q; want 8443", got)
		}
	})
}
