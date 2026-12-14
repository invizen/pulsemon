package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// Review n7 (server half): the legacy webhook_url alias and a
// providers[] entry for google_chat in the SAME settings PUT silently
// overwrote one with the other. Ambiguity is now a 400.
// History: docs/DECISIONS.md -> n-batch-20261214-n7-settings-both

func TestN7SettingsPutRejectsBothGoogleChatForms(t *testing.T) {
	srv, _ := fixServerWithDB(t)

	t.Run("both-rejected", func(t *testing.T) {
		req := httptest.NewRequest("PUT", "/api/settings",
			strings.NewReader(`{"webhook_url":"https://chat.google.com/x","providers":[{"kind":"google_chat","url":"https://chat.google.com/y"}]}`))
		rr := httptest.NewRecorder()
		srv.handleSettingsPut(rr, req)
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("both forms: want 400, got %d: %s", rr.Code, rr.Body.String())
		}
		if !strings.Contains(rr.Body.String(), "not both") {
			t.Errorf("both forms: the 400 must name the ambiguity, got: %s", rr.Body.String())
		}
	})

	t.Run("providers-alone-ok", func(t *testing.T) {
		req := httptest.NewRequest("PUT", "/api/settings",
			strings.NewReader(`{"providers":[{"kind":"google_chat","url":"https://chat.google.com/y"}]}`))
		rr := httptest.NewRecorder()
		srv.handleSettingsPut(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("providers alone: want 200, got %d: %s", rr.Code, rr.Body.String())
		}
	})

	t.Run("webhook-url-alone-ok", func(t *testing.T) {
		req := httptest.NewRequest("PUT", "/api/settings",
			strings.NewReader(`{"webhook_url":"https://chat.google.com/x"}`))
		rr := httptest.NewRecorder()
		srv.handleSettingsPut(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("webhook_url alone: want 200, got %d: %s", rr.Code, rr.Body.String())
		}
	})
}