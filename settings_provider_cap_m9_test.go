// M9 regression pins: the providers array is capped at 10 and duplicate kinds
// are rejected, bounding the per-provider 5s context.Background() DNS work that
// an unbounded array would pin onto the request goroutine (a LAN DoS).
package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// M9 #1: an 11-provider PUT 400s at the cap, before any per-provider DNS
// validation (which would pin the request goroutine for minutes).
func TestSettingsPutProvidersCapped(t *testing.T) {
	srv, _ := fixServerWithDB(t)
	provs := make([]map[string]any, 11)
	for i := range provs {
		provs[i] = map[string]any{"kind": "google_chat"}
	}
	body, _ := json.Marshal(map[string]any{"providers": provs})
	req := httptest.NewRequest("PUT", "/api/settings", strings.NewReader(string(body)))
	rr := httptest.NewRecorder()
	srv.handleSettingsPut(rr, req)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("PUT 11 providers: %d, want 400: %s", rr.Code, rr.Body.String())
	}
}

// M9 #2: a duplicate provider kind is rejected (a second google_chat is
// meaningless — the system can't tell two of them apart).
func TestSettingsPutRejectsDuplicateProviderKind(t *testing.T) {
	srv, _ := fixServerWithDB(t)
	body, _ := json.Marshal(map[string]any{"providers": []map[string]any{
		{"kind": "google_chat"},
		{"kind": "google_chat"},
	}})
	req := httptest.NewRequest("PUT", "/api/settings", strings.NewReader(string(body)))
	rr := httptest.NewRecorder()
	srv.handleSettingsPut(rr, req)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("PUT duplicate google_chat: %d, want 400: %s", rr.Code, rr.Body.String())
	}
}

// Control: 4 unique providers (one of each kind, no URLs) pass validation —
// the cap must not over-refuse a legitimate multi-provider save.
func TestSettingsPutAcceptsUniqueProviders(t *testing.T) {
	srv, _ := fixServerWithDB(t)
	body, _ := json.Marshal(map[string]any{"providers": []map[string]any{
		{"kind": "google_chat"},
		{"kind": "discord"},
		{"kind": "telegram"},
		{"kind": "smtp"},
	}})
	req := httptest.NewRequest("PUT", "/api/settings", strings.NewReader(string(body)))
	rr := httptest.NewRecorder()
	srv.handleSettingsPut(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("PUT 4 unique providers: %d, want 200: %s", rr.Code, rr.Body.String())
	}
}
