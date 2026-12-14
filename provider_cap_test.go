// provider_cap_test.go — M12 pin: the raw-stored SMTP credential cap.
// username/password persist RAW (untrimmed), so the 256-byte cap must
// be checked against the raw length — whitespace padding would
// otherwise slip under the trimmed check.
package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSettingsPutCapsRawSMTPCredPadding(t *testing.T) {
	srv, _ := fixServerWithDB(t)
	// "a" + 500_000 spaces: trims to 1 byte (passes a trimmed check),
	// stores raw (500_001 bytes) pre-fix.
	padded := "a" + strings.Repeat(" ", 500_000)
	body, _ := json.Marshal(map[string]any{"providers": []map[string]any{
		{"kind": "smtp", "extra": map[string]string{"username": padded, "password": "x"}},
	}})
	req := httptest.NewRequest("PUT", "/api/settings", strings.NewReader(string(body)))
	rr := httptest.NewRecorder()
	srv.handleSettingsPut(rr, req)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("PUT padded smtp username: %d, want 400: %s", rr.Code, rr.Body.String())
	}
	if got := srv.db.GetSetting("smtp_username"); len(got) > maxProviderFieldLen {
		t.Fatalf("padded username persisted: %d bytes > cap", len(got))
	}
}

// Control: a credential at exactly the cap is accepted (the raw check
// must not over-refuse a legitimate max-length credential).
func TestSettingsPutAcceptsCapLengthSMTPCred(t *testing.T) {
	srv, _ := fixServerWithDB(t)
	atCap := strings.Repeat("a", maxProviderFieldLen)
	body, _ := json.Marshal(map[string]any{"providers": []map[string]any{
		{"kind": "smtp", "extra": map[string]string{"username": atCap, "password": "x"}},
	}})
	req := httptest.NewRequest("PUT", "/api/settings", strings.NewReader(string(body)))
	rr := httptest.NewRecorder()
	srv.handleSettingsPut(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("PUT cap-length smtp username: %d, want 200: %s", rr.Code, rr.Body.String())
	}
}
