package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"pulsemon/internal/store"
)

// TestSettingsPutEnableWithoutURLIs400 pins the provider-enable-without-URL
// fix: the in-tx refusal wraps errProviderNeedsURL, so the settings PUT maps
// it to 400 with the refusal message. The old shape returned an untyped
// fmt.Errorf from applyProviderUpdateInTx, which fell through the SMTP-only
// errors.Is mapping to respondInternal: 500 "internal error" plus a spurious
// internal-error log line on ordinary client input.
// History: docs/DECISIONS.md -> provider-enable-without-url-400
func TestSettingsPutEnableWithoutURLIs400(t *testing.T) {
	srv, db := fixServerWithDB(t)
	body, _ := json.Marshal(map[string]any{"providers": []map[string]any{
		{"kind": "discord", "enabled": true},
	}})
	req := httptest.NewRequest("PUT", "/api/settings", strings.NewReader(string(body)))
	rr := httptest.NewRecorder()
	srv.handleSettingsPut(rr, req)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("PUT enable-without-URL: %d, want 400: %s", rr.Code, rr.Body.String())
	}
	if !strings.Contains(rr.Body.String(), "cannot be enabled without a URL") {
		t.Errorf("400 body %q must carry the refusal message", rr.Body.String())
	}
	// The refusal rolls the write tx back: no enabled flag may have landed.
	if v := db.GetSetting("discord_enabled"); v != "" {
		t.Errorf("discord_enabled = %q after a refused save; the tx must roll back", v)
	}
}

// Control: the same PUT WITH a URL still saves (200) — the 400 mapping must
// not over-refuse. A TEST-NET literal short-circuits the DNS pass (IP
// literals are judged without resolution), so the test stays hermetic.
func TestSettingsPutEnableWithURLStillSaves(t *testing.T) {
	srv, db := fixServerWithDB(t)
	body, _ := json.Marshal(map[string]any{"providers": []map[string]any{
		{"kind": "discord", "url": "https://192.0.2.1/hook", "enabled": true},
	}})
	req := httptest.NewRequest("PUT", "/api/settings", strings.NewReader(string(body)))
	rr := httptest.NewRecorder()
	srv.handleSettingsPut(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("PUT enable-with-URL: %d, want 200: %s", rr.Code, rr.Body.String())
	}
	if v := db.GetSetting("discord_enabled"); v != "1" {
		t.Errorf("discord_enabled = %q, want 1", v)
	}
}

// Control: a STORED URL counts as the effective URL — an enable-only PUT
// (no url field) succeeds when discord_url is already stored.
func TestSettingsPutEnableWithStoredURLStillSaves(t *testing.T) {
	srv, db := fixServerWithDB(t)
	if _, err := db.Exec(`INSERT INTO settings (setting_key, value, updated_at)
		VALUES ('discord_url', 'https://192.0.2.1/hook', ?)`, store.Now()); err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(map[string]any{"providers": []map[string]any{
		{"kind": "discord", "enabled": true},
	}})
	req := httptest.NewRequest("PUT", "/api/settings", strings.NewReader(string(body)))
	rr := httptest.NewRecorder()
	srv.handleSettingsPut(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("PUT enable-with-stored-URL: %d, want 200: %s", rr.Code, rr.Body.String())
	}
	if v := db.GetSetting("discord_enabled"); v != "1" {
		t.Errorf("discord_enabled = %q, want 1", v)
	}
}

// Sentinel-chain pin: applyProviderUpdateInTx's refusal must satisfy
// errors.Is(err, errProviderNeedsURL) — the chain applySettingsTx's 400
// mapping rides. A %v regression (message intact, chain gone) reds here AND
// on the API pin above.
func TestProviderNeedsURLSentinelChain(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	err = applyProviderUpdateInTx(ctx, tx, "telegram", nil, boolPtr(true), nil, nil)
	if !errors.Is(err, errProviderNeedsURL) {
		t.Fatalf("applyProviderUpdateInTx refusal does not wrap errProviderNeedsURL: %v", err)
	}
	if !strings.Contains(err.Error(), "telegram cannot be enabled without a URL") {
		t.Errorf("refusal message = %q, want the 'telegram cannot be enabled without a URL' text", err.Error())
	}
}
