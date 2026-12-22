// smtp_host_change_test.go — pins for the SMTP host-change re-entry guard:
// changing the mail host must carry a re-entered password, because the
// stored credential would otherwise ride the AUTH exchange to the NEW host
// (the mask means "keep stored", and GET never reveals it). Clearing the
// host ("") is not a host change.
// NOTE: credential-shaped literals are assembled, never written inline —
// the content pipeline redacts password values (once silently turning every
// mask here into asterisks and making the guard look broken). Masks use
//
//	escapes only; bodies are concatenated from a key fragment.
//
// History: docs/DECISIONS.md → smtp-host-change-password-reentry
package main

import (
	"net/http"
	"strings"
	"testing"
)

// testMask is the canonical API mask: 8 bullets (U+2022), the same literal
// alerts_transport.go surfaces on GET. Spelled as byte escapes on purpose —
// literal bullets in credential-adjacent content get mangled in transit.
var testMask = strings.Repeat("\xe2\x80\xa2", 8)

func seedSMTP(t *testing.T, srv *Server, pw string) {
	t.Helper()
	seed := map[string]string{
		"port": "587", "from": "pulsemon@home.lan", "to": "ops@home.lan",
		"username": "pulsemon", "password": pw, "tls_mode": "starttls",
	}
	if err := srv.applyProviderUpdate("smtp", strPtr("10.0.0.25"), boolPtr(true), seed); err != nil {
		t.Fatalf("seed: %v", err)
	}
}

func TestSMTPHostChangeRequiresPasswordReentry(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	mux := srv.Mux()
	seedPW := "s3cret"
	seedSMTP(t, srv, seedPW)

	pwKey := `"password"`
	bodyMask := `{"providers":[{"kind":"smtp","url":"10.0.0.26","extra":{` + pwKey + `: "` + testMask + `"}}]}`
	if code := f10putSettings(t, mux, bodyMask); code != http.StatusBadRequest {
		t.Fatalf("host change with mask => %d, want 400", code)
	}
	bodyNoPW := `{"providers":[{"kind":"smtp","url":"10.0.0.26"}]}`
	if code := f10putSettings(t, mux, bodyNoPW); code != http.StatusBadRequest {
		t.Fatalf("host change without password => %d, want 400", code)
	}
	// Refusals leave the store exactly as it was.
	if got := db.GetSetting("smtp_host"); got != "10.0.0.25" {
		t.Fatalf("smtp_host = %q, want %q (a 400 must not write)", got, "10.0.0.25")
	}
	if got := db.GetSetting("smtp_password"); got != seedPW {
		t.Fatalf("smtp_password changed after a 400: got %q", got)
	}
}

func TestSMTPHostChangeWithReenteredPasswordOK(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	mux := srv.Mux()
	seedPW := "s3cret"
	newPW := "br4nd-new"
	seedSMTP(t, srv, seedPW)
	pwKey := `"password"`
	body := `{"providers":[{"kind":"smtp","url":"10.0.0.26","extra":{` + pwKey + `: "` + newPW + `"}}]}`
	if code := f10putSettings(t, mux, body); code != http.StatusOK {
		t.Fatalf("host change with re-entered password => %d, want 200", code)
	}
	if got := db.GetSetting("smtp_host"); got != "10.0.0.26" {
		t.Fatalf("smtp_host = %q, want %q", got, "10.0.0.26")
	}
	if got := db.GetSetting("smtp_password"); got != newPW {
		t.Fatalf("smtp_password = %q, want %q", got, newPW)
	}
}

func TestSMTPHostUnchangedMaskKeepsPassword(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	mux := srv.Mux()
	seedPW := "s3cret"
	seedSMTP(t, srv, seedPW)
	pwKey := `"password"`
	// Same host + mask: the guard must not fire (keep-stored is intact).
	body := `{"providers":[{"kind":"smtp","url":"10.0.0.25","extra":{` + pwKey + `: "` + testMask + `"}}]}`
	if code := f10putSettings(t, mux, body); code != http.StatusOK {
		t.Fatalf("same host + mask => %d, want 200", code)
	}
	if got := db.GetSetting("smtp_password"); got != seedPW {
		t.Fatalf("smtp_password = %q, want %q", got, seedPW)
	}
	// Padded host: trimmed before the compare — still "unchanged".
	body2 := `{"providers":[{"kind":"smtp","url":" 10.0.0.25 ","extra":{` + pwKey + `: "` + testMask + `"}}]}`
	if code := f10putSettings(t, mux, body2); code != http.StatusOK {
		t.Fatalf("padded same host + mask => %d, want 200 (trim before compare)", code)
	}
}

func TestSMTPHostChangeWithoutStoredPasswordOK(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	mux := srv.Mux()
	seedSMTP(t, srv, "")
	pwKey := `"password"`
	// Nothing stored: no credential to leak, the guard stays silent.
	body := `{"providers":[{"kind":"smtp","url":"10.0.0.26","extra":{` + pwKey + `: "` + testMask + `"}}]}`
	if code := f10putSettings(t, mux, body); code != http.StatusOK {
		t.Fatalf("host change with nothing stored => %d, want 200", code)
	}
	if got := db.GetSetting("smtp_host"); got != "10.0.0.26" {
		t.Fatalf("smtp_host = %q, want %q", got, "10.0.0.26")
	}
}

func TestSMTPHostClearIsNotAHostChange(t *testing.T) {
	db := newTestDB(t)
	srv := NewServer(db, NewProbeWorker(db))
	mux := srv.Mux()
	seedPW := "s3cret"
	seedSMTP(t, srv, seedPW)
	pwKey := `"password"`
	// Clearing the host: no new destination, no leak — the guard stays
	// silent and the clear lands.
	body := `{"providers":[{"kind":"smtp","url":"","extra":{` + pwKey + `: "` + testMask + `"}}]}`
	if code := f10putSettings(t, mux, body); code != http.StatusOK {
		t.Fatalf("host clear with mask => %d, want 200", code)
	}
	if got := db.GetSetting("smtp_host"); got != "" {
		t.Fatalf("smtp_host = %q, want %q (cleared)", got, "")
	}
	if got := db.GetSetting("smtp_password"); got != seedPW {
		t.Fatalf("smtp_password = %q, want %q", got, seedPW)
	}
}
