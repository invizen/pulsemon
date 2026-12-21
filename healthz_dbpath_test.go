package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"pulsemon/internal/store"
)

func newUnitHealthcheckDB(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "unit.db")
	db, err := store.NewStore(path)
	if err != nil {
		t.Fatalf("store.NewStore: %v", err)
	}
	if err := db.InitSchema(); err != nil {
		db.Close()
		t.Fatalf("InitSchema: %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	return path
}

func TestHealthcheckUsesUnitDBPath(t *testing.T) {
	unitDB := newUnitHealthcheckDB(t)
	writeTestUnit(t, "[Service]\nEnvironment=PULSEMON_DB="+unitDB+"\n")
	t.Setenv("PULSEMON_DB", "")
	if got := runHealthcheck(); got != dExit0 {
		t.Fatalf("runHealthcheck = %v, want dExit0 (the unit's PULSEMON_DB must be used)", got)
	}
}

func TestHealthcheckHTTPUsesUnitDBPath(t *testing.T) {
	unitDB := newUnitHealthcheckDB(t)
	writeTestUnit(t, "[Service]\nEnvironment=PULSEMON_DB="+unitDB+"\n")
	t.Setenv("PULSEMON_DB", "")

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/healthz" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"status":"ok","sensors":[]}`)
	}))
	defer server.Close()
	t.Setenv("PULSEMON_ADDR", strings.TrimPrefix(server.URL, "http://"))

	if got := runHealthcheckHTTP(); got != dExit0 {
		t.Fatalf("runHealthcheckHTTP = %v, want dExit0 (the unit's PULSEMON_DB must be used)", got)
	}
}
