package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAuthCredentialHandlersRejectOverLimitBodies(t *testing.T) {
	db := newTestDB(t)
	pw := NewProbeWorker(db)
	t.Cleanup(pw.StopAlerts)
	srv := NewServer(db, pw)
	body := `{}` + strings.Repeat(" ", maxAuthBodyBytes)

	tests := []struct {
		name     string
		method   string
		path     string
		handler  func(http.ResponseWriter, *http.Request)
		userPath bool
	}{
		{name: "login", method: http.MethodPost, path: "/api/auth/login", handler: srv.handleAuthLogin},
		{name: "users", method: http.MethodPost, path: "/api/auth/users", handler: srv.handleAuthUsers},
		{name: "password", method: http.MethodPost, path: "/api/auth/users/alice/password", handler: srv.handleAuthUserPassword, userPath: true},
		{name: "delete", method: http.MethodDelete, path: "/api/auth/users/alice", handler: srv.handleAuthUserDelete},
		{name: "disable", method: http.MethodPost, path: "/api/auth/disable", handler: srv.handleAuthDisable},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(tt.method, tt.path, strings.NewReader(body))
			if tt.userPath {
				// No session means caller==""; keep the path equal so the
				// handler reaches its decoder rather than returning 404.
				req.SetPathValue("username", "")
			}
			rec := httptest.NewRecorder()
			tt.handler(rec, req)
			if rec.Code != http.StatusRequestEntityTooLarge {
				t.Fatalf("status = %d, want 413; body=%s", rec.Code, rec.Body.String())
			}
			want := fmt.Sprintf("limit %d", maxAuthBodyBytes)
			if !strings.Contains(rec.Body.String(), want) {
				t.Fatalf("body %q does not name the 4 KiB limit %q", rec.Body.String(), want)
			}
		})
	}
}

func TestAuthCredentialBodyCapSmallBodyControl(t *testing.T) {
	db := newTestDB(t)
	pw := NewProbeWorker(db)
	t.Cleanup(pw.StopAlerts)
	srv := NewServer(db, pw)
	req := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(`{}`))
	rec := httptest.NewRecorder()
	srv.handleAuthLogin(rec, req)
	if rec.Code == http.StatusRequestEntityTooLarge {
		t.Fatalf("small body was rejected by the cap: %d %s", rec.Code, rec.Body.String())
	}
}
