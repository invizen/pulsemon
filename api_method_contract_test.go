package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

func methodNotAllowedAllows(t *testing.T, filename string) []string {
	t.Helper()
	src := readSource(t, filename)
	file, err := parser.ParseFile(token.NewFileSet(), filename, src, 0)
	if err != nil {
		t.Fatalf("parse %s: %v", filename, err)
	}
	var allows []string
	ast.Inspect(file, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		var callName string
		switch fun := call.Fun.(type) {
		case *ast.Ident:
			callName = fun.Name
		case *ast.SelectorExpr:
			callName = fun.Sel.Name
		default:
			return true
		}
		if callName == "respondWithError" {
			if len(call.Args) >= 2 {
				if status, ok := call.Args[1].(*ast.SelectorExpr); ok && status.Sel.Name == "StatusMethodNotAllowed" {
					t.Errorf("%s still calls respondWithError directly for 405", filename)
				}
			}
			return true
		}
		if callName != "respondMethodNotAllowed" {
			return true
		}
		if len(call.Args) < 2 {
			t.Errorf("%s: respondMethodNotAllowed is missing Allow", filename)
			return true
		}
		lit, ok := call.Args[1].(*ast.BasicLit)
		if !ok || lit.Kind != token.STRING {
			t.Errorf("%s: Allow argument must be a string literal", filename)
			return true
		}
		allow, err := strconv.Unquote(lit.Value)
		if err != nil {
			t.Errorf("%s: invalid Allow literal: %v", filename, err)
			return true
		}
		allows = append(allows, allow)
		return true
	})
	return allows
}

func TestAPIMethodNotAllowedContract(t *testing.T) {
	api := readSource(t, "api.go")
	if strings.Contains(api, "registered ones never fall through") {
		t.Error("api.go retains the stale claim that registered routes never reach the static catch-all")
	}
	if !strings.Contains(api, "method mismatch the mux did not answer") {
		t.Error("api.go static catch-all comment does not describe unmatched method patterns")
	}
	expected := map[string][]string{
		"api.go":           {"GET", "GET, HEAD"},
		"api_sensors.go":   {"GET, POST", "GET, PATCH, DELETE", "POST", "GET", "DELETE", "DELETE", "POST", "GET, DELETE", "GET", "GET, DELETE"},
		"api_settings.go":  {"GET", "PUT", "POST"},
		"auth_handlers.go": {"GET", "POST", "POST", "GET, POST", "POST", "DELETE", "POST"},
		"update_api.go":    {"POST"},
		"maint_api.go":     {"GET, POST", "PATCH, DELETE"},
	}
	for filename, want := range expected {
		t.Run(filename, func(t *testing.T) {
			got := methodNotAllowedAllows(t, filename)
			if len(got) != len(want) {
				t.Fatalf("%s: Allow call count = %d, want %d (got %q)", filename, len(got), len(want), got)
			}
			for i := range want {
				if got[i] != want[i] {
					t.Errorf("%s: Allow call %d = %q, want %q", filename, i+1, got[i], want[i])
				}
			}
		})
	}
}

func newAPIContractServer(t *testing.T) (*Server, *ProbeWorker) {
	t.Helper()
	db := newTestDB(t)
	pw := NewProbeWorker(db)
	t.Cleanup(pw.StopAlerts)
	return NewServer(db, pw), pw
}

func TestHealthzHeadMethodContract(t *testing.T) {
	srv, _ := newAPIContractServer(t)
	req := httptest.NewRequest(http.MethodHead, "/api/healthz", nil)
	w := httptest.NewRecorder()
	srv.Mux().ServeHTTP(w, req)
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("HEAD /api/healthz status = %d, want 405", w.Code)
	}
	if got := w.Header().Get("Allow"); got != "GET" {
		t.Fatalf("HEAD /api/healthz Allow = %q, want GET", got)
	}
}

func TestStaticMethodNotAllowedAllow(t *testing.T) {
	srv, _ := newAPIContractServer(t)
	req := httptest.NewRequest(http.MethodPost, "/index.html", nil)
	w := httptest.NewRecorder()
	srv.Mux().ServeHTTP(w, req)
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST /index.html status = %d, want 405", w.Code)
	}
	if got := w.Header().Get("Allow"); got != "GET, HEAD" {
		t.Fatalf("POST /index.html Allow = %q, want GET, HEAD", got)
	}
}

func TestSettingsMethodNotAllowedAllow(t *testing.T) {
	srv := &Server{}
	req := httptest.NewRequest(http.MethodPost, "/api/settings", nil)
	w := httptest.NewRecorder()
	srv.handleSettingsGet(w, req)
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST settings GET handler status = %d, want 405", w.Code)
	}
	if got := w.Header().Get("Allow"); got != "GET" {
		t.Fatalf("POST settings GET handler Allow = %q, want GET", got)
	}
}

func TestPingNow429RetryAfter(t *testing.T) {
	t.Run("cooldown", func(t *testing.T) {
		db := newTestDB(t)
		const id = "n2-ping-cooldown"
		fcSensor(t, db, id, id, "active")
		pw := NewProbeWorker(db)
		t.Cleanup(pw.StopAlerts)
		srv := NewServer(db, pw)
		pw.mu.Lock()
		pw.lastPulse[id] = time.Now()
		pw.mu.Unlock()

		req := httptest.NewRequest(http.MethodPost, "/api/sensors/"+id+"/ping", nil)
		w := httptest.NewRecorder()
		srv.Mux().ServeHTTP(w, req)
		if w.Code != http.StatusTooManyRequests {
			t.Fatalf("cooldown ping status = %d, want 429", w.Code)
		}
		if got := w.Header().Get("Retry-After"); got != "2" {
			t.Fatalf("cooldown ping Retry-After = %q, want 2", got)
		}
	})

	t.Run("busy", func(t *testing.T) {
		db := newTestDB(t)
		const id = "n2-ping-busy"
		fcSensor(t, db, id, id, "active")
		pw := NewProbeWorker(db)
		t.Cleanup(pw.StopAlerts)
		srv := NewServer(db, pw)
		for i := 0; i < cap(pw.pulseSem); i++ {
			pw.pulseSem <- struct{}{}
		}
		defer func() {
			for i := 0; i < cap(pw.pulseSem); i++ {
				<-pw.pulseSem
			}
		}()

		req := httptest.NewRequest(http.MethodPost, "/api/sensors/"+id+"/ping", nil)
		w := httptest.NewRecorder()
		srv.Mux().ServeHTTP(w, req)
		if w.Code != http.StatusTooManyRequests {
			t.Fatalf("busy ping status = %d, want 429", w.Code)
		}
		if got := w.Header().Get("Retry-After"); got != "1" {
			t.Fatalf("busy ping Retry-After = %q, want 1", got)
		}
	})
}
