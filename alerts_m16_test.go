package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestResolveDestsGetTrimsEnvFallback(t *testing.T) {
	const want = "https://chat.googleapis.com/v1/spaces/s/messages?key=K"
	t.Setenv("GOOGLE_CHAT_WEBHOOK_URL", " \t"+want+" \n")
	get := func(k string) (string, error) {
		if k == "google_chat_enabled" {
			return "1", nil
		}
		return "", nil
	}
	dests, err := resolveDestsGet(get)
	if err != nil {
		t.Fatalf("resolveDestsGet: %v", err)
	}
	if len(dests) != 1 || dests[0].url != want {
		t.Fatalf("env fallback dests = %+v, want one URL %q without surrounding whitespace", dests, want)
	}
}

func TestResolveDestsGetIgnoresWhitespaceEnvFallback(t *testing.T) {
	t.Setenv("GOOGLE_CHAT_WEBHOOK_URL", " \t\n")
	get := func(k string) (string, error) {
		if k == "google_chat_enabled" {
			return "1", nil
		}
		return "", nil
	}
	dests, err := resolveDestsGet(get)
	if err != nil {
		t.Fatalf("resolveDestsGet: %v", err)
	}
	if len(dests) != 0 {
		t.Fatalf("whitespace-only env fallback produced %d destinations, want none", len(dests))
	}
}

func TestProviderStatusesFromTrimsEnvFallback(t *testing.T) {
	t.Setenv("GOOGLE_CHAT_WEBHOOK_URL", "  https://chat.googleapis.com/hook  ")
	statuses, err := providerStatusesFrom(map[string]string{"google_chat_enabled": "1"})
	if err != nil {
		t.Fatalf("providerStatusesFrom: %v", err)
	}
	for _, status := range statuses {
		if status.Kind == "google_chat" {
			if status.URL != "https://chat.googleapis.com/***" || status.Source != "env" {
				t.Fatalf("google_chat status = %+v, want trimmed env URL and env source", status)
			}
			return
		}
	}
	t.Fatal("google_chat status missing")
}

func TestAlertEnvReadsUseTrimmedHelper(t *testing.T) {
	src := readSource(t, "alerts_transport.go")
	if strings.Contains(src, "os.Getenv(p.EnvFallback)") || strings.Contains(src, `os.Getenv("GOOGLE_CHAT_WEBHOOK_URL")`) {
		t.Fatal("provider env fallbacks must go through the trimming helper")
	}
	if !strings.Contains(src, "strings.TrimSpace(os.Getenv(key))") {
		t.Fatal("alert env helper must trim surrounding whitespace")
	}
}

func TestPostJSON503HonorsRetryAfter(t *testing.T) {
	withPlainTransport(t, func() {
		old := alertRetryDelays
		alertRetryDelays = []time.Duration{5 * time.Millisecond, 5 * time.Millisecond}
		defer func() { alertRetryDelays = old }()
		pw := NewProbeWorker(nil)
		var mu sync.Mutex
		var hits []time.Time
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			hits = append(hits, time.Now())
			n := len(hits)
			mu.Unlock()
			if n == 1 {
				w.Header().Set("Retry-After", "1")
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()
		if err := pw.postJSON(srv.URL, map[string]any{"text": "x"}); err != nil {
			t.Fatalf("503 with Retry-After then 200 should succeed: %v", err)
		}
		mu.Lock()
		defer mu.Unlock()
		if len(hits) != 2 {
			t.Fatalf("hits = %d, want 2", len(hits))
		}
		if gap := hits[1].Sub(hits[0]); gap < 950*time.Millisecond {
			t.Fatalf("503 retry gap = %v, want >= ~1s from Retry-After", gap)
		}
	})
}

func TestPostJSON408IsRetryable(t *testing.T) {
	withPlainTransport(t, func() {
		old := alertRetryDelays
		alertRetryDelays = []time.Duration{5 * time.Millisecond, 5 * time.Millisecond}
		defer func() { alertRetryDelays = old }()
		pw := NewProbeWorker(nil)
		var mu sync.Mutex
		hits := 0
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			hits++
			n := hits
			mu.Unlock()
			if n == 1 {
				w.WriteHeader(http.StatusRequestTimeout)
				return
			}
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()
		if err := pw.postJSON(srv.URL, map[string]any{"text": "x"}); err != nil {
			t.Fatalf("408 then 200 should retry and succeed: %v", err)
		}
		mu.Lock()
		defer mu.Unlock()
		if hits != 2 {
			t.Fatalf("408 attempts = %d, want 2", hits)
		}
	})
}

func TestSMTPMessageIDUsesNormalizedEnvelope(t *testing.T) {
	src := readSource(t, "smtp.go")
	if strings.Contains(src, "mail.ParseAddress(from)") {
		t.Fatal("sendSMTP must not parse the already-normalized envelope address again")
	}
	if !strings.Contains(src, "smtpMsgIDDomain(from, cfg.Host)") {
		t.Fatal("Message-ID domain must be derived directly from the normalized envelope sender")
	}
}
