package main

// BATCH 4.1 census pins: PULSEMON_REDIRECT_CENSUS=1 makes CheckRedirect log
// every in-policy redirect hop (hostnames only — a URL path can carry a
// token); the census must stay OFF by default so normal runs are silent.

import (
	"bytes"
	"context"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

type censusLogBuf struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *censusLogBuf) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *censusLogBuf) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// TestRedirectCensusGated: with the census enabled a redirecting target logs
// one hop line (from host -> to host, hop number, hostnames only); with it
// disabled (the production default) the same probe logs nothing.
func TestRedirectCensusGated(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/a" {
			http.Redirect(w, r, "/b", http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	// The probe must actually follow the hop (200 at the end), or the
	// census never sees a hop.
	var logBuf censusLogBuf
	logOld := log.Writer()
	log.SetOutput(&logBuf)
	defer log.SetOutput(logOld)

	// Census ON.
	redirectCensusOn.Store(true)
	defer redirectCensusOn.Store(false)
	res := probeHTTP(context.Background(), srv.URL+"/a", 5*time.Second, newCertTracker())
	if res.Lost {
		t.Fatalf("probe lost with census on: %v", res.Err)
	}
	on := logBuf.String()
	if !strings.Contains(on, "redirect census:") {
		t.Fatalf("census line missing with census ON, got: %q", on)
	}
	if !strings.Contains(on, "(hop 1)") {
		t.Fatalf("hop number missing from census line: %q", on)
	}
	// Hostnames only: the hop path (/a, /b) must never appear.
	if strings.Contains(on, "/a") || strings.Contains(on, "/b") {
		t.Fatalf("census line leaked a URL path: %q", on)
	}

	// Census OFF (production default): same probe, silent.
	logBuf.buf.Reset()
	redirectCensusOn.Store(false)
	res = probeHTTP(context.Background(), srv.URL+"/a", 5*time.Second, newCertTracker())
	if res.Lost {
		t.Fatalf("probe lost with census off: %v", res.Err)
	}
	if s := logBuf.String(); strings.Contains(s, "redirect census:") {
		t.Fatalf("census logged with census OFF: %q", s)
	}
}
