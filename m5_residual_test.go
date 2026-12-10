package main

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

// TestResolveICMPNoStaleFallbackOnParentDeadline: a parent ctx that is
// DeadlineExceeded (DNS burned the probe budget) must not serve the stale
// IP — the caller would misclassify a DNS timeout as packet loss.
func TestResolveICMPNoStaleFallbackOnParentDeadline(t *testing.T) {
	const target = "m5-deadline-pulsemon-test.invalid"
	good := net.ParseIP("10.7.7.9").To4()
	d := stubResolver(t, func(ctx context.Context, host string, timeout time.Duration) (*net.IPAddr, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	})
	seedDNSCache(d, target, good, time.Second)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	time.Sleep(30 * time.Millisecond) // parent already DeadlineExceeded
	if got, err := d.resolveICMP(ctx, target); err == nil {
		t.Fatalf("expired parent deadline fell back to stale IP %v; want a DNS error", got)
	}
}

// TestResolveICMPNilAddrNoPanic: a resolver returning (nil, nil) must be an
// error, not a nil dereference.
func TestResolveICMPNilAddrNoPanic(t *testing.T) {
	d := stubResolver(t, func(ctx context.Context, host string, timeout time.Duration) (*net.IPAddr, error) {
		return nil, nil
	})
	if got, err := d.resolveICMP(context.Background(), "m5-nil-pulsemon-test.invalid"); err == nil {
		t.Fatalf("nil lookup result returned %v with no error", got)
	}
}

// TestExpiredCachedNotAfterForcesFreshDial: readTimes is fresh but the
// cached leaf notAfter is already past -> the probe must dial fresh rather
// than ride a pooled conn reporting UP on an expired cert.
func TestExpiredCachedNotAfterForcesFreshDial(t *testing.T) {
	ct := newCertTracker()
	cert := testSelfSigned(t, time.Now().Add(48*time.Hour))
	var mu sync.Mutex
	seen := map[string]bool{}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen[r.RemoteAddr] = true
		mu.Unlock()
		_, _ = w.Write([]byte("ok"))
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	srv.StartTLS()
	defer srv.Close()
	t.Cleanup(func() {
		httpClient.Transport.(uaRoundTripper).base.(*http.Transport).CloseIdleConnections()
	})
	hostKey := "https://" + srv.Listener.Addr().String()
	ctx := context.Background()
	for i := 0; i < 2; i++ {
		if res := probeHTTP(ctx, srv.URL, 5*time.Second, ct); res.Lost {
			t.Fatalf("probe lost: %+v", res)
		}
	}
	ct.mu.Lock()
	ct.notAfter[hostKey] = time.Now().Add(-time.Minute)
	ct.mu.Unlock()
	if res := probeHTTP(ctx, srv.URL, 5*time.Second, ct); res.Lost {
		t.Fatalf("probe lost: %+v", res)
	}
	mu.Lock()
	n := len(seen)
	mu.Unlock()
	if n != 3 {
		t.Fatalf("server saw %d conns over 3 probes, want 3 (probe 3 must dial fresh past an expired cached notAfter)", n)
	}
}
