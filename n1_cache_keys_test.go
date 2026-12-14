package main

import (
	"context"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

// Review n1: DNS names are case-insensitive, but dnsResolver and certTracker
// keyed their caches on the RAW target — "Router.Local" and "router.local"
// duplicated singleflight calls, DNS cache entries and cert-tracker state.
// The fix normalizes both key spaces (redirectPins already lowercased).
// History: docs/DECISIONS.md -> n-batch-20261214-n1-cache-keys

func TestN1DNSCacheKeyCaseInsensitive(t *testing.T) {
	d := newDNSResolver()
	var calls int32
	var mu sync.Mutex
	seen := map[string]bool{}
	d.resolve = func(ctx context.Context, host string, timeout time.Duration) (*net.IPAddr, error) {
		mu.Lock()
		calls++
		seen[strings.ToLower(host)] = true
		mu.Unlock()
		return &net.IPAddr{IP: net.ParseIP("10.0.0.1")}, nil
	}
	for _, target := range []string{"Router.LOCAL", "router.local", "ROUTER.local"} {
		ip, err := d.resolveICMP(context.Background(), target)
		if err != nil {
			t.Fatal(err)
		}
		if !ip.Equal(net.ParseIP("10.0.0.1")) {
			t.Fatalf("resolveICMP(%q): got %v", target, ip)
		}
	}
	// One resolution for all three spellings: the first lookup populates,
	// the other two are cache hits (singleflight + cache share the key).
	mu.Lock()
	defer mu.Unlock()
	if calls != 1 {
		t.Errorf("resolve called %d times for 3 case-variants, want 1 (cache keys must be case-normalized)", calls)
	}
	if len(seen) != 1 {
		t.Errorf("resolver saw %d distinct lowercased hosts, want 1", len(seen))
	}
	d.mu.RLock()
	defer d.mu.RUnlock()
	if len(d.cache) != 1 {
		t.Errorf("cache holds %d entries for one name, want 1", len(d.cache))
	}
}

func TestN1CertTrackerKeyLowercased(t *testing.T) {
	src := readSource(t, "http.go")
	// Both hostKey construction sites (fresh-handshake read + cert write)
	// must wrap the scheme://host key in strings.ToLower.
	if n := strings.Count(src, "strings.ToLower(req.URL.Scheme + \"://\" + req.URL.Host)"); n != 2 {
		t.Errorf("http.go has %d lowercased hostKey sites, want 2 (read + write) — a raw key re-splits the cert cache by host case (n1)", n)
	}
	if strings.Contains(src, "hostKey := req.URL.Scheme + \"://\" + req.URL.Host\n") {
		t.Error("http.go still builds a hostKey without strings.ToLower (n1)")
	}
}