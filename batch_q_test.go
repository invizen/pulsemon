package main

// Batch-Q minor-batch pins (m1-m6): redirect port bypass, probe header cap,
// reader backoff, async retention purge, ctx-aware engine acquisition,
// batched stats. Each pin reds on its own assertion when the fix is reverted.

import (
	"context"
	"errors"
	"math"
	"net"
	"net/url"
	"strings"
	"testing"
	"time"
)

// ---- m-1: same-host redirect bypass requires the port to match too ----

// TestRedirectSameHostCrossPortIsJudged: the hostname-only bypass let a
// compromised target redirect across ports (:8443 -> :443) while
// DNS-rebinding to loopback — the IP checks were skipped with it. Same
// host AND effective port stays trusted (the positive control); a
// cross-port hop must resolve and be judged.
func TestRedirectSameHostCrossPortIsJudged(t *testing.T) {
	origLookup := redirectLookup
	t.Cleanup(func() { redirectLookup = origLookup })
	calls := 0
	redirectLookup = func(ctx context.Context, host string) ([]net.IPAddr, error) {
		calls++
		return []net.IPAddr{{IP: net.ParseIP("127.0.0.1")}}, nil
	}
	orig := &url.URL{Scheme: "https", Host: "example.com:8443"}

	// Positive control: same host, same effective port (:443 == implicit)
	// — the operator's own endpoint, trusted without resolution.
	ips, err := redirectTargetAllowed(context.Background(),
		&url.URL{Scheme: "https", Host: "example.com"},
		&url.URL{Scheme: "https", Host: "example.com:443"})
	if err != nil || ips != nil || calls != 0 {
		t.Fatalf("same-host same-port: ips=%v err=%v lookupCalls=%d, want nil/nil/0", ips, err, calls)
	}

	// The defect: same hostname, cross-port — the loopback answer must be
	// refused (the old shape bypassed every check here).
	_, err = redirectTargetAllowed(context.Background(),
		&url.URL{Scheme: "https", Host: "example.com:443"}, orig)
	if err == nil {
		t.Fatal("cross-port same-host hop to a loopback answer was not refused (m-1)")
	}
	if calls == 0 {
		t.Fatal("cross-port hop skipped resolution entirely")
	}

	// A cross-port hop to a PUBLIC answer is allowed and pinned.
	redirectLookup = func(ctx context.Context, host string) ([]net.IPAddr, error) {
		return []net.IPAddr{{IP: net.ParseIP("203.0.113.9")}}, nil
	}
	ips, err = redirectTargetAllowed(context.Background(),
		&url.URL{Scheme: "https", Host: "example.com:443"}, orig)
	if err != nil {
		t.Fatalf("public cross-port hop refused: %v", err)
	}
	if len(ips) != 1 || !ips[0].Equal(net.ParseIP("203.0.113.9")) {
		t.Fatalf("want the public IP pinned, got %v", ips)
	}
}

// TestRedirectSameHostCrossPortIPLiteralsPinned: a same-host cross-port
// hop from an IP-literal origin is pinned to that literal (no DNS to
// rebind), and a localhost origin is pinned only when every resolved
// address is loopback. Hostname origins keep the judged path.
func TestRedirectSameHostCrossPortIPLiteralsPinned(t *testing.T) {
	origLookup := redirectLookup
	t.Cleanup(func() { redirectLookup = origLookup })

	// IP literal, cross-port (http:8080 -> https:8443, UniFi-style):
	// pinned, no lookup, no blocklist refusal despite loopback.
	redirectLookup = func(ctx context.Context, host string) ([]net.IPAddr, error) {
		t.Fatal("IP-literal cross-port hop must not resolve")
		return nil, nil
	}
	ips, err := redirectTargetAllowed(context.Background(),
		&url.URL{Scheme: "https", Host: "127.0.0.1:8443"},
		&url.URL{Scheme: "http", Host: "127.0.0.1:8080"})
	if err != nil {
		t.Fatalf("loopback literal cross-port hop refused: %v", err)
	}
	if len(ips) != 1 || !ips[0].Equal(net.ParseIP("127.0.0.1")) {
		t.Fatalf("want 127.0.0.1 pinned, got %v", ips)
	}
	// Link-local literal likewise.
	ips, err = redirectTargetAllowed(context.Background(),
		&url.URL{Scheme: "https", Host: "169.254.10.20:8443"},
		&url.URL{Scheme: "http", Host: "169.254.10.20"})
	if err != nil {
		t.Fatalf("link-local literal cross-port hop refused: %v", err)
	}
	if len(ips) != 1 || !ips[0].Equal(net.ParseIP("169.254.10.20")) {
		t.Fatalf("want 169.254.10.20 pinned, got %v", ips)
	}

	// localhost, cross-port, all-loopback answers: pinned.
	redirectLookup = func(ctx context.Context, host string) ([]net.IPAddr, error) {
		return []net.IPAddr{{IP: net.ParseIP("127.0.0.1")}, {IP: net.ParseIP("::1")}}, nil
	}
	ips, err = redirectTargetAllowed(context.Background(),
		&url.URL{Scheme: "https", Host: "localhost"},
		&url.URL{Scheme: "http", Host: "localhost"})
	if err != nil {
		t.Fatalf("localhost all-loopback cross-port hop refused: %v", err)
	}
	if len(ips) != 2 {
		t.Fatalf("want 2 loopback IPs pinned, got %v", ips)
	}
	// localhost answering with a non-loopback address: refused outright.
	redirectLookup = func(ctx context.Context, host string) ([]net.IPAddr, error) {
		return []net.IPAddr{{IP: net.ParseIP("127.0.0.1")}, {IP: net.ParseIP("203.0.113.9")}}, nil
	}
	if _, err = redirectTargetAllowed(context.Background(),
		&url.URL{Scheme: "https", Host: "localhost"},
		&url.URL{Scheme: "http", Host: "localhost"}); err == nil {
		t.Fatal("localhost hop with a non-loopback answer was accepted")
	}
	// Hostname origin, cross-port, loopback answer: still judged/refused.
	redirectLookup = func(ctx context.Context, host string) ([]net.IPAddr, error) {
		return []net.IPAddr{{IP: net.ParseIP("127.0.0.1")}}, nil
	}
	if _, err = redirectTargetAllowed(context.Background(),
		&url.URL{Scheme: "https", Host: "example.com:443"},
		&url.URL{Scheme: "https", Host: "example.com:8443"}); err == nil {
		t.Fatal("hostname cross-port hop to loopback was not refused")
	}
	// Cross-host IP literal: no same-host trust, blocklist still applies.
	if _, err = redirectTargetAllowed(context.Background(),
		&url.URL{Scheme: "https", Host: "127.0.0.1:8443"},
		&url.URL{Scheme: "http", Host: "example.com"}); err == nil {
		t.Fatal("cross-host redirect to a loopback literal was not refused")
	}
}

// ---- m-2: probe transports cap response headers at 64 KiB ----

func TestProbeTransportHeaderCap(t *testing.T) {
	if probeTransport.MaxResponseHeaderBytes != 64<<10 {
		t.Fatalf("probeTransport.MaxResponseHeaderBytes = %d, want %d (m-2)",
			probeTransport.MaxResponseHeaderBytes, 64<<10)
	}
	if probeFreshTransport.MaxResponseHeaderBytes != 64<<10 {
		t.Fatalf("probeFreshTransport.MaxResponseHeaderBytes = %d, want %d (m-2)",
			probeFreshTransport.MaxResponseHeaderBytes, 64<<10)
	}
}

// ---- m-3: transient read errors back off in all three readers ----

func TestTransientReadBackoffInAllReaders(t *testing.T) {
	// Every reader's transient branch must carry the captured backoff select —
	// a bare continue tight-spins a core under sustained ENOBUFS.
	want := map[string]int{"ping.go": 1, "ping_linux.go": 1, "ping_windows.go": 1}
	for f, n := range want {
		src := readSource(t, f)
		if c := strings.Count(src, "time.After(backoff)"); c != n {
			t.Errorf("%s: %d captured-backoff selects, want %d (m-3)", f, c, n)
		}
	}
	ping := readSource(t, "ping.go")
	supervisor := mustFuncBody(t, ping, "func runReaderSupervisor(")
	capture := strings.Index(supervisor, "backoff := transientReadBackoff")
	spawn := strings.Index(supervisor, "go func()")
	if capture < 0 || spawn < 0 || capture > spawn {
		t.Fatal("runReaderSupervisor must capture transientReadBackoff before spawning")
	}
	if !strings.Contains(supervisor, "read(backoff)") {
		t.Fatal("runReaderSupervisor must pass the captured backoff to each reader")
	}
}

// ---- m-4: the hourly purge runs async and never overlaps ----

func TestPurgeOldAsyncNonOverlapping(t *testing.T) {
	db := newTestDB(t)
	pw := NewProbeWorker(db)
	origFn := purgeOldFn
	t.Cleanup(func() { purgeOldFn = origFn })

	block := make(chan struct{})
	entered := make(chan struct{}, 1)
	purgeOldFn = func(pw *ProbeWorker, ctx context.Context) {
		select {
		case entered <- struct{}{}:
		default:
		}
		<-block
	}
	pw.purgeOldAsync(context.Background())
	<-entered
	if !pw.purgeRunning.Load() {
		t.Fatal("purgeRunning not set while the purge is in flight")
	}
	// A second tick during the in-flight purge must be DROPPED (the CAS
	// guard) — no second entry. The window gives a (mutant) spawned
	// goroutine time to reach the seam — a bare non-blocking select is
	// scheduling-dependent.
	pw.purgeOldAsync(context.Background())
	select {
	case <-entered:
		t.Fatal("a second purge started while the first was in flight (m-4)")
	case <-time.After(50 * time.Millisecond):
	}
	close(block)
	// The goroutine is tracked by pw.wg: Wait returns after release.
	pw.wg.Wait()
	if pw.purgeRunning.Load() {
		t.Fatal("purgeRunning not cleared after completion")
	}
	// After completion a new tick runs again.
	entered2 := make(chan struct{}, 1)
	purgeOldFn = func(pw *ProbeWorker, ctx context.Context) { entered2 <- struct{}{} }
	pw.purgeOldAsync(context.Background())
	select {
	case <-entered2:
	case <-time.After(2 * time.Second):
		t.Fatal("purge never re-ran after the first completed")
	}
	pw.wg.Wait()
}

// ---- m-5: a cancelled caller leaves the one-shot engine open ----

func TestSharedEngineCancelledCtxLeavesInit(t *testing.T) {
	origInst, origErr := sharedEngineInst, sharedEngineErr
	origSeam := newEngineSeam
	t.Cleanup(func() {
		sharedEngineInst, sharedEngineErr = origInst, origErr
		newEngineSeam = origSeam
	})
	sharedEngineInst, sharedEngineErr = nil, nil

	called := make(chan struct{}, 1)
	release := make(chan struct{})
	newEngineSeam = func(ctx context.Context) (*Engine, error) {
		select {
		case called <- struct{}{}:
		default:
		}
		<-release
		return &Engine{}, nil
	}
	// Join the opener: its sharedEngineInst write must land BEFORE the
	// test's cleanup restores the globals (a -race full-suite run caught
	// the unjoined goroutine racing the cleanup write).
	aDone := make(chan struct{})
	go func() {
		_, _ = SharedEngine(context.Background())
		close(aDone)
	}()
	<-called // the open started: the initSem slot is held

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	done := make(chan error, 1)
	go func() {
		_, err := SharedEngine(ctx)
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("cancelled caller: want context.Canceled, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("a cancelled ctx blocked on the engine open (m-5: the acquisition ignored ctx.Done)")
	}
	close(release)
	<-aDone
}

// ---- m-6: batched stats match the per-sensor path ----

func TestGetStatsForBatchMatchesSingle(t *testing.T) {
	db := newTestDB(t)
	pw := NewProbeWorker(db)
	// recordProbe refuses ids without a live ProbeState (the
	// deleted-sensor guard).
	for _, id := range []string{"bq1", "bq2"} {
		pw.sensors[id] = &ProbeState{id: id}
	}
	// Deterministic series anchored to the WALL clock (GetStatsFor's
	// window): 4 successes + 2 losses per sensor inside the last hour,
	// clear of every window edge.
	now := time.Now().Unix()
	for i := 0; i < 4; i++ {
		pw.recordProbe("bq1", probeEntry{ts: now - 300 - int64(i)*5, rtt: float32(10 + i)})
		pw.recordProbe("bq2", probeEntry{ts: now - 300 - int64(i)*5, rtt: float32(math.NaN())})
	}
	batch := pw.GetStatsFor([]string{"bq1", "bq2", "bq-ghost"})
	if _, ok := batch["bq-ghost"]; ok {
		t.Fatal("an unknown id came back in the batch (m-6)")
	}
	s1, s2 := batch["bq1"], batch["bq2"]
	// Minute-independent fields only (compareStats' Hour buckets shift if
	// a minute boundary lands between the batch and single calls).
	if s1 == nil || s1.Total != 4 || s1.LostCount != 0 {
		t.Fatalf("bq1 batch: %+v, want 4 healthy probes", s1)
	}
	if s2 == nil || s2.Total != 4 || s2.LostCount != 4 {
		t.Fatalf("bq2 batch: %+v, want 4 lost probes", s2)
	}
	// The merged single-pass hourly accounting stays correct.
	if s1.HourLossPct != 0 {
		t.Fatalf("bq1 HourLossPct = %v, want 0 (merged pass, m-6)", s1.HourLossPct)
	}
	if s2.HourLossPct != 100 {
		t.Fatalf("bq2 HourLossPct = %v, want 100 (merged pass, m-6)", s2.HourLossPct)
	}
	// The batched path matches the per-sensor path.
	g1, g2 := pw.GetStats("bq1"), pw.GetStats("bq2")
	if g1 == nil || g2 == nil {
		t.Fatal("GetStats returned nil for a seeded series")
	}
	if g1.Total != s1.Total || g1.LostCount != s1.LostCount ||
		g2.Total != s2.Total || g2.LostCount != s2.LostCount {
		t.Fatalf("batch vs single mismatch: bq1 %+v/%+v bq2 %+v/%+v", s1, g1, s2, g2)
	}
	if g1.HourLossPct != s1.HourLossPct || g2.HourLossPct != s2.HourLossPct {
		t.Fatal("batch vs single HourLossPct mismatch (merged pass, m-6)")
	}
}
