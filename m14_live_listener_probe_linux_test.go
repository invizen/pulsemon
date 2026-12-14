//go:build linux

// m14_live_listener_probe_linux_test.go — M14 pin: the TLS test-bind
// probe must not reject a target port equal to the LIVE listener's
// bind address — pulsemon binds exactly one socket and the restart
// REPLACES it (same-port HTTP->HTTPS upgrades, pre-restart port
// reverts). Control: a different port still probes.
package main

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
)

func TestTLSPutSkipsProbeOnLiveListenerPort(t *testing.T) {
	srv, _ := newTLSTestServer(t)
	t.Setenv("PULSEMON_ADDR", "127.0.0.1:1")

	// A real listener occupying the "live" port.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	liveAddr := ln.Addr().String()
	_, livePortStr, _ := net.SplitHostPort(liveAddr)
	livePort, err := strconv.Atoi(livePortStr)
	if err != nil {
		t.Fatal(err)
	}

	var probes int32
	tlsTestBind = func(network, addr string) error {
		atomic.AddInt32(&probes, 1)
		if addr == httpsAddrFor(livePort) {
			return syscall.EACCES // pre-fix: probing our own live port rejects
		}
		return nil
	}

	old, _ := boundListenerAddr.Load().(string)
	boundListenerAddr.Store(liveAddr)
	t.Cleanup(func() { boundListenerAddr.Store(old) }) // "" restores the pre-first-bind shape

	certPEM, keyPEM, _ := m14aECFixture(t)
	put := func(port int) *httptest.ResponseRecorder {
		b, _ := json.Marshal(map[string]any{"cert": certPEM, "key": keyPEM, "port": port})
		req := httptest.NewRequest(http.MethodPost, "/api/settings/tls", strings.NewReader(string(b)))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		srv.handleTLSSettingsPut(rec, req)
		return rec
	}

	// Same port as the live listener: the restart REPLACES the socket —
	// no probe, install succeeds.
	atomic.StoreInt32(&probes, 0)
	if rec := put(livePort); rec.Code != http.StatusOK {
		t.Fatalf("PUT cert on live listener port: %d, want 200: %s", rec.Code, rec.Body.String())
	}
	if got := atomic.LoadInt32(&probes); got != 0 {
		t.Fatalf("PUT cert on live listener port: %d probe(s) ran, want 0 (restart replaces the listener)", got)
	}

	// Control: a DIFFERENT port still probes (the skip must not disable
	// the probe for real conflicts).
	atomic.StoreInt32(&probes, 0)
	otherPort := livePort + 1
	if rec := put(otherPort); rec.Code != http.StatusOK {
		t.Fatalf("PUT cert on other port: %d, want 200: %s", rec.Code, rec.Body.String())
	}
	if got := atomic.LoadInt32(&probes); got != 1 {
		t.Fatalf("PUT cert on other port: %d probe(s), want 1 (probe must still fire for non-live ports)", got)
	}
}
