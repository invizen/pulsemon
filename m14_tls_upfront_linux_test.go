//go:build linux

package main

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// Linux-only: the pin drives handleTLSSettingsPut through
// newTLSTestServer (tls_race_test.go, //go:build linux) and the
// tlsTestBind seam. The fixture m14aECFixture lives in the untagged
// m14_tls_http_test.go (same package).

// TestM14aFullchainPEMRunsUpfront pins item 3 of the m14 finding: the
// full-chain canonicalization runs in the UPFRONT validation pass,
// before the preflight bind probe and the tlsSettingsMu critical
// section. A malformed chain (corrupt intermediate under a valid leaf
// header) must 400 WITHOUT probing the port — the old shape ran
// fullchainPEM inside the lock after the probe, so a rejected upload
// still held the mutex and paid for a port probe.
func TestM14aFullchainPEMRunsUpfront(t *testing.T) {
	srv, _ := newTLSTestServer(t)
	var probes int32
	// Overwrite the inert stub newTLSTestServer installed with a
	// counting one; its cleanup restores the true original.
	tlsTestBind = func(network, addr string) error {
		atomic.AddInt32(&probes, 1)
		return nil
	}

	certPEM, keySEC1PEM, _ := m14aECFixture(t)
	garbage := "-----BEGIN CERTIFICATE-----\n" +
		base64.StdEncoding.EncodeToString([]byte("this is not a certificate, only garbage bytes that fail to parse")) +
		"\n-----END CERTIFICATE-----\n"
	corruptChain := certPEM + garbage

	put := func(body map[string]any) *httptest.ResponseRecorder {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodPost, "/api/settings/tls", strings.NewReader(string(b)))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		srv.handleTLSSettingsPut(rec, req)
		return rec
	}

	// Malformed chain: 400 AND zero bind probes (the upfront ordering).
	rec := put(map[string]any{"cert": corruptChain, "key": keySEC1PEM, "port": 8443})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("PUT corrupt chain: %d, want 400: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "invalid certificate") {
		t.Errorf("PUT corrupt chain body = %q, want invalid-certificate 400", rec.Body.String())
	}
	if got := atomic.LoadInt32(&probes); got != 0 {
		t.Errorf("PUT corrupt chain: %d bind probe(s) ran, want 0 (fullchainPEM must run UPFRONT, before the probe)", got)
	}

	// Control: a valid pair still probes once and installs (the
	// upfront move must not break the happy path).
	atomic.StoreInt32(&probes, 0)
	rec = put(map[string]any{"cert": certPEM, "key": keySEC1PEM, "port": 8443})
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT valid pair: %d, want 200: %s", rec.Code, rec.Body.String())
	}
	if got := atomic.LoadInt32(&probes); got != 1 {
		t.Errorf("PUT valid pair: %d bind probe(s), want 1", got)
	}
}
