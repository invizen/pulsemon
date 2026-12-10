package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

// m14a regression pins — the TLS PEM upload, HTTP protocol, and
// provider-validation gaps from the 2026-12-10 review ([m14] items 1-4).
// Each pin fails against the pre-fix shape and passes after; the
// sabotage harness (sab_m14a.py) reverts each fix one at a time and
// requires the named pin to go red.

// m14aECFixture builds the shapes the old first-block-only parser
// choked on: a self-signed leaf, its SEC1 "EC PRIVATE KEY" block, and
// the `openssl ecparam -genkey` export shape (an EC PARAMETERS block
// leading the key block).
func m14aECFixture(t *testing.T) (certPEM, keySEC1PEM, ecparamUpload string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "m14a.test.pulsemon"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER}))
	sec1, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	keySEC1PEM = string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: sec1}))
	// The ecparam export shape: parameters block FIRST, key block
	// second. Bytes of the parameters block are never parsed (the
	// walker skips non-matching blocks; the key block is what gets
	// validated downstream).
	params := pem.EncodeToMemory(&pem.Block{Type: "EC PARAMETERS", Bytes: []byte{0x2a, 0x86, 0x48, 0xce, 0x3d, 0x21, 0x01}})
	ecparamUpload = string(params) + keySEC1PEM
	return certPEM, keySEC1PEM, ecparamUpload
}

// TestM14aPEMUploadWalksBlocksAndTrims pins items 1-2 of the finding:
// pemBlockFromUpload/keyPEMType walk PEM blocks (skipping EC PARAMETERS
// lead-ins) and TrimSpace before the base64 attempts (pasted base64
// carries trailing whitespace). The old first-block-only shape rejected
// the standard ecparam export with "unexpected PEM type" and failed on
// trailing-space base64.
func TestM14aPEMUploadWalksBlocksAndTrims(t *testing.T) {
	certPEM, keySEC1PEM, ecparamUpload := m14aECFixture(t)

	// The ecparam export shape must yield the KEY block, not error on
	// the EC PARAMETERS lead-in.
	blk, err := pemBlockFromUpload(ecparamUpload, keyPEMTypes...)
	if err != nil {
		t.Fatalf("pemBlockFromUpload(ecparam export): %v", err)
	}
	if blk.Type != "EC PRIVATE KEY" {
		t.Errorf("pemBlockFromUpload(ecparam export) type = %q, want EC PRIVATE KEY", blk.Type)
	}

	// keyPEMType must report the KEY block's type (the written file
	// carries the label OpenSSL and Go expect), not the lead-in's.
	if got := keyPEMType(ecparamUpload); got != "EC PRIVATE KEY" {
		t.Errorf("keyPEMType(ecparam export) = %q, want EC PRIVATE KEY", got)
	}

	// Base64 of PEM text with trailing whitespace (the paste shape):
	// StdEncoding.DecodeString is strict, so the trim must happen
	// before decoding.
	b64Key := base64.StdEncoding.EncodeToString([]byte(keySEC1PEM))
	blk, err = pemBlockFromUpload(b64Key+"  \t", keyPEMTypes...)
	if err != nil {
		t.Fatalf("pemBlockFromUpload(base64+trailing space): %v", err)
	}
	if blk.Type != "EC PRIVATE KEY" {
		t.Errorf("pemBlockFromUpload(base64+trailing space) type = %q, want EC PRIVATE KEY", blk.Type)
	}
	if got := keyPEMType(b64Key + " "); got != "EC PRIVATE KEY" {
		t.Errorf("keyPEMType(base64+trailing space) = %q, want EC PRIVATE KEY", got)
	}

	// fullchainPEM trims too (same paste shape).
	chain, err := fullchainPEM(base64.StdEncoding.EncodeToString([]byte(certPEM)) + " ")
	if err != nil {
		t.Fatalf("fullchainPEM(base64+trailing space): %v", err)
	}
	if !strings.Contains(chain, "BEGIN CERTIFICATE") {
		t.Errorf("fullchainPEM(base64+trailing space) output lacks a certificate block")
	}

	// Control: a PURE type mismatch keeps its old error shape (the
	// walk must not turn mismatches into silent accepts).
	if _, err := pemBlockFromUpload(certPEM, "PRIVATE KEY"); err == nil ||
		!strings.Contains(err.Error(), "unexpected PEM type") {
		t.Errorf("pemBlockFromUpload(cert as key) err = %v, want unexpected-PEM-type", err)
	}
}

// TestM14aStaticHEADContentLength pins item 2: HEAD gets Content-Length
// and no body. The old shape called w.Write on a HEAD writer —
// net/http returns ErrBodyNotAllowed (ignored) and leaves CL unset, so
// clients and caches cannot size the representation.
func TestM14aStaticHEADContentLength(t *testing.T) {
	d := newTestDB(t)
	mux := NewServer(d, NewProbeWorker(d)).Mux()

	get := httptest.NewRecorder()
	mux.ServeHTTP(get, httptest.NewRequest(http.MethodGet, "/index.html", nil))
	if get.Code != http.StatusOK {
		t.Fatalf("GET /index.html = %d, want 200", get.Code)
	}
	wantCL := strconv.Itoa(get.Body.Len())

	head := httptest.NewRecorder()
	mux.ServeHTTP(head, httptest.NewRequest(http.MethodHead, "/index.html", nil))
	if head.Code != http.StatusOK {
		t.Fatalf("HEAD /index.html = %d, want 200", head.Code)
	}
	if got := head.Header().Get("Content-Length"); got != wantCL {
		t.Errorf("HEAD Content-Length = %q, want %q (representation size)", got, wantCL)
	}
	if head.Body.Len() != 0 {
		t.Errorf("HEAD body = %d bytes, want 0 (bodyless by definition)", head.Body.Len())
	}
}

// TestM14aStaticIfNoneMatchMultiValue pins item 2: the revalidation set
// is read with r.Header.Values — a client may send If-None-Match as
// multiple field lines (RFC 9110: equivalent to one comma-joined list).
// The old shape used r.Header.Get, which sees only the FIRST line, so a
// matching tag on a later line was missed and the full body re-sent.
func TestM14aStaticIfNoneMatchMultiValue(t *testing.T) {
	d := newTestDB(t)
	mux := NewServer(d, NewProbeWorker(d)).Mux()

	get := httptest.NewRecorder()
	mux.ServeHTTP(get, httptest.NewRequest(http.MethodGet, "/index.html", nil))
	etag := get.Header().Get("ETag")
	if etag == "" {
		t.Fatal("GET /index.html set no ETag")
	}

	req := httptest.NewRequest(http.MethodGet, "/index.html", nil)
	req.Header.Add("If-None-Match", `"stale-tag-that-does-not-match"`)
	req.Header.Add("If-None-Match", etag)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotModified {
		t.Errorf("multi-line If-None-Match with a match = %d, want 304", rec.Code)
	}

	// Control: the single-line form keeps working.
	req2 := httptest.NewRequest(http.MethodGet, "/index.html", nil)
	req2.Header.Set("If-None-Match", etag)
	rec2 := httptest.NewRecorder()
	mux.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusNotModified {
		t.Errorf("single-line If-None-Match = %d, want 304", rec2.Code)
	}
}

// TestM14aAPIPathJSON404 pins item 2: an /api/ path reaching the static
// catch-all (an unregistered endpoint) answers with the JSON error
// envelope, not the text/plain 404 page a browser gets. Static misses
// keep the plain 404.
func TestM14aAPIPathJSON404(t *testing.T) {
	d := newTestDB(t)
	mux := NewServer(d, NewProbeWorker(d)).Mux()

	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/definitely-not-a-route", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("GET /api/definitely-not-a-route = %d, want 404", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.Contains(ct, "application/json") {
		t.Errorf("GET /api/... Content-Type = %q, want application/json", ct)
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Errorf("GET /api/... body is not JSON: %v (%q)", err, rec.Body.String())
	} else if _, ok := body["error"]; !ok {
		t.Errorf("GET /api/... body lacks the error field: %q", rec.Body.String())
	}

	// Control: a static miss keeps the plain 404 (the JSON branch is
	// scoped to /api/).
	rec2 := httptest.NewRecorder()
	mux.ServeHTTP(rec2, httptest.NewRequest(http.MethodGet, "/nope-not-an-asset", nil))
	if rec2.Code != http.StatusNotFound {
		t.Errorf("GET /nope-not-an-asset = %d, want 404", rec2.Code)
	}
	if ct := rec2.Header().Get("Content-Type"); strings.Contains(ct, "application/json") {
		t.Errorf("static miss Content-Type = %q, want non-JSON", ct)
	}
}

// TestM14aVaryOnIdentityAPIResponse pins item 2: Vary:
// Accept-Encoding goes on EVERY /api/ response, including identity ones
// (no Accept-Encoding header) and HEAD. The old shape only tagged the
// gzip arm, so a cache could key an identity response independently of
// the gzip variant. Dispatch goes through authGate — the gzip/Vary
// middleware lives there, above the mux.
func TestM14aVaryOnIdentityAPIResponse(t *testing.T) {
	srv, _ := fixServerWithDB(t)
	gate := srv.authGate()

	// Identity request: no Accept-Encoding at all.
	rec := httptest.NewRecorder()
	gate.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/healthz", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/healthz = %d, want 200", rec.Code)
	}
	if got := rec.Header().Get("Vary"); !strings.Contains(got, "Accept-Encoding") {
		t.Errorf("identity /api/ response Vary = %q, want Accept-Encoding", got)
	}

	// Control: the gzip arm still tags AND still compresses.
	rec2 := httptest.NewRecorder()
	req2 := httptest.NewRequest(http.MethodGet, "/api/healthz", nil)
	req2.Header.Set("Accept-Encoding", "gzip")
	gate.ServeHTTP(rec2, req2)
	if got := rec2.Header().Get("Vary"); !strings.Contains(got, "Accept-Encoding") {
		t.Errorf("gzip /api/ response Vary = %q, want Accept-Encoding", got)
	}
	if b := rec2.Body.Bytes(); len(b) < 2 || b[0] != 0x1f || b[1] != 0x8b {
		t.Errorf("gzip /api/ response is not gzip-compressed (first bytes % x)", b[:min(2, len(b))])
	}
}

// TestM14aGzipQParseTrims pins item 3: the q-parameter parser trims
// whitespace around '=' — "gzip; q = 0" is a legal q=0 decline (OWS
// around the parameter value). The old shape compared the untrimmed
// "q " and ParseFloat'd " 0" (both fail), so the decline was missed
// and gzip rode onto a client that refused it.
func TestM14aGzipQParseTrims(t *testing.T) {
	cases := []struct {
		ae   string
		want bool
	}{
		{"gzip; q = 0", false},  // OWS around '=' — the missed decline
		{"gzip;q = 0", false},   // space before '=' only
		{"gzip; q= 0", false},   // space after '=' only
		{"GZIP; Q = 0", false},  // case-insensitive name + OWS
		{"gzip;q=0", false},     // existing form, unchanged
		{"gzip; q = 1", true},   // explicit accept
		{"gzip; q = 0.5", true}, // fractional accept
		{"identity", false},     // no gzip at all
		{"", false},             // no header
	}
	for _, c := range cases {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		if c.ae != "" {
			r.Header.Set("Accept-Encoding", c.ae)
		}
		if got := acceptsGzip(r); got != c.want {
			t.Errorf("acceptsGzip(%q) = %v, want %v", c.ae, got, c.want)
		}
	}
}

// TestM14aSMTPMaskPasswordParity pins item 4: the preflight credential
// check resolves the UI's password mask ("keep the stored value") the
// same way guardSMTPNoCredsOverTLSInTx and the write path do. The old
// shape read the mask LITERALLY, so a tls_mode=none save with a masked
// password and NOTHING stored 400'd here while the in-tx guard would
// have passed the same state.
func TestM14aSMTPMaskPasswordParity(t *testing.T) {
	const mask = "••••••••"
	url := "mail.example.com"

	// The discriminator: masked password + tls_mode=none + nothing
	// stored => NO credential => the save must pass preflight (parity
	// with the in-tx guard, which resolves mask -> stored -> "").
	if err := validateProviderUpdateInternal(context.Background(), "smtp", &url, nil,
		map[string]string{"password": mask, "tls_mode": "none"}, map[string]string{}, false); err != nil {
		t.Errorf("mask + none + nothing stored: err = %v, want nil (parity with guardSMTPNoCredsOverTLSInTx)", err)
	}

	// Control: a REAL username over tls_mode=none is still rejected.
	if err := validateProviderUpdateInternal(context.Background(), "smtp", &url, nil,
		map[string]string{"username": "user", "tls_mode": "none"}, map[string]string{}, false); err == nil {
		t.Error("real username + none: err = nil, want errSMTPNoneWithCreds")
	}

	// Control: mask over a STORED password is still a credential (the
	// mask resolves to the stored value, which is present).
	if err := validateProviderUpdateInternal(context.Background(), "smtp", &url, nil,
		map[string]string{"password": mask, "tls_mode": "none"}, map[string]string{"password": "real-pass"}, false); err == nil {
		t.Error("mask + stored password + none: err = nil, want errSMTPNoneWithCreds")
	}
}
