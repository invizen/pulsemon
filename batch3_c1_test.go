// Batch-3 (m10-m18) cluster 1 pins: m10 (reloadAlertSettings serialized),
// m11 (flushStorm preserves a newer window's budget), m12 (raw-DER small-key
// floor), m15 (CSP img-src + SVG favicon), m16 (healthz wildcard + container
// up-front).
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"regexp"
	"testing"
	"time"
)

// m10: reloadAlertSettings serializes the load+store with a dedicated writer
// mutex so concurrent settings PUTs cannot store snapshots out of commit order
// (a stale S1 installed over a fresher S2).
func TestReloadAlertSettingsSerialized(t *testing.T) {
	src := readSource(t, "alerts.go")
	if !regexp.MustCompile(`func \(pw \*ProbeWorker\) reloadAlertSettings\(\) \{[\s\S]*?pw\.alertCfgReloadMu\.Lock\(\)[\s\S]*?pw\.alertCfg\.Store\(s\)`).MatchString(src) {
		t.Fatal("reloadAlertSettings must serialize the load+store with alertCfgReloadMu (a stale snapshot can otherwise be installed last)")
	}
	psrc := readSource(t, "probe.go")
	if !regexp.MustCompile(`alertCfgReloadMu sync\.Mutex`).MatchString(psrc) {
		t.Fatal("ProbeWorker must carry an alertCfgReloadMu sync.Mutex field")
	}
}

// m11: a flush armed for window W1 must NOT reset the budget of a newer window
// W2 that opened before the flush ran (the old code zeroed W2's count, doubling
// the burst <1ms later).
func TestFlushStormPreservesNewWindowBudget(t *testing.T) {
	pw, _, _, done := newStormTestWorker(t)
	defer done()
	T1 := time.Now().Add(-2 * stormWindow) // the window the flush was armed for
	now := time.Now()                      // the NEW window that opened before the flush
	pw.stormMu.Lock()
	pw.storms[stormDirOutage].windowStart = now
	pw.storms[stormDirOutage].count = 5
	pw.storms[stormDirOutage].flushArmed = true
	pw.stormMu.Unlock()
	pw.flushStorm(stormDirOutage, T1) // armedAt = T1 != now -> must not reset
	pw.stormMu.Lock()
	count, ws, armed := pw.storms[stormDirOutage].count, pw.storms[stormDirOutage].windowStart, pw.storms[stormDirOutage].flushArmed
	pw.stormMu.Unlock()
	if count != 5 {
		t.Fatalf("flushStorm must preserve the new window's count (got %d, want 5)", count)
	}
	if !ws.Equal(now) {
		t.Fatalf("flushStorm must preserve the new window's start (got %v, want %v)", ws, now)
	}
	if armed {
		t.Fatal("flushStorm must clear the armed flag (so the surviving window can re-arm)")
	}
}

// m11 (control): a flush armed for the CURRENT window resets it (normal case).
func TestFlushStormResetsOwnWindow(t *testing.T) {
	pw, _, _, done := newStormTestWorker(t)
	defer done()
	now := time.Now()
	pw.stormMu.Lock()
	pw.storms[stormDirOutage].windowStart = now
	pw.storms[stormDirOutage].count = 5
	pw.storms[stormDirOutage].flushArmed = true
	pw.stormMu.Unlock()
	pw.flushStorm(stormDirOutage, now) // armedAt == current window -> reset
	pw.stormMu.Lock()
	count, ws := pw.storms[stormDirOutage].count, pw.storms[stormDirOutage].windowStart
	pw.stormMu.Unlock()
	if count != 0 {
		t.Fatalf("flushStorm must reset its own window's count (got %d, want 0)", count)
	}
	if !ws.IsZero() {
		t.Fatalf("flushStorm must reset its own window's start (got %v, want zero)", ws)
	}
}

// m12: pemBlockFromUpload accepts a 48-byte PKCS#8 Ed25519 key (raw base64 DER)
// and a compact P-256 key — both of which the old >100 floor rejected.
func TestPEMBlockFromUploadRawDERSmallKeys(t *testing.T) {
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(edKey)
	if err != nil {
		t.Fatal(err)
	}
	if len(der) != 48 {
		t.Fatalf("precondition: Ed25519 PKCS#8 DER should be 48 bytes, got %d", len(der))
	}
	b64 := base64.StdEncoding.EncodeToString(der)
	if _, err := pemBlockFromUpload(b64, "PRIVATE KEY"); err != nil {
		t.Fatalf("pemBlockFromUpload must accept a 48-byte raw base64 DER Ed25519 key: %v", err)
	}
	if _, err := pemBlockFromUpload(base64.StdEncoding.EncodeToString([]byte("short")), "PRIVATE KEY"); err == nil {
		t.Fatal("pemBlockFromUpload must reject a sub-32-byte raw DER blob (a typo)")
	}
}

// m15: the CSP allows data: images (the dynamic favicon), and updateFavicon
// rewrites the SVG link (which browsers prefer over the PNG).
func TestCSPIconAndFaviconSVG(t *testing.T) {
	src := readSource(t, "api_middleware.go")
	if !regexp.MustCompile(`img-src 'self' data:`).MatchString(src) {
		t.Fatal("CSP must include img-src 'self' data: (the dynamic favicon is a data:image/png URI)")
	}
	js := readSource(t, "web/app.js")
	if !regexp.MustCompile(`link\[rel="icon"\]\[type="image/svg\+xml"\]`).MatchString(js) {
		t.Fatal("updateFavicon must also rewrite the SVG favicon link (browsers prefer it over the PNG)")
	}
}

// m16: healthzHostPort maps wildcard bind addresses (0.0.0.0, ::) to localhost
// (they fail to dial on Windows), and runUpdate detects a container install up
// front (before download/install).
func TestHealthzHostPortWildcard(t *testing.T) {
	cases := map[string]string{
		"0.0.0.0:9299":   "localhost",
		"[::]:9299":      "localhost",
		"127.0.0.1:9299": "127.0.0.1", // a real loopback is kept
	}
	for addr, wantHost := range cases {
		t.Setenv("PULSEMON_ADDR", addr)
		host, _ := healthzHostPort()
		if host != wantHost {
			t.Errorf("healthzHostPort(%q) host = %q, want %q", addr, host, wantHost)
		}
	}
	src := readSource(t, "update.go")
	if !regexp.MustCompile(`if exe == "/pulsemon" \{[\s\S]*?container detected`).MatchString(src) {
		t.Fatal("runUpdate must detect a container install (exe == \"/pulsemon\") up front, before download/install")
	}
}
