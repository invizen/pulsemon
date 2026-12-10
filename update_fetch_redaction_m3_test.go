package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// M3 pins: release-asset fetch failures (sidecar fetch, mid-body read
// resets) must keep the errReleaseFetch chain so handleUpdate's
// errors.Is gate redacts upstream URL/DNS/proxy detail from the 502
// body. Pre-fix, verifyDownloadedAsset formatted the sidecar error with
// %v (chain destroyed) and both io.ReadAll sites returned raw transport
// errors (unwrapped) — all three leaked into "refusing to update: ...".

// resetMidBodyServer answers 200, writes a partial body, then severs the
// connection — io.ReadAll gets a read error mid-body (distinct from
// deadUpstream, which drops before any headers → client.Do error).
func resetMidBodyServer(t *testing.T, prefix string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		if _, err := w.Write([]byte(prefix)); err != nil {
			return
		}
		hj, ok := w.(http.Hijacker)
		if !ok {
			t.Error("no hijacker on test response writer")
			return
		}
		conn, _, err := hj.Hijack()
		if err != nil {
			t.Errorf("hijack: %v", err)
			return
		}
		conn.Close()
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestFetchChecksumSidecarMidBodyResetWrapsReleaseFetch(t *testing.T) {
	srv := resetMidBodyServer(t, "deadbeef00112233")
	_, err := fetchChecksumSidecar(context.Background(), srv.Client(), srv.URL)
	if err == nil {
		t.Fatal("expected a mid-body read error")
	}
	if !errors.Is(err, errReleaseFetch) {
		t.Fatalf("mid-body reset must wrap errReleaseFetch (502 redaction gate): %v", err)
	}
}

func TestFetchReleaseSignatureMidBodyResetWrapsReleaseFetch(t *testing.T) {
	srv := resetMidBodyServer(t, "deadbeef")
	_, err := fetchReleaseSignature(context.Background(), srv.Client(), srv.URL)
	if err == nil {
		t.Fatal("expected a mid-body read error")
	}
	if !errors.Is(err, errReleaseFetch) {
		t.Fatalf("mid-body reset must wrap errReleaseFetch (502 redaction gate): %v", err)
	}
}

// End-to-end through verifyDownloadedAsset: signature valid (gate 1
// passes), sidecar fetch fails (gate 2) — the returned error must still
// carry errReleaseFetch (the %v broke the chain pre-fix).
func TestVerifyDownloadedAssetSidecarFetchFailureKeepsChain(t *testing.T) {
	stubReleaseURLAllowed(t)
	_, priv, _ := sigTestSetup(t)
	payload := []byte("fake pulsemon binary payload\n")
	tmp := filepath.Join(t.TempDir(), "bin")
	if err := os.WriteFile(tmp, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	srv := serveSig(t, signManifest(t, priv, "v9.9.9", targetAsset(), payload))
	dead := deadUpstream()
	_, err := verifyDownloadedAsset(context.Background(), srv.Client(), releaseSelection{
		sigURL: srv.URL, tag: "v9.9.9", asset: targetAsset(),
		sidecarURL: dead.URL + "/releases/" + targetAsset() + ".sha256",
	}, tmp)
	if err == nil {
		t.Fatal("expected the sidecar fetch to fail")
	}
	if !errors.Is(err, errReleaseFetch) {
		t.Fatalf("sidecar fetch failure must keep the errReleaseFetch chain (handleUpdate redaction gate): %v", err)
	}
}

// API level — the finding's exact leak path: a sidecar FETCH failure must
// produce the generic redacted 502 (no upstream 127.0.0.1:PORT in the
// body). The binary asset carries NO digest so gate 2 takes the sidecar
// path; the .sig is live and valid so gate 1 passes.
func TestUpdateAPISidecarFetchFailureRedacted(t *testing.T) {
	stubReleaseURLAllowed(t)
	_, priv, _ := sigTestSetup(t)
	dead := deadUpstream()
	t.Cleanup(dead.Close)

	bin := []byte("fake pulsemon binary payload\n")
	sig := signManifest(t, priv, "v9.9.9", targetAsset(), bin)

	mux := http.NewServeMux()
	mux.HandleFunc("/releases/latest", func(w http.ResponseWriter, r *http.Request) {
		rel := ghRelease{
			TagName: "v9.9.9",
			Assets: []releaseAsset{
				// No Digest: forces the sidecar path in gate 2.
				{Name: targetAsset(), BrowserDownloadURL: "http://" + r.Host + "/releases/bin"},
				{Name: targetAsset() + ".sig", BrowserDownloadURL: "http://" + r.Host + "/releases/bin.sig"},
				{Name: targetAsset() + ".sha256", BrowserDownloadURL: dead.URL + "/releases/bin.sha256"},
			},
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(rel)
	})
	mux.HandleFunc("/releases/bin", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Write(bin)
	})
	mux.HandleFunc("/releases/bin.sig", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(hex.EncodeToString(sig)))
	})
	gh := httptest.NewServer(mux)
	t.Cleanup(gh.Close)

	oldBase, oldVer := releaseBase, Version
	releaseBase, Version = gh.URL+"/releases", "v0.0.1"
	t.Cleanup(func() { releaseBase, Version = oldBase, oldVer })

	srv := updateServer(t)
	h := setupUpdateHarness(t, false)

	rec := postUpdate(t, srv, "")
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("code = %d, want 502: %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if strings.Contains(body, "127.0.0.1") {
		t.Fatalf("502 body leaks upstream address detail (sidecar fetch): %q", body)
	}
	if got, _ := os.ReadFile(h.exePath); string(got) != "old binary" {
		t.Fatalf("binary was swapped on a fetch failure: %q", got)
	}
}
