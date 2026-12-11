package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestEmbedSurfaceExcludesTests is the repro for the embed surface:
// //go:embed web/* also embedded web/test/*.mjs, so the frontend test
// files were served at /test/... — the app's test harness (assertions,
// DOM shims) shipped in the release binary and on every dashboard. The
// embed is now an explicit file list; this pin fails if web/test ever
// re-enters the embed surface (or a real asset leaves it).
func TestEmbedSurfaceExcludesTests(t *testing.T) {
	// The test files must NOT be readable from the embed FS.
	for _, p := range []string{"web/test/frontend.test.mjs", "web/test/poll_layout.test.mjs"} {
		if _, err := content.ReadFile(p); err == nil {
			t.Errorf("%s is embedded — the frontend tests ship in the release", p)
		}
	}
	// The real app surface must still be intact (an over-eager trim that
	// drops an asset breaks the dashboard silently).
	for _, p := range []string{
		"web/index.html", "web/app.js", "web/styles.css", "web/theme.js",
		"web/favicon.svg", "web/favicon-16x16.png", "web/favicon-32x32.png",
		"web/favicon-48x48.png", "web/apple-touch-icon.png",
		"web/vendor/fonts/fonts.css", "web/vendor/phosphor/regular.css",
	} {
		if _, err := content.ReadFile(p); err != nil {
			t.Errorf("embedded app asset missing: %s: %v", p, err)
		}
	}
	// And no "test" entry may sit at the web/ root of the FS (catches a
	// new subdirectory even if the file list above is stale).
	entries, err := content.ReadDir("web")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.Name() == "test" {
			t.Fatal(`the "web/test" directory is in the embed surface`)
		}
	}
}

// ---- consolidated from static_serving_test.go ----

// TestStaticMethodNotAllowed pins the
// method guard on the static catch-all: / is a bare ServeMux catch-all, so
// a POST/PUT/DELETE against any static path falls through to handleStatic.
// The assets are public and the bytes would be identical to a GET, so this
// is HTTP hygiene, not a security fix — but every other handler in this
// codebase guards its method, and a static file server answering DELETE
// with 200 is a broken contract for proxies and scanners. GET/HEAD keep
// working.
func TestStaticMethodNotAllowed(t *testing.T) {
	d := newTestDB(t)
	mux := NewServer(d, NewProbeWorker(d)).Mux()

	for _, m := range []string{"POST", "PUT", "DELETE", "PATCH"} {
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, httptest.NewRequest(m, "/", strings.NewReader("{}")))
		if rr.Code != http.StatusMethodNotAllowed {
			t.Errorf("%s / => %d, want 405", m, rr.Code)
		}
	}
	// The guard applies to named assets too, not just the root.
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest("DELETE", "/app.js", nil))
	if rr.Code != http.StatusMethodNotAllowed {
		t.Errorf("DELETE /app.js => %d, want 405", rr.Code)
	}
	// GET and HEAD keep working (the contract the dashboard depends on).
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest("GET", "/", nil))
	if rr.Code != http.StatusOK {
		t.Errorf("GET / => %d, want 200", rr.Code)
	}
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest("HEAD", "/", nil))
	if rr.Code != http.StatusOK {
		t.Errorf("HEAD / => %d, want 200", rr.Code)
	}
}

func TestFix_g7_StaticCharsetETag304(t *testing.T) {
	d := newTestDB(t)
	mux := NewServer(d, NewProbeWorker(d)).Mux()

	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest("GET", "/index.html", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /index.html = %d", rr.Code)
	}
	if ct := rr.Header().Get("Content-Type"); ct != "text/html; charset=utf-8" {
		t.Errorf("Content-Type = %q, want text/html; charset=utf-8", ct)
	}
	etag := rr.Header().Get("ETag")
	if len(etag) < 10 || !strings.HasPrefix(etag, `"`) || !strings.HasSuffix(etag, `"`) || strings.HasPrefix(etag, "W/") {
		t.Fatalf("ETag = %q, want a quoted strong tag", etag)
	}
	if !strings.Contains(rr.Header().Get("Cache-Control"), "no-cache") {
		t.Errorf("Cache-Control = %q, want no-cache", rr.Header().Get("Cache-Control"))
	}
	if rr.Body.Len() == 0 {
		t.Fatal("200 response had no body")
	}

	// Revalidation with the returned tag: 304, no body, tag still sent.
	req := httptest.NewRequest("GET", "/index.html", nil)
	req.Header.Set("If-None-Match", etag)
	rr2 := httptest.NewRecorder()
	mux.ServeHTTP(rr2, req)
	if rr2.Code != http.StatusNotModified || rr2.Body.Len() != 0 {
		t.Fatalf("If-None-Match => %d with %d body bytes, want 304 and empty", rr2.Code, rr2.Body.Len())
	}
	if rr2.Header().Get("ETag") != etag {
		t.Errorf("304 lost the ETag: %q", rr2.Header().Get("ETag"))
	}

	// A stale tag must NOT 304 (an update is never served stale).
	req = httptest.NewRequest("GET", "/index.html", nil)
	req.Header.Set("If-None-Match", `"stale"`)
	rr3 := httptest.NewRecorder()
	mux.ServeHTTP(rr3, req)
	if rr3.Code != http.StatusOK {
		t.Errorf("stale If-None-Match => %d, want 200", rr3.Code)
	}

	// Other assets get an ETag too; unknown paths are still 404.
	rr4 := httptest.NewRecorder()
	mux.ServeHTTP(rr4, httptest.NewRequest("GET", "/favicon.svg", nil))
	if rr4.Code != http.StatusOK || rr4.Header().Get("ETag") == "" {
		t.Errorf("favicon.svg => %d etag %q", rr4.Code, rr4.Header().Get("ETag"))
	}
	rr5 := httptest.NewRecorder()
	mux.ServeHTTP(rr5, httptest.NewRequest("GET", "/nope-does-not-exist.js", nil))
	if rr5.Code != http.StatusNotFound {
		t.Errorf("unknown asset => %d, want 404", rr5.Code)
	}
}
