package main

// C1 pins: the updater must share ONE client constructor (newUpdaterClient)
// that wires releaseCheckRedirect into every client — the handleUpdate and
// handleUpdateCheck paths used to build bare &http.Client{Timeout: ...}
// with no CheckRedirect at all, silently following arbitrary redirects.
// The redirect guard must ALSO cap hops (len(via) >= 10) and selectAssets
// must validate initial asset URLs against the same https+GitHub-host
// allowlist (CheckRedirect does NOT run on the first request).
// History: docs/DECISIONS.md → updater-client-constructor.

import (
	"net/http"
	"strings"
	"testing"
)

// stubReleaseURLAllowed lets end-to-end runUpdate tests stub the initial-URL
// allowlist for plain-http httptest servers (they are not GitHub hosts).
// Production never stubs this — only tests that exercise the install flow
// over loopback, with the stub restored via t.Cleanup.
func stubReleaseURLAllowed(t *testing.T) {
	t.Helper()
	old := releaseURLAllowed
	releaseURLAllowed = func(u string) bool { return true }
	t.Cleanup(func() { releaseURLAllowed = old })
}

// TestNewUpdaterClientWiresRedirectGuard: updater clients must route
// through newUpdaterClient (which carries releaseCheckRedirect).
func TestNewUpdaterClientWiresRedirectGuard(t *testing.T) {
	for _, f := range []string{"update.go", "update_api.go", "update_check.go"} {
		src := readSource(t, f)
		if strings.Contains(src, "&http.Client{") && !strings.Contains(src, "newUpdaterClient(") {
			t.Errorf("%s builds a bare &http.Client without CheckRedirect — must use newUpdaterClient", f)
		}
	}
	fn, ok := funcBody(stripGoComments(readSource(t, "update_verify.go")), "newUpdaterClient")
	if !ok {
		t.Fatal("newUpdaterClient not found in update_verify.go")
	}
	if !strings.Contains(fn, "releaseCheckRedirect") {
		t.Error("newUpdaterClient must wire releaseCheckRedirect")
	}
}

// TestReleaseCheckRedirectCapsHops: len(via) >= 10 must be refused even
// between allowed hosts (a redirect loop across permitted hosts).
func TestReleaseCheckRedirectCapsHops(t *testing.T) {
	req, err := http.NewRequest("GET", "https://github.com/x", nil)
	if err != nil {
		t.Fatal(err)
	}
	via := make([]*http.Request, 10)
	for i := range via {
		via[i] = req
	}
	if err := releaseCheckRedirect(req, via); err == nil {
		t.Error("releaseCheckRedirect with 10 via hops = nil; want hop-cap refusal")
	}
	if err := releaseCheckRedirect(req, via[:9]); err != nil {
		t.Errorf("releaseCheckRedirect with 9 hops = %v; want nil (positive control)", err)
	}
}

// TestSelectAssetsRejectsInitialURLDowngrade: BrowserDownloadURL/URL from
// the release JSON are validated against the https+GitHub allowlist; an
// http:// or off-GitHub initial URL leaves the field empty (hard failure).
func TestSelectAssetsRejectsInitialURLDowngrade(t *testing.T) {
	asset := targetAsset()
	mk := func(u string) *ghRelease {
		return &ghRelease{
			TagName: "v9.0.0",
			Assets: []releaseAsset{
				{Name: asset, URL: u, BrowserDownloadURL: u, Digest: "sha256:deadbeef"},
			},
		}
	}

	for _, u := range []string{
		"http://github.com/invizen/pulsemon/releases/download/v9.0.0/" + asset,
		"https://169.254.169.254/latest/meta-data",
		"https://evil.example.com/steal",
	} {
		sel := selectAssets(mk(u))
		if sel.assetURL != "" {
			t.Errorf("assetURL = %q; want empty (initial URL must be refused)", sel.assetURL)
		}
	}

	// Positive control: https on a permitted host -> accepted.
	sel := selectAssets(mk("https://objects.githubusercontent.com/assets/123"))
	if sel.assetURL != "https://objects.githubusercontent.com/assets/123" {
		t.Errorf("assetURL = %q; want the permitted URL (positive control)", sel.assetURL)
	}
}
