package main

import "testing"

// nits-api item 1 pins (releaseHostAllowed case+wildcard). Two shapes the
// old code got wrong: (a) the allowlist was case-SENSITIVE — DNS names are
// case-insensitive, so a mixed-case redirect to an allowed host (e.g.
// Objects.GitHubUserContent.com) was refused and a legitimate update would
// have failed; (b) the githubusercontent.com CDN zone was admitted by
// DOTTED-SUFFIX match — any *.githubusercontent.com subdomain passed, not
// just the two hosts that actually serve release assets.
func TestReleaseHostAllowedCaseInsensitive(t *testing.T) {
	allowed := []string{
		"github.com", "GitHub.com", "GITHUB.COM",
		"api.github.com", "API.GitHub.com",
		"codeload.github.com", "CodeLoad.github.COM",
		"objects.githubusercontent.com", "Objects.GitHubUserContent.com",
		"release-assets.githubusercontent.com", "RELEASE-ASSETS.GITHUBUSERCONTENT.COM",
	}
	for _, h := range allowed {
		if !releaseHostAllowed(h) {
			t.Errorf("releaseHostAllowed(%q) = false; want true (DNS is case-insensitive)", h)
		}
	}
}

func TestReleaseHostAllowedNoZoneWildcard(t *testing.T) {
	refused := []string{
		// Real githubusercontent.com subdomains that are NOT asset hosts:
		// the old dotted-suffix rule admitted all of them.
		"raw.githubusercontent.com",
		"private-user-images.githubusercontent.com",
		"any-random-sub.githubusercontent.com",
		// The zone apex serves no release asset.
		"githubusercontent.com",
		// Lookalike + suffix-attack shapes (refused before AND after).
		"evilgithubusercontent.com",
		"objects.githubusercontent.com.evil.com",
		"evil.example.com",
		"",
	}
	for _, h := range refused {
		if releaseHostAllowed(h) {
			t.Errorf("releaseHostAllowed(%q) = true; want false (the CDN zone is not wildcarded)", h)
		}
	}
}

func TestReleaseURLAllowedCaseVariant(t *testing.T) {
	// The same rule rides the initial-asset-URL path: url.Parse does NOT
	// lowercase the host, so the case-insensitivity must live in
	// releaseHostAllowed.
	if !releaseURLAllowed("https://RELEASE-ASSETS.GITHUBUSERCONTENT.COM/invizen/pulsemon/releases/download/v1.3.6/pulsemon") {
		t.Error("releaseURLAllowed must accept a mixed-case asset host")
	}
	if releaseURLAllowed("https://random.githubusercontent.com/asset") {
		t.Error("releaseURLAllowed must refuse a non-asset githubusercontent.com subdomain")
	}
	// Positive controls: the unchanged shapes still behave.
	if !releaseURLAllowed("https://api.github.com/repos/x/y/releases/latest") {
		t.Error("releaseURLAllowed must accept api.github.com")
	}
	if releaseURLAllowed("http://objects.githubusercontent.com/assets/123") {
		t.Error("releaseURLAllowed must refuse cleartext")
	}
}
