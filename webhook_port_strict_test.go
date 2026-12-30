package main

import (
	"strings"
	"testing"
)

// TestValidateWebhookURLNoDNSRejectsNonCanonicalPorts pins the strictPort
// drift fix: the webhook URL port check must use strictPort, not
// strconv.Atoi. Atoi reads "0080" as 80, so the old check ACCEPTED the
// leading-zero forms while every other port-bearing validator (http.go,
// dns.go, tcp.go, sensor_spec.go) refused them via strictPort — the m10
// decision already documented strictPort as the contract; the code had
// drifted from it. The discriminators are the forms the OLD code accepted
// (probe-verified on the gate box: ":0080" and ":080" returned nil); the
// "+443" form is NOT a discriminator — url.Parse itself refuses a signed
// port before the check is reached, old and new alike.
// History: docs/DECISIONS.md -> webhook-port-strictport-drift
func TestValidateWebhookURLNoDNSRejectsNonCanonicalPorts(t *testing.T) {
	// Discriminators: strconv.Atoi accepted every one of these.
	for _, u := range []string{
		"https://example.com:0080/x",
		"https://example.com:080/x",
		"https://example.com:00080/x",
	} {
		_, _, err := validateWebhookURLNoDNS(u)
		if err == nil {
			t.Errorf("%s accepted; strictPort must refuse leading-zero port forms", u)
		} else if !strings.Contains(err.Error(), "out of range") {
			t.Errorf("%s: err = %v, want the port-range refusal", u, err)
		}
	}
	// Refusal controls: canonical out-of-range ports stay refused (the
	// old range check's job, now carried by strictPort) and the signed
	// form the finding cited stays refused too (via url.Parse).
	for _, u := range []string{
		"https://example.com:0/x",
		"https://example.com:65536/x",
		"https://example.com:99999/x",
		"https://example.com:+443/x",
	} {
		if _, _, err := validateWebhookURLNoDNS(u); err == nil {
			t.Errorf("%s accepted; want refusal", u)
		}
	}
	// Positive controls: canonical in-range ports still pass — the
	// fix must not over-refuse.
	for _, u := range []string{
		"https://example.com:1/x",
		"https://example.com:443/x",
		"https://example.com:65535/x",
		"https://example.com/x",
	} {
		if _, _, err := validateWebhookURLNoDNS(u); err != nil {
			t.Errorf("%s rejected: %v", u, err)
		}
	}
}
