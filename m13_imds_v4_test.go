package main

import "testing"

// m13: the AWS/GCP/Azure IPv4 metadata address is PUBLIC before the
// link-local check — otherwise 169.254.169.254 classifies private and a
// self-signed cert from the metadata endpoint is accepted.
// History: docs/DECISIONS.md -> m-batch-20261214-m13-imds-v4-public.
func TestM13ImdsV4Public(t *testing.T) {
	if !isPublicProbeIP("169.254.169.254") {
		t.Fatal("IPv4 IMDS classified private — self-signed cert would be accepted")
	}
	// A non-IMDS link-local address stays private (exact entry, not the range).
	if isPublicProbeIP("169.254.99.99") {
		t.Fatal("non-IMDS link-local wrongly classified public")
	}
	// Regression: the pre-existing IMDS entries still public.
	if !isPublicProbeIP("100.100.100.200") || !isPublicProbeIP("fd00:ec2::254") {
		t.Fatal("regression: existing IMDS entries no longer public")
	}
}
