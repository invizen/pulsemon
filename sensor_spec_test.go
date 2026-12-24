package main

import "testing"

// QA 2026-12-24 finding 2.4: required-field errors must name what the
// user actually sees. A DNS sensor has no Target field, so the old
// "name and target are required" told DNS users to fill a field that
// does not exist on their form.

func TestValidateRequiredFieldMessages(t *testing.T) {
	base := sensorSpec{Name: "x", Target: "10.0.0.1", Type: "icmp", IntervalS: 60, TimeoutMS: 1000, LossWarn: 25, DownAfter: 2, SpikeMult: 5}

	noName := base
	noName.Name = ""
	if err := noName.validate(); err == nil || err.Error() != "Enter a name." {
		t.Errorf("empty name: %v, want 'Enter a name.'", err)
	}

	noTarget := base
	noTarget.Target = ""
	if err := noTarget.validate(); err == nil || err.Error() != "Enter a target." {
		t.Errorf("empty icmp target: %v, want 'Enter a target.'", err)
	}

	noDNSServer := base
	noDNSServer.Type = "dns"
	noDNSServer.Target = ""
	if err := noDNSServer.validate(); err == nil || err.Error() != "Enter a DNS server." {
		t.Errorf("empty dns target: %v, want 'Enter a DNS server.'", err)
	}
}
