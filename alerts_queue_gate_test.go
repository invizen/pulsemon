package main

import "testing"

// TestSendWebhookDeliverRechecksAlertsEnabledWhenQueued pins the FIFO gap:
// a job that waited behind another delivery must not fan out after the
// fleet has been silenced. Resolving destinations is also forbidden, so
// this test can prove no provider path was entered.
func TestSendWebhookDeliverRechecksAlertsEnabledWhenQueued(t *testing.T) {
	orig := deliverDestinations
	t.Cleanup(func() { deliverDestinations = orig })
	for _, tc := range []struct {
		name     string
		settings *alertSettings
	}{
		{name: "maintenance", settings: &alertSettings{maintenance: true}},
		{name: "silent", settings: &alertSettings{silent: true}},
		{name: "canary_path_down", settings: &alertSettings{canarySilent: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pw := &ProbeWorker{}
			pw.alertCfg.Store(tc.settings)
			called := false
			deliverDestinations = func(*ProbeWorker) ([]dest, bool) {
				called = true
				return nil, false
			}
			if got := pw.sendWebhookDeliver("s1", "s1", "10.0.0.1", "up", "error", 0, false); got != deliveryOK {
				t.Fatalf("silenced queued delivery = %v, want deliveryOK (consumed, not retried)", got)
			}
			if called {
				t.Fatal("silenced queued delivery resolved destinations; a provider could fire")
			}
		})
	}
}
