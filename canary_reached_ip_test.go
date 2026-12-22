// canary_reached_ip_test.go — pins for the per-gateway reached binding:
// the "gateway has answered" gate is keyed to the CURRENT gateway IP,
// and boot reconcile re-engages the mute only for a stored answered IP
// that matches the derivable target. A route change must not carry the
// evidence (or the mute) to an unproven gateway.
// History: docs/DECISIONS.md → canary-reached-ip-binding
package main

import (
	"context"
	"net"
	"testing"
)

func TestCanaryTargetSwapToUnansweredGatewayDeclinesEntry(t *testing.T) {
	f := newCanaryFixture(t, false)
	f.primeReached(t) // 192.168.1.1 answered; the gate holds for it only
	fcSensor(t, f.db, "s1", "sensor-one", "active")
	f.db.Exec(`UPDATE sensors SET status = 'error' WHERE id = 's1'`)

	// Route change: the derivable gateway is now an IP that never answered.
	f.pw.canaryGw = func() (net.IP, error) { return net.ParseIP("10.99.99.1"), nil }
	f.pw.canaryPing = func(ctx context.Context, ip net.IP) bool {
		f.pings.Add(1)
		return false // the new gateway never answers
	}
	ctx := context.Background()
	if f.pw.canaryClassify(ctx) {
		t.Fatal("unreachable gateway: classify must report unreachable")
	}
	if f.pw.canaryDown() {
		t.Fatal("route change: an unanswered new gateway must not inherit the reached gate")
	}
	if got := f.setting(t); got == "1" {
		t.Fatal("route change: canary_silent must stay clear")
	}
}

func TestCanaryBootReconcileBindsToAnsweredIP(t *testing.T) {
	// Stored answered IP differs from the derivable target: clear.
	f := newCanaryFixture(t, false) // target 192.168.1.1, never answers
	fcSensor(t, f.db, "b1", "boot-one", "active")
	if err := f.db.SetSetting(canarySilentSetting, "1"); err != nil {
		t.Fatal(err)
	}
	if err := f.db.SetSetting(canaryReachedIPSetting, "10.99.99.1"); err != nil {
		t.Fatal(err)
	}
	f.pw.reloadAlertSettings()
	f.pw.canaryBootReconcile(context.Background())
	if got := f.setting(t); got != "0" {
		t.Fatalf("boot: stored IP != target => canary_silent = %q, want 0", got)
	}
	if f.pw.canaryDown() {
		t.Fatal("boot: route-changed gateway must not re-engage path-down")
	}

	// Legacy install (no stored IP): cannot prove — clear.
	f2 := newCanaryFixture(t, false)
	fcSensor(t, f2.db, "b2", "boot-two", "active")
	if err := f2.db.SetSetting(canarySilentSetting, "1"); err != nil {
		t.Fatal(err)
	}
	f2.pw.reloadAlertSettings()
	f2.pw.canaryBootReconcile(context.Background())
	if got := f2.setting(t); got != "0" {
		t.Fatalf("boot: legacy (no stored IP) => canary_silent = %q, want 0", got)
	}
	if f2.pw.canaryDown() {
		t.Fatal("boot: legacy install must not re-engage path-down")
	}
}
