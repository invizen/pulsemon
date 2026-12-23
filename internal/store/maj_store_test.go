// maj_store_test.go — MAJ batch regression pins (external review).
// One file per batch; each finding's pin names its DECISIONS slug.
package store

import (
	"context"
	"path/filepath"
	"testing"
)

// TestSensorProbeConfigsForCarriesCheckColumns pins MAJ-3: the canary's
// batch config read must carry the migration-18 probe-check columns —
// target-only configs made the digest round run DNS sensors as ICMP
// pings and HTTP sensors without their checks, misreading path-recovery
// digests. Two sensors with per-key discriminator values (a single-row
// pin cannot catch a constant-column join).
// History: docs/DECISIONS.md → canary-probe-checks-full-config.
func TestSensorProbeConfigsForCarriesCheckColumns(t *testing.T) {
	db, err := NewStore(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.InitSchema(); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO sensors (id, name, target, type, interval_s, timeout_ms, loss_warn, down_after, spike_mult, expected_statuses, body_contains, body_not_contains, dns_server, dns_name, dns_type, dns_expected, state, status, created_at)
		VALUES ('c1', 'c1', 'example.com', 'dns', 15, 1000, 10, 10, 5, '', '', '', '192.0.2.53', 'example.com', 'A', 'example.com', 'active', 'up', '2026-01-01T00:00:00Z'),
		       ('c2', 'c2', 'http://192.0.2.1/', 'http', 15, 1000, 10, 10, 5, '401', 'ok', 'err', '', '', '', '', 'active', 'up', '2026-01-01T00:00:00Z')`); err != nil {
		t.Fatal(err)
	}
	cfgs, err := db.SensorProbeConfigsFor(context.Background(), []string{"c1", "c2"})
	if err != nil {
		t.Fatal(err)
	}
	d := cfgs["c1"]
	if d.DNSServer != "192.0.2.53" || d.DNSName != "example.com" || d.DNSType != "A" || d.DNSExpected != "example.com" {
		t.Fatalf("dns config columns lost: %+v", d)
	}
	h := cfgs["c2"]
	if h.ExpectedStatuses != "401" || h.BodyContains != "ok" || h.BodyNotContains != "err" {
		t.Fatalf("http check columns lost: %+v", h)
	}
}
