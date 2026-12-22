package main

import (
	"path/filepath"
	"testing"

	"pulsemon/internal/store"
)

// TestDigestSilentMarksStillDownForReplay pins that when path-down ends
// inside a DND window, the suppressed digest marks the still-down
// sensors for DND-exit replay: their error transitions were canary-blind
// and took no silent-suppressed mark at transition time, so without the
// mark a sensor still down after both windows is never reported
// (realert_min=0). Maintenance suppresses the digest without marking —
// its exit path reports its own sensors.
// History: docs/DECISIONS.md → pathdown-digest-dnd-mark
func TestDigestSilentMarksStillDownForReplay(t *testing.T) {
	db, err := store.NewStore(filepath.Join(t.TempDir(), "digest.db"))
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	defer db.Close()
	if err := db.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}
	pw := NewProbeWorker(db)
	set := func(k, v string) {
		t.Helper()
		if err := db.SetSetting(k, v); err != nil {
			t.Fatalf("SetSetting %s: %v", k, err)
		}
		pw.reloadAlertSettings()
	}
	digest := func(ids ...string) {
		refs := make([]canarySensorRef, len(ids))
		for i, id := range ids {
			refs[i] = canarySensorRef{id: id, name: id}
		}
		pw.deliverCanaryDigest(canaryDigest{recovered: 1, stillDown: refs})
	}
	marked := func(id string) bool {
		pw.alertMemMu.Lock()
		defer pw.alertMemMu.Unlock()
		return pw.silentSuppressed[id]
	}

	// DND window outlasts path-down: still-down ids are marked.
	set("silent_active", "1")
	digest("a", "b")
	if !marked("a") || !marked("b") {
		t.Fatalf("silent digest did not mark still-down ids (a=%v, b=%v); want both marked for DND-exit replay", marked("a"), marked("b"))
	}

	// Maintenance suppresses the digest without marking.
	set("maintenance_mode", "1")
	digest("c")
	if marked("c") {
		t.Fatal("maintenance digest marked a still-down id; want no mark (maintenance exit reports its own)")
	}
	set("maintenance_mode", "")

	// Outside a window the digest delivers and marks nothing.
	set("silent_active", "")
	digest("d")
	if marked("d") {
		t.Fatal("non-silent digest marked a still-down id; want no mark")
	}
}
