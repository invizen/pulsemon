package main

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"unicode/utf8"

	"pulsemon/internal/store"
)

// m9: label bounds count RUNES (not UTF-8 bytes) and reject ASCII control
// characters; the weekly days list is capped before dedupe; the stored
// table is capped; an empty window list marshals as [] not null.
// History: docs/DECISIONS.md -> m-batch-20261214-m9-maintwin-input-bounds.
func TestM9MaintWinBounds(t *testing.T) {
	// 64 multibyte runes = 128 bytes: legal under the rune contract.
	label64 := strings.Repeat("é", 64)
	if utf8.RuneCountInString(label64) != 64 || len(label64) != 128 {
		t.Fatal("test premise broken: label64 is not 64 runes / 128 bytes")
	}
	sm, dm := 120, 45
	if msg := validateMaintWindow(&maintWindowReq{Label: label64, Repeat: "daily", StartMin: &sm, DurMin: &dm}); msg != "" {
		t.Fatalf("64-rune label rejected (byte count?): %q", msg)
	}
	if msg := validateMaintWindow(&maintWindowReq{Label: "ok\x01ctl", Repeat: "daily", StartMin: &sm, DurMin: &dm}); msg == "" {
		t.Fatal("control character accepted in label")
	}
	if msg := validateMaintWindow(&maintWindowReq{Label: "ok\x7f", Repeat: "daily", StartMin: &sm, DurMin: &dm}); msg == "" {
		t.Fatal("DEL (0x7f) accepted in label")
	}
	days := make([]int, 65)
	for i := range days {
		days[i] = i % 7
	}
	if msg := validateMaintWindow(&maintWindowReq{Label: "ok", Repeat: "weekly", Days: days, StartMin: &sm, DurMin: &dm}); msg == "" {
		t.Fatal("oversized days list accepted")
	}

	// Empty table marshals as [] (old `var out []MaintWindow` -> null).
	db := newTestDB(t)
	wins, err := db.ListMaintWindows(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(map[string]any{"windows": wins})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"windows":[]`) {
		t.Fatalf("empty window list marshaled as %s", b)
	}

	// Stored-table cap: 100 inserts accepted, the 101st refused.
	for i := 0; i < 100; i++ {
		if _, err := db.InsertMaintWindow(context.Background(), store.MaintWindow{
			Label: "w", Repeat: "daily", StartMin: 0, DurMin: 60,
		}); err != nil {
			t.Fatalf("insert %d: %v", i, err)
		}
	}
	if _, err := db.InsertMaintWindow(context.Background(), store.MaintWindow{
		Label: "w101", Repeat: "daily", StartMin: 0, DurMin: 60,
	}); err == nil {
		t.Fatal("101st window accepted — table uncapped")
	} else if !strings.Contains(err.Error(), "too many") {
		t.Fatalf("101st insert error is not the cap error: %v", err)
	}
}
