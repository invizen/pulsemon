package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"pulsemon/internal/store"
)

func TestEventsFeedCoalescesNullableColumns(t *testing.T) {
	db := newTestDB(t)
	fcSensor(t, db, "events-null", "events-null", "active")
	now := time.Now().UTC()
	if _, err := db.Exec(`INSERT INTO events (sensor_id, ts, from_status, to_status, note) VALUES
		(?, ?, NULL, NULL, NULL),
		(?, ?, 'up', 'down', 'up -> down')`,
		"events-null", store.FormatTS(now.Add(-time.Second)),
		"events-null", store.FormatTS(now)); err != nil {
		t.Fatalf("seed events: %v", err)
	}

	srv := NewServer(db, NewProbeWorker(db))
	req := httptest.NewRequest(http.MethodGet, "/api/events", nil)
	rec := httptest.NewRecorder()
	srv.Mux().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/events = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	var events []EventView
	if err := json.Unmarshal(rec.Body.Bytes(), &events); err != nil {
		t.Fatalf("decode events response: %v", err)
	}
	if len(events) != 2 {
		t.Fatalf("events feed returned %d rows, want 2 (NULL columns must not drop rows)", len(events))
	}
	var nullable, normal *EventView
	for i := range events {
		switch events[i].Note {
		case "":
			nullable = &events[i]
		case "up -> down":
			normal = &events[i]
		}
	}
	if nullable == nil {
		t.Fatal("nullable event is missing from the feed")
	}
	if nullable.From != "" || nullable.To != "" {
		t.Fatalf("nullable event statuses = %q -> %q, want empty strings", nullable.From, nullable.To)
	}
	if normal == nil {
		t.Fatal("normal control event is missing from the feed")
	}
	if normal.From != "up" || normal.To != "down" {
		t.Fatalf("normal event statuses = %q -> %q, want up -> down", normal.From, normal.To)
	}
}
