package main

import "testing"

// A minimal Server without a ProbeWorker must not panic the view
// fillers: LastHTTPStatus/LastHTTPStatusesFor lock pw.mu unguarded, so a
// nil worker dereferences on the first http sensor.
// History: docs/DECISIONS.md -> fill-http-view-nil-worker

func TestFillHTTPViewsNilWorkerNoPanic(t *testing.T) {
	s := &Server{}

	v := SensorView{ID: "s1", Type: "http"}
	s.fillHTTPView(&v)
	if v.LastError != "" || v.HTTPStatus != nil || v.CertExpiry != nil {
		t.Fatalf("fields touched with nil worker: %+v", v)
	}

	views := []SensorView{{ID: "s1", Type: "http"}, {ID: "s2", Type: "ping"}}
	s.fillHTTPViews(views)
	if views[0].LastError != "" || views[1].LastError != "" {
		t.Fatal("LastError set with nil worker")
	}
}
