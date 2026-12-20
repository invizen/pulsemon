package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"pulsemon/internal/store"
)

// ---------- window math (pure) ----------

func TestWindowActiveAt(t *testing.T) {
	// 2026-12-13 is a Sunday; times are LOCAL (windowActiveAt reads
	// t.Hour()/t.Weekday()).
	sun := time.Date(2026, 12, 13, 0, 0, 0, 0, time.Local)
	mon := sun.Add(24 * time.Hour)
	wed := sun.Add(72 * time.Hour) // Dec 13 is a SUNDAY: +72h = Wednesday (+48h is Tuesday)
	at := func(day time.Time, h, m int) time.Time {
		return day.Add(time.Duration(h)*time.Hour + time.Duration(m)*time.Minute)
	}

	daily45 := store.MaintWindow{Repeat: "daily", StartMin: 5 * 60, DurMin: 45}
	weeklySun := store.MaintWindow{Repeat: "weekly", Days: []int{0}, StartMin: 2 * 60, DurMin: 120}
	weeklySunWed := store.MaintWindow{Repeat: "weekly", Days: []int{0, 3}, StartMin: 2 * 60, DurMin: 60}
	wrapSun := store.MaintWindow{Repeat: "weekly", Days: []int{0}, StartMin: 23 * 60, DurMin: 240} // 23:00 -> 03:00
	fullday := store.MaintWindow{Repeat: "daily", StartMin: 6 * 60, DurMin: 1440}

	cases := []struct {
		name string
		w    store.MaintWindow
		t    time.Time
		want bool
	}{
		{"daily start inclusive", daily45, at(mon, 5, 0), true},
		{"daily inside", daily45, at(mon, 5, 44), true},
		{"daily end exclusive", daily45, at(mon, 5, 45), false},
		{"daily before", daily45, at(mon, 4, 59), false},
		{"weekly matching day inside", weeklySun, at(sun, 3, 59), true},
		{"weekly end exclusive", weeklySun, at(sun, 4, 0), false},
		{"weekly wrong day", weeklySun, at(mon, 2, 30), false},
		{"weekly multi-day hit", weeklySunWed, at(wed, 2, 30), true},
		{"weekly multi-day miss", weeklySunWed, at(mon, 2, 30), false},
		{"wrap pre-midnight", wrapSun, at(sun, 23, 30), true},
		{"wrap just before midnight", wrapSun, at(sun, 23, 59), true},
		{"wrap post-midnight next day", wrapSun, at(mon, 0, 30), true},
		{"wrap post-midnight inside", wrapSun, at(mon, 2, 59), true},
		{"wrap post-midnight end exclusive", wrapSun, at(mon, 3, 0), false},
		{"wrap day before start", wrapSun, at(sun, 22, 59), false},
		{"wrap monday evening not re-entered", wrapSun, at(mon, 23, 30), false},
		{"fullday any time", fullday, at(mon, 3, 17), true},
		{"fullday midnight", fullday, at(sun, 0, 0), true},
	}
	for _, c := range cases {
		if got := windowActiveAt(c.w, c.t); got != c.want {
			t.Errorf("%s: windowActiveAt = %v, want %v", c.name, got, c.want)
		}
	}
}

// TestM11FullDayWindowWallClockDay pins the DST full-day contract: a
// DurMin-1440 window spans wall-clock day-to-day, not 24h elapsed —
// on America/Chicago's 25-hour fall-back day (2026-11-01) the elapsed
// end leaves the last hour uncovered (the fleet resumes for an hour /
// DND unmutes), and on a 23-hour spring-forward day an elapsed end
// leaks an hour into the next day (a weekly Sunday window still reads
// "active" Monday morning). The fix generalizes past StartMin==0: any
// full-day window ends at the SAME StartMin the next day.
// History: docs/DECISIONS.md -> m11-fullday-dst-wallclock.
func TestM11FullDayWindowWallClockDay(t *testing.T) {
	chi, err := time.LoadLocation("America/Chicago")
	if err != nil {
		t.Skipf("tz database unavailable: %v", err)
	}
	// 2026-11-01 (25h, fall-back) and 2026-03-08 (23h, spring-forward)
	// are both Sundays in Chicago.
	fullday := store.MaintWindow{Repeat: "daily", StartMin: 0, DurMin: 1440}
	fullday6 := store.MaintWindow{Repeat: "daily", StartMin: 6 * 60, DurMin: 1440}
	weeklySun := store.MaintWindow{Repeat: "weekly", Days: []int{0}, StartMin: 0, DurMin: 1440}

	// Fall-back night: the last wall-clock hour stays covered.
	if !windowActiveAt(fullday, time.Date(2026, 11, 1, 23, 30, 0, 0, chi)) {
		t.Error("full-day window left [23:00, 24:00) CST on the 25-hour fall-back day uncovered")
	}
	// Between-occurrence gap for a 06:00 start: yesterday's occurrence
	// spans to 06:00 TODAY wall-clock, not 05:00 (elapsed).
	if !windowActiveAt(fullday6, time.Date(2026, 11, 2, 5, 30, 0, 0, chi)) {
		t.Error("06:00-start full-day window ended an hour early on the fall-back day (gap before today's occurrence)")
	}
	// Spring-forward: a weekly Sunday full-day window must NOT leak into
	// Monday 00:30 (the elapsed end overran the 23-hour day).
	if windowActiveAt(weeklySun, time.Date(2026, 3, 9, 0, 30, 0, 0, chi)) {
		t.Error("weekly full-day window leaked into the next day on the 23-hour spring-forward day")
	}
}

// TestDismissedCoversActiveSpringForward pins the DST dismissal case
// (America/Chicago, 2026-03-08 spring-forward): a daily 05:00-08:00 window
// with a manual resume at 05:10 CDT must stay dismissed at 06:00/06:30
// CDT. The occurrence start is the wall-clock 05:00 CDT (time.Date), not
// midnight + 300 ELAPSED minutes — which on this day is 06:00 CDT, an hour
// later — because the latter reads as a newer occurrence and re-enters
// maintenance over the operator's manual resume.
func TestDismissedCoversActiveSpringForward(t *testing.T) {
	loc, err := time.LoadLocation("America/Chicago")
	if err != nil {
		t.Fatalf("LoadLocation: %v", err)
	}
	w := store.MaintWindow{Repeat: "daily", StartMin: 5 * 60, DurMin: 180}

	// The occurrence covering 06:30 CDT began at 05:00 CDT.
	at := time.Date(2026, 3, 8, 6, 30, 0, 0, loc)
	start, ok := activeOccurrence(w, at)
	if !ok || !start.Equal(time.Date(2026, 3, 8, 5, 0, 0, 0, loc)) {
		t.Fatalf("activeOccurrence(%v) = %v, %v; want Mar 8 05:00 CDT, true", at, start, ok)
	}

	db := fcDB(t)
	srv := &Server{db: db}
	dismissed := time.Date(2026, 3, 8, 5, 10, 0, 0, loc) // 05:10 CDT
	marker := strconv.FormatInt(dismissed.Unix(), 10)

	t.Run("resume after start stays dismissed", func(t *testing.T) {
		for _, at := range []time.Time{
			time.Date(2026, 3, 8, 6, 0, 0, 0, loc),
			time.Date(2026, 3, 8, 6, 30, 0, 0, loc),
			time.Date(2026, 3, 8, 7, 59, 0, 0, loc),
		} {
			if !srv.dismissedCoversActive([]store.MaintWindow{w}, at, marker) {
				t.Errorf("%v: manual resume at 05:10 CDT no longer covers the 05:00 CDT occurrence", at)
			}
		}
	})
	t.Run("pre-start dismissal expires at the occurrence", func(t *testing.T) {
		earlier := time.Date(2026, 3, 8, 4, 0, 0, 0, loc) // 04:00 CDT, before the 05:00 start
		earlyMarker := strconv.FormatInt(earlier.Unix(), 10)
		if srv.dismissedCoversActive([]store.MaintWindow{w}, time.Date(2026, 3, 8, 6, 0, 0, 0, loc), earlyMarker) {
			t.Error("a 04:00 CDT dismissal must not cover the 05:00 CDT occurrence")
		}
	})
	t.Run("next-day occurrence is newer than the dismissal", func(t *testing.T) {
		next := time.Date(2026, 3, 9, 6, 0, 0, 0, loc) // Mar 9: the 05:00 CDT start is a NEW occurrence
		if srv.dismissedCoversActive([]store.MaintWindow{w}, next, marker) {
			t.Error("the Mar 9 05:00 CDT occurrence began after the Mar 8 05:10 dismissal; it must re-enter")
		}
	})
}

// ---------- reconciler ----------

const maintSeedActive2 = `INSERT INTO sensors (id, name, target, interval_s, timeout_ms, loss_warn, down_after, spike_mult, state, status, created_at) VALUES ('a2', 'beta', '192.0.2.2', 60, 1000, 25, 2, 3, 'active', 'up', '2026-01-01T00:00:00Z')`

func insertTestWindow(t *testing.T, db *store.Store, w store.MaintWindow) store.MaintWindow {
	t.Helper()
	created, err := db.InsertMaintWindow(context.Background(), w)
	if err != nil {
		t.Fatalf("insert window: %v", err)
	}
	return created
}

func assertStates(t *testing.T, db *store.Store, want map[string]string) {
	t.Helper()
	for id, w := range want {
		if got := sensorState(t, db, id); got != w {
			t.Fatalf("sensor %s = %s, want %s", id, got, w)
		}
	}
}

// TestSchedEnterLeavesCycle pins the full scheduled cycle: window start
// enters (snapshot = the ACTIVE set only), window end leaves (snapshot set
// resumes; the user-paused sensor stays paused; source cleared).
func TestSchedEnterLeavesCycle(t *testing.T) {
	db := newMaintTestDB(t, []string{maintSeedActive, maintSeedActive2, maintSeedPaused})
	srv := NewServer(db, NewProbeWorker(db))
	now := time.Date(2026, 12, 14, 5, 0, 0, 0, time.Local) // a Monday
	w := insertTestWindow(t, db, store.MaintWindow{Label: "nightly", Repeat: "daily", StartMin: 5 * 60, DurMin: 45, Enabled: true})
	ctx := context.Background()

	// Window start: enter.
	srv.schedReconcile(ctx, now)
	if db.GetSetting("maintenance_mode") != "1" {
		t.Fatal("mode not ON at window start")
	}
	if got, want := db.GetSetting(maintSourceSetting), "sched:"+w.ID; got != want {
		t.Fatalf("source = %q, want %q", got, want)
	}
	assertStates(t, db, map[string]string{"a1": "paused", "a2": "paused", "u1": "paused"})

	// Mid-window: idempotent, nothing changes.
	srv.schedReconcile(ctx, now.Add(20*time.Minute))
	if db.GetSetting("maintenance_mode") != "1" {
		t.Fatal("mode flipped mid-window")
	}

	// Window end (05:46 > 05:45): leave.
	srv.schedReconcile(ctx, now.Add(46*time.Minute))
	if db.GetSetting("maintenance_mode") != "0" {
		t.Fatal("mode not OFF at window end")
	}
	if db.GetSetting(maintSourceSetting) != "" {
		t.Fatalf("source not cleared: %q", db.GetSetting(maintSourceSetting))
	}
	// The user-paused sensor was never in the snapshot — it stays paused.
	assertStates(t, db, map[string]string{"a1": "active", "a2": "active", "u1": "paused"})
}

// TestSchedManualResumeMidWindowIsNoOp pins the operator's exact scenario:
// window starts (scheduler enters), the operator manually resumes mid-window,
// the window end must be a no-op — the scheduler never fights a manual toggle.
func TestSchedManualResumeMidWindowIsNoOp(t *testing.T) {
	db := newMaintTestDB(t, []string{maintSeedActive, maintSeedPaused})
	srv := NewServer(db, NewProbeWorker(db))
	now := time.Date(2026, 12, 14, 5, 0, 0, 0, time.Local)
	insertTestWindow(t, db, store.MaintWindow{Repeat: "daily", StartMin: 5 * 60, DurMin: 45, Enabled: true})
	ctx := context.Background()

	srv.schedReconcile(ctx, now)                     // 05:00 enter
	putMaint(t, srv, false)                          // 05:30 the operator resumes manually
	srv.schedReconcile(ctx, now.Add(46*time.Minute)) // 05:46 window end

	if db.GetSetting("maintenance_mode") != "0" {
		t.Fatal("mode not OFF — scheduler re-asserted over the manual leave")
	}
	if db.GetSetting(maintSourceSetting) != "" {
		t.Fatalf("source not cleared by the manual leave: %q", db.GetSetting(maintSourceSetting))
	}
	assertStates(t, db, map[string]string{"a1": "active", "u1": "paused"})
}

// TestSchedManualLeaveMidWindowNotReEntered pins M1: a manual leave
// mid-window must not be re-entered by the next tick ("manual always
// wins" — the scheduler realizes it's already unpaused), and the next
// day's occurrence enters normally.
func TestSchedManualLeaveMidWindowNotReEntered(t *testing.T) {
	db := newMaintTestDB(t, []string{maintSeedActive, maintSeedPaused})
	srv := NewServer(db, NewProbeWorker(db))
	now := time.Date(2026, 12, 14, 5, 0, 0, 0, time.Local)
	insertTestWindow(t, db, store.MaintWindow{Repeat: "daily", StartMin: 5 * 60, DurMin: 45, Enabled: true})
	ctx := context.Background()

	srv.schedReconcile(ctx, now) // 05:00 enter
	// Pin the wall clock so the dismissal marker is stamped at the faked
	// 05:30, not the test runner's real time — otherwise the marker is
	// "newer" than the faked next-day occurrence and over-suppresses
	// whenever the suite happens to run after the window's start time.
	srv.clock = func() time.Time { return now.Add(30 * time.Minute) }
	putMaint(t, srv, false)                          // 05:30 the operator resumes manually
	srv.schedReconcile(ctx, now.Add(31*time.Minute)) // 05:31 — must NOT re-enter
	srv.schedReconcile(ctx, now.Add(44*time.Minute)) // 05:44 still in window — must NOT re-enter

	if db.GetSetting("maintenance_mode") != "0" {
		t.Fatal("scheduler re-entered mid-window after a manual leave")
	}
	assertStates(t, db, map[string]string{"a1": "active", "u1": "paused"})

	srv.schedReconcile(ctx, now.Add(24*time.Hour+5*time.Minute)) // next day 05:05 — new occurrence
	if db.GetSetting("maintenance_mode") != "1" {
		t.Fatal("next-day occurrence did not enter — dismissal marker over-suppresses")
	}
}

// TestSchedLeaveInTxRechecksSource pins M2: schedLeave must re-verify the
// source stamp INSIDE its write-locked tx. schedReconcile's pre-read is
// lock-free; a manual leave+re-enter interleaved before the tx (stubbed
// here via schedPreLeaveSeam) would otherwise be resumed by
// LeaveMaintenanceInTx — which re-checks only the mode — killing the
// operator's fresh manual maintenance.
func TestSchedLeaveInTxRechecksSource(t *testing.T) {
	db := newMaintTestDB(t, []string{maintSeedActive, maintSeedPaused})
	srv := NewServer(db, NewProbeWorker(db))
	now := time.Date(2026, 12, 14, 5, 0, 0, 0, time.Local)
	insertTestWindow(t, db, store.MaintWindow{Repeat: "daily", StartMin: 5 * 60, DurMin: 45, Enabled: true})
	ctx := context.Background()

	srv.schedReconcile(ctx, now) // 05:00 enter — scheduler owns the mode
	// Interleave the TOCTOU window: at window end, before schedLeave's tx
	// takes the write lock, the operator manually leaves AND re-enters.
	schedPreLeaveSeam = func() {
		putMaint(t, srv, false)
		putMaint(t, srv, true)
	}
	defer func() { schedPreLeaveSeam = nil }()
	srv.schedReconcile(ctx, now.Add(46*time.Minute)) // 05:46 window end

	if db.GetSetting("maintenance_mode") != "1" {
		t.Fatal("scheduler left a manual mode ON — schedLeave's in-tx source recheck failed")
	}
	if got := db.GetSetting(maintSourceSetting); got != "manual" {
		t.Fatalf("source = %q, want manual (the operator's re-entry must survive)", got)
	}
	assertStates(t, db, map[string]string{"a1": "paused", "u1": "paused"})
}

// TestSchedManualEnterWins pins the mirror: a MANUAL mode ON before the
// window is never touched — no re-stamp at window start, no auto-leave at
// window end.
func TestSchedManualEnterWins(t *testing.T) {
	db := newMaintTestDB(t, []string{maintSeedActive, maintSeedPaused})
	srv := NewServer(db, NewProbeWorker(db))
	now := time.Date(2026, 12, 14, 5, 0, 0, 0, time.Local)
	insertTestWindow(t, db, store.MaintWindow{Repeat: "daily", StartMin: 5 * 60, DurMin: 45, Enabled: true})
	ctx := context.Background()

	putMaint(t, srv, true)                           // manual enter before the window
	srv.schedReconcile(ctx, now)                     // window start — hands off
	srv.schedReconcile(ctx, now.Add(46*time.Minute)) // window end — hands off

	if db.GetSetting("maintenance_mode") != "1" {
		t.Fatal("scheduler left a manual mode ON")
	}
	if got := db.GetSetting(maintSourceSetting); got != "manual" {
		t.Fatalf("source = %q, want manual (scheduler must not restamp)", got)
	}
	assertStates(t, db, map[string]string{"a1": "paused", "u1": "paused"})
}

// TestSchedOverlapExitsAfterLast pins overlap semantics: two windows active
// at once enter ONCE and leave only when the LAST one ends.
func TestSchedOverlapExitsAfterLast(t *testing.T) {
	db := newMaintTestDB(t, []string{maintSeedActive})
	srv := NewServer(db, NewProbeWorker(db))
	now := time.Date(2026, 12, 14, 5, 0, 0, 0, time.Local)
	insertTestWindow(t, db, store.MaintWindow{Label: "short", Repeat: "daily", StartMin: 5 * 60, DurMin: 60, Enabled: true}) // 05:00-06:00
	insertTestWindow(t, db, store.MaintWindow{Label: "long", Repeat: "daily", StartMin: 5 * 60, DurMin: 120, Enabled: true}) // 05:00-07:00
	ctx := context.Background()

	srv.schedReconcile(ctx, now)
	if db.GetSetting("maintenance_mode") != "1" || !strings.HasPrefix(db.GetSetting(maintSourceSetting), "sched:") {
		t.Fatal("first window did not enter with a sched source")
	}
	// First window ended, second still active: must NOT leave.
	srv.schedReconcile(ctx, now.Add(61*time.Minute))
	if db.GetSetting("maintenance_mode") != "1" {
		t.Fatal("left while the overlapping window was still active")
	}
	// Last window ended: leave.
	srv.schedReconcile(ctx, now.Add(121*time.Minute))
	if db.GetSetting("maintenance_mode") != "0" {
		t.Fatal("did not leave after the last window ended")
	}
}

// TestSchedSourceStampsManualPath pins the ownership invariant the
// manual-wins rule rests on: the manual settings path stamps "manual" on
// enter and clears it on leave (same tx as the transition).
func TestSchedSourceStampsManualPath(t *testing.T) {
	db := newMaintTestDB(t, []string{maintSeedActive})
	srv := NewServer(db, NewProbeWorker(db))

	putMaint(t, srv, true)
	if got := db.GetSetting(maintSourceSetting); got != "manual" {
		t.Fatalf("source after manual enter = %q, want manual", got)
	}
	putMaint(t, srv, false)
	if got := db.GetSetting(maintSourceSetting); got != "" {
		t.Fatalf("source after manual leave = %q, want empty", got)
	}
}

// TestSchedDisabledWindowIgnored pins that a disabled window never fires.
func TestSchedDisabledWindowIgnored(t *testing.T) {
	db := newMaintTestDB(t, []string{maintSeedActive})
	srv := NewServer(db, NewProbeWorker(db))
	now := time.Date(2026, 12, 14, 5, 0, 0, 0, time.Local)
	insertTestWindow(t, db, store.MaintWindow{Repeat: "daily", StartMin: 5 * 60, DurMin: 45, Enabled: false})

	srv.schedReconcile(context.Background(), now)
	// A fresh DB has maintenance_mode UNSET ("") — assert the window did
	// not fire (mode must not be "1"), not that it equals "0".
	if db.GetSetting("maintenance_mode") == "1" {
		t.Fatal("disabled window fired")
	}
}

// ---------- API ----------

func maintWinReq(t *testing.T, srv *Server, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	var req *http.Request
	if body == "" {
		req, _ = http.NewRequest(method, path, nil)
	} else {
		req, _ = http.NewRequest(method, path, bytes.NewBufferString(body))
	}
	rr := httptest.NewRecorder()
	srv.Mux().ServeHTTP(rr, req)
	return rr
}

func TestMaintWindowAPICRUD(t *testing.T) {
	db := newMaintTestDB(t, nil)
	srv := NewServer(db, NewProbeWorker(db))

	// Create.
	rr := maintWinReq(t, srv, http.MethodPost, "/api/maintenance-windows",
		`{"label":"nightly","repeat":"daily","start_min":300,"dur_min":45}`)
	if rr.Code != http.StatusCreated {
		t.Fatalf("POST = %d, want 201: %s", rr.Code, rr.Body.String())
	}
	var list struct {
		Windows []store.MaintWindow `json:"windows"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &list); err != nil {
		t.Fatalf("decode list: %v", err)
	}
	if len(list.Windows) != 1 {
		t.Fatalf("list after create = %d windows", len(list.Windows))
	}
	w := list.Windows[0]
	if w.Label != "nightly" || w.Repeat != "daily" || w.StartMin != 300 || w.DurMin != 45 || !w.Enabled {
		t.Fatalf("created window round-trip wrong: %+v", w)
	}

	// Toggle off.
	rr = maintWinReq(t, srv, http.MethodPatch, "/api/maintenance-windows/"+w.ID, `{"enabled":false}`)
	if rr.Code != http.StatusOK {
		t.Fatalf("PATCH = %d: %s", rr.Code, rr.Body.String())
	}
	json.Unmarshal(rr.Body.Bytes(), &list)
	if len(list.Windows) != 1 || list.Windows[0].Enabled {
		t.Fatalf("window not disabled after PATCH: %+v", list.Windows)
	}

	// Delete.
	rr = maintWinReq(t, srv, http.MethodDelete, "/api/maintenance-windows/"+w.ID, "")
	if rr.Code != http.StatusOK {
		t.Fatalf("DELETE = %d: %s", rr.Code, rr.Body.String())
	}
	json.Unmarshal(rr.Body.Bytes(), &list)
	if len(list.Windows) != 0 {
		t.Fatalf("list after delete = %d windows", len(list.Windows))
	}

	// Unknown id -> 404 on both mutations.
	if rr := maintWinReq(t, srv, http.MethodPatch, "/api/maintenance-windows/nope", `{"enabled":true}`); rr.Code != http.StatusNotFound {
		t.Fatalf("PATCH unknown = %d, want 404", rr.Code)
	}
	if rr := maintWinReq(t, srv, http.MethodDelete, "/api/maintenance-windows/nope", ""); rr.Code != http.StatusNotFound {
		t.Fatalf("DELETE unknown = %d, want 404", rr.Code)
	}
}

func TestMaintWindowValidation(t *testing.T) {
	db := newMaintTestDB(t, nil)
	srv := NewServer(db, NewProbeWorker(db))

	bad := []string{
		`{"repeat":"monthly","start_min":0,"dur_min":5}`,
		`{"repeat":"weekly","start_min":0,"dur_min":5}`,                                          // weekly needs days
		`{"repeat":"weekly","days":[7],"start_min":0,"dur_min":5}`,                               // day out of range
		`{"repeat":"daily","start_min":1440,"dur_min":5}`,                                        // start out of range
		`{"repeat":"daily","start_min":-1,"dur_min":5}`,                                          // start negative
		`{"repeat":"daily","start_min":0,"dur_min":0}`,                                           // dur zero
		`{"repeat":"daily","start_min":0,"dur_min":1441}`,                                        // dur over
		`{"repeat":"daily","dur_min":5}`,                                                         // missing start
		`{"repeat":"daily","start_min":0}`,                                                       // missing dur
		`{"label":"` + strings.Repeat("x", 65) + `","repeat":"daily","start_min":0,"dur_min":5}`, // label too long
		`{"repeat":"daily","start_min":0,"dur_min":5,"bogus":1}`,                                 // unknown field
	}
	for _, body := range bad {
		rr := maintWinReq(t, srv, http.MethodPost, "/api/maintenance-windows", body)
		if rr.Code != http.StatusBadRequest {
			t.Errorf("POST %s = %d, want 400: %s", body, rr.Code, rr.Body.String())
		}
	}
	// Nothing partial committed.
	rr := maintWinReq(t, srv, http.MethodGet, "/api/maintenance-windows", "")
	var list struct {
		Windows []store.MaintWindow `json:"windows"`
	}
	json.Unmarshal(rr.Body.Bytes(), &list)
	if len(list.Windows) != 0 {
		t.Fatalf("rejected creates leaked rows: %d", len(list.Windows))
	}

	// Midnight start + full-day duration are VALID (0 and 1440 are in range).
	rr = maintWinReq(t, srv, http.MethodPost, "/api/maintenance-windows",
		`{"repeat":"daily","start_min":0,"dur_min":1440}`)
	if rr.Code != http.StatusCreated {
		t.Fatalf("midnight fullday = %d, want 201: %s", rr.Code, rr.Body.String())
	}
}

// ---- consolidated from m10_window_dst_test.go ----

// m10: DST correctness — a window whose wall-clock minutes are skipped on
// a spring-forward night still fires (time.Date normalizes forward), and
// a window straddling the fall-back night fires exactly ONCE (elapsed
// arithmetic; the old wall-clock mod re-fired it).
// History: docs/DECISIONS.md -> m-batch-20261214-m10-dst-elapsed.
func TestM10WindowDst(t *testing.T) {
	chi, err := time.LoadLocation("America/Chicago")
	if err != nil {
		t.Skipf("no tzdata: %v", err)
	}

	// Spring-forward 2026-03-08 (US): 02:00 -> 03:00, so local 02:30 does
	// not exist. Go's time.Date normalizes it (empirically to 01:30 CST —
	// whatever the direction, the window must FIRE somewhere that day,
	// not be skipped as the old wall-clock arithmetic did).
	daily230 := store.MaintWindow{Repeat: "daily", StartMin: 150, DurMin: 15}
	start := time.Date(2026, 3, 8, 2, 30, 0, 0, chi) // same call windowActiveAt makes
	if !windowActiveAt(daily230, start.Add(5*time.Minute)) {
		t.Fatalf("spring-forward window skipped: normalized start %v not covered", start)
	}
	if windowActiveAt(daily230, start.Add(20*time.Minute)) {
		t.Fatal("spring-forward window covers beyond its duration")
	}

	// Fall-back 2026-11-01 (US): 02:00 CDT -> 01:00 CST, so local 01:30
	// occurs twice. Window 01:30 + 60min elapsed covers the FIRST
	// occurrence only; the second 01:30 (CST) is outside. The old
	// wall-clock mod re-fired there.
	daily130 := store.MaintWindow{Repeat: "daily", StartMin: 90, DurMin: 60}
	first := time.Date(2026, 11, 1, 1, 30, 0, 0, chi)
	if !windowActiveAt(daily130, first.Add(30*time.Minute)) {
		t.Fatal("first fall-back occurrence not covered")
	}
	if windowActiveAt(daily130, first.Add(time.Hour)) {
		t.Fatal("fall-back window fired twice (second 01:30 covered)")
	}
}
