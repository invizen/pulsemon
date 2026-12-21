package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// maxMaintWindows caps the stored window table: the scheduler scans the
// FULL table every tick (maintSchedTick), so an unbounded table is
// unbounded per-tick work. The count check and the insert run inside
// one ImmediateTx, so concurrent POSTs cannot both observe room and
// land one over the cap.
// History: docs/DECISIONS.md -> m-batch-20261214-m9-maintwin-input-bounds
// History: docs/DECISIONS.md → maintwin-cap-atomic
const maxMaintWindows = 100

// ErrTooManyMaintWindows is returned by InsertMaintWindow at the cap;
// the handler maps it to 409.
var ErrTooManyMaintWindows = errors.New("too many maintenance windows (max 100)")

// MaintWindow is one recurring scheduled-maintenance window. Repeat is
// "daily" or "weekly"; Days is the weekly day-of-week set (0=Sunday ..
// 6=Saturday; unused for daily). StartMin/DurMin are minutes from
// server-local midnight; a window may span midnight (StartMin+DurMin
// above 1440), and DurMin 1440 is a full-day window that is active at
// every instant.
type MaintWindow struct {
	ID        string `json:"id"`
	Label     string `json:"label"`
	Repeat    string `json:"repeat"`
	Days      []int  `json:"days"`
	StartMin  int    `json:"start_min"`
	DurMin    int    `json:"dur_min"`
	Enabled   bool   `json:"enabled"`
	Purpose   string `json:"purpose"`
	CreatedAt string `json:"created_at"`
}

// Window purposes: "maintenance" drives the maintenance-mode transitions
// (probes pause); "silent" is scheduled silent time (probes keep running,
// alerts mute). The discriminator rides the same table + CRUD surface —
// one schedule shape, two effects.
const (
	PurposeMaintenance = "maintenance"
	PurposeSilent      = "silent"
)

// ValidPurpose reports whether p is a known window purpose ("" is accepted
// as the default at insert time by callers, never stored).
func ValidPurpose(p string) bool {
	return p == PurposeMaintenance || p == PurposeSilent
}

// ListMaintWindows returns every window, oldest first (created_at, id as
// the tie-break). The reconciler filters Enabled itself; the dashboard
// renders disabled rows greyed so an operator can re-enable without
// re-creating.
func (db *Store) ListMaintWindows(ctx context.Context) ([]MaintWindow, error) {
	rows, err := db.QueryContext(ctx, `SELECT id, label, repeat_kind, days, start_min, dur_min, enabled, purpose, created_at
		FROM maintenance_windows ORDER BY created_at, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	// Initialized non-nil: an empty table must marshal as [] not null
	// (the UI re-renders from this shape unconditionally).
	// History: docs/DECISIONS.md -> m-batch-20261214-m9-maintwin-input-bounds.
	out := []MaintWindow{}
	for rows.Next() {
		var (
			w       MaintWindow
			days    string
			enabled int
		)
		if err := rows.Scan(&w.ID, &w.Label, &w.Repeat, &days, &w.StartMin, &w.DurMin, &enabled, &w.Purpose, &w.CreatedAt); err != nil {
			return nil, err
		}
		w.Days = parseMaintDays(days)
		w.Enabled = enabled == 1
		out = append(out, w)
	}
	return out, rows.Err()
}

// InsertMaintWindow adds one validated window; id and timestamp are
// generated here so a caller can never collide or backdate one.
func (db *Store) InsertMaintWindow(ctx context.Context, w MaintWindow) (MaintWindow, error) {
	// s-maintwin-id-purpose: the ID is ALWAYS generated here — the doc
	// contract above promises a caller can never collide or backdate one,
	// so a caller-supplied ID is not honored (the old `if w.ID == ""`
	// guard let one through).
	w.ID = NewID()
	if w.Purpose == "" {
		w.Purpose = PurposeMaintenance
	}
	// s-maintwin-id-purpose: the store boundary validates the purpose too
	// (the API handler 400s first; this keeps the "validated window" doc
	// contract true for every caller, present and future).
	if !ValidPurpose(w.Purpose) {
		return MaintWindow{}, fmt.Errorf("store: unknown maintenance window purpose %q", w.Purpose)
	}
	// Keep writes strict while ListMaintWindows and parseMaintDays remain
	// lenient for legacy rows.
	// History: docs/DECISIONS.md -> m13-maintwin-schedule-validation.
	switch w.Repeat {
	case "daily", "weekly":
	default:
		return MaintWindow{}, fmt.Errorf("store: invalid maintenance window repeat %q", w.Repeat)
	}
	if w.StartMin < 0 || w.StartMin > 1439 {
		return MaintWindow{}, fmt.Errorf("store: start_min must be 0-1439")
	}
	if w.DurMin < 1 || w.DurMin > 1440 {
		return MaintWindow{}, fmt.Errorf("store: dur_min must be 1-1440")
	}
	for _, d := range w.Days {
		if d < 0 || d > 6 {
			return MaintWindow{}, fmt.Errorf("store: days must be 0 (Sun) through 6 (Sat)")
		}
	}
	w.CreatedAt = Now()
	enabled := 0
	if w.Enabled {
		enabled = 1
	}
	// Cap check + insert in one ImmediateTx: BEGIN IMMEDIATE takes the
	// write lock before either statement, so two concurrent inserts
	// cannot both read n=99 and both commit past the cap.
	// History: docs/DECISIONS.md → maintwin-cap-atomic
	err := db.ImmediateTx(ctx, func(c *sql.Conn) error {
		var n int
		if err := c.QueryRowContext(ctx, `SELECT COUNT(*) FROM maintenance_windows`).Scan(&n); err != nil {
			return err
		}
		if n >= maxMaintWindows {
			return ErrTooManyMaintWindows
		}
		_, err := c.ExecContext(ctx, `INSERT INTO maintenance_windows (id, label, repeat_kind, days, start_min, dur_min, enabled, purpose, created_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			w.ID, w.Label, w.Repeat, formatMaintDays(w.Days), w.StartMin, w.DurMin, enabled, w.Purpose, w.CreatedAt)
		return err
	})
	if err != nil {
		return MaintWindow{}, err
	}
	return w, nil
}

// SetMaintWindowEnabled flips one window. false + nil error means no such
// row — the handler maps that to 404 (the existence check is the UPDATE's
// RowsAffected; a separate SELECT would race the write).
func (db *Store) SetMaintWindowEnabled(ctx context.Context, id string, enabled bool) (bool, error) {
	v := 0
	if enabled {
		v = 1
	}
	res, err := db.ExecContext(ctx, `UPDATE maintenance_windows SET enabled = ? WHERE id = ?`, v, id)
	if err != nil {
		return false, err
	}
	return maintWindowAffected(res)
}

// DeleteMaintWindow removes one window. false + nil error = no such row.
func (db *Store) DeleteMaintWindow(ctx context.Context, id string) (bool, error) {
	res, err := db.ExecContext(ctx, `DELETE FROM maintenance_windows WHERE id = ?`, id)
	if err != nil {
		return false, err
	}
	return maintWindowAffected(res)
}

func maintWindowAffected(res sql.Result) (bool, error) {
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

// formatMaintDays serializes the day set as sorted comma-separated ints.
func formatMaintDays(days []int) string {
	sorted := append([]int(nil), days...)
	sort.Ints(sorted)
	parts := make([]string, 0, len(sorted))
	for _, d := range sorted {
		parts = append(parts, strconv.Itoa(d))
	}
	return strings.Join(parts, ",")
}

// parseMaintDays decodes the column. Malformed or out-of-range entries are
// DROPPED, not fatal: one corrupt row must not wedge the whole list (the
// affected window simply never matches its day).
func parseMaintDays(s string) []int {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	out := make([]int, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if n, err := strconv.Atoi(p); err == nil && n >= 0 && n <= 6 {
			out = append(out, n)
		}
	}
	sort.Ints(out)
	return out
}
