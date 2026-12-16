package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"pulsemon/internal/store"
)

// Maintenance-window CRUD — the schedule surface of the scheduled-
// maintenance feature (maint_sched.go). All routes are requireAdmin: the
// schedule is operator config, the same surface class as PUT
// /api/settings. Every mutation answers with the FULL window list so the
// dashboard has exactly one render path.

// maintWindowReq is the POST body. StartMin/DurMin are pointers: 0 is a
// VALID start (midnight), so presence — not value — distinguishes "sent"
// from "missing".
type maintWindowReq struct {
	Label    string `json:"label"`
	Repeat   string `json:"repeat"`
	Days     []int  `json:"days"`
	StartMin *int   `json:"start_min"`
	DurMin   *int   `json:"dur_min"`
	// Purpose selects the window's effect: "maintenance" (default when
	// omitted — the historical shape) or "silent" (scheduled silent time:
	// probes keep running, alerts mute). One CRUD surface, two effects.
	Purpose string `json:"purpose"`
}

func (s *Server) handleMaintWindows(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		s.respondMaintWindows(w, r)
	case http.MethodPost:
		var req maintWindowReq
		dec := json.NewDecoder(r.Body)
		dec.DisallowUnknownFields()
		// decodeJSONBody + requestBodyErr like every other JSON
		// handler: trailing garbage is rejected, >1 MiB surfaces as
		// 413, and the raw err.Error() no longer leaks on POST.
		// History: docs/DECISIONS.md -> m-batch-20261214-minor-m8-maint-decode.
		if err := decodeJSONBody(dec, &req); err != nil {
			code, msg := requestBodyErr(err)
			respondWithError(w, code, msg)
			return
		}
		if msg := validateMaintWindow(&req); msg != "" {
			respondWithError(w, http.StatusBadRequest, msg)
			return
		}
		label := strings.TrimSpace(req.Label)
		purpose := req.Purpose
		if purpose == "" {
			purpose = store.PurposeMaintenance
		}
		days := req.Days
		if req.Repeat != "weekly" {
			days = nil // daily ignores the day set entirely
		} else {
			// Normalize: dedupe + sort so the stored column is canonical.
			seen := map[int]bool{}
			norm := make([]int, 0, len(days))
			for _, d := range days {
				if !seen[d] {
					seen[d] = true
					norm = append(norm, d)
				}
			}
			sort.Ints(norm)
			days = norm
		}
		if _, err := s.db.InsertMaintWindow(r.Context(), store.MaintWindow{
			Label:    label,
			Repeat:   req.Repeat,
			Days:     days,
			StartMin: *req.StartMin,
			DurMin:   *req.DurMin,
			Enabled:  true,
			Purpose:  purpose,
		}); err != nil {
			if errors.Is(err, store.ErrTooManyMaintWindows) {
				respondWithError(w, http.StatusConflict, err.Error())
				return
			}
			respondInternal(w, "insert maintenance window", err)
			return
		}
		s.respondMaintWindowsStatus(w, r, http.StatusCreated)
	default:
		respondWithError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (s *Server) handleMaintWindowByID(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	switch r.Method {
	case http.MethodPatch:
		var req struct {
			Enabled *bool `json:"enabled"`
		}
		dec := json.NewDecoder(r.Body)
		dec.DisallowUnknownFields()
		// decodeJSONBody + requestBodyErr like every other JSON
		// handler (m8-maint-decode).
		if err := decodeJSONBody(dec, &req); err != nil {
			code, msg := requestBodyErr(err)
			respondWithError(w, code, msg)
			return
		}
		if req.Enabled == nil {
			respondWithError(w, http.StatusBadRequest, `body must be {"enabled": true|false}`)
			return
		}
		ok, err := s.db.SetMaintWindowEnabled(r.Context(), id, *req.Enabled)
		if err != nil {
			respondInternal(w, "update maintenance window", err)
			return
		}
		if !ok {
			respondWithError(w, http.StatusNotFound, "no such window")
			return
		}
		s.respondMaintWindows(w, r)
	case http.MethodDelete:
		ok, err := s.db.DeleteMaintWindow(r.Context(), id)
		if err != nil {
			respondInternal(w, "delete maintenance window", err)
			return
		}
		if !ok {
			respondWithError(w, http.StatusNotFound, "no such window")
			return
		}
		s.respondMaintWindows(w, r)
	default:
		respondWithError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

// respondMaintWindows answers every window route with the full list — the
// UI re-renders from one shape no matter which control fired.
func (s *Server) respondMaintWindows(w http.ResponseWriter, r *http.Request) {
	s.respondMaintWindowsStatus(w, r, http.StatusOK)
}

func (s *Server) respondMaintWindowsStatus(w http.ResponseWriter, r *http.Request, code int) {
	wins, err := s.db.ListMaintWindows(r.Context())
	if err != nil {
		respondInternal(w, "list maintenance windows", err)
		return
	}
	respondWithJSON(w, code, map[string]any{
		"windows": wins,
		// MAJOR-2: windows are minutes from server-LOCAL midnight; the
		// image embeds tzdata and honors TZ. Tell the UI which zone the
		// times are in so the wall-clock inputs are honest.
		"server_tz": time.Now().Format("MST (UTC-07:00)"),
	})
}

// validateMaintWindow checks one create spec; the return is the 400 body
// ("" = valid). Bounds mirror the storage contract: start 0-1439 (a
// minute of the local day), duration 1-1440 minutes (1440 = the whole
// day, which is active always), weekly day set 0-6.
func validateMaintWindow(req *maintWindowReq) string {
	label := strings.TrimSpace(req.Label)
	// Rune count (not UTF-8 bytes — a 64-rune multibyte label is legal)
	// and no ASCII control characters: a control char smuggled into a
	// label renders raw in every list view and terminal. The days cap
	// runs BEFORE dedupe (a pathological duplicate list must not reach
	// the normalizer at all).
	// History: docs/DECISIONS.md -> m-batch-20261214-m9-maintwin-input-bounds.
	if utf8.RuneCountInString(label) > 64 {
		return "label must be 64 characters or fewer"
	}
	for _, r := range label {
		if r < 0x20 || r == 0x7f {
			return "label must not contain control characters"
		}
	}
	switch req.Repeat {
	case "daily", "weekly":
	default:
		return `repeat must be "daily" or "weekly"`
	}
	if !store.ValidPurpose(req.Purpose) && req.Purpose != "" {
		return `purpose must be "maintenance" or "silent"`
	}
	if req.Repeat == "weekly" {
		if len(req.Days) == 0 {
			return "weekly windows need at least one day"
		}
		if len(req.Days) > 64 {
			return "too many days in the weekly set"
		}
		for _, d := range req.Days {
			if d < 0 || d > 6 {
				return "days must be 0 (Sun) through 6 (Sat)"
			}
		}
	}
	if req.StartMin == nil || *req.StartMin < 0 || *req.StartMin > 1439 {
		return "start_min must be 0-1439"
	}
	if req.DurMin == nil || *req.DurMin < 1 || *req.DurMin > 1440 {
		return "dur_min must be 1-1440"
	}
	return ""
}
