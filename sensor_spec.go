package main

import (
	"errors"
	"fmt"
)

// sensorSpec is the validated, default-applied form of a sensor's tunable
// fields. Every sensor write path (POST, PATCH, clone) funnels through
// applyDefaults + validate (or clamp), so the ranges, defaults, and
// cross-field rules live in ONE place — the ranges, defaults, and
// type==""→icmp normalization are not duplicated across write paths.
type sensorSpec struct {
	Name      string
	Target    string
	Type      string // "icmp" | "http" | "tcp" (normalized)
	Tags      []string
	IntervalS int
	TimeoutMS int
	LossWarn  int
	DownAfter int
	SpikeMult int
}

// sensorBounds is the single source of truth for each numeric sensor field's
// [min, max] range. validate, clamp, and validateSensorRange all derive from
// it, so a bound change is one edit. The error text tracks the bound — a
// hardcoded "interval_s must be 5-3600" would drift from minIntervalS.
var sensorBounds = map[string][2]int{
	"interval_s": {minIntervalS, 3600},
	"timeout_ms": {100, 30000},
	"loss_warn":  {1, 100},
	"down_after": {1, 100},
	"spike_mult": {2, 10},
}

// sensorBound returns a field's [min, max], or ok=false for an unknown field.
func sensorBound(field string) ([2]int, bool) {
	b, ok := sensorBounds[field]
	return b, ok
}

// applyDefaults fills zero-valued fields with their defaults. Called on
// the POST path (new sensors). PATCH and clone apply per-field.
func (s *sensorSpec) applyDefaults() {
	if s.Type == "" {
		s.Type = "icmp"
	}
	// n7: default ONLY the zero value — an explicit negative is a client
	// error that validate() rejects with the proper range 400 (matching
	// PATCH), not something to silently coerce to a default.
	if s.IntervalS == 0 {
		s.IntervalS = 60
	}
	if s.TimeoutMS == 0 {
		s.TimeoutMS = 1000
	}
	if s.LossWarn == 0 {
		s.LossWarn = 25
	}
	if s.DownAfter == 0 {
		s.DownAfter = 2
	}
	if s.SpikeMult == 0 {
		s.SpikeMult = 5
	}
}

// validate checks all ranges, cross-field rules, and format constraints.
// Returns a user-facing error message for the first violation, or nil.
func (s *sensorSpec) validate() error {
	if s.Name == "" || s.Target == "" {
		return errors.New("name and target are required")
	}
	if !validSensorName(s.Name) {
		return errors.New("name must be 1-60 characters and may not contain quotes, angle brackets, backslash, or control characters")
	}
	// Range checks BEFORE the cross-field rules: a cross-field message
	// about an out-of-range field is misleading (interval_s=4 with
	// timeout_ms=4500 should report "interval_s must be 5-3600", not
	// "timeout_ms must not exceed interval_s*1000"), and an out-of-range
	// interval_s can overflow the IntervalS*1000 product in
	// validateCrossField.
	for _, f := range []struct {
		field string
		value int
	}{
		{"interval_s", s.IntervalS},
		{"timeout_ms", s.TimeoutMS},
		{"loss_warn", s.LossWarn},
		{"down_after", s.DownAfter},
		{"spike_mult", s.SpikeMult},
	} {
		if b, ok := sensorBound(f.field); ok && (f.value < b[0] || f.value > b[1]) {
			return fmt.Errorf("%s must be %d-%d", f.field, b[0], b[1])
		}
	}
	if err := s.validateCrossField(); err != nil {
		return err
	}
	return nil
}

// crossFieldError ties a client-facing validation message to the PATCH
// sentinel that stands for the same rule. The PATCH
// path maps validateCrossField failures onto the errPatch* sentinels for
// its outer errors.Is switch: re-deriving that mapping from substrings
// of the message ("URL" / "timeout" / "down_after") would silently
// mis-route the 400 on a wording tweak — or on a target validation
// message that happens to contain one of those words. The rule's code
// travels INSIDE the error; every caller matches it with errors.Is, and
// Error() keeps the exact detailed text POST /api/sensors renders.
type crossFieldError struct {
	msg  string
	code error
}

func (e *crossFieldError) Error() string { return e.msg }
func (e *crossFieldError) Unwrap() error { return e.code }

// validateCrossField checks the cross-field rules: target format for the
// probe type, and timeout vs interval. Called by validate() and by the
// PATCH in-tx path (which overlays request fields on current DB values
// before calling it). Every rejection carries its sentinel (crossFieldError).
func (s *sensorSpec) validateCrossField() error {
	switch s.Type {
	case "http":
		if !validURL(s.Target) {
			return &crossFieldError{"target must be an http:// or https:// URL (e.g. https://example.com/health)", errPatchTargetNotURL}
		}
	case "tcp":
		if !validTCPTarget(s.Target) {
			// TCP and ICMP target failures share the TargetInvalid sentinel
			// — the same fall-through as ICMP.
			return &crossFieldError{"target must be host:port with an explicit port 1-65535 (e.g. 10.0.0.5:5432)", errPatchTargetInvalid}
		}
	case "icmp":
		if !validTarget(s.Target) {
			return &crossFieldError{"target must be an IPv4 address or hostname", errPatchTargetInvalid}
		}
	default:
		// An unknown probe type must NOT silently be treated as icmp —
		// the probe dispatch would then fall through to the ICMP path and
		// probe an unvalidated target as if it were pinged. Reject at write
		// time with a distinct message; the sentinel maps to the generic
		// 400 (target-invalid family) so no new sentinel is needed here.
		return &crossFieldError{fmt.Sprintf("unknown sensor type %q — expected icmp, http or tcp", s.Type), errPatchTargetInvalid}
	}
	if s.TimeoutMS > s.IntervalS*1000 {
		return &crossFieldError{"timeout_ms must not exceed interval_s*1000", errPatchTimeoutExceedsInterval}
	}
	// down_after × interval_s beyond the 24h probe-retention window can never
	// accumulate down_after consecutive losses (purgeOld keeps only 24h of
	// probes, so the max observable run is 24h/interval_s). A 100%-dead sensor
	// would then sit in warning forever and never reach error — and warnings
	// are never alerted. Reject the combination at write time.
	if int64(s.DownAfter)*int64(s.IntervalS) > retentionSeconds {
		return &crossFieldError{"down_after × interval_s must not exceed 24h (probe retention)", errPatchDownAfterExceedsRetention}
	}
	return nil
}

// clamp brings every field into its valid range. Called on the clone path:
// a legacy source row may carry out-of-range values that the API floors
// were added after. Unlike validate, clamp never errors — it adjusts.
func (s *sensorSpec) clamp() {
	if s.Type == "" {
		s.Type = "icmp"
	}
	s.IntervalS = clampToBound(s.IntervalS, "interval_s")
	s.TimeoutMS = clampToBound(s.TimeoutMS, "timeout_ms")
	s.LossWarn = clampToBound(s.LossWarn, "loss_warn")
	s.DownAfter = clampToBound(s.DownAfter, "down_after")
	s.SpikeMult = clampToBound(s.SpikeMult, "spike_mult")
	// Cross-field: a probe timeout longer than the interval means two
	// probes can never complete back-to-back. Clamp the timeout down.
	if s.TimeoutMS > s.IntervalS*1000 {
		s.TimeoutMS = s.IntervalS * 1000
	}
	// Cross-field: down_after × interval_s beyond the 24h retention window
	// can never reach down_after consecutive losses, so a dead sensor would
	// sit in warning forever and never alert. Floor down_after to what fits
	// the retention window (clone path: adjust, don't reject).
	if maxDown := retentionSeconds / int64(s.IntervalS); int64(s.DownAfter) > maxDown {
		s.DownAfter = int(maxDown)
	}
}

// clampToBound floors/ceils v into a field's [min, max] from sensorBounds.
func clampToBound(v int, field string) int {
	b, ok := sensorBound(field)
	if !ok {
		return v
	}
	if v < b[0] {
		return b[0]
	}
	if v > b[1] {
		return b[1]
	}
	return v
}

// validateSensorRange checks a single numeric field's range (the PATCH
// path: only the fields the request supplies are validated). Returns a
// user-facing error message, or nil.
func validateSensorRange(field string, value int) error {
	b, ok := sensorBound(field)
	if !ok {
		return nil
	}
	if value < b[0] || value > b[1] {
		return fmt.Errorf("%s must be %d-%d", field, b[0], b[1])
	}
	return nil
}
