package main

import (
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"unicode/utf8"
)

// sensorSpec is the validated, default-applied form of a sensor's tunable
// fields. Every sensor write path (POST, PATCH, clone) funnels through
// applyDefaults + validate (or clamp), so the ranges, defaults, and
// cross-field rules live in ONE place — the ranges, defaults, and
// type==""→icmp normalization are not duplicated across write paths.
type sensorSpec struct {
	Name      string
	Target    string
	Type      string // "icmp" | "http" | "tcp" | "dns" (normalized)
	Tags      []string
	IntervalS int
	TimeoutMS int
	LossWarn  int
	DownAfter int
	SpikeMult int
	// HTTP probe checks (http only; empty = today's final-2xx rule).
	ExpectedStatuses string
	BodyContains     string
	BodyNotContains  string
	// DNS probe config (dns only; Target is display-only for dns).
	DNSServer   string
	DNSName     string
	DNSType     string
	DNSExpected string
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
	// default ONLY the zero value — an explicit negative is a client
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
	if s.Name == "" {
		return errors.New("Enter a name.")
	}
	if s.Target == "" {
		if s.Type == "dns" {
			return errors.New("Enter a DNS server.")
		}
		return errors.New("Enter a target.")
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
		if _, err := parseExpectedStatuses(s.ExpectedStatuses); err != nil {
			return &crossFieldError{err.Error(), errPatchCheckInvalid}
		}
		if len([]rune(s.BodyContains)) > checkTextCap || len([]rune(s.BodyNotContains)) > checkTextCap {
			return &crossFieldError{"body_contains and body_not_contains must be at most 512 characters", errPatchCheckInvalid}
		}
		if s.DNSServer != "" || s.DNSName != "" || s.DNSType != "" || s.DNSExpected != "" {
			return &crossFieldError{"dns_* fields only apply to dns sensors", errPatchCheckInvalid}
		}
	case "dns":
		if s.DNSServer == "" || s.DNSName == "" || s.DNSType == "" {
			return &crossFieldError{"dns sensors require dns_server, dns_name and dns_type", errPatchCheckInvalid}
		}
		if !validDNSServer(s.DNSServer) {
			return &crossFieldError{"dns_server must be an IP address, optionally with :port (e.g. 192.168.1.7)", errPatchCheckInvalid}
		}
		if !validDNSName(s.DNSName) {
			return &crossFieldError{"dns_name must be a DNS name (e.g. example.com or zendc1)", errPatchCheckInvalid}
		}
		// A dns sensor keeps Target as a display label (it is never probed --
		// the query goes to DNSName via DNSServer), but it is stored and
		// echoed on every poll response and alert body, so bound it exactly
		// like the http/tcp/icmp targets are. Empty stays allowed (the label
		// is optional); oversized, invalid-UTF-8, or control-character
		// targets are rejected at write time.
		// History: docs/DECISIONS.md → dns-target-bound-underscore-labels
		if len(s.Target) > 253 || !utf8.ValidString(s.Target) || hasControlChars(s.Target) {
			return &crossFieldError{"target must be at most 253 printable characters", errPatchTargetInvalid}
		}
		s.DNSType = strings.ToUpper(strings.TrimSpace(s.DNSType))
		if s.DNSType != "A" && s.DNSType != "AAAA" && s.DNSType != "TXT" {
			return &crossFieldError{"dns_type must be A, AAAA or TXT", errPatchCheckInvalid}
		}
		if len([]rune(s.DNSExpected)) > checkTextCap {
			return &crossFieldError{"dns_expected must be at most 512 characters", errPatchCheckInvalid}
		}
		if s.ExpectedStatuses != "" || s.BodyContains != "" || s.BodyNotContains != "" {
			return &crossFieldError{"http checks only apply to http sensors", errPatchCheckInvalid}
		}
	case "tcp":
		if !validTCPTarget(s.Target) {
			// TCP and ICMP target failures share the TargetInvalid sentinel
			// — the same fall-through as ICMP.
			return &crossFieldError{"target must be host:port with an explicit port 1-65535 (e.g. 10.0.0.5:5432)", errPatchTargetInvalid}
		}
		if s.ExpectedStatuses != "" || s.BodyContains != "" || s.BodyNotContains != "" || s.DNSServer != "" || s.DNSName != "" || s.DNSType != "" || s.DNSExpected != "" {
			return &crossFieldError{"probe checks only apply to http and dns sensors", errPatchCheckInvalid}
		}
	case "icmp":
		if !validTarget(s.Target) {
			return &crossFieldError{"target must be an IPv4 address or hostname", errPatchTargetInvalid}
		}
		if s.ExpectedStatuses != "" || s.BodyContains != "" || s.BodyNotContains != "" || s.DNSServer != "" || s.DNSName != "" || s.DNSType != "" || s.DNSExpected != "" {
			return &crossFieldError{"probe checks only apply to http and dns sensors", errPatchCheckInvalid}
		}
	default:
		// An unknown probe type must NOT silently be treated as icmp —
		// the probe dispatch would then fall through to the ICMP path and
		// probe an unvalidated target as if it were pinged. Reject at write
		// time with a distinct message; the sentinel maps to the generic
		// 400 (target-invalid family) so no new sentinel is needed here.
		return &crossFieldError{fmt.Sprintf("unknown sensor type %q — expected icmp, http, tcp or dns", s.Type), errPatchTargetInvalid}
	}
	if s.TimeoutMS > s.IntervalS*1000 {
		return &crossFieldError{"Timeout can't be longer than the interval.", errPatchTimeoutExceedsInterval}
	}
	// down_after × interval_s beyond the 24h probe-retention window can never
	// accumulate down_after consecutive losses (purgeOld keeps only 24h of
	// probes, so the max observable run is 24h/interval_s). A 100%-dead sensor
	// would then sit in warning forever and never reach error — and warnings
	// are never alerted. Reject the combination at write time.
	if int64(s.DownAfter)*int64(s.IntervalS) > retentionSeconds {
		return &crossFieldError{"'Error after' multiplied by the interval can't exceed 24 hours.", errPatchDownAfterExceedsRetention}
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

// checkTextCap bounds the free-text probe-check fields (body_contains,
// body_not_contains, dns_expected). Substring matching is linear in the
// haystack; the needle cap keeps a stored check from carrying a
// page-sized payload.
const checkTextCap = 512

// parseExpectedStatuses parses the HTTP expected-status allowlist
// ("200, 204"). Empty means "no allowlist" (the caller applies the
// default 2xx rule). Entries must be canonical digit strings in
// 100-599; duplicates collapse, order is preserved.
func parseExpectedStatuses(s string) ([]int, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, nil
	}
	if len([]rune(s)) > 200 {
		return nil, errors.New("expected_statuses must be at most 200 characters")
	}
	seen := make(map[int]bool)
	var out []int
	for _, part := range strings.Split(s, ",") {
		p := strings.TrimSpace(part)
		if p == "" {
			return nil, errors.New("expected_statuses must be comma-separated status codes (e.g. 200,204)")
		}
		for _, r := range p {
			if r < '0' || r > '9' {
				return nil, fmt.Errorf("expected_statuses entry %q is not a status code", p)
			}
		}
		n, err := strconv.Atoi(p)
		if err != nil || n < 100 || n > 599 {
			return nil, fmt.Errorf("expected_statuses entry %q must be 100-599", p)
		}
		if !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("expected_statuses must name at least one status code")
	}
	return out, nil
}

// validDNSServer reports whether s is an IP literal, optionally with an
// explicit :port. Hostnames are refused: resolving the resolver's own
// address through DNS would be circular.
func validDNSServer(s string) bool {
	if net.ParseIP(s) != nil {
		return true
	}
	host, portStr, err := net.SplitHostPort(s)
	if err != nil || net.ParseIP(host) == nil {
		return false
	}
	return strictPort(portStr)
}

// validDNSName reports whether s is a usable DNS query name: dot-separated
// labels of letters, digits, hyphens and underscores (no leading/trailing hyphen),
// total ≤ 253, one trailing dot allowed. Single-label LAN names
// ("zendc1") are valid. Underscores are accepted because standard TXT owner
// names carry them (_dmarc, _acme-challenge, selector._domainkey -- RFC 4343
// and friends), and dns_type=TXT is a supported sensor type.
func validDNSName(s string) bool {
	s = strings.TrimSuffix(strings.TrimSpace(s), ".")
	if s == "" || len(s) > 253 {
		return false
	}
	for _, label := range strings.Split(s, ".") {
		if label == "" || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return false
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
				return false
			}
		}
	}
	return true
}

// hasControlChars reports whether s carries a control byte (0x00-0x1f) or
// DEL -- the same range validSensorName rejects. A stored sensor target must
// not smuggle CR/LF/NUL/ANSI-escape bytes into every poll response and
// alert body.
func hasControlChars(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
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
