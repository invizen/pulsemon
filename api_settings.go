package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/netip"
	"net/url"
	"pulsemon/internal/store"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// webhookMasked shows only scheme://host/*** — the path and query carry the credential for every supported provider.
func webhookMasked(raw string) string {
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "***"
	}
	return u.Scheme + "://" + u.Host + "/***" // path/query is the credential for every provider here
}

// settingsPayload assembles the GET /api/settings body (and the PUT
// response echo). All settings reads go through GetSettingErr:
// the swallow-to-"" shape made a transient DB failure render as
// CONCRETE DEFAULTS (alert_scope "all", realert_min 30, maintenance off)
// with a 200 — and the dashboard's alerts form seeds itself from this
// payload and PUTs the fields back on save, so a swallowed read could be
// written back as the operator's intent, overwriting the real settings.
// A read failure is now an error: the handlers 500 and the UI shows
// "Failed to load settings" instead of an editable form of fabrications.
// ctx threads the request context — the GET and the PUT-echo reads
// fail fast on a client disconnect instead of completing on Background.
func (s *Server) settingsPayload(ctx context.Context) (map[string]any, error) {
	// ONE settings snapshot, not six: each GetSettingErr was its own
	// query on its own pool connection, so a concurrent PUT
	// /api/settings could land between reads and mix pre- and
	// post-update values in one payload (e.g. alert_scope "tagged"
	// beside a stale empty alert_filter). GetAllSettings is a single
	// statement — one consistent row-set, one round trip.
	settings, err := s.db.GetAllSettingsCtx(ctx)
	if err != nil {
		return nil, fmt.Errorf("read settings: %w", err)
	}
	scope := settings["alert_scope"]
	if scope == "" {
		scope = "all"
	}
	filter := []string{}
	if f := settings["alert_filter"]; f != "" {
		_ = json.Unmarshal([]byte(f), &filter)
	}
	if filter == nil {
		filter = []string{}
	}
	realert := 30
	if rv := settings["realert_min"]; rv != "" {
		if n, err := strconv.Atoi(rv); err == nil && n >= 0 && n <= 1440 {
			realert = n
		}
	}
	// Legacy single-webhook fields stay for backward compat with older
	// dashboards (and the env-configured Google Chat URL, which has no
	// settings row). The multi-provider "providers" array is the real data.
	chatURL := settings["google_chat_url"]
	chatSource := "none"
	if chatURL != "" {
		chatSource = "dashboard"
	} else if v := alertEnv("GOOGLE_CHAT_WEBHOOK_URL"); v != "" {
		// alertEnv trims: a whitespace-only env value is unconfigured,
		// matching what delivery sees (raw os.Getenv here would report
		// webhook_configured=true for a value that sends nothing).
		chatURL, chatSource = v, "env"
	}
	maint := settings["maintenance_mode"]
	unauth := settings["allow_unauth_update"]
	// The providers array is built fail-loud too: it
	// embeds every provider's enabled/has_url/url/extra reads, and a
	// swallowed DB error there answered 200 with silent "false" provider
	// states inside an otherwise fail-loud payload.
	// reuse the single GetAllSettings snapshot for the provider and
	// TLS reads (the old shape issued a second bulk read + a third
	// GetSetting, so a concurrent PUT could land between reads and mix
	// pre-/post-update values in one payload).
	providers, err := providerStatusesFrom(settings)
	if err != nil {
		return nil, fmt.Errorf("read provider statuses: %w", err)
	}
	return map[string]any{
		"webhook_url":         webhookMasked(chatURL),
		"webhook_configured":  chatURL != "",
		"source":              chatSource,
		"providers":           providers,
		"alert_scope":         scope,
		"alert_filter":        filter,
		"realert_min":         realert,
		"maintenance_mode":    maint == "1",
		"allow_unauth_update": unauth == "1",
		// r-canary-target-visible: the PUT accepted this and the GET
		// omitted it — an operator who set it could not read it back
		// to confirm (or to clear it deliberately).
		"canary_target": settings["canary_target"],
		"tls":           s.tlsPayloadFrom(loadListenerCfgFrom(settings["listener_https_port"])),
	}, nil
}

func (s *Server) handleSettingsGet(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		respondMethodNotAllowed(w, "GET", "method not allowed")
		return
	}
	payload, err := s.settingsPayload(r.Context())
	if err != nil {
		respondInternal(w, "settings payload", err)
		return
	}
	respondWithJSON(w, http.StatusOK, payload)
}

// enterMaintenanceInTx / leaveMaintenanceInTx: the two maintenance-mode
// store transitions as vars so a test can force the in-tx failure path
// (the transitions run INSIDE applySettingsTx's transaction — a
// failure rolls the whole save back, so a 400/500 never leaves a partial
// commit). Production is a plain store call (same seam pattern as
// deliverDestinations in alerts.go).
var enterMaintenanceInTx = func(ctx context.Context, tx *sql.Tx) ([]string, error) {
	return store.EnterMaintenanceInTx(ctx, tx)
}

var leaveMaintenanceInTx = func(ctx context.Context, tx *sql.Tx) ([]string, bool, error) {
	return store.LeaveMaintenanceInTx(ctx, tx)
}

// settingsPutProvider is one provider entry in the PUT /api/settings body.
// URL is a pointer so nil = "don't touch this field" (the dashboard only
// sends what changed); "" clears; a non-empty value is validated first.
type settingsPutProvider struct {
	Kind    string            `json:"kind"`
	URL     *string           `json:"url"`     // nil = keep existing; "" = clear; full URL = set
	Enabled *bool             `json:"enabled"` // nil = keep; else set
	Extra   map[string]string `json:"extra"`   // non-URL fields (e.g. telegram chat_id)
}

// settingsPutReq is the PUT /api/settings body. Every field is a pointer so
// nil = "keep the stored value" (a partial save no longer resets the others);
// a non-nil value is validated and written.
type settingsPutReq struct {
	WebhookURL  *string               `json:"webhook_url"` // legacy alias for the google_chat URL
	Providers   []settingsPutProvider `json:"providers"`
	AlertScope  *string               `json:"alert_scope"`  // nil = keep; else all|tags|sensors
	AlertFilter *[]string             `json:"alert_filter"` // nil = keep; else set
	RealertMin  *int                  `json:"realert_min"`  // nil = keep; 0 = alert once only
	MaintMode   *bool                 `json:"maintenance_mode"`
	AllowUnauth *bool                 `json:"allow_unauth_update"`
	// CanaryTarget overrides the gateway canary's auto-derived default
	// route (v1.5.2): nil = keep, "" = clear (back to auto-derive),
	// "off" = disable the canary, else a valid IPv4.
	CanaryTarget *string `json:"canary_target"`
}

// validateSettingsPut checks the ENTIRE request before any write and returns
// the pre-flight settings snapshot (pre) plus the per-provider stored extras
// the apply pass reuses, so validation and apply evaluate the same effective
// state (the two paths can't drift). It 400s w and returns ok=false on the
// first invalid field; the store is untouched.
func (s *Server) validateSettingsPut(w http.ResponseWriter, r *http.Request, req *settingsPutReq) (pre map[string]string, storedExtras []map[string]string, ok bool) {
	// allow_unauth_update re-allows the in-dashboard self-update button on an
	// auth-off install (update_api.go) — i.e. it hands any LAN host the power
	// to download a binary, overwrite the running one, and restart the service.
	// It must therefore be changeable ONLY while an account exists (auth on):
	// with auth off, requireAdmin/requireAuth stand down, so without this guard
	// any LAN host could PUT {"allow_unauth_update":true} and then POST
	// /api/update. The stored VALUE is untouched — an
	// install that already has it on keeps working; only the CHANGE is gated.
	// A save that does NOT send the field (the general "save alerts" flow) is
	// unaffected. The in-tx user-count re-check below covers this guard's
	// Enabled() cache staleness window (out-of-band last-account removal).
	if req.AllowUnauth != nil && !s.auth.Enabled() {
		respondWithError(w, http.StatusForbidden, "allow_unauth_update can only be changed while authentication is enabled")
		return nil, nil, false
	}

	// Validate EVERYTHING before any write: a write-as-it-goes path that
	// resets alert_scope/alert_filter unconditionally would let a partial
	// save like {"realert_min":10} silently wipe the tag routing, and one
	// bad field would leave a partial save behind. A 400 leaves the store
	// exactly as it was.
	if req.AlertScope != nil && *req.AlertScope != "all" && *req.AlertScope != "tags" && *req.AlertScope != "sensors" {
		respondWithError(w, http.StatusBadRequest, "alert_scope must be all, tags or sensors")
		return nil, nil, false
	}
	if req.RealertMin != nil && (*req.RealertMin < 0 || *req.RealertMin > 1440) {
		respondWithError(w, http.StatusBadRequest, "realert_min must be 0-1440 (0 = alert once only)")
		return nil, nil, false
	}
	if req.CanaryTarget != nil && *req.CanaryTarget != "" {
		// r-canary-target-visible: trim to the stored form, and reject
		// the IPv4-MAPPED IPv6 shape — net.ParseIP + To4() lets
		// "::ffff:10.0.0.1" through, which is an IPv6 literal the
		// canary would then dial as a mapped address. netip.Is4() is
		// false for the mapped form (Is4In6), the strict IPv4 answer.
		// "off" (case-insensitive) disables the canary outright.
		// History: docs/DECISIONS.md → canary-ever-reached-gate
		ct := strings.TrimSpace(*req.CanaryTarget)
		if canaryDisabledValue(ct) {
			*req.CanaryTarget = "off"
		} else if addr, err := netip.ParseAddr(ct); err != nil || !addr.Is4() {
			respondWithError(w, http.StatusBadRequest, "canary_target must be an IPv4 address, \"off\", or empty (empty = auto-derive)")
			return nil, nil, false
		} else {
			*req.CanaryTarget = ct // validation and the in-tx write agree
		}
	}
	// alert_filter items are tag names (scope=tags) or sensor ids
	// (scope=sensors): bound and validate them like every other field in
	// this handler. The 1 MiB body cap alone would let a caller store a
	// near-1 MiB blob (thousands of unbounded strings) that GET
	// /api/settings and every alert decision (shouldAlert) unmarshal on
	// each read, and unvalidated strings in the store are a standing
	// stored-XSS risk for any future render site. The UI only ever selects
	// existing tags/ids — both validSensorName-clean (tags through
	// cleanTags, ids are 36-char UUIDs) — so this never rejects a
	// dashboard save. Trimmed, deduped, and capped like cleanTags; an
	// invalid entry 400s the whole save (validate-everything-first).
	if req.AlertFilter != nil {
		if len(*req.AlertFilter) > 500 {
			respondWithError(w, http.StatusBadRequest, "alert_filter cannot exceed 500 entries")
			return nil, nil, false
		}
		cleaned := make([]string, 0, len(*req.AlertFilter))
		seen := make(map[string]bool, len(*req.AlertFilter))
		for _, item := range *req.AlertFilter {
			item = strings.TrimSpace(item)
			if item == "" || utf8.RuneCountInString(item) > 60 || !validSensorName(item) {
				respondWithError(w, http.StatusBadRequest, "invalid entry in alert_filter")
				return nil, nil, false
			}
			if !seen[item] {
				seen[item] = true
				cleaned = append(cleaned, item)
			}
		}
		req.AlertFilter = &cleaned
	}
	// One pre-flight snapshot of the settings table for EVERY pre-tx read
	// in this handler (dead-filter guard, provider stored-state,
	// maintenance pre-check), fail-loud: these reads
	// used the error-swallowing GetSetting, so a transient SQLite failure
	// silently MISCOMPUTED the guard inputs — stored scope read as ""
	// let the guard wave a scope=tags + filter=[] save through (silent
	// stop of ALL alerting, the exact state the guard exists to refuse),
	// and a maintenance re-enable whose stored mode read as "off" took a
	// FRESH snapshot, replacing the entry-time restore set. The bulk read
	// also keeps every pre-check on a single commit of the settings
	// table (same reason as the snapshot/statuses reads in alerts.go).
	// the pre-flight read is request-scoped (the getAllSettings seam
	// keeps its Background shape for the probe-worker callers — claude's
	// alerts_transport.go owns that seam), so a disconnect aborts here.
	pre, err := s.db.GetAllSettingsCtx(r.Context())
	if err != nil {
		respondInternal(w, "read current settings", err)
		return nil, nil, false
	}
	// Reject the dead-alert state on save: with scope=tags/sensors and an
	// EMPTY effective filter, shouldAlert matches no sensor — the monitor
	// silently stops alerting for everything, the worst failure mode for
	// a monitor. The UI can produce it (scope switched to "tags" with no
	// tag selected stores alert_filter=[]), so the server refuses the
	// state. Effective = incoming value if sent, else stored — the same
	// read-then-400 posture as the rest of this handler, before any write.
	effScope := pre["alert_scope"]
	if req.AlertScope != nil {
		effScope = *req.AlertScope
	}
	if effScope == "" {
		effScope = "all"
	}
	if effScope != "all" {
		effFilter := []string{}
		if req.AlertFilter != nil {
			effFilter = *req.AlertFilter
		} else if f := pre["alert_filter"]; f != "" {
			_ = json.Unmarshal([]byte(f), &effFilter)
		}
		if len(effFilter) == 0 {
			// Sentinel-sourced so the pre-flight and in-tx paths
			// cannot drift apart on the user-facing text.
			respondWithError(w, http.StatusBadRequest, errDeadAlertFilter.Error())
			return nil, nil, false
		}
	}
	// One stored-state snapshot per provider, taken from the pre-flight
	// bulk read above (BEFORE the tx) and reused by the apply pass below,
	// so validation and apply evaluate the same effective state and the
	// two paths can't drift. (A concurrent settings PUT can interleave
	// between the snapshot and the tx — the same read-then-write window
	// the rest of this handler has; the in-tx SMTP guard is the backstop
	// for the one rule where stored state is security-relevant.)
	storedExtras = make([]map[string]string, len(req.Providers))
	// cap the providers array AND reject duplicate kinds. Each
	// provider triggers a 5s DNS lookup in
	// validateWebhookURL/validateSMTPHost using the request context, so an
	// unbounded array pins the request goroutine for minutes (a LAN DoS).
	// A homelab monitor has at most a handful of alert channels; 10 is generous. A second
	// provider of the same kind is meaningless (the system can't tell
	// two google_chat URLs apart) — rejecting it also bounds the array.
	// History: docs/DECISIONS.md → n6-stale-comments
	if len(req.Providers) > 10 {
		respondWithError(w, http.StatusBadRequest, "providers cannot exceed 10 entries")
		return nil, nil, false
	}
	// s-settings-conflict-first: the cheap mutual-exclusion conflict runs
	// BEFORE the provider loop — each provider can cost a 5s DNS lookup,
	// and a request that is already a 400 should not pay that.
	// History: docs/DECISIONS.md -> n-batch-20261214-n7-settings-both
	if req.WebhookURL != nil {
		for _, prov := range req.Providers {
			if prov.Kind == "google_chat" {
				respondWithError(w, http.StatusBadRequest, "send either providers or the legacy webhook_url for google_chat, not both")
				return nil, nil, false
			}
		}
	}
	seenKind := make(map[string]bool, len(req.Providers))
	for i, prov := range req.Providers {
		if seenKind[prov.Kind] {
			respondWithError(w, http.StatusBadRequest, "duplicate provider kind: "+prov.Kind)
			return nil, nil, false
		}
		seenKind[prov.Kind] = true
		storedExtras[i] = providerExtrasFrom(pre, prov.Kind)
		if err := validateProviderUpdate(r.Context(), prov.Kind, prov.URL, prov.Enabled, prov.Extra, storedExtras[i]); err != nil {
			respondWithError(w, http.StatusBadRequest, err.Error())
			return nil, nil, false
		}
		// A host change must carry a re-entered password: the stored
		// credential would otherwise ride the AUTH exchange to the NEW
		// host (the mask means "keep stored", and GET never reveals it).
		// Clearing ("") is not a host change — no new destination. The
		// mask compares RAW, matching the write path.
		// History: docs/DECISIONS.md → smtp-host-change-password-reentry
		if prov.Kind == "smtp" && prov.URL != nil && strings.TrimSpace(*prov.URL) != "" &&
			pre["smtp_password"] != "" &&
			!strings.EqualFold(strings.TrimSpace(*prov.URL), pre["smtp_host"]) {
			if p, sent := prov.Extra["password"]; !sent || p == "••••••••" {
				respondWithError(w, http.StatusBadRequest,
					"changing the SMTP host requires re-entering the SMTP password")
				return nil, nil, false
			}
		}
	}
	if req.WebhookURL != nil {
		if err := validateProviderUpdate(r.Context(), "google_chat", req.WebhookURL, nil, nil, nil); err != nil {
			respondWithError(w, http.StatusBadRequest, err.Error())
			return nil, nil, false
		}
	}
	return pre, storedExtras, true
}

// applySettingsTx writes the validated settings in ONE transaction
// (provider writes first, then only the routing fields that were sent;
// nil means keep, so a partial save no longer resets routing) AND the
// maintenance-mode transition, then commits — settings +
// maintenance commit or roll back together, so a refused or failed
// transition can never leave the other fields committed. It pins the
// write lock before any read so a concurrent PUT
// serializes (wait-then-400) instead of failing with a spurious
// SQLITE_BUSY_SNAPSHOT 500. Returns false after 400/500ing w; the
// deferred rollback leaves the store untouched on any error path.
// applySettingsTx applies a validated PUT in one transaction. The
// maintenance transition dispatches on req.MaintMode UNCONDITIONALLY —
// the in-tx mode re-checks inside the transitions are authoritative; a
// pre-flight snapshot would silently drop a legitimate transition when
// the mode flipped between the pre-read and the lock.
func (s *Server) applySettingsTx(w http.ResponseWriter, r *http.Request, req *settingsPutReq, storedExtras []map[string]string) (maintenanceOutcome, bool) {
	// All valid: apply. Provider writes first (the dashboard saves them
	// alongside the routing fields), then ONLY the routing fields that were
	// sent — nil means keep, so a partial save no longer resets routing.
	// The whole apply phase is ONE transaction: validation can't rule out a
	// mid-sequence write failure (disk full, SQLITE_BUSY), and the old
	// autocommit writes left a partial save behind a 500. The maintenance
	// transition joins the SAME transaction: the old shape committed
	// settings first and ran the transition afterwards, so a transition
	// that 400'd (stale pre-check: the last active sensor paused/deleted
	// in between) or 500'd left the other fields committed — violating the
	// "a 400 leaves the store exactly as it was" contract.
	tx, err := s.db.BeginTx(r.Context(), nil)
	if err != nil {
		respondInternal(w, "begin settings update", err)
		return maintenanceOutcome{}, false
	}
	defer tx.Rollback() // no-op after Commit succeeds
	// Pin the write lock BEFORE anything reads: a
	// SQLite deferred transaction takes a read snapshot on its first
	// SELECT (the smtp tls_mode guard below), and upgrading that to a
	// write AFTER another writer committed fails fast with
	// SQLITE_BUSY_SNAPSHOT (517) — busy_timeout does not retry it. That
	// turned a normal concurrent-PUT collision into a spurious 500 and
	// made the guard's read see a snapshot that can go stale. A zero-row
	// UPDATE acquires the write lock immediately (busy_timeout applies
	// to the ACQUIRE), so the two PUTs serialize and the guard reads the
	// committed state — wait-then-400 instead of 500.
	if _, err := tx.ExecContext(r.Context(), "UPDATE settings SET value = value WHERE setting_key = ?", "\x00pulsemon-txlock"); err != nil {
		respondInternal(w, "lock settings", err)
		return maintenanceOutcome{}, false
	}
	for i, prov := range req.Providers {
		if err := applyProviderUpdateInTx(r.Context(), tx, prov.Kind, prov.URL, prov.Enabled, prov.Extra, storedExtras[i]); err != nil {
			if errors.Is(err, errSMTPNoneWithCreds) || errors.Is(err, errSMTPHostChangeNeedsPassword) ||
				errors.Is(err, errProviderNeedsURL) {
				// Reachable now (in-tx re-check): a concurrent admin PUT
				// committed between this request's pre-flight validation
				// and its write tx, so the EFFECTIVE state this save would
				// complete violates the rule. errProviderNeedsURL is plain
				// client input (enable with no effective URL) — the
				// pre-flight pass cannot judge it, the stored state decides.
				// All three: 400; deferred rollback leaves the store
				// untouched.
				respondWithError(w, http.StatusBadRequest, err.Error())
				return maintenanceOutcome{}, false
			}
			// Remaining errors are write failures: a 500 covers them.
			respondInternal(w, "apply provider "+prov.Kind, err)
			return maintenanceOutcome{}, false
		}
	}
	if req.WebhookURL != nil {
		if err := applyProviderUpdateInTx(r.Context(), tx, "google_chat", req.WebhookURL, nil, nil, nil); err != nil {
			respondInternal(w, "apply provider google_chat", err)
			return maintenanceOutcome{}, false
		}
	}
	if req.RealertMin != nil {
		if err := store.SetSettingInTx(r.Context(), tx, "realert_min", strconv.Itoa(*req.RealertMin)); err != nil {
			respondInternal(w, "save setting realert_min", err)
			return maintenanceOutcome{}, false
		}
	}
	if req.CanaryTarget != nil {
		// "" clears the override (the canary reads an empty value as
		// "auto-derive"); the canary reads this key straight from the DB
		// on each derivation, so no snapshot wiring is needed.
		if err := store.SetSettingInTx(r.Context(), tx, "canary_target", *req.CanaryTarget); err != nil {
			respondInternal(w, "save setting canary_target", err)
			return maintenanceOutcome{}, false
		}
	}
	if req.AlertScope != nil {
		if err := store.SetSettingInTx(r.Context(), tx, "alert_scope", *req.AlertScope); err != nil {
			respondInternal(w, "save setting alert_scope", err)
			return maintenanceOutcome{}, false
		}
	}
	if req.AlertFilter != nil {
		filterJSON, _ := json.Marshal(*req.AlertFilter)
		if err := store.SetSettingInTx(r.Context(), tx, "alert_filter", string(filterJSON)); err != nil {
			respondInternal(w, "save setting alert_filter", err)
			return maintenanceOutcome{}, false
		}
	}
	if req.AlertScope != nil || req.AlertFilter != nil {
		// In-tx effective-state re-check (TOCTOU): the pre-flight guard
		// ran on a pre-BeginTx snapshot; this one sees the serialized
		// write state (write-lock pin + this request's own writes above),
		// so two racing admin PUTs — one setting alert_scope="tags", one
		// clearing alert_filter=[] — can no longer jointly commit a
		// non-"all" scope with an empty filter. 400; deferred rollback
		// leaves the store untouched.
		if err := guardDeadAlertFilterInTx(r.Context(), tx); err != nil {
			if errors.Is(err, errDeadAlertFilter) {
				// The dead-filter business rule: user-facing 400
				// with the invariant text — the same sentinel split
				// the SMTP guard's provider loop above uses.
				respondWithError(w, http.StatusBadRequest, err.Error())
				return maintenanceOutcome{}, false
			}
			// Everything else the guard can return (a settings-read
			// failure under lock/I-O pressure, a corrupt stored
			// filter) is INTERNAL: the old shape answered 400 + raw
			// err.Error(), leaking driver text to the client and
			// going unlogged. respondInternal logs the detail and
			// answers a generic 500.
			respondInternal(w, "check alert_filter", err)
			return maintenanceOutcome{}, false
		}
	}
	if req.AllowUnauth != nil {
		// In-tx re-check: the pre-flight guard's s.auth.Enabled() is a
		// 2s-TTL cache — an out-of-band last-account removal stays
		// invisible to it (stale true), and with 0 users requireAuth
		// stands down, so the stale window would accept an
		// unauthenticated change of the unauth-update privilege. The
		// count under the write-lock pin is the authoritative gate for
		// the write (a concurrent removal serializes behind the pin).
		var userCount int
		if err := tx.QueryRowContext(r.Context(), "SELECT COUNT(*) FROM users").Scan(&userCount); err != nil {
			respondInternal(w, "check user count", err)
			return maintenanceOutcome{}, false
		}
		if userCount == 0 {
			respondWithError(w, http.StatusForbidden, "allow_unauth_update can only be changed while authentication is enabled")
			return maintenanceOutcome{}, false
		}
		val := "0"
		if *req.AllowUnauth {
			val = "1"
		}
		if err := store.SetSettingInTx(r.Context(), tx, "allow_unauth_update", val); err != nil {
			respondInternal(w, "save setting allow_unauth_update", err)
			return maintenanceOutcome{}, false
		}
	}
	// the maintenance transition runs in THIS transaction — settings
	// and maintenance commit or roll back together. The write lock is
	// already pinned above, so the InTx transitions don't re-pin; their
	// in-tx mode re-checks are authoritative — dispatch is UNCONDITIONAL
	// on req.MaintMode, so a mode flip between a pre-flight read and the
	// lock can never skip a legitimate transition (a stale gate would
	// return 200 with the transition silently dropped).
	// History: docs/DECISIONS.md ->
	// m-batch-20261214-m13-unconditional-maint-dispatch.
	var maintRes maintenanceOutcome
	if req.MaintMode != nil && *req.MaintMode {
		// Entering (off→on): pause + snapshot + mode flag, in-tx.
		ids, err := enterMaintenanceInTx(r.Context(), tx)
		if err != nil {
			if errors.Is(err, store.ErrNoActiveSensors) {
				// The authoritative in-tx snapshot was 0 sensors (the
				// pre-tx read was stale) — the same 400 the pre-check
				// raises, now with the WHOLE save rolled back.
				respondWithError(w, http.StatusBadRequest, "no active sensors to pause")
				return maintenanceOutcome{}, false
			}
			respondInternal(w, "enter maintenance mode", err)
			return maintenanceOutcome{}, false
		}
		if ids == nil {
			// In-tx mode re-check: a concurrent enter committed first —
			// this save no-ops on maintenance; the winner's snapshot
			// stands and its post-commit effects cover the transition.
			log.Printf("API: maintenance mode already ON (snapshot preserved)")
		} else {
			// Stamp the owner: the scheduled-maintenance reconciler
			// leaves a mode ONLY when it owns it (maintenance_source =
			// "sched:<id>"), so a manual enter must be marked here —
			// the leave path clears the stamp. Same tx: the mode flag
			// and its owner commit or roll back together.
			if err := store.SetSettingInTx(r.Context(), tx, maintSourceSetting, "manual"); err != nil {
				respondInternal(w, "save setting maintenance_source", err)
				return maintenanceOutcome{}, false
			}
			maintRes = maintenanceOutcome{ran: true, entering: true, ids: ids}
		}
	} else if req.MaintMode != nil && !*req.MaintMode {
		// Leaving (on→off): resume exactly the snapshot set, in-tx.
		ids, changed, err := leaveMaintenanceInTx(r.Context(), tx)
		if err != nil {
			respondInternal(w, "leave maintenance mode", err)
			return maintenanceOutcome{}, false
		}
		if !changed {
			// In-tx mode re-check found maintenance already OFF: a
			// concurrent leave committed between the maintAlreadyOn
			// pre-read and this tx — the winner ran the resume and its
			// effects.
			log.Printf("API: maintenance mode already OFF (concurrent leave won — no transition)")
		} else {
			// Clear the owner stamp (the manual path owns the mode
			// only while it is ON; see the enter branch). Same tx as
			// the transition.
			if err := store.SetSettingInTx(r.Context(), tx, maintSourceSetting, ""); err != nil {
				respondInternal(w, "clear setting maintenance_source", err)
				return maintenanceOutcome{}, false
			}
			// Record the manual leave so the scheduler does not
			// re-enter mid-window ("manual always wins" — the scheduler
			// realizes it's already unpaused). The marker suppresses
			// entry for occurrences that began before it; a later
			// occurrence enters normally. Same tx as the transition.
			if err := store.SetSettingInTx(r.Context(), tx, maintDismissedAtSetting, strconv.FormatInt(s.clock().Unix(), 10)); err != nil {
				respondInternal(w, "stamp maintenance dismissal", err)
				return maintenanceOutcome{}, false
			}
			maintRes = maintenanceOutcome{ran: true, ids: ids}
		}
	}
	if err := tx.Commit(); err != nil {
		respondInternal(w, "commit settings update", err)
		return maintenanceOutcome{}, false
	}
	return maintRes, true
}

// maintenanceOutcome is what the in-tx maintenance transition COMMITTED
// inside applySettingsTx — the post-commit effects run on it once
// the tx is durable. ran=false covers the no-op shapes: an in-tx mode
// re-check finding the winner already transitioned (concurrent
// double-click), and PUTs that don't touch the mode flag.
type maintenanceOutcome struct {
	ran      bool     // a transition actually ran (enter paused ids, or leave resumed ids)
	entering bool     // true = off→on (effect order differs: swap → pause → reset)
	ids      []string // sensors paused/resumed by the transition
}

// applyMaintenanceEffects runs the post-commit maintenance effects — the
// in-memory mirror of the transition applySettingsTx committed atomically
// with the settings. Ordering is the transition's contract:
//
// ENTERING swaps the alert-settings snapshot BEFORE the pauses are
// visible — the probe worker's in-flight HTTP probes call
// maintenanceMode() and skip alerts under it, and a snapshot swap after
// the flag flips would leave a window where an in-flight probe reads the
// stale maintenance:false and fires an alert during maintenance. Then the
// pause flags (the SetPaused fast path the single-sensor PATCH uses —
// without it each sensor lands up to one extra probe row in the window
// before the next 5s syncSensors tick), then the alert-state reset (the
// snapshot must be current so the reset re-arms against the right window;
// paused sensors don't probe, so their state can't drift while paused).
//
// LEAVING resets + swaps BEFORE the resume: a fast sensor recovering in
// the window between the resume and the snapshot swap would read a stale
// maintenance:true and drop its recovery alert permanently. The sensors
// are still paused when reset+swap run, so nothing can recover before the
// gate opens; the resume flags then flip in memory (same fast path,
// symmetric).
//
// Nothing here needs a response path: reloadAlertSettings keeps the last
// good snapshot on a read failure, SetPaused/ResetAlertStates are
// in-memory. An earlier shape answered a failed maintenance tx with its
// own 500/400 here — after the settings had already committed; now a
// transition failure rolls the whole save back inside applySettingsTx, so
// there is no committed state to reconcile.
func (s *Server) applyMaintenanceEffects(m maintenanceOutcome) {
	if !m.ran {
		return // no-op shapes: concurrent winner already transitioned, or the PUT didn't change the mode
	}
	if m.entering {
		s.probeWorker.reloadAlertSettings()
		s.probeWorker.SetPausedMany(m.ids, true)
		s.probeWorker.ResetAlertStates()
		if len(m.ids) > 0 {
			log.Printf("API: maintenance mode ON (%d sensors paused)", len(m.ids))
		} else {
			log.Printf("API: maintenance mode ON (no additional sensors paused — snapshot preserved)")
		}
		return
	}
	s.probeWorker.ResetAlertStates()
	s.probeWorker.reloadAlertSettings()
	s.probeWorker.SetPausedMany(m.ids, false)
	log.Printf("API: maintenance mode off (%d sensors resumed)", len(m.ids))
}

func (s *Server) handleSettingsPut(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPut {
		respondMethodNotAllowed(w, "PUT", "method not allowed")
		return
	}
	var req settingsPutReq
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := decodeJSONBody(dec, &req); err != nil {
		code, msg := requestBodyErr(err)
		respondWithError(w, code, msg)
		return
	}

	pre, storedExtras, ok := s.validateSettingsPut(w, r, &req)
	if !ok {
		return
	}
	// Maintenance-mode entry validation runs BEFORE the settings tx
	// opens: "no active sensors to pause" is a derived check, and a 400
	// must leave the store exactly as it was. The ids read here are a
	// UX pre-check only; the authoritative snapshot is taken inside
	// applySettingsTx's transaction, where a stale pre-check
	// (the last active sensor paused/deleted in between) 400s WITH the
	// whole save rolled back — settings and maintenance commit or roll
	// back together.
	//
	// Re-enable (mode already ON) takes NO new snapshot: a fresh snapshot
	// would capture the currently-ACTIVE set, which excludes any sensor
	// the operator resumed during maintenance — those sensors would then
	// be stranded paused forever, because resume restores only the
	// snapshot.
	maintAlreadyOn := pre["maintenance_mode"] == "1"
	if req.MaintMode != nil && *req.MaintMode && !maintAlreadyOn {
		ids, err := s.db.ActiveSensorIDs(r.Context())
		if err != nil {
			respondInternal(w, "snapshot active sensors", err)
			return
		}
		if len(ids) == 0 {
			respondWithError(w, http.StatusBadRequest, "no active sensors to pause")
			return
		}
	}

	maintRes, ok := s.applySettingsTx(w, r, &req, storedExtras)
	if !ok {
		return
	}
	// Swap the alert settings snapshot on EVERY committed path — the
	// alert hot path (alertsEnabled, shouldAlert, realertMin,
	// resolveDestinations) reads this snapshot lock-free;
	// reloadAlertSettings keeps the last good snapshot on a read error,
	// so a hiccup here leaves the previous snapshot in place rather than
	// installing a half-read state. A failed maintenance transition
	// never reaches this point — it rolls the whole tx back inside
	// applySettingsTx, so nothing committed needs reconciling. The
	// maintenance effects below ALSO reload explicitly at the point their
	// pause/resume ordering requires it; this defer is then an idempotent
	// re-read of the same committed state.
	defer s.probeWorker.reloadAlertSettings()
	// Post-commit in-memory effects of the maintenance transition that
	// committed atomically with the settings — snapshot swap,
	// pause flags, alert-state reset, in the transition's order.
	s.applyMaintenanceEffects(maintRes)
	// A new canary_target must be proven reachable before it can gate
	// path-down. Warm the (new) target now, off the request path via the
	// alert goroutine, so the first sensor failure after the change has
	// reached-evidence instead of one alert per sensor. canaryWarm reads
	// the setting from the committed row and pings once; it is a no-op for
	// "" (auto-derive) and "off". Compatible with the reached-IP binding:
	// the new target must still answer before it counts.
	// History: docs/DECISIONS.md → canary-warm-on-target-change
	if req.CanaryTarget != nil {
		s.probeWorker.launchAlert(func() {
			s.probeWorker.canaryWarm(s.probeWorker.stopCtx)
		})
	}
	echo, err := s.settingsPayload(r.Context())
	if err != nil {
		// The save committed; only the read-back echo failed. Say so with
		// a 500 (the write IS durable) rather than echoing fabricated
		// defaults the UI would adopt as truth
		respondInternal(w, "settings echo", err)
		return
	}
	// Log the EFFECTIVE stored values from the echo (the request fields are
	// pointers: a partial save leaves the others untouched). Sourcing the
	// log from echo drops three redundant GetSetting re-reads —
	// settingsPayload() just read those exact keys — and logs the
	// validated/defaulted values (scope "all", realert 0-1440 default 30,
	// filter count) the alert hot path will actually use, instead of raw
	// stored strings an out-of-band edit could have left inconsistent.
	scopeLog, _ := echo["alert_scope"].(string)
	filterLog, _ := echo["alert_filter"].([]string)
	realertLog, _ := echo["realert_min"].(int)
	log.Printf("API: settings updated (scope=%s filter=%d realert=%dm)", scopeLog, len(filterLog), realertLog)
	respondWithJSON(w, http.StatusOK, echo)
}

// validateProviderUpdate checks one provider update WITHOUT writing
// anything. handleSettingsPut runs it over the whole request BEFORE any
// write, so a 400 never leaves a partial save; applyProviderUpdate reuses
// it so the two paths can't drift. storedExtra carries the provider's
// currently-stored extra values (nil = none) so field-combining checks
// evaluate the EFFECTIVE state (incoming value if sent, else stored) —
// see the tls_mode=none guard. The withDNS variants split the URL checks:
// the in-transaction save path must not run the 5s DNS lookup under the
// SQLite write lock.
func validateProviderUpdate(ctx context.Context, kind string, url *string, enabled *bool, extra, storedExtra map[string]string) error {
	return validateProviderUpdateInternal(ctx, kind, url, enabled, extra, storedExtra, true)
}

// validateProviderUpdateNoDNS is the format-only twin for the
// in-transaction save path (the DNS check above). DNS reachability is already
// enforced by the pre-transaction pass in handleSettingsPut, so a URL that
// cannot be resolved is rejected before the write begins.
func validateProviderUpdateNoDNS(kind string, url *string, enabled *bool, extra, storedExtra map[string]string) error {
	// ctx unused: withDNS=false never resolves (the in-tx path must not run
	// DNS under the write lock); Background keeps the caller cheap.
	return validateProviderUpdateInternal(context.Background(), kind, url, enabled, extra, storedExtra, false)
}

func validateProviderUpdateInternal(ctx context.Context, kind string, url *string, enabled *bool, extra, storedExtra map[string]string, withDNS bool) error {
	if _, ok := providerByKey(kind); !ok {
		return fmt.Errorf("unknown alert provider: %q", kind)
	}
	if url != nil {
		u := strings.TrimSpace(*url)
		if u != "" && kind != "smtp" {
			// SMTP's url field carries the mail-server host (a hostname),
			// not an http(s):// webhook — it is validated against the
			// reserved range blocklist just below (validateSMTPHost), not
			// as a URL.
			var err error
			if withDNS {
				err = validateWebhookURL(ctx, u)
			} else {
				_, _, err = validateWebhookURLNoDNS(u)
			}
			if err != nil {
				return fmt.Errorf("%s url: %s", kind, err.Error())
			}
		}
		if kind == "smtp" && u != "" {
			// The host is validated against the reserved-range blocklist
			// (the same check the webhook path applies) before it is
			// stored, so the SMTP transport can never be pointed at
			// loopback, cloud-metadata (169.254.169.254), or other
			// reserved space.
			var err error
			if withDNS {
				err = validateSMTPHost(ctx, u)
			} else {
				err = validateSMTPHostNoDNS(u)
			}
			if err != nil {
				return fmt.Errorf("smtp host: %s", err.Error())
			}
		}
	}
	// Non-URL fields (e.g. telegram chat_id): only known keys are accepted,
	// so a client can't write arbitrary settings keys.
	for k, v := range extra {
		if !extraFields[kind][k] {
			return fmt.Errorf("unknown field %q for %s", k, kind)
		}
		vv := strings.TrimSpace(v)
		// bound the free-text provider fields (chat id, SMTP creds).
		// chat_id is stored trimmed, so the trimmed length is the
		// persisted length. username/password are stored RAW (a leading
		// or trailing space in an SMTP credential is part of the value),
		// so their cap must be checked against the RAW length — a
		// whitespace-padding payload would otherwise slip under the
		// trimmed check and persist up to the body limit, then ride
		// every settings poll and AUTH PLAIN.
		// History: docs/DECISIONS.md ->
		// m-batch-20261214-m12-raw-cred-cap.
		if k == "chat_id" && len(vv) > maxProviderFieldLen {
			return fmt.Errorf("%s %s: too long (max %d bytes)", kind, k, maxProviderFieldLen)
		}
		// r-smtp-field-caps: from/to join the RAW cap — they persist
		// whatever the writer sends (credentials are stored untrimmed),
		// so the raw length is the bounded form under either storage
		// shape; an address is a single short token, 256 is generous.
		if (k == "username" || k == "password" || k == "from" || k == "to") && len(v) > maxProviderFieldLen {
			return fmt.Errorf("%s %s: too long (max %d bytes)", kind, k, maxProviderFieldLen)
		}
		if kind == "smtp" && k == "port" && vv != "" {
			if _, err := smtpPort(vv); err != nil {
				return fmt.Errorf("smtp %s: %s", k, err.Error())
			}
		}
		if kind == "smtp" && k == "tls_mode" && vv != "" {
			switch vv {
			case "auto", "starttls", "tls", "none":
			default:
				return fmt.Errorf("smtp tls_mode: %q (valid: auto, starttls, tls, none)", vv)
			}
		}
		// Empty clears the stored address (the in-tx writer persists "");
		// port and tls_mode skip validation the same way.
		if kind == "smtp" && (k == "from" || k == "to") && vv != "" {
			// Single RFC 5322 address, no CR/LF (the raw message headers
			// are built by concatenation in sendSMTP). Store the BARE
			// address: net/smtp wraps MAIL/RCPT arguments in <...>, so a
			// display name or a recipient list would 501 at send time.
			if _, err := smtpAddr(vv); err != nil {
				return fmt.Errorf("smtp %s: %s", k, err.Error())
			}
		}
	}
	// tls_mode=none cannot carry credentials: with
	// no TLS the AUTH exchange would ride the wire in plaintext — the
	// transport fails clearly at send time, so the SAVE must fail clearly
	// too, not store a config that can only ever fail per-alert. (The
	// UI's "••••••••" mask means "keep the stored value" — parity with
	// guardSMTPNoCredsOverTLSInTx and the write path: a masked password
	// with nothing stored is NO credential and must not 400 a save the
	// in-tx guard would pass. Clearing the field to "" is the deliberate
	// act that stores no password.)
	//
	// The check runs on the EFFECTIVE state, not just the incoming map
	// omitted extra keys keep their stored
	// values (applyProviderUpdateInTx only persists what was sent), so a
	// partial PUT {"tls_mode":"none"} over stored credentials must fail
	// here, not slip through and leave a plaintext-mode config behind.
	if kind == "smtp" {
		eff := func(k string) string {
			if v, ok := extra[k]; ok {
				return strings.TrimSpace(v)
			}
			return strings.TrimSpace(storedExtra[k])
		}
		// Credential PRESENCE is judged on the RAW value:
		// credentials are stored untrimmed, so a spaces-only password is
		// still a credential and must block tls_mode=none. (eff stays
		// trimmed — it also reads tls_mode, which is format-validated in
		// trimmed form.)
		// The UI's password mask ("••••••••") means "keep the
		// stored value" — parity with guardSMTPNoCredsOverTLSInTx and
		// the write path (applyProviderUpdateInTx skips a masked value).
		// The old shape read the mask LITERALLY as a credential, so a
		// tls_mode=none save with nothing stored 400'd here while the
		// in-tx guard would have passed the same state.
		cred := func(k string) string {
			if v, ok := extra[k]; ok {
				if k == "password" && v == "••••••••" {
					return storedExtra["password"]
				}
				return v
			}
			return storedExtra[k]
		}
		if eff("tls_mode") == "none" && (cred("username") != "" || cred("password") != "") {
			return errSMTPNoneWithCreds
		}
	}
	return nil
}

// storedProviderExtra returns the provider's currently-stored extra values
// (only keys in extraFields[kind]), so validation can evaluate the
// effective state of partial updates. Unknown kinds return nil. The read
// is fail-loud: this snapshot feeds the effective-
// state validation, so a swallowed DB failure must not degrade it to
// "nothing stored". The settings-PUT path shares its one bulk pre-flight
// read via providerExtrasFrom; this is the standalone twin.
func (s *Server) storedProviderExtra(kind string) (map[string]string, error) {
	m, err := getAllSettings(s.db)
	if err != nil {
		return nil, err
	}
	return providerExtrasFrom(m, kind), nil
}

// providerExtrasFrom filters a settings snapshot down to a provider's
// extra keys (the pure half of storedProviderExtra).
func providerExtrasFrom(m map[string]string, kind string) map[string]string {
	keys, ok := extraFields[kind]
	if !ok {
		return nil
	}
	out := make(map[string]string, len(keys))
	for k := range keys {
		out[k] = m[kind+"_"+k]
	}
	return out
}

// errSMTPNoneWithCreds: the tls_mode=none-with-credentials rejection. A
// sentinel (not an inline error) so the settings PUT can map it to 400
// even when it surfaces from the IN-TX re-check.
var errSMTPNoneWithCreds = errors.New("smtp tls_mode=none cannot use credentials (clear username/password)")

// errSMTPHostChangeNeedsPassword: the in-tx re-check rejection for an SMTP
// host change that omits the password re-entry. Mirrors errSMTPNoneWithCreds
// (same errors.Is -> 400 mapping in the provider loop); the pre-tx guard in
// validateSettingsPut catches the common case, this closes the concurrent-PUT
// TOCTOU window where a sibling request stores the password after the snapshot.
var errSMTPHostChangeNeedsPassword = errors.New("changing the SMTP host requires re-entering the SMTP password")

// errProviderNeedsURL: enabling a provider with no effective URL (no
// incoming value, nothing stored). Normal client input — the settings PUT
// must answer 400, not 500. Same errors.Is -> 400 mapping as the two
// sentinels above. History: docs/DECISIONS.md ->
// provider-enable-without-url-400
var errProviderNeedsURL = errors.New("cannot be enabled without a URL")

// guardSMTPNoCredsOverTLSInTx re-applies the tls_mode=none + credentials
// rule against the LIVE in-tx settings snapshot (found independently by two
// review streams): the handler's pre-flight guard
// evaluated the EFFECTIVE state against a PRE-BeginTx read, so two
// concurrent admin PUTs — one setting tls_mode=none, one storing
// credentials — each passed against the pre-other-commit snapshot and
// JOINTLY committed none+credentials (the runtime send guard still
// refuses to send, so the failure is broken config, not a plaintext
// leak). SQLite serializes write transactions, so the later committer's
// in-tx read sees the earlier write and takes the 400 with the store
// untouched. Mask semantics mirror the write path below: a masked
// incoming password means "keep stored", i.e. credential PRESENT.
//
// ctx bounds every in-tx read (same request-context contract as the writes).
// Read failures FAIL CLOSED: sql.ErrNoRows means "key absent → empty value"
// (normal on a fresh DB), any other scan error is returned, so the guard
// can never answer "no stored credentials" off a read that never ran (a
// canceled ctx, disk I/O) and wave tls_mode=none through over real ones.
func guardSMTPNoCredsOverTLSInTx(ctx context.Context, tx *sql.Tx, incoming map[string]string) error {
	stored := func(k string) (string, error) {
		var v string
		err := tx.QueryRowContext(ctx, "SELECT value FROM settings WHERE setting_key = ?", "smtp_"+k).Scan(&v)
		if errors.Is(err, sql.ErrNoRows) {
			return "", nil
		}
		if err != nil {
			return "", err
		}
		return v, nil
	}
	effTLS := strings.TrimSpace(incoming["tls_mode"])
	if _, ok := incoming["tls_mode"]; !ok {
		v, err := stored("tls_mode")
		if err != nil {
			return err
		}
		effTLS = strings.TrimSpace(v)
	}
	if effTLS != "none" {
		return nil
	}
	credPresent := func(k string) (bool, error) {
		if v, ok := incoming[k]; ok {
			if k == "password" && v == "••••••••" { // mask = keep stored
				p, err := stored("password")
				if err != nil {
					return false, err
				}
				return p != "", nil
			}
			return v != "", nil
		}
		v, err := stored(k)
		if err != nil {
			return false, err
		}
		return v != "", nil
	}
	userHas, err := credPresent("username")
	if err != nil {
		return err
	}
	if userHas {
		return errSMTPNoneWithCreds
	}
	passHas, err := credPresent("password")
	if err != nil {
		return err
	}
	if passHas {
		return errSMTPNoneWithCreds
	}
	return nil
}

// guardSMTPHostChangeInTx re-applies the SMTP host-change password-reentry
// rule against the LIVE in-tx settings state (mirrors
// guardSMTPNoCredsOverTLSInTx): the pre-flight guard in the handler ran on a
// PRE-BeginTx snapshot, so a concurrent admin PUT that stores smtp_password
// between that snapshot and this write tx would let a host-change PUT (password
// omitted or masked) commit the NEW host over the just-stored credential
// without re-entry. The write-lock pin serializes the PUTs, so the later
// committer in-tx read sees the stored password and takes the 400 with the
// store untouched (deferred rollback). Read failures FAIL CLOSED, mirroring
// guardSMTPNoCredsOverTLSInTx.
// History: docs/DECISIONS.md → smtp-host-change-in-tx-reentry
func guardSMTPHostChangeInTx(ctx context.Context, tx *sql.Tx, url *string, incoming map[string]string) error {
	if url == nil {
		return nil
	}
	newHost := strings.TrimSpace(*url)
	if newHost == "" {
		return nil // clearing the host is not a host change (no new destination)
	}
	stored := func(k string) (string, error) {
		var v string
		err := tx.QueryRowContext(ctx, "SELECT value FROM settings WHERE setting_key = ?", "smtp_"+k).Scan(&v)
		if errors.Is(err, sql.ErrNoRows) {
			return "", nil
		}
		if err != nil {
			return "", err
		}
		return v, nil
	}
	storedHost, err := stored("host")
	if err != nil {
		return err
	}
	if strings.EqualFold(newHost, strings.TrimSpace(storedHost)) {
		return nil // not a host change
	}
	storedPass, err := stored("password")
	if err != nil {
		return err
	}
	if storedPass == "" {
		return nil // nothing stored - no credential to ride the new host
	}
	if p, sent := incoming["password"]; !sent || p == "••••••••" {
		return errSMTPHostChangeNeedsPassword
	}
	return nil
}

// errDeadAlertFilter: the dead-alert invariant rejection (a non-"all"
// alert_scope with an empty alert_filter). A sentinel so the handler can
// errors.Is-discriminate the BUSINESS rule (400 + user-facing text) from
// the guard's other errors — settings-read failures, corrupt stored
// JSON — which are internal and must go through respondInternal (500,
// logged, generic body), mirroring errSMTPNoneWithCreds in the provider
// loop. History: docs/DECISIONS.md → m6-dead-filter-sentinel-500
var errDeadAlertFilter = errors.New("alert_filter cannot be empty when alert_scope is tags or sensors")

// guardDeadAlertFilterInTx re-applies the alert_scope/alert_filter
// dead-alert invariant against the LIVE in-tx settings state (mirrors
// guardSMTPNoCredsOverTLSInTx): the handler's pre-flight guard evaluated
// the EFFECTIVE pair against a PRE-BeginTx snapshot, so two concurrent
// admin PUTs — one setting alert_scope="tags", one clearing
// alert_filter=[] — each passed against the pre-other-commit snapshot and
// JOINTLY committed a non-"all" scope with an empty filter: shouldAlert
// matches no sensor, the monitor silently stops alerting for everything.
// The write-lock pin serializes the PUTs, so the later committer's in-tx
// read sees the earlier write and takes the 400 with the store untouched
// (deferred rollback).
//
// It runs AFTER the routing-field writes in applySettingsTx, so the in-tx
// state is exactly what this commit would publish (incoming value if sent,
// else the serialized stored value). Read failures FAIL CLOSED:
// sql.ErrNoRows means "key absent → empty value" (normal on a fresh DB),
// any other scan error is returned, so the guard can never answer "no
// problem" off a read that never ran (a canceled ctx, disk I/O) and wave a
// dead filter through. A malformed stored filter is an error too — an
// unparseable filter can't be proven non-empty, so the save is refused
// rather than committed over it.
func guardDeadAlertFilterInTx(ctx context.Context, tx *sql.Tx) error {
	scope, err := settingInTx(ctx, tx, "alert_scope")
	if err != nil {
		return err
	}
	if scope == "" {
		scope = "all"
	}
	if scope == "all" {
		return nil
	}
	filterJSON, err := settingInTx(ctx, tx, "alert_filter")
	if err != nil {
		return err
	}
	filter := []string{}
	if filterJSON != "" {
		if err := json.Unmarshal([]byte(filterJSON), &filter); err != nil {
			return fmt.Errorf("stored alert_filter is not a JSON array: %v", err)
		}
	}
	if len(filter) == 0 {
		// The business rule rides the SENTINEL so the handler's
		// errors.Is split (400 vs respondInternal) can tell it apart
		// from the guard's internal errors; a fresh errors.New per
		// call made every failure look like a client error.
		return errDeadAlertFilter
	}
	return nil
}

// settingInTx reads one settings row on the caller's transaction
// (fail-loud twin of the SMTP guard's stored() closure): sql.ErrNoRows is
// "key absent → empty value", any other error is returned.
func settingInTx(ctx context.Context, tx *sql.Tx, key string) (string, error) {
	var v string
	err := tx.QueryRowContext(ctx, "SELECT value FROM settings WHERE setting_key = ?", key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return v, nil
}

// applyProviderUpdate persists one provider's URL / enabled flag in its own
// transaction — the standalone entry point the provider tests drive
// (smtp_test.go, telegram_test.go). handleSettingsPut uses
// applyProviderUpdateInTx directly so every provider and the routing field
// commit atomically. URL is a pointer so nil = "don't touch this field" (the
// dashboard only sends what changed); an empty string clears; a non-empty
// value is validated first. This is the single write path for provider
// config, so the validation and key-naming stay consistent no matter how
// many providers exist.
func (s *Server) applyProviderUpdate(kind string, url *string, enabled *bool, extra map[string]string) error {
	// Standalone (non-HTTP) entry point — no request context to thread, so
	// the plain Begin() stays and statements run under context.Background()
	// (the HTTP save path uses BeginTx in handleSettingsPut).
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// Standalone entry point: read the stored snapshot fresh (there is no
	// pre-tx validation pass to share one with), fail-loud.
	stored, err := s.storedProviderExtra(kind)
	if err != nil {
		return fmt.Errorf("read stored provider state: %w", err)
	}
	if err := applyProviderUpdateInTx(context.Background(), tx, kind, url, enabled, extra, stored); err != nil {
		return err
	}
	return tx.Commit()
}

// applyProviderUpdateInTx is applyProviderUpdate's body, writing through the
// caller's transaction so handleSettingsPut can apply every provider and
// routing field atomically (mirrors db.SetSensorTags).
func applyProviderUpdateInTx(ctx context.Context, tx *sql.Tx, kind string, url *string, enabled *bool, extra, storedExtra map[string]string) error {
	// Format-only validation: the DNS reachability
	// check runs in the PRE-transaction pass (handleSettingsPut →
	// validateProviderUpdate with DNS), never under the write lock.
	if err := validateProviderUpdateNoDNS(kind, url, enabled, extra, storedExtra); err != nil {
		return err
	}
	if kind == "smtp" {
		// In-tx effective-state re-check (TOCTOU): the
		// handler's guard ran on a pre-BeginTx snapshot; this one sees the
		// serialized write state, so two racing admin PUTs can no longer
		// jointly commit tls_mode=none over credentials.
		if err := guardSMTPNoCredsOverTLSInTx(ctx, tx, extra); err != nil {
			return err
		}
		// Same TOCTOU for the host-change password re-entry: a concurrent
		// PUT stored smtp_password after the pre-flight snapshot of this request,
		// so the effective state would carry the new host over a credential the
		// caller never re-entered.
		if err := guardSMTPHostChangeInTx(ctx, tx, url, extra); err != nil {
			return err
		}
	}
	if url != nil {
		u := strings.TrimSpace(*url)
		if kind == "smtp" {
			// Persist the host under smtp_host (not smtp_url) so the SMTP
			// transport reads it from the right key.
			if err := store.SetSettingInTx(ctx, tx, "smtp_host", u); err != nil {
				return fmt.Errorf("failed to save smtp host: %s", err.Error())
			}
		} else {
			if err := store.SetSettingInTx(ctx, tx, kind+"_url", u); err != nil {
				return fmt.Errorf("failed to save %s url: %s", kind, err.Error())
			}
		}
	}
	if enabled != nil && *enabled {
		// An enabled destination with no URL can never fire — refuse the
		// state instead of storing a silently-dead provider (QA 3.3).
		// Effective URL: the incoming value when sent, else the stored one.
		eff := ""
		if url != nil {
			eff = strings.TrimSpace(*url)
		} else {
			key := kind + "_url"
			if kind == "smtp" {
				key = "smtp_host"
			}
			var v string
			err := tx.QueryRowContext(ctx, "SELECT value FROM settings WHERE setting_key = ?", key).Scan(&v)
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				return err
			}
			eff = strings.TrimSpace(v)
		}
		if eff == "" {
			// %w keeps the sentinel chain for applySettingsTx's
			// errors.Is -> 400 mapping; the message text is unchanged.
			return fmt.Errorf("%s %w", kind, errProviderNeedsURL)
		}
	}
	if enabled != nil {
		val := "0"
		if *enabled {
			val = "1"
		}
		if err := store.SetSettingInTx(ctx, tx, kind+"_enabled", val); err != nil {
			return fmt.Errorf("failed to save %s enable flag: %s", kind, err.Error())
		}
	}
	// Non-URL fields (e.g. telegram chat_id): validated above; the loop
	// persists the accepted keys.
	for k, v := range extra {
		// Credentials (username/password) are stored RAW, not trimmed
		// a leading/trailing space in
		// an SMTP credential is part of the value, and trimming it would
		// silently change the AUTH exchange. Every other extra field
		// keeps the trim.
		vv := v
		if k != "username" && k != "password" {
			vv = strings.TrimSpace(v)
		}
		// SMTP password: the mask value means "unchanged" (the UI returns
		// the fixed mask for a stored password). Skip the write so we never
		// clobber the real credential with the mask string. Compared on the
		// RAW value — the exact mask is the token; a masked value with
		// surrounding spaces is a (weird) literal password, not the mask.
		if kind == "smtp" && k == "password" && v == "••••••••" {
			continue
		}
		if kind == "smtp" && (k == "from" || k == "to") {
			// Store the BARE address (validated above): a display name or
			// list would 501 at send time (see smtpAddr).
			if addr, err := smtpAddr(vv); err == nil {
				vv = addr
			}
		}
		if err := store.SetSettingInTx(ctx, tx, kind+"_"+k, vv); err != nil {
			return fmt.Errorf("failed to save %s %s: %s", kind, k, err.Error())
		}
	}
	return nil
}

// maxProviderFieldLen caps telegram chat_id / smtp username / password /
// from / to (r-smtp-field-caps — the addresses were uncapped up to the
// 1 MiB body limit).
const maxProviderFieldLen = 256

// extraFields maps a provider kind to the non-URL settings keys it accepts.
// chat_id is free-form (a numeric user/group ID or an @channel name); no URL
// validation applies.
//
// The SMTP host is deliberately NOT an extra field: it travels in the url
// field, where validateSMTPHost enforces the reserved-range blocklist before
// it is stored. The extra loop below persists its keys without host
// validation, so accepting "host" here let a client write smtp_host — e.g.
// 127.0.0.1 or 169.254.169.254 — straight to SQLite, bypassing the check.
var extraFields = map[string]map[string]bool{
	"telegram": {"chat_id": true},
	"smtp": {"port": true, "from": true, "to": true,
		"username": true, "password": true, "tls_mode": true},
}

func (s *Server) handleSettingsTest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		respondMethodNotAllowed(w, "POST", "method not allowed")
		return
	}
	// Body: {"kind":"google_chat"|"discord"}. The dashboard tests the provider
	// whose URL is being verified, so kind is required — and must be a known
	// provider. An unknown/missing kind is a 400 naming the valid kinds, so
	// the endpoint is self-documenting instead of answering 200 {"ok":false,
	// "detail":"unknown provider"}. (A known kind with no URL still gets a
	// 200 {"ok":false} — that is "the test ran, nothing configured", which
	// the UI displays as a hint, not an error.)
	var req struct {
		Kind string `json:"kind"`
	}
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := decodeJSONBody(dec, &req); err != nil {
		code, msg := requestBodyErr(err)
		respondWithError(w, code, msg)
		return
	}
	if _, ok := providerByKey(strings.TrimSpace(req.Kind)); !ok {
		var valid []string
		for _, p := range providerList {
			valid = append(valid, p.Kind)
		}
		respondWithError(w, http.StatusBadRequest,
			fmt.Sprintf("unknown alert provider %q (valid: %s)", req.Kind, strings.Join(valid, ", ")))
		return
	}
	// A test against a hanging SMTP relay runs up to the SMTP transport
	// budget (~15s), which plus the pre-flight reads can graze the 30s
	// server WriteTimeout: extend this connection's write deadline the way
	// handleUpdate does, so the response lands instead of a broken pipe.
	// Best-effort: the controller is never nil; a dropped error just leaves the server default write deadline standing.
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Now().Add(45 * time.Second))
	// pass the TRIMMED kind (the lookup above trims; a raw padded
	// kind would not match the provider inside TestWebhook).
	ok, detail := s.probeWorker.TestWebhook(r.Context(), strings.TrimSpace(req.Kind))
	respondWithJSON(w, http.StatusOK, map[string]any{
		"ok":     ok,
		"detail": detail,
	})
}
