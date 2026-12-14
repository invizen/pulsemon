package main

import (
	"context"
	"log"
	"net/http"
	"net/url"
	"os"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"
)

// updateCheckResult is the cached outcome of a GitHub releases lookup.
// It is served from memory for updateCheckTTL to avoid hammering the
// GitHub API on every poll cycle.
type updateCheckResult struct {
	Running   string `json:"running"`
	Latest    string `json:"latest"`
	Available bool   `json:"available"`
	URL       string `json:"url"`
	CheckedAt string `json:"checked_at"`
	// Disabled is true when PULSEMON_DISABLE_UPDATE_CHECK=1 silenced the
	// check: no upstream call was made and none will be.
	Disabled bool `json:"disabled,omitempty"`
	// Cached is true when the response was served from the last known
	// result while the GitHub check was failing (stale-but-useful), as
	// opposed to a fresh-lookup success.
	Cached bool `json:"cached,omitempty"`
}

var (
	// updateCheckMu guards the four state vars below ONLY — it is never
	// held across the network fetch. The fetch itself is single-flighted
	// by updateCheckFlight: concurrent cache misses coalesce into ONE
	// upstream call (a mutex-across-fetch would serialize every poll
	// behind one 10s miss AND race updateCheckAttemptAt, whose throttle
	// read happens before the lock).
	updateCheckMu     sync.Mutex
	updateCheckCached *updateCheckResult
	updateCheckAt     time.Time
	// updateCheckAttemptAt is the time of the last fetchRelease ATTEMPT
	// (success or failure). It drives the ?refresh=1 throttle: unlike
	// updateCheckAt (the last SUCCESS, which ages the stale entry and never
	// advances on a failure), a failed attempt must also count, or an outage
	// would let ?refresh=1 keep forcing GitHub calls.
	updateCheckAttemptAt time.Time
	updateCheckTTL       = 30 * time.Minute
	// updateCheckRefreshMinInterval is the minimum time between two GitHub
	// fetches forced by ?refresh=1. Without it, an authenticated user (or
	// anyone on the LAN when auth is off) can spam the check: every
	// ?refresh=1 bypasses the 30-min cache and forces a fetch, walking
	// straight into GitHub's 60 req/hour unauthenticated limit. A refresh
	// younger than this is ignored and served from the cache like a normal
	// poll. 60s keeps an explicit "check now" useful while bounding forced
	// calls to one per minute.
	updateCheckRefreshMinInterval = 60 * time.Second
	// How long a failed check suppresses new GitHub calls. Without this,
	// every 5s dashboard poll during an outage re-hits the API and walks
	// into a secondary rate limit, making the failure sticky.
	updateCheckFailed  bool
	updateCheckFailTTL = 1 * time.Minute

	updateCheckFlight singleflight.Group
)

// handleUpdateCheck reports whether a newer release is available on
// GitHub. It reuses fetchRelease + newerRelease from update.go so the
// version-comparison logic stays in one place.
//
// Caching: successes are served from memory for updateCheckTTL; failures
// are suppressed for updateCheckFailTTL, and while suppressed the last
// known result is served as stale instead of erroring — a transient GitHub
// outage must not blank the version pill or hammer the API. With no cached
// result at all, a failure is a 503. Only a fresh success overwrites the
// cached result (the stale response carries cached:true).
//
// ?refresh=1 forces a fresh lookup, but only when the last fetch attempt
// was at least updateCheckRefreshMinInterval ago; a fresher refresh is
// ignored and served from the cache like a normal poll, so the endpoint
// cannot be used to hammer the GitHub API.
//
// Locking: updateCheckMu guards state only (microseconds); responses are
// written outside it, and concurrent misses coalesce on the singleflight
// fetch, so a slow upstream blocks at most one goroutine per flight —
// cached-hit polls sail past untouched.
func (s *Server) handleUpdateCheck(w http.ResponseWriter, r *http.Request) {
	// PULSEMON_DISABLE_UPDATE_CHECK=1 silences the only routine outbound
	// call-home: the endpoint answers a canned no-update result (zero
	// network) so the dashboard pill goes quiet. Operator-initiated paths
	// (CLI `pulsemon update-check` / `update`) are unaffected.
	if os.Getenv("PULSEMON_DISABLE_UPDATE_CHECK") == "1" {
		respondWithJSON(w, http.StatusOK, updateCheckResult{Running: Version, Disabled: true})
		return
	}
	refresh := r.URL.Query().Get("refresh") == "1"

	updateCheckMu.Lock()
	if refresh && time.Since(updateCheckAttemptAt) < updateCheckRefreshMinInterval {
		refresh = false
	}
	// Failure suppression: while a recent ATTEMPT failed, serve the last
	// known result as stale — or a 503 when there is none — WITHOUT
	// touching GitHub. The window is measured from updateCheckAttemptAt
	// (set at flight start, so it advances on failures), NOT from
	// updateCheckAt (the last SUCCESS): once the 30-minute cache has
	// expired, the success age is always ≥ updateCheckTTL, and the old
	// `time.Since(updateCheckAt) < updateCheckFailTTL` test was dead code
	// — every 5s dashboard poll re-fetched during an outage, walking into
	// GitHub's 60 req/hour limit. Cold-cache failures set the flag too
	// (the flight below), so an outage from first boot cannot hammer the
	// API either.
	if !refresh && updateCheckFailed && time.Since(updateCheckAttemptAt) < updateCheckFailTTL {
		if updateCheckCached != nil {
			res := *updateCheckCached
			res.Cached = true
			updateCheckMu.Unlock()
			respondWithJSON(w, http.StatusOK, res)
			return
		}
		updateCheckMu.Unlock()
		respondWithError(w, http.StatusServiceUnavailable, "update check failed (upstream unreachable); try again later")
		return
	}
	var res updateCheckResult
	if updateCheckCached != nil {
		res = *updateCheckCached
		age := time.Since(updateCheckAt)
		if !refresh && age < updateCheckTTL {
			updateCheckMu.Unlock()
			respondWithJSON(w, http.StatusOK, res)
			return
		}
	}
	updateCheckMu.Unlock()

	// Miss (or an honored refresh): coalesce on ONE upstream fetch. The
	// flight updates state under the lock at attempt and completion; the
	// returned outcome is what every joining caller serves.
	// A hung upstream fetch must not outlive server shutdown: thread the
	// server-lifetime context (cancelled at shutdown) into the flight —
	// the field defaults to context.Background(), and the nil guard keeps
	// directly-constructed test servers safe.
	// History: docs/DECISIONS.md -> m-batch-20261214-m31-checkctx.
	sctx := s.shutdownCtx
	if sctx == nil {
		sctx = context.Background()
	}
	v, _, _ := updateCheckFlight.Do("latest", func() (any, error) {
		updateCheckMu.Lock()
		updateCheckAttemptAt = time.Now()
		updateCheckMu.Unlock()

		client := newUpdaterClient(10 * time.Second)
		rel, err := fetchRelease(sctx, client, "latest")

		updateCheckMu.Lock()
		defer updateCheckMu.Unlock()
		if err != nil {
			// The raw error can name upstream URLs, the resolver, or proxy
			// config — details belong in the log, not the response body
			// (same contract as respondInternal).
			log.Printf("update check: %v", err)
			updateCheckFailed = true // CACHED and cold-cache failures both
			// back off: the suppression window is measured from
			// updateCheckAttemptAt (set at flight start), so the flag
			// alone is enough — a cold outage must not re-fetch on every
			// 5s poll.
			if updateCheckCached != nil {
				out := *updateCheckCached
				out.Cached = true
				return out, nil
			}
			return nil, nil // no cache to fall back on: caller answers 503
		}
		latest := rel.TagName
		out := updateCheckResult{
			Running:   Version,
			Latest:    latest,
			Available: newerRelease(latest, Version),
			URL:       "https://github.com/invizen/pulsemon/releases/tag/" + url.PathEscape(latest),
			CheckedAt: time.Now().UTC().Format(time.RFC3339),
		}
		updated := out
		updateCheckCached = &updated
		updateCheckAt = time.Now()
		updateCheckFailed = false
		return out, nil
	})

	if v == nil {
		respondWithError(w, http.StatusServiceUnavailable, "update check failed (upstream unreachable); try again later")
		return
	}
	respondWithJSON(w, http.StatusOK, v.(updateCheckResult))
}
