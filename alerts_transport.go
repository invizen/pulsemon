package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	neturl "net/url"
	"os"
	"pulsemon/internal/store"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// resolveDestsGet turns raw provider settings into delivery destinations
// (Enabled/HasURL/URL/chat_id), every key evaluated fail-loud through get:
// a real read failure aborts the load and the caller keeps the previous
// snapshot — swallowing one key let a transient lock silently DROP a
// provider from an installed snapshot (the half-read state the snapshot
// design forbids). (The old resolveDestinationsFromDB wrapper had no
// callers and was removed.)
func resolveDestsGet(get settingGet) ([]dest, error) {
	var dests []dest
	for _, p := range providerList {
		en, err := p.enabledGet(get)
		if err != nil {
			return nil, err
		}
		hu, err := p.hasURLGet(get)
		if err != nil {
			return nil, err
		}
		if !en || !hu {
			continue
		}
		// p.URLField, NOT p.Kind + "_url": SMTP's value lives in
		// "smtp_host", and a "smtp_url" lookup returns "" for every real
		// SMTP config — silently skipping email (see resolveDestinations).
		url, err := get(p.URLField)
		if err != nil {
			return nil, err
		}
		if url == "" && p.EnvFallback != "" {
			url = alertEnv(p.EnvFallback)
		}
		if url == "" {
			continue
		}
		var chatID string
		if p.Kind == "telegram" {
			// Resolved up front, error-aware: a transient DB lock must
			// fail the load (and keep the previous snapshot), never post
			// an empty chat_id (Telegram 400).
			chatID, err = get("telegram_chat_id")
			if err != nil {
				return nil, err
			}
			if chatID == "" {
				// Missing chat_id means this provider is not configured
				// yet — skip it, but keep the other providers (the old
				// `return nil, err` aborted the whole loop on an empty
				// chat_id and dropped every other configured provider).
				continue
			}
		}
		d := dest{p: p, url: url, chatID: chatID}
		if p.Kind == "smtp" {
			// The full mail config resolves here with the URL/chat_id
			// (one bulk read, fail-loud): delivery then performs ZERO
			// settings reads. A live smtpConfig() doing 7 swallow-to-""
			// GetSetting calls per send would let a transient lock degrade into
			// "not configured", which the retry loop skips as permanent.
			cfg, err := smtpConfigFromGet(get)
			if err != nil {
				return nil, err
			}
			d.smtp = &cfg
		}
		dests = append(dests, d)
	}
	return dests, nil
}

type providerMeta struct {
	Kind        string // settings key prefix: google_chat, discord
	Label       string // display name
	URLField    string // JSON field the settings payload uses
	Placeholder string // input placeholder
	EnvFallback string // env var that supplies a URL when the dashboard one is empty ("") = none
	// The canonical predicates take a settingGet so each provider's
	// enabled/has-URL logic lives in EXACTLY ONE place and can be
	// evaluated fail-loud against any read source: the bulk-map adapter
	// (snapshot load + settings GET) or db.GetSettingErr (TestWebhook).
	// The bool, GetSetting-swallowing predicate twins survive only as free
	// functions for the test suite; production reads all go through these.
	enabledGet func(get settingGet) (bool, error)
	hasURLGet  func(get settingGet) (bool, error)
}

// settingGet reads one settings key. Contract: absent key is ("", nil);
// a read FAILURE is ("", err) and must abort the caller's evaluation —
// "unset" and "read failed" must never look the same on the alert paths
// (the fail-loud settings-read contract).
type settingGet = func(key string) (string, error)

// getAllSettings is the bulk-load seam (test seam): the snapshot load
// and the settings GET payload evaluate
// every provider key from ONE consistent settings-table read.
var getAllSettings = func(db *store.Store) (map[string]string, error) { return db.GetAllSettings() }

// getAllSettingsCtx is the ctx-carrying twin of getAllSettings (same seam
// pattern, injectable for pins): TestWebhook reads ONE snapshot through it
// so a transient lock surfaces as a database error on every field at once.
// History: docs/DECISIONS.md -> m-batch-20261214-m19-testwebhook-snapshot.
var getAllSettingsCtx = func(db *store.Store, ctx context.Context) (map[string]string, error) {
	return db.GetAllSettingsCtx(ctx)
}

// alertEnv reads an alert-provider environment fallback without allowing
// surrounding whitespace to become part of a URL or make a blank value look
// configured. History: docs/DECISIONS.md -> n4-alert-transport-hardening.
func alertEnv(key string) string {
	return strings.TrimSpace(os.Getenv(key))
}

var providerList = []providerMeta{
	{
		Kind: "google_chat", Label: "Google Chat", URLField: "google_chat_url",
		Placeholder: "https://chat.googleapis.com/v1/spaces/…/messages?key=…",
		EnvFallback: "GOOGLE_CHAT_WEBHOOK_URL",
		enabledGet:  chatEnabledGet,
		hasURLGet:   chatHasURLGet,
	},
	{
		Kind: "discord", Label: "Discord", URLField: "discord_url",
		Placeholder: "https://discord.com/api/webhooks/…/…",
		EnvFallback: "",
		enabledGet:  flagEnabledGet("discord"),
		hasURLGet:   flagHasURLGet("discord"),
	},
	{
		Kind: "telegram", Label: "Telegram", URLField: "telegram_url",
		Placeholder: "https://api.telegram.org/bot<TOKEN>/sendMessage",
		EnvFallback: "",
		enabledGet:  flagEnabledGet("telegram"),
		hasURLGet:   telegramHasURLGet,
	},
	{
		Kind: "smtp", Label: "Email (SMTP)", URLField: "smtp_host",
		Placeholder: "smtp.example.com",
		EnvFallback: "",
		enabledGet:  smtpEnabledGet,
		hasURLGet:   smtpHasURLGet,
	},
}

func providerByKey(kind string) (providerMeta, bool) {
	for _, p := range providerList {
		if p.Kind == kind {
			return p, true
		}
	}
	return providerMeta{}, false
}

// chatEnabledGet: google_chat's legacy default. Explicitly enabled ("1")
// wins; explicitly disabled ("0") wins; with no flag, a present URL
// (dashboard or env) keeps it active so an upgrade changes nothing. Fresh
// install: no URL, no flag → off. (The swallow-to-"" twins the test suite
// uses live in settings_test.go — every
// production read uses these *Get predicates so a settings read failure
// aborts the caller instead of reading as "provider unset", closing the
// Enabled/HasURL half of the chat_id read-error class.)
func chatEnabledGet(get settingGet) (bool, error) {
	v, err := get("google_chat_enabled")
	if err != nil {
		return false, err
	}
	switch v {
	case "1":
		return true, nil
	case "0":
		return false, nil
	}
	return chatHasURLGet(get)
}

// chatHasURLGet: the dashboard URL, falling back to the
// GOOGLE_CHAT_WEBHOOK_URL env (the pre-multi-provider mechanism, kept
// working).
func chatHasURLGet(get settingGet) (bool, error) {
	v, err := get("google_chat_url")
	if err != nil {
		return false, err
	}
	if v != "" {
		return true, nil
	}
	return alertEnv("GOOGLE_CHAT_WEBHOOK_URL") != "", nil
}

// flagEnabledGet / flagHasURLGet: a generic provider — explicit "1" flag
// and a non-empty URL. No env fallback, no legacy default. Built as
// closures over the provider kind so each entry is self-contained.
func flagEnabledGet(kind string) func(settingGet) (bool, error) {
	return func(get settingGet) (bool, error) {
		v, err := get(kind + "_enabled")
		return v == "1", err
	}
}

func flagHasURLGet(kind string) func(settingGet) (bool, error) {
	return func(get settingGet) (bool, error) {
		v, err := get(kind + "_url")
		return v != "", err
	}
}

// telegramHasURLGet: Telegram needs BOTH the bot endpoint and a chat_id
// to deliver; a URL alone can't reach anyone.
func telegramHasURLGet(get settingGet) (bool, error) {
	u, err := get("telegram_url")
	if err != nil {
		return false, err
	}
	c, err := get("telegram_chat_id")
	if err != nil {
		return false, err
	}
	return u != "" && c != "", nil
}

// providerStatus is the per-provider read the settings API returns to the
// dashboard.
type providerStatus struct {
	Kind    string            `json:"kind"`
	Enabled bool              `json:"enabled"`
	HasURL  bool              `json:"has_url"`
	URL     string            `json:"url"` // masked; empty when none
	Source  string            `json:"source"`
	Extra   map[string]string `json:"extra,omitempty"` // non-secret fields (e.g. telegram chat_id)
}

// providerExtraGet returns a provider's non-secret, non-URL fields for the
// dashboard to pre-fill. chat_id is not a credential — the token lives in
// the masked URL — so it is returned in the clear. Reads go through the
// settingGet contract (see providerMeta): every read is fail-loud, and
// the fixed slice order keeps the read order deterministic.
func providerExtraGet(p providerMeta, get settingGet) (map[string]string, error) {
	if p.Kind == "telegram" {
		cid, err := get("telegram_chat_id")
		if err != nil {
			return nil, err
		}
		if cid != "" {
			return map[string]string{"chat_id": cid}, nil
		}
	}
	if p.Kind == "smtp" {
		extra := map[string]string{}
		for _, kf := range [][2]string{
			{"smtp_port", "port"}, {"smtp_from", "from"}, {"smtp_to", "to"},
			{"smtp_username", "username"}, {"smtp_tls_mode", "tls_mode"},
		} {
			v, err := get(kf[0])
			if err != nil {
				return nil, err
			}
			if v != "" {
				extra[kf[1]] = v
			}
		}
		// The password is never returned in the clear. A stored password is
		// surfaced as a fixed mask ("••••••••") so the UI knows the field is
		// filled; the save path treats the mask as "unchanged" and omits it.
		pw, err := get("smtp_password")
		if err != nil {
			return nil, err
		}
		if pw != "" {
			extra["password"] = "••••••••"
		}
		if len(extra) > 0 {
			return extra, nil
		}
	}
	return nil, nil
}

// providerStatuses builds the per-provider view for the settings API.
// Every key comes from ONE bulk settings read and every read is fail-loud —
// settingsPayload() aborts on a transient DB failure for its own fields via
// GetSettingErr — a swallowed provider read here would answer 200 with
// providers claiming enabled:false/has_url:false, a payload the settings PUT
// can echo back and write.
func (pw *ProbeWorker) providerStatuses() ([]providerStatus, error) {
	m, err := getAllSettings(pw.db)
	if err != nil {
		return nil, err
	}
	return providerStatusesFrom(m)
}

// providerStatusesFrom is the read-free core of providerStatuses: it reads
// every provider's fields from an ALREADY-FETCHED settings map so a
// settings GET can reuse its single GetAllSettings snapshot instead of
// issuing a second bulk read.
func providerStatusesFrom(m map[string]string) ([]providerStatus, error) {
	get := func(k string) (string, error) { return m[k], nil }
	out := []providerStatus{}
	for _, p := range providerList {
		// p.URLField is the canonical read (SMTP's display "URL" is
		// smtp_host, which the providerList literal already declares).
		url := m[p.URLField]
		source := "none"
		if url != "" {
			source = "dashboard"
		} else if p.EnvFallback != "" && alertEnv(p.EnvFallback) != "" {
			url = alertEnv(p.EnvFallback)
			source = "env"
		}
		en, err := p.enabledGet(get)
		if err != nil {
			return nil, err
		}
		hu, err := p.hasURLGet(get)
		if err != nil {
			return nil, err
		}
		extra, err := providerExtraGet(p, get)
		if err != nil {
			return nil, err
		}
		out = append(out, providerStatus{
			Kind:    p.Kind,
			Enabled: en,
			HasURL:  hu,
			URL:     webhookMasked(url),
			Source:  source,
			Extra:   extra,
		})
	}
	return out, nil
}

// deliveryOutcome is the tri-state result of delivering one alert.
// A bare bool erased the permanent-vs-transient classification that
// postJSON and sendSMTPWithRetry already make (SMTP 535/550, HTTP 3xx and
// non-429 4xx are permanent), so every outer retry loop re-sent a
// credential/URL failure that cannot succeed — a ~1-minute fail2ban /
// account-lockout factory per sensor.
//
//   - deliveryOK: delivered — at least one provider accepted it, or none is
//     configured / the storm summary carries it (any-success-delivery-policy
//     is unchanged: one success IS delivered).
//   - deliveryRetryable: every provider failed and at least one failure was
//     transient (network error, 429, 5xx, FIFO drop, shutdown abort).
//   - deliveryPermanent: every provider failed permanently; retrying cannot
//     help until the operator fixes the config.
//
// Outer retries fire ONLY on deliveryRetryable, and never once stopCtx is
// cancelled (shouldRetryDelivery).
type deliveryOutcome int

const (
	deliveryOK deliveryOutcome = iota
	deliveryRetryable
	deliveryPermanent
)

func (o deliveryOutcome) String() string {
	switch o {
	case deliveryOK:
		return "ok"
	case deliveryRetryable:
		return "retryable"
	default:
		return "permanent"
	}
}

// combineOutcomes folds the per-provider outcomes under the any-success
// policy: OK if any succeeded or there were none; else Retryable if any
// failure was transient; else Permanent.
func combineOutcomes(outs []deliveryOutcome) deliveryOutcome {
	if len(outs) == 0 {
		return deliveryOK
	}
	retry := false
	for _, o := range outs {
		switch o {
		case deliveryOK:
			return deliveryOK
		case deliveryRetryable:
			retry = true
		}
	}
	if retry {
		return deliveryRetryable
	}
	return deliveryPermanent
}

// shouldRetryDelivery is the single outer-retry gate: only a transient
// failure, and never during shutdown (a retry goroutine would only hold
// alertWG and burn DrainAlerts' pre-drain budget).
func (pw *ProbeWorker) shouldRetryDelivery(o deliveryOutcome) bool {
	return o == deliveryRetryable && pw.stopCtx.Err() == nil
}

// permanentDeliveryError marks a postJSON failure that retrying cannot fix
// (redirect, non-429 4xx). Error() is the wrapped message unchanged.
type permanentDeliveryError struct{ error }

func (e *permanentDeliveryError) Unwrap() error { return e.error }

// outcomeOfPost classifies a postJSON result.
func outcomeOfPost(err error) deliveryOutcome {
	if err == nil {
		return deliveryOK
	}
	var pe *permanentDeliveryError
	if errors.As(err, &pe) {
		return deliveryPermanent
	}
	return deliveryRetryable
}

// sendWebhook delivers one alert to every active provider and reports
// the deliveryOutcome. The delivery is queued on the sensor's alertGate
// FIFO so one sensor's alerts run strictly in launch order (a retried
// "error" must never land after that sensor's "recovered" alert — the chat's
// last word must match its current state), and the caller blocks until it
// finishes (tracked in alertWG, so DrainAlerts sees true completion).
func (pw *ProbeWorker) sendWebhook(id, name, target, oldState, state string, rttMs float64, reAlert bool) deliveryOutcome {
	// Storm budget: over-budget alerts coalesce into the storm summary
	// (reports "delivered" — the summary carries it, the caller schedules no
	// retry). Every direction — transition, recovery, re-alert — rides its
	// OWN budget: the old uncoalesced re-alert fan-out during a sustained
	// outage outlived the provider concurrency caps (the 10s/15s transport
	// deadlines start BEFORE acquiring them) and backdated into a retry
	// herd. History: docs/DECISIONS.md → c5-realert-storm-coalescing.
	if !pw.stormAdmit(id, name, target, oldState, state, rttMs, reAlert) {
		return deliveryOK
	}
	done := make(chan deliveryOutcome, 1)
	// the JOB holds its own alertWG count from enqueue until the
	// consumer finishes it. The caller's count releases on stopCtx while
	// the job may still be queued or unwinding, so without this the
	// cleanup drain could report "deliveries drained" with deliveries
	// still in flight. The Add is never a zero-counter Add concurrent
	// with Wait: every production sendWebhook caller runs inside a
	// launchAlert goroutine (probe.go doProbe, alerts_state.go retries),
	// which holds a count until sendWebhook returns — the same reasoning
	// as the storm-arm Add (TestStormFlushTrackedByAlertWG).
	pw.alertWG.Add(1)
	if !pw.enqueueAlert(id, func() {
		defer pw.alertWG.Done()
		// Guarantee a `done` value even if the delivery panics: a skipped
		// send would park this caller on `<-done` forever and leak its
		// alertWG count; the buffer-1 channel makes the defer exact (the
		// normal send fills it, on panic the defer is the sole writer).
		defer func() {
			select {
			case done <- deliveryRetryable:
			default:
			}
		}()
		done <- pw.sendWebhookDeliver(id, name, target, oldState, state, rttMs, reAlert)
	}) {
		// FIFO full (provider degradation): dropped, not delivered — report
		// retryable so the caller schedules its 1-minute retry.
		pw.alertWG.Done() // the job never ran — release its count
		return deliveryRetryable
	}
	select {
	case out := <-done:
		return out
	case <-pw.stopCtx.Done():
		// Shutdown began before the FIFO reached this job: abort the wait so
		// this caller releases its alertWG count (no full-backstop park).
		// Retryable by classification; shouldRetryDelivery drops it because
		// stopCtx is cancelled.
		return deliveryRetryable
	}
}

// dest is one configured provider with its resolved URL (a webhook POST
// target, or the SMTP host for the smtp kind). chatID carries the
// Telegram chat_id, resolved in resolveDestinations with the same
// error-awareness as the URL: a live re-read in the delivery goroutine
// via the swallow-to-"" GetSetting would post an empty chat_id (Telegram
// 400) on a transient DB lock at delivery time — fatal on the
// storm-summary path, which has no retry.
type dest struct {
	p      providerMeta
	url    string
	chatID string      // telegram only; "" for every other kind
	smtp   *smtpConfig // smtp kind only, resolved at snapshot load; nil elsewhere
}

// resolveDestinations returns the active, configured providers with their
// URLs (and, for telegram, the chat_id) from the settings SNAPSHOT. It is
// lock-free: the destinations are resolved at snapshot-load time (worker
// start + every PUT /api/settings commit), so the delivery path performs
// ZERO settings reads. ok is always true — the snapshot is never nil (a
// default is stored before the first load), so there is no "unreadable"
// state to report. The delivery job calls it through the deliverDestinations
// seam so the panic-recovery test can force a job-level panic.
func (pw *ProbeWorker) resolveDestinations() ([]dest, bool) {
	return pw.alertSettings().dests, true
}

// deliverDestinations is the seam the delivery job uses to resolve
// destinations; a var so the panic-recovery test
// (TestSendWebhookReturnsOnPanickedJob)
// can force a JOB-LEVEL panic in sendWebhookDeliver — the done-channel
// guarantee — independent of the per-provider recovers. Production is a
// plain snapshot read.
var deliverDestinations = func(pw *ProbeWorker) ([]dest, bool) { return pw.resolveDestinations() }

// sendWebhookDeliver delivers one alert to every active provider IN
// PARALLEL (a slow endpoint must not delay the others) and reports whether
// it was delivered: deliveryOK when at least one provider accepted it, or
// when none is configured (there is nothing to retry); otherwise every
// configured provider failed after its own retries — deliveryRetryable if
// any failure was transient (the caller may schedule another attempt),
// deliveryPermanent if all were permanent (it must not).
func (pw *ProbeWorker) sendWebhookDeliver(id, name, target, oldState, state string, rttMs float64, reAlert bool) deliveryOutcome {
	// This job may have waited on the sensor's FIFO behind a slow or
	// retrying delivery. Maintenance, silent time, or canary path-down can
	// begin in that gap, so re-check before resolving or fanning out.
	// Silenced means consumed, not retryable: retrying would only deliver
	// the alert after the silence window has passed.
	if !pw.alertsEnabled() {
		// DND-only swallow of a FIRST delivery: hand it off for the
		// exit-edge replay (dnd-queued-transition-handoff). Re-alerts
		// are repeats of an already-delivered transition — no replay.
		if !reAlert {
			pw.handoffSilentDrops([]string{id}, state == "error")
		}
		return deliveryOK
	}
	// Resolve every provider destination from the SNAPSHOT before
	// delivering anything: a transient DB lock can no longer make every
	// provider look unset and the alert silently dropped (the old
	// swallow-to-"" GetSetting). Resolving up front also means no provider
	// has fired yet when we bail.
	dests, ok := deliverDestinations(pw)
	if !ok {
		// The snapshot is never nil in practice, so this is defensive: an
		// empty/unreadable destination list must be reported as NOT
		// delivered so the caller can retry — never "delivered" on an
		// empty provider list.
		log.Printf("alert: provider list unreadable — alert not delivered")
		return deliveryRetryable
	}
	var wg sync.WaitGroup
	// Pre-filled Retryable: a provider goroutine that panics never writes
	// its slot, and a panic is treated like the old false (retry).
	outs := make([]deliveryOutcome, len(dests))
	for i := range outs {
		outs[i] = deliveryRetryable
	}
	for i, d := range dests {
		wg.Add(1)
		go func(i int, d dest) {
			defer wg.Done()
			defer alertPanicRecovered("deliver-" + d.p.Kind)
			outs[i] = pw.deliverOne(d, name, target, oldState, state, rttMs, reAlert)
		}(i, d)
	}
	wg.Wait()
	return combineOutcomes(outs)
}

// deliverSystemAlert delivers a worker-level system alert (no sensor) to
// every active provider IN PARALLEL, reusing the per-provider transport
// (deliverOne + cards) but NOT the sensor-status gates: no storm admission
// (one alert per episode is not storm material), no alertsEnabled check
// (DND/canary/maintenance mute sensor flake, not storage failure — the
// probe-write-fail-alert decision), and no per-sensor FIFO (there is no
// sensor). Outcome semantics match sendWebhookDeliver.
// History: docs/DECISIONS.md → probe-write-fail-alert-direct.
func (pw *ProbeWorker) deliverSystemAlert(name, target, oldState, state string) deliveryOutcome {
	dests, ok := deliverDestinations(pw)
	if !ok {
		log.Printf("alert: provider list unreadable — system alert not delivered")
		return deliveryRetryable
	}
	var wg sync.WaitGroup
	outs := make([]deliveryOutcome, len(dests))
	for i := range outs {
		outs[i] = deliveryRetryable
	}
	for i := range dests {
		d := dests[i]
		wg.Add(1)
		go func(i int, d dest) {
			defer wg.Done()
			defer alertPanicRecovered("deliver-system-" + d.p.Kind)
			outs[i] = pw.deliverOne(d, name, target, oldState, state, 0, false)
		}(i, d)
	}
	wg.Wait()
	return combineOutcomes(outs)
}

// deliverOne sends one alert to one provider and reports success. The dest
// carries everything resolved up front in resolveDestinations (URL and, for
// telegram, the chat_id) — deliverOne must not re-read settings live: a
// transient DB lock at delivery time would otherwise degrade into a
// half-configured payload
func (pw *ProbeWorker) deliverOne(d dest, name, target, oldState, state string, rttMs float64, reAlert bool) deliveryOutcome {
	p, url := d.p, d.url
	switch p.Kind {
	case "google_chat":
		card := cardFor(oldState, state, name, target, rttMs)
		if reAlert {
			card = cardForRe(state, name, target, rttMs)
		}
		return outcomeOfPost(pw.postJSON(url, map[string]any{"text": card}))
	case "discord":
		card := discordCard(oldState, state, name, target, rttMs)
		if reAlert {
			card = discordCardRe(state, name, target, rttMs)
		}
		// allowed_mentions.parse = []: never let
		// card text trigger role/user mentions — a sensor named
		// "@everyone" would otherwise mass-ping the channel. Pairs with
		// discordMentionSafe, which covers clients that ignore the field.
		return outcomeOfPost(pw.postJSON(url, map[string]any{
			"content":          card,
			"allowed_mentions": map[string]any{"parse": []string{}},
		}))
	case "telegram":
		card := telegramCard(oldState, state, name, target, rttMs)
		if reAlert {
			card = telegramCardRe(state, name, target, rttMs)
		}
		// d.chatID was resolved up front in resolveDestinations (see
		// dest): a live re-read here would map a transient DB lock to ""
		// and Telegram would 400 the message.
		return outcomeOfPost(pw.postJSON(url, map[string]any{
			"chat_id":    d.chatID,
			"text":       card,
			"parse_mode": "HTML",
		}))
	case "smtp":
		// SMTP is not a webhook POST — it dials the mail server. The url
		// variable is the host here (URLField: smtp_host); delivery is a
		// plain-text email via sendSMTP.
		subject := smtpSubject(oldState, state)
		body := smtpBody(oldState, state, name, target, rttMs)
		if reAlert {
			subject = smtpSubject(state, state) + " (re-alert)"
			body = smtpBodyRe(state, name, target, rttMs)
		}
		if d.smtp == nil {
			log.Printf("smtp alert to %s: dest carries no resolved config", logSafe(url))
			return deliveryPermanent
		}
		return pw.sendSMTPWithRetry(*d.smtp, url, subject, body)
	}
	return deliveryPermanent // unknown provider kind: nothing to retry
}

// sendSMTPWithRetry delivers via sendSMTPWith, retrying transient failures
// through the shared retry loop. A configuration gap, a local config
// verdict, and a permanent 5xx refusal (535 auth, 550, 554) cannot
// succeed on retry — a 535 re-hit is a fail2ban/lockout factory. SMTP has
// no Retry-After: 0 keeps the fixed alertRetryDelays. Used by BOTH the
// single-sensor delivery path and the coalesced storm summary
// (deliverStormSummary must not call sendSMTPWith directly — it would,
// silently dropping the retry path and misreporting storm-retry behavior).
func (pw *ProbeWorker) sendSMTPWithRetry(cfg smtpConfig, url, subject, body string) deliveryOutcome {
	permanent := false
	err := pw.retryAlert(func() (bool, time.Duration, error) {
		err := pw.sendSMTPWith(pw.stopCtx, cfg, subject, body)
		if err != nil && (errors.Is(err, errSMTPNotConfigured) || errors.Is(err, errSMTPPermanentConfig) || smtpPermanent(err)) {
			permanent = true
			return false, 0, err
		}
		return err != nil, 0, err
	})
	if err != nil {
		log.Printf("smtp alert to %s: %v", logSafe(url), logSafe(err.Error())) // log-forging guard
		if permanent {
			return deliveryPermanent
		}
		return deliveryRetryable
	}
	return deliveryOK
}

// TestWebhook sends a test message to ONE provider and reports whether it
// accepted it. kind is required (the dashboard tests the provider whose URL
// is being verified). ctx bounds the POST (the handler passes r.Context(),
// so an abandoned dashboard request aborts the delivery at its next read
// instead of holding the client's 10s timeout).
func (pw *ProbeWorker) TestWebhook(ctx context.Context, kind string) (bool, string) {
	p, ok := providerByKey(kind)
	if !ok {
		return false, "unknown provider"
	}
	// ONE context-carrying snapshot for every field this test reads
	// (provider URL, telegram chat_id, SMTP gate + config): per-key
	// reads could tear against a concurrent PUT /api/settings (url from
	// before the write, chat_id after it) and drop ctx; a transient DB
	// lock must still surface as a database error, not masquerade as
	// "no <provider> webhook URL configured" (the swallow-to-""
	// contract). p.URLField, not p.Kind+"_url": SMTP's value lives in
	// smtp_host (url is unused for SMTP — the smtp branch below uses
	// p.hasURLGet gate + sendSMTP).
	// History: docs/DECISIONS.md -> m-batch-20261214-m19-testwebhook-snapshot.
	m, err := getAllSettingsCtx(pw.db, ctx)
	if err != nil {
		return false, "database error reading provider settings"
	}
	get := func(k string) (string, error) { return m[k], nil }
	url := m[p.URLField]
	if url == "" && p.EnvFallback != "" {
		url = alertEnv(p.EnvFallback)
	}
	var smtpCfg smtpConfig
	if p.Kind == "smtp" {
		// SMTP has no URL field: the snapshot resolves the gate
		// (smtpHasURL: host+sender+recipient) and the send config
		// together — one read, no half-read across the gate and a
		// second per-key read.
		gate, err := p.hasURLGet(get)
		if err != nil {
			return false, "database error reading provider settings"
		}
		if !gate {
			return false, "no SMTP host and recipient configured"
		}
		smtpCfg, err = smtpConfigFromGet(get)
		if err != nil {
			return false, "database error reading provider settings"
		}
	} else if url == "" {
		return false, "no " + p.Label + " webhook URL configured"
	}
	// map[string]any, not map[string]string: the discord payload nests
	// allowed_mentions — the test-alert body must be
	// structurally identical to the production delivery payloads
	// (deliverOne / deliverStormSummary), so the test button verifies the
	// exact shape the real alerts send.
	var body map[string]any
	if p.Kind == "discord" {
		body = map[string]any{
			"content":          "✅ **pulsemon: test alert**\nSensor: settings · Target: webhook-verify · State: **test** — your Discord webhook works.",
			"allowed_mentions": map[string]any{"parse": []string{}},
		}
	} else if p.Kind == "telegram" {
		// chat_id from the same snapshot as the URL — no second read,
		// no torn pair, no dropped ctx.
		chatID := m["telegram_chat_id"]
		// an empty chat_id would POST to Telegram and 400 — surface it
		// as "not configured" instead of a cryptic provider error.
		if strings.TrimSpace(chatID) == "" {
			return false, "telegram chat_id not configured"
		}
		body = map[string]any{
			"chat_id":    chatID,
			"text":       "✅ <b>pulsemon: test alert</b>\n<b>Sensor:</b> settings · <b>Target:</b> webhook-verify · <b>State:</b> <b>test</b> — your Telegram bot works.",
			"parse_mode": "HTML",
		}
	} else if p.Kind == "smtp" {
		// SMTP test: send a real email (no JSON body). Returns after the
		// protocol round-trip, not the shared http.Client path below.
		subject := "✅ pulsemon: test alert"
		bodyTxt := "✅ pulsemon: test alert\nSensor: settings\nTarget: webhook-verify\nState: test — your SMTP relay works."
		if err := pw.sendSMTPWith(ctx, smtpCfg, subject, bodyTxt); err != nil {
			return false, err.Error()
		}
		return true, "test email sent via " + p.Label + " (SMTP 250 OK)"
	} else {
		body = map[string]any{"text": "✅ *pulsemon: test alert*\n*Sensor*: settings\n*Target*: webhook-verify\n*State*: *test* — this message confirms your " + p.Label + " webhook works."}
	}
	// Single transport seam with postJSON (doWebhookPost): the shared
	// hardened client, the capped drain, and the URL redaction live there.
	// TestWebhook is a cold, operator-initiated path — no retry.
	code, _, respBody, err := pw.doWebhookPost(ctx, url, mustJSON(body))
	if err != nil {
		return false, err.Error()
	}
	if code >= 300 && code < 400 {
		return false, "endpoint redirected (refused to follow — possible misconfiguration)"
	}
	if code >= 300 {
		// Surface the provider's own diagnosis (the 400+ body's
		// description — "chat not found", "migrate_to_chat_id"): the
		// test button is where the operator verifies the config, and a
		// bare status code tells them nothing to fix.
		detail := fmt.Sprintf("endpoint returned HTTP %d", code)
		if _, desc := webhookBodyDiag(respBody); desc != "" {
			detail += ": " + desc
		}
		return false, detail
	}
	return true, "test alert sent via " + p.Label + " (HTTP " + http.StatusText(code) + ")"
}

// alertRetryDelays are the pauses between delivery attempts: 3 attempts
// total (now, +2s, +10s). A var so tests can shrink or clear it.
//
// Alert-retry-budget invariant:
// these sleeps and the maxAlertRetryAfter cap run INSIDE the sensor's
// 8-slot alert-FIFO consumer, so the worst-case single job (3 webhook
// attempts × 10s client timeout + the two in-band sleeps) must stay under
// recoveryRetryDelay (60s) — above it, a degraded provider's sustained
// re-alert arrivals outrun FIFO completions, the queue saturates, and a
// dropped recovery's re-finds a full queue a minute later: the second drop
// loses the notification permanently. Pinned by
// TestInFifoRetryBudgetUnderRecoveryRetryDelay.
var alertRetryDelays = []time.Duration{2 * time.Second, 10 * time.Second}

// redactErr strips the request URL out of a net/http error. url.Error.Error()
// embeds the full URL, and every webhook URL here carries its credential
// (Telegram bot token, Discord/Chat key), so logging or returning the raw error
// would leak the secret to journald and to the browser. Every layer is
// unwrapped: a NESTED *url.Error (a redirect hop, a wrapped transport error)
// keeps its own URL in Error(), so returning the outer .Err alone would still
// leak. History: docs/DECISIONS.md -> r-redact-loop.
func redactErr(err error) error {
	for {
		var ue *neturl.Error
		if !errors.As(err, &ue) {
			return err
		}
		err = ue.Err
	}
}

// maxAlertRetryAfter caps a provider's Retry-After so one hostile or buggy
// header can't park a delivery goroutine (and DrainAlerts) for hours. The
// cap is deliberately SHORT: in-band retries run on the sensor's alert-FIFO
// consumer, so every second slept here lengthens the drain of EVERY later
// alert queued for that sensor (the worst job must stay under
// recoveryRetryDelay — see alertRetryDelays). When a provider asks for a
// longer backoff than the in-band cap allows, the job fails fast and the
// OUTER retry (scheduleAlertRetry / scheduleRecoveryRetry, ~1 min) re-
// offers it on a delay that respects the provider's window better than a
// second in-FIFO sleep that also congests eight queued alerts.
const maxAlertRetryAfter = 10 * time.Second

// retryAlert runs try until it succeeds, reports a non-retryable failure, or
// the delays are exhausted. It stops sleeping the moment shutdown begins.
// try may return a server-requested retryAfter (a 429's Retry-After): the
// pause is then max(alertRetryDelays[i], retryAfter) — a rate-limited
// provider was otherwise re-hit on our fixed 2s/10s schedule regardless of
// what it asked for.
func (pw *ProbeWorker) retryAlert(try func() (retryable bool, retryAfter time.Duration, err error)) error {
	for i := 0; ; i++ {
		retryable, retryAfter, err := try()
		if err == nil || !retryable || i >= len(alertRetryDelays) {
			return err
		}
		delay := alertRetryDelays[i]
		if retryAfter > maxAlertRetryAfter {
			retryAfter = maxAlertRetryAfter
		}
		if retryAfter > delay {
			delay = retryAfter
		}
		select {
		case <-time.After(delay):
		case <-pw.stopCtx.Done():
			return err
		}
	}
}

// doWebhookPost performs ONE webhook POST with the shared hardened client
// (10s timeout, no redirects, SSRF-guarded dial — webhookClientFor) and
// returns the response status, headers, and — on 400+ responses — the
// first 4 KiB of the body (the provider's JSON error envelope). It is the
// single transport seam for both webhook writers: postJSON (alert
// delivery, retried) and TestWebhook (the settings test button,
// single-shot). The caller passes a pre-marshaled body (postJSON marshals
// once and reuses it across retries) and owns the status classification —
// the two callers classify differently (retry policy vs UI detail
// string). The returned error never contains the URL (it carries the
// provider credential).
func (pw *ProbeWorker) doWebhookPost(ctx context.Context, url string, body []byte) (int, http.Header, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		// An unparseable URL (corrupt env/DB value) is a CONFIG error,
		// not a transient one: retrying burns 3 attempts + the FIFO
		// stall + the outer retry window on a request that can never
		// be built. Mark it permanent so every classifier stands down.
		// History: docs/DECISIONS.md -> m-batch-20261214-m21-permanent-urlerr.
		return 0, nil, nil, &permanentDeliveryError{redactErr(err)}
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := webhookClientFor(req.URL).Do(req)
	if err != nil {
		return 0, nil, nil, redactErr(err)
	}
	defer resp.Body.Close()
	// 400+ bodies carry the provider's diagnosis (Telegram's JSON error
	// envelope: parameters.retry_after on 429, description on 400): keep
	// up to 4 KiB for the caller, then drain the rest (capped) so the
	// transport can reuse the TLS connection — closing an unread body
	// marks the conn non-reusable, so every alert paid a fresh handshake.
	var respBody []byte
	if resp.StatusCode >= 400 {
		respBody, _ = io.ReadAll(io.LimitReader(resp.Body, 4<<10))
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	return resp.StatusCode, resp.Header, respBody, nil
}

// postJSON delivers a JSON payload to a webhook with the shared hardened
// client (10s timeout, no redirects), retrying transient failures (network
// errors, 429, 5xx) per alertRetryDelays. The POST is bound to pw.stopCtx so
// that on shutdown a delivery stuck in a network blip - or sleeping between
// retries - is aborted promptly instead of holding DrainAlerts. The returned
// error never contains the URL (it carries the provider credential). The
// payload is map[string]any (not map[string]string) because the
// Discord provider needs a nested object — allowed_mentions
// which a string-valued map can't express.
func (pw *ProbeWorker) postJSON(url string, payload map[string]any) error {
	body, _ := json.Marshal(payload)
	err := pw.retryAlert(func() (bool, time.Duration, error) {
		code, header, respBody, err := pw.doWebhookPost(pw.stopCtx, url, body)
		if err != nil {
			// doWebhookPost marks an unbuildable request permanent:
			// retrying it burns 3 attempts + the 2s/10s schedule inside
			// the per-sensor alert FIFO on a request that can never be
			// built.
			var pe *permanentDeliveryError
			if errors.As(err, &pe) {
				return false, 0, err
			}
			return pw.stopCtx.Err() == nil, 0, err
		}
		switch {
		case code >= 300 && code < 400:
			return false, 0, &permanentDeliveryError{errors.New("endpoint redirected (refused to follow — possible misconfiguration)")}
		case code == http.StatusRequestTimeout:
			// A timeout is transient: retry it like a network failure rather
			// than misclassifying it as a permanent 4xx. History: docs/DECISIONS.md -> n4-alert-transport-hardening.
			return true, 0, fmt.Errorf("endpoint returned %d", code)
		case code == http.StatusTooManyRequests || code == http.StatusServiceUnavailable:
			// Honor the provider's Retry-After header for 429 and 503. The
			// Telegram JSON body remains a 429-only fallback.
			retryAfter := parseRetryAfter(header.Get("Retry-After"), time.Now())
			if retryAfter == 0 && code == http.StatusTooManyRequests {
				if secs, _ := webhookBodyDiag(respBody); secs > 0 {
					// cap the provider-supplied flood-wait before the
					// Duration multiply — a huge retry_after (e.g. 3e10) would
					// overflow int64 nanoseconds and yield a negative/absurd delay.
					if secs > 3600 {
						secs = 3600
					}
					retryAfter = time.Duration(secs) * time.Second
				}
			}
			return true, retryAfter, fmt.Errorf("endpoint returned %d", code)
		case code >= 500:
			return true, 0, fmt.Errorf("endpoint returned %d", code)
		case code >= 300:
			return false, 0, &permanentDeliveryError{webhookStatusErr(code, respBody)}
		}
		return false, 0, nil
	})
	if err != nil {
		log.Printf("webhook: send failed: %v", logSafe(err.Error())) // log-forging guard
	}
	return err
}

// webhookBodyDiag extracts the diagnostics from a provider error body:
// parameters.retry_after (Telegram's flood-wait seconds, sent in the JSON
// body when no Retry-After header is) and a truncated provider description
// for logs and the TestWebhook detail — Telegram's `description`, Discord's
// top-level `message`, Google Chat's `error.message` (the latter two
// used to fall through, so their 4xx bodies logged nothing). Non-JSON or
// foreign shapes yield (0, ""). The description is capped at 200 runes: it
// is provider prose echoed into journald and the dashboard toast, not a
// secret (the credential rides the URL), but a verbose body must not bloat
// them.
func webhookBodyDiag(body []byte) (retryAfterSecs int, description string) {
	if len(body) == 0 {
		return 0, ""
	}
	var env struct {
		Description string `json:"description"` // Telegram
		Message     string `json:"message"`     // Discord
		Error       struct {
			Message string `json:"message"` // Google Chat
		} `json:"error"`
		Parameters struct {
			RetryAfter int `json:"retry_after"`
		} `json:"parameters"`
	}
	if err := json.Unmarshal(body, &env); err != nil {
		return 0, ""
	}
	d := env.Description
	if d == "" {
		d = env.Message
	}
	if d == "" {
		d = env.Error.Message
	}
	if utf8.RuneCountInString(d) > 200 {
		d = string([]rune(d)[:200]) + "…"
	}
	return env.Parameters.RetryAfter, d
}

// webhookStatusErr renders the non-retryable 4xx classification with the
// provider's own diagnosis (the body's description — "chat not found",
// "migrate_to_chat_id") when present: a misconfigured Telegram chat used
// to report only "endpoint returned 400", which told the operator nothing.
func webhookStatusErr(code int, body []byte) error {
	if _, desc := webhookBodyDiag(body); desc != "" {
		return fmt.Errorf("endpoint returned %d: %s", code, desc)
	}
	return fmt.Errorf("endpoint returned %d", code)
}

// parseRetryAfter parses a Retry-After header value — integer seconds, a
// plain fractional decimal (Discord sends "1.5"), or an HTTP-date (relative
// to now) — into a duration. Unparseable, empty, or past values yield 0
// (fall back to the fixed schedule). retryAlert applies the
// maxAlertRetryAfter cap.
func parseRetryAfter(v string, now time.Time) time.Duration {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0
	}
	if secs, err := strconv.Atoi(v); err == nil {
		if secs < 0 {
			return 0
		}
		if secs > int(maxAlertRetryAfter/time.Second) {
			return maxAlertRetryAfter
		}
		return time.Duration(secs) * time.Second
	}
	// Fractional seconds: digits and ONE dot only — ParseFloat alone would
	// also take NaN/Inf/1e3/0x1p4, none of which is a Retry-After.
	if strings.Contains(v, ".") && strings.Trim(v, "0123456789.") == "" {
		if f, err := strconv.ParseFloat(v, 64); err == nil && f > 0 {
			if f >= maxAlertRetryAfter.Seconds() {
				return maxAlertRetryAfter
			}
			return time.Duration(f * float64(time.Second))
		}
	}
	if t, err := http.ParseTime(v); err == nil {
		if d := t.Sub(now); d > 0 {
			return d
		}
	}
	return 0
}
