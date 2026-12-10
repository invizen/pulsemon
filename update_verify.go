package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// permittedReleaseHosts is the https+GitHub-host allowlist shared by the
// redirect guard and the initial-asset-URL validation (CheckRedirect does
// NOT run on the first request, so the initial URL must be checked by hand).
// The githubusercontent.com asset hosts are listed EXPLICITLY: the old
// dotted-suffix rule admitted the whole CDN zone (any *.githubusercontent.com
// subdomain), while only these two hosts actually serve release assets —
// ed25519 still protects authenticity, this is defense in depth.
var permittedReleaseHosts = map[string]bool{
	"api.github.com":                       true,
	"github.com":                           true,
	"objects.githubusercontent.com":        true,
	"release-assets.githubusercontent.com": true,
	"codeload.github.com":                  true,
}

// releaseHostAllowed is the single host allowlist for every updater path:
// the exact permittedReleaseHosts map (the two githubusercontent.com asset
// hosts included — the CDN zone is NOT wildcarded). Hosts are lowercased
// before matching: DNS names are case-insensitive, so a mixed-case redirect
// to an allowed host IS that host — the old case-sensitive map refused it
// (a legitimate update would fail), and the old suffix match additionally
// admitted every other githubusercontent.com subdomain. releaseURLAllowed
// (the initial asset URL) and releaseCheckRedirect (every redirect hop) both
// use it, so the two policies can no longer drift.
// History: docs/DECISIONS.md → nits-release-host-case-and-zone
func releaseHostAllowed(host string) bool {
	return permittedReleaseHosts[strings.ToLower(host)]
}

// releaseURLAllowed reports whether u is a https URL on a permitted
// GitHub host — the exact rule redirects must pass. It is a package var
// (not a plain func) so tests that exercise the full runUpdate/handleUpdate
// flow over plain http httptest servers can stub it; production keeps the
// real implementation.
var releaseURLAllowed = func(u string) bool {
	p, err := url.Parse(u)
	if err != nil || p.Scheme != "https" {
		return false
	}
	return releaseHostAllowed(p.Hostname())
}

// releaseCheckRedirect is the updater client's redirect policy. The bare
// http.DefaultTransport follows up to 10 redirects of ANY scheme and ANY
// host, so a compromised GitHub asset (or a MITM that wins the initial
// TLS handshake) could 302 the release download to http:// (cleartext) or
// to an internal host — and the swap would proceed to install those bytes
// before the signature check ever ran. Every redirect is re-validated:
// it must stay on HTTPS and land on a GitHub release host. The initial
// request is pinned to api.github.com by the callers, so only the
// hops after it reach here. The hop cap bounds a redirect loop between
// allowed hosts (e.g. github.com -> objects.githubusercontent.com ->
// github.com ...) that the scheme/host rule alone cannot stop.
func releaseCheckRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 10 {
		return fmt.Errorf("refusing redirect: too many hops (>10) to %s", req.URL.Hostname())
	}
	if req.URL.Scheme != "https" {
		return fmt.Errorf("refusing non-https redirect to %s", req.URL)
	}
	host := req.URL.Hostname()
	if releaseHostAllowed(host) {
		return nil
	}
	return fmt.Errorf("refusing redirect to non-GitHub host %s", host)
}

// newUpdaterClient is the single client constructor for every updater
// path (CLI runUpdate, handleUpdate, handleUpdateCheck): a bare
// &http.Client{Timeout: ...} omits CheckRedirect and silently follows
// arbitrary redirects — an SSRF/cleartext-downgrade vector the CLI path
// guards against.
func newUpdaterClient(timeout time.Duration) *http.Client {
	return &http.Client{Timeout: timeout, CheckRedirect: releaseCheckRedirect}
}

func fetchRelease(ctx context.Context, client *http.Client, version string) (*ghRelease, error) {
	url := releaseBase + "/latest"
	if version != "latest" {
		if !strings.HasPrefix(version, "v") {
			version = "v" + version
		}
		if !validVersionToken(version) {
			return nil, fmt.Errorf("invalid version %q: expected a release tag like v0.2.2", version)
		}
		url = releaseBase + "/tags/" + version
	}
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return nil, fmt.Errorf("invalid request for %q: %v", url, err)
	}
	req.Header.Set("User-Agent", userAgent())
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GitHub API returned HTTP %d for %s", resp.StatusCode, url)
	}
	// JSON so a hostile/hogged GitHub response cannot fill RAM. 2 MiB is far
	// past any plausible release payload.
	var rel ghRelease
	if err := json.NewDecoder(io.LimitReader(resp.Body, 2<<20)).Decode(&rel); err != nil {
		return nil, err
	}
	// Validate the RESPONSE tag, not just the request (m16): an empty
	// or control-char tag must not ride into releaseSelection and the
	// asset URLs, and an explicit pin must come back as itself — a
	// /tags/vX.Y.Z endpoint answering with a different tag is not the
	// release we asked for.
	if !validVersionToken(rel.TagName) {
		return nil, fmt.Errorf("release at %s has an invalid tag name %q", url, rel.TagName)
	}
	if version != "latest" && rel.TagName != version {
		return nil, fmt.Errorf("release tag %q does not match requested version %q", rel.TagName, version)
	}
	return &rel, nil
}

// releaseSelection is the (binary, digest, sidecar, signature) quad resolved
// from a release's asset list for the running platform. tag + asset are the
// manifest-binding fields: the release signature covers the manifest
// (releaseManifestMessage), which binds it to THIS tag and THIS asset so a
// signature for one release can never verify against another (replay).
type releaseSelection struct {
	assetURL   string
	sha        string
	sidecarURL string
	sigURL     string
	tag        string
	asset      string
}

// selectAssets picks the release assets for this platform: the binary
// (targetAsset()), its GitHub-computed digest if present, and the
// targetAsset()+".sha256" sidecar URL used when no API digest exists. URLs
// prefer the browser download URL; the API asset endpoint only works with
// Accept: application/octet-stream and carries no asset name.
func selectAssets(rel *ghRelease) releaseSelection {
	asset := targetAsset()
	sel := releaseSelection{tag: rel.TagName, asset: asset}
	// The release JSON is fetched over TLS but still comes from an
	// untrusted release feed: selectAssets must validate the INITIAL asset
	// URLs against the same https+GitHub-host allowlist the redirect guard
	// enforces (CheckRedirect does NOT run on the first request), so a
	// compromised release cannot point the download at http:// or an
	// internal host. An invalid candidate leaves its field empty, which
	// the callers already treat as a hard failure.
	for _, a := range rel.Assets {
		u := a.BrowserDownloadURL
		if u == "" {
			u = a.URL
		}
		if !releaseURLAllowed(u) {
			continue
		}
		switch a.Name {
		case asset:
			sel.sha = strings.TrimPrefix(a.Digest, "sha256:")
			sel.assetURL = u
		case asset + ".sha256":
			sel.sidecarURL = u
		case asset + ".sig":
			sel.sigURL = u
		}
	}
	return sel
}

// fetchChecksumSidecar downloads the published .sha256 sidecar asset and
// returns the bare 64-hex digest, normalized to lowercase (uppercase hex
// from checksum tools is accepted). Accepts both "sha256sum" format
// ("<hex>  <name>") and a bare hex line.
func fetchChecksumSidecar(ctx context.Context, client *http.Client, url string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", userAgent())
	// The API asset endpoint (the a.URL fallback for an empty
	// BrowserDownloadURL) serves JSON metadata UNLESS this Accept
	// header is set — releaseAsset.URL documents the same contract
	// (m16). Without it the sidecar fetch decodes JSON as checksums.
	req.Header.Set("Accept", "application/octet-stream")
	req.Header.Set("Accept-Encoding", "identity")
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("%w: %v", errReleaseFetch, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("%w: HTTP %d for %s", errReleaseFetch, resp.StatusCode, url)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		// A mid-body reset is a fetch failure (transport detail —
		// redacted from the 502 body), not a verification verdict.
		return "", fmt.Errorf("%w: read body: %v", errReleaseFetch, err)
	}
	fields := strings.Fields(strings.TrimSpace(string(body)))
	if len(fields) == 0 {
		return "", fmt.Errorf("empty sidecar")
	}
	hexd := fields[0]
	if len(hexd) != 64 {
		return "", fmt.Errorf("malformed sidecar: %q", hexd)
	}
	// Some pipelines and checksum tools emit uppercase hex (sha256sum -b on
	// some distros, hand-typed digests). Normalize before validating so an
	// uppercase sidecar is accepted and still compares equal to the
	// lowercase digest computed by fileSHA256.
	hexd = strings.ToLower(hexd)
	for _, c := range hexd {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return "", fmt.Errorf("sidecar digest is not hex: %q", hexd)
		}
	}
	return hexd, nil
}

func downloadAsset(ctx context.Context, url, dir string) (string, error) {
	// gets its own 90s budget (with ResponseHeaderTimeout) separate from the
	// short fetchRelease client: handleUpdate's write deadline is 90s, and a
	// 30s client timeout would cut off a slow WAN transfer despite that.
	// m5: clone http.DefaultTransport instead of a bare &http.Transport{} —
	// the bare one has Proxy: nil (breaking HTTPS_PROXY, which fetchRelease
	// honors), no TLSHandshakeTimeout, no IdleConnTimeout, and no HTTP/2.
	// The clone carries the environment proxy + sane TLS/idle timeouts; we
	// only override ResponseHeaderTimeout and close the idle pool on exit.
	dlTransport := http.DefaultTransport.(*http.Transport).Clone()
	dlTransport.ResponseHeaderTimeout = 10 * time.Second
	downloadClient := &http.Client{
		Timeout:       90 * time.Second,
		CheckRedirect: releaseCheckRedirect,
		Transport:     dlTransport,
	}
	defer downloadClient.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return "", err
	}
	// Request the identity (uncompressed) form and the octet-stream content
	// type explicitly. A CDN edge that serves a gzip-encoded object without
	// the Content-Encoding header would otherwise hand us compressed bytes
	// that fail the SHA-256 check with no obvious cause; the Accept header
	// makes an API asset URL (fallback path) return the binary instead of
	// its JSON metadata.
	req.Header.Set("User-Agent", userAgent())
	req.Header.Set("Accept-Encoding", "identity")
	req.Header.Set("Accept", "application/octet-stream")
	resp, err := downloadClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	if ce := resp.Header.Get("Content-Encoding"); ce != "" && ce != "identity" {
		return "", fmt.Errorf("unexpected Content-Encoding %q from release CDN (refusing to verify compressed bytes)", ce)
	}
	// Stage on the DESTINATION volume, not /tmp: a cross-device move would
	// force a full up-to-512 MiB copy into the binary dir anyway (and a
	// small /tmp — common on embedded boxes — could fill mid-download).
	f, err := os.CreateTemp(dir, "pulsemon-update-*")
	if err != nil {
		return "", err
	}
	// Hard byte cap: the Content-Length cross-check below only catches
	// truncation, not a lying CDN that streams an enormous body (or a
	// mismatched-but-claimed-large one), which would fill the temp
	// filesystem before any verification could fail. 512 MiB is far past
	// any plausible pulsemon release.
	const maxAssetBytes = 512 << 20
	var got int64
	if got, err = io.Copy(f, io.LimitReader(resp.Body, maxAssetBytes+1)); err != nil {
		// os.Remove: on Windows the remove fails while the handle is open.
		_ = f.Close()
		os.Remove(f.Name())
		return "", err
	}
	if got > maxAssetBytes {
		_ = f.Close()
		os.Remove(f.Name())
		return "", fmt.Errorf("release asset exceeds %d bytes", maxAssetBytes)
	}
	if cl := resp.Header.Get("Content-Length"); cl != "" {
		if want, perr := strconv.ParseInt(cl, 10, 64); perr == nil && got != want {
			_ = f.Close()
			os.Remove(f.Name())
			return "", fmt.Errorf("downloaded %d bytes, header said %d (connection truncated?)", got, want)
		}
	}
	if err := f.Close(); err != nil {
		os.Remove(f.Name())
		return "", err
	}
	return f.Name(), nil
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// errReleaseFetch marks a failure to FETCH a release artifact (the .sig or
// .sha256 asset download) as distinct from a verification VERDICT (bad or
// missing signature, SHA mismatch, missing sidecar asset). Fetch failures
// embed upstream detail — asset URLs, DNS names, proxy config — which the
// API layer must not echo into a response body (handleUpdate splits on
// this sentinel); verdicts are operator-actionable and are surfaced
// verbatim. The CLI path (runUpdate) shows the full error either way.
var errReleaseFetch = errors.New("release asset fetch failed")

// verifyDownloadedAsset enforces the mandatory authenticity + integrity
// checks on a downloaded release asset. It runs TWO gates, in order:
//
//  1. AUTHENTICITY (the load-bearing one): the binary's detached ed25519
//     signature (targetAsset()+".sig", resolved by name in selectAssets)
//     must verify against at least one of the embedded trusted release
//     pubkeys (release_pubkeys). This is FAIL-CLOSED — a missing .sig, an
//     undecodable signature, or one that verifies against no trusted key is
//     a refusal. A compromised release pipeline can publish a trojaned
//     binary and a matching SHA-256 (both come from the same release), but
//     it cannot sign the binary without the private key, so it cannot pass
//     this gate.
//
//  2. INTEGRITY (defense in depth): the SHA-256 must match the release's
//     published digest (GitHub API digest, or the .sha256 sidecar when that
//     is absent — pre-2025 uploads; when NEITHER exists it refuses). A
//     valid signature already pins the exact bytes the key holder signed, so
//     this is a redundant integrity net; it is kept because it is cheap and
//     catches a sig/bytes skew.
//
// Shared by the CLI (runUpdate) and the dashboard endpoint (handleUpdate) so
// the verification contract lives in one place. Returns the verified digest.
func verifyDownloadedAsset(ctx context.Context, client *http.Client, sel releaseSelection, tmp string) (string, error) {
	// Stream the digest ONCE: the asset is up to 512 MiB (maxAssetBytes)
	// and a low-RAM SBC must not page the whole binary in just to hash it.
	// Both gates below consume this one digest.
	digest, err := fileSHA256(tmp)
	if err != nil {
		return "", fmt.Errorf("verify: %v", err)
	}

	// Gate 1: authenticity. Fail-closed — see verifyReleaseSignature.
	if err := verifyReleaseSignature(ctx, client, sel, digest); err != nil {
		return "", err
	}

	// Gate 2: integrity (defense in depth on top of the signature).
	verifySHA := strings.ToLower(strings.TrimPrefix(sel.sha, "sha256:"))
	if verifySHA == "" {
		if sel.sidecarURL == "" {
			return "", fmt.Errorf("no trusted SHA-256 sidecar asset found in release")
		}
		sidecar, err := fetchChecksumSidecar(ctx, client, sel.sidecarURL)
		if err != nil {
			// %w: preserve the errReleaseFetch chain — handleUpdate keys
			// off it to redact upstream URL/DNS/proxy detail from the 502
			// body (%v broke the chain and leaked it, M3).
			return "", fmt.Errorf("no trusted SHA-256 available (sidecar fetch failed: %w)", err)
		}
		verifySHA = sidecar
	}
	if digest != verifySHA {
		return "", fmt.Errorf("SHA-256 MISMATCH — expected %s, got %s", verifySHA, digest)
	}
	return digest, nil
}

// parseReleasePubkeys decodes the embedded trusted release-signing pubkeys
// (release_pubkeys: hex ed25519 pubkeys, one per line; '#' comments and
// blank lines ignored) into ed25519 public keys.
func parseReleasePubkeys() ([]ed25519.PublicKey, error) {
	var keys []ed25519.PublicKey
	for _, line := range strings.Split(string(releasePubkeys), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		b, err := hex.DecodeString(line)
		if err != nil {
			return nil, fmt.Errorf("release_pubkeys: bad hex key: %v", err)
		}
		if len(b) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("release_pubkeys: key is %d bytes, want %d", len(b), ed25519.PublicKeySize)
		}
		keys = append(keys, ed25519.PublicKey(b))
	}
	if len(keys) == 0 {
		return nil, errors.New("release_pubkeys: no trusted keys embedded")
	}
	return keys, nil
}

// fetchReleaseSignature downloads the detached .sig asset for the release
// binary and returns the decoded ed25519 signature bytes. The .sig is the
// hex-encoded 64-byte signature (one line), produced by `pulsemon sign
// release`. The read is capped far below any real signature to bound it.
func fetchReleaseSignature(ctx context.Context, client *http.Client, url string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", userAgent())
	// Same contract as fetchChecksumSidecar: the API asset endpoint
	// serves JSON metadata without this Accept header (m16).
	req.Header.Set("Accept", "application/octet-stream")
	req.Header.Set("Accept-Encoding", "identity")
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errReleaseFetch, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%w: HTTP %d for %s", errReleaseFetch, resp.StatusCode, url)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1024))
	if err != nil {
		// A mid-body reset is a fetch failure (transport detail —
		// redacted from the 502 body), not a verification verdict.
		return nil, fmt.Errorf("%w: read body: %v", errReleaseFetch, err)
	}
	sig, err := hex.DecodeString(strings.TrimSpace(string(body)))
	if err != nil {
		return nil, fmt.Errorf("malformed .sig (not hex): %v", err)
	}
	return sig, nil
}

// releaseManifestMessage is the exact byte string a release signature
// covers: a versioned manifest binding the signature to the release TAG,
// the ASSET NAME, and the binary's SHA-256. A signature made for one
// (tag, asset, sha) triple cannot verify against any other — a compromised
// account (no signing key) can no longer replay an old signed binary under
// a new tag, and a wrong-arch .sig (linux-amd64 asset verified as
// linux-arm64) is refused too. The format is versioned (line 1) so a
// future field can be added without silently re-keying old signatures.
//
// The raw-bytes form (v0.4.4 and earlier) signed the RAW BINARY BYTES
// instead; it is no longer accepted by verifyReleaseSignature (it bound
// nothing but the bytes, leaving a replay hole — see the comment there). It
// is retained in the `sign` maintainer tool (2/4-arg forms) for historical
// verification only.
func releaseManifestMessage(tag, asset, sha256Hex string) []byte {
	return []byte(fmt.Sprintf("pulsemon-release-v1\n%s\n%s\n%s\n", tag, asset, sha256Hex))
}

// verifyReleaseSignature checks the downloaded binary's detached ed25519
// signature against the embedded trusted pubkey set. FAIL-CLOSED: a missing
// .sig asset, an undecodable/oversized signature, or a signature that
// verifies against none of the trusted keys is a refusal — an unsigned or
// foreign-signed release must never install. This is the authenticity root
// the SHA-256 check cannot provide.
//
// The signature is checked against the MANIFEST (tag + asset + sha256). The
// digest is passed in by the caller (verifyDownloadedAsset streams it once
// via fileSHA256) so the multi-hundred-MiB binary is never held in memory
// just to build the manifest message.
func verifyReleaseSignature(ctx context.Context, client *http.Client, sel releaseSelection, sha256Hex string) error {
	if sel.sigURL == "" {
		return errors.New("release has no .sig signature asset — refusing to install an unsigned release")
	}
	sig, err := fetchReleaseSignature(ctx, client, sel.sigURL)
	if err != nil {
		return fmt.Errorf("release signature: %w", err)
	}
	if len(sig) != ed25519.SignatureSize {
		return fmt.Errorf("release signature is %d bytes, want %d", len(sig), ed25519.SignatureSize)
	}
	keys, err := parseReleasePubkeys()
	if err != nil {
		return err
	}
	// The signature must verify against the MANIFEST (tag + asset + sha256).
	// The legacy raw-bytes form (pre-manifest releases, v0.4.4 and earlier)
	// is rejected: it bound the signature to the bytes only, so a
	// compromised release account (no signing key) could re-upload an old
	// signed binary under a newer-looking tag and the signature would still
	// verify — a replay the anti-downgrade floor cannot catch, because the
	// tag is attacker-chosen (it sits above the floor). The one transition
	// release that needed the fallback is long past, and no client running
	// this verifier can self-update to a pre-manifest release anyway
	// (downgrades are refused by the floor). Fail closed if the binding
	// fields are missing — a signature with no tag/asset to bind to is
	// unverifiable.
	if sel.tag == "" || sel.asset == "" {
		return errors.New("release signature: missing tag or asset — the manifest-bound signature cannot be verified")
	}
	msg := releaseManifestMessage(sel.tag, sel.asset, sha256Hex)
	for _, pub := range keys {
		if ed25519.Verify(pub, msg, sig) {
			return nil
		}
	}
	return errors.New("release signature invalid — the binary is not signed by a trusted release key for this release tag and asset")
}
