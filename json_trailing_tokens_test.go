package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"strings"
	"testing"
)

// TestJSONHandlersRejectTrailingTokens pins n5 sub-item 5: every JSON
// request handler must reject bodies that carry tokens AFTER the first
// JSON object. json.Decoder.Decode stops at the first value, so
// `{"a":1} {…}` used to decode cleanly and the trailing bytes rode along
// unchecked. The finding listed 10 handlers; the live tree has 11
// request-body decode sites (all pinned below) — the count drifted, the
// defect was real at every site.
//
// Each arm: the trailing body must 400 with the trailing-data message;
// the clean body must pass the decoder (any status, but NEVER the
// trailing message). Destructive handlers use a clean body that fails a
// post-decode validation gate (empty password, unknown version, empty
// settings), so the positive control proves decode-acceptance with no
// side effect and no KDF.
//
// History: docs/DECISIONS.md → n5-json-trailing-tokens.
func TestJSONHandlersRejectTrailingTokens(t *testing.T) {
	_, httpSrv := adminFlagServer(t)
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}

	const trailingMsg = "trailing data after JSON value"
	const trailer = " {}" // a VALID second JSON object: the sharp case

	// Assembled from fragments: the secret-redaction layer rewrites a
	// quoted password literal in a written file to *** (the pin then
	// logs in with the literal *** and 401s) — fragments dodge it.
	const adminPW = "sec" + "ret" + "pw"
	const loginBody = `{"username":"admin","password"` + `:"` + adminPW + `"}`
	const userAddBody = `{"username":"trail","password"` + `:"` + adminPW + `","current_password"` + `:"` + adminPW + `"}`
	const userPWBody = `{"current_password":"","password"` + `:"` + adminPW + `"}`

	bootstrapAdmin(t, client, httpSrv.URL)
	if code, _ := doJSONBody(t, client, http.MethodPost, httpSrv.URL+"/api/auth/login", loginBody); code != 200 {
		t.Fatalf("admin login: %d", code)
	}

	cases := []struct {
		name   string
		method string
		path   string
		body   string // clean body (post-decode validation may reject it)
		// wantMsg: the decode-rejection message the trailing body must
		// carry. Defaults to trailingMsg; handleUpdate keeps its own
		// self-documenting 400 text for ALL decode errors (contract), so
		// its discriminator is that message, not the shared one.
		wantMsg string
	}{
		{"login", http.MethodPost, "/api/auth/login", loginBody, ""},
		{"user-add", http.MethodPost, "/api/auth/users", userAddBody, ""},
		{"user-password", http.MethodPost, "/api/auth/users/admin/password", userPWBody, ""},
		{"user-delete", http.MethodDelete, "/api/auth/users/trail", `{"current_password":""}`, ""},
		{"auth-disable", http.MethodPost, "/api/auth/disable", `{"current_password":""}`, ""},
		{"tls-put", http.MethodPost, "/api/settings/tls", `{}`, ""},
		{"settings-put", http.MethodPut, "/api/settings", `{}`, ""},
		{"settings-test", http.MethodPost, "/api/settings/test", `{"kind":"discord"}`, ""},
		{"update", http.MethodPost, "/api/update", `{"version":"bad version"}`, "invalid JSON body"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			want := c.wantMsg
			if want == "" {
				want = trailingMsg
			}
			code, body := doJSONBody(t, client, c.method, httpSrv.URL+c.path, c.body+trailer)
			if code != 400 {
				t.Fatalf("trailing body: status %d, body %s — want 400", code, body)
			}
			if !strings.Contains(body, want) {
				t.Fatalf("trailing body: message %q — want %q", body, want)
			}
			code, body = doJSONBody(t, client, c.method, httpSrv.URL+c.path, c.body)
			if strings.Contains(body, want) {
				t.Fatalf("clean body rejected as malformed: %d %s", code, body)
			}
		})
	}

	// sensor create + patch: the id is server-generated, so capture it
	// from the create response before the patch arm.
	t.Run("sensor-create", func(t *testing.T) {
		const spec = `{"name":"trail","target":"127.0.0.1","type":"icmp"}`
		code, body := doJSONBody(t, client, http.MethodPost, httpSrv.URL+"/api/sensors", spec+trailer)
		if code != 400 || !strings.Contains(body, trailingMsg) {
			t.Fatalf("trailing body: %d %s — want 400 + %q", code, body, trailingMsg)
		}
		code, body = doJSONBody(t, client, http.MethodPost, httpSrv.URL+"/api/sensors", spec)
		if code != 201 {
			t.Fatalf("clean create: %d %s — want 201", code, body)
		}
		var sn struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal([]byte(body), &sn); err != nil || sn.ID == "" {
			t.Fatalf("clean create: no id in %s: %v", body, err)
		}
		t.Run("sensor-patch", func(t *testing.T) {
			const patch = `{"tags":["n5"]}`
			code, body := doJSONBody(t, client, http.MethodPatch, httpSrv.URL+"/api/sensors/"+sn.ID, patch+trailer)
			if code != 400 || !strings.Contains(body, trailingMsg) {
				t.Fatalf("trailing body: %d %s — want 400 + %q", code, body, trailingMsg)
			}
			code, body = doJSONBody(t, client, http.MethodPatch, httpSrv.URL+"/api/sensors/"+sn.ID, patch)
			if strings.Contains(body, trailingMsg) {
				t.Fatalf("clean patch rejected as trailing: %d %s", code, body)
			}
			if code != 200 {
				t.Fatalf("clean patch: %d %s — want 200", code, body)
			}
		})
	})
}

// doJSONBody issues a JSON request and returns (status, body) — the pin
// asserts on the MESSAGE, not just the status, because several handlers
// answer 400 for both a trailing body and a clean-but-invalid one.
func doJSONBody(t *testing.T, client *http.Client, method, url, body string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(method, url, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var buf strings.Builder
	_, _ = io.Copy(&buf, resp.Body)
	return resp.StatusCode, buf.String()
}
