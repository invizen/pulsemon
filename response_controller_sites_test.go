package main

import (
	"strings"
	"testing"
)

// nits-api item 4 regression guard: NewResponseController never returns nil
// (probe-verified: both a nil writer and a real writer yield a controller),
// so the old `if rc := ...; rc != nil` guard at every site was dead code.
// The sweep removed the guard at all eight production sites (api_sensors.go
// x5, api_settings.go x1, update_api.go x2), kept each site's
// SetWriteDeadline extension, and documented the deliberate error drop with
// a best-effort comment. This pin reds if anyone re-adds the dead guard,
// drops or reshapes away a site's deadline extension, or strips a
// best-effort comment — the refactor must not silently drift. (Counts are
// shape-agnostic: the two update_api.go sites share one function, so they
// use the method-chain form; api_sensors.go keeps the rc-receiver form its
// batch3_c2 pin requires.)
func TestResponseControllerSitesKeepDeadlineExtension(t *testing.T) {
	want := map[string]int{"api_sensors.go": 5, "api_settings.go": 1, "update_api.go": 2}
	guardShape := "if rc := http.NewResponseController(w); rc != nil"
	for f, n := range want {
		src := readSource(t, f)
		if strings.Contains(src, guardShape) {
			t.Errorf("%s: the dead `rc != nil` guard is back — NewResponseController never returns nil", f)
		}
		if sites := strings.Count(src, "http.NewResponseController(w)"); sites != n {
			t.Fatalf("%s: %d NewResponseController sites, want %d", f, sites, n)
		}
		if dl := strings.Count(src, "SetWriteDeadline"); dl != n {
			t.Errorf("%s: %d SetWriteDeadline mentions, want %d — a site lost (or gained) its deadline extension", f, dl, n)
		}
		if cm := strings.Count(src, "Best-effort"); cm != n {
			t.Errorf("%s: %d best-effort comments, want %d — a site lost its deliberate-error-drop note", f, cm, n)
		}
	}
}
