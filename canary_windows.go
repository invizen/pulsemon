// canary_windows.go — default-gateway derivation for the gateway canary.
// The Windows leg of canary.go's deriveGatewayIP seam. route.exe is a
// native exe (no powershell anywhere in this codebase): `route print -4
// 0.0.0.0` filters to the IPv4 table.
package main

import (
	"context"
	"net"
	"os/exec"
	"strings"
	"time"
)

// deriveGatewayIP runs `route print -4 0.0.0.0` and returns the active
// default route's gateway. The section headers are LOCALIZED — matching
// the English ones wedged the canary into a permanent path-down on every
// non-English locale. The active table precedes the persistent one in
// route print output, so the first default-shaped row (Network
// Destination 0.0.0.0, Netmask 0.0.0.0, a real gateway) is the active
// default route; the column values are IPs in every locale. A
// persistent-only default (no active route) is indistinguishable from no
// default route here — both leave the path unverifiable, which the
// canary already treats as unreachable.
// History: docs/DECISIONS.md -> m2-platform-route-derivation
func deriveGatewayIP(ctx context.Context) (net.IP, error) {
	cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(cctx, "route.exe", "print", "-4", "0.0.0.0").Output()
	if err != nil {
		return nil, err
	}
	for _, line := range strings.Split(string(out), "\n") {
		f := strings.Fields(line)
		if len(f) < 5 || f[0] != "0.0.0.0" || f[1] != "0.0.0.0" {
			continue
		}
		if ip := net.ParseIP(f[2]); ip != nil && ip.To4() != nil && !ip.Equal(net.IPv4zero) {
			return ip.To4(), nil
		}
	}
	return nil, errNoDefaultRoute
}
