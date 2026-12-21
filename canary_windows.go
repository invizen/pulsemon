// canary_windows.go — default-gateway derivation for the gateway canary.
// The Windows leg of canary.go's deriveGatewayIP seam. route.exe is a
// native exe (no powershell anywhere in this codebase): `route print -4
// 0.0.0.0` filters to the IPv4 table.
package main

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

// deriveGatewayIP runs `route print -4 0.0.0.0` and returns the lowest-metric
// default route's gateway. Section headers are LOCALIZED, so matching English
// headers wedged the canary into permanent path-down on non-English locales.
// Only five-column rows are considered: persistent-route entries lack the
// interface/metric columns. Column values are IPs in every locale.
// History: docs/DECISIONS.md -> m2-platform-route-derivation, m14-windows-route-metric-and-path
func deriveGatewayIP(ctx context.Context) (net.IP, error) {
	systemRoot := os.Getenv("SystemRoot")
	if systemRoot == "" {
		// An empty root must not turn into a relative PATH lookup.
		return nil, fmt.Errorf("SystemRoot is not set; refusing PATH lookup for route.exe")
	}
	routeExe := filepath.Join(systemRoot, "System32", "route.exe")
	cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(cctx, routeExe, "print", "-4", "0.0.0.0").Output()
	if err != nil {
		return nil, err
	}
	return parseWindowsDefaultRoute(out)
}
