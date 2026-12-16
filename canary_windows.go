// canary_windows.go — default-gateway derivation for the gateway canary.
// The Windows leg of canary.go's deriveGatewayIP seam. route.exe is a
// native exe (no powershell anywhere in this codebase): `route print -4
// 0.0.0.0` filters to the IPv4 table; the default route's gateway is the
// first 0.0.0.0 Network Destination line in Active Routes.
package main

import (
	"net"
	"os/exec"
	"strings"
)

func deriveGatewayIP() (net.IP, error) {
	out, err := exec.Command("route.exe", "print", "-4", "0.0.0.0").Output()
	if err != nil {
		return nil, err
	}
	inActive := false
	for _, line := range strings.Split(string(out), "\n") {
		if strings.Contains(line, "Active Routes:") {
			inActive = true
			continue
		}
		if !inActive {
			continue
		}
		if strings.HasPrefix(strings.TrimSpace(line), "Persistent Routes:") {
			break
		}
		f := strings.Fields(line)
		if len(f) < 3 {
			continue
		}
		if f[0] == "0.0.0.0" {
			if ip := net.ParseIP(f[2]); ip != nil && ip.To4() != nil && !ip.Equal(net.IPv4zero) {
				return ip.To4(), nil
			}
		}
	}
	return nil, errNoDefaultRoute
}
