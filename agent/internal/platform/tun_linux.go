//go:build linux

// Package platform contains the operating-system specific parts of the agent.
package platform

import (
	"fmt"
	"net/netip"
	"os/exec"
	"strconv"

	"golang.zx2c4.com/wireguard/tun"
)

// OpenTUN creates a TUN interface called name, assigns addr to it (for example
// 100.64.0.1/10, which also adds the route for the whole network), sets the MTU
// and brings the interface up. It needs root (or CAP_NET_ADMIN) and the `ip` tool.
func OpenTUN(name string, mtu int, addr netip.Prefix) (tun.Device, error) {
	dev, err := tun.CreateTUN(name, mtu)
	if err != nil {
		return nil, fmt.Errorf("create TUN %q (are you root?): %w", name, err)
	}
	real, err := dev.Name()
	if err != nil {
		_ = dev.Close()
		return nil, err
	}
	for _, args := range [][]string{
		{"addr", "add", addr.String(), "dev", real},
		{"link", "set", "dev", real, "mtu", strconv.Itoa(mtu), "up"},
	} {
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			_ = dev.Close()
			return nil, fmt.Errorf("ip %v: %w: %s", args, err, out)
		}
	}
	return dev, nil
}
