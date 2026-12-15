//go:build !linux

// Package platform contains the operating-system specific parts of the agent.
package platform

import (
	"errors"
	"net/netip"

	"golang.zx2c4.com/wireguard/tun"
)

// OpenTUN is only implemented on Linux so far (Windows and macOS come later).
func OpenTUN(string, int, netip.Prefix) (tun.Device, error) {
	return nil, errors.New("creating a TUN interface is only implemented on Linux so far")
}
