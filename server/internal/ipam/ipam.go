// Package ipam allocates private (virtual) IPv4 addresses for devices.
package ipam

import (
	"errors"
	"net/netip"
)

// DefaultCIDR is the private address range TRUSS networks use (carrier-grade NAT space,
// which does not clash with typical home or office networks).
const DefaultCIDR = "100.64.0.0/10"

// ErrFull is returned when every usable address in the network is taken.
var ErrFull = errors.New("ipam: no free addresses left in the network")

// Allocate returns the lowest free host address in prefix, skipping the
// network address (first) and the last address of the range, and every
// address in used. Only IPv4 prefixes are supported.
func Allocate(prefix netip.Prefix, used []netip.Addr) (netip.Addr, error) {
	if !prefix.IsValid() || !prefix.Addr().Is4() {
		return netip.Addr{}, errors.New("ipam: only IPv4 prefixes are supported")
	}
	prefix = prefix.Masked()

	taken := make(map[netip.Addr]struct{}, len(used))
	for _, a := range used {
		taken[a] = struct{}{}
	}

	last := lastAddr(prefix)
	for a := prefix.Addr().Next(); a.IsValid() && prefix.Contains(a) && a.Less(last); a = a.Next() {
		if _, ok := taken[a]; !ok {
			return a, nil
		}
	}
	return netip.Addr{}, ErrFull
}

// lastAddr returns the highest address inside an IPv4 prefix.
func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Addr().As4()
	v := uint64(b[0])<<24 | uint64(b[1])<<16 | uint64(b[2])<<8 | uint64(b[3])
	v |= (uint64(1) << (32 - p.Bits())) - 1
	return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
}
