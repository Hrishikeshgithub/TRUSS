// Package netcheck finds out how this device can be reached from outside: its
// local addresses, its public address as seen by STUN servers, and how its NAT
// maps ports.
package netcheck

import (
	"context"
	"net"
	"net/netip"
	"time"
)

// Mapping describes how the NAT in front of this device assigns public ports.
type Mapping string

const (
	// MappingUnknown: not enough STUN answers to tell.
	MappingUnknown Mapping = "unknown"
	// MappingIndependent: the same public address and port is used whichever
	// server is contacted ("cone" NAT, or no NAT). Direct connections are likely.
	MappingIndependent Mapping = "independent"
	// MappingDependent: a different public port is used per destination
	// ("symmetric" NAT). Direct connections usually fail and the relay is needed.
	MappingDependent Mapping = "dependent"
)

// Querier asks a STUN server for this socket's public address.
type Querier interface {
	QuerySTUN(ctx context.Context, server netip.AddrPort) (netip.AddrPort, error)
}

// Report is the result of a network check.
type Report struct {
	Mapping   Mapping
	Reflexive netip.AddrPort   // public address seen by the first server that answered (zero if none)
	Local     []netip.AddrPort // this device's own interface addresses with the UDP port
}

// Endpoints lists the addresses to advertise to peers, as (address, kind) pairs.
func (r Report) Endpoints() (addrs []netip.AddrPort, kinds []string) {
	for _, a := range r.Local {
		addrs, kinds = append(addrs, a), append(kinds, "local")
	}
	if r.Reflexive.IsValid() {
		addrs, kinds = append(addrs, r.Reflexive), append(kinds, "stun")
	}
	return addrs, kinds
}

// Run queries up to two STUN servers from the same socket and classifies the NAT.
//
// Two servers are needed to see whether the mapping depends on the destination.
// If both are on the same IP address (as in a small deployment, on two ports)
// only port-dependent mapping can be detected, not address-dependent mapping.
func Run(ctx context.Context, q Querier, servers []netip.AddrPort, port uint16, allowLoopback bool, exclude ...netip.Prefix) Report {
	rep := Report{Mapping: MappingUnknown, Local: LocalCandidates(port, allowLoopback, exclude...)}
	var answers []netip.AddrPort
	for _, s := range servers {
		if len(answers) == 2 {
			break
		}
		qctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		addr, err := q.QuerySTUN(qctx, s)
		cancel()
		if ctx.Err() != nil {
			break
		}
		if err == nil {
			answers = append(answers, addr)
		}
	}
	if len(answers) > 0 {
		rep.Reflexive = answers[0]
	}
	if len(answers) == 2 {
		if answers[0] == answers[1] {
			rep.Mapping = MappingIndependent
		} else {
			rep.Mapping = MappingDependent
		}
	}
	return rep
}

// LocalCandidates returns this device's IPv4 interface addresses combined with port.
//
// Addresses inside any exclude prefix are skipped. Callers MUST exclude the TRUSS
// network itself: the tunnel interface carries the device's virtual IP, and
// advertising it would make peers "find a direct path" by probing each other
// through the tunnel, a loop that never reaches the real network.
func LocalCandidates(port uint16, allowLoopback bool, exclude ...netip.Prefix) []netip.AddrPort {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []netip.AddrPort
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagUp == 0 {
			continue
		}
		if ifc.Flags&net.FlagLoopback != 0 && !allowLoopback {
			continue
		}
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipn, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip, ok := netip.AddrFromSlice(ipn.IP)
			if !ok {
				continue
			}
			ip = ip.Unmap()
			if !ip.Is4() || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() || inAny(exclude, ip) {
				continue
			}
			out = append(out, netip.AddrPortFrom(ip, port))
		}
	}
	return out
}

// ResolveServers turns "host:port" strings into IPv4 addresses, skipping any
// that cannot be resolved.
func ResolveServers(list []string) []netip.AddrPort {
	var out []netip.AddrPort
	for _, s := range list {
		if ap, err := netip.ParseAddrPort(s); err == nil {
			out = append(out, ap)
			continue
		}
		host, portStr, err := net.SplitHostPort(s)
		if err != nil {
			continue
		}
		port, err := net.LookupPort("udp", portStr)
		if err != nil {
			continue
		}
		ips, err := net.LookupIP(host)
		if err != nil {
			continue
		}
		for _, ip := range ips {
			if a, ok := netip.AddrFromSlice(ip.To4()); ok && a.IsValid() {
				out = append(out, netip.AddrPortFrom(a, uint16(port)))
				break
			}
		}
	}
	return out
}

func inAny(prefixes []netip.Prefix, a netip.Addr) bool {
	for _, p := range prefixes {
		if p.Contains(a) {
			return true
		}
	}
	return false
}
