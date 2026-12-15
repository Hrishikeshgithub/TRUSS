package netcheck

import (
	"context"
	"errors"
	"net/netip"
	"testing"
)

type fakeQuerier struct {
	answers map[netip.AddrPort]netip.AddrPort
	calls   []netip.AddrPort
}

func (f *fakeQuerier) QuerySTUN(_ context.Context, s netip.AddrPort) (netip.AddrPort, error) {
	f.calls = append(f.calls, s)
	if a, ok := f.answers[s]; ok {
		return a, nil
	}
	return netip.AddrPort{}, errors.New("no answer")
}

var (
	s1 = netip.MustParseAddrPort("203.0.113.1:3478")
	s2 = netip.MustParseAddrPort("203.0.113.1:3479")
	s3 = netip.MustParseAddrPort("203.0.113.1:3480")
	m1 = netip.MustParseAddrPort("198.51.100.7:40000")
	m2 = netip.MustParseAddrPort("198.51.100.7:40001")
)

func TestIndependentMapping(t *testing.T) {
	q := &fakeQuerier{answers: map[netip.AddrPort]netip.AddrPort{s1: m1, s2: m1}}
	r := Run(context.Background(), q, []netip.AddrPort{s1, s2}, 41641, false)
	if r.Mapping != MappingIndependent || r.Reflexive != m1 {
		t.Fatalf("%+v", r)
	}
}

func TestDependentMapping(t *testing.T) {
	q := &fakeQuerier{answers: map[netip.AddrPort]netip.AddrPort{s1: m1, s2: m2}}
	r := Run(context.Background(), q, []netip.AddrPort{s1, s2}, 41641, false)
	if r.Mapping != MappingDependent {
		t.Fatalf("%+v", r)
	}
}

func TestUnknownWithOneOrNoAnswer(t *testing.T) {
	one := &fakeQuerier{answers: map[netip.AddrPort]netip.AddrPort{s1: m1}}
	r := Run(context.Background(), one, []netip.AddrPort{s1, s2}, 1, false)
	if r.Mapping != MappingUnknown || r.Reflexive != m1 {
		t.Fatalf("one answer: %+v", r)
	}
	none := &fakeQuerier{}
	r = Run(context.Background(), none, []netip.AddrPort{s1, s2}, 1, false)
	if r.Mapping != MappingUnknown || r.Reflexive.IsValid() {
		t.Fatalf("no answer: %+v", r)
	}
	if r := Run(context.Background(), none, nil, 1, false); r.Mapping != MappingUnknown {
		t.Fatalf("no servers: %+v", r)
	}
}

func TestUsesTheFirstTwoAnsweringServersOnly(t *testing.T) {
	q := &fakeQuerier{answers: map[netip.AddrPort]netip.AddrPort{s1: m1, s2: m1, s3: m2}}
	r := Run(context.Background(), q, []netip.AddrPort{s1, s2, s3}, 1, false)
	if len(q.calls) != 2 || r.Mapping != MappingIndependent {
		t.Fatalf("calls %v, report %+v", q.calls, r)
	}
	// a dead first server is skipped
	q = &fakeQuerier{answers: map[netip.AddrPort]netip.AddrPort{s2: m1, s3: m1}}
	r = Run(context.Background(), q, []netip.AddrPort{s1, s2, s3}, 1, false)
	if r.Mapping != MappingIndependent {
		t.Fatalf("%+v", r)
	}
}

func TestCancelledContextStopsEarly(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	q := &fakeQuerier{answers: map[netip.AddrPort]netip.AddrPort{s1: m1, s2: m1}}
	if r := Run(ctx, q, []netip.AddrPort{s1, s2}, 1, false); r.Mapping != MappingUnknown {
		t.Fatalf("%+v", r)
	}
}

func TestEndpointsListsLocalThenReflexive(t *testing.T) {
	r := Report{
		Local:     []netip.AddrPort{netip.MustParseAddrPort("192.168.1.2:41641")},
		Reflexive: m1,
	}
	addrs, kinds := r.Endpoints()
	if len(addrs) != 2 || kinds[0] != "local" || kinds[1] != "stun" || addrs[1] != m1 {
		t.Fatalf("%v %v", addrs, kinds)
	}
	addrs, _ = Report{}.Endpoints()
	if len(addrs) != 0 {
		t.Fatalf("%v", addrs)
	}
}

func TestLocalCandidatesLoopbackSwitch(t *testing.T) {
	with := LocalCandidates(5555, true)
	has := func(list []netip.AddrPort, a string) bool {
		for _, x := range list {
			if x.Addr().String() == a && x.Port() == 5555 {
				return true
			}
		}
		return false
	}
	if !has(with, "127.0.0.1") {
		t.Skipf("no loopback interface on this machine: %v", with)
	}
	if has(LocalCandidates(5555, false), "127.0.0.1") {
		t.Fatal("loopback address included although it was not allowed")
	}
	for _, a := range with {
		if a.Addr().Is6() || a.Addr().IsMulticast() || a.Addr().IsUnspecified() {
			t.Fatalf("unexpected candidate %v", a)
		}
	}
}

func TestResolveServers(t *testing.T) {
	got := ResolveServers([]string{"127.0.0.1:3478", "not a server", "also:bad:format", ":3478", "198.51.100.5:3479"})
	if len(got) != 2 || got[0].String() != "127.0.0.1:3478" || got[1].String() != "198.51.100.5:3479" {
		t.Fatalf("%v", got)
	}
}

func TestLocalCandidatesExcludeTheTunnelNetwork(t *testing.T) {
	all := LocalCandidates(5555, true)
	if len(all) == 0 {
		t.Skip("no interfaces with IPv4 addresses")
	}
	// Excluding the prefix that contains the first address must remove exactly those addresses.
	victim := netip.PrefixFrom(all[0].Addr(), 32)
	for _, a := range LocalCandidates(5555, true, victim) {
		if a.Addr() == victim.Addr() {
			t.Fatalf("excluded address %v is still advertised", victim)
		}
	}
	rep := Run(context.Background(), &fakeQuerier{}, nil, 5555, true, victim)
	for _, a := range rep.Local {
		if a.Addr() == victim.Addr() {
			t.Fatalf("Run advertised the excluded address %v", victim)
		}
	}
}
