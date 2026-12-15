package ipam

import (
	"errors"
	"net/netip"
	"testing"
)

var cgnat = netip.MustParsePrefix("100.64.0.0/10")

func TestFirstAddressIsDotOne(t *testing.T) {
	got, err := Allocate(cgnat, nil)
	if err != nil {
		t.Fatal(err)
	}
	if want := netip.MustParseAddr("100.64.0.1"); got != want {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestSkipsUsedAndFillsGaps(t *testing.T) {
	used := []netip.Addr{
		netip.MustParseAddr("100.64.0.1"),
		netip.MustParseAddr("100.64.0.2"),
		netip.MustParseAddr("100.64.0.4"),
	}
	got, err := Allocate(cgnat, used)
	if err != nil {
		t.Fatal(err)
	}
	if want := netip.MustParseAddr("100.64.0.3"); got != want {
		t.Fatalf("got %v, want %v (should fill the gap)", got, want)
	}
}

func TestCrossesOctetBoundary(t *testing.T) {
	var used []netip.Addr
	for a := netip.MustParseAddr("100.64.0.1"); a != netip.MustParseAddr("100.64.1.0"); a = a.Next() {
		used = append(used, a)
	}
	got, err := Allocate(cgnat, used)
	if err != nil {
		t.Fatal(err)
	}
	if want := netip.MustParseAddr("100.64.1.0"); got != want {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestFullNetwork(t *testing.T) {
	p := netip.MustParsePrefix("10.0.0.0/30") // .0 network, .1 .2 usable, .3 last
	used := []netip.Addr{netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("10.0.0.2")}
	if _, err := Allocate(p, used); !errors.Is(err, ErrFull) {
		t.Fatalf("err = %v, want ErrFull", err)
	}
}

func TestNeverReturnsNetworkOrLastAddress(t *testing.T) {
	p := netip.MustParsePrefix("10.0.0.0/30")
	seen := map[netip.Addr]bool{}
	var used []netip.Addr
	for {
		a, err := Allocate(p, used)
		if err != nil {
			break
		}
		seen[a] = true
		used = append(used, a)
	}
	if seen[netip.MustParseAddr("10.0.0.0")] || seen[netip.MustParseAddr("10.0.0.3")] {
		t.Fatalf("allocated a reserved address: %v", seen)
	}
	if len(seen) != 2 {
		t.Fatalf("allocated %d addresses, want 2", len(seen))
	}
}

func TestRejectsIPv6(t *testing.T) {
	if _, err := Allocate(netip.MustParsePrefix("fd7a::/48"), nil); err == nil {
		t.Fatal("expected an error for an IPv6 prefix")
	}
}

func TestIgnoresUsedAddressesOutsidePrefix(t *testing.T) {
	used := []netip.Addr{netip.MustParseAddr("192.168.1.1")}
	got, err := Allocate(cgnat, used)
	if err != nil {
		t.Fatal(err)
	}
	if got != netip.MustParseAddr("100.64.0.1") {
		t.Fatalf("got %v", got)
	}
}
