package tunnel

import (
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"

	"golang.zx2c4.com/wireguard/conn"

	"github.com/Hrishikeshgithub/TRUSS/agent/internal/keys"
	"github.com/Hrishikeshgithub/TRUSS/agent/internal/relayclient"
	"github.com/Hrishikeshgithub/TRUSS/internal/relayproto"
)

func newBind(t *testing.T, disableDirect bool) *MagicBind {
	t.Helper()
	pair, err := keys.Generate()
	if err != nil {
		t.Fatal(err)
	}
	c, err := relayclient.New(relayclient.Config{Addr: "127.0.0.1:1", Key: relayproto.Key(pair.Public)})
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewMagicBind(MagicConfig{Relay: c, PrivateKey: pair.Private, DisableDirect: disableDirect})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestNewMagicBindValidates(t *testing.T) {
	if _, err := NewMagicBind(MagicConfig{}); err == nil {
		t.Fatal("expected an error without a relay client")
	}
}

func TestParseEndpointRoundTrip(t *testing.T) {
	b := newBind(t, true)
	var key relayproto.Key
	for i := range key {
		key[i] = byte(i)
	}
	ep, err := b.ParseEndpoint(EndpointString(key))
	if err != nil {
		t.Fatal(err)
	}
	if ep.DstToString() != EndpointString(key) {
		t.Fatalf("DstToString = %q", ep.DstToString())
	}
	if string(ep.DstToBytes()) != string(key[:]) {
		t.Fatal("DstToBytes does not return the key")
	}
	if !ep.DstIP().Is4() {
		t.Fatal("DstIP must be a valid IPv4 address (used by the rate limiter)")
	}
}

func TestParseEndpointRejectsBadInput(t *testing.T) {
	b := newBind(t, true)
	for _, s := range []string{"", "1.2.3.4:51820", "relay:", "relay:zz", "relay:abcd", "relay:" + strings.Repeat("a", 66)} {
		if _, err := b.ParseEndpoint(s); err == nil {
			t.Errorf("%q accepted", s)
		}
	}
}

func TestOpenCloseReopen(t *testing.T) {
	for _, disable := range []bool{true, false} {
		b := newBind(t, disable)
		fns, port, err := b.Open(0)
		if err != nil {
			t.Fatal(err)
		}
		wantFns := 2
		if disable {
			wantFns = 1
		}
		if len(fns) != wantFns {
			t.Fatalf("disable=%v: %d receive functions, want %d", disable, len(fns), wantFns)
		}
		if (port == 0) != disable {
			t.Fatalf("disable=%v: port = %d", disable, port)
		}
		if _, _, err := b.Open(0); !errors.Is(err, conn.ErrBindAlreadyOpen) {
			t.Fatalf("second Open: %v, want ErrBindAlreadyOpen", err)
		}
		if err := b.Close(); err != nil {
			t.Fatal(err)
		}
		if err := b.Close(); err != nil {
			t.Fatalf("Close must be idempotent: %v", err)
		}
		if _, _, err := b.Open(0); err != nil {
			t.Fatalf("reopen: %v (wireguard-go reopens the bind when settings change)", err)
		}
		_ = b.Close()
	}
}

func TestReceiveFuncsReturnErrClosedAfterClose(t *testing.T) {
	// All receive goroutines must stop with net.ErrClosed so wireguard-go can shut down.
	b := newBind(t, false)
	fns, _, _ := b.Open(0)
	results := make(chan error, len(fns))
	for _, fn := range fns {
		fn := fn
		go func() {
			_, err := fn([][]byte{make([]byte, 2048)}, []int{0}, make([]conn.Endpoint, 1))
			results <- err
		}()
	}
	_ = b.Close()
	for range fns {
		if err := <-results; !errors.Is(err, net.ErrClosed) {
			t.Fatalf("receive function returned %v, want net.ErrClosed", err)
		}
	}
}

func TestSendRejectsWrongEndpointAndClosedBind(t *testing.T) {
	b := newBind(t, true)
	ep, _ := b.ParseEndpoint(EndpointString(relayproto.Key{2}))

	if err := b.Send([][]byte{{1}}, ep); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Send on a closed bind: %v, want net.ErrClosed", err)
	}
	_, _, _ = b.Open(0)
	defer b.Close()
	if err := b.Send([][]byte{{1}}, wrongEndpoint{}); !errors.Is(err, conn.ErrWrongEndpointType) {
		t.Fatalf("Send with a foreign endpoint: %v, want ErrWrongEndpointType", err)
	}
	if err := b.Send([][]byte{{1}}, ep); !errors.Is(err, relayclient.ErrNotConnected) {
		t.Fatalf("Send while the relay is down: %v, want ErrNotConnected", err)
	}
}

type wrongEndpoint struct{ conn.Endpoint }

func TestCandidatesInsideTheVirtualNetworkAreIgnored(t *testing.T) {
	pair, _ := keys.Generate()
	c, _ := relayclient.New(relayclient.Config{Addr: "127.0.0.1:1", Key: relayproto.Key(pair.Public)})
	b, err := NewMagicBind(MagicConfig{Relay: c, PrivateKey: pair.Private, Network: netip.MustParsePrefix("100.64.0.0/10")})
	if err != nil {
		t.Fatal(err)
	}
	peer := relayproto.Key{9}
	real := netip.MustParseAddrPort("203.0.113.7:4000")
	virtual := netip.MustParseAddrPort("100.64.0.2:4000") // the peer's tunnel address: probing it would loop
	b.UpdatePeers(map[relayproto.Key][]netip.AddrPort{peer: {virtual, real, {}}})

	b.mu.Lock()
	got := append([]netip.AddrPort(nil), b.peers[peer].configured...)
	addLearned(b, b.peers[peer], virtual)
	addLearned(b, b.peers[peer], netip.MustParseAddrPort("100.100.1.1:1"))
	learned := append([]netip.AddrPort(nil), b.peers[peer].learned...)
	b.mu.Unlock()

	if len(got) != 1 || got[0] != real {
		t.Fatalf("configured candidates = %v, want only %v", got, real)
	}
	if len(learned) != 0 {
		t.Fatalf("learned candidates = %v; addresses inside the virtual network must never be learned", learned)
	}
}
