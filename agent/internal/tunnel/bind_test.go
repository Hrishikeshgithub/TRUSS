package tunnel

import (
	"errors"
	"net"
	"strings"
	"testing"

	"golang.zx2c4.com/wireguard/conn"

	"github.com/Hrishikeshgithub/TRUSS/agent/internal/relayclient"
	"github.com/Hrishikeshgithub/TRUSS/internal/relayproto"
)

func newBind(t *testing.T) *RelayBind {
	t.Helper()
	c, err := relayclient.New(relayclient.Config{Addr: "127.0.0.1:1", Key: relayproto.Key{1}})
	if err != nil {
		t.Fatal(err)
	}
	return NewRelayBind(c)
}

func TestParseEndpointRoundTrip(t *testing.T) {
	b := newBind(t)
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
	b := newBind(t)
	for _, s := range []string{"", "1.2.3.4:51820", "relay:", "relay:zz", "relay:abcd", "relay:" + strings.Repeat("a", 66)} {
		if _, err := b.ParseEndpoint(s); err == nil {
			t.Errorf("%q accepted", s)
		}
	}
}

func TestOpenCloseReopen(t *testing.T) {
	b := newBind(t)
	fns, port, err := b.Open(0)
	if err != nil || len(fns) != 1 || port != 0 {
		t.Fatalf("Open: %v %d %v", fns, port, err)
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
}

func TestReceiveReturnsErrClosedAfterClose(t *testing.T) {
	b := newBind(t)
	fns, _, _ := b.Open(0)
	buf := [][]byte{make([]byte, 2048)}
	sizes := []int{0}
	eps := make([]conn.Endpoint, 1)

	errc := make(chan error, 1)
	go func() { _, err := fns[0](buf, sizes, eps); errc <- err }()
	_ = b.Close()
	if err := <-errc; !errors.Is(err, net.ErrClosed) {
		t.Fatalf("err = %v, want net.ErrClosed so wireguard-go stops its receive goroutine", err)
	}
}

func TestSendRejectsWrongEndpointAndClosedBind(t *testing.T) {
	b := newBind(t)
	ep, _ := b.ParseEndpoint(EndpointString(relayproto.Key{2}))

	if err := b.Send([][]byte{{1}}, ep); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Send on a closed bind: %v, want net.ErrClosed", err)
	}
	_, _, _ = b.Open(0)
	if err := b.Send([][]byte{{1}}, wrongEndpoint{}); !errors.Is(err, conn.ErrWrongEndpointType) {
		t.Fatalf("Send with a foreign endpoint: %v, want ErrWrongEndpointType", err)
	}
	// connected-less relay: Send surfaces the relay error rather than panicking
	if err := b.Send([][]byte{{1}}, ep); !errors.Is(err, relayclient.ErrNotConnected) {
		t.Fatalf("Send while the relay is down: %v, want ErrNotConnected", err)
	}
}

type wrongEndpoint struct{ conn.Endpoint }
