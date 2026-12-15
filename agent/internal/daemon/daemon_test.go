package daemon

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/netstack"

	"github.com/Hrishikeshgithub/TRUSS/agent/internal/control"
	"github.com/Hrishikeshgithub/TRUSS/agent/internal/keys"
	"github.com/Hrishikeshgithub/TRUSS/agent/internal/state"
	"github.com/Hrishikeshgithub/TRUSS/internal/relay"
	"github.com/Hrishikeshgithub/TRUSS/internal/relayproto"
)

const enrollKey = "test-enroll-key"

var relaySecret = []byte("test-relay-secret-0123456789")

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// fakeControl serves /api/v1/netmap for a mutable set of devices.
type fakeControl struct {
	srv       *httptest.Server
	relayAddr string
	noRelay   bool
	rejectAll bool

	mu      sync.Mutex
	devices []control.Device // in order; IDs 1..n
}

func newFakeControl(t *testing.T, relayAddr string) *fakeControl {
	t.Helper()
	f := &fakeControl{relayAddr: relayAddr}
	f.srv = httptest.NewServer(http.HandlerFunc(f.handle))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeControl) add(name, ip string, pair keys.Pair) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.devices = append(f.devices, control.Device{ID: int64(len(f.devices) + 1), Name: name, VirtualIP: ip, NodePublicKey: pair.PublicBase64()})
}

func (f *fakeControl) remove(name string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i, d := range f.devices {
		if d.Name == name {
			f.devices = append(f.devices[:i], f.devices[i+1:]...)
			return
		}
	}
}

func (f *fakeControl) handle(w http.ResponseWriter, r *http.Request) {
	if f.rejectAll || r.Header.Get("Authorization") != "Bearer "+enrollKey {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"missing or invalid enrollment key"}`))
		return
	}
	nodeKey := r.URL.Query().Get("node_key")
	f.mu.Lock()
	defer f.mu.Unlock()

	var self *control.Device
	for i := range f.devices {
		if f.devices[i].NodePublicKey == nodeKey {
			self = &f.devices[i]
		}
	}
	if self == nil {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"error":"no device is registered with this public key"}`))
		return
	}
	nm := control.Netmap{Self: *self, NetworkCIDR: "100.64.0.0/10", Peers: []control.Device{}}
	for _, d := range f.devices {
		if d.ID != self.ID {
			nm.Peers = append(nm.Peers, d)
		}
	}
	if !f.noRelay {
		raw, _ := hexKey(nodeKey)
		tok := relayproto.Token(relaySecret, raw)
		nm.Relay = &control.RelayInfo{Addr: "tcp://" + f.relayAddr, Token: hex.EncodeToString(tok[:])}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(nm)
}

func hexKey(b64 string) (relayproto.Key, error) {
	var k relayproto.Key
	raw, err := base64Decode(b64)
	copy(k[:], raw)
	return k, err
}

func startRelay(t *testing.T) string {
	t.Helper()
	srv, err := relay.New(relay.Config{Secret: relaySecret, Logger: quiet()})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(srv.Shutdown)
	return ln.Addr().String()
}

type agent struct {
	pair keys.Pair
	ip   netip.Addr
	id   state.Device
	net  chan *netstack.Net
}

func newAgent(t *testing.T, f *fakeControl, name, ip string) *agent {
	t.Helper()
	pair, err := keys.Generate()
	if err != nil {
		t.Fatal(err)
	}
	f.add(name, ip, pair)
	return &agent{
		pair: pair, ip: netip.MustParseAddr(ip), net: make(chan *netstack.Net, 1),
		id: state.Device{Server: f.srv.URL, Name: name, VirtualIP: ip, PrivateKey: pair.PrivateBase64(), PublicKey: pair.PublicBase64()},
	}
}

func (a *agent) opts() Options {
	return Options{
		Identity: a.id, EnrollKey: enrollKey, PollInterval: 100 * time.Millisecond, Logger: quiet(),
		OpenTUN: func(_ string, mtu int, addr netip.Prefix) (tun.Device, error) {
			dev, n, err := netstack.CreateNetTUN([]netip.Addr{addr.Addr()}, nil, mtu)
			if err == nil {
				a.net <- n
			}
			return dev, err
		},
	}
}

func (a *agent) run(t *testing.T) (stop func() error) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	errc := make(chan error, 1)
	go func() { errc <- Run(ctx, a.opts()) }()
	t.Cleanup(func() { cancel(); <-errc })
	return func() error { cancel(); return <-errc }
}

func serveEcho(t *testing.T, n *netstack.Net, ip netip.Addr, port uint16) {
	t.Helper()
	ln, err := n.ListenTCPAddrPort(netip.AddrPortFrom(ip, port))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				line, err := bufio.NewReader(c).ReadString('\n')
				if err == nil {
					_, _ = c.Write([]byte(strings.ToUpper(line)))
				}
			}()
		}
	}()
}

// tryRoundTrip returns the echoed text or an error within the timeout.
func tryRoundTrip(n *netstack.Net, to netip.AddrPort, msg string, timeout time.Duration) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	c, err := n.DialContextTCPAddrPort(ctx, to)
	if err != nil {
		return "", err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(timeout))
	if _, err := c.Write([]byte(msg + "\n")); err != nil {
		return "", err
	}
	line, err := bufio.NewReader(c).ReadString('\n')
	return strings.TrimSpace(line), err
}

func waitNet(t *testing.T, a *agent) *netstack.Net {
	t.Helper()
	select {
	case n := <-a.net:
		return n
	case <-time.After(10 * time.Second):
		t.Fatal("agent never created its network interface")
		return nil
	}
}

func TestTwoAgentsConnectAndRevocationCutsAccess(t *testing.T) {
	relayAddr := startRelay(t)
	f := newFakeControl(t, relayAddr)
	a := newAgent(t, f, "laptop", "100.64.0.1")
	b := newAgent(t, f, "phone", "100.64.0.2")

	a.run(t)
	b.run(t)
	na, nb := waitNet(t, a), waitNet(t, b)
	serveEcho(t, nb, b.ip, 9000)

	var got string
	var err error
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if got, err = tryRoundTrip(na, netip.AddrPortFrom(b.ip, 9000), "hello", 3*time.Second); err == nil {
			break
		}
	}
	if err != nil || got != "HELLO" {
		t.Fatalf("laptop -> phone through the daemons: got %q, err %v", got, err)
	}

	// Revoke the phone on the "server": within a few polls the laptop must drop it.
	f.remove("phone")
	time.Sleep(600 * time.Millisecond)
	if _, err := tryRoundTrip(na, netip.AddrPortFrom(b.ip, 9000), "still there?", 2*time.Second); err == nil {
		t.Fatal("laptop can still reach the phone after it was removed from the network")
	}
}

func TestRunFailsFastWhenRejected(t *testing.T) {
	f := newFakeControl(t, startRelay(t))
	a := newAgent(t, f, "laptop", "100.64.0.1")
	f.rejectAll = true

	done := make(chan error, 1)
	go func() { done <- Run(context.Background(), a.opts()) }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("Run succeeded although the server rejected the device")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run kept retrying a permanent rejection")
	}
}

func TestRunFailsWithoutRelay(t *testing.T) {
	f := newFakeControl(t, "127.0.0.1:1")
	f.noRelay = true
	a := newAgent(t, f, "laptop", "100.64.0.1")
	if err := Run(context.Background(), a.opts()); err == nil || !strings.Contains(err.Error(), "relay") {
		t.Fatalf("err = %v, want an error about the missing relay", err)
	}
}

func TestRunRejectsDamagedIdentity(t *testing.T) {
	f := newFakeControl(t, "127.0.0.1:1")
	a := newAgent(t, f, "laptop", "100.64.0.1")
	other, _ := keys.Generate()
	a.id.PublicKey = other.PublicBase64() // does not belong to the private key

	if err := Run(context.Background(), a.opts()); err == nil {
		t.Fatal("Run accepted an identity whose public key does not match its private key")
	}
}

func TestRunStopsWhenContextCancelledWhileServerDown(t *testing.T) {
	f := newFakeControl(t, "127.0.0.1:1")
	a := newAgent(t, f, "laptop", "100.64.0.1")
	f.srv.Close() // control server unreachable

	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- Run(ctx, a.opts()) }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("expected an error")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not stop when its context ended")
	}
}

func TestRunRequiresOpenTUN(t *testing.T) {
	if err := Run(context.Background(), Options{}); err == nil {
		t.Fatal("expected an error without OpenTUN")
	}
}

func base64Decode(s string) ([]byte, error) { return base64.StdEncoding.DecodeString(s) }
