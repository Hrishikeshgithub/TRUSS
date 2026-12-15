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
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/netstack"

	"github.com/Hrishikeshgithub/TRUSS/agent/internal/control"
	"github.com/Hrishikeshgithub/TRUSS/agent/internal/keys"
	"github.com/Hrishikeshgithub/TRUSS/agent/internal/state"
	"github.com/Hrishikeshgithub/TRUSS/agent/internal/status"
	"github.com/Hrishikeshgithub/TRUSS/internal/relay"
	"github.com/Hrishikeshgithub/TRUSS/internal/relayproto"
	"github.com/Hrishikeshgithub/TRUSS/internal/stun"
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

	stunList []string

	mu      sync.Mutex
	devices []control.Device // in order; IDs 1..n
	eps     map[int64][]control.Endpoint
	nat     map[int64]string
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

	if r.Method == http.MethodPut && r.URL.Path == "/api/v1/endpoints" {
		var req control.EndpointsRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if f.eps == nil {
			f.eps, f.nat = map[int64][]control.Endpoint{}, map[int64]string{}
		}
		f.eps[self.ID], f.nat[self.ID] = req.Endpoints, req.NATMapping
		w.WriteHeader(http.StatusNoContent)
		return
	}

	nm := control.Netmap{Self: *self, NetworkCIDR: "100.64.0.0/10", Peers: []control.Peer{}, STUN: f.stunList}
	for _, d := range f.devices {
		if d.ID != self.ID {
			nm.Peers = append(nm.Peers, control.Peer{Device: d, Endpoints: f.eps[d.ID]})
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

func (f *fakeControl) reportedNAT(id int64) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.nat[id]
}

func (f *fakeControl) reportedEndpoints(id int64) []control.Endpoint {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]control.Endpoint(nil), f.eps[id]...)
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
	pair   keys.Pair
	ip     netip.Addr
	id     state.Device
	net    chan *netstack.Net
	tweak  func(*Options)
	status string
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
	o := a.baseOpts()
	if a.tweak != nil {
		a.tweak(&o)
	}
	return o
}

func (a *agent) baseOpts() Options {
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

// ---------------- direct connections ----------------

func startSTUN(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = stun.Serve(pc) }()
	t.Cleanup(func() { pc.Close() })
	return pc.LocalAddr().String()
}

func readStatus(path string) (status.Status, bool) {
	st, err := status.Read(path)
	return st, err == nil
}

func peerPath(path, name string) string {
	st, ok := readStatus(path)
	if !ok {
		return ""
	}
	for _, p := range st.Peers {
		if p.Name == name {
			return p.Path
		}
	}
	return ""
}

func waitUntil(t *testing.T, what string, timeout time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(25 * time.Millisecond)
	}
}

func TestAgentsDiscoverEachOtherAndSwitchToADirectPath(t *testing.T) {
	relayAddr := startRelay(t)
	f := newFakeControl(t, relayAddr)
	f.stunList = []string{startSTUN(t), startSTUN(t)} // two servers: lets the agents classify their NAT

	dir := t.TempDir()
	a := newAgent(t, f, "laptop", "100.64.0.1")
	b := newAgent(t, f, "phone", "100.64.0.2")
	for _, ag := range []*agent{a, b} {
		ag := ag
		ag.status = filepath.Join(dir, ag.id.Name+".json")
		ag.tweak = func(o *Options) {
			o.AllowLoopback, o.StatusPath, o.SearchInterval = true, ag.status, 100*time.Millisecond
		}
	}
	a.run(t)
	b.run(t)
	na, nb := waitNet(t, a), waitNet(t, b)
	serveEcho(t, nb, b.ip, 9000)

	// Both sides learn their addresses through STUN and report them.
	waitUntil(t, "endpoints to be reported", 10*time.Second, func() bool {
		return len(f.reportedEndpoints(1)) > 0 && len(f.reportedEndpoints(2)) > 0
	})
	eps := f.reportedEndpoints(1)
	hasKind := func(kind string) bool {
		for _, e := range eps {
			if e.Kind == kind {
				return true
			}
		}
		return false
	}
	if !hasKind("local") || !hasKind("stun") {
		t.Fatalf("laptop reported %+v; want both a local and a stun endpoint", eps)
	}
	if got := f.reportedNAT(1); got != "independent" {
		t.Fatalf("reported nat_mapping = %q; on loopback (no NAT) both STUN servers see the same address", got)
	}

	// Traffic works, and the path becomes direct on both sides.
	var got string
	var err error
	for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); {
		if got, err = tryRoundTrip(na, netip.AddrPortFrom(b.ip, 9000), "hello", 3*time.Second); err == nil {
			break
		}
	}
	if err != nil || got != "HELLO" {
		t.Fatalf("laptop -> phone: got %q, err %v", got, err)
	}
	waitUntil(t, "the laptop to see a direct path to the phone", 15*time.Second, func() bool { return peerPath(a.status, "phone") == "direct" })
	waitUntil(t, "the phone to see a direct path to the laptop", 15*time.Second, func() bool { return peerPath(b.status, "laptop") == "direct" })

	st, _ := readStatus(a.status)
	if st.NATMapping != "independent" || st.Reflexive == "" {
		t.Fatalf("status = %+v", st)
	}
	if st.Peers[0].DirectAddr == "" || st.Peers[0].FoundAfterMs <= 0 {
		t.Fatalf("direct peer status lacks details: %+v", st.Peers[0])
	}
	if got, err := tryRoundTrip(na, netip.AddrPortFrom(b.ip, 9000), "now direct", 5*time.Second); err != nil || got != "NOW DIRECT" {
		t.Fatalf("over the direct path: got %q, err %v", got, err)
	}
}

func TestDisableDirectKeepsEverythingOnTheRelay(t *testing.T) {
	relayAddr := startRelay(t)
	f := newFakeControl(t, relayAddr)
	f.stunList = []string{startSTUN(t), startSTUN(t)}

	dir := t.TempDir()
	a := newAgent(t, f, "laptop", "100.64.0.1")
	b := newAgent(t, f, "phone", "100.64.0.2")
	for _, ag := range []*agent{a, b} {
		ag := ag
		ag.status = filepath.Join(dir, ag.id.Name+".json")
		ag.tweak = func(o *Options) { o.DisableDirect, o.StatusPath, o.AllowLoopback = true, ag.status, true }
	}
	a.run(t)
	b.run(t)
	na, nb := waitNet(t, a), waitNet(t, b)
	serveEcho(t, nb, b.ip, 9000)

	var got string
	var err error
	for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); {
		if got, err = tryRoundTrip(na, netip.AddrPortFrom(b.ip, 9000), "relay only", 3*time.Second); err == nil {
			break
		}
	}
	if err != nil || got != "RELAY ONLY" {
		t.Fatalf("got %q, err %v", got, err)
	}
	time.Sleep(500 * time.Millisecond)
	if p := peerPath(a.status, "phone"); p != "relay" {
		t.Fatalf("path = %q, want relay when direct connections are disabled", p)
	}
	if n := len(f.reportedEndpoints(1)); n != 0 {
		t.Fatalf("a relay-only device reported %d endpoints; it should advertise none", n)
	}
}
