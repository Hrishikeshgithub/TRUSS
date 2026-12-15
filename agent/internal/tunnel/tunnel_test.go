package tunnel

import (
	"bufio"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/tun/netstack"

	"github.com/Hrishikeshgithub/TRUSS/agent/internal/disco"
	"github.com/Hrishikeshgithub/TRUSS/agent/internal/keys"
	"github.com/Hrishikeshgithub/TRUSS/agent/internal/relayclient"
	"github.com/Hrishikeshgithub/TRUSS/internal/relay"
	"github.com/Hrishikeshgithub/TRUSS/internal/relayproto"
	"github.com/Hrishikeshgithub/TRUSS/internal/stun"
)

var relaySecret = []byte("test-relay-secret-0123456789")

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

type node struct {
	pair keys.Pair
	key  relayproto.Key
	ip   netip.Addr
	net  *netstack.Net
	tun  *Tunnel
	bind *MagicBind
}

func startRelay(t *testing.T) (*relay.Server, string) {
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
	return srv, ln.Addr().String()
}

// newNode builds a device whose "network interface" is a userspace netstack,
// so whole tunnels can be tested in-process, without root or a TUN driver.
// direct=false makes it relay-only.
func newNode(t *testing.T, relayAddr, ip string, direct bool, opts ...func(*MagicConfig)) *node {
	t.Helper()
	pair, err := keys.Generate()
	if err != nil {
		t.Fatal(err)
	}
	n := &node{pair: pair, key: relayproto.Key(pair.Public), ip: netip.MustParseAddr(ip)}

	rc, err := relayclient.New(relayclient.Config{Addr: relayAddr, Key: n.key, Token: relayproto.Token(relaySecret, n.key), Logger: quiet()})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	rc.Start(ctx)

	mc := MagicConfig{
		Relay: rc, PrivateKey: pair.Private, DisableDirect: !direct, Logger: quiet(),
		SearchInterval: 100 * time.Millisecond, KeepaliveInterval: 200 * time.Millisecond, DirectTimeout: 1500 * time.Millisecond,
	}
	for _, o := range opts {
		o(&mc)
	}
	bind, err := NewMagicBind(mc)
	if err != nil {
		t.Fatal(err)
	}
	tdev, nstack, err := netstack.CreateNetTUN([]netip.Addr{n.ip}, nil, 1280)
	if err != nil {
		t.Fatal(err)
	}
	tn, err := Start(tdev, bind, pair.Private, Options{})
	if err != nil {
		t.Fatal(err)
	}
	n.net, n.tun, n.bind = nstack, tn, bind
	t.Cleanup(func() { tn.Close(); cancel(); rc.Close() })
	return n
}

func (n *node) peer() Peer {
	return Peer{Key: n.key, AllowedIPs: []netip.Prefix{netip.PrefixFrom(n.ip, 32)}}
}

func (n *node) udpAddr() netip.AddrPort {
	return netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), n.bind.LocalPort())
}

// connect makes a and b peers of each other (WireGuard peers and probe candidates).
func connect(t *testing.T, a, b *node, withCandidates bool) {
	t.Helper()
	if err := a.tun.SetPeers([]Peer{b.peer()}); err != nil {
		t.Fatal(err)
	}
	if err := b.tun.SetPeers([]Peer{a.peer()}); err != nil {
		t.Fatal(err)
	}
	cands := func(o *node) []netip.AddrPort {
		if withCandidates {
			return []netip.AddrPort{o.udpAddr()}
		}
		return nil
	}
	a.bind.UpdatePeers(map[relayproto.Key][]netip.AddrPort{b.key: cands(b)})
	b.bind.UpdatePeers(map[relayproto.Key][]netip.AddrPort{a.key: cands(a)})
	if withCandidates {
		a.bind.SetLocalCandidates([]netip.AddrPort{a.udpAddr()})
		b.bind.SetLocalCandidates([]netip.AddrPort{b.udpAddr()})
	}
}

func echoServer(t *testing.T, n *node, port uint16) {
	t.Helper()
	ln, err := n.net.ListenTCPAddrPort(netip.AddrPortFrom(n.ip, port))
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
				r := bufio.NewReader(c)
				for {
					line, err := r.ReadString('\n')
					if err != nil {
						return
					}
					_, _ = c.Write([]byte(strings.ToUpper(line)))
				}
			}()
		}
	}()
}

func roundTrip(t *testing.T, from *node, to netip.AddrPort, msg string) string {
	t.Helper()
	got, err := tryRoundTrip(from, to, msg, 15*time.Second)
	if err != nil {
		t.Fatalf("round trip to %v: %v", to, err)
	}
	return got
}

func tryRoundTrip(from *node, to netip.AddrPort, msg string, timeout time.Duration) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	c, err := from.net.DialContextTCPAddrPort(ctx, to)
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

func waitFor(t *testing.T, what string, timeout time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func pathTo(n *node, peer relayproto.Key) (PathInfo, bool) {
	for _, p := range n.bind.Paths() {
		if p.Peer == peer {
			return p, true
		}
	}
	return PathInfo{}, false
}

func isDirect(n *node, peer relayproto.Key) bool {
	p, ok := pathTo(n, peer)
	return ok && p.Direct
}

// ---------------- relay-only behaviour (unchanged guarantees) ----------------

func TestTrafficFlowsThroughTheRelay(t *testing.T) {
	srv, addr := startRelay(t)
	a := newNode(t, addr, "100.64.0.1", false)
	b := newNode(t, addr, "100.64.0.2", false)
	echoServer(t, b, 9000)
	connect(t, a, b, false)

	if got := roundTrip(t, a, netip.AddrPortFrom(b.ip, 9000), "hello through the relay"); got != "HELLO THROUGH THE RELAY" {
		t.Fatalf("got %q", got)
	}
	if got := roundTrip(t, a, netip.AddrPortFrom(b.ip, 9000), "again"); got != "AGAIN" {
		t.Fatalf("got %q", got)
	}
	if st := srv.Stats(); st.PacketsForwarded == 0 {
		t.Fatalf("no packets went through the relay: %+v", st)
	}
	if a.bind.LocalPort() != 0 {
		t.Fatal("a relay-only bind must not open a UDP socket")
	}
}

func TestRelayOnlySeesCiphertext(t *testing.T) {
	_, relayAddr := startRelay(t)
	tapLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tapLn.Close() })
	seen := make(chan []byte, 4096)
	go func() {
		for {
			c, err := tapLn.Accept()
			if err != nil {
				return
			}
			up, err := net.Dial("tcp", relayAddr)
			if err != nil {
				c.Close()
				continue
			}
			pipe := func(dst, src net.Conn) {
				defer dst.Close()
				buf := make([]byte, 8192)
				for {
					n, err := src.Read(buf)
					if n > 0 {
						select {
						case seen <- append([]byte(nil), buf[:n]...):
						default:
						}
						if _, werr := dst.Write(buf[:n]); werr != nil {
							return
						}
					}
					if err != nil {
						return
					}
				}
			}
			go pipe(up, c)
			go pipe(c, up)
		}
	}()

	a := newNode(t, tapLn.Addr().String(), "100.64.0.1", false)
	b := newNode(t, tapLn.Addr().String(), "100.64.0.2", false)
	echoServer(t, b, 9000)
	connect(t, a, b, false)

	const secret = "TOP-SECRET-PLAINTEXT-MARKER"
	if got := roundTrip(t, a, netip.AddrPortFrom(b.ip, 9000), secret); got != secret {
		t.Fatalf("got %q", got)
	}
	time.Sleep(100 * time.Millisecond)
	total := 0
	for done := false; !done; {
		select {
		case chunk := <-seen:
			total += len(chunk)
			if strings.Contains(string(chunk), secret) || strings.Contains(string(chunk), strings.ToLower(secret)) {
				t.Fatal("plaintext crossed the relay")
			}
		default:
			done = true
		}
	}
	if total == 0 {
		t.Fatal("tap saw no traffic; the test proves nothing")
	}
}

func TestStrangerCannotReachAPeer(t *testing.T) {
	_, addr := startRelay(t)
	a := newNode(t, addr, "100.64.0.1", false)
	b := newNode(t, addr, "100.64.0.2", false)
	c := newNode(t, addr, "100.64.0.3", false) // knows nobody, nobody knows it
	echoServer(t, b, 9000)
	connect(t, a, b, false)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if conn, err := c.net.DialContextTCPAddrPort(ctx, netip.AddrPortFrom(b.ip, 9000)); err == nil {
		conn.Close()
		t.Fatal("a device that is not a peer reached another device")
	}
	if got := roundTrip(t, a, netip.AddrPortFrom(b.ip, 9000), "ok"); got != "OK" {
		t.Fatalf("got %q", got)
	}
}

func TestSetPeersAddRemoveAndIdempotent(t *testing.T) {
	_, addr := startRelay(t)
	a := newNode(t, addr, "100.64.0.1", false)
	b := newNode(t, addr, "100.64.0.2", false)
	echoServer(t, b, 9000)
	connect(t, a, b, false)

	if err := a.tun.SetPeers([]Peer{b.peer()}); err != nil { // no change: must be a no-op
		t.Fatal(err)
	}
	if a.tun.PeerCount() != 1 {
		t.Fatalf("PeerCount = %d, want 1", a.tun.PeerCount())
	}
	if got := roundTrip(t, a, netip.AddrPortFrom(b.ip, 9000), "x"); got != "X" {
		t.Fatalf("got %q", got)
	}

	if err := a.tun.SetPeers(nil); err != nil { // revoke
		t.Fatal(err)
	}
	if a.tun.PeerCount() != 0 {
		t.Fatalf("PeerCount = %d after removal, want 0", a.tun.PeerCount())
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if conn, err := a.net.DialContextTCPAddrPort(ctx, netip.AddrPortFrom(b.ip, 9000)); err == nil {
		conn.Close()
		t.Fatal("traffic still flows after the peer was removed")
	}
}

// ---------------- direct paths ----------------

func TestDirectPathReplacesTheRelay(t *testing.T) {
	for _, strategy := range []PunchStrategy{StrategySynchronized, StrategyContinuous} {
		strategy := strategy
		t.Run(string(strategy), func(t *testing.T) { directPathReplacesTheRelay(t, strategy) })
	}
}

func directPathReplacesTheRelay(t *testing.T, strategy PunchStrategy) {
	srv, addr := startRelay(t)
	use := func(c *MagicConfig) { c.Strategy = strategy }
	a := newNode(t, addr, "100.64.0.1", true, use)
	b := newNode(t, addr, "100.64.0.2", true, use)
	echoServer(t, b, 9000)
	connect(t, a, b, true)

	// It works at once (through the relay), then upgrades to a direct path.
	if got := roundTrip(t, a, netip.AddrPortFrom(b.ip, 9000), "first"); got != "FIRST" {
		t.Fatalf("got %q", got)
	}
	waitFor(t, "a direct path from A to B", 10*time.Second, func() bool { return isDirect(a, b.key) })
	waitFor(t, "a direct path from B to A", 10*time.Second, func() bool { return isDirect(b, a.key) })

	p, _ := pathTo(a, b.key)
	if p.Addr != b.udpAddr() {
		t.Fatalf("direct address = %v, want %v", p.Addr, b.udpAddr())
	}
	if p.FoundAfter <= 0 || p.FoundAfter > 10*time.Second {
		t.Fatalf("FoundAfter = %v", p.FoundAfter)
	}

	// Once direct, traffic stops using the relay.
	before := srv.Stats().PacketsForwarded
	for i := 0; i < 20; i++ {
		if got := roundTrip(t, a, netip.AddrPortFrom(b.ip, 9000), "direct"); got != "DIRECT" {
			t.Fatalf("got %q", got)
		}
	}
	if delta := srv.Stats().PacketsForwarded - before; delta > 3 {
		t.Fatalf("%d packets still went through the relay although the path is direct", delta)
	}
}

// udpProxy forwards datagrams between a (who talks to the proxy's A side) and b
// (who sees the proxy's B side as its peer). Setting block drops everything.
type udpProxy struct {
	sA, sB  *net.UDPConn
	block   atomic.Bool
	toA     atomic.Pointer[netip.AddrPort]
	closeFn func()
}

func newUDPProxy(t *testing.T, bAddr netip.AddrPort) *udpProxy {
	t.Helper()
	sA, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	sB, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	p := &udpProxy{sA: sA, sB: sB}
	go func() { // from A towards B
		buf := make([]byte, 4096)
		for {
			n, from, err := sA.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			fa := from
			p.toA.Store(&fa)
			if !p.block.Load() {
				_, _ = sB.WriteToUDPAddrPort(buf[:n], bAddr)
			}
		}
	}()
	go func() { // from B towards A
		buf := make([]byte, 4096)
		for {
			n, _, err := sB.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			if a := p.toA.Load(); a != nil && !p.block.Load() {
				_, _ = sA.WriteToUDPAddrPort(buf[:n], *a)
			}
		}
	}()
	t.Cleanup(func() { sA.Close(); sB.Close() })
	return p
}

func (p *udpProxy) addrForA() netip.AddrPort { return p.sA.LocalAddr().(*net.UDPAddr).AddrPort() }

func TestFallsBackToTheRelayWhenTheDirectPathBreaksAndRecovers(t *testing.T) {
	_, addr := startRelay(t)
	a := newNode(t, addr, "100.64.0.1", true)
	b := newNode(t, addr, "100.64.0.2", true)
	echoServer(t, b, 9000)

	// A can only reach B's UDP port through a proxy we can switch off. Neither side
	// advertises its real UDP address, so the proxy is the only direct route.
	proxy := newUDPProxy(t, b.udpAddr())
	if err := a.tun.SetPeers([]Peer{b.peer()}); err != nil {
		t.Fatal(err)
	}
	if err := b.tun.SetPeers([]Peer{a.peer()}); err != nil {
		t.Fatal(err)
	}
	a.bind.UpdatePeers(map[relayproto.Key][]netip.AddrPort{b.key: {proxy.addrForA()}})
	b.bind.UpdatePeers(map[relayproto.Key][]netip.AddrPort{a.key: nil})

	waitFor(t, "a direct path through the proxy", 10*time.Second, func() bool { return isDirect(a, b.key) })
	if got := roundTrip(t, a, netip.AddrPortFrom(b.ip, 9000), "via proxy"); got != "VIA PROXY" {
		t.Fatalf("got %q", got)
	}

	// Break the direct path.
	proxy.block.Store(true)
	waitFor(t, "fallback to the relay", 10*time.Second, func() bool { return !isDirect(a, b.key) })
	// Traffic still flows, now through the relay, on the same WireGuard session.
	if got := roundTrip(t, a, netip.AddrPortFrom(b.ip, 9000), "via relay"); got != "VIA RELAY" {
		t.Fatalf("after the direct path broke: got %q", got)
	}

	// Repair it: the search finds the direct path again.
	proxy.block.Store(false)
	waitFor(t, "the direct path to come back", 10*time.Second, func() bool { return isDirect(a, b.key) })
	if got := roundTrip(t, a, netip.AddrPortFrom(b.ip, 9000), "back"); got != "BACK" {
		t.Fatalf("got %q", got)
	}
}

func rawSocket(t *testing.T) *net.UDPConn {
	t.Helper()
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func expectSilence(t *testing.T, c *net.UDPConn, what string) {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(400 * time.Millisecond))
	buf := make([]byte, 2048)
	if n, from, err := c.ReadFromUDPAddrPort(buf); err == nil {
		t.Fatalf("%s: the device answered with %d bytes from %v", what, n, from)
	}
}

func TestStrangersGetNoAnswerToProbes(t *testing.T) {
	_, addr := startRelay(t)
	a := newNode(t, addr, "100.64.0.1", true)
	b := newNode(t, addr, "100.64.0.2", true)
	connect(t, a, b, true)
	target := net.UDPAddrFromAddrPort(a.udpAddr())

	// 1. a valid, sealed probe from a device that is NOT a peer of A
	var stranger struct{ priv, pub [32]byte }
	_, _ = rand.Read(stranger.priv[:])
	k, _ := ecdh.X25519().NewPrivateKey(stranger.priv[:])
	copy(stranger.pub[:], k.PublicKey().Bytes())
	pkt, err := disco.Seal(&stranger.priv, &stranger.pub, (*[32]byte)(&a.key), disco.Message{Kind: disco.KindPing, TxID: disco.NewTxID()})
	if err != nil {
		t.Fatal(err)
	}
	c := rawSocket(t)
	_, _ = c.WriteToUDP(pkt, target)
	expectSilence(t, c, "probe from a non-peer")

	// 2. a probe claiming to come from B but sealed with the wrong key
	forged, _ := disco.Seal(&stranger.priv, &b.pair.Public, (*[32]byte)(&a.key), disco.Message{Kind: disco.KindPing, TxID: disco.NewTxID()})
	_, _ = c.WriteToUDP(forged, target)
	expectSilence(t, c, "probe with a forged sender")

	// 3. garbage and fake WireGuard packets
	_, _ = c.WriteToUDP([]byte("not a real packet at all"), target)
	fake := make([]byte, 148)
	fake[0] = 1
	_, _ = c.WriteToUDP(fake, target)
	expectSilence(t, c, "garbage")

	// The legitimate pair is unaffected.
	echoServer(t, b, 9000)
	if got := roundTrip(t, a, netip.AddrPortFrom(b.ip, 9000), "still fine"); got != "STILL FINE" {
		t.Fatalf("got %q", got)
	}
}

func TestQuerySTUNUsesTheTunnelSocket(t *testing.T) {
	_, addr := startRelay(t)
	a := newNode(t, addr, "100.64.0.1", true)

	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = stun.Serve(pc) }()
	t.Cleanup(func() { pc.Close() })

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	got, err := a.bind.QuerySTUN(ctx, pc.LocalAddr().(*net.UDPAddr).AddrPort())
	if err != nil {
		t.Fatal(err)
	}
	if got != a.udpAddr() {
		t.Fatalf("STUN reported %v, want %v (the WireGuard socket itself)", got, a.udpAddr())
	}
}

func TestQuerySTUNTimesOutAndRelayOnlyRefuses(t *testing.T) {
	_, addr := startRelay(t)
	a := newNode(t, addr, "100.64.0.1", true)
	silent := rawSocket(t)
	ctx, cancel := context.WithTimeout(context.Background(), 600*time.Millisecond)
	defer cancel()
	if _, err := a.bind.QuerySTUN(ctx, silent.LocalAddr().(*net.UDPAddr).AddrPort()); err == nil {
		t.Fatal("expected a timeout")
	}
	r := newNode(t, addr, "100.64.0.2", false)
	if _, err := r.bind.QuerySTUN(context.Background(), netip.MustParseAddrPort("127.0.0.1:9")); err == nil {
		t.Fatal("a relay-only bind has no UDP socket to query from")
	}
}

func TestUpdatePeersForgetsRemovedPeers(t *testing.T) {
	_, addr := startRelay(t)
	a := newNode(t, addr, "100.64.0.1", true)
	b := newNode(t, addr, "100.64.0.2", true)
	connect(t, a, b, true)
	waitFor(t, "direct path", 10*time.Second, func() bool { return isDirect(a, b.key) })

	a.bind.UpdatePeers(nil)
	if len(a.bind.Paths()) != 0 {
		t.Fatalf("paths after removing all peers: %+v", a.bind.Paths())
	}
}

// ---------------- synchronized hole punching ----------------

// manualPeer is a device that is only a name on the relay: tests use it to send
// hand-made discovery messages to a real node.
type manualPeer struct {
	pair  keys.Pair
	key   relayproto.Key
	relay *relayclient.Client
}

func newManualPeer(t *testing.T, relayAddr string) *manualPeer {
	t.Helper()
	pair, _ := keys.Generate()
	key := relayproto.Key(pair.Public)
	rc, err := relayclient.New(relayclient.Config{Addr: relayAddr, Key: key, Token: relayproto.Token(relaySecret, key), Logger: quiet()})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	rc.Start(ctx)
	t.Cleanup(func() { cancel(); rc.Close() })
	waitFor(t, "manual peer to connect to the relay", 5*time.Second, rc.Connected)
	return &manualPeer{pair: pair, key: key, relay: rc}
}

func (m *manualPeer) sendCMM(t *testing.T, to *node, candidates ...netip.AddrPort) {
	t.Helper()
	pkt, err := disco.Seal(&m.pair.Private, &m.pair.Public, &to.pair.Public, disco.Message{
		Kind: disco.KindCallMeMaybe, TxID: disco.NewTxID(), RelayRTT: 50 * time.Millisecond, Candidates: candidates,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := m.relay.Send(to.key, pkt); err != nil {
		t.Fatal(err)
	}
}

// drain reads datagrams on c for d and returns those that decrypt as discovery
// pings addressed to priv, together with their arrival times.
func collectPings(t *testing.T, c *net.UDPConn, priv *[32]byte, d time.Duration) []time.Time {
	t.Helper()
	var when []time.Time
	deadline := time.Now().Add(d)
	buf := make([]byte, 2048)
	for time.Now().Before(deadline) {
		_ = c.SetReadDeadline(deadline)
		n, _, err := c.ReadFromUDPAddrPort(buf)
		if err != nil {
			break
		}
		if _, m, err := disco.Open(priv, buf[:n]); err == nil && m.Kind == disco.KindPing {
			when = append(when, time.Now())
		}
	}
	return when
}

func TestACallMeMaybeFromAPeerTriggersExactlyOneBurst(t *testing.T) {
	_, addr := startRelay(t)
	a := newNode(t, addr, "100.64.0.1", true, func(c *MagicConfig) { c.BurstProbes, c.BurstSpacing = 5, 20*time.Millisecond })
	peer := newManualPeer(t, addr)
	a.bind.UpdatePeers(map[relayproto.Key][]netip.AddrPort{peer.key: nil})

	target := rawSocket(t) // the "address" the peer asks A to probe
	targetAddr := target.LocalAddr().(*net.UDPAddr).AddrPort()
	peer.sendCMM(t, a, targetAddr)
	peer.sendCMM(t, a, targetAddr) // a second call right away must not double the burst
	peer.sendCMM(t, a, targetAddr)

	pings := collectPings(t, target, &peer.pair.Private, 700*time.Millisecond)
	if len(pings) != 5 {
		t.Fatalf("received %d probes, want exactly one burst of 5", len(pings))
	}
	if span := pings[len(pings)-1].Sub(pings[0]); span > 400*time.Millisecond {
		t.Fatalf("a burst of 5 probes 20 ms apart took %v", span)
	}
}

func TestStrangersCannotTriggerABurst(t *testing.T) {
	_, addr := startRelay(t)
	a := newNode(t, addr, "100.64.0.1", true)
	stranger := newManualPeer(t, addr) // valid on the relay, but not a peer of A

	target := rawSocket(t)
	stranger.sendCMM(t, a, target.LocalAddr().(*net.UDPAddr).AddrPort())
	if pings := collectPings(t, target, &stranger.pair.Private, 600*time.Millisecond); len(pings) != 0 {
		t.Fatalf("a device that is not a peer made A send %d probes to an address of its choosing", len(pings))
	}
}

func TestSynchronizedProbingComesInBurstsWithBackoff(t *testing.T) {
	_, addr := startRelay(t)
	probeSpacing := 20 * time.Millisecond
	a := newNode(t, addr, "100.64.0.1", true, func(c *MagicConfig) {
		c.SearchInterval, c.BurstProbes, c.BurstSpacing = 300*time.Millisecond, 4, probeSpacing
	})
	b := newNode(t, addr, "100.64.0.2", false) // answers over the relay, but never punches
	silent := rawSocket(t)                     // the only candidate for B: nobody answers there
	a.bind.UpdatePeers(map[relayproto.Key][]netip.AddrPort{b.key: {silent.LocalAddr().(*net.UDPAddr).AddrPort()}})
	b.bind.UpdatePeers(map[relayproto.Key][]netip.AddrPort{a.key: nil}) // B must know A, or it ignores A's pings and A never measures the relay round trip

	pings := collectPings(t, silent, &b.pair.Private, 3500*time.Millisecond)
	if len(pings) < 8 {
		t.Fatalf("only %d probes in 3.5 s; expected at least two bursts", len(pings))
	}
	// group arrivals into bursts: a gap above 150 ms starts a new one
	var sizes []int
	var gaps []time.Duration
	size := 1
	for i := 1; i < len(pings); i++ {
		if g := pings[i].Sub(pings[i-1]); g > 150*time.Millisecond {
			sizes, gaps, size = append(sizes, size), append(gaps, g), 1
		} else {
			size++
		}
	}
	sizes = append(sizes, size)
	for i, n := range sizes[:len(sizes)-1] { // the last burst may be cut off by the end of the window
		if n != 4 {
			t.Fatalf("burst %d had %d probes, want 4 (sizes %v)", i, n, sizes)
		}
	}
	if len(sizes) > 6 {
		t.Fatalf("%d bursts in 3.5 s: failed rounds must back off, not repeat at the base interval (%v)", len(sizes), sizes)
	}
	if len(gaps) >= 2 && gaps[len(gaps)-1] < gaps[0] {
		t.Fatalf("the gaps between bursts shrank instead of growing: %v", gaps)
	}
}
