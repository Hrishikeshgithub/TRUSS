package tunnel

import (
	"bufio"
	"context"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/tun/netstack"

	"github.com/Hrishikeshgithub/TRUSS/agent/internal/keys"
	"github.com/Hrishikeshgithub/TRUSS/agent/internal/relayclient"
	"github.com/Hrishikeshgithub/TRUSS/internal/relay"
	"github.com/Hrishikeshgithub/TRUSS/internal/relayproto"
)

var relaySecret = []byte("test-relay-secret-0123456789")

type node struct {
	pair keys.Pair
	key  relayproto.Key
	ip   netip.Addr
	net  *netstack.Net
	tun  *Tunnel
}

func startRelay(t *testing.T) (*relay.Server, string) {
	t.Helper()
	srv, err := relay.New(relay.Config{Secret: relaySecret, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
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
// so the whole tunnel can be tested in-process, without root or a TUN driver.
func newNode(t *testing.T, relayAddr, ip string) *node {
	t.Helper()
	pair, err := keys.Generate()
	if err != nil {
		t.Fatal(err)
	}
	n := &node{pair: pair, key: relayproto.Key(pair.Public), ip: netip.MustParseAddr(ip)}

	rc, err := relayclient.New(relayclient.Config{
		Addr: relayAddr, Key: n.key, Token: relayproto.Token(relaySecret, n.key),
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	rc.Start(ctx)

	tdev, nstack, err := netstack.CreateNetTUN([]netip.Addr{n.ip}, nil, 1280)
	if err != nil {
		t.Fatal(err)
	}
	tn, err := Start(tdev, NewRelayBind(rc), pair.Private, Options{})
	if err != nil {
		t.Fatal(err)
	}
	n.net, n.tun = nstack, tn
	t.Cleanup(func() { tn.Close(); cancel(); rc.Close() })
	return n
}

func (n *node) peer() Peer {
	return Peer{Key: n.key, AllowedIPs: []netip.Prefix{netip.PrefixFrom(n.ip, 32)}}
}

// echoServer answers each line with an upper-cased copy.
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
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	c, err := from.net.DialContextTCPAddrPort(ctx, to)
	if err != nil {
		t.Fatalf("dial %v through the tunnel: %v", to, err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := c.Write([]byte(msg + "\n")); err != nil {
		t.Fatal(err)
	}
	line, err := bufio.NewReader(c).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(line)
}

func TestTrafficFlowsThroughTheRelay(t *testing.T) {
	srv, addr := startRelay(t)
	a := newNode(t, addr, "100.64.0.1")
	b := newNode(t, addr, "100.64.0.2")
	echoServer(t, b, 9000)

	if err := a.tun.SetPeers([]Peer{b.peer()}); err != nil {
		t.Fatal(err)
	}
	if err := b.tun.SetPeers([]Peer{a.peer()}); err != nil {
		t.Fatal(err)
	}

	got := roundTrip(t, a, netip.AddrPortFrom(b.ip, 9000), "hello through the relay")
	if got != "HELLO THROUGH THE RELAY" {
		t.Fatalf("got %q", got)
	}
	// A second connection reuses the established WireGuard session.
	if got := roundTrip(t, a, netip.AddrPortFrom(b.ip, 9000), "again"); got != "AGAIN" {
		t.Fatalf("got %q", got)
	}
	if st := srv.Stats(); st.PacketsForwarded == 0 {
		t.Fatalf("no packets went through the relay: %+v", st)
	}
}

func TestRelayOnlySeesCiphertext(t *testing.T) {
	// Run a tiny tap in front of the relay that records every byte, and check
	// that the plaintext never appears in it.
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
						seen <- append([]byte(nil), buf[:n]...)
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

	a := newNode(t, tapLn.Addr().String(), "100.64.0.1")
	b := newNode(t, tapLn.Addr().String(), "100.64.0.2")
	echoServer(t, b, 9000)
	_ = a.tun.SetPeers([]Peer{b.peer()})
	_ = b.tun.SetPeers([]Peer{a.peer()})

	const secret = "TOP-SECRET-PLAINTEXT-MARKER"
	if got := roundTrip(t, a, netip.AddrPortFrom(b.ip, 9000), secret); got != secret {
		t.Fatalf("got %q", got)
	}
	time.Sleep(100 * time.Millisecond)
	close(seen)
	total := 0
	for chunk := range seen {
		total += len(chunk)
		if strings.Contains(string(chunk), secret) || strings.Contains(string(chunk), strings.ToLower(secret)) {
			t.Fatal("plaintext crossed the relay")
		}
	}
	if total == 0 {
		t.Fatal("tap saw no traffic; the test proves nothing")
	}
}

func TestStrangerCannotReachAPeer(t *testing.T) {
	_, addr := startRelay(t)
	a := newNode(t, addr, "100.64.0.1")
	b := newNode(t, addr, "100.64.0.2")
	c := newNode(t, addr, "100.64.0.3") // knows nobody, nobody knows it
	echoServer(t, b, 9000)
	_ = a.tun.SetPeers([]Peer{b.peer()})
	_ = b.tun.SetPeers([]Peer{a.peer()})

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if conn, err := c.net.DialContextTCPAddrPort(ctx, netip.AddrPortFrom(b.ip, 9000)); err == nil {
		conn.Close()
		t.Fatal("a device that is not a peer reached another device")
	}
	// the legitimate pair still works
	if got := roundTrip(t, a, netip.AddrPortFrom(b.ip, 9000), "ok"); got != "OK" {
		t.Fatalf("got %q", got)
	}
}

func TestSetPeersAddRemoveAndIdempotent(t *testing.T) {
	_, addr := startRelay(t)
	a := newNode(t, addr, "100.64.0.1")
	b := newNode(t, addr, "100.64.0.2")
	echoServer(t, b, 9000)
	_ = b.tun.SetPeers([]Peer{a.peer()})

	if err := a.tun.SetPeers([]Peer{b.peer()}); err != nil {
		t.Fatal(err)
	}
	if err := a.tun.SetPeers([]Peer{b.peer()}); err != nil { // no change: must be a no-op
		t.Fatal(err)
	}
	if a.tun.PeerCount() != 1 {
		t.Fatalf("PeerCount = %d, want 1", a.tun.PeerCount())
	}
	if got := roundTrip(t, a, netip.AddrPortFrom(b.ip, 9000), "x"); got != "X" {
		t.Fatalf("got %q", got)
	}

	// Revoke: removing the peer cuts access.
	if err := a.tun.SetPeers(nil); err != nil {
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
