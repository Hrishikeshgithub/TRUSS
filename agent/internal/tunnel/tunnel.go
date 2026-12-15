package tunnel

import (
	"encoding/hex"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"

	"github.com/Hrishikeshgithub/TRUSS/internal/relayproto"
)

// Peer is another device this device may talk to.
type Peer struct {
	Key        relayproto.Key
	AllowedIPs []netip.Prefix // normally the peer's virtual IP as a /32
}

// Options tunes a Tunnel.
type Options struct {
	Logger              *device.Logger // default: errors only
	PersistentKeepalive int            // seconds; default 25 keeps NAT mappings and the relay path warm
}

// Tunnel is a running WireGuard device.
type Tunnel struct {
	dev  *device.Device
	opts Options

	mu    sync.Mutex
	peers map[relayproto.Key]Peer
}

// Start creates a WireGuard device on tdev that talks through bind, and brings it up.
func Start(tdev tun.Device, bind conn.Bind, privateKey [32]byte, opts Options) (*Tunnel, error) {
	if opts.Logger == nil {
		opts.Logger = device.NewLogger(device.LogLevelError, "truss-wg: ")
	}
	if opts.PersistentKeepalive == 0 {
		opts.PersistentKeepalive = 25
	}
	dev := device.NewDevice(tdev, bind, opts.Logger)
	if err := dev.IpcSet("private_key=" + hex.EncodeToString(privateKey[:]) + "\n"); err != nil {
		dev.Close()
		return nil, fmt.Errorf("tunnel: set private key: %w", err)
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		return nil, fmt.Errorf("tunnel: bring device up: %w", err)
	}
	return &Tunnel{dev: dev, opts: opts, peers: make(map[relayproto.Key]Peer)}, nil
}

// SetPeers makes the device's peers exactly the given set. Peers that did not
// change are left alone, so running sessions are not interrupted.
func (t *Tunnel) SetPeers(peers []Peer) error {
	t.mu.Lock()
	defer t.mu.Unlock()

	want := make(map[relayproto.Key]Peer, len(peers))
	for _, p := range peers {
		want[p.Key] = p
	}

	var cfg strings.Builder
	for key := range t.peers {
		if _, keep := want[key]; !keep {
			fmt.Fprintf(&cfg, "public_key=%s\nremove=true\n", hex.EncodeToString(key[:]))
		}
	}
	for key, p := range want {
		if old, ok := t.peers[key]; ok && slices.Equal(old.AllowedIPs, p.AllowedIPs) {
			continue
		}
		fmt.Fprintf(&cfg, "public_key=%s\n", hex.EncodeToString(key[:]))
		fmt.Fprintf(&cfg, "endpoint=%s\n", EndpointString(key))
		fmt.Fprintf(&cfg, "persistent_keepalive_interval=%d\n", t.opts.PersistentKeepalive)
		cfg.WriteString("replace_allowed_ips=true\n")
		for _, ip := range p.AllowedIPs {
			fmt.Fprintf(&cfg, "allowed_ip=%s\n", ip)
		}
	}
	if cfg.Len() == 0 {
		return nil
	}
	if err := t.dev.IpcSet(cfg.String()); err != nil {
		return fmt.Errorf("tunnel: apply peers: %w", err)
	}
	t.peers = want
	return nil
}

// PeerCount returns the number of configured peers.
func (t *Tunnel) PeerCount() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.peers)
}

// Close shuts the device down and closes its TUN.
func (t *Tunnel) Close() { t.dev.Close() }
