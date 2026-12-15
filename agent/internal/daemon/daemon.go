// Package daemon is the long-running part of the agent: it joins the network
// described by the control server and keeps the WireGuard tunnel up to date.
package daemon

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"time"

	"golang.zx2c4.com/wireguard/tun"

	"github.com/Hrishikeshgithub/TRUSS/agent/internal/control"
	"github.com/Hrishikeshgithub/TRUSS/agent/internal/keys"
	"github.com/Hrishikeshgithub/TRUSS/agent/internal/relayclient"
	"github.com/Hrishikeshgithub/TRUSS/agent/internal/state"
	"github.com/Hrishikeshgithub/TRUSS/agent/internal/tunnel"
	"github.com/Hrishikeshgithub/TRUSS/internal/relayproto"
)

// Options configures Run.
type Options struct {
	Identity      state.Device  // this device's saved identity (from `truss register`)
	EnrollKey     string        // development stand-in for per-device credentials
	InterfaceName string        // default "truss0"
	MTU           int           // default 1280
	PollInterval  time.Duration // how often to refresh the peer list (default 5s)
	Logger        *slog.Logger

	// OpenTUN creates the network interface. On Linux use platform.OpenTUN.
	OpenTUN func(name string, mtu int, addr netip.Prefix) (tun.Device, error)
	// RelayTLS overrides TLS settings for tls:// relays (tests only).
	RelayTLS *tls.Config
}

func (o *Options) setDefaults() {
	if o.InterfaceName == "" {
		o.InterfaceName = "truss0"
	}
	if o.MTU == 0 {
		o.MTU = 1280
	}
	if o.PollInterval <= 0 {
		o.PollInterval = 5 * time.Second
	}
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
}

// Run joins the network and blocks until ctx is cancelled. It returns an error
// if it cannot start; once running it keeps going through control-server outages.
func Run(ctx context.Context, opts Options) error {
	opts.setDefaults()
	log := opts.Logger
	if opts.OpenTUN == nil {
		return errors.New("daemon: no way to create a TUN interface on this platform")
	}

	pair, err := keys.ParsePrivate(opts.Identity.PrivateKey)
	if err != nil {
		return fmt.Errorf("daemon: saved private key is invalid: %w", err)
	}
	if pair.PublicBase64() != opts.Identity.PublicKey {
		return errors.New("daemon: saved public key does not match the private key; the identity file is damaged")
	}

	client := control.New(opts.Identity.Server)
	nm, err := firstNetmap(ctx, client, opts, log)
	if err != nil {
		return err
	}
	if nm.Relay == nil {
		return errors.New("daemon: the control server has no relay configured, so devices cannot connect yet")
	}

	self, err := netip.ParseAddr(nm.Self.VirtualIP)
	if err != nil {
		return fmt.Errorf("daemon: bad virtual ip %q from server: %w", nm.Self.VirtualIP, err)
	}
	network, err := netip.ParsePrefix(nm.NetworkCIDR)
	if err != nil {
		return fmt.Errorf("daemon: bad network cidr %q from server: %w", nm.NetworkCIDR, err)
	}
	prefix := netip.PrefixFrom(self, network.Bits())

	token, err := hex.DecodeString(nm.Relay.Token)
	if err != nil || len(token) != relayproto.TokenLen {
		return errors.New("daemon: the server sent an invalid relay token")
	}
	rcfg := relayclient.Config{Addr: nm.Relay.Addr, Key: relayproto.Key(pair.Public), TLS: opts.RelayTLS, Logger: log}
	copy(rcfg.Token[:], token)
	relay, err := relayclient.New(rcfg)
	if err != nil {
		return err
	}
	relay.Start(ctx)
	defer relay.Close()

	tdev, err := opts.OpenTUN(opts.InterfaceName, opts.MTU, prefix)
	if err != nil {
		return err
	}
	tn, err := tunnel.Start(tdev, tunnel.NewRelayBind(relay), pair.Private, tunnel.Options{})
	if err != nil {
		_ = tdev.Close()
		return err
	}
	defer tn.Close()

	if err := applyPeers(tn, nm, log); err != nil {
		return err
	}
	log.Info("tunnel up", "interface", opts.InterfaceName, "address", prefix.String(), "peers", tn.PeerCount(), "relay", nm.Relay.Addr)

	ticker := time.NewTicker(opts.PollInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			log.Info("shutting down")
			return nil
		case <-ticker.C:
			next, err := fetch(ctx, client, opts)
			if err != nil {
				log.Warn("could not refresh the peer list; keeping the current peers", "error", err)
				continue
			}
			if next.Relay != nil && (next.Relay.Addr != nm.Relay.Addr || next.Relay.Token != nm.Relay.Token) {
				log.Warn("relay settings changed on the server; restart trussd to use them")
			}
			if err := applyPeers(tn, next, log); err != nil {
				log.Error("could not apply the new peer list", "error", err)
			}
		}
	}
}

func fetch(ctx context.Context, c *control.Client, opts Options) (control.Netmap, error) {
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	return c.Netmap(cctx, opts.EnrollKey, opts.Identity.PublicKey)
}

// firstNetmap retries until the control server answers, or ctx ends. A rejected
// credential or an unknown device is permanent and returned immediately.
func firstNetmap(ctx context.Context, c *control.Client, opts Options, log *slog.Logger) (control.Netmap, error) {
	wait := time.Second
	for {
		nm, err := fetch(ctx, c, opts)
		if err == nil {
			return nm, nil
		}
		var apiErr *control.APIError
		if errors.As(err, &apiErr) && (apiErr.StatusCode == 401 || apiErr.StatusCode == 404) {
			return control.Netmap{}, fmt.Errorf("daemon: the control server rejected this device: %w", err)
		}
		log.Warn("control server not reachable yet", "error", err, "retry_in", wait.String())
		select {
		case <-ctx.Done():
			return control.Netmap{}, ctx.Err()
		case <-time.After(wait):
		}
		if wait *= 2; wait > 15*time.Second {
			wait = 15 * time.Second
		}
	}
}

func applyPeers(tn *tunnel.Tunnel, nm control.Netmap, log *slog.Logger) error {
	peers := make([]tunnel.Peer, 0, len(nm.Peers))
	for _, p := range nm.Peers {
		raw, err := base64.StdEncoding.DecodeString(p.NodePublicKey)
		if err != nil || len(raw) != relayproto.KeyLen {
			log.Warn("skipping peer with an invalid public key", "peer", p.Name)
			continue
		}
		ip, err := netip.ParseAddr(p.VirtualIP)
		if err != nil {
			log.Warn("skipping peer with an invalid virtual ip", "peer", p.Name, "ip", p.VirtualIP)
			continue
		}
		var key relayproto.Key
		copy(key[:], raw)
		peers = append(peers, tunnel.Peer{Key: key, AllowedIPs: []netip.Prefix{netip.PrefixFrom(ip, 32)}})
	}
	return tn.SetPeers(peers)
}
