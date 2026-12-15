// Package tunnel runs WireGuard (wireguard-go) over the TRUSS relay.
package tunnel

import (
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"

	"golang.zx2c4.com/wireguard/conn"

	"github.com/Hrishikeshgithub/TRUSS/agent/internal/relayclient"
	"github.com/Hrishikeshgithub/TRUSS/internal/relayproto"
)

const endpointPrefix = "relay:"

// EndpointString returns the WireGuard endpoint string for a device reached via the relay.
func EndpointString(key relayproto.Key) string { return endpointPrefix + hex.EncodeToString(key[:]) }

// endpoint identifies a peer by public key; the relay does the addressing.
type endpoint struct{ key relayproto.Key }

var _ conn.Endpoint = (*endpoint)(nil)

func (e *endpoint) ClearSrc()           {}
func (e *endpoint) SrcToString() string { return "" }
func (e *endpoint) DstToString() string { return EndpointString(e.key) }
func (e *endpoint) DstToBytes() []byte  { return append([]byte(nil), e.key[:]...) }
func (e *endpoint) SrcIP() netip.Addr   { return netip.Addr{} }

// DstIP returns a stable pseudo address (169.254.x.y) derived from the key.
// wireguard-go uses it as the per-peer key for its handshake rate limiter.
func (e *endpoint) DstIP() netip.Addr {
	return netip.AddrFrom4([4]byte{169, 254, e.key[0], e.key[1]})
}

// RelayBind is a wireguard-go conn.Bind that sends and receives every packet
// through the relay instead of UDP sockets.
type RelayBind struct {
	relay *relayclient.Client

	mu   sync.Mutex
	done chan struct{}
	open bool
}

var _ conn.Bind = (*RelayBind)(nil)

// NewRelayBind returns a Bind that uses relay. The caller owns relay's lifetime.
func NewRelayBind(relay *relayclient.Client) *RelayBind { return &RelayBind{relay: relay} }

// Open implements conn.Bind. The relay has no port, so the returned port is 0.
func (b *RelayBind) Open(uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.open {
		return nil, 0, conn.ErrBindAlreadyOpen
	}
	b.done = make(chan struct{})
	b.open = true
	return []conn.ReceiveFunc{b.receive(b.done)}, 0, nil
}

// Close implements conn.Bind. The Bind can be opened again afterwards.
func (b *RelayBind) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.open {
		close(b.done)
		b.open = false
	}
	return nil
}

// SetMark implements conn.Bind; there is no socket to mark.
func (b *RelayBind) SetMark(uint32) error { return nil }

// BatchSize implements conn.Bind.
func (b *RelayBind) BatchSize() int { return 1 }

// ParseEndpoint implements conn.Bind. The format is "relay:<64 hex characters>".
func (b *RelayBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	h, ok := strings.CutPrefix(s, endpointPrefix)
	if !ok {
		return nil, fmt.Errorf("tunnel: endpoint %q must look like %s<hex public key>", s, endpointPrefix)
	}
	raw, err := hex.DecodeString(h)
	if err != nil || len(raw) != relayproto.KeyLen {
		return nil, fmt.Errorf("tunnel: endpoint %q has an invalid public key", s)
	}
	e := &endpoint{}
	copy(e.key[:], raw)
	return e, nil
}

// Send implements conn.Bind.
func (b *RelayBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	e, ok := ep.(*endpoint)
	if !ok {
		return conn.ErrWrongEndpointType
	}
	b.mu.Lock()
	open := b.open
	b.mu.Unlock()
	if !open {
		return net.ErrClosed
	}
	for _, buf := range bufs {
		if err := b.relay.Send(e.key, buf); err != nil {
			return err
		}
	}
	return nil
}

func (b *RelayBind) receive(done <-chan struct{}) conn.ReceiveFunc {
	return func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		p, err := b.relay.Recv(done)
		if err != nil {
			if errors.Is(err, relayclient.ErrClosed) {
				return 0, net.ErrClosed
			}
			return 0, err
		}
		if len(p.Data) > len(packets[0]) {
			return 0, nil // cannot happen with wireguard-go's buffers; drop defensively
		}
		sizes[0] = copy(packets[0], p.Data)
		eps[0] = &endpoint{key: p.Src}
		return 1, nil
	}
}
