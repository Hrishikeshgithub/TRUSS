// Package relayclient is the agent's connection to the TRUSS relay.
//
// It keeps one connection alive (reconnecting with backoff), sends packets to
// other devices by public key, and queues packets received from the relay.
package relayclient

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/Hrishikeshgithub/TRUSS/internal/relayproto"
)

var (
	// ErrNotConnected is returned by Send while the relay connection is down.
	ErrNotConnected = errors.New("relayclient: not connected to the relay")
	// ErrClosed is returned after Close.
	ErrClosed = errors.New("relayclient: closed")
	// ErrTooLarge is returned for payloads above relayproto.MaxPayload.
	ErrTooLarge = errors.New("relayclient: packet too large")
	// ErrDenied means the relay rejected our key or token.
	ErrDenied = errors.New("relayclient: relay rejected our credentials")
)

// Config configures a Client.
type Config struct {
	// Addr is "tcp://host:port", "tls://host:port" or "host:port" (plain TCP).
	Addr  string
	Key   relayproto.Key
	Token [relayproto.TokenLen]byte
	// TLS overrides the TLS settings for tls:// addresses (used in tests).
	TLS    *tls.Config
	Logger *slog.Logger

	PingInterval time.Duration // default 20s
	MinBackoff   time.Duration // default 500ms
	MaxBackoff   time.Duration // default 15s
	QueueSize    int           // received packets buffered (default 1024)
}

// Packet is a packet received from another device via the relay.
type Packet struct {
	Src  relayproto.Key
	Data []byte
}

// Client is a relay connection.
type Client struct {
	cfg      Config
	network  string // "tcp"
	hostPort string
	useTLS   bool

	recv chan Packet
	stop chan struct{}

	mu        sync.Mutex // guards conn, closed
	conn      net.Conn
	closed    bool
	writeMu   sync.Mutex // serialises writes
	wbuf      []byte
	closeOnce sync.Once
	wg        sync.WaitGroup
}

// New validates cfg and returns a Client. Call Start to connect.
func New(cfg Config) (*Client, error) {
	addr := cfg.Addr
	c := &Client{cfg: cfg, stop: make(chan struct{})}
	switch {
	case strings.HasPrefix(addr, "tls://"), strings.HasPrefix(addr, "tcp://"):
		u, err := url.Parse(addr)
		if err != nil || u.Hostname() == "" || u.Port() == "" {
			return nil, fmt.Errorf("relayclient: invalid relay address %q (want scheme://host:port)", addr)
		}
		c.hostPort = u.Host
		c.useTLS = u.Scheme == "tls"
	case addr != "":
		if _, _, err := net.SplitHostPort(addr); err != nil {
			return nil, fmt.Errorf("relayclient: invalid relay address %q: %w", addr, err)
		}
		c.hostPort = addr
	default:
		return nil, errors.New("relayclient: relay address is empty")
	}

	if c.cfg.Logger == nil {
		c.cfg.Logger = slog.Default()
	}
	if c.cfg.PingInterval <= 0 {
		c.cfg.PingInterval = 20 * time.Second
	}
	if c.cfg.MinBackoff <= 0 {
		c.cfg.MinBackoff = 500 * time.Millisecond
	}
	if c.cfg.MaxBackoff <= 0 {
		c.cfg.MaxBackoff = 15 * time.Second
	}
	if c.cfg.QueueSize <= 0 {
		c.cfg.QueueSize = 1024
	}
	c.recv = make(chan Packet, c.cfg.QueueSize)
	return c, nil
}

// Start begins connecting in the background. It returns immediately.
func (c *Client) Start(ctx context.Context) {
	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		c.run(ctx)
	}()
}

// Connected reports whether the relay connection is currently up.
func (c *Client) Connected() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.conn != nil
}

// Close stops the client and closes the connection.
func (c *Client) Close() {
	c.closeOnce.Do(func() {
		c.mu.Lock()
		c.closed = true
		conn := c.conn
		c.mu.Unlock()
		close(c.stop)
		if conn != nil {
			_ = conn.Close()
		}
	})
	c.wg.Wait()
}

// Send sends a packet to the device with public key dst. It does not retry:
// WireGuard retransmits what matters.
func (c *Client) Send(dst relayproto.Key, data []byte) error {
	if len(data) > relayproto.MaxPayload {
		return ErrTooLarge
	}
	c.mu.Lock()
	conn, closed := c.conn, c.closed
	c.mu.Unlock()
	if closed {
		return ErrClosed
	}
	if conn == nil {
		return ErrNotConnected
	}

	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	var err error
	c.wbuf, err = relayproto.AppendFrame(c.wbuf[:0], relayproto.FrameSend, dst[:], data)
	if err != nil {
		return err
	}
	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write(c.wbuf); err != nil {
		_ = conn.Close() // the read loop notices and reconnects
		return fmt.Errorf("relayclient: write: %w", err)
	}
	return nil
}

// Recv waits for the next packet. It returns ErrClosed when done is closed or
// the client is closed.
func (c *Client) Recv(done <-chan struct{}) (Packet, error) {
	select {
	case p := <-c.recv:
		return p, nil
	case <-done:
		return Packet{}, ErrClosed
	case <-c.stop:
		return Packet{}, ErrClosed
	}
}

func (c *Client) run(ctx context.Context) {
	backoff := c.cfg.MinBackoff
	for {
		if c.stopped(ctx) {
			return
		}
		conn, err := c.dial(ctx)
		if err != nil {
			c.cfg.Logger.Warn("relay: connect failed", "error", err, "retry_in", backoff.String())
			if !c.sleep(ctx, backoff) {
				return
			}
			if backoff *= 2; backoff > c.cfg.MaxBackoff {
				backoff = c.cfg.MaxBackoff
			}
			continue
		}
		backoff = c.cfg.MinBackoff

		c.mu.Lock()
		if c.closed {
			c.mu.Unlock()
			_ = conn.Close()
			return
		}
		c.conn = conn
		c.mu.Unlock()
		c.cfg.Logger.Info("relay: connected", "addr", c.cfg.Addr)

		err = c.readLoop(ctx, conn)

		c.mu.Lock()
		c.conn = nil
		c.mu.Unlock()
		_ = conn.Close()
		if c.stopped(ctx) {
			return
		}
		c.cfg.Logger.Warn("relay: connection lost", "error", err)
		if !c.sleep(ctx, c.cfg.MinBackoff) {
			return
		}
	}
}

func (c *Client) stopped(ctx context.Context) bool {
	select {
	case <-ctx.Done():
		return true
	case <-c.stop:
		return true
	default:
		return false
	}
}

func (c *Client) sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-ctx.Done():
		return false
	case <-c.stop:
		return false
	}
}

// dial connects and performs the Hello handshake.
func (c *Client) dial(ctx context.Context) (net.Conn, error) {
	d := net.Dialer{Timeout: 5 * time.Second}
	raw, err := d.DialContext(ctx, "tcp", c.hostPort)
	if err != nil {
		return nil, err
	}
	conn := raw
	if c.useTLS {
		host, _, _ := net.SplitHostPort(c.hostPort)
		var cfg *tls.Config
		if c.cfg.TLS != nil {
			cfg = c.cfg.TLS.Clone()
		} else {
			cfg = &tls.Config{MinVersion: tls.VersionTLS12}
		}
		if cfg.ServerName == "" {
			cfg.ServerName = host // verify the certificate against the relay's host name
		}
		tc := tls.Client(raw, cfg)
		_ = tc.SetDeadline(time.Now().Add(5 * time.Second))
		if err := tc.HandshakeContext(ctx); err != nil {
			_ = raw.Close()
			return nil, fmt.Errorf("tls handshake: %w", err)
		}
		conn = tc
	}

	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if err := relayproto.WriteFrame(conn, relayproto.FrameHello, c.cfg.Key[:], c.cfg.Token[:]); err != nil {
		_ = conn.Close()
		return nil, err
	}
	typ, _, err := relayproto.ReadFrame(conn, nil)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("read hello reply: %w", err)
	}
	if typ != relayproto.FrameHelloOK {
		_ = conn.Close()
		return nil, ErrDenied
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

// readLoop reads frames until the connection fails, pinging periodically.
func (c *Client) readLoop(ctx context.Context, conn net.Conn) error {
	connDone := make(chan struct{})
	defer close(connDone)

	// Keepalive: ping every interval; a silent relay for 3 intervals is dead.
	go func() {
		t := time.NewTicker(c.cfg.PingInterval)
		defer t.Stop()
		for {
			select {
			case <-t.C:
				c.writeMu.Lock()
				_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
				err := relayproto.WriteFrame(conn, relayproto.FramePing)
				c.writeMu.Unlock()
				if err != nil {
					_ = conn.Close()
					return
				}
			case <-connDone:
				return
			case <-ctx.Done():
				_ = conn.Close()
				return
			case <-c.stop:
				return
			}
		}
	}()

	buf := make([]byte, 0, relayproto.MaxBody)
	for {
		_ = conn.SetReadDeadline(time.Now().Add(3 * c.cfg.PingInterval))
		typ, body, err := relayproto.ReadFrame(conn, buf)
		if err != nil {
			return err
		}
		switch typ {
		case relayproto.FrameRecv:
			if len(body) <= relayproto.KeyLen {
				continue
			}
			var p Packet
			copy(p.Src[:], body[:relayproto.KeyLen])
			p.Data = append([]byte(nil), body[relayproto.KeyLen:]...)
			select {
			case c.recv <- p:
			default: // queue full: drop, like a congested network would
			}
		case relayproto.FramePing:
			c.writeMu.Lock()
			_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
			_ = relayproto.WriteFrame(conn, relayproto.FramePong)
			c.writeMu.Unlock()
		}
	}
}
