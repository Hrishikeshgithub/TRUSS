// Package relay implements the TRUSS relay: it forwards encrypted packets
// between registered devices that cannot connect directly.
package relay

import (
	"errors"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Hrishikeshgithub/TRUSS/internal/relayproto"
)

// Config configures a relay Server.
type Config struct {
	// Secret is shared with the control server, which issues per-device tokens.
	Secret []byte
	// SendQueue is the number of packets buffered per client (default 512).
	// When a client cannot keep up, further packets for it are dropped.
	SendQueue int
	// HelloTimeout is how long a new connection has to authenticate (default 5s).
	HelloTimeout time.Duration
	// IdleTimeout closes connections that send nothing at all (default 60s).
	// Clients ping every 20s, so a healthy connection is never idle that long.
	IdleTimeout time.Duration
	// WriteTimeout bounds a single write to a client (default 10s).
	WriteTimeout time.Duration
	// PacketsPerSecond limits each client's sending rate (default 20000).
	PacketsPerSecond int
	// Logger receives operational logs; payloads and keys are never logged in full.
	Logger *slog.Logger
}

func (c *Config) setDefaults() {
	if c.SendQueue <= 0 {
		c.SendQueue = 512
	}
	if c.HelloTimeout <= 0 {
		c.HelloTimeout = 5 * time.Second
	}
	if c.IdleTimeout <= 0 {
		c.IdleTimeout = 60 * time.Second
	}
	if c.WriteTimeout <= 0 {
		c.WriteTimeout = 10 * time.Second
	}
	if c.PacketsPerSecond <= 0 {
		c.PacketsPerSecond = 20000
	}
	if c.Logger == nil {
		c.Logger = slog.Default()
	}
}

// Stats is a snapshot of relay counters.
type Stats struct {
	Connections      int64 // currently connected clients
	Accepted         int64 // total authenticated connections
	Denied           int64 // failed authentications
	PacketsForwarded int64
	BytesForwarded   int64
	DroppedQueueFull int64 // destination too slow
	DroppedUnknown   int64 // destination not connected
	DroppedRate      int64 // sender over its rate limit
}

// Server is a relay server.
type Server struct {
	cfg Config

	mu        sync.RWMutex
	clients   map[relayproto.Key]*client
	listeners map[net.Listener]struct{}
	closed    bool

	connections, accepted, denied                              atomic.Int64
	forwarded, bytes, droppedFull, droppedUnknown, droppedRate atomic.Int64
	wg                                                         sync.WaitGroup
}

// New creates a relay Server. cfg.Secret must not be empty.
func New(cfg Config) (*Server, error) {
	if len(cfg.Secret) == 0 {
		return nil, errors.New("relay: secret must not be empty")
	}
	cfg.setDefaults()
	return &Server{
		cfg:       cfg,
		clients:   make(map[relayproto.Key]*client),
		listeners: make(map[net.Listener]struct{}),
	}, nil
}

// Stats returns a snapshot of the counters.
func (s *Server) Stats() Stats {
	return Stats{
		Connections:      s.connections.Load(),
		Accepted:         s.accepted.Load(),
		Denied:           s.denied.Load(),
		PacketsForwarded: s.forwarded.Load(),
		BytesForwarded:   s.bytes.Load(),
		DroppedQueueFull: s.droppedFull.Load(),
		DroppedUnknown:   s.droppedUnknown.Load(),
		DroppedRate:      s.droppedRate.Load(),
	}
}

// Serve accepts connections on ln until ln is closed or Shutdown is called.
func (s *Server) Serve(ln net.Listener) error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		_ = ln.Close()
		return net.ErrClosed
	}
	s.listeners[ln] = struct{}{}
	s.mu.Unlock()

	for {
		conn, err := ln.Accept()
		if err != nil {
			s.mu.RLock()
			closed := s.closed
			s.mu.RUnlock()
			if closed || errors.Is(err, net.ErrClosed) {
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			return err
		}
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.handle(conn)
		}()
	}
}

// Shutdown stops accepting connections, disconnects every client and waits
// for all handlers to finish.
func (s *Server) Shutdown() {
	s.mu.Lock()
	s.closed = true
	for ln := range s.listeners {
		_ = ln.Close()
	}
	clients := make([]*client, 0, len(s.clients))
	for _, c := range s.clients {
		clients = append(clients, c)
	}
	s.mu.Unlock()

	for _, c := range clients {
		c.close()
	}
	s.wg.Wait()
}

// fingerprint returns a short, log-safe identifier for a key.
func fingerprint(k relayproto.Key) string {
	const hex = "0123456789abcdef"
	var out [8]byte
	for i := 0; i < 4; i++ {
		out[2*i] = hex[k[i]>>4]
		out[2*i+1] = hex[k[i]&0xF]
	}
	return string(out[:])
}
