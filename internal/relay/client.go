package relay

import (
	"net"
	"sync"
	"time"

	"github.com/Hrishikeshgithub/TRUSS/internal/relayproto"
)

// client is one authenticated connection.
type client struct {
	srv  *Server
	conn net.Conn
	key  relayproto.Key
	out  chan []byte // encoded frames waiting to be written

	closeOnce sync.Once
	done      chan struct{}

	limiter bucket
}

func (c *client) close() {
	c.closeOnce.Do(func() {
		close(c.done)
		_ = c.conn.Close()
	})
}

// enqueue queues an encoded frame without ever blocking the caller.
// It reports false if the client's queue is full or the client is gone.
func (c *client) enqueue(frame []byte) bool {
	select {
	case <-c.done:
		return false
	default:
	}
	select {
	case c.out <- frame:
		return true
	default:
		return false
	}
}

func (c *client) writeLoop() {
	for {
		select {
		case <-c.done:
			return
		case frame := <-c.out:
			_ = c.conn.SetWriteDeadline(time.Now().Add(c.srv.cfg.WriteTimeout))
			if _, err := c.conn.Write(frame); err != nil {
				c.close()
				return
			}
		}
	}
}

// handle authenticates a connection and then forwards its packets.
func (s *Server) handle(conn net.Conn) {
	defer conn.Close()
	log := s.cfg.Logger

	_ = conn.SetReadDeadline(time.Now().Add(s.cfg.HelloTimeout))
	buf := make([]byte, 0, relayproto.MaxBody)
	typ, body, err := relayproto.ReadFrame(conn, buf)
	if err != nil || typ != relayproto.FrameHello || len(body) != relayproto.KeyLen+relayproto.TokenLen {
		s.denied.Add(1)
		_ = relayproto.WriteFrame(conn, relayproto.FrameHelloDeny)
		return
	}
	var key relayproto.Key
	copy(key[:], body[:relayproto.KeyLen])
	if !relayproto.VerifyToken(s.cfg.Secret, key, body[relayproto.KeyLen:]) {
		s.denied.Add(1)
		log.Info("relay: authentication failed", "remote", conn.RemoteAddr().String())
		_ = relayproto.WriteFrame(conn, relayproto.FrameHelloDeny)
		return
	}

	c := &client{
		srv:     s,
		conn:    conn,
		key:     key,
		out:     make(chan []byte, s.cfg.SendQueue),
		done:    make(chan struct{}),
		limiter: newBucket(s.cfg.PacketsPerSecond),
	}

	// Register, replacing any older connection that uses the same key.
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	old := s.clients[key]
	s.clients[key] = c
	s.mu.Unlock()
	if old != nil {
		old.close()
	}
	s.accepted.Add(1)
	s.connections.Add(1)
	log.Info("relay: client connected", "key", fingerprint(key), "remote", conn.RemoteAddr().String())
	defer func() {
		c.close()
		s.mu.Lock()
		if s.clients[key] == c {
			delete(s.clients, key)
		}
		s.mu.Unlock()
		s.connections.Add(-1)
		log.Info("relay: client disconnected", "key", fingerprint(key))
	}()

	if err := relayproto.WriteFrame(conn, relayproto.FrameHelloOK); err != nil {
		return
	}
	go c.writeLoop()

	for {
		_ = conn.SetReadDeadline(time.Now().Add(s.cfg.IdleTimeout))
		typ, body, err := relayproto.ReadFrame(conn, buf)
		if err != nil {
			return
		}
		switch typ {
		case relayproto.FrameSend:
			if len(body) <= relayproto.KeyLen {
				return // protocol error: no destination or empty payload
			}
			s.forward(c, body)
		case relayproto.FramePing:
			pong, _ := relayproto.AppendFrame(nil, relayproto.FramePong)
			c.enqueue(pong)
		case relayproto.FramePong:
			// nothing to do
		default:
			return // protocol error
		}
	}
}

// forward delivers a Send body (destination key | payload) to the destination.
func (s *Server) forward(from *client, body []byte) {
	if !from.limiter.allow(time.Now()) {
		s.droppedRate.Add(1)
		return
	}
	var dst relayproto.Key
	copy(dst[:], body[:relayproto.KeyLen])
	payload := body[relayproto.KeyLen:]

	s.mu.RLock()
	to := s.clients[dst]
	s.mu.RUnlock()
	if to == nil {
		s.droppedUnknown.Add(1)
		return
	}

	frame, err := relayproto.AppendFrame(make([]byte, 0, relayproto.HeaderLen+relayproto.KeyLen+len(payload)),
		relayproto.FrameRecv, from.key[:], payload)
	if err != nil {
		return
	}
	if !to.enqueue(frame) {
		s.droppedFull.Add(1)
		return
	}
	s.forwarded.Add(1)
	s.bytes.Add(int64(len(payload)))
}

// bucket is a small token-bucket rate limiter (one per client, used by one goroutine).
type bucket struct {
	rate   float64 // tokens per second
	burst  float64
	tokens float64
	last   time.Time
}

func newBucket(perSecond int) bucket {
	r := float64(perSecond)
	return bucket{rate: r, burst: r / 10, tokens: r / 10} // burst = 100 ms worth
}

func (b *bucket) allow(now time.Time) bool {
	if b.last.IsZero() {
		b.last = now
	}
	b.tokens += now.Sub(b.last).Seconds() * b.rate
	b.last = now
	if b.tokens > b.burst {
		b.tokens = b.burst
	}
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}
