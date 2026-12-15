// Package tunnel runs WireGuard (wireguard-go) over TRUSS paths.
package tunnel

import (
	"context"
	"crypto/ecdh"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/conn"

	"github.com/Hrishikeshgithub/TRUSS/agent/internal/disco"
	"github.com/Hrishikeshgithub/TRUSS/agent/internal/relayclient"
	"github.com/Hrishikeshgithub/TRUSS/internal/relayproto"
	"github.com/Hrishikeshgithub/TRUSS/internal/stun"
)

const (
	endpointPrefix = "relay:" // WireGuard endpoint strings are "relay:<hex public key>"
	maxCandidates  = 8        // addresses probed per peer in one round
	maxLearned     = 8        // addresses remembered per peer besides the ones from the server
	pendingMaxAge  = 10 * time.Second
)

// EndpointString returns the WireGuard endpoint string for a peer.
//
// WireGuard is told that every peer lives at "relay:<key>", a stable name. The
// real route (direct UDP or the relay) is chosen per packet by MagicBind, so
// WireGuard never notices when a path changes.
func EndpointString(key relayproto.Key) string { return endpointPrefix + hex.EncodeToString(key[:]) }

// endpoint identifies a peer by public key.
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

// PathInfo describes how this device currently reaches one peer.
type PathInfo struct {
	Peer       relayproto.Key
	Direct     bool           // true: direct UDP; false: through the relay
	Addr       netip.AddrPort // the direct address when Direct
	RTT        time.Duration  // latest probe round trip on the current path (0 if unknown)
	Since      time.Time      // when this path was adopted
	FoundAfter time.Duration  // for a direct path: how long the search took
}

// MagicConfig configures a MagicBind.
type MagicConfig struct {
	Relay      *relayclient.Client
	PrivateKey [32]byte
	ListenPort uint16 // UDP port for direct traffic; 0 picks a free one

	// DisableDirect keeps all traffic on the relay (no UDP socket is opened).
	DisableDirect bool

	// Network is the TRUSS virtual network (for example 100.64.0.0/10). Candidate
	// addresses inside it are ignored: probing them would send the probe through
	// the tunnel itself and falsely look like a direct path.
	Network netip.Prefix

	// Strategy chooses how direct paths are searched for (default StrategySynchronized).
	Strategy PunchStrategy
	// BurstProbes and BurstSpacing shape the probe burst of the synchronized
	// strategy (defaults: 6 probes, 40 ms apart).
	BurstProbes  int
	BurstSpacing time.Duration

	SearchInterval    time.Duration // base retry interval while no direct path exists (default 2s)
	KeepaliveInterval time.Duration // how often to probe a working direct path (default 4s)
	DirectTimeout     time.Duration // a direct path with no answer for this long is dropped (default 12s)

	// OnPathChange is called (without locks held) whenever a peer's path changes.
	OnPathChange func(PathInfo)
	Logger       *slog.Logger
}

func (c *MagicConfig) setDefaults() {
	if c.SearchInterval <= 0 {
		c.SearchInterval = 2 * time.Second
	}
	if c.KeepaliveInterval <= 0 {
		c.KeepaliveInterval = 4 * time.Second
	}
	if c.Strategy == "" {
		c.Strategy = StrategySynchronized
	}
	if c.BurstProbes <= 0 {
		c.BurstProbes = 6
	}
	if c.BurstSpacing <= 0 {
		c.BurstSpacing = 40 * time.Millisecond
	}
	if c.DirectTimeout <= 0 {
		c.DirectTimeout = 12 * time.Second
	}
	if c.Logger == nil {
		c.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
}

// PunchStrategy is how a device searches for a direct path to a peer.
type PunchStrategy string

const (
	// StrategyContinuous probes every candidate address every SearchInterval,
	// forever. Simple, but on NATs that allocate a new public port when an
	// unsolicited packet arrives first (Linux conntrack does), the endless probes
	// keep that state alive and can stop the hole from ever lining up. Kept as
	// the baseline for experiments.
	StrategyContinuous PunchStrategy = "continuous"

	// StrategySynchronized coordinates through the relay. The initiator sends a
	// "call me maybe" message carrying its fresh addresses and the measured relay
	// round trip, then waits half that round trip before firing a short burst of
	// probes; the peer fires its own burst the moment the message arrives. Both
	// first probes leave their NATs at nearly the same time, before either has
	// reached the other NAT, so neither NAT sees an unsolicited packet first.
	// After a failed burst it falls silent and retries with exponential backoff.
	StrategySynchronized PunchStrategy = "synchronized"
)

type pendingPing struct{ sent time.Time }

type peerState struct {
	configured []netip.AddrPort // addresses from the control server
	learned    []netip.AddrPort // addresses learned from authenticated probes
	direct     netip.AddrPort
	directOK   bool
	since      time.Time // current path adopted
	searchFrom time.Time // when the current search for a direct path started
	foundAfter time.Duration
	lastPong   time.Time
	lastProbe  time.Time
	rtt        time.Duration
	pending    map[disco.TxID]pendingPing

	// synchronized strategy
	relayRTT    time.Duration // measured round trip to this peer through the relay
	fails       int           // consecutive failed rounds
	nextAttempt time.Time     // earliest time to start another round
	lastCMM     time.Time     // when we last acted on a call-me-maybe from this peer
	bursting    bool
}

// MagicBind is a wireguard-go conn.Bind that chooses, per peer, between a
// direct UDP path and the relay. It always starts on the relay (which always
// works), probes the peer's candidate addresses in parallel, and switches to the
// direct path as soon as a probe round trip succeeds. If the direct path goes
// quiet it falls back to the relay without losing the WireGuard session.
type MagicBind struct {
	cfg MagicConfig
	pub [32]byte

	mu       sync.Mutex
	open     bool
	done     chan struct{}
	udp      *net.UDPConn
	peers    map[relayproto.Key]*peerState
	byAddr   map[netip.AddrPort]relayproto.Key // direct addresses we accept WireGuard packets from
	local    []netip.AddrPort
	stunWait map[stun.TxID]chan netip.AddrPort
	kickCh   chan struct{}
	wg       sync.WaitGroup
}

var _ conn.Bind = (*MagicBind)(nil)

// NewMagicBind returns a Bind. The caller owns cfg.Relay's lifetime.
func NewMagicBind(cfg MagicConfig) (*MagicBind, error) {
	if cfg.Relay == nil {
		return nil, errors.New("tunnel: a relay client is required")
	}
	cfg.setDefaults()
	k, err := ecdh.X25519().NewPrivateKey(cfg.PrivateKey[:])
	if err != nil {
		return nil, fmt.Errorf("tunnel: invalid private key: %w", err)
	}
	b := &MagicBind{
		cfg:      cfg,
		peers:    make(map[relayproto.Key]*peerState),
		byAddr:   make(map[netip.AddrPort]relayproto.Key),
		stunWait: make(map[stun.TxID]chan netip.AddrPort),
		kickCh:   make(chan struct{}, 1),
	}
	copy(b.pub[:], k.PublicKey().Bytes())
	return b, nil
}

// ---- conn.Bind ----

// Open implements conn.Bind. The returned port is the UDP port for direct
// traffic (0 when direct connections are disabled).
func (b *MagicBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	if b.open {
		b.mu.Unlock()
		return nil, 0, conn.ErrBindAlreadyOpen
	}
	done := make(chan struct{})
	fns := []conn.ReceiveFunc{b.recvRelay(done)}
	var actual uint16
	if !b.cfg.DisableDirect {
		if port == 0 {
			port = b.cfg.ListenPort
		}
		udp, err := net.ListenUDP("udp4", &net.UDPAddr{Port: int(port)})
		if err != nil {
			b.mu.Unlock()
			return nil, 0, fmt.Errorf("tunnel: open UDP port %d: %w", port, err)
		}
		b.udp = udp
		actual = uint16(udp.LocalAddr().(*net.UDPAddr).Port)
		fns = append(fns, b.recvUDP(udp))
	}
	b.done, b.open = done, true
	b.wg.Add(1)
	go func() { defer b.wg.Done(); b.loop(done) }()
	b.mu.Unlock()
	return fns, actual, nil
}

// Close implements conn.Bind. The Bind can be opened again afterwards.
func (b *MagicBind) Close() error {
	b.mu.Lock()
	if !b.open {
		b.mu.Unlock()
		return nil
	}
	close(b.done)
	b.open = false
	udp := b.udp
	b.udp = nil
	b.mu.Unlock()
	if udp != nil {
		_ = udp.Close()
	}
	b.wg.Wait()
	return nil
}

// SetMark implements conn.Bind.
func (b *MagicBind) SetMark(uint32) error { return nil }

// BatchSize implements conn.Bind.
func (b *MagicBind) BatchSize() int { return 1 }

// ParseEndpoint implements conn.Bind. The format is "relay:<64 hex characters>".
func (b *MagicBind) ParseEndpoint(s string) (conn.Endpoint, error) {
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

// Send implements conn.Bind: direct if a direct path works, otherwise via the
// relay. While a direct path is merely unconfirmed (no recent answer) packets go
// on both paths, so a path that just broke costs nothing: WireGuard drops the
// duplicate.
func (b *MagicBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	e, ok := ep.(*endpoint)
	if !ok {
		return conn.ErrWrongEndpointType
	}
	b.mu.Lock()
	if !b.open {
		b.mu.Unlock()
		return net.ErrClosed
	}
	udp := b.udp
	var addr netip.AddrPort
	useDirect, alsoRelay := false, true
	if ps := b.peers[e.key]; ps != nil && ps.directOK && udp != nil {
		addr, useDirect = ps.direct, true
		alsoRelay = time.Since(ps.lastPong) > 2*b.cfg.KeepaliveInterval
	}
	b.mu.Unlock()

	if useDirect {
		for _, buf := range bufs {
			if _, err := udp.WriteToUDPAddrPort(buf, addr); err != nil {
				alsoRelay = true
			}
		}
		if !alsoRelay {
			return nil
		}
	}
	var firstErr error
	for _, buf := range bufs {
		if err := b.cfg.Relay.Send(e.key, buf); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if useDirect {
		return nil // the direct send worked or at least was attempted; relay is a bonus
	}
	return firstErr
}

// ---- receiving ----

func (b *MagicBind) recvRelay(done <-chan struct{}) conn.ReceiveFunc {
	return func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		for {
			p, err := b.cfg.Relay.Recv(done)
			if err != nil {
				if errors.Is(err, relayclient.ErrClosed) {
					return 0, net.ErrClosed
				}
				return 0, err
			}
			if disco.IsDisco(p.Data) {
				b.handleDisco(p.Data, netip.AddrPort{}, true, p.Src)
				continue
			}
			if len(p.Data) > len(packets[0]) {
				continue
			}
			sizes[0] = copy(packets[0], p.Data)
			eps[0] = &endpoint{key: p.Src}
			return 1, nil
		}
	}
}

func (b *MagicBind) recvUDP(udp *net.UDPConn) conn.ReceiveFunc {
	return func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		for {
			n, from, err := udp.ReadFromUDPAddrPort(packets[0])
			if err != nil {
				if errors.Is(err, net.ErrClosed) {
					return 0, net.ErrClosed
				}
				var ne net.Error
				if errors.As(err, &ne) && ne.Timeout() {
					continue
				}
				// e.g. ICMP "port unreachable" bounced back on Windows: not fatal
				if b.isClosed() {
					return 0, net.ErrClosed
				}
				continue
			}
			from = netip.AddrPortFrom(from.Addr().Unmap(), from.Port())
			pkt := packets[0][:n]
			switch {
			case stun.IsSTUN(pkt):
				b.handleSTUN(pkt)
			case disco.IsDisco(pkt):
				b.handleDisco(pkt, from, false, relayproto.Key{})
			default:
				// A WireGuard packet: accept it only from an address that has
				// proven (through an authenticated probe) that it belongs to a peer.
				b.mu.Lock()
				key, ok := b.byAddr[from]
				b.mu.Unlock()
				if ok {
					sizes[0] = n
					eps[0] = &endpoint{key: key}
					return 1, nil
				}
			}
		}
	}
}

func (b *MagicBind) isClosed() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return !b.open
}

// ---- discovery ----

type pathEvent struct{ info PathInfo }

func (b *MagicBind) handleDisco(pkt []byte, from netip.AddrPort, viaRelay bool, relaySrc relayproto.Key) {
	sender, msg, err := disco.Open(&b.cfg.PrivateKey, pkt)
	if err != nil {
		return
	}
	key := relayproto.Key(sender)
	if viaRelay && key != relaySrc {
		return // the relay says it came from someone else: ignore
	}

	b.mu.Lock()
	ps := b.peers[key]
	if ps == nil {
		b.mu.Unlock()
		return // not one of our peers: never answer strangers
	}
	now := time.Now()
	var event *pathEvent

	switch msg.Kind {
	case disco.KindPing:
		for _, c := range msg.Candidates {
			addLearned(b, ps, c)
		}
		if !viaRelay {
			addLearned(b, ps, from)
			b.byAddr[from] = key // WireGuard packets from here are now accepted
		}
		udp := b.udp
		b.mu.Unlock()

		reply := disco.Message{Kind: disco.KindPong, TxID: msg.TxID, Addr: from}
		pkt, err := disco.Seal(&b.cfg.PrivateKey, &b.pub, (*[32]byte)(&key), reply)
		if err != nil {
			return
		}
		if viaRelay {
			_ = b.cfg.Relay.Send(key, pkt)
			if b.cfg.Strategy == StrategyContinuous {
				b.kick() // the peer is looking for us: start probing it right away
			}
		} else if udp != nil {
			_, _ = udp.WriteToUDPAddrPort(pkt, from)
		}
		return

	case disco.KindCallMeMaybe:
		if !viaRelay || b.cfg.DisableDirect {
			b.mu.Unlock()
			return // only meaningful over the relay
		}
		for _, c := range msg.Candidates {
			addLearned(b, ps, c)
		}
		// at most one reaction per half search interval: a peer cannot make us flood
		if now.Sub(ps.lastCMM) < b.cfg.SearchInterval/2 || ps.directOK || ps.bursting {
			b.mu.Unlock()
			return
		}
		ps.lastCMM = now
		ps.nextAttempt = now.Add(b.backoffLocked(ps)) // do not also start our own round right away
		b.mu.Unlock()
		go b.burst(key, 0)
		return

	case disco.KindPong:
		p, ok := ps.pending[msg.TxID]
		if !ok {
			b.mu.Unlock()
			return // not an answer to one of our probes
		}
		delete(ps.pending, msg.TxID)
		rtt := now.Sub(p.sent)
		if viaRelay {
			ps.relayRTT = rtt
			if !ps.directOK {
				ps.rtt = rtt
			}
		} else {
			changed := !ps.directOK || ps.direct != from
			ps.lastPong, ps.rtt = now, rtt
			if changed {
				ps.direct, ps.directOK = from, true
				ps.fails = 0
				ps.since = now
				ps.foundAfter = now.Sub(ps.searchFrom)
				b.byAddr[from] = key
				event = &pathEvent{b.pathInfoLocked(key, ps)}
			}
		}
	}
	b.mu.Unlock()
	if event != nil {
		b.notify(event.info)
	}
}

func (b *MagicBind) usable(a netip.AddrPort) bool {
	if !a.IsValid() || a.Port() == 0 {
		return false
	}
	return !(b.cfg.Network.IsValid() && b.cfg.Network.Contains(a.Addr().Unmap()))
}

func addLearned(b *MagicBind, ps *peerState, a netip.AddrPort) {
	a = netip.AddrPortFrom(a.Addr().Unmap(), a.Port())
	if !b.usable(a) {
		return
	}
	for _, x := range ps.configured {
		if x == a {
			return
		}
	}
	for i, x := range ps.learned {
		if x == a {
			ps.learned = append(append(ps.learned[:i:i], ps.learned[i+1:]...), a) // move to the back
			return
		}
	}
	ps.learned = append(ps.learned, a)
	if len(ps.learned) > maxLearned {
		ps.learned = ps.learned[1:]
	}
}

func (b *MagicBind) pathInfoLocked(key relayproto.Key, ps *peerState) PathInfo {
	info := PathInfo{Peer: key, RTT: ps.rtt, Since: ps.since}
	if ps.directOK {
		info.Direct, info.Addr, info.FoundAfter = true, ps.direct, ps.foundAfter
	}
	return info
}

func (b *MagicBind) notify(info PathInfo) {
	kind := "relay"
	if info.Direct {
		kind = "direct"
	}
	addr := ""
	if info.Addr.IsValid() {
		addr = info.Addr.String()
	}
	b.cfg.Logger.Info("path changed", "peer", hex.EncodeToString(info.Peer[:4]), "path", kind,
		"addr", addr, "rtt_ms", float64(info.RTT.Microseconds())/1000,
		"found_after_ms", info.FoundAfter.Milliseconds())
	if b.cfg.OnPathChange != nil {
		b.cfg.OnPathChange(info)
	}
}

func (b *MagicBind) kick() {
	select {
	case b.kickCh <- struct{}{}:
	default:
	}
}

func (b *MagicBind) loop(done <-chan struct{}) {
	tick := b.cfg.SearchInterval / 4
	if tick > 250*time.Millisecond {
		tick = 250 * time.Millisecond
	}
	if tick < 10*time.Millisecond {
		tick = 10 * time.Millisecond
	}
	t := time.NewTicker(tick)
	defer t.Stop()
	for {
		select {
		case <-done:
			return
		case <-t.C:
			b.probeRound(false)
		case <-b.kickCh:
			b.probeRound(true)
		}
	}
}

type probeJob struct {
	key     relayproto.Key
	targets []netip.AddrPort
	tx      disco.TxID
	viaRly  bool
}

type cmmJob struct {
	key relayproto.Key
	rtt time.Duration
}

// backoffLocked returns how long to wait before the next round: the search
// interval doubled for every consecutive failure (capped at 15x), plus jitter so
// two devices do not keep colliding on the same schedule.
func (b *MagicBind) backoffLocked(ps *peerState) time.Duration {
	d := b.cfg.SearchInterval
	for i := 1; i < ps.fails && d < 15*b.cfg.SearchInterval; i++ {
		d *= 2
	}
	if max := 15 * b.cfg.SearchInterval; d > max {
		d = max
	}
	return d + time.Duration(rand.Int63n(int64(d)/4+1))
}

// probeRound sends probes to every peer that is due (or all of them if force).
func (b *MagicBind) probeRound(force bool) {
	now := time.Now()
	var jobs []probeJob
	var cmms []cmmJob
	var events []PathInfo

	b.mu.Lock()
	if !b.open {
		b.mu.Unlock()
		return
	}
	udp, local := b.udp, append([]netip.AddrPort(nil), b.local...)
	for key, ps := range b.peers {
		if ps.directOK && now.Sub(ps.lastPong) > b.cfg.DirectTimeout {
			ps.directOK = false
			ps.fails, ps.nextAttempt = 0, time.Time{}
			ps.searchFrom, ps.since, ps.rtt = now, now, 0
			delete(b.byAddr, ps.direct)
			events = append(events, b.pathInfoLocked(key, ps))
		}
		if ps.directOK {
			// keep the working direct path alive
			if now.Sub(ps.lastProbe) < b.cfg.KeepaliveInterval && !force {
				continue
			}
			ps.lastProbe = now
			job := probeJob{key: key, tx: disco.NewTxID(), targets: []netip.AddrPort{ps.direct}}
			ps.pending[job.tx] = pendingPing{sent: now}
			jobs = append(jobs, job)
			continue
		}
		for tx, p := range ps.pending {
			if now.Sub(p.sent) > pendingMaxAge {
				delete(ps.pending, tx)
			}
		}
		if b.cfg.Strategy == StrategyContinuous {
			if !force && now.Sub(ps.lastProbe) < b.cfg.SearchInterval {
				continue
			}
			ps.lastProbe = now
			job := probeJob{key: key, tx: disco.NewTxID(), viaRly: true}
			if !b.cfg.DisableDirect {
				job.targets = candidatesLocked(ps)
			}
			ps.pending[job.tx] = pendingPing{sent: now}
			jobs = append(jobs, job)
			continue
		}

		// synchronized strategy
		if now.Before(ps.nextAttempt) || ps.bursting {
			continue
		}
		if b.cfg.DisableDirect {
			ps.nextAttempt = now.Add(b.cfg.SearchInterval)
			job := probeJob{key: key, tx: disco.NewTxID(), viaRly: true}
			ps.pending[job.tx] = pendingPing{sent: now}
			jobs = append(jobs, job) // relay-only devices just keep the relay RTT fresh
			continue
		}
		if ps.relayRTT == 0 {
			// First measure the relay round trip: it is needed to time the burst.
			ps.nextAttempt = now.Add(b.cfg.SearchInterval / 2)
			job := probeJob{key: key, tx: disco.NewTxID(), viaRly: true}
			ps.pending[job.tx] = pendingPing{sent: now}
			jobs = append(jobs, job)
			continue
		}
		cmms = append(cmms, cmmJob{key: key, rtt: ps.relayRTT})
		ps.fails++
		ps.nextAttempt = now.Add(b.backoffLocked(ps))
	}
	b.mu.Unlock()

	for _, e := range events {
		b.notify(e)
	}
	for _, j := range jobs {
		msg := disco.Message{Kind: disco.KindPing, TxID: j.tx, Candidates: trim(local, disco.MaxCandidates)}
		pkt, err := disco.Seal(&b.cfg.PrivateKey, &b.pub, (*[32]byte)(&j.key), msg)
		if err != nil {
			continue
		}
		if udp != nil {
			for _, a := range j.targets {
				_, _ = udp.WriteToUDPAddrPort(pkt, a)
			}
		}
		if j.viaRly {
			_ = b.cfg.Relay.Send(j.key, pkt)
		}
	}
	for _, c := range cmms {
		msg := disco.Message{Kind: disco.KindCallMeMaybe, TxID: disco.NewTxID(), RelayRTT: c.rtt, Candidates: trim(local, disco.MaxCandidates)}
		pkt, err := disco.Seal(&b.cfg.PrivateKey, &b.pub, (*[32]byte)(&c.key), msg)
		if err != nil {
			continue
		}
		if err := b.cfg.Relay.Send(c.key, pkt); err != nil {
			continue
		}
		// The peer fires when the message arrives (half a round trip from now);
		// firing at the same moment makes both first probes leave together.
		go b.burst(c.key, c.rtt/2)
	}
}

// burst sends a short series of probes to every candidate address of a peer,
// after an initial delay.
func (b *MagicBind) burst(key relayproto.Key, delay time.Duration) {
	b.mu.Lock()
	ps := b.peers[key]
	if ps == nil || ps.bursting || !b.open {
		b.mu.Unlock()
		return
	}
	ps.bursting = true
	done := b.done
	b.mu.Unlock()
	defer func() {
		b.mu.Lock()
		if p := b.peers[key]; p != nil {
			p.bursting = false
		}
		b.mu.Unlock()
	}()

	wait := func(d time.Duration) bool {
		if d <= 0 {
			return true
		}
		t := time.NewTimer(d)
		defer t.Stop()
		select {
		case <-t.C:
			return true
		case <-done:
			return false
		}
	}
	if !wait(delay) {
		return
	}
	for i := 0; i < b.cfg.BurstProbes; i++ {
		b.mu.Lock()
		ps := b.peers[key]
		if ps == nil || ps.directOK || !b.open || b.udp == nil {
			b.mu.Unlock()
			return
		}
		targets := candidatesLocked(ps)
		local := append([]netip.AddrPort(nil), b.local...)
		udp := b.udp
		tx := disco.NewTxID()
		ps.pending[tx] = pendingPing{sent: time.Now()}
		b.mu.Unlock()

		pkt, err := disco.Seal(&b.cfg.PrivateKey, &b.pub, (*[32]byte)(&key), disco.Message{Kind: disco.KindPing, TxID: tx, Candidates: trim(local, disco.MaxCandidates)})
		if err == nil {
			for _, a := range targets {
				_, _ = udp.WriteToUDPAddrPort(pkt, a)
			}
		}
		if !wait(b.cfg.BurstSpacing) {
			return
		}
	}
}

func candidatesLocked(ps *peerState) []netip.AddrPort {
	out := make([]netip.AddrPort, 0, maxCandidates)
	seen := map[netip.AddrPort]bool{}
	// most recently learned first: they have already proven themselves once
	all := make([]netip.AddrPort, 0, len(ps.learned)+len(ps.configured))
	for i := len(ps.learned) - 1; i >= 0; i-- {
		all = append(all, ps.learned[i])
	}
	all = append(all, ps.configured...)
	for _, a := range all {
		if !seen[a] && len(out) < maxCandidates {
			seen[a] = true
			out = append(out, a)
		}
	}
	return out
}

func trim(in []netip.AddrPort, n int) []netip.AddrPort {
	if len(in) > n {
		return in[:n]
	}
	return in
}

// ---- STUN ----

func (b *MagicBind) handleSTUN(pkt []byte) {
	tx, addr, err := stun.ParseResponse(pkt)
	if err != nil {
		return
	}
	b.mu.Lock()
	ch := b.stunWait[tx]
	b.mu.Unlock()
	if ch != nil {
		select {
		case ch <- addr:
		default:
		}
	}
}

// QuerySTUN asks a STUN server for this socket's public address. Because the
// request leaves from the same UDP socket WireGuard uses, the answer is the
// address and port other devices must target, NAT included.
func (b *MagicBind) QuerySTUN(ctx context.Context, server netip.AddrPort) (netip.AddrPort, error) {
	b.mu.Lock()
	udp := b.udp
	b.mu.Unlock()
	if udp == nil {
		return netip.AddrPort{}, errors.New("tunnel: direct UDP is not open")
	}
	tx := stun.NewTxID()
	ch := make(chan netip.AddrPort, 1)
	b.mu.Lock()
	b.stunWait[tx] = ch
	b.mu.Unlock()
	defer func() {
		b.mu.Lock()
		delete(b.stunWait, tx)
		b.mu.Unlock()
	}()

	req := stun.BuildRequest(tx)
	retry := time.NewTicker(400 * time.Millisecond)
	defer retry.Stop()
	for {
		if _, err := udp.WriteToUDPAddrPort(req, server); err != nil {
			return netip.AddrPort{}, err
		}
		select {
		case addr := <-ch:
			return addr, nil
		case <-retry.C:
		case <-ctx.Done():
			return netip.AddrPort{}, ctx.Err()
		}
	}
}

// ---- configuration and status ----

// LocalPort returns the UDP port used for direct traffic (0 if not open).
func (b *MagicBind) LocalPort() uint16 {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.udp == nil {
		return 0
	}
	return uint16(b.udp.LocalAddr().(*net.UDPAddr).Port)
}

// SetLocalCandidates sets the addresses this device advertises to peers in probes.
func (b *MagicBind) SetLocalCandidates(c []netip.AddrPort) {
	b.mu.Lock()
	b.local = append([]netip.AddrPort(nil), c...)
	b.mu.Unlock()
	b.kick()
}

// UpdatePeers sets the peers this bind talks to and the candidate addresses the
// control server knows for each. Peers not listed are forgotten; for the others
// existing direct paths are kept.
func (b *MagicBind) UpdatePeers(peers map[relayproto.Key][]netip.AddrPort) {
	var events []PathInfo
	b.mu.Lock()
	for key, ps := range b.peers {
		if _, keep := peers[key]; !keep {
			if ps.directOK {
				delete(b.byAddr, ps.direct)
			}
			for a, k := range b.byAddr {
				if k == key {
					delete(b.byAddr, a)
				}
			}
			delete(b.peers, key)
		}
	}
	now := time.Now()
	added := false
	for key, addrs := range peers {
		ps := b.peers[key]
		if ps == nil {
			ps = &peerState{pending: map[disco.TxID]pendingPing{}, searchFrom: now, since: now}
			b.peers[key] = ps
			added = true
		}
		ps.configured = ps.configured[:0]
		for _, a := range addrs {
			a = netip.AddrPortFrom(a.Addr().Unmap(), a.Port())
			if b.usable(a) {
				ps.configured = append(ps.configured, a)
			}
		}
	}
	b.mu.Unlock()
	for _, e := range events {
		b.notify(e)
	}
	if added {
		b.kick()
	}
}

// Paths returns the current path to every peer.
func (b *MagicBind) Paths() []PathInfo {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]PathInfo, 0, len(b.peers))
	for key, ps := range b.peers {
		out = append(out, b.pathInfoLocked(key, ps))
	}
	return out
}
