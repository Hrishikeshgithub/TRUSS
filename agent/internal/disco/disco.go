// Package disco defines the probe messages devices exchange to find a direct
// path to each other ("discovery").
//
// A probe is sealed with NaCl box (Curve25519 + XSalsa20-Poly1305) using the two
// devices' WireGuard keys, so:
//   - only the intended peer can read it,
//   - the receiver knows exactly which peer sent it (it checks the sender against
//     its list of peers before answering, so strangers get no reply and the
//     protocol cannot be used to bounce traffic at a third party),
//   - tampering is detected.
//
// Wire format of a packet:
//
//	"TRS1" | sender public key (32) | nonce (24) | box(plaintext)
//
// Plaintext:
//
//	kind (1) | transaction id (8) | body
//	Ping body: count (1) | count x address      (the sender's own reachable addresses)
//	Pong body: one address                      (where the ping appeared to come from)
//	CallMeMaybe body: relay RTT in ms (2) | count (1) | count x address
//	            sent over the relay to ask the peer to start probing us right now
//	address:   family (4 or 6) | 4 or 16 bytes | port (2, big endian)
package disco

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net/netip"
	"time"

	"golang.org/x/crypto/nacl/box"
)

// Magic starts every discovery packet. WireGuard packets start with a message
// type of 1 to 4 followed by three zero bytes, and STUN with 0x00 or 0x01, so
// the three kinds of packet can share one UDP socket.
const Magic = "TRS1"

const (
	nonceLen  = 24
	keyLen    = 32
	headerLen = len(Magic) + keyLen + nonceLen
	// MaxCandidates bounds how many addresses a Ping may carry.
	MaxCandidates = 16
	maxPacket     = 1400
)

// Kind is the type of a discovery message.
type Kind byte

// Message kinds.
const (
	KindPing Kind = 1
	KindPong Kind = 2
	// KindCallMeMaybe asks the peer to start a coordinated burst of probes now. It
	// travels over the relay, carries the sender's fresh addresses and its measured
	// relay round-trip time, so both sides can send their first probes at nearly
	// the same moment (see MagicBind).
	KindCallMeMaybe Kind = 3
)

// TxID ties a Pong to the Ping it answers.
type TxID [8]byte

// NewTxID returns a random transaction ID.
func NewTxID() TxID {
	var t TxID
	_, _ = rand.Read(t[:])
	return t
}

// Message is a decoded discovery message.
type Message struct {
	Kind       Kind
	TxID       TxID
	Addr       netip.AddrPort   // Pong: where the Ping appeared to come from (zero for relayed pongs)
	Candidates []netip.AddrPort // Ping, CallMeMaybe: addresses the sender can be reached at
	RelayRTT   time.Duration    // CallMeMaybe: the sender's measured round trip to us via the relay
}

// Errors returned by Open.
var (
	ErrNotDisco  = errors.New("disco: not a discovery packet")
	ErrBadPacket = errors.New("disco: packet failed authentication or is malformed")
)

// IsDisco reports whether b looks like a discovery packet.
func IsDisco(b []byte) bool {
	return len(b) >= headerLen+box.Overhead+1+len(TxID{}) && string(b[:len(Magic)]) == Magic
}

// Seal encrypts and authenticates m from the device with private key priv and
// public key pub to the device with public key peerPub.
func Seal(priv, pub, peerPub *[32]byte, m Message) ([]byte, error) {
	plain, err := encode(m)
	if err != nil {
		return nil, err
	}
	var nonce [nonceLen]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, err
	}
	out := make([]byte, 0, headerLen+len(plain)+box.Overhead)
	out = append(out, Magic...)
	out = append(out, pub[:]...)
	out = append(out, nonce[:]...)
	return box.Seal(out, plain, &nonce, peerPub, priv), nil
}

// Open decrypts a packet addressed to the device with private key priv. It
// returns the sender's public key; the caller MUST check that the sender is a
// peer it knows before acting on the message.
func Open(priv *[32]byte, packet []byte) (sender [32]byte, m Message, err error) {
	if len(packet) > maxPacket {
		return sender, m, ErrBadPacket
	}
	if !IsDisco(packet) {
		return sender, m, ErrNotDisco
	}
	copy(sender[:], packet[len(Magic):len(Magic)+keyLen])
	var nonce [nonceLen]byte
	copy(nonce[:], packet[len(Magic)+keyLen:headerLen])
	plain, ok := box.Open(nil, packet[headerLen:], &nonce, &sender, priv)
	if !ok {
		return sender, m, ErrBadPacket
	}
	m, err = decode(plain)
	if err != nil {
		return sender, m, ErrBadPacket
	}
	return sender, m, nil
}

func encode(m Message) ([]byte, error) {
	b := []byte{byte(m.Kind)}
	b = append(b, m.TxID[:]...)
	switch m.Kind {
	case KindPing:
		if len(m.Candidates) > MaxCandidates {
			return nil, errors.New("disco: too many candidates")
		}
		b = append(b, byte(len(m.Candidates)))
		for _, c := range m.Candidates {
			b = appendAddr(b, c)
		}
	case KindPong:
		b = appendAddr(b, m.Addr)
	case KindCallMeMaybe:
		if len(m.Candidates) > MaxCandidates {
			return nil, errors.New("disco: too many candidates")
		}
		ms := m.RelayRTT.Milliseconds()
		if ms < 0 {
			ms = 0
		}
		if ms > 0xFFFF {
			ms = 0xFFFF
		}
		b = binary.BigEndian.AppendUint16(b, uint16(ms))
		b = append(b, byte(len(m.Candidates)))
		for _, c := range m.Candidates {
			b = appendAddr(b, c)
		}
	default:
		return nil, errors.New("disco: unknown kind")
	}
	return b, nil
}

func decode(b []byte) (Message, error) {
	var m Message
	if len(b) < 1+len(m.TxID) {
		return m, ErrBadPacket
	}
	m.Kind = Kind(b[0])
	copy(m.TxID[:], b[1:9])
	b = b[9:]
	var err error
	switch m.Kind {
	case KindPing:
		if len(b) < 1 {
			return m, ErrBadPacket
		}
		n := int(b[0])
		b = b[1:]
		if n > MaxCandidates {
			return m, ErrBadPacket
		}
		for i := 0; i < n; i++ {
			var ap netip.AddrPort
			ap, b, err = readAddr(b)
			if err != nil {
				return m, err
			}
			m.Candidates = append(m.Candidates, ap)
		}
	case KindPong:
		m.Addr, b, err = readAddr(b)
		if err != nil {
			return m, err
		}
	case KindCallMeMaybe:
		if len(b) < 3 {
			return m, ErrBadPacket
		}
		m.RelayRTT = time.Duration(binary.BigEndian.Uint16(b[:2])) * time.Millisecond
		n := int(b[2])
		b = b[3:]
		if n > MaxCandidates {
			return m, ErrBadPacket
		}
		for i := 0; i < n; i++ {
			var ap netip.AddrPort
			ap, b, err = readAddr(b)
			if err != nil {
				return m, err
			}
			m.Candidates = append(m.Candidates, ap)
		}
	default:
		return m, ErrBadPacket
	}
	if len(b) != 0 {
		return m, ErrBadPacket
	}
	return m, nil
}

func appendAddr(b []byte, ap netip.AddrPort) []byte {
	a := ap.Addr().Unmap()
	switch {
	case !a.IsValid():
		b = append(b, 0) // "no address", used for relayed pongs
		return b
	case a.Is4():
		b = append(b, 4)
		v := a.As4()
		b = append(b, v[:]...)
	default:
		b = append(b, 6)
		v := a.As16()
		b = append(b, v[:]...)
	}
	return binary.BigEndian.AppendUint16(b, ap.Port())
}

func readAddr(b []byte) (netip.AddrPort, []byte, error) {
	if len(b) < 1 {
		return netip.AddrPort{}, nil, ErrBadPacket
	}
	var n int
	switch b[0] {
	case 0:
		return netip.AddrPort{}, b[1:], nil
	case 4:
		n = 4
	case 6:
		n = 16
	default:
		return netip.AddrPort{}, nil, ErrBadPacket
	}
	if len(b) < 1+n+2 {
		return netip.AddrPort{}, nil, ErrBadPacket
	}
	addr, _ := netip.AddrFromSlice(b[1 : 1+n])
	port := binary.BigEndian.Uint16(b[1+n : 3+n])
	return netip.AddrPortFrom(addr, port), b[3+n:], nil
}
