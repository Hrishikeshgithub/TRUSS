// Package stun implements the small part of STUN (RFC 8489) that TRUSS needs:
// a Binding request, and a Binding success response carrying the sender's
// public address as seen by the server (XOR-MAPPED-ADDRESS).
//
// A device sends a Binding request from the same UDP socket it uses for
// WireGuard. The server replies with the address and port the request came from
// after passing through any NAT. That "reflexive" address is what other devices
// can try to reach.
package stun

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net/netip"
)

const (
	headerLen   = 20
	magicCookie = 0x2112A442

	typeBindingRequest = 0x0001
	typeBindingSuccess = 0x0101

	attrXORMappedAddress = 0x0020

	familyIPv4 = 0x01
	familyIPv6 = 0x02
)

// TxID is a STUN transaction ID.
type TxID [12]byte

var (
	// ErrNotSTUN means the packet is not a STUN message.
	ErrNotSTUN = errors.New("stun: not a STUN message")
	// ErrMalformed means the packet looked like STUN but is invalid.
	ErrMalformed = errors.New("stun: malformed message")
	// ErrNoAddress means a response had no usable mapped address.
	ErrNoAddress = errors.New("stun: response has no mapped address")
)

// NewTxID returns a random transaction ID.
func NewTxID() TxID {
	var t TxID
	_, _ = rand.Read(t[:])
	return t
}

// IsSTUN reports whether b looks like a STUN message (the first two bits are
// zero and the magic cookie is in place). WireGuard messages never match: their
// bytes 4-7 are a random index, not the cookie, and their length differs.
func IsSTUN(b []byte) bool {
	return len(b) >= headerLen && b[0]&0xC0 == 0 && binary.BigEndian.Uint32(b[4:8]) == magicCookie
}

// BuildRequest returns a Binding request with the given transaction ID.
func BuildRequest(tx TxID) []byte {
	b := make([]byte, headerLen)
	binary.BigEndian.PutUint16(b[0:2], typeBindingRequest)
	binary.BigEndian.PutUint32(b[4:8], magicCookie)
	copy(b[8:], tx[:])
	return b
}

// ParseRequest checks that b is a Binding request and returns its transaction ID.
func ParseRequest(b []byte) (TxID, error) {
	var tx TxID
	if !IsSTUN(b) {
		return tx, ErrNotSTUN
	}
	if binary.BigEndian.Uint16(b[0:2]) != typeBindingRequest {
		return tx, ErrMalformed
	}
	if int(binary.BigEndian.Uint16(b[2:4])) != len(b)-headerLen {
		return tx, ErrMalformed
	}
	copy(tx[:], b[8:20])
	return tx, nil
}

// BuildResponse returns a Binding success response that reports addr.
func BuildResponse(tx TxID, addr netip.AddrPort) []byte {
	addr = netip.AddrPortFrom(addr.Addr().Unmap(), addr.Port())
	var value []byte
	if addr.Addr().Is4() {
		value = make([]byte, 8)
		value[1] = familyIPv4
		a := addr.Addr().As4()
		binary.BigEndian.PutUint32(value[4:8], binary.BigEndian.Uint32(a[:])^magicCookie)
	} else {
		value = make([]byte, 20)
		value[1] = familyIPv6
		a := addr.Addr().As16()
		copy(value[4:], a[:])
		var mask [16]byte
		binary.BigEndian.PutUint32(mask[0:4], magicCookie)
		copy(mask[4:], tx[:])
		for i := range mask {
			value[4+i] ^= mask[i]
		}
	}
	binary.BigEndian.PutUint16(value[2:4], addr.Port()^uint16(magicCookie>>16))

	b := make([]byte, headerLen, headerLen+4+len(value))
	binary.BigEndian.PutUint16(b[0:2], typeBindingSuccess)
	binary.BigEndian.PutUint32(b[4:8], magicCookie)
	copy(b[8:], tx[:])
	b = binary.BigEndian.AppendUint16(b, attrXORMappedAddress)
	b = binary.BigEndian.AppendUint16(b, uint16(len(value)))
	b = append(b, value...)
	binary.BigEndian.PutUint16(b[2:4], uint16(len(b)-headerLen))
	return b
}

// ParseResponse checks that b is a Binding success response and returns its
// transaction ID and the reported (reflexive) address.
func ParseResponse(b []byte) (TxID, netip.AddrPort, error) {
	var tx TxID
	if !IsSTUN(b) {
		return tx, netip.AddrPort{}, ErrNotSTUN
	}
	if binary.BigEndian.Uint16(b[0:2]) != typeBindingSuccess {
		return tx, netip.AddrPort{}, ErrMalformed
	}
	bodyLen := int(binary.BigEndian.Uint16(b[2:4]))
	if bodyLen > len(b)-headerLen {
		return tx, netip.AddrPort{}, ErrMalformed
	}
	copy(tx[:], b[8:20])

	body := b[headerLen : headerLen+bodyLen]
	for len(body) >= 4 {
		typ := binary.BigEndian.Uint16(body[0:2])
		n := int(binary.BigEndian.Uint16(body[2:4]))
		if 4+n > len(body) {
			return tx, netip.AddrPort{}, ErrMalformed
		}
		if typ == attrXORMappedAddress {
			ap, err := parseXORMapped(body[4:4+n], tx)
			return tx, ap, err
		}
		padded := (n + 3) &^ 3 // attributes are padded to a multiple of 4 bytes
		if 4+padded > len(body) {
			break
		}
		body = body[4+padded:]
	}
	return tx, netip.AddrPort{}, ErrNoAddress
}

func parseXORMapped(v []byte, tx TxID) (netip.AddrPort, error) {
	if len(v) < 4 {
		return netip.AddrPort{}, ErrMalformed
	}
	port := binary.BigEndian.Uint16(v[2:4]) ^ uint16(magicCookie>>16)
	switch v[1] {
	case familyIPv4:
		if len(v) != 8 {
			return netip.AddrPort{}, ErrMalformed
		}
		x := binary.BigEndian.Uint32(v[4:8]) ^ magicCookie
		var a [4]byte
		binary.BigEndian.PutUint32(a[:], x)
		return netip.AddrPortFrom(netip.AddrFrom4(a), port), nil
	case familyIPv6:
		if len(v) != 20 {
			return netip.AddrPort{}, ErrMalformed
		}
		var mask [16]byte
		binary.BigEndian.PutUint32(mask[0:4], magicCookie)
		copy(mask[4:], tx[:])
		var a [16]byte
		for i := range a {
			a[i] = v[4+i] ^ mask[i]
		}
		return netip.AddrPortFrom(netip.AddrFrom16(a), port), nil
	}
	return netip.AddrPort{}, ErrMalformed
}
