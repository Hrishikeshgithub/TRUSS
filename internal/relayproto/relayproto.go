// Package relayproto defines the wire protocol between TRUSS agents and the relay.
//
// The relay forwards already-encrypted WireGuard packets between devices that
// cannot reach each other directly. It never sees plaintext.
//
// Every message is a frame:
//
//	type (1 byte) | body length (2 bytes, big endian) | body
//
// Frame types and bodies:
//
//	Hello     client -> relay   publicKey(32) | token(32)
//	HelloOK   relay  -> client  (empty)
//	HelloDeny relay  -> client  (empty), then the relay closes the connection
//	Send      client -> relay   destinationKey(32) | payload
//	Recv      relay  -> client  sourceKey(32) | payload
//	Ping      either direction  (empty)
//	Pong      reply to Ping     (empty)
package relayproto

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
)

const (
	// KeyLen is the size of a WireGuard public key.
	KeyLen = 32
	// TokenLen is the size of a relay token.
	TokenLen = 32
	// MaxPayload is the largest packet the relay will carry. WireGuard packets
	// never exceed the tunnel MTU plus a small header.
	MaxPayload = 4096
	// MaxBody is the largest frame body.
	MaxBody = KeyLen + MaxPayload
	// HeaderLen is the size of a frame header.
	HeaderLen = 3
)

// Frame types.
const (
	FrameHello     byte = 1
	FrameHelloOK   byte = 2
	FrameHelloDeny byte = 3
	FrameSend      byte = 4
	FrameRecv      byte = 5
	FramePing      byte = 6
	FramePong      byte = 7
)

// Key identifies a device by its WireGuard public key.
type Key [KeyLen]byte

var (
	// ErrFrameTooLarge is returned for frames above MaxBody.
	ErrFrameTooLarge = errors.New("relayproto: frame too large")
	// ErrShortBody is returned when a frame body is shorter than its type requires.
	ErrShortBody = errors.New("relayproto: frame body too short")
)

// AppendFrame appends an encoded frame (header and body parts) to dst.
func AppendFrame(dst []byte, typ byte, parts ...[]byte) ([]byte, error) {
	n := 0
	for _, p := range parts {
		n += len(p)
	}
	if n > MaxBody {
		return dst, ErrFrameTooLarge
	}
	dst = append(dst, typ, byte(n>>8), byte(n))
	for _, p := range parts {
		dst = append(dst, p...)
	}
	return dst, nil
}

// WriteFrame writes one frame with a single Write call.
func WriteFrame(w io.Writer, typ byte, parts ...[]byte) error {
	buf, err := AppendFrame(make([]byte, 0, HeaderLen+MaxBody), typ, parts...)
	if err != nil {
		return err
	}
	_, err = w.Write(buf)
	return err
}

// ReadFrame reads one frame. The returned body aliases buf when buf is large
// enough, so it is only valid until the next call that reuses buf.
func ReadFrame(r io.Reader, buf []byte) (typ byte, body []byte, err error) {
	var hdr [HeaderLen]byte
	if _, err = io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	n := int(binary.BigEndian.Uint16(hdr[1:]))
	if n > MaxBody {
		return 0, nil, ErrFrameTooLarge
	}
	if cap(buf) < n {
		buf = make([]byte, n)
	}
	body = buf[:n]
	if _, err = io.ReadFull(r, body); err != nil {
		return 0, nil, err
	}
	return hdr[0], body, nil
}

// Token returns the relay token for a device: HMAC-SHA256(secret, label | key).
// The control server issues it to a registered device and the relay verifies it
// with the same shared secret, so only registered devices can use the relay.
func Token(secret []byte, key Key) [TokenLen]byte {
	m := hmac.New(sha256.New, secret)
	m.Write([]byte("truss-relay-v1"))
	m.Write(key[:])
	var out [TokenLen]byte
	copy(out[:], m.Sum(nil))
	return out
}

// VerifyToken checks a token in constant time.
func VerifyToken(secret []byte, key Key, token []byte) bool {
	want := Token(secret, key)
	return hmac.Equal(want[:], token)
}
