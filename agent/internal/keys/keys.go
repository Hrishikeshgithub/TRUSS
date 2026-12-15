// Package keys generates WireGuard-compatible Curve25519 key pairs.
package keys

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"errors"
)

// Pair is a WireGuard key pair. The private key must never leave the device.
type Pair struct {
	Private [32]byte
	Public  [32]byte
}

// clamp applies the standard Curve25519 private-key clamping (as `wg genkey` does).
func clamp(k *[32]byte) {
	k[0] &= 248
	k[31] &= 127
	k[31] |= 64
}

// Generate creates a new random key pair.
func Generate() (Pair, error) {
	var priv [32]byte
	if _, err := rand.Read(priv[:]); err != nil {
		return Pair{}, err
	}
	clamp(&priv)
	pub, err := PublicFromPrivate(priv)
	if err != nil {
		return Pair{}, err
	}
	return Pair{Private: priv, Public: pub}, nil
}

// PublicFromPrivate derives the public key for a private key.
func PublicFromPrivate(priv [32]byte) ([32]byte, error) {
	k, err := ecdh.X25519().NewPrivateKey(priv[:])
	if err != nil {
		return [32]byte{}, err
	}
	var pub [32]byte
	copy(pub[:], k.PublicKey().Bytes())
	return pub, nil
}

// PrivateBase64 returns the private key in the base64 form WireGuard uses.
func (p Pair) PrivateBase64() string { return base64.StdEncoding.EncodeToString(p.Private[:]) }

// PublicBase64 returns the public key in the base64 form WireGuard uses.
func (p Pair) PublicBase64() string { return base64.StdEncoding.EncodeToString(p.Public[:]) }

// ParsePrivate decodes a base64 private key and returns the full pair.
func ParsePrivate(b64 string) (Pair, error) {
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return Pair{}, err
	}
	if len(raw) != 32 {
		return Pair{}, errors.New("keys: private key must be 32 bytes")
	}
	var priv [32]byte
	copy(priv[:], raw)
	pub, err := PublicFromPrivate(priv)
	if err != nil {
		return Pair{}, err
	}
	return Pair{Private: priv, Public: pub}, nil
}
