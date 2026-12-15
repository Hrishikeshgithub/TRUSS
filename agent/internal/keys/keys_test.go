package keys

import (
	"bytes"
	"encoding/base64"
	"testing"
)

func TestGenerateShapeAndClamping(t *testing.T) {
	p, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	if p.Private[0]&7 != 0 || p.Private[31]&128 != 0 || p.Private[31]&64 == 0 {
		t.Fatalf("private key is not clamped: first=%08b last=%08b", p.Private[0], p.Private[31])
	}
	if p.Public == ([32]byte{}) {
		t.Fatal("public key is all zero")
	}
	raw, err := base64.StdEncoding.DecodeString(p.PublicBase64())
	if err != nil || len(raw) != 32 {
		t.Fatalf("public base64 invalid: %v len=%d", err, len(raw))
	}
}

func TestGenerateIsRandom(t *testing.T) {
	a, _ := Generate()
	b, _ := Generate()
	if bytes.Equal(a.Private[:], b.Private[:]) || bytes.Equal(a.Public[:], b.Public[:]) {
		t.Fatal("two generated key pairs are identical")
	}
}

func TestParsePrivateRoundTrip(t *testing.T) {
	p, _ := Generate()
	q, err := ParsePrivate(p.PrivateBase64())
	if err != nil {
		t.Fatal(err)
	}
	if q != p {
		t.Fatal("round trip changed the key pair")
	}
}

func TestParsePrivateRejectsBadInput(t *testing.T) {
	if _, err := ParsePrivate("%%%"); err == nil {
		t.Error("expected error for invalid base64")
	}
	if _, err := ParsePrivate(base64.StdEncoding.EncodeToString([]byte("short"))); err == nil {
		t.Error("expected error for wrong length")
	}
}

// RFC 7748 section 6.1: Alice's X25519 key pair (a well-known test vector).
func TestKnownVector(t *testing.T) {
	privHex := "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"
	pubHex := "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
	var priv [32]byte
	for i := 0; i < 32; i++ {
		priv[i] = hexByte(privHex[2*i], privHex[2*i+1])
	}
	pub, err := PublicFromPrivate(priv)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 32; i++ {
		if pub[i] != hexByte(pubHex[2*i], pubHex[2*i+1]) {
			t.Fatalf("public key mismatch at byte %d", i)
		}
	}
}

func hexByte(hi, lo byte) byte { return unhex(hi)<<4 | unhex(lo) }

func unhex(c byte) byte {
	switch {
	case c >= '0' && c <= '9':
		return c - '0'
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10
	}
	panic("bad hex")
}
