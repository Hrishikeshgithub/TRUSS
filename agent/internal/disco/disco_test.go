package disco

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"errors"
	mrand "math/rand/v2"
	"net/netip"
	"testing"
	"time"
)

type dev struct{ priv, pub [32]byte }

func newDev(t *testing.T) dev {
	t.Helper()
	var d dev
	if _, err := cryptoRand(d.priv[:]); err != nil {
		t.Fatal(err)
	}
	k, err := ecdh.X25519().NewPrivateKey(d.priv[:])
	if err != nil {
		t.Fatal(err)
	}
	copy(d.pub[:], k.PublicKey().Bytes())
	return d
}

func cryptoRand(b []byte) (int, error) { return rand.Read(b) }

func TestPingRoundTrip(t *testing.T) {
	a, b := newDev(t), newDev(t)
	in := Message{
		Kind: KindPing, TxID: NewTxID(),
		Candidates: []netip.AddrPort{netip.MustParseAddrPort("192.168.1.5:41641"), netip.MustParseAddrPort("[2001:db8::7]:5000")},
	}
	pkt, err := Seal(&a.priv, &a.pub, &b.pub, in)
	if err != nil {
		t.Fatal(err)
	}
	if !IsDisco(pkt) {
		t.Fatal("sealed packet is not recognised as discovery")
	}
	sender, out, err := Open(&b.priv, pkt)
	if err != nil {
		t.Fatal(err)
	}
	if sender != a.pub {
		t.Fatal("sender key not reported correctly")
	}
	if out.Kind != KindPing || out.TxID != in.TxID || len(out.Candidates) != 2 || out.Candidates[0] != in.Candidates[0] || out.Candidates[1] != in.Candidates[1] {
		t.Fatalf("decoded %+v, want %+v", out, in)
	}
}

func TestPongRoundTripWithAndWithoutAddress(t *testing.T) {
	a, b := newDev(t), newDev(t)
	for _, addr := range []netip.AddrPort{netip.MustParseAddrPort("203.0.113.9:50000"), {}} {
		in := Message{Kind: KindPong, TxID: NewTxID(), Addr: addr}
		pkt, _ := Seal(&b.priv, &b.pub, &a.pub, in)
		_, out, err := Open(&a.priv, pkt)
		if err != nil || out.Kind != KindPong || out.Addr != addr || out.TxID != in.TxID {
			t.Fatalf("addr %v: got %+v, %v", addr, out, err)
		}
	}
}

func TestOnlyTheRecipientCanOpen(t *testing.T) {
	a, b, c := newDev(t), newDev(t), newDev(t)
	pkt, _ := Seal(&a.priv, &a.pub, &b.pub, Message{Kind: KindPing, TxID: NewTxID()})
	if _, _, err := Open(&c.priv, pkt); !errors.Is(err, ErrBadPacket) {
		t.Fatalf("a third device opened the packet: %v", err)
	}
}

func TestSenderCannotBeForged(t *testing.T) {
	a, b, mallory := newDev(t), newDev(t), newDev(t)
	// Mallory seals with her own key but claims to be A in the header.
	pkt, _ := Seal(&mallory.priv, &a.pub, &b.pub, Message{Kind: KindPing, TxID: NewTxID()})
	if _, _, err := Open(&b.priv, pkt); err == nil {
		t.Fatal("a packet with a forged sender key was accepted")
	}
}

func TestTamperingIsDetected(t *testing.T) {
	a, b := newDev(t), newDev(t)
	pkt, _ := Seal(&a.priv, &a.pub, &b.pub, Message{Kind: KindPing, TxID: NewTxID()})
	for i := len(Magic); i < len(pkt); i++ { // every byte after the magic: sender key, nonce, ciphertext
		bad := bytes.Clone(pkt)
		bad[i] ^= 0x01
		if _, _, err := Open(&b.priv, bad); err == nil {
			t.Fatalf("flipping byte %d went unnoticed", i)
		}
	}
}

func TestMalformedInputNeverPanics(t *testing.T) {
	b := newDev(t)
	r := mrand.New(mrand.NewPCG(1, 2))
	for i := 0; i < 5000; i++ {
		buf := make([]byte, r.IntN(200))
		for j := range buf {
			buf[j] = byte(r.IntN(256))
		}
		if len(buf) >= 4 && i%2 == 0 {
			copy(buf, Magic)
		}
		_, _, _ = Open(&b.priv, buf)
	}
	if _, _, err := Open(&b.priv, nil); !errors.Is(err, ErrNotDisco) {
		t.Fatalf("empty packet: %v", err)
	}
	if _, _, err := Open(&b.priv, bytes.Repeat([]byte{'T'}, 5000)); err == nil {
		t.Fatal("oversized packet accepted")
	}
}

func TestIsDiscoDoesNotMatchOtherTraffic(t *testing.T) {
	wg := make([]byte, 148)
	wg[0] = 1
	if IsDisco(wg) {
		t.Fatal("WireGuard handshake classified as discovery")
	}
	stun := make([]byte, 20)
	stun[4], stun[5], stun[6], stun[7] = 0x21, 0x12, 0xa4, 0x42
	if IsDisco(stun) {
		t.Fatal("STUN classified as discovery")
	}
}

func TestTooManyCandidatesRejectedOnSeal(t *testing.T) {
	a, b := newDev(t), newDev(t)
	m := Message{Kind: KindPing, TxID: NewTxID()}
	for i := 0; i <= MaxCandidates; i++ {
		m.Candidates = append(m.Candidates, netip.MustParseAddrPort("10.0.0.1:1000"))
	}
	if _, err := Seal(&a.priv, &a.pub, &b.pub, m); err == nil {
		t.Fatal("expected an error")
	}
}

func TestEachSealUsesAFreshNonce(t *testing.T) {
	a, b := newDev(t), newDev(t)
	m := Message{Kind: KindPing, TxID: TxID{1}}
	p1, _ := Seal(&a.priv, &a.pub, &b.pub, m)
	p2, _ := Seal(&a.priv, &a.pub, &b.pub, m)
	if bytes.Equal(p1, p2) {
		t.Fatal("two seals of the same message are identical (nonce reuse)")
	}
}

func TestCallMeMaybeRoundTrip(t *testing.T) {
	a, b := newDev(t), newDev(t)
	in := Message{
		Kind: KindCallMeMaybe, TxID: NewTxID(), RelayRTT: 87 * time.Millisecond,
		Candidates: []netip.AddrPort{netip.MustParseAddrPort("203.0.113.9:40000"), netip.MustParseAddrPort("192.168.1.5:41641")},
	}
	pkt, err := Seal(&a.priv, &a.pub, &b.pub, in)
	if err != nil {
		t.Fatal(err)
	}
	_, out, err := Open(&b.priv, pkt)
	if err != nil {
		t.Fatal(err)
	}
	if out.Kind != KindCallMeMaybe || out.RelayRTT != 87*time.Millisecond || len(out.Candidates) != 2 || out.Candidates[0] != in.Candidates[0] {
		t.Fatalf("decoded %+v, want %+v", out, in)
	}
}

func TestCallMeMaybeClampsRTT(t *testing.T) {
	a, b := newDev(t), newDev(t)
	for _, rtt := range []time.Duration{-5 * time.Second, 10 * time.Minute} {
		pkt, err := Seal(&a.priv, &a.pub, &b.pub, Message{Kind: KindCallMeMaybe, TxID: NewTxID(), RelayRTT: rtt})
		if err != nil {
			t.Fatal(err)
		}
		_, out, err := Open(&b.priv, pkt)
		if err != nil || out.RelayRTT < 0 || out.RelayRTT > 65535*time.Millisecond {
			t.Fatalf("rtt %v decoded as %v (%v)", rtt, out.RelayRTT, err)
		}
	}
}
