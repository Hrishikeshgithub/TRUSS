package stun

import (
	"context"
	"encoding/binary"
	"errors"
	"math/rand"
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestRequestRoundTrip(t *testing.T) {
	tx := NewTxID()
	got, err := ParseRequest(BuildRequest(tx))
	if err != nil || got != tx {
		t.Fatalf("got %v, %v", got, err)
	}
}

func TestResponseRoundTripIPv4AndIPv6(t *testing.T) {
	tx := NewTxID()
	for _, s := range []string{"203.0.113.7:54321", "[2001:db8::1234]:443", "10.0.0.1:1"} {
		want := netip.MustParseAddrPort(s)
		gotTx, got, err := ParseResponse(BuildResponse(tx, want))
		if err != nil || gotTx != tx || got != want {
			t.Errorf("%s: got %v %v %v", s, gotTx, got, err)
		}
	}
}

// RFC 5769 section 2.2: the XOR-MAPPED-ADDRESS attribute 00 01 a1 47 e1 12 a6 43
// must decode to 192.0.2.1:32853 for transaction B7E7A701BC34D686FA87DFAE.
func TestRFC5769Vector(t *testing.T) {
	tx := TxID{0xb7, 0xe7, 0xa7, 0x01, 0xbc, 0x34, 0xd6, 0x86, 0xfa, 0x87, 0xdf, 0xae}
	msg := []byte{
		0x01, 0x01, 0x00, 0x1c, 0x21, 0x12, 0xa4, 0x42,
		0xb7, 0xe7, 0xa7, 0x01, 0xbc, 0x34, 0xd6, 0x86, 0xfa, 0x87, 0xdf, 0xae,
		// SOFTWARE "test vector" (11 bytes, padded to 12): must be skipped
		0x80, 0x22, 0x00, 0x0b, 't', 'e', 's', 't', ' ', 'v', 'e', 'c', 't', 'o', 'r', ' ',
		// XOR-MAPPED-ADDRESS
		0x00, 0x20, 0x00, 0x08, 0x00, 0x01, 0xa1, 0x47, 0xe1, 0x12, 0xa6, 0x43,
	}
	gotTx, got, err := ParseResponse(msg)
	if err != nil {
		t.Fatal(err)
	}
	if gotTx != tx || got != netip.MustParseAddrPort("192.0.2.1:32853") {
		t.Fatalf("got %v %v", gotTx, got)
	}
}

func TestIPv4MappedIPv6IsUnmapped(t *testing.T) {
	tx := NewTxID()
	in := netip.AddrPortFrom(netip.MustParseAddr("::ffff:198.51.100.9"), 4000)
	_, got, err := ParseResponse(BuildResponse(tx, in))
	if err != nil || got != netip.MustParseAddrPort("198.51.100.9:4000") {
		t.Fatalf("got %v, %v", got, err)
	}
}

func TestIsSTUNDoesNotMatchWireGuard(t *testing.T) {
	wgInit := make([]byte, 148) // handshake initiation: type 1, three zero bytes, random index
	wgInit[0] = 1
	rand.New(rand.NewSource(1)).Read(wgInit[4:])
	if IsSTUN(wgInit) {
		t.Fatal("a WireGuard handshake was classified as STUN")
	}
	data := make([]byte, 100)
	data[0] = 4
	if IsSTUN(data) {
		t.Fatal("a WireGuard data packet was classified as STUN")
	}
	if IsSTUN(nil) || IsSTUN(make([]byte, 19)) {
		t.Fatal("short packets must not match")
	}
}

func TestMalformedInputsDoNotPanic(t *testing.T) {
	good := BuildResponse(NewTxID(), netip.MustParseAddrPort("1.2.3.4:5"))
	for cut := 0; cut < len(good); cut++ {
		_, _, _ = ParseResponse(good[:cut]) // truncated at every length
	}
	// attribute claims more bytes than exist
	bad := append([]byte(nil), good...)
	binary.BigEndian.PutUint16(bad[22:24], 200)
	if _, _, err := ParseResponse(bad); err == nil {
		t.Fatal("oversized attribute accepted")
	}
	r := rand.New(rand.NewSource(7))
	for i := 0; i < 5000; i++ {
		b := make([]byte, r.Intn(80))
		r.Read(b)
		if len(b) >= 8 {
			binary.BigEndian.PutUint32(b[4:8], magicCookie)
		}
		_, _, _ = ParseResponse(b)
		_, _ = ParseRequest(b)
	}
}

func TestResponseWithoutMappedAddress(t *testing.T) {
	b := make([]byte, headerLen)
	binary.BigEndian.PutUint16(b[0:2], typeBindingSuccess)
	binary.BigEndian.PutUint32(b[4:8], magicCookie)
	if _, _, err := ParseResponse(b); !errors.Is(err, ErrNoAddress) {
		t.Fatalf("err = %v, want ErrNoAddress", err)
	}
}

func startServer(t *testing.T) netip.AddrPort {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = Serve(pc) }()
	t.Cleanup(func() { pc.Close() })
	return pc.LocalAddr().(*net.UDPAddr).AddrPort()
}

func TestServerAndQuery(t *testing.T) {
	server := startServer(t)
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	got, err := Query(context.Background(), conn, server, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if want := conn.LocalAddr().(*net.UDPAddr).AddrPort(); got != want {
		t.Fatalf("server reported %v, want %v (no NAT on loopback)", got, want)
	}
}

func TestServerIgnoresGarbageAndKeepsWorking(t *testing.T) {
	server := startServer(t)
	conn, _ := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	defer conn.Close()

	for _, junk := range [][]byte{nil, {1, 2, 3}, make([]byte, 20), []byte("hello world, this is not stun at all")} {
		_, _ = conn.WriteToUDPAddrPort(junk, server)
	}
	conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	if n, _, err := conn.ReadFromUDPAddrPort(make([]byte, 100)); err == nil {
		t.Fatalf("server answered garbage with %d bytes", n)
	}
	if _, err := Query(context.Background(), conn, server, 2*time.Second); err != nil {
		t.Fatalf("server stopped working after garbage: %v", err)
	}
}

func TestQueryTimesOut(t *testing.T) {
	conn, _ := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	defer conn.Close()
	silent, _ := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}) // listens, never answers
	defer silent.Close()

	start := time.Now()
	_, err := Query(context.Background(), conn, silent.LocalAddr().(*net.UDPAddr).AddrPort(), 700*time.Millisecond)
	if err == nil {
		t.Fatal("expected a timeout")
	}
	if time.Since(start) > 3*time.Second {
		t.Fatalf("Query took %v", time.Since(start))
	}
}

func TestQueryIgnoresAnswerToAnotherTransaction(t *testing.T) {
	conn, _ := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	defer conn.Close()
	fake, _ := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	defer fake.Close()
	go func() {
		buf := make([]byte, 100)
		n, from, err := fake.ReadFromUDPAddrPort(buf)
		if err != nil || n < 20 {
			return
		}
		// answer with a response for a different transaction ID
		_, _ = fake.WriteToUDPAddrPort(BuildResponse(NewTxID(), netip.MustParseAddrPort("9.9.9.9:9")), from)
	}()
	if _, err := Query(context.Background(), conn, fake.LocalAddr().(*net.UDPAddr).AddrPort(), 800*time.Millisecond); err == nil {
		t.Fatal("accepted a response for another transaction")
	}
}
