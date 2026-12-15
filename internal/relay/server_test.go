package relay

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"log/slog"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/Hrishikeshgithub/TRUSS/internal/relayproto"
)

var testSecret = []byte("test-relay-secret-0123456789")

func quietLogger() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func startServer(t *testing.T, mutate func(*Config)) (*Server, string) {
	t.Helper()
	cfg := Config{Secret: testSecret, Logger: quietLogger()}
	if mutate != nil {
		mutate(&cfg)
	}
	srv, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(srv.Shutdown)
	return srv, ln.Addr().String()
}

func keyOf(b byte) relayproto.Key {
	var k relayproto.Key
	for i := range k {
		k[i] = b
	}
	return k
}

// hello opens a connection and performs the handshake; it returns the reply type.
func hello(t *testing.T, conn net.Conn, key relayproto.Key, token []byte) byte {
	t.Helper()
	if err := relayproto.WriteFrame(conn, relayproto.FrameHello, key[:], token); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	typ, _, err := relayproto.ReadFrame(conn, nil)
	if err != nil {
		t.Fatalf("reading hello reply: %v", err)
	}
	return typ
}

func connect(t *testing.T, addr string, key relayproto.Key) net.Conn {
	t.Helper()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	tok := relayproto.Token(testSecret, key)
	if typ := hello(t, conn, key, tok[:]); typ != relayproto.FrameHelloOK {
		t.Fatalf("hello reply = %d, want HelloOK", typ)
	}
	return conn
}

func readFrame(t *testing.T, conn net.Conn) (byte, []byte) {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	typ, body, err := relayproto.ReadFrame(conn, nil)
	if err != nil {
		t.Fatalf("read frame: %v", err)
	}
	return typ, append([]byte(nil), body...)
}

func TestForwardBetweenClients(t *testing.T) {
	srv, addr := startServer(t, nil)
	a, b := keyOf(1), keyOf(2)
	ca, cb := connect(t, addr, a), connect(t, addr, b)

	if err := relayproto.WriteFrame(ca, relayproto.FrameSend, b[:], []byte("hello from a")); err != nil {
		t.Fatal(err)
	}
	typ, body := readFrame(t, cb)
	if typ != relayproto.FrameRecv {
		t.Fatalf("type = %d, want Recv", typ)
	}
	if !bytes.Equal(body[:relayproto.KeyLen], a[:]) || string(body[relayproto.KeyLen:]) != "hello from a" {
		t.Fatalf("unexpected body %q", body)
	}

	// and back
	if err := relayproto.WriteFrame(cb, relayproto.FrameSend, a[:], []byte("hi a")); err != nil {
		t.Fatal(err)
	}
	typ, body = readFrame(t, ca)
	if typ != relayproto.FrameRecv || string(body[relayproto.KeyLen:]) != "hi a" {
		t.Fatalf("reply: type %d body %q", typ, body)
	}
	if st := srv.Stats(); st.PacketsForwarded != 2 || st.Connections != 2 {
		t.Fatalf("stats = %+v", st)
	}
}

func TestBadTokenDenied(t *testing.T) {
	srv, addr := startServer(t, nil)
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	k := keyOf(1)
	wrong := relayproto.Token([]byte("some other secret!!"), k)
	if typ := hello(t, conn, k, wrong[:]); typ != relayproto.FrameHelloDeny {
		t.Fatalf("reply = %d, want HelloDeny", typ)
	}
	// The relay closes the connection after denying.
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, _, err := relayproto.ReadFrame(conn, nil); err == nil {
		t.Fatal("connection should be closed after HelloDeny")
	}
	if st := srv.Stats(); st.Denied != 1 || st.Connections != 0 {
		t.Fatalf("stats = %+v", st)
	}
}

func TestTokenForAnotherKeyDenied(t *testing.T) {
	_, addr := startServer(t, nil)
	conn, _ := net.Dial("tcp", addr)
	defer conn.Close()

	tokOfA := relayproto.Token(testSecret, keyOf(1))
	if typ := hello(t, conn, keyOf(2), tokOfA[:]); typ != relayproto.FrameHelloDeny {
		t.Fatalf("a token must only work for its own key; reply = %d", typ)
	}
}

func TestFirstFrameMustBeHello(t *testing.T) {
	srv, addr := startServer(t, nil)
	conn, _ := net.Dial("tcp", addr)
	defer conn.Close()

	k := keyOf(1)
	_ = relayproto.WriteFrame(conn, relayproto.FrameSend, k[:], []byte("x"))
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	typ, _, err := relayproto.ReadFrame(conn, nil)
	if err != nil || typ != relayproto.FrameHelloDeny {
		t.Fatalf("got type %d err %v, want HelloDeny", typ, err)
	}
	if srv.Stats().PacketsForwarded != 0 {
		t.Fatal("nothing may be forwarded before authentication")
	}
}

func TestHelloTimeout(t *testing.T) {
	_, addr := startServer(t, func(c *Config) { c.HelloTimeout = 150 * time.Millisecond })
	conn, _ := net.Dial("tcp", addr)
	defer conn.Close()

	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	start := time.Now()
	buf := make([]byte, 16)
	_, err := conn.Read(buf) // server closes (after possibly sending HelloDeny)
	for err == nil {
		_, err = conn.Read(buf)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatal("idle unauthenticated connection was not closed promptly")
	}
}

func TestUnknownDestinationIsDroppedAndConnectionSurvives(t *testing.T) {
	srv, addr := startServer(t, nil)
	ca := connect(t, addr, keyOf(1))

	unknown := keyOf(9)
	_ = relayproto.WriteFrame(ca, relayproto.FrameSend, unknown[:], []byte("nobody home"))
	_ = relayproto.WriteFrame(ca, relayproto.FramePing)
	if typ, _ := readFrame(t, ca); typ != relayproto.FramePong {
		t.Fatalf("type = %d, want Pong (connection must survive)", typ)
	}
	if st := srv.Stats(); st.DroppedUnknown != 1 {
		t.Fatalf("stats = %+v", st)
	}
}

func TestSameKeyReplacesOldConnection(t *testing.T) {
	srv, addr := startServer(t, nil)
	k := keyOf(1)
	old := connect(t, addr, k)
	fresh := connect(t, addr, k)

	// the old connection is closed by the relay
	_ = old.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, _, err := relayproto.ReadFrame(old, nil); err == nil {
		t.Fatal("old connection should have been closed")
	}

	// the new one still works
	other := connect(t, addr, keyOf(2))
	_ = relayproto.WriteFrame(other, relayproto.FrameSend, k[:], []byte("to the new one"))
	typ, body := readFrame(t, fresh)
	if typ != relayproto.FrameRecv || string(body[relayproto.KeyLen:]) != "to the new one" {
		t.Fatalf("type %d body %q", typ, body)
	}
	time.Sleep(50 * time.Millisecond)
	if n := srv.Stats().Connections; n != 2 {
		t.Fatalf("connections = %d, want 2", n)
	}
}

func TestProtocolErrorsDisconnect(t *testing.T) {
	_, addr := startServer(t, nil)

	cases := map[string]func(c net.Conn){
		"unknown frame type": func(c net.Conn) { _ = relayproto.WriteFrame(c, 99) },
		"send without payload": func(c net.Conn) {
			k := keyOf(5)
			_ = relayproto.WriteFrame(c, relayproto.FrameSend, k[:])
		},
		"oversized frame": func(c net.Conn) { _, _ = c.Write([]byte{relayproto.FrameSend, 0xFF, 0xFF}) },
	}
	for name, misbehave := range cases {
		c := connect(t, addr, keyOf(1))
		misbehave(c)
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, _, err := relayproto.ReadFrame(c, nil); err == nil {
			t.Errorf("%s: connection was not closed", name)
		}
	}
}

func TestRateLimitDropsExcessPackets(t *testing.T) {
	srv, addr := startServer(t, func(c *Config) { c.PacketsPerSecond = 100 }) // burst of 10
	ca := connect(t, addr, keyOf(1))
	b := keyOf(2)
	_ = connect(t, addr, b)

	for i := 0; i < 200; i++ {
		_ = relayproto.WriteFrame(ca, relayproto.FrameSend, b[:], []byte("x"))
	}
	_ = relayproto.WriteFrame(ca, relayproto.FramePing)
	if typ, _ := readFrame(t, ca); typ != relayproto.FramePong {
		t.Fatal("expected Pong")
	}
	if st := srv.Stats(); st.DroppedRate == 0 || st.PacketsForwarded >= 200 {
		t.Fatalf("rate limit not applied: %+v", st)
	}
}

func TestBucketRefills(t *testing.T) {
	b := newBucket(1000) // burst 100
	now := time.Unix(1000, 0)
	allowed := 0
	for i := 0; i < 300; i++ {
		if b.allow(now) {
			allowed++
		}
	}
	if allowed != 100 {
		t.Fatalf("burst allowed %d, want 100", allowed)
	}
	if !b.allow(now.Add(10 * time.Millisecond)) {
		t.Fatal("bucket should refill over time")
	}
}

func TestNewRequiresSecret(t *testing.T) {
	if _, err := New(Config{}); err == nil {
		t.Fatal("expected an error without a secret")
	}
}

func TestShutdownDisconnectsClients(t *testing.T) {
	srv, addr := startServer(t, nil)
	c := connect(t, addr, keyOf(1))

	done := make(chan struct{})
	go func() { srv.Shutdown(); close(done) }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("Shutdown did not return")
	}
	_ = c.SetReadDeadline(time.Now().Add(time.Second))
	if _, _, err := relayproto.ReadFrame(c, nil); err == nil {
		t.Fatal("client should be disconnected after Shutdown")
	}
}

// selfSigned returns a TLS certificate for 127.0.0.1 and a pool that trusts it.
func selfSigned(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "truss-relay-test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
	leaf, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return cert, pool
}

func TestForwardOverTLS(t *testing.T) {
	cert, pool := selfSigned(t)
	srv, err := New(Config{Secret: testSecret, Logger: quietLogger()})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln := tls.NewListener(raw, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(srv.Shutdown)

	dial := func(key relayproto.Key) net.Conn {
		c, err := tls.Dial("tcp", raw.Addr().String(), &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		tok := relayproto.Token(testSecret, key)
		if typ := hello(t, c, key, tok[:]); typ != relayproto.FrameHelloOK {
			t.Fatalf("hello over TLS: %d", typ)
		}
		return c
	}
	a, b := keyOf(1), keyOf(2)
	ca, cb := dial(a), dial(b)
	_ = relayproto.WriteFrame(ca, relayproto.FrameSend, b[:], []byte("secure hello"))
	typ, body := readFrame(t, cb)
	if typ != relayproto.FrameRecv || string(body[relayproto.KeyLen:]) != "secure hello" {
		t.Fatalf("type %d body %q", typ, body)
	}
}
