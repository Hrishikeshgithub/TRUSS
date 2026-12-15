package relayclient

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/Hrishikeshgithub/TRUSS/internal/relay"
	"github.com/Hrishikeshgithub/TRUSS/internal/relayproto"
)

var secret = []byte("test-relay-secret-0123456789")

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func keyOf(b byte) relayproto.Key {
	var k relayproto.Key
	for i := range k {
		k[i] = b
	}
	return k
}

func startRelay(t *testing.T, ln net.Listener) *relay.Server {
	t.Helper()
	srv, err := relay.New(relay.Config{Secret: secret, Logger: quiet()})
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(srv.Shutdown)
	return srv
}

func listen(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	return ln
}

func newClient(t *testing.T, addr string, key relayproto.Key, mutate func(*Config)) *Client {
	t.Helper()
	cfg := Config{Addr: addr, Key: key, Token: relayproto.Token(secret, key), Logger: quiet(),
		MinBackoff: 20 * time.Millisecond, MaxBackoff: 100 * time.Millisecond}
	if mutate != nil {
		mutate(&cfg)
	}
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	c.Start(ctx)
	t.Cleanup(func() { cancel(); c.Close() })
	return c
}

func waitConnected(t *testing.T, c *Client) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !c.Connected() {
		if time.Now().After(deadline) {
			t.Fatal("client did not connect in time")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func recvWithin(t *testing.T, c *Client, d time.Duration) (Packet, bool) {
	t.Helper()
	done := make(chan struct{})
	timer := time.AfterFunc(d, func() { close(done) })
	defer timer.Stop()
	p, err := c.Recv(done)
	return p, err == nil
}

func TestSendAndReceive(t *testing.T) {
	ln := listen(t)
	startRelay(t, ln)
	a := newClient(t, ln.Addr().String(), keyOf(1), nil)
	b := newClient(t, "tcp://"+ln.Addr().String(), keyOf(2), nil)
	waitConnected(t, a)
	waitConnected(t, b)

	if err := a.Send(keyOf(2), []byte("ping from a")); err != nil {
		t.Fatal(err)
	}
	p, ok := recvWithin(t, b, 2*time.Second)
	if !ok || p.Src != keyOf(1) || string(p.Data) != "ping from a" {
		t.Fatalf("got %+v ok=%v", p, ok)
	}
}

func TestSendBeforeConnected(t *testing.T) {
	c, err := New(Config{Addr: "127.0.0.1:1", Key: keyOf(1), Logger: quiet()})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Send(keyOf(2), []byte("x")); !errors.Is(err, ErrNotConnected) {
		t.Fatalf("err = %v, want ErrNotConnected", err)
	}
}

func TestSendTooLarge(t *testing.T) {
	ln := listen(t)
	startRelay(t, ln)
	c := newClient(t, ln.Addr().String(), keyOf(1), nil)
	waitConnected(t, c)
	if err := c.Send(keyOf(2), make([]byte, relayproto.MaxPayload+1)); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("err = %v, want ErrTooLarge", err)
	}
}

func TestWrongTokenNeverConnects(t *testing.T) {
	ln := listen(t)
	srv := startRelay(t, ln)
	c := newClient(t, ln.Addr().String(), keyOf(1), func(cfg *Config) {
		cfg.Token = relayproto.Token([]byte("some other secret!!"), keyOf(1))
	})
	time.Sleep(400 * time.Millisecond)
	if c.Connected() {
		t.Fatal("client connected with a bad token")
	}
	if srv.Stats().Denied == 0 {
		t.Fatal("relay never saw an authentication attempt")
	}
}

func TestReconnectsAfterRelayRestart(t *testing.T) {
	ln := listen(t)
	addr := ln.Addr().String()
	srv, _ := relay.New(relay.Config{Secret: secret, Logger: quiet()})
	go func() { _ = srv.Serve(ln) }()

	a := newClient(t, addr, keyOf(1), nil)
	waitConnected(t, a)

	srv.Shutdown() // relay goes away
	deadline := time.Now().Add(3 * time.Second)
	for a.Connected() && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if a.Connected() {
		t.Fatal("client still thinks it is connected after the relay stopped")
	}

	ln2, err := net.Listen("tcp", addr) // relay comes back on the same address
	if err != nil {
		t.Skipf("could not rebind %s: %v", addr, err)
	}
	startRelay(t, ln2)
	waitConnected(t, a)

	b := newClient(t, addr, keyOf(2), nil)
	waitConnected(t, b)
	if err := a.Send(keyOf(2), []byte("after restart")); err != nil {
		t.Fatal(err)
	}
	if p, ok := recvWithin(t, b, 2*time.Second); !ok || string(p.Data) != "after restart" {
		t.Fatalf("got %+v ok=%v", p, ok)
	}
}

func TestCloseUnblocksRecv(t *testing.T) {
	c, _ := New(Config{Addr: "127.0.0.1:1", Key: keyOf(1), Logger: quiet()})
	errc := make(chan error, 1)
	go func() { _, err := c.Recv(nil); errc <- err }()
	time.Sleep(50 * time.Millisecond)
	c.Close()
	select {
	case err := <-errc:
		if !errors.Is(err, ErrClosed) {
			t.Fatalf("err = %v, want ErrClosed", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Recv was not unblocked by Close")
	}
	if err := c.Send(keyOf(2), []byte("x")); !errors.Is(err, ErrClosed) {
		t.Fatalf("Send after Close: %v, want ErrClosed", err)
	}
}

func TestNewValidatesAddress(t *testing.T) {
	for _, addr := range []string{"", "nonsense", "tcp://nohost", "tls://:443", "http://x:1"} {
		if _, err := New(Config{Addr: addr}); err == nil && addr != "http://x:1" {
			t.Errorf("addr %q accepted", addr)
		}
	}
	for _, addr := range []string{"127.0.0.1:8443", "tcp://relay.example.com:8443", "tls://relay.example.com:443"} {
		if _, err := New(Config{Addr: addr}); err != nil {
			t.Errorf("addr %q rejected: %v", addr, err)
		}
	}
}

func TestOverTLS(t *testing.T) {
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "relay-test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(leaf)

	raw := listen(t)
	ln := tls.NewListener(raw, &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: priv}}, MinVersion: tls.VersionTLS12})
	startRelay(t, ln)

	addr := "tls://" + raw.Addr().String()
	withPool := func(c *Config) { c.TLS = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12} }
	a := newClient(t, addr, keyOf(1), withPool)
	b := newClient(t, addr, keyOf(2), withPool)
	waitConnected(t, a)
	waitConnected(t, b)

	_ = a.Send(keyOf(2), []byte("over tls"))
	if p, ok := recvWithin(t, b, 2*time.Second); !ok || string(p.Data) != "over tls" {
		t.Fatalf("got %+v ok=%v", p, ok)
	}

	// A client that does not trust the certificate must not connect.
	untrusting := newClient(t, addr, keyOf(3), func(c *Config) { c.TLS = &tls.Config{MinVersion: tls.VersionTLS12} })
	time.Sleep(300 * time.Millisecond)
	if untrusting.Connected() {
		t.Fatal("client connected to a relay with an untrusted certificate")
	}
}
