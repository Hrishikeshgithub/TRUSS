package api

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/Hrishikeshgithub/TRUSS/internal/relayproto"
)

var relaySecret = []byte("test-relay-secret-0123456789")

func keyB64(b byte) string { return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{b}, 32)) }

func registerOne(t *testing.T, h http.Handler, name string, keyByte byte) {
	t.Helper()
	body := `{"name":"` + name + `","node_public_key":"` + keyB64(keyByte) + `","os":"linux"}`
	if rec := do(t, h, "POST", "/api/v1/devices", "Bearer "+testKey, body); rec.Code != http.StatusCreated {
		t.Fatalf("register %s: %d %s", name, rec.Code, rec.Body)
	}
}

func netmapReq(t *testing.T, h http.Handler, auth, nodeKey string) (int, NetmapResponse) {
	t.Helper()
	rec := do(t, h, "GET", "/api/v1/netmap?node_key="+url.QueryEscape(nodeKey), auth, "")
	var out NetmapResponse
	_ = json.NewDecoder(rec.Body).Decode(&out)
	return rec.Code, out
}

// multiStore: the fake store returns 100.64.0.1 for everyone, so give devices distinct IDs via the fake.
func newRelayHandler() http.Handler {
	return NewRouter(Deps{
		Devices:   &fakeStore{},
		EnrollKey: testKey,
		Relay:     &RelayConfig{Addr: "tcp://relay.test:8443", Secret: relaySecret},
	})
}

func TestNetmapListsPeersAndIssuesToken(t *testing.T) {
	h := newRelayHandler()
	registerOne(t, h, "laptop", 1)
	registerOne(t, h, "phone", 2)
	registerOne(t, h, "server", 3)

	code, nm := netmapReq(t, h, "Bearer "+testKey, keyB64(2))
	if code != http.StatusOK {
		t.Fatalf("status = %d", code)
	}
	if nm.Self.Name != "phone" {
		t.Fatalf("self = %+v", nm.Self)
	}
	if len(nm.Peers) != 2 {
		t.Fatalf("peers = %+v; want the other two devices", nm.Peers)
	}
	for _, p := range nm.Peers {
		if p.Name == "phone" {
			t.Fatal("a device must not appear in its own peer list")
		}
	}
	if nm.NetworkCIDR != "100.64.0.0/10" {
		t.Fatalf("network_cidr = %q", nm.NetworkCIDR)
	}
	if nm.Relay == nil || nm.Relay.Addr != "tcp://relay.test:8443" {
		t.Fatalf("relay = %+v", nm.Relay)
	}

	// The token must verify for this device's key and for no other.
	tok, err := hex.DecodeString(nm.Relay.Token)
	if err != nil {
		t.Fatal(err)
	}
	var mine, other relayproto.Key
	for i := range mine {
		mine[i], other[i] = 2, 1
	}
	if !relayproto.VerifyToken(relaySecret, mine, tok) {
		t.Fatal("token does not verify for the requesting device")
	}
	if relayproto.VerifyToken(relaySecret, other, tok) {
		t.Fatal("token verifies for a different device")
	}
}

func TestNetmapWithoutRelayOmitsIt(t *testing.T) {
	h := NewRouter(Deps{Devices: &fakeStore{}, EnrollKey: testKey})
	registerOne(t, h, "laptop", 1)
	code, nm := netmapReq(t, h, "Bearer "+testKey, keyB64(1))
	if code != http.StatusOK || nm.Relay != nil {
		t.Fatalf("status %d relay %+v; relay must be omitted when not configured", code, nm.Relay)
	}
}

func TestNetmapErrors(t *testing.T) {
	h := newRelayHandler()
	registerOne(t, h, "laptop", 1)

	if code, _ := netmapReq(t, h, "", keyB64(1)); code != http.StatusUnauthorized {
		t.Errorf("no auth: %d, want 401", code)
	}
	if code, _ := netmapReq(t, h, "Bearer "+testKey, keyB64(9)); code != http.StatusNotFound {
		t.Errorf("unknown key: %d, want 404", code)
	}
	for _, bad := range []string{"", "%%%", base64.StdEncoding.EncodeToString([]byte("short"))} {
		if code, _ := netmapReq(t, h, "Bearer "+testKey, bad); code != http.StatusBadRequest {
			t.Errorf("node_key %q: %d, want 400", bad, code)
		}
	}
}

func TestNetmapNeverReturnsSecret(t *testing.T) {
	h := newRelayHandler()
	registerOne(t, h, "laptop", 1)
	rec := do(t, h, "GET", "/api/v1/netmap?node_key="+url.QueryEscape(keyB64(1)), "Bearer "+testKey, "")
	if strings.Contains(rec.Body.String(), string(relaySecret)) {
		t.Fatal("the relay secret leaked into the netmap response")
	}
}
