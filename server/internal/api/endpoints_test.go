package api

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func putEndpoints(t *testing.T, h http.Handler, auth, nodeKey, body string) int {
	t.Helper()
	return do(t, h, "PUT", "/api/v1/endpoints?node_key="+url.QueryEscape(nodeKey), auth, body).Code
}

func TestEndpointsAreSharedWithPeersViaNetmap(t *testing.T) {
	h := newRelayHandler()
	registerOne(t, h, "laptop", 1)
	registerOne(t, h, "phone", 2)

	body := `{"endpoints":[{"addr":"192.168.1.5:41641","kind":"local"},{"addr":"203.0.113.9:50000","kind":"stun"}],"nat_mapping":"independent"}`
	if code := putEndpoints(t, h, "Bearer "+testKey, keyB64(1), body); code != http.StatusNoContent {
		t.Fatalf("PUT = %d, want 204", code)
	}

	// The phone sees the laptop's endpoints and NAT behaviour; the laptop does not see its own.
	_, nm := netmapReq(t, h, "Bearer "+testKey, keyB64(2))
	if len(nm.Peers) != 1 || nm.Peers[0].Name != "laptop" {
		t.Fatalf("peers = %+v", nm.Peers)
	}
	p := nm.Peers[0]
	if len(p.Endpoints) != 2 || p.Endpoints[0].Addr != "192.168.1.5:41641" || p.Endpoints[1].Kind != "stun" {
		t.Fatalf("endpoints = %+v", p.Endpoints)
	}
	if p.NATMapping != "independent" {
		t.Fatalf("nat_mapping = %q, want independent", p.NATMapping)
	}
}

func TestNetmapAdvertisesSTUNServers(t *testing.T) {
	h := NewRouter(Deps{Devices: &fakeStore{}, EnrollKey: testKey, STUN: []string{"relay.test:3478", "relay.test:3479"}})
	registerOne(t, h, "laptop", 1)
	_, nm := netmapReq(t, h, "Bearer "+testKey, keyB64(1))
	if len(nm.STUN) != 2 || nm.STUN[0] != "relay.test:3478" {
		t.Fatalf("stun = %+v", nm.STUN)
	}
}

func TestEndpointsAuthAndLookup(t *testing.T) {
	h := newRelayHandler()
	registerOne(t, h, "laptop", 1)
	ok := `{"endpoints":[],"nat_mapping":"unknown"}`

	if code := putEndpoints(t, h, "", keyB64(1), ok); code != http.StatusUnauthorized {
		t.Errorf("no auth: %d, want 401", code)
	}
	if code := putEndpoints(t, h, "Bearer "+testKey, keyB64(9), ok); code != http.StatusNotFound {
		t.Errorf("unknown device: %d, want 404", code)
	}
	if code := putEndpoints(t, h, "Bearer "+testKey, "%%%", ok); code != http.StatusBadRequest {
		t.Errorf("bad node_key: %d, want 400", code)
	}
}

func TestEndpointsValidation(t *testing.T) {
	h := newRelayHandler()
	registerOne(t, h, "laptop", 1)
	many := make([]string, 17)
	for i := range many {
		many[i] = `{"addr":"10.0.0.1:` + string(rune('1'+i%9)) + `000","kind":"local"}`
	}
	cases := map[string]string{
		"not json":         `nope`,
		"unknown field":    `{"endpoints":[],"extra":1}`,
		"bad kind":         `{"endpoints":[{"addr":"10.0.0.1:1000","kind":"magic"}]}`,
		"no port":          `{"endpoints":[{"addr":"10.0.0.1","kind":"local"}]}`,
		"port zero":        `{"endpoints":[{"addr":"10.0.0.1:0","kind":"local"}]}`,
		"unspecified addr": `{"endpoints":[{"addr":"0.0.0.0:1000","kind":"local"}]}`,
		"multicast addr":   `{"endpoints":[{"addr":"224.0.0.1:1000","kind":"local"}]}`,
		"broadcast addr":   `{"endpoints":[{"addr":"255.255.255.255:1000","kind":"local"}]}`,
		"hostname":         `{"endpoints":[{"addr":"example.com:1000","kind":"stun"}]}`,
		"bad nat mapping":  `{"endpoints":[],"nat_mapping":"magic"}`,
		"too many":         `{"endpoints":[` + strings.Join(many, ",") + `]}`,
	}
	for name, body := range cases {
		if code := putEndpoints(t, h, "Bearer "+testKey, keyB64(1), body); code != http.StatusBadRequest {
			t.Errorf("%s: %d, want 400", name, code)
		}
	}
	// IPv6 and private addresses are fine
	good := `{"endpoints":[{"addr":"[2001:db8::1]:1000","kind":"stun"},{"addr":"192.168.0.2:1000","kind":"local"}],"nat_mapping":"dependent"}`
	if code := putEndpoints(t, h, "Bearer "+testKey, keyB64(1), good); code != http.StatusNoContent {
		t.Errorf("valid endpoints: %d, want 204", code)
	}
}

func TestReplacingEndpointsDropsOldOnes(t *testing.T) {
	h := newRelayHandler()
	registerOne(t, h, "laptop", 1)
	registerOne(t, h, "phone", 2)
	putEndpoints(t, h, "Bearer "+testKey, keyB64(1), `{"endpoints":[{"addr":"10.0.0.1:1000","kind":"local"}]}`)
	putEndpoints(t, h, "Bearer "+testKey, keyB64(1), `{"endpoints":[{"addr":"10.0.0.2:2000","kind":"local"}]}`)

	_, nm := netmapReq(t, h, "Bearer "+testKey, keyB64(2))
	if len(nm.Peers[0].Endpoints) != 1 || nm.Peers[0].Endpoints[0].Addr != "10.0.0.2:2000" {
		t.Fatalf("endpoints = %+v", nm.Peers[0].Endpoints)
	}
}
