package api

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/Hrishikeshgithub/TRUSS/server/internal/ipam"
	"github.com/Hrishikeshgithub/TRUSS/server/internal/store"
)

const testKey = "test-enroll-key"

// fakeStore is an in-memory DeviceStore for handler tests.
type fakeStore struct {
	devices []store.Device
	err     error // returned by RegisterDevice when set
	last    store.RegisterParams
	eps     map[int64][]store.Endpoint
	nat     map[int64]string
}

func (f *fakeStore) ReplaceEndpoints(_ context.Context, id int64, eps []store.Endpoint, nat string) error {
	if f.eps == nil {
		f.eps, f.nat = map[int64][]store.Endpoint{}, map[int64]string{}
	}
	f.eps[id], f.nat[id] = eps, nat
	for i := range f.devices {
		if f.devices[i].ID == id {
			f.devices[i].NATMapping = nat
		}
	}
	return nil
}

func (f *fakeStore) Endpoints(context.Context, string) (map[int64][]store.Endpoint, error) {
	return f.eps, nil
}

func (f *fakeStore) RegisterDevice(_ context.Context, p store.RegisterParams) (store.Device, bool, error) {
	f.last = p
	if f.err != nil {
		return store.Device{}, false, f.err
	}
	for _, d := range f.devices {
		if d.NodePublicKey == p.NodePublicKey {
			return d, false, nil
		}
	}
	d := store.Device{
		ID: int64(len(f.devices) + 1), Name: p.Name, NodePublicKey: p.NodePublicKey,
		VirtualIP: netip.MustParseAddr("100.64.0.1"), OS: p.OS, AgentVersion: p.AgentVersion,
		Status: "registered", CreatedAt: time.Unix(0, 0),
	}
	f.devices = append(f.devices, d)
	return d, true, nil
}

func (f *fakeStore) ListDevices(context.Context, string) ([]store.Device, error) {
	return f.devices, nil
}

func (f *fakeStore) DeviceByPublicKey(_ context.Context, key string) (store.Device, error) {
	for _, d := range f.devices {
		if d.NodePublicKey == key {
			return d, nil
		}
	}
	return store.Device{}, store.ErrDeviceNotFound
}

func validKey() string { return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32)) }

func do(t *testing.T, h http.Handler, method, path, auth, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func goodBody() string {
	return `{"name":"Laptop","node_public_key":"` + validKey() + `","os":"linux","agent_version":"0.1.0"}`
}

func newHandler(f *fakeStore) http.Handler {
	return NewRouter(Deps{Devices: f, EnrollKey: testKey})
}

func TestAuthRequired(t *testing.T) {
	h := newHandler(&fakeStore{})
	for _, auth := range []string{"", "Bearer wrong", "Basic " + testKey, testKey} {
		rec := do(t, h, "POST", "/api/v1/devices", auth, goodBody())
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("auth %q: status = %d, want 401", auth, rec.Code)
		}
		if rec.Header().Get("WWW-Authenticate") == "" {
			t.Errorf("auth %q: missing WWW-Authenticate header", auth)
		}
	}
	if rec := do(t, h, "GET", "/api/v1/devices", "", ""); rec.Code != http.StatusUnauthorized {
		t.Errorf("list without auth: status = %d, want 401", rec.Code)
	}
}

func TestRegisterCreatedThenExisting(t *testing.T) {
	f := &fakeStore{}
	h := newHandler(f)

	rec := do(t, h, "POST", "/api/v1/devices", "Bearer "+testKey, goodBody())
	if rec.Code != http.StatusCreated {
		t.Fatalf("first: status = %d, body %s", rec.Code, rec.Body)
	}
	var got DeviceResponse
	if err := json.NewDecoder(rec.Body).Decode(&got); err != nil {
		t.Fatal(err)
	}
	if got.Name != "laptop" || got.VirtualIP != "100.64.0.1" || got.Status != "registered" {
		t.Fatalf("unexpected response: %+v", got)
	}
	if f.last.Name != "laptop" || f.last.Network != "default" {
		t.Fatalf("store got %+v; name must be normalised to lowercase and network defaulted", f.last)
	}

	rec = do(t, h, "POST", "/api/v1/devices", "Bearer "+testKey, goodBody())
	if rec.Code != http.StatusOK {
		t.Fatalf("repeat: status = %d, want 200", rec.Code)
	}
}

func TestRegisterValidation(t *testing.T) {
	h := newHandler(&fakeStore{})
	key := validKey()
	cases := map[string]string{
		"not json":         `nope`,
		"unknown field":    `{"name":"a","node_public_key":"` + key + `","os":"linux","extra":1}`,
		"empty name":       `{"name":"","node_public_key":"` + key + `","os":"linux"}`,
		"bad name chars":   `{"name":"my laptop!","node_public_key":"` + key + `","os":"linux"}`,
		"leading hyphen":   `{"name":"-a","node_public_key":"` + key + `","os":"linux"}`,
		"name too long":    `{"name":"` + strings.Repeat("a", 64) + `","node_public_key":"` + key + `","os":"linux"}`,
		"key not base64":   `{"name":"a","node_public_key":"%%%","os":"linux"}`,
		"key wrong length": `{"name":"a","node_public_key":"` + base64.StdEncoding.EncodeToString([]byte("short")) + `","os":"linux"}`,
		"bad os":           `{"name":"a","node_public_key":"` + key + `","os":"plan9"}`,
		"version too long": `{"name":"a","node_public_key":"` + key + `","os":"linux","agent_version":"` + strings.Repeat("v", 65) + `"}`,
	}
	for name, body := range cases {
		rec := do(t, h, "POST", "/api/v1/devices", "Bearer "+testKey, body)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s: status = %d, want 400 (body %s)", name, rec.Code, rec.Body)
		}
	}
}

func TestRegisterErrorMapping(t *testing.T) {
	cases := []struct {
		err  error
		want int
	}{
		{store.ErrNameTaken, http.StatusConflict},
		{ipam.ErrFull, http.StatusServiceUnavailable},
		{context.DeadlineExceeded, http.StatusInternalServerError},
	}
	for _, c := range cases {
		h := newHandler(&fakeStore{err: c.err})
		rec := do(t, h, "POST", "/api/v1/devices", "Bearer "+testKey, goodBody())
		if rec.Code != c.want {
			t.Errorf("err %v: status = %d, want %d", c.err, rec.Code, c.want)
		}
		if c.want == http.StatusInternalServerError && strings.Contains(rec.Body.String(), "deadline") {
			t.Errorf("internal error details leaked to the client: %s", rec.Body)
		}
	}
}

func TestListDevices(t *testing.T) {
	f := &fakeStore{}
	h := newHandler(f)
	do(t, h, "POST", "/api/v1/devices", "Bearer "+testKey, goodBody())

	rec := do(t, h, "GET", "/api/v1/devices", "Bearer "+testKey, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	var got struct {
		Devices []DeviceResponse `json:"devices"`
	}
	if err := json.NewDecoder(rec.Body).Decode(&got); err != nil {
		t.Fatal(err)
	}
	if len(got.Devices) != 1 || got.Devices[0].Name != "laptop" {
		t.Fatalf("unexpected list: %+v", got)
	}
}

func TestOversizedBodyRejected(t *testing.T) {
	h := newHandler(&fakeStore{})
	big := `{"name":"a","os":"linux","node_public_key":"` + strings.Repeat("A", 2<<20) + `"}`
	rec := do(t, h, "POST", "/api/v1/devices", "Bearer "+testKey, big)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rec.Code)
	}
}
