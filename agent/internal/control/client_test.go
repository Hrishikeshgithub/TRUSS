package control

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestHealthOK(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/healthz" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(`{"status":"ok","version":"test","time":"2026-01-01T00:00:00Z"}`))
	}))
	defer srv.Close()

	h, err := New(srv.URL + "/").Health(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if h.Status != "ok" || h.Version != "test" {
		t.Fatalf("unexpected health: %+v", h)
	}
}

func TestHealthServerError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	defer srv.Close()

	_, err := New(srv.URL).Health(context.Background())
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != 500 {
		t.Fatalf("err = %v, want *APIError with status 500", err)
	}
}

func TestHealthUnreachable(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	url := srv.URL
	srv.Close() // nothing listens any more

	if _, err := New(url).Health(context.Background()); err == nil {
		t.Fatal("expected an error when the server is down")
	}
}

func TestRegisterSendsKeyAndBody(t *testing.T) {
	var gotAuth string
	var gotReq RegisterRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		if r.Method != http.MethodPost || r.URL.Path != "/api/v1/devices" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewDecoder(r.Body).Decode(&gotReq)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"id":3,"name":"laptop","virtual_ip":"100.64.0.1","status":"registered"}`))
	}))
	defer srv.Close()

	dev, created, err := New(srv.URL).Register(context.Background(), "secret", RegisterRequest{Name: "laptop", NodePublicKey: "pk", OS: "linux", AgentVersion: "1"})
	if err != nil {
		t.Fatal(err)
	}
	if !created || dev.ID != 3 || dev.VirtualIP != "100.64.0.1" {
		t.Fatalf("created=%v dev=%+v", created, dev)
	}
	if gotAuth != "Bearer secret" {
		t.Fatalf("Authorization = %q", gotAuth)
	}
	if gotReq.Name != "laptop" || gotReq.NodePublicKey != "pk" {
		t.Fatalf("server received %+v", gotReq)
	}
}

func TestRegisterExistingIsNotCreated(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"id":1,"name":"laptop","virtual_ip":"100.64.0.1"}`)) // 200 OK
	}))
	defer srv.Close()

	_, created, err := New(srv.URL).Register(context.Background(), "k", RegisterRequest{})
	if err != nil || created {
		t.Fatalf("created=%v err=%v; want created=false, no error", created, err)
	}
}

func TestRegisterAPIErrorMessage(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusConflict)
		_, _ = w.Write([]byte(`{"error":"a device with this name already exists in the network"}`))
	}))
	defer srv.Close()

	_, _, err := New(srv.URL).Register(context.Background(), "k", RegisterRequest{})
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != 409 || apiErr.Message == "" {
		t.Fatalf("err = %v", err)
	}
}

func TestListDevices(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer k" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(`{"devices":[{"id":1,"name":"a","virtual_ip":"100.64.0.1"},{"id":2,"name":"b","virtual_ip":"100.64.0.2"}]}`))
	}))
	defer srv.Close()

	got, err := New(srv.URL).ListDevices(context.Background(), "k")
	if err != nil || len(got) != 2 || got[1].Name != "b" {
		t.Fatalf("got %+v, err %v", got, err)
	}
	if _, err := New(srv.URL).ListDevices(context.Background(), "wrong"); err == nil {
		t.Fatal("expected an error with the wrong key")
	}
}

func TestReportEndpoints(t *testing.T) {
	var gotAuth, gotMethod, gotKey string
	var got EndpointsRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth, gotMethod, gotKey = r.Header.Get("Authorization"), r.Method, r.URL.Query().Get("node_key")
		_ = json.NewDecoder(r.Body).Decode(&got)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	err := New(srv.URL).ReportEndpoints(context.Background(), "secret", "a+b/c=", EndpointsRequest{
		Endpoints:  []Endpoint{{Addr: "192.168.1.2:41641", Kind: "local"}},
		NATMapping: "independent",
	})
	if err != nil {
		t.Fatal(err)
	}
	if gotMethod != "PUT" || gotAuth != "Bearer secret" || gotKey != "a+b/c=" {
		t.Fatalf("method %q auth %q node_key %q", gotMethod, gotAuth, gotKey)
	}
	if len(got.Endpoints) != 1 || got.Endpoints[0].Kind != "local" || got.NATMapping != "independent" {
		t.Fatalf("server received %+v", got)
	}
}

func TestNetmapDecodesPeerEndpointsAndSTUN(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"self":{"id":1,"name":"a","virtual_ip":"100.64.0.1"},
			"peers":[{"id":2,"name":"b","virtual_ip":"100.64.0.2","nat_mapping":"dependent",
				"endpoints":[{"addr":"203.0.113.9:5000","kind":"stun"}]}],
			"network_cidr":"100.64.0.0/10","stun":["relay.test:3478","relay.test:3479"]}`))
	}))
	defer srv.Close()

	nm, err := New(srv.URL).Netmap(context.Background(), "k", "node")
	if err != nil {
		t.Fatal(err)
	}
	if len(nm.Peers) != 1 || nm.Peers[0].Name != "b" || nm.Peers[0].NATMapping != "dependent" ||
		len(nm.Peers[0].Endpoints) != 1 || nm.Peers[0].Endpoints[0].Addr != "203.0.113.9:5000" {
		t.Fatalf("peers = %+v", nm.Peers)
	}
	if len(nm.STUN) != 2 || nm.STUN[1] != "relay.test:3479" {
		t.Fatalf("stun = %+v", nm.STUN)
	}
}
