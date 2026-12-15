package api

import (
	"encoding/hex"
	"errors"
	"log/slog"
	"net/http"

	"github.com/Hrishikeshgithub/TRUSS/internal/relayproto"
	"github.com/Hrishikeshgithub/TRUSS/server/internal/ipam"
	"github.com/Hrishikeshgithub/TRUSS/server/internal/store"
)

// RelayConfig tells devices where the relay is and lets the control server
// issue relay tokens. Secret is shared with the relay server.
type RelayConfig struct {
	Addr   string // advertised relay address, e.g. "tcp://203.0.113.5:8443" or "tls://relay.example.com:443"
	Secret []byte
}

// RelayInfo is the relay part of a netmap.
type RelayInfo struct {
	Addr  string `json:"addr"`
	Token string `json:"token"` // hex; valid only for the requesting device's key
}

// PeerResponse is a peer as seen in a netmap: the device plus where it can be reached.
type PeerResponse struct {
	DeviceResponse
	Endpoints []EndpointInfo `json:"endpoints"`
}

// NetmapResponse is a device's view of the network: itself, its peers and the relay.
type NetmapResponse struct {
	Self        DeviceResponse `json:"self"`
	Peers       []PeerResponse `json:"peers"`
	NetworkCIDR string         `json:"network_cidr"`
	Relay       *RelayInfo     `json:"relay,omitempty"`
	STUN        []string       `json:"stun,omitempty"` // STUN servers for discovering the public address
}

// netmap handles GET /api/v1/netmap?node_key=<base64 public key>.
func (h *deviceHandlers) netmap(w http.ResponseWriter, r *http.Request) {
	nodeKey := r.URL.Query().Get("node_key")
	if err := validatePublicKey(nodeKey); err != nil {
		writeError(w, http.StatusBadRequest, "node_key query parameter: "+err.Error())
		return
	}

	self, err := h.store.DeviceByPublicKey(r.Context(), nodeKey)
	if errors.Is(err, store.ErrDeviceNotFound) {
		writeError(w, http.StatusNotFound, "no device is registered with this public key")
		return
	}
	if err != nil {
		slog.Error("netmap: lookup failed", "error", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}

	all, err := h.store.ListDevices(r.Context(), h.network)
	if err != nil {
		slog.Error("netmap: list failed", "error", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}

	eps, err := h.store.Endpoints(r.Context(), h.network)
	if err != nil {
		slog.Error("netmap: endpoints failed", "error", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}

	out := NetmapResponse{Self: toResponse(self), Peers: make([]PeerResponse, 0, len(all)), NetworkCIDR: ipam.DefaultCIDR, STUN: h.stun}
	for _, d := range all {
		if d.ID == self.ID {
			continue
		}
		p := PeerResponse{DeviceResponse: toResponse(d), Endpoints: []EndpointInfo{}}
		for _, e := range eps[d.ID] {
			p.Endpoints = append(p.Endpoints, EndpointInfo{Addr: e.Addr, Kind: e.Kind})
		}
		out.Peers = append(out.Peers, p)
	}

	if h.relay != nil {
		raw, _ := decodeKey(nodeKey)
		tok := relayproto.Token(h.relay.Secret, raw)
		out.Relay = &RelayInfo{Addr: h.relay.Addr, Token: hex.EncodeToString(tok[:])}
	}
	writeJSON(w, http.StatusOK, out)
}

func decodeKey(b64 string) (relayproto.Key, error) {
	var k relayproto.Key
	raw, err := decodeBase64(b64)
	if err != nil || len(raw) != relayproto.KeyLen {
		return k, errors.New("invalid key")
	}
	copy(k[:], raw)
	return k, nil
}
