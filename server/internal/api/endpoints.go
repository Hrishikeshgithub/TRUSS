package api

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/netip"

	"github.com/Hrishikeshgithub/TRUSS/server/internal/store"
)

const maxEndpoints = 16

var (
	endpointKinds = map[string]bool{"local": true, "stun": true}
	natMappings   = map[string]bool{"unknown": true, "independent": true, "dependent": true}
)

// EndpointInfo is an address a device can be reached at.
type EndpointInfo struct {
	Addr string `json:"addr"`
	Kind string `json:"kind"` // "local" or "stun"
}

// EndpointsRequest is the body of PUT /api/v1/endpoints.
type EndpointsRequest struct {
	Endpoints  []EndpointInfo `json:"endpoints"`
	NATMapping string         `json:"nat_mapping"`
}

func validateEndpoint(e EndpointInfo) error {
	if !endpointKinds[e.Kind] {
		return errors.New("endpoint kind must be local or stun")
	}
	ap, err := netip.ParseAddrPort(e.Addr)
	if err != nil {
		return errors.New("endpoint addr must look like ip:port")
	}
	a := ap.Addr()
	if ap.Port() == 0 || a.IsUnspecified() || a.IsMulticast() || a == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return errors.New("endpoint addr must be a unicast address with a non-zero port")
	}
	return nil
}

// endpoints handles PUT /api/v1/endpoints?node_key=<base64 public key>: a
// device reports the addresses it can be reached at and its NAT behaviour.
func (h *deviceHandlers) endpoints(w http.ResponseWriter, r *http.Request) {
	nodeKey := r.URL.Query().Get("node_key")
	if err := validatePublicKey(nodeKey); err != nil {
		writeError(w, http.StatusBadRequest, "node_key query parameter: "+err.Error())
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 1<<16)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	var req EndpointsRequest
	if err := dec.Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if len(req.Endpoints) > maxEndpoints {
		writeError(w, http.StatusBadRequest, "too many endpoints")
		return
	}
	if req.NATMapping == "" {
		req.NATMapping = "unknown"
	}
	if !natMappings[req.NATMapping] {
		writeError(w, http.StatusBadRequest, "nat_mapping must be unknown, independent or dependent")
		return
	}
	eps := make([]store.Endpoint, 0, len(req.Endpoints))
	for _, e := range req.Endpoints {
		if err := validateEndpoint(e); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		eps = append(eps, store.Endpoint{Addr: e.Addr, Kind: e.Kind})
	}

	dev, err := h.store.DeviceByPublicKey(r.Context(), nodeKey)
	if errors.Is(err, store.ErrDeviceNotFound) {
		writeError(w, http.StatusNotFound, "no device is registered with this public key")
		return
	}
	if err != nil {
		slog.Error("endpoints: lookup failed", "error", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	if err := h.store.ReplaceEndpoints(r.Context(), dev.ID, eps, req.NATMapping); err != nil {
		slog.Error("endpoints: store failed", "error", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
