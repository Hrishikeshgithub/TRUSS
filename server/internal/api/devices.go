package api

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/Hrishikeshgithub/TRUSS/server/internal/ipam"
	"github.com/Hrishikeshgithub/TRUSS/server/internal/store"
)

// DeviceStore is what the device handlers need from the data layer.
type DeviceStore interface {
	RegisterDevice(ctx context.Context, p store.RegisterParams) (store.Device, bool, error)
	ListDevices(ctx context.Context, network string) ([]store.Device, error)
	DeviceByPublicKey(ctx context.Context, key string) (store.Device, error)
	ReplaceEndpoints(ctx context.Context, deviceID int64, eps []store.Endpoint, natMapping string) error
	Endpoints(ctx context.Context, network string) (map[int64][]store.Endpoint, error)
}

// RegisterRequest is the body of POST /api/v1/devices.
type RegisterRequest struct {
	Name          string `json:"name"`
	NodePublicKey string `json:"node_public_key"` // base64 (standard) 32-byte WireGuard public key
	OS            string `json:"os"`
	AgentVersion  string `json:"agent_version"`
}

// DeviceResponse describes a device in API responses.
type DeviceResponse struct {
	ID            int64  `json:"id"`
	Name          string `json:"name"`
	NodePublicKey string `json:"node_public_key"`
	VirtualIP     string `json:"virtual_ip"`
	OS            string `json:"os"`
	AgentVersion  string `json:"agent_version"`
	Status        string `json:"status"`
	NATMapping    string `json:"nat_mapping"`
	CreatedAt     string `json:"created_at"`
}

type listResponse struct {
	Devices []DeviceResponse `json:"devices"`
}

type errorResponse struct {
	Error string `json:"error"`
}

var (
	nameRe     = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	allowedOSs = map[string]bool{"linux": true, "windows": true, "darwin": true, "android": true, "ios": true}
)

type deviceHandlers struct {
	store   DeviceStore
	network string
	relay   *RelayConfig // nil when no relay is configured
	stun    []string     // STUN servers advertised to devices
}

func decodeBase64(s string) ([]byte, error) { return base64.StdEncoding.DecodeString(s) }

func toResponse(d store.Device) DeviceResponse {
	return DeviceResponse{
		ID:            d.ID,
		Name:          d.Name,
		NodePublicKey: d.NodePublicKey,
		VirtualIP:     d.VirtualIP.String(),
		OS:            d.OS,
		AgentVersion:  d.AgentVersion,
		Status:        d.Status,
		NATMapping:    d.NATMapping,
		CreatedAt:     d.CreatedAt.UTC().Format(time.RFC3339),
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, errorResponse{Error: msg})
}

// requireKey rejects requests that do not carry "Authorization: Bearer <key>".
// Comparison is constant-time, on hashes, so the key length does not leak.
func requireKey(key string, next http.Handler) http.Handler {
	want := sha256.Sum256([]byte(key))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		token, ok := strings.CutPrefix(auth, "Bearer ")
		got := sha256.Sum256([]byte(token))
		if !ok || subtle.ConstantTimeCompare(got[:], want[:]) != 1 {
			w.Header().Set("WWW-Authenticate", "Bearer")
			writeError(w, http.StatusUnauthorized, "missing or invalid enrollment key")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func validatePublicKey(s string) error {
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return errors.New("node_public_key must be standard base64")
	}
	if len(raw) != 32 {
		return errors.New("node_public_key must decode to exactly 32 bytes")
	}
	return nil
}

func (h *deviceHandlers) register(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	var req RegisterRequest
	if err := dec.Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}

	name := strings.ToLower(strings.TrimSpace(req.Name))
	if !nameRe.MatchString(name) {
		writeError(w, http.StatusBadRequest, "name must be 1-63 characters: lowercase letters, digits and hyphens, not starting or ending with a hyphen")
		return
	}
	if err := validatePublicKey(req.NodePublicKey); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if !allowedOSs[req.OS] {
		writeError(w, http.StatusBadRequest, "os must be one of: linux, windows, darwin, android, ios")
		return
	}
	if len(req.AgentVersion) > 64 {
		writeError(w, http.StatusBadRequest, "agent_version is too long")
		return
	}

	dev, created, err := h.store.RegisterDevice(r.Context(), store.RegisterParams{
		Network:       h.network,
		Name:          name,
		NodePublicKey: req.NodePublicKey,
		OS:            req.OS,
		AgentVersion:  req.AgentVersion,
	})
	switch {
	case errors.Is(err, store.ErrNameTaken):
		writeError(w, http.StatusConflict, "a device with this name already exists in the network")
		return
	case errors.Is(err, ipam.ErrFull):
		writeError(w, http.StatusServiceUnavailable, "the network has no free addresses left")
		return
	case err != nil:
		slog.Error("register device failed", "error", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}

	status := http.StatusOK
	if created {
		status = http.StatusCreated
	}
	writeJSON(w, status, toResponse(dev))
}

func (h *deviceHandlers) list(w http.ResponseWriter, r *http.Request) {
	devs, err := h.store.ListDevices(r.Context(), h.network)
	if err != nil {
		slog.Error("list devices failed", "error", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	out := listResponse{Devices: make([]DeviceResponse, 0, len(devs))}
	for _, d := range devs {
		out.Devices = append(out.Devices, toResponse(d))
	}
	writeJSON(w, http.StatusOK, out)
}
