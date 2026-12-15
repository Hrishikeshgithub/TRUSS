// Package api contains the HTTP handlers of the TRUSS control server.
package api

import (
	"encoding/json"
	"net/http"
	"time"

	"github.com/Hrishikeshgithub/TRUSS/internal/version"
)

// HealthResponse is returned by GET /healthz.
type HealthResponse struct {
	Status  string `json:"status"`
	Version string `json:"version"`
	Time    string `json:"time"`
}

// Deps are the dependencies of the router. If Devices is nil or EnrollKey is
// empty, only the health endpoint is served.
type Deps struct {
	Devices   DeviceStore
	EnrollKey string       // shared secret a device must present (development only)
	Network   string       // network name devices join, default "default"
	Relay     *RelayConfig // optional; when set, netmaps include relay address and token
	STUN      []string     // optional "host:port" STUN servers advertised in netmaps
}

// NewRouter returns the control server's HTTP router.
func NewRouter(d Deps) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", handleHealth)

	if d.Devices != nil && d.EnrollKey != "" {
		network := d.Network
		if network == "" {
			network = "default"
		}
		h := &deviceHandlers{store: d.Devices, network: network, relay: d.Relay, stun: d.STUN}
		mux.Handle("POST /api/v1/devices", requireKey(d.EnrollKey, http.HandlerFunc(h.register)))
		mux.Handle("GET /api/v1/devices", requireKey(d.EnrollKey, http.HandlerFunc(h.list)))
		mux.Handle("GET /api/v1/netmap", requireKey(d.EnrollKey, http.HandlerFunc(h.netmap)))
		mux.Handle("PUT /api/v1/endpoints", requireKey(d.EnrollKey, http.HandlerFunc(h.endpoints)))
	}
	return mux
}

func handleHealth(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(HealthResponse{
		Status:  "ok",
		Version: version.Version,
		Time:    time.Now().UTC().Format(time.RFC3339),
	})
}
