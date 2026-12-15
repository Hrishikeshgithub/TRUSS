// Package control is the agent's client for the TRUSS control server.
package control

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Health is the control server's /healthz response.
type Health struct {
	Status  string `json:"status"`
	Version string `json:"version"`
	Time    string `json:"time"`
}

// RegisterRequest is sent to POST /api/v1/devices.
type RegisterRequest struct {
	Name          string `json:"name"`
	NodePublicKey string `json:"node_public_key"`
	OS            string `json:"os"`
	AgentVersion  string `json:"agent_version"`
}

// Device is a device as returned by the control server.
type Device struct {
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

// Endpoint is an address a device can be reached at.
type Endpoint struct {
	Addr string `json:"addr"`
	Kind string `json:"kind"` // "local" or "stun"
}

// Peer is another device in the network, with the addresses it can be reached at.
type Peer struct {
	Device
	Endpoints []Endpoint `json:"endpoints"`
}

// EndpointsRequest is what a device reports about how it can be reached.
type EndpointsRequest struct {
	Endpoints  []Endpoint `json:"endpoints"`
	NATMapping string     `json:"nat_mapping"`
}

// APIError is an error response from the control server.
type APIError struct {
	StatusCode int
	Message    string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("control server returned %d: %s", e.StatusCode, e.Message)
}

// Client talks to a control server over HTTP(S).
type Client struct {
	BaseURL string
	HTTP    *http.Client
}

// New returns a Client with a sensible timeout.
func New(baseURL string) *Client {
	return &Client{
		BaseURL: strings.TrimRight(baseURL, "/"),
		HTTP:    &http.Client{Timeout: 10 * time.Second},
	}
}

// do sends a request and decodes a JSON response into out (if non-nil).
// It returns the HTTP status code and an *APIError for non-2xx responses.
func (c *Client) do(ctx context.Context, method, path, bearer string, body, out any) (int, error) {
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, err
		}
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, rdr)
	if err != nil {
		return 0, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return 0, fmt.Errorf("reach control server: %w", err)
	}
	defer resp.Body.Close()

	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return resp.StatusCode, err
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		var e struct {
			Error string `json:"error"`
		}
		msg := strings.TrimSpace(string(data))
		if json.Unmarshal(data, &e) == nil && e.Error != "" {
			msg = e.Error
		}
		if msg == "" {
			msg = resp.Status
		}
		return resp.StatusCode, &APIError{StatusCode: resp.StatusCode, Message: msg}
	}
	if out != nil {
		if err := json.Unmarshal(data, out); err != nil {
			return resp.StatusCode, fmt.Errorf("decode response: %w", err)
		}
	}
	return resp.StatusCode, nil
}

// Health calls GET /healthz.
func (c *Client) Health(ctx context.Context) (Health, error) {
	var h Health
	_, err := c.do(ctx, http.MethodGet, "/healthz", "", nil, &h)
	return h, err
}

// Register registers this device. created is false if the server already knew
// the public key.
func (c *Client) Register(ctx context.Context, enrollKey string, req RegisterRequest) (dev Device, created bool, err error) {
	status, err := c.do(ctx, http.MethodPost, "/api/v1/devices", enrollKey, req, &dev)
	return dev, status == http.StatusCreated, err
}

// ListDevices returns all devices in the network.
func (c *Client) ListDevices(ctx context.Context, enrollKey string) ([]Device, error) {
	var out struct {
		Devices []Device `json:"devices"`
	}
	if _, err := c.do(ctx, http.MethodGet, "/api/v1/devices", enrollKey, nil, &out); err != nil {
		return nil, err
	}
	return out.Devices, nil
}

// RelayInfo tells the agent where the relay is and carries its token.
type RelayInfo struct {
	Addr  string `json:"addr"`
	Token string `json:"token"` // hex
}

// Netmap is this device's view of the network.
type Netmap struct {
	Self        Device     `json:"self"`
	Peers       []Peer     `json:"peers"`
	NetworkCIDR string     `json:"network_cidr"`
	Relay       *RelayInfo `json:"relay,omitempty"`
	STUN        []string   `json:"stun,omitempty"`
}

// Netmap fetches the peers and relay information for the device with public key nodeKey.
func (c *Client) Netmap(ctx context.Context, enrollKey, nodeKey string) (Netmap, error) {
	var nm Netmap
	_, err := c.do(ctx, http.MethodGet, "/api/v1/netmap?node_key="+url.QueryEscape(nodeKey), enrollKey, nil, &nm)
	return nm, err
}

// ReportEndpoints tells the control server which addresses this device can be
// reached at, so its peers can try them for a direct connection.
func (c *Client) ReportEndpoints(ctx context.Context, enrollKey, nodeKey string, req EndpointsRequest) error {
	_, err := c.do(ctx, http.MethodPut, "/api/v1/endpoints?node_key="+url.QueryEscape(nodeKey), enrollKey, req, nil)
	return err
}
