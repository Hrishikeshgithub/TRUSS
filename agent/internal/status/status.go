// Package status is the small file trussd writes so `truss status` can show how
// this device currently reaches each peer.
package status

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"
)

// Peer describes the path to one peer.
type Peer struct {
	Name         string  `json:"name"`
	VirtualIP    string  `json:"virtual_ip"`
	Path         string  `json:"path"` // "direct" or "relay"
	DirectAddr   string  `json:"direct_addr,omitempty"`
	RTTMillis    float64 `json:"rtt_ms,omitempty"`
	Since        string  `json:"since,omitempty"`
	FoundAfterMs int64   `json:"found_after_ms,omitempty"`
}

// Status is the whole file.
type Status struct {
	Updated    string `json:"updated"`
	NATMapping string `json:"nat_mapping"`
	Reflexive  string `json:"reflexive,omitempty"`
	Peers      []Peer `json:"peers"`
}

// ErrNotRunning means no status file exists.
var ErrNotRunning = errors.New("status: no status file; is trussd running?")

// Write saves s atomically (readers never see a half-written file).
func Write(path string, s Status) error {
	s.Updated = time.Now().UTC().Format(time.RFC3339)
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".status-*.tmp")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer func() { _ = os.Remove(name) }()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}

// Read loads the status file.
func Read(path string) (Status, error) {
	var s Status
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return s, ErrNotRunning
	}
	if err != nil {
		return s, err
	}
	return s, json.Unmarshal(data, &s)
}
