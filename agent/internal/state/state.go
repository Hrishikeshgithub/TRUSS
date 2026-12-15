// Package state stores the device's local identity on disk.
package state

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// ErrNotRegistered means this device has no saved identity yet.
var ErrNotRegistered = errors.New("state: this device is not registered; run `truss register`")

// Device is the saved identity. It contains the PRIVATE key: keep the file 0600.
type Device struct {
	Server     string `json:"server"`
	DeviceID   int64  `json:"device_id"`
	Name       string `json:"name"`
	VirtualIP  string `json:"virtual_ip"`
	PrivateKey string `json:"private_key"`
	PublicKey  string `json:"public_key"`
}

// Dir returns the state directory: $TRUSS_STATE_DIR if set, otherwise
// <user config dir>/truss. Setting TRUSS_STATE_DIR lets several test
// "devices" live on one machine.
func Dir() (string, error) {
	if d := os.Getenv("TRUSS_STATE_DIR"); d != "" {
		return d, nil
	}
	cfg, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(cfg, "truss"), nil
}

func path() (string, error) {
	d, err := Dir()
	if err != nil {
		return "", err
	}
	return filepath.Join(d, "device.json"), nil
}

// Load reads the saved identity.
func Load() (*Device, error) {
	p, err := path()
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(p)
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNotRegistered
	}
	if err != nil {
		return nil, err
	}
	var d Device
	if err := json.Unmarshal(data, &d); err != nil {
		return nil, fmt.Errorf("read %s: %w", p, err)
	}
	return &d, nil
}

// Save writes the identity atomically with owner-only permissions.
func Save(d Device) error {
	p, err := path()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(d, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(p), ".device-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }() // no-op after a successful rename
	if err := tmp.Chmod(0o600); err != nil && !isWindows() {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, p)
}
