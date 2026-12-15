// Package store is the control server's PostgreSQL data layer.
package store

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Hrishikeshgithub/TRUSS/server/internal/ipam"
)

var (
	// ErrNetworkNotFound means the named network does not exist.
	ErrNetworkNotFound = errors.New("store: network not found")
	// ErrDeviceNotFound means no device has the given public key.
	ErrDeviceNotFound = errors.New("store: device not found")
	// ErrNameTaken means another device in the network already uses that name.
	ErrNameTaken = errors.New("store: device name already taken in this network")
)

// Device is a registered device. Only its public key is stored.
type Device struct {
	ID            int64
	NetworkID     int64
	Name          string
	NodePublicKey string
	VirtualIP     netip.Addr
	OS            string
	AgentVersion  string
	Status        string
	NATMapping    string // "unknown", "independent" or "dependent" (see docs/nat-traversal.md)
	CreatedAt     time.Time
}

// Endpoint is an address a device reports as reachable.
type Endpoint struct {
	Addr string // "ip:port"
	Kind string // "local" or "stun"
}

// EndpointTTL is how long a reported endpoint stays valid without being refreshed.
const EndpointTTL = 2 * time.Minute

// RegisterParams describes a device that wants to join a network.
type RegisterParams struct {
	Network       string // network name, e.g. "default"
	Name          string
	NodePublicKey string // base64 WireGuard public key
	OS            string
	AgentVersion  string
}

// Store wraps a pgx connection pool.
type Store struct {
	pool *pgxpool.Pool
}

// New connects to Postgres and checks the connection.
func New(ctx context.Context, dsn string) (*Store, error) {
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		return nil, fmt.Errorf("create pool: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("ping database: %w", err)
	}
	return &Store{pool: pool}, nil
}

// NewFromPool wraps an existing pool (used by tests).
func NewFromPool(pool *pgxpool.Pool) *Store { return &Store{pool: pool} }

// Close releases all database connections.
func (s *Store) Close() { s.pool.Close() }

const deviceCols = `d.id, d.network_id, d.name, d.node_pubkey, host(d.virtual_ip), d.os, d.agent_version, d.status, d.nat_mapping, d.created_at`

func scanDevice(row pgx.Row) (Device, error) {
	var d Device
	var ip string
	if err := row.Scan(&d.ID, &d.NetworkID, &d.Name, &d.NodePublicKey, &ip, &d.OS, &d.AgentVersion, &d.Status, &d.NATMapping, &d.CreatedAt); err != nil {
		return Device{}, err
	}
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return Device{}, fmt.Errorf("parse stored ip %q: %w", ip, err)
	}
	d.VirtualIP = addr
	return d, nil
}

// RegisterDevice registers a device and assigns it a private IP.
//
// It is idempotent: registering the same public key again returns the existing
// device (created == false). Address allocation is serialised per network by
// locking the network row, so two devices can never receive the same IP.
func (s *Store) RegisterDevice(ctx context.Context, p RegisterParams) (dev Device, created bool, err error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return Device{}, false, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var networkID int64
	var cidr string
	err = tx.QueryRow(ctx, `SELECT id, text(cidr) FROM networks WHERE name = $1 FOR UPDATE`, p.Network).Scan(&networkID, &cidr)
	if errors.Is(err, pgx.ErrNoRows) {
		return Device{}, false, ErrNetworkNotFound
	}
	if err != nil {
		return Device{}, false, err
	}
	prefix, err := netip.ParsePrefix(cidr)
	if err != nil {
		return Device{}, false, fmt.Errorf("parse network cidr %q: %w", cidr, err)
	}

	// Already registered with this key?
	existing, err := scanDevice(tx.QueryRow(ctx, `SELECT `+deviceCols+` FROM devices d WHERE d.node_pubkey = $1`, p.NodePublicKey))
	if err == nil {
		return existing, false, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return Device{}, false, err
	}

	rows, err := tx.Query(ctx, `SELECT host(virtual_ip) FROM devices WHERE network_id = $1`, networkID)
	if err != nil {
		return Device{}, false, err
	}
	var used []netip.Addr
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			rows.Close()
			return Device{}, false, err
		}
		a, err := netip.ParseAddr(s)
		if err != nil {
			rows.Close()
			return Device{}, false, err
		}
		used = append(used, a)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return Device{}, false, err
	}

	ip, err := ipam.Allocate(prefix, used)
	if err != nil {
		return Device{}, false, err
	}

	dev, err = scanDevice(tx.QueryRow(ctx, `
		INSERT INTO devices AS d (network_id, name, node_pubkey, virtual_ip, os, agent_version)
		VALUES ($1, $2, $3, $4::inet, $5, $6)
		RETURNING `+deviceCols,
		networkID, p.Name, p.NodePublicKey, ip.String(), p.OS, p.AgentVersion))
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" && pgErr.ConstraintName == "devices_network_id_name_key" {
			return Device{}, false, ErrNameTaken
		}
		return Device{}, false, err
	}
	if err := tx.Commit(ctx); err != nil {
		return Device{}, false, err
	}
	return dev, true, nil
}

// ListDevices returns the devices of a network, oldest first.
func (s *Store) ListDevices(ctx context.Context, network string) ([]Device, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT `+deviceCols+`
		FROM devices d JOIN networks n ON n.id = d.network_id
		WHERE n.name = $1
		ORDER BY d.id`, network)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []Device
	for rows.Next() {
		d, err := scanDevice(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// DeviceByPublicKey returns the device registered with the given public key.
func (s *Store) DeviceByPublicKey(ctx context.Context, key string) (Device, error) {
	d, err := scanDevice(s.pool.QueryRow(ctx, `SELECT `+deviceCols+` FROM devices d WHERE d.node_pubkey = $1`, key))
	if errors.Is(err, pgx.ErrNoRows) {
		return Device{}, ErrDeviceNotFound
	}
	return d, err
}

// ReplaceEndpoints replaces the set of endpoints reported by a device and records
// its NAT mapping behaviour. It also marks the device as seen.
func (s *Store) ReplaceEndpoints(ctx context.Context, deviceID int64, eps []Endpoint, natMapping string) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	tag, err := tx.Exec(ctx, `UPDATE devices SET nat_mapping = $2, last_seen = now() WHERE id = $1`, deviceID, natMapping)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrDeviceNotFound
	}
	if _, err := tx.Exec(ctx, `DELETE FROM device_endpoints WHERE device_id = $1`, deviceID); err != nil {
		return err
	}
	for _, e := range eps {
		if _, err := tx.Exec(ctx, `INSERT INTO device_endpoints (device_id, addr, kind) VALUES ($1, $2, $3)
			ON CONFLICT (device_id, addr) DO NOTHING`, deviceID, e.Addr, e.Kind); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

// Endpoints returns the fresh (not older than EndpointTTL) endpoints of every
// device in a network, keyed by device id.
func (s *Store) Endpoints(ctx context.Context, network string) (map[int64][]Endpoint, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT e.device_id, e.addr, e.kind
		FROM device_endpoints e
		JOIN devices d ON d.id = e.device_id
		JOIN networks n ON n.id = d.network_id
		WHERE n.name = $1 AND e.reported_at > now() - make_interval(secs => $2)
		ORDER BY e.device_id, e.addr`, network, EndpointTTL.Seconds())
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make(map[int64][]Endpoint)
	for rows.Next() {
		var id int64
		var e Endpoint
		if err := rows.Scan(&id, &e.Addr, &e.Kind); err != nil {
			return nil, err
		}
		out[id] = append(out[id], e)
	}
	return out, rows.Err()
}
