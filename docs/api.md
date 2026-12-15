# TRUSS control server API (v1, development)

Base URL: `http://127.0.0.1:8080` by default (`TRUSS_LISTEN_ADDR`).

All bodies are JSON. Errors have the form `{"error": "message"}`.

## Authentication

Device endpoints require the shared enrollment key:

```
Authorization: Bearer <TRUSS_ENROLL_KEY>
```

This is a development stand-in. It is replaced by OAuth login and per-device tokens in a later milestone. Missing or wrong keys return `401` with `WWW-Authenticate: Bearer`.

## GET /healthz

No authentication. Returns server status.

```json
{"status": "ok", "version": "0.1.0-dev", "time": "2026-12-15T15:35:55Z"}
```

## POST /api/v1/devices

Registers a device and assigns it a private IP from `100.64.0.0/10`. Idempotent per public key.

Request:

```json
{
  "name": "laptop",
  "node_public_key": "<base64, 32-byte WireGuard public key>",
  "os": "windows",
  "agent_version": "0.1.0-dev"
}
```

| Field | Rules |
|---|---|
| `name` | 1-63 characters: lowercase letters, digits, hyphens; must not start or end with a hyphen. Uppercase input is lowercased. Unique per network. |
| `node_public_key` | standard base64 of exactly 32 bytes |
| `os` | one of `linux`, `windows`, `darwin`, `android`, `ios` |
| `agent_version` | optional, at most 64 characters |

Unknown JSON fields are rejected. Request bodies are limited to 1 MiB.

Responses:

| Status | Meaning |
|---|---|
| `201 Created` | new device registered |
| `200 OK` | this public key was already registered; the existing device is returned unchanged |
| `400` | validation error |
| `401` | missing or invalid enrollment key |
| `409` | another device already uses this name |
| `503` | the network has no free addresses left |
| `500` | internal error (details are logged, not returned) |

Success body:

```json
{
  "id": 1,
  "name": "laptop",
  "node_public_key": "...",
  "virtual_ip": "100.64.0.1",
  "os": "windows",
  "agent_version": "0.1.0-dev",
  "status": "registered",
  "created_at": "2026-12-15T15:35:55Z"
}
```

## GET /api/v1/devices

Lists the devices of the network, oldest first.

```json
{"devices": [ { "id": 1, "name": "laptop", "virtual_ip": "100.64.0.1", "...": "..." } ]}
```

## GET /api/v1/netmap?node_key=<base64 public key>

Returns the calling device's view of the network: itself, its peers, the network range and (if configured) the relay. Used by `trussd`.

```json
{
  "self":  { "id": 1, "name": "laptop", "virtual_ip": "100.64.0.1", "...": "..." },
  "peers": [ { "id": 2, "name": "phone", "virtual_ip": "100.64.0.2", "...": "..." } ],
  "network_cidr": "100.64.0.0/10",
  "relay": { "addr": "tcp://203.0.113.5:8443", "token": "<hex>" }
}
```

| Status | Meaning |
|---|---|
| `200` | success; `relay` is omitted when the server has no relay configured |
| `400` | `node_key` missing or not a base64 32-byte key |
| `401` | missing or invalid enrollment key |
| `404` | no device is registered with this key |

The relay token is valid only for the requesting device's key. See [relay.md](relay.md).

## Address allocation

- The network `default` uses `100.64.0.0/10`.
- The lowest free host address is assigned: the first device gets `100.64.0.1`. The network address and the last address of the range are never assigned.
- Allocation is serialised by locking the network row, so concurrent registrations cannot receive the same address. A rejected registration (for example a name clash) does not use up an address.

## Database

Migrations live in `server/internal/store/migrations/` and are applied automatically at server start. The server stores public keys only.
