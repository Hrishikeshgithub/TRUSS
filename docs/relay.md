# TRUSS relay and tunnel (milestone P2)

## What the relay is for

Two devices often cannot reach each other directly (different NATs, firewalls, mobile networks). The relay is a small server both devices can reach. Each device keeps one connection to it, and the relay forwards **already-encrypted WireGuard packets** between them. It never sees plaintext and holds no WireGuard keys.

Direct peer-to-peer connections (STUN, hole punching) are the next milestone. Until then every packet goes through the relay, which always works.

```
 device A                                              device B
 ┌────────────┐        ┌──────────────────┐        ┌────────────┐
 │ WireGuard  │ ─TCP─► │      relay       │ ─TCP─► │ WireGuard  │
 │ (RelayBind)│ ◄───── │ forwards by key  │ ◄───── │ (RelayBind)│
 └────────────┘        └──────────────────┘        └────────────┘
```

## How a device joins (trussd)

1. `truss register` creates a key pair, sends the **public** key to the control server and saves the private key locally.
2. `trussd` asks the control server for its **netmap**: its own address, its peers, the network range and the relay address with a relay token.
3. It connects to the relay, creates a TUN interface (`truss0`) with its private IP, and starts a WireGuard device whose "network socket" is the relay (`RelayBind`).
4. Every few seconds it refreshes the netmap. New peers are added, removed peers are dropped, unchanged peers are left alone so running sessions are not interrupted.

Routing is cryptokey routing: each peer is allowed exactly its own virtual IP (`/32`). Traffic to any other address is dropped.

## Relay protocol

Source: `internal/relayproto`. Every message is a frame:

```
type (1 byte) | body length (2 bytes, big endian) | body
```

| Type | Direction | Body |
|---|---|---|
| Hello (1) | client to relay | public key (32) + token (32) |
| HelloOK (2) | relay to client | empty |
| HelloDeny (3) | relay to client | empty, then the relay closes the connection |
| Send (4) | client to relay | destination public key (32) + payload |
| Recv (5) | relay to client | source public key (32) + payload |
| Ping (6) / Pong (7) | either | empty |

Limits: payload at most 4096 bytes; frames above that are rejected and the connection is closed.

Differences from the sketch in the TRD (section 5.2): the relay authenticates with a token instead of a TLS/WebSocket upgrade, and the frame layout is `type | length | body`. TLS is supported at the transport level (`tls://` addresses).

## Authentication: relay tokens

The control server and the relay share a secret (`TRUSS_RELAY_SECRET`). The token for a device is:

```
token = HMAC-SHA256(secret, "truss-relay-v1" || device public key)
```

The control server includes the token in that device's netmap; the relay recomputes it and compares in constant time. So only devices registered with the control server can use the relay, and a token only works for its own key. A relay that has been denied a token closes the connection.

Known limits of this design (to be improved):
- A token is not tied to proof of possession of the private key. Someone who steals a device's token could connect as that device and receive (still encrypted) packets addressed to it. They cannot decrypt them.
- The enrollment key that protects the netmap endpoint is a development stand-in until real login exists.
- Use `tls://` for the relay address on any untrusted network. Over plain `tcp://`, the packets are still WireGuard-encrypted, but metadata (who talks to whom, sizes, timing) is visible.

## Relay behaviour

- One connection per public key; a new connection replaces the old one.
- A sender whose destination is not connected has its packet dropped (WireGuard retransmits).
- Each client has a bounded send queue; if a receiver is too slow, packets for it are dropped rather than slowing everyone else.
- Per-client rate limit (default 20 000 packets per second); idle connections are closed after 60 s (clients ping every 20 s).
- Logs contain connection events and short key fingerprints (8 hex characters), never payloads.

## Configuration

| Variable | Used by | Meaning |
|---|---|---|
| `TRUSS_RELAY_SECRET` | relay, control server | shared secret, at least 16 characters |
| `TRUSS_RELAY_LISTEN` | relay | listen address, default `127.0.0.1:8443` |
| `TRUSS_RELAY_TLS_CERT`, `TRUSS_RELAY_TLS_KEY` | relay | PEM files; enable TLS |
| `TRUSS_RELAY_ADDR` | control server | address devices should use, e.g. `tcp://203.0.113.5:8443` or `tls://relay.example.com:443` |

## Testing

- `internal/relay`, `internal/relayproto`, `agent/internal/relayclient`: unit tests for the server, protocol and client, including TLS and reconnect.
- `agent/internal/tunnel`: full tunnels in one process using wireguard-go's userspace network stack, no root needed. They check that traffic flows, that the relay only ever sees ciphertext, that a stranger cannot reach a peer, and that removing a peer cuts access.
- `agent/internal/daemon`: two agents against a fake control server, including a peer being removed while running.
- `scripts/wsl-demo.sh`: the real thing on Linux. Two network namespaces with no route between them, real TUN interfaces, PostgreSQL, control server and relay. It pings in both directions and fetches a web page across the tunnel.
