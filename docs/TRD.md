# TRUSS — Technical Requirements Document (TRD)

*TRUSS = **T**rusted **R**outing for **U**nified **S**ecure **S**ubnets*

| | |
|---|---|
| **Project** | TRUSS |
| **Status** | Draft v0.1 |
| **Companion doc** | [PRD.md](PRD.md) (what and why). This document covers how. |

---

## 1. Scope

This document defines the architecture, protocols, data model, APIs, security design, platform strategy, deployment, and test plan for TRUSS. Requirement IDs (FR-*) refer to the PRD.

## 2. Architecture overview

### 2.1 Planes

| Plane | Purpose | Carries user traffic? |
|---|---|---|
| **Control plane** | Login, device registry, key and endpoint exchange, IP assignment, policy distribution | No |
| **Data plane** | WireGuard tunnels between devices | Yes (encrypted) |
| **Relay plane** | Forwards already-encrypted packets when no direct path exists | Yes (opaque ciphertext only) |

### 2.2 Diagram

```
                       ┌──────────────────────────┐
                       │   Web Dashboard (React)  │
                       └─────────────┬────────────┘
                                     │ HTTPS / REST + SSE
┌────────────────────────────────────▼───────────────────────────────────┐
│ CONTROL SERVER (Go)                                                    │
│  auth │ device registry │ IPAM │ policy engine │ audit │ netmap builder│
│                          PostgreSQL                                    │
└────────────────┬────────────────────────────────────┬──────────────────┘
                 │ gRPC over TLS (long-lived stream)  │
        ┌────────▼─────────┐                 ┌────────▼─────────┐
        │ Agent A          │◄───WireGuard───►│ Agent B          │
        │ TUN + filter     │   UDP (direct)  │ TUN + filter     │
        └────────┬─────────┘                 └────────┬─────────┘
                 │  TLS/WebSocket (fallback)          │
                 └────────────►┌──────────┐◄──────────┘
                               │ RELAY +  │   (STUN on UDP 3478)
                               │ STUN     │
                               └──────────┘
```

### 2.3 Components

| Component | Language | Runs on | Responsibility |
|---|---|---|---|
| `controlserver` | Go | VPS | Auth, registry, IPAM, policy, netmap, audit, REST and gRPC APIs |
| `relayserver` | Go | VPS (can be same host) | STUN responder and TLS relay for opaque packets |
| `trussd` | Go | Every device | Daemon: tunnel, NAT traversal, firewall, control-plane client |
| `truss` | Go | Every device | CLI that talks to `trussd` over a local socket |
| `dashboard` | TypeScript (React) | Browser | Management UI |
| `mobile` | Go core via `gomobile` plus native shell | Android (iOS later) | Wraps the agent core with the OS VPN API |

## 3. Technology choices

| Layer | Choice | Reason |
|---|---|---|
| Core language | Go | Strong networking and concurrency, single static binary, cross-compiles to all targets, same language as Tailscale and `wireguard-go` |
| Tunnel | `wireguard-go` library | Proven, audited protocol. Avoids writing crypto |
| Virtual interface | Linux: `/dev/net/tun`. Windows: Wintun. macOS: `utun`. Android: `VpnService` | Standard per-OS mechanisms |
| Control API (agents) | gRPC with Protocol Buffers over TLS | Typed contract, bidirectional streaming for netmap pushes |
| Control API (dashboard) | REST (JSON) plus Server-Sent Events | Simple for browsers |
| Database | PostgreSQL (SQLite allowed for local development) | Relational model fits users, devices, policies |
| Migrations | `golang-migrate` or `goose` | Versioned schema |
| Auth | OAuth2/OIDC (Google, GitHub), JWT for sessions | Standard and well understood |
| Frontend | React, TypeScript, Vite | Fast to build, strong ecosystem |
| Deploy | Docker, Docker Compose, Nginx or Caddy, Let's Encrypt | Reproducible and simple |
| Testing | Go `testing`, Docker network namespaces, `tc netem`, iperf3, Wireshark | Controlled network conditions |
| CI | GitHub Actions | Build and test on every push |

> Exact library versions are pinned in `go.mod` and `package.json` when the repository is created. Verify current versions and APIs then.

## 4. Network design

### 4.1 Addressing
- IPv4 virtual range: `100.64.0.0/10` (carrier-grade NAT space, chosen to avoid clashing with typical home and office LANs).
- Each device gets one `/32` address, allocated sequentially by IPAM and stable for the device's lifetime.
- IPv6 (optional, later): a ULA prefix such as `fd7a:…::/48`, one `/128` per device.

### 4.2 Tunnel parameters
- Protocol: WireGuard (Noise IK handshake, Curve25519, ChaCha20-Poly1305, BLAKE2s).
- MTU: 1280 minimum for safety, 1420 typical. Tune in experiments.
- Persistent keepalive: 25 seconds to keep NAT mappings open.
- AllowedIPs per peer: that peer's `/32` only (and any routed subnets, later).

### 4.3 Ports
| Service | Port | Protocol |
|---|---|---|
| Control API and dashboard | 443 | HTTPS / gRPC over TLS |
| Relay | 443 (separate hostname) | TLS with WebSocket |
| STUN | 3478 | UDP |
| WireGuard (agent) | random UDP port chosen per device | UDP |

## 5. Component design

### 5.1 Control server

**Internal packages**
- `auth`: OAuth2 flows, session JWTs, device-login flow.
- `devices`: registration, status, key storage (public keys only).
- `ipam`: allocates and releases virtual IPs.
- `acl`: policy parsing, validation, compilation to per-device filters.
- `netmap`: builds each device's view of the network.
- `audit`: append-only event log.
- `api`: REST handlers, gRPC handlers, middleware.
- `store`: database access.

**Netmap.** For each device the server computes a *netmap*: its own address, the list of peers it is allowed to talk to (public key, virtual IP, known endpoints, preferred relay), and its compiled packet filter. Whenever a device, endpoint, or policy changes, the server recomputes affected netmaps and pushes deltas over each agent's open stream.

**State.** The server is stateless between requests except for a small in-memory table of connected agent streams. The database is the source of truth.

### 5.2 Relay server

- **STUN:** UDP responder that returns the sender's observed public IP and port. Run on two ports (or two IPs if available) so agents can classify their NAT.
- **Relay:** Agents open an authenticated TLS/WebSocket connection and identify with their public key. The relay forwards opaque frames to the destination key's connection. It never has access to WireGuard keys, so it cannot read payloads.
- **Frame format (sketch):** `type(1) | dst_pubkey(32) | length(2) | payload`. Types: `SEND`, `RECV`, `PING`, `PONG`, `HELLO`.
- Rate limits and per-key bandwidth caps protect against abuse.
- **Implemented in P2:** see [relay.md](relay.md) for the frame layout and token authentication actually used. They differ slightly from this sketch.

### 5.3 Agent (`trussd`)

**Modules**
| Module | Role |
|---|---|
| `control` | Maintains the gRPC stream, receives netmap updates, reports endpoints and heartbeats |
| `tunnel` | Owns the TUN device and the `wireguard-go` device, applies peer config |
| `bind` | Custom WireGuard `conn.Bind` that sends packets via direct UDP or the relay, per peer |
| `netcheck` | STUN probing, interface enumeration, NAT classification, relay latency |
| `holepunch` | Candidate exchange, probing, path selection and upgrade |
| `firewall` | In-process packet filter applied to packets entering and leaving the TUN |
| `platform/*` | OS-specific TUN setup, routes, DNS, service installation |
| `ipc` | Local socket API used by the `truss` CLI |
| `state` | Persists the node key, device identity, and last netmap on disk |

**Why a custom `Bind`.** WireGuard normally sends UDP straight to a configured endpoint. By supplying our own `Bind`, the agent decides per packet whether to send it directly or wrap it for the relay, and can switch paths without WireGuard noticing. This is the central trick that makes relay fallback and direct upgrade seamless.

**Local state location.** Linux `/var/lib/trussd/`, Windows `%ProgramData%\trussd\`, macOS `/Library/Application Support/trussd/`. Private key files are readable only by the service account (mode `0600`).

### 5.4 Dashboard

- Pages: Login, Devices, Device detail, Policy editor, Audit log, Settings.
- Talks to the REST API with a session cookie (HttpOnly, SameSite) or bearer JWT.
- Receives live updates through SSE (`/api/v1/events`).
- Policy editor validates rules client-side and server-side, and previews "who can reach what" using the server's compiler.

## 6. Protocols and flows

### 6.1 Device registration and login (FR-AUTH-01..03, FR-DEV-01)

Uses a device-authorization style flow so it works on headless machines.

```
Agent                         Control server                 Browser (user)
  │ generate node keypair          │                              │
  │── POST /device/start ─────────►│                              │
  │◄── {device_code, verify_url} ──│                              │
  │ print URL / open browser       │                              │
  │                                │◄── user opens verify_url ────│
  │                                │◄── OAuth login (Google/GH) ──│
  │                                │    approve device            │
  │── poll /device/token ─────────►│                              │
  │◄── {device_token (JWT)} ───────│                              │
  │── gRPC Register(pubkey, os, …) │                              │
  │◄── {device_id, virtual_ip} ────│                              │
  │── gRPC MapStream (open) ──────►│                              │
  │◄── Netmap (full, then deltas)  │                              │
```

- The `device_token` is bound to the device's public key and stored on disk.
- The server stores only the **public** key.

### 6.2 NAT traversal and path selection (FR-NET-02..05)

**Candidates for a device**
1. Local addresses (each network interface IP and the WireGuard port).
2. Server-reflexive address from STUN.
3. Relay (always available).

**Algorithm**
1. Agent runs `netcheck` at start and on every network change: STUN to two servers, compares mapped ports to classify the NAT (consistent mapping vs per-destination mapping), measures relay latency, picks its home relay.
2. Agent reports its candidate endpoints to the control server. The server includes them in peers' netmaps.
3. To reach a peer, the agent first sends traffic **through the relay** so the connection works immediately.
4. In parallel, it sends small authenticated *probe* packets (a disco-style ping) to every candidate endpoint of the peer, both sides at the same time, to open NAT mappings.
5. When a probe reply arrives on a candidate, the agent records the round-trip time and switches the peer's path to that endpoint.
6. The agent keeps sending lightweight probes. If the direct path fails (several missed keepalives), it falls back to the relay. If a better path appears, it upgrades.
7. After a network change, repeat from step 1.

**Expected outcomes by NAT combination** (to be verified in experiments, RQ1):

| Side A | Side B | Expected |
|---|---|---|
| Public IP | Any | Direct |
| Cone NAT | Cone NAT | Direct via hole punching |
| Cone NAT | Symmetric NAT | Often direct only with extra effort, else relay |
| Symmetric | Symmetric | Usually relay |
| Carrier-grade NAT | Any | Varies, often relay |

**Probe security.** Probes carry a sender key ID and an authenticated, encrypted payload (NaCl box using the node keys), so third parties cannot spoof paths or trigger traffic.

### 6.3 Netmap update stream

- gRPC bidirectional stream `MapStream`.
- Server sends `Netmap{ self, peers[], filter, relay_map, version }` first, then deltas `PeerAdded`, `PeerRemoved`, `PeerEndpointsChanged`, `FilterChanged`.
- Agent sends `Heartbeat`, `EndpointUpdate`, and `Metrics` messages.
- On disconnect, the agent reconnects with backoff and requests a full netmap with its last known `version`.
- Existing tunnels keep working while the control stream is down.

### 6.4 Revocation (FR-SEC-05)

1. Admin revokes a device in the dashboard.
2. Server marks it disabled, writes an audit event, recomputes netmaps.
3. Server pushes `PeerRemoved` to every peer's stream.
4. Peers remove the WireGuard peer and drop its state. The revoked device's token is rejected on its next control call.
5. Target: under 5 seconds when streams are connected.

## 7. Data model

```
users            (id, email, name, provider, provider_sub, role, created_at)
networks         (id, name, owner_user_id, created_at)                -- one per owner in v1
devices          (id, network_id, user_id, name, node_pubkey UNIQUE,
                  virtual_ip UNIQUE, os, agent_version, status,
                  key_expiry, last_seen, created_at, disabled_at)
device_endpoints (device_id, endpoint, kind, nat_type, reported_at)
enroll_keys      (id, network_id, key_hash, reusable, ephemeral,
                  expires_at, tags, created_by)
policies         (id, network_id, version, document JSONB,
                  created_by, created_at, active)
audit_events     (id, network_id, actor_user_id, action, target_type,
                  target_id, detail JSONB, ip, created_at)
sessions         (id, user_id, token_hash, expires_at, created_at)
relay_nodes      (id, region, hostname, stun_port, relay_port)
```

Notes: `audit_events` is append-only (no UPDATE/DELETE grants). Secrets (tokens, enrollment keys) are stored hashed. Private keys are never stored on the server.

## 8. API specification

### 8.1 REST (dashboard and login)

| Method | Path | Purpose |
|---|---|---|
| GET | `/auth/login/{provider}` | Start OAuth login |
| GET | `/auth/callback/{provider}` | OAuth callback |
| POST | `/auth/logout` | End session |
| POST | `/api/v1/device/start` | Begin device login (agent) |
| POST | `/api/v1/device/token` | Poll for device token (agent) |
| GET | `/api/v1/devices` | List devices with status and path type |
| GET | `/api/v1/devices/{id}` | Device detail |
| PATCH | `/api/v1/devices/{id}` | Rename, tag, disable |
| DELETE | `/api/v1/devices/{id}` | Revoke and delete |
| GET | `/api/v1/policy` | Current policy |
| PUT | `/api/v1/policy` | Validate and publish new policy |
| POST | `/api/v1/policy/preview` | Compute reachability without saving |
| GET | `/api/v1/audit` | Query audit log |
| POST | `/api/v1/enroll-keys` | Create enrollment key |
| GET | `/api/v1/events` | SSE live updates |

### 8.2 gRPC (agent)

```proto
service Control {
  rpc Register(RegisterRequest) returns (RegisterResponse);
  rpc MapStream(stream AgentMessage) returns (stream ServerMessage);
  rpc RenewKey(RenewKeyRequest) returns (RenewKeyResponse);
}
```
Full message definitions live in `proto/control.proto`.

### 8.3 Local agent IPC (CLI)
Unix socket (Linux/macOS) or named pipe (Windows). Commands: `up`, `down`, `status`, `ping`, `logout`, `netcheck`. Access restricted to local admin or the agent's group.

## 9. Security design

### 9.1 Security goals
- Confidentiality and integrity of device-to-device traffic against the network, the relay, and the control server.
- Only authenticated users and approved devices join the network.
- Only policy-permitted flows succeed.
- Fast revocation.

### 9.2 Trust model
| Entity | Trusted for | Not trusted for |
|---|---|---|
| Device | Its own private key | Other devices (policy still applies) |
| Control server | Key distribution, policy, identity | Reading user traffic (it can't, but it *could* lie about peer keys, see risk below) |
| Relay | Forwarding bytes | Reading or altering payloads |
| Network | Nothing | Everything |

**Known limitation.** A malicious control server could distribute a wrong public key for a peer and run a man-in-the-middle attack. Tailscale's "tailnet lock" addresses this. Here it is documented as a limitation and a possible research or future-work item.

### 9.3 Threat model (STRIDE summary)

| Threat | Example | Mitigation |
|---|---|---|
| Spoofing | Fake device claims another's identity | Device token bound to public key, WireGuard handshake authenticates keys |
| Tampering | Modified packets in transit | AEAD encryption in WireGuard, TLS on control and relay |
| Repudiation | User denies a rule change | Append-only audit log with actor, IP, time |
| Information disclosure | Relay or network reads traffic | End-to-end encryption, relay sees ciphertext only. Secrets hashed. Logs redacted |
| Denial of service | Flooding relay or control server | Rate limits, per-key caps, connection limits, request size limits |
| Elevation of privilege | Device reaches resources it should not | Default-deny policy enforced on server and on every agent |
| Replay | Replayed probes or login codes | Nonces, short-lived codes, WireGuard's replay window |
| Stolen device | Lost laptop keeps access | Revocation, key expiry, disk permissions on key file |

### 9.4 Key management
- **Node key:** Curve25519 keypair generated on the device. Private key stored with `0600` permissions (OS keystore on mobile: Android Keystore, Apple Keychain).
- **Rotation:** key expiry (default 90 days) with renewal through authenticated control call.
- **Session JWTs:** short-lived, signed with a server secret loaded from environment or secret store, never committed to the repo.
- **TLS:** certificates from Let's Encrypt for the control and relay hostnames.

### 9.5 Policy model ("NetShield")

Default deny. Policies are JSON documents versioned in the database.

```json
{
  "groups": { "group:me": ["alice@example.com"] },
  "tags":   { "tag:server": ["group:me"] },
  "rules": [
    { "action": "accept", "src": ["group:me"],    "dst": ["tag:server:22,443"] },
    { "action": "accept", "src": ["tag:server"],   "dst": ["group:me:*"] }
  ]
}
```

**Evaluation**
1. The server validates the document (known groups and tags, valid ports).
2. For each device, the server compiles rules into a list of `(src IP set, dst IP, protocol, port ranges)` filter entries, and sends it in the netmap.
3. The agent drops any inbound packet from the TUN that does not match a filter entry. It also drops outbound packets to destinations not permitted.
4. A peer that is not allowed to talk to a device is not added as a WireGuard peer at all, which gives defense in depth.

### 9.6 Secure development rules
- Do not implement custom cryptography. Use `wireguard-go`, Go's `crypto/*`, and `golang.org/x/crypto`.
- Validate all external input. Use parameterized SQL only.
- Never log tokens, private keys, or full packets.
- Run `govulncheck` and dependency scanning in CI.
- Test the negative cases: expired token, wrong key, blocked flow, replayed code.

## 10. Platform design

| Platform | TUN mechanism | Service model | Notes |
|---|---|---|---|
| Linux | `/dev/net/tun` | systemd service | Needs `CAP_NET_ADMIN`. Routing via netlink |
| Windows | Wintun driver (`wintun.dll`) | Windows Service | Needs admin to install. Ship the DLL with the installer |
| macOS | `utun` | launchd daemon | Needs root. Signing and notarization for distribution |
| Android | `VpnService` | Foreground service | Go core compiled with `gomobile`. User must approve the VPN prompt |
| iOS (stretch) | `NEPacketTunnelProvider` | Network Extension | Needs Mac, Xcode, Apple Developer account, tight memory limit (~50 MB) |

All OS-specific code lives under `agent/internal/platform/<os>/` behind a common interface:

```go
type Platform interface {
    CreateTUN(name string, mtu int) (tun.Device, error)
    SetAddress(ifName string, ip netip.Prefix) error
    SetRoutes(ifName string, routes []netip.Prefix) error
    SetDNS(ifName string, servers []netip.Addr, domains []string) error
    InstallService() error
}
```

## 11. Deployment

### 11.1 Environments
| Env | Purpose |
|---|---|
| Local | Docker Compose with Postgres, control server, relay, dashboard. Agents in containers or network namespaces |
| Staging/Prod | One small VPS with a public IP and a domain name |

### 11.2 Compose layout (sketch)
```
services:
  postgres:      # data volume
  controlserver: # :8443 behind reverse proxy
  relayserver:   # :443 relay, :3478/udp STUN
  dashboard:     # static build served by proxy
  proxy:         # Caddy or Nginx, TLS termination
```

### 11.3 Configuration
Via environment variables and a config file: database URL, OAuth client IDs and secrets, JWT signing key, relay hostnames. Secrets come from `.env` files that are git-ignored.

### 11.4 Resource sizing (test scale)
VPS with 1–2 vCPU and 1–2 GB RAM is enough for the control server, relay, and database at 100 simulated devices. No GPU is needed anywhere.

## 12. Observability

- **Logs:** structured JSON (`slog`), levels, request IDs. Secrets redacted.
- **Metrics:** Prometheus endpoint on the servers: connected agents, netmap push latency, relay bytes, auth failures. Agent exposes local counters via `truss status`.
- **Per-peer state:** path type (direct/relay), endpoint, RTT, last handshake, bytes in/out.
- **Tracing (optional):** OpenTelemetry on the control server.

## 13. Testing strategy

| Level | What | How |
|---|---|---|
| Unit | IPAM, policy compiler, packet filter, frame codec | Go tests, table-driven |
| Integration | Register, stream, netmap, revoke | Real Postgres in Docker, real gRPC |
| Network | NAT behaviors, hole punching, relay fallback | Linux network namespaces with iptables NAT rules (cone and symmetric emulation) |
| Impairment | Loss, delay, jitter, reordering | `tc netem` |
| End to end | Two devices on different real networks | Home Wi-Fi vs phone hotspot vs cloud VM |
| Security | Negative auth tests, fuzzing of parsers, scan of dependencies | Go fuzzing, `govulncheck`, manual attack scripts |
| UI | Dashboard flows | Playwright |
| Performance | Throughput and latency | `iperf3`, `ping`, custom probes |

CI runs unit and integration tests on every push. Network namespace tests run in a privileged job or locally.

## 14. Experiment design (research)

Everything lives under `research/` and is scripted for reproducibility.

### 14.1 Common method
- Fixed hardware and software versions recorded for each run.
- At least 30 runs per condition. Report mean, standard deviation, and confidence intervals.
- Raw results saved as CSV with timestamps. Analysis in notebooks.
- Baselines: plain WireGuard (static config), and optionally Tailscale on the same hosts.

### 14.2 Experiment E1: NAT traversal success (RQ1)
- **Independent variable:** NAT type of each side (emulated with namespaces, plus real home/hotspot/cloud).
- **Measures:** direct success rate, time to first direct packet, fallback time.

### 14.3 Experiment E2: Path performance (RQ2)
- **Conditions:** plain WireGuard, TRUSS direct, TRUSS relay.
- **Measures:** throughput (iperf3 TCP and UDP), RTT, jitter, packet loss, CPU use. Add netem delay and loss as secondary conditions.

### 14.4 Track-specific experiments (one chosen at the P6 gate)
- **A. Adaptive path selection:** compare fixed policy vs adaptive policy under changing network conditions. Measure interruptions, mean latency, relay usage.
- **B. Hybrid post-quantum key distribution:** compare handshake time, bytes, and CPU with and without the post-quantum component. Include a written security argument.
- **C. Hard NAT traversal:** compare success rates with and without the improved technique on symmetric-NAT scenarios.
- **D. Security evaluation:** documented attack scenarios, results, and mitigations.

### 14.5 Threats to validity
Emulated NATs differ from real ones, a single VPS has limited geographic diversity, results depend on hardware, and mobile networks vary by carrier. These are stated explicitly in the paper.

## 15. Repository layout

```
truss/
├── docs/                 PRD.md, TRD.md, architecture.md, threat-model.md, api.md
├── proto/                control.proto
├── server/               control plane (cmd/, internal/, migrations/)
├── relay/                STUN + relay (cmd/, internal/)
├── agent/                trussd + truss CLI (cmd/, internal/ incl. platform/*)
├── dashboard/            React + TypeScript
├── mobile/               android/, ios/
├── deploy/               docker-compose.yml, proxy config, Makefile
└── research/             experiments/, datasets/, notebooks/, paper/
```

## 16. Work breakdown

| Phase | Technical tasks | Exit criterion |
|---|---|---|
| P0 | Manual WireGuard between two machines. Read Noise, STUN, and NAT references | Written notes and a working manual tunnel |
| P1 | Repo, Go modules, CI, Compose, VPS, domain, TLS | `/healthz` reachable over HTTPS |
| P2 | Schema, OAuth, device login, registration, IPAM, agent tunnel via relay (Linux) | Two Linux devices ping through the relay |
| P3 | Dashboard login, device list, device actions, SSE | Devices visible and manageable |
| P4 | `netcheck`, probes, `Bind`, path upgrade and fallback, Windows agent | Direct path on cone-to-cone, relay otherwise |
| P5 | Policy compiler, agent filter, audit log, revocation | Tests A4 and A5 pass |
| P6 | Key expiry, tags, DNS, live updates, **research track chosen** | Track decision recorded |
| P7 | macOS agent, Android app | Demo on at least one extra platform |
| P8 | Run experiments, gather data, optional stretch features | Datasets and charts complete |
| P9 | Security review, report, paper draft, final demo | Submission package |

## 17. Technical risks

| Risk | Likelihood | Mitigation |
|---|---|---|
| Custom `Bind` behaves differently from the stock one | Medium | Start from the stock implementation and change one path at a time. Test with netem |
| Windows driver and permission issues | Medium | Use the official Wintun, test early on a VM |
| Hole punching unreliable across mobile networks | High | Relay always available. Measure and report honestly |
| Control-plane trust (malicious server key substitution) | Low for this project | Document as limitation, optional future work |
| Relay abuse or cost | Low | Rate limits, small deployment |
| OAuth and TLS setup delays | Medium | Do it in P1, use a real domain early |
| iOS memory and entitlement limits | High | Keep as stretch |

## 18. Glossary

- **NAT:** Network Address Translation, which hides many private devices behind one public IP.
- **STUN:** a protocol that tells a device how its public address looks from outside.
- **Hole punching:** both sides send packets at once so their NATs allow the reply path.
- **TUN:** a virtual network interface that lets a program read and write IP packets.
- **Netmap:** the per-device view of peers, keys, endpoints, and rules.
- **Relay:** a server that forwards encrypted packets when no direct path exists.
- **AEAD:** authenticated encryption with associated data.
- **ACL:** access control list, the allow rules in the policy.
