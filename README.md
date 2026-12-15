# TRUSS

**T**rusted **R**outing for **U**nified **S**ecure **S**ubnets

TRUSS connects all of your devices (laptops, servers, phones) into one private, encrypted network that you manage from a single dashboard, whichever Wi-Fi or mobile network each device is on. It is a from-scratch, open implementation of the core ideas behind mesh VPNs such as Tailscale: identity-based login, WireGuard-encrypted peer-to-peer tunnels, NAT traversal with relay fallback, and default-deny access rules.

> Status: early development. Done so far: control server with PostgreSQL, device registration, private IP allocation, a relay, a working WireGuard tunnel between devices (Linux), and direct connections between devices through NAT (STUN, authenticated probes, relay fallback). The dashboard, access rules and the Windows, macOS and Android agents are still to come. Not ready for production use.

## How it works

```
Dashboard (React) ──HTTPS──► Control server (Go) ◄──HTTPS/gRPC──► Agents on each device
                                   │                                   │
                               PostgreSQL                      WireGuard tunnels (direct)
                                                                       │
                                                   Relay + STUN (fallback when no direct path)
```

- **Control plane** (`server/`): login, device registry, IP allocation, access rules, audit log. It never carries your traffic and stores public keys only.
- **Data plane** (`agent/`): the device agent creates the virtual interface and WireGuard tunnels.
- **Relay** (`relay/`): forwards already-encrypted packets only when two devices cannot connect directly.

Full requirements and design: [docs/PRD.md](docs/PRD.md), [docs/TRD.md](docs/TRD.md). API reference: [docs/api.md](docs/api.md). Relay and tunnel: [docs/relay.md](docs/relay.md). Direct connections: [docs/nat-traversal.md](docs/nat-traversal.md).

## Repository layout

```
agent/        device software: truss CLI, trussd daemon (relay client, WireGuard tunnel, TUN setup)
server/       control server (api, store, ipam)
relay/        relay + STUN server command (the code is in internal/relay and internal/stun)
dashboard/    web UI (later)
proto/        gRPC / protobuf definitions
deploy/       Docker Compose and deployment files
scripts/      developer helper scripts
research/     experiments, datasets, notebooks, paper
docs/         PRD, TRD, API reference
internal/     code shared by all binaries (relay server, relay protocol, STUN, version)
```

## Prerequisites

- Go 1.27 or newer
- Docker Desktop (for PostgreSQL)
- Node.js (for the dashboard, later)
- WSL2 with Ubuntu (for Linux networking tests, later)

## Quick start (PowerShell)

```powershell
# 1. one-time: create your local secrets (never commit this file)
copy deploy\.env.example deploy\.env      # then set POSTGRES_PASSWORD and TRUSS_ENROLL_KEY to your own random values

# 2. start PostgreSQL
cd deploy; docker compose up -d postgres; cd ..

# 3. load the settings into this shell
. .\scripts\dev-env.ps1

# 4. run all tests (database tests run because TRUSS_TEST_DATABASE_URL is now set)
go test ./...

# 5. start the relay (terminal 1) and the control server (terminal 2); both read the settings from step 3
go run ./relay/cmd/relayserver
go run ./server/cmd/controlserver
```

In a second PowerShell window:

```powershell
cd path\to\truss
. .\scripts\dev-env.ps1

go run ./agent/cmd/truss ping-server
go run ./agent/cmd/truss register --name laptop     # gets a private IP such as 100.64.0.1
go run ./agent/cmd/truss status        # identity, and how each peer is reached (direct or relay) once trussd runs
go run ./agent/cmd/truss devices
go run ./agent/cmd/truss netcheck      # how this network treats UDP: your public address and NAT type
```

To simulate several devices on one machine, give each its own state directory:

```powershell
$env:TRUSS_STATE_DIR = "$env:TEMP\truss-phone"; go run ./agent/cmd/truss register --name phone
$env:TRUSS_STATE_DIR = $null
```

### NAT traversal lab (Linux or WSL2)

`research/experiments/nat-lab.sh` builds two home-router-style NATs with network namespaces and iptables, puts a device behind each, and measures whether and how fast a direct path forms: both cone, public + cone, cone + symmetric, both symmetric, plus a relay-only baseline and a comparison of the two probing strategies. It writes a CSV to `research/experiments/results/`. Run it the same way as the demo below, with `bash research/experiments/nat-lab.sh` (see the header of the script for options such as `RUNS`, `ONLY` and `LAB_DELAY_MS`).

### Live demo of the tunnel (Linux or WSL2)

`trussd` creates a real network interface, which needs Linux and root. `scripts/wsl-demo.sh` shows the whole system working: PostgreSQL, control server, relay, and two "devices" in separate network namespaces that have no route to each other. They ping each other and fetch a web page through WireGuard tunnels that go via the relay.

```powershell
# build the Linux binaries on your PC
$env:GOOS = "linux"; $env:GOARCH = "amd64"
go build -o bin/linux/ ./server/cmd/controlserver ./relay/cmd/relayserver ./agent/cmd/truss ./agent/cmd/trussd
$env:GOOS = $null; $env:GOARCH = $null

# run the demo inside WSL as root (installs PostgreSQL there on first run; cleans up afterwards)
wsl -d Ubuntu -u root -- bash "/mnt/f/Project Tailscale/truss/scripts/wsl-demo.sh"
```

### Configuration (environment variables)

| Variable | Used by | Default | Meaning |
|---|---|---|---|
| `DATABASE_URL` | server | required | PostgreSQL connection string |
| `TRUSS_ENROLL_KEY` | server, CLI | required | shared secret a device presents to register (development only; real login comes later) |
| `TRUSS_LISTEN_ADDR` | server | `127.0.0.1:8080` | address the control server listens on |
| `TRUSS_RELAY_SECRET` | server, relay | required for the relay | shared secret (at least 16 characters) used to issue and check relay tokens |
| `TRUSS_RELAY_ADDR` | server | unset | relay address advertised to devices, e.g. `tcp://127.0.0.1:8443` or `tls://relay.example.com:443` |
| `TRUSS_RELAY_LISTEN` | relay | `127.0.0.1:8443` | address the relay listens on (add `TRUSS_RELAY_TLS_CERT` / `TRUSS_RELAY_TLS_KEY` for TLS) |
| `TRUSS_STUN_LISTEN` | relay | `127.0.0.1:3478,127.0.0.1:3479` | UDP addresses of the built-in STUN server; two ports let devices detect port-dependent NATs |
| `TRUSS_STUN_ADDR` | server | unset | the same servers as devices should reach them, e.g. `203.0.113.5:3478,203.0.113.5:3479`; without it devices cannot discover their public address and stay on the relay |
| `TRUSS_SERVER` | CLI | `http://127.0.0.1:8080` | control server URL |
| `TRUSS_STATE_DIR` | CLI | user config dir | where the device identity (including its private key) is stored |
| `TRUSS_TEST_DATABASE_URL` | tests | unset | enables the database tests |

## Security notes

- Never commit `.env` files, private keys (`*.pem`, `*.key`) or tokens. `.gitignore` blocks the common ones.
- The relay only ever sees WireGuard ciphertext. Use a `tls://` relay address on untrusted networks to also hide who talks to whom.
- The control server stores only public keys. A device's private key stays in its local `device.json` (owner-only permissions on Linux and macOS).
- The enrollment key is a development stand-in. Do not expose the server to the internet with it; OAuth login replaces it in a later milestone.
