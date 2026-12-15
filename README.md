# TRUSS

**T**rusted **R**outing for **U**nified **S**ecure **S**ubnets

TRUSS connects all of your devices (laptops, servers, phones) into one private, encrypted network that you manage from a single dashboard, whichever Wi-Fi or mobile network each device is on. It is a from-scratch, open implementation of the core ideas behind mesh VPNs such as Tailscale: identity-based login, WireGuard-encrypted peer-to-peer tunnels, NAT traversal with relay fallback, and default-deny access rules.

> Status: early development. Done so far: control server with PostgreSQL, device registration, private IP allocation, and the `truss` CLI. Not ready for production use.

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

Full requirements and design: [docs/PRD.md](docs/PRD.md), [docs/TRD.md](docs/TRD.md). API reference: [docs/api.md](docs/api.md).

## Repository layout

```
agent/        device client (truss CLI, trussd daemon later)
server/       control server (api, store, ipam)
relay/        STUN + relay server (next milestone)
dashboard/    web UI (later)
proto/        gRPC / protobuf definitions
deploy/       Docker Compose and deployment files
scripts/      developer helper scripts
research/     experiments, datasets, notebooks, paper
docs/         PRD, TRD, API reference
internal/     code shared by all binaries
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

# 5. start the control server (applies database migrations on startup)
go run ./server/cmd/controlserver
```

In a second PowerShell window:

```powershell
cd path\to\truss
. .\scripts\dev-env.ps1

go run ./agent/cmd/truss ping-server
go run ./agent/cmd/truss register --name laptop     # gets a private IP such as 100.64.0.1
go run ./agent/cmd/truss status
go run ./agent/cmd/truss devices
```

To simulate several devices on one machine, give each its own state directory:

```powershell
$env:TRUSS_STATE_DIR = "$env:TEMP\truss-phone"; go run ./agent/cmd/truss register --name phone
$env:TRUSS_STATE_DIR = $null
```

### Configuration (environment variables)

| Variable | Used by | Default | Meaning |
|---|---|---|---|
| `DATABASE_URL` | server | required | PostgreSQL connection string |
| `TRUSS_ENROLL_KEY` | server, CLI | required | shared secret a device presents to register (development only; real login comes later) |
| `TRUSS_LISTEN_ADDR` | server | `127.0.0.1:8080` | address the control server listens on |
| `TRUSS_SERVER` | CLI | `http://127.0.0.1:8080` | control server URL |
| `TRUSS_STATE_DIR` | CLI | user config dir | where the device identity (including its private key) is stored |
| `TRUSS_TEST_DATABASE_URL` | tests | unset | enables the database tests |

## Security notes

- Never commit `.env` files, private keys (`*.pem`, `*.key`) or tokens. `.gitignore` blocks the common ones.
- The control server stores only public keys. A device's private key stays in its local `device.json` (owner-only permissions on Linux and macOS).
- The enrollment key is a development stand-in. Do not expose the server to the internet with it; OAuth login replaces it in a later milestone.
