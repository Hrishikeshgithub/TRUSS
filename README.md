# TRUSS

**T**rusted **R**outing for **U**nified **S**ecure **S**ubnets

TRUSS connects all of your devices (laptops, servers, phones) into one private, encrypted network that you manage from a single dashboard, whichever Wi-Fi or mobile network each device is on. It is a from-scratch, open implementation of the core ideas behind mesh VPNs such as Tailscale: identity-based login, WireGuard-encrypted peer-to-peer tunnels, NAT traversal with relay fallback, and default-deny access rules.

> Status: early development (milestone P1: repository, health check, local database). Not ready for production use.

## How it works

```
Dashboard (React) ──HTTPS──► Control server (Go) ◄──gRPC──► Agents on each device
                                   │                              │
                               PostgreSQL                 WireGuard tunnels (direct)
                                                                  │
                                              Relay + STUN (fallback when no direct path)
```

- **Control plane** (`server/`): login, device registry, IP allocation, access rules, audit log. It never carries your traffic.
- **Data plane** (`agent/`): the device agent creates the virtual interface and WireGuard tunnels.
- **Relay** (`relay/`): forwards already-encrypted packets only when two devices cannot connect directly.

Full requirements and design: [docs/PRD.md](docs/PRD.md) and [docs/TRD.md](docs/TRD.md).

## Repository layout

```
agent/        device client (truss CLI, trussd daemon later)
server/       control server
relay/        STUN + relay server (milestone P2)
dashboard/    web UI (milestone P3)
proto/        gRPC / protobuf definitions
deploy/       Docker Compose and deployment files
research/     experiments, datasets, notebooks, paper
docs/         PRD, TRD, architecture notes
internal/     code shared by all binaries
```

## Prerequisites

- Go 1.27 or newer
- Docker Desktop (for PostgreSQL)
- Node.js (for the dashboard, later)
- WSL2 with Ubuntu (for Linux networking tests, later)

## Quick start (PowerShell)

```powershell
# run the tests
go test ./...

# start the control server (listens on 127.0.0.1:8080 by default)
go run ./server/cmd/controlserver

# in a second terminal, ask the server for its health
go run ./agent/cmd/truss ping-server
```

Configuration is read from environment variables:

| Variable | Default | Meaning |
|---|---|---|
| `TRUSS_LISTEN_ADDR` | `127.0.0.1:8080` | address the control server listens on |
| `TRUSS_SERVER` | `http://127.0.0.1:8080` | control server URL used by the `truss` CLI |

### Local database

```powershell
cd deploy
copy .env.example .env      # then edit .env and set your own password
docker compose up -d postgres
```

## Security notes

- Never commit `.env` files, private keys (`*.pem`, `*.key`) or tokens. `.gitignore` blocks the common ones.
- The control server stores only public keys. Private keys stay on each device.
