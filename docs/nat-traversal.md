# Direct connections: NAT traversal (milestone P3)

The relay always works, but it adds a detour and costs bandwidth. Whenever two devices can reach each other directly, TRUSS moves their WireGuard traffic onto a direct UDP path, and falls back to the relay if that path stops working. WireGuard never notices: it is told every peer lives at the stable name `relay:<key>`, and `MagicBind` (the WireGuard "network socket") picks the real route per packet.

```
  device A                                                       device B
  ┌──────────────────────────────┐                  ┌──────────────────────────────┐
  │ WireGuard                    │                  │ WireGuard                    │
  │   └─ MagicBind ──┬─ UDP socket ─ direct path ──────────── UDP socket ─┬─ MagicBind │
  │                  └─ relay client ── relay (always works) ── relay client ┘      │
  └──────────────────────────────┘                  └──────────────────────────────┘
        │  STUN: "what is my public address?"                │
        └──────────────► relay host (STUN + relay) ◄─────────┘
        └─ PUT /api/v1/endpoints ─► control server ◄─ GET /api/v1/netmap ─┘
```

## The pieces

| Piece | Where | What it does |
|---|---|---|
| STUN server | `internal/stun`, run by the relay command on UDP 3478 and 3479 | Tells a device the public address and port its packet came from (RFC 8489 Binding request, XOR-MAPPED-ADDRESS). It never answers anything else, and its reply is smaller than 40 bytes, so it cannot amplify traffic. |
| Netcheck | `agent/internal/netcheck` | Queries the STUN servers **from the WireGuard socket itself**, so the answer is the address other devices must target. Two servers on two ports show whether the NAT picks a new public port per destination. Also lists local interface addresses. |
| Endpoints | `PUT /api/v1/endpoints`, in the netmap | The control server passes each device's addresses (local and STUN-observed) and NAT type to its peers. Endpoints expire after 2 minutes unless refreshed (devices refresh every 30 s). |
| Discovery messages | `agent/internal/disco` | Ping, Pong and "call me maybe", sealed with NaCl box using the devices' WireGuard keys. |
| Path manager | `agent/internal/tunnel` (`MagicBind`) | Probes candidates, adopts a direct path when a probe round trip succeeds, keeps it alive, falls back to the relay if it goes quiet, and sends on both paths while a direct path is unconfirmed. |
| Status | `status.json` in the state directory, `truss status` | Shows per peer: direct or relay, the direct address, RTT, and how long the search took. |

## How a direct path is found

1. Both devices connect to the relay and WireGuard starts on it (this works at once).
2. Each device learns its public address with STUN and reports its addresses. The control server hands them to the peer.
3. The devices probe each other's addresses (see the two strategies below). A probe is a sealed Ping; the peer answers with a Pong sent back to the address the Ping appeared to come from.
4. A Pong that arrives over UDP proves a working round trip. The device then sends WireGuard packets to that address and keeps probing it every few seconds.
5. If no Pong arrives for `DirectTimeout` (default 12 s) the device drops the direct path and searches again. While a direct path is merely quiet (no answer for 2 keepalive intervals), packets go on **both** paths, so a break costs nothing; WireGuard discards the duplicate.

A device accepts WireGuard packets from a UDP address only after an authenticated probe has tied that address to a known peer.

## Two probing strategies

Both are implemented, so they can be compared (`trussd --punch continuous|synchronized`; default `synchronized`).

**continuous** (the baseline): every `SearchInterval` (2 s) probe every candidate address of every peer that has no direct path, forever.

**synchronized**: coordinated through the relay.
- The initiator measures the relay round trip (relay Ping/Pong), then sends a *call me maybe* message over the relay with its fresh addresses and that round trip time.
- It waits half the round trip, then fires a short burst (6 probes, 40 ms apart). The peer fires its own burst the moment the message arrives, so both first probes leave their NATs at nearly the same time.
- After a failed burst the device falls silent and retries with exponential backoff (2 s, 4 s, 8 s, up to 30 s) plus jitter.
- A *call me maybe* is honoured only from a known peer, only over the relay, at most once per half search interval, and never while a burst is already running.

### Why it matters

Many NATs (Linux conntrack, used by a lot of home routers, among them) try to keep your source port as the public port. If a packet from the other device arrives **before** your own outbound packet to it, the NAT already holds an unsolicited entry for exactly that pair of addresses. Your outbound packet would collide with it, so the NAT assigns a different public port, and the peer's later packets go to a port that no longer matches. With continuous probing both sides keep refreshing those stray entries, so the mismatch can last indefinitely. Sending the first probes at the same moment avoids it, and falling silent after a failed attempt lets stray entries expire.

## NAT classification and its limits

`nat_mapping` is `independent` when two STUN servers see the same public address and port, `dependent` when they see different ones, and `unknown` when fewer than two answer.

- The two servers share an IP address (two ports), so only *port*-dependent mapping is detected, not address-dependent mapping.
- It says nothing about NAT *filtering* (whether unsolicited packets are dropped), which also decides whether a punch works.
- A device behind a `dependent` ("symmetric") NAT usually cannot be reached directly; TRUSS keeps those on the relay.
- Detection runs every 30 s and can change if the NAT behaves differently under load.

## Security notes

- **Authenticated probes.** A probe is readable and valid only for the intended peer. The receiver checks the sender's key against its own peer list before answering, so a stranger gets no reply, and the discovery protocol cannot be used to bounce traffic at a third party.
- **Addresses come from peers.** A device's reported endpoints are given to its peers, which send small probes there. A malicious device could therefore ask its peers to send probes at a victim's address. Mitigations: at most 16 endpoints per device and 8 probed per round, short bursts with exponential backoff, probes only toward devices in the same network, and probe packets of about 100 bytes. This is a known property of every mesh VPN with endpoint exchange; deployments should only admit trusted devices.
- **Never advertise the tunnel itself.** The TRUSS network address (for example 100.64.0.2) lives on the tunnel interface. If it were advertised, devices would probe each other *through the tunnel* and report a "direct path" that is really the tunnel carrying its own traffic. Netcheck excludes the TRUSS network, and `MagicBind` refuses candidates inside it (both are tested). This was found by the lab.
- **Relay still sees only ciphertext.** The direct path is plain UDP carrying WireGuard packets, as WireGuard intends.

## Testing

- `internal/stun`: encode and decode against the RFC 5769 test message, garbage and truncation, server and client round trips.
- `agent/internal/disco`: round trips of every message, only-the-recipient-can-open, forged sender, flipping every byte, random garbage, nonce freshness.
- `agent/internal/tunnel`: a direct path replaces the relay (both strategies); relay fallback when the path is blocked and recovery when it returns; strangers get no answer to probes; STUN through the tunnel socket; bursts are bounded and back off; a *call me maybe* from a peer triggers exactly one burst and from a stranger none; candidates inside the virtual network are ignored.
- `agent/internal/daemon`: two agents discover their addresses through STUN, report them, find a direct path and write the status file.
- `research/experiments/nat-lab.sh`: emulated NATs (below).

## Experiment: emulated NATs (research E1/E2)

`research/experiments/nat-lab.sh` builds, for each scenario, two namespaces behind two NAT routers (`iptables`) and an "internet" with the control server, relay and STUN servers, adds network delay with `tc netem`, and measures:

- whether a direct path formed in each direction and how long it took,
- round-trip time and download speed through the tunnel,
- what each device detected about its NAT.

NAT types: **cone** (`MASQUERADE`), **symmetric** (`MASQUERADE --random`) and **public** (no NAT). Results are written as CSV to `research/experiments/results/`.

### Results (first run, 14 Dec 2026)

Emulated on one machine (WSL2). Small samples: treat them as a first look, not as statistics.

**Run A: 15 ms delay on each NAT-to-internet link (about 60 ms round trip), 2 runs per scenario.**
File: `research/experiments/results/nat-lab-20261215-170319.csv`

| Scenario | Strategy | Direct path formed | Time until direct (from agent start) |
|---|---|---|---|
| both cone | synchronized | 2 of 2 | 5.6 s, 5.8 s |
| both cone | continuous | 2 of 2 | 5.5 s, 6.6 s |
| public + cone | synchronized | 2 of 2 | 5.5 s, 5.6 s |
| public + cone | continuous | 2 of 2 | 5.5 s, 5.5 s |
| cone + symmetric | synchronized | 1 of 2 | 7.8 s (the other run stayed on the relay) |
| both symmetric | synchronized | 0 of 2 | stayed on the relay |
| both cone, relay forced | n/a | 0 of 2 (by design) | n/a |

**Run B: about 0 ms delay (the namespaces are on one machine), both cone NATs, 3 runs per strategy.**
File: `research/experiments/results/nat-lab-20261215-170944.csv`

| Strategy | Direct path formed |
|---|---|
| synchronized | 0 of 3 |
| continuous | 0 of 3 |

### What the results do and do not show

- **Direct paths work between cone NATs and with a public device, with relay fallback.** In every scenario the tunnel carried traffic the whole time (the relay path never stopped), and detected NAT types matched what was configured (`independent` for cone, `dependent` for symmetric).
- **Latency matters.** With almost no latency the direct path never formed, with realistic latency it did. This fits the explanation above: with sub-millisecond latency, one side's probe arrives at the other NAT before that NAT has sent its own, which is exactly the situation that makes Linux NAT assign a new port. Run B is consistent with that but does not prove it; the NAT's connection table was not captured for every run.
- **The synchronized strategy is not better than the continuous one in these measurements.** Both succeeded with realistic delay and both failed without it. The hypothesis that coordinated bursts help could not be confirmed: the samples are tiny (2 and 3 runs), and with near-zero latency no coordination can make two packets truly simultaneous. A fair test needs many runs per cell and a range of delays (for example 0, 5, 15, 40 ms), which `LAB_DELAY_MS` and `RUNS` support.
- **Symmetric NATs are mostly not traversed.** One cone + symmetric run succeeded; the cause was not investigated (it may be luck in the random port choice or an artifact of the emulation), so it should not be read as a capability.
- **No speed claims.** Direct paths measured 18 to 67 Mbit/s and the relay 78 to 123 Mbit/s in Run A. That is almost certainly an artifact of the emulation (packet drops in the `netem` queue hurting TCP over UDP), not a property of the paths, and the round-trip time was the same (about 62 ms) because the emulated relay sits on the same segment as both NATs, so a direct path has no shorter route to take. Do not cite these numbers as evidence that direct is slower or faster.
- **First packets take about 5 seconds.** `ms_to_first_ping` is about 5 s in most runs, including the relay-only baseline. WireGuard's first handshake packet is sent before the peer is connected to the relay; the relay drops packets for devices that are not connected, and WireGuard retries after 5 s. A short hold-and-forward queue in the relay would remove this delay (not implemented).
- **The emulated NATs are Linux conntrack.** Real home routers differ. Results say how this implementation behaves against one common NAT design, not against NATs in general.

## Not done yet (future work)

- Port prediction and multi-port probing for symmetric NATs.
- UPnP, NAT-PMP and PCP port mapping, which let a device ask the router for a stable public port.
- IPv6 candidates.
- Adaptive path selection: choosing between direct and relay by measured quality, not only by reachability.
- Re-probing on network change (Wi-Fi to hotspot) without waiting for the next 30 s check.
- Windows, macOS and Android agents.
