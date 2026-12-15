# TRUSS — Product Requirements Document (PRD)

*TRUSS = **T**rusted **R**outing for **U**nified **S**ecure **S**ubnets*

| | |
|---|---|
| **Project** | TRUSS — a Tailscale-style private mesh network |
| **Type** | BTech final-year major project (CSE) with a research component |
| **Author** | Individual developer (solo team) |
| **Status** | Draft v0.1 |
| **Companion doc** | [TRD.md](TRD.md) (technical design) |

---

## 1. Overview

TRUSS lets a user connect all of their devices (laptops, servers, phones) into one private, encrypted network, managed from a single web dashboard. Every device gets a stable private IP, and any two allowed devices can reach each other as if they were on the same LAN, regardless of which physical network they are on.

The product is a from-scratch replica of the **core** of Tailscale: identity-based login, WireGuard-encrypted peer-to-peer tunnels, NAT traversal with relay fallback, a central control panel, and access rules. It is not a clone of Tailscale's full commercial platform.

## 2. Why this project exists

**Learning goal (primary).** Understand how a modern overlay VPN works at the backend and systems level, by building each layer: networking, cryptography, OS integration, distributed control plane, and full-stack application.

**Research goal (secondary).** Use the working system as a testbed for a measurable research contribution suitable for a journal paper (see section 9).

**Problem being solved (product view).** Reaching your own devices across different networks is hard: devices sit behind NAT and firewalls, public IPs change, and exposing services to the internet is risky. Traditional VPNs need a central server that carries all traffic and a lot of manual configuration.

## 3. Goals and non-goals

### Goals
- G1. Connect devices across different networks into one private network with minimal setup.
- G2. Provide one dashboard to see and manage all devices.
- G3. Encrypt all device-to-device traffic end to end. The servers must never be able to read it.
- G4. Connect devices directly where possible, and fall back to a relay where not.
- G5. Control who can reach what, with default-deny access rules.
- G6. Run on Linux, Windows, macOS and Android (iOS as a stretch goal).
- G7. Produce reproducible measurements that support a research paper.

### Non-goals (explicitly out of scope)
- Multi-tenant SaaS billing, plans, or payments.
- SSO integrations beyond Google/GitHub OAuth, and SCIM provisioning.
- Kubernetes operators, CI/CD runners, IoT fleet management, PAM session recording, AI gateway.
- Writing new cryptographic primitives or a new tunnel protocol. WireGuard is reused.
- Competing with Tailscale on scale, polish, or reliability.

## 4. Users and personas

| Persona | Description | Main needs |
|---|---|---|
| **Owner (primary)** | A developer with several personal devices, acting as the only member of their own network | Install on a device, log in, see all devices, connect to them |
| **Team member (secondary)** | A person invited into an owner's network | Join with their identity, reach only what the rules allow |
| **Examiner / reviewer** | Project evaluator or paper reviewer | Understand the design, see a working demo, reproduce results |

## 5. Core user journeys

1. **First device.** Install the agent, run `truss up`, log in via browser, device appears in the dashboard with a private IP.
2. **Second device on another network.** Repeat on a phone hotspot. Both devices show as online, and `ping` / `ssh` between private IPs works.
3. **Restrict access.** In the dashboard, edit rules so the phone can reach the laptop on port 22 only. Other ports become unreachable.
4. **Remove a lost device.** Revoke the device in the dashboard. It loses access within seconds.
5. **Inspect.** Open the audit log to see logins, device changes, and rule changes. Run `truss status` to see whether each peer is connected directly or through the relay.

## 6. Functional requirements

Priority uses MoSCoW: **M**ust, **S**hould, **C**ould. Phase refers to the milestones in section 11.

### 6.1 Authentication and identity
| ID | Requirement | Priority | Phase |
|---|---|---|---|
| FR-AUTH-01 | Users sign in through Google or GitHub OAuth | M | P2 |
| FR-AUTH-02 | Agents authenticate through a browser-based device login flow | M | P2 |
| FR-AUTH-03 | Each device generates its own keypair. The private key never leaves the device | M | P2 |
| FR-AUTH-04 | Device keys expire (default 90 days) and can be renewed | S | P6 |
| FR-AUTH-05 | Pre-authorized enrollment keys for headless servers | S | P6 |

### 6.2 Device management
| ID | Requirement | Priority | Phase |
|---|---|---|---|
| FR-DEV-01 | Register a device and assign a stable private IP | M | P2 |
| FR-DEV-02 | Show device name, OS, private IP, online status, last seen, connection type (direct/relay) | M | P3 |
| FR-DEV-03 | Rename, disable, and delete devices | M | P3 |
| FR-DEV-04 | Show each device's public endpoint and detected NAT type | S | P4 |
| FR-DEV-05 | Group devices with tags (e.g. `tag:server`) | S | P6 |

### 6.3 Connectivity
| ID | Requirement | Priority | Phase |
|---|---|---|---|
| FR-NET-01 | Encrypted tunnel between any two permitted devices using WireGuard | M | P2 |
| FR-NET-02 | Relay fallback so connectivity works behind any NAT | M | P2 |
| FR-NET-03 | Direct peer-to-peer connection via STUN and UDP hole punching | M | P4 |
| FR-NET-04 | Automatic upgrade from relay to direct when a direct path becomes possible | M | P4 |
| FR-NET-05 | Re-establish connections after network change (Wi-Fi to hotspot, sleep/wake) | M | P4 |
| FR-NET-06 | Private DNS names for devices (e.g. `laptop.truss`) | S | P6 |
| FR-NET-07 | Subnet routing and exit-node mode | C | P8 |

### 6.4 Access control and security ("NetShield")
| ID | Requirement | Priority | Phase |
|---|---|---|---|
| FR-SEC-01 | Default-deny policy. Only explicitly allowed flows pass | M | P5 |
| FR-SEC-02 | Rules by user, group, tag, destination and port, edited in the dashboard | M | P5 |
| FR-SEC-03 | Rules are enforced on the device, not only on the server | M | P5 |
| FR-SEC-04 | Audit log of logins, device changes, rule changes | M | P5 |
| FR-SEC-05 | Revoked devices are removed from all peers within seconds | M | P5 |
| FR-SEC-06 | Optional connection log (flow metadata, no payloads) | C | P8 |

### 6.5 Dashboard and CLI
| ID | Requirement | Priority | Phase |
|---|---|---|---|
| FR-UI-01 | Login page, device list, device detail | M | P3 |
| FR-UI-02 | Rule editor with validation and a "who can reach what" preview | M | P5 |
| FR-UI-03 | Audit log viewer with filters | S | P5 |
| FR-UI-04 | Live status updates without page refresh | S | P6 |
| FR-CLI-01 | `truss up`, `truss down`, `truss status`, `truss ping <device>`, `truss logout` | M | P2 |

### 6.6 Platforms
| ID | Requirement | Priority | Phase |
|---|---|---|---|
| FR-PLAT-01 | Linux agent (amd64, arm64) | M | P2 |
| FR-PLAT-02 | Windows agent (amd64) | M | P4 |
| FR-PLAT-03 | macOS agent | S | P7 |
| FR-PLAT-04 | Android app | S | P7 |
| FR-PLAT-05 | iOS app | C | P8 |

## 7. Non-functional requirements

The numbers below are **targets to measure against**, not claims. Each is validated in the experiments (section 9).

| Area | Requirement |
|---|---|
| **Security** | End-to-end encryption between devices. Servers see only encrypted packets. All control traffic over TLS. No secrets in logs. |
| **Performance** | Direct tunnel throughput within ~80% of plain WireGuard on the same hardware. Added latency on direct paths under 5 ms over the raw network. |
| **Responsiveness** | Policy or device changes reach affected agents in under 2 seconds (p95). New connection established in under 5 seconds in the common case. |
| **Reliability** | Agent reconnects automatically after network loss. Control-server restart does not drop existing direct tunnels. |
| **Scalability (test scale)** | 100 simulated devices on one control server, within a small VPS budget. |
| **Resource use** | Agent idle memory under ~100 MB and negligible CPU when idle. |
| **Usability** | A new device joins in under 3 minutes with one command and one browser login. |
| **Portability** | One shared Go codebase, with OS-specific code isolated in a platform layer. |
| **Observability** | Structured logs, basic metrics, and a `truss status` view of path type and latency. |
| **Maintainability** | Documented APIs, automated tests, reproducible deployment with Docker Compose. |

## 8. Platform and phasing strategy

| Order | Platform | Reason |
|---|---|---|
| 1 | Linux | Simplest TUN support, easiest to debug and automate tests |
| 2 | Windows | Largest user base. Needs the Wintun driver |
| 3 | macOS | Close to Linux code path (utun) |
| 4 | Android | Uses the VpnService API through a `gomobile` wrapper |
| 5 | iOS (stretch) | Needs a Mac, Xcode, an Apple Developer account, and a Network Extension |

## 9. Research component

The product is built first, then used as a testbed. The paper's value comes from measured results, not from the replica itself.

### 9.1 Baseline research questions (always answered by the build)
- **RQ1.** How often does direct connection succeed across different NAT type combinations, and how long does it take?
- **RQ2.** What is the latency and throughput cost of the direct path, the relay path, and plain WireGuard on the same hardware?

### 9.2 Candidate novel contributions (choose ONE at the P6 gate)
| Track | Idea | Measurable outcome |
|---|---|---|
| **A. Adaptive path selection** | A lightweight heuristic or small model that chooses between direct and relay paths and predicts path failure | Fewer interruptions and lower latency than a fixed policy |
| **B. Hybrid post-quantum key distribution** | Add a post-quantum key exchange alongside WireGuard's classical handshake, using WireGuard's pre-shared-key slot | Handshake overhead, bandwidth overhead, security argument |
| **C. NAT traversal improvement** | Better handling of hard (symmetric) NATs, such as port prediction or multi-socket probing | Higher direct-connection success rate |
| **D. Security evaluation** | Formal threat model and attack testing against the control plane and relay | Findings, mitigations, residual risk |

### 9.3 Publication plan
- Target a Frontiers-family journal in computing or networking. Confirm the exact journal, its current quartile, and its scope on a ranking site before committing, since these change.
- Needs: a clear novelty claim, related work, a controlled experiment design with a baseline, repeatable scripts, and honest limitations.
- The limitations and future scope sections of this project feed directly into the paper (see section 12).

## 10. Success metrics and acceptance criteria

| # | Criterion | How it is checked |
|---|---|---|
| A1 | Two devices on different networks can `ping` and `ssh` via private IPs | Live demo with home Wi-Fi and phone hotspot |
| A2 | Device appears in dashboard within 5 seconds of `truss up` | Manual test and automated test |
| A3 | Captured packets between devices contain no readable payload | Wireshark capture on the relay and on the wire |
| A4 | A blocked flow is blocked, and an allowed flow works | Automated policy tests |
| A5 | Revoking a device cuts access in under 5 seconds | Timed test |
| A6 | Direct connection succeeds for the NAT combinations expected to allow it | RQ1 experiment |
| A7 | Linux and Windows agents work. At least one of macOS/Android also works | Platform test matrix |
| A8 | Research experiment is reproducible from a single script | `research/` folder runs end to end |

## 11. Milestones

Durations are relative. Map them to your semester calendar.

| Phase | Deliverable | Approx. weeks |
|---|---|---|
| **P0** | Study: WireGuard, NAT, STUN, Noise protocol. Manual two-device tunnel | 2 |
| **P1** | Repo, CI, deployment of a bare control server on the VPS | 1 |
| **P2** | Registration, IP assignment, agent with tunnel through relay (Linux) | 4 |
| **P3** | Web dashboard: login, device list, device actions | 2 |
| **P4** | NAT detection, hole punching, relay-to-direct upgrade, Windows agent | 4 |
| **P5** | NetShield: rules engine, on-device enforcement, audit logs, revocation | 3 |
| **P6** | Key expiry, tags, DNS, live updates. **Research track chosen** | 2 |
| **P7** | macOS and Android clients | 4 |
| **P8** | Stretch items, research experiments, data collection | 3 |
| **P9** | Testing, security review, report, paper draft, demo | 3 |

Total is about 28 weeks. If the semester is shorter, drop P7 to "Android only" and P8 to experiments only.

## 12. Limitations and future scope (feeds the paper)

- Single control server with no high availability.
- Relay capacity and geographic distribution are minimal (one or two regions).
- No enterprise SSO, SCIM, or billing.
- iOS support is limited or absent.
- Symmetric NAT and carrier-grade NAT may still force relay use.
- No formal verification of the policy engine.
- **Future:** federated or peer-to-peer control plane, multi-region relays, IPv6-first addressing, mobile battery optimization, ML-driven path prediction, post-quantum default.

## 13. Risks and assumptions

| Risk | Impact | Mitigation |
|---|---|---|
| NAT traversal is harder than expected | Delays P4 | Relay-first design means the demo works without it |
| Platform drivers and permissions (TUN, Wintun, VpnService) | Delays P4 and P7 | Linux first, isolate OS code, timebox per platform |
| iOS toolchain cost and complexity | Missed deadline | Treat iOS as stretch, never a blocker |
| Scope creep toward Tailscale's full feature set | Project does not finish | Non-goals list, phase gates |
| Research track has weak results | Paper is not publishable | Choose track at P6, keep RQ1/RQ2 as a fallback |
| Security mistakes in auth or key handling | Weakens project and paper | Reuse proven libraries, write a threat model, test the negatives |
| Testing needs real, separate networks | Misleading results | Plan time with phone hotspot, a second location, cloud VMs |

**Assumptions.** The developer has a laptop (4+ cores, 8–16 GB RAM), one small VPS with a public IP, and at least two distinct networks for testing. No GPU is required. All third-party components used are open source with compatible licenses.

## 14. Open questions

1. Which research track (A–D) is preferred? It is decided at the P6 gate.
2. Is a Mac available for macOS and iOS builds?
3. What is the actual semester length and submission date?
4. Is a hosted domain name available for the control server (needed for TLS certificates)?
5. Which exact Frontiers journal is the target?
