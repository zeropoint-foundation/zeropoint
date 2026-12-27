<p align="center">
  <strong>◈ Z E R O P O I N T</strong><br>
  <em>Open-source trust infrastructure for the agentic age</em>
</p>

<p align="center">
  <a href="https://github.com/zeropoint-foundation/zeropoint/actions/workflows/ci.yml"><img src="https://github.com/zeropoint-foundation/zeropoint/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/zeropoint-foundation/zeropoint/releases"><img src="https://img.shields.io/github/v/release/zeropoint-foundation/zeropoint?include_prereleases&label=release" alt="Release"></a>
  <a href="https://opensource.org/licenses/MIT"><img src="https://img.shields.io/badge/license-MIT%2FApache--2.0-blue" alt="License"></a>
  <a href="https://zeropoint.global"><img src="https://img.shields.io/badge/docs-zeropoint.global-7eb8da" alt="Docs"></a>
</p>

---

AI agents are making real decisions — writing code, calling APIs, moving data across trust boundaries. Every agent harness tracks what happened differently, but none of them can *prove* it. Audit trails are proprietary, non-portable, and break the moment you switch tools.

ZeroPoint is the trust layer that works across all of them. Actions crossing the host boundary produce a **signed receipt**. Every receipt chains into a **tamper-evident ledger**. Every participant — human, agent, service, or device — holds an **Ed25519 keypair**, not an account. The governance layer doesn't care which harness produced the action. The audit chain is continuous regardless of which agent framework you're running today or will switch to tomorrow.

We don't compete with agent harnesses. We make them trustworthy.

## What ZeroPoint Claims

One invariant, stated narrowly enough to test:

> **Every action crossing the ZeroPoint host boundary produces a signed, hash-chained receipt verifiable by a party that trusts neither the agent nor the harness that produced it.**

And what it does **not** claim: it does not prevent effects reachable without crossing that boundary, does not assert the agent's reasoning is correct or safe, and does not defend against a compromised host or kernel. The invariant is not fully held today — [`docs/design/THREAT-MODEL-2026-08.md`](docs/design/THREAT-MODEL-2026-08.md) §6 states exactly where it fails, and [`docs/design/HOST-BROKER-2026-08.md`](docs/design/HOST-BROKER-2026-08.md) §10 sequences the remediation.

We publish the gaps because a trust layer that overstates its guarantees has a category problem, not a marketing problem.

**Status markers used below:** ◈ shipped and running · ◇ designed, not yet built.

## How It Works with Your Agent Framework

ZeroPoint integrates with agent harnesses as a two-layer extension — no forking, no modifications to the harness core:

```
    ┌──────────┐  ┌────────────┐  ┌─────────┐  ┌─────────┐
    │    pi    │  │ Claude Code │  │  Codex  │  │  yours  │
    └────┬─────┘  └─────┬──────┘  └────┬────┘  └────┬────┘
         │              │              │             │
    ┌────▼──────────────▼──────────────▼─────────────▼────┐
    │           ◇ @zeropoint/trace                         │
    │   Passive receipt emission via MCP · hooks · events  │
    ├─────────────────────────────────────────────────────┤
    │           ◇ @zeropoint/guard                         │
    │   Capability checks before trust-boundary actions    │
    └────────────────────────┬────────────────────────────┘
                             │
    ┌────────────────────────▼────────────────────────────┐
    │            ◈ ZeroPoint Core                          │
    │                                                     │
    │  Identity ─── Receipts ─── Capabilities             │
    │     │            │              │                    │
    │     └──── Governance Pipeline ──┘                    │
    │          Guard → Policy → Audit                     │
    └────────────────────────┬────────────────────────────┘
                             │
    ┌────────────┬───────────┼────────────┬───────────────┐
    │            │           │            │               │
    ▼            ▼           ▼            ▼               ▼
 ◈ Edge       ◈ Mesh    ◈ Fleet Mgmt  ◈ Cockpit    ◇ External
  Nodes       Network   & Delegation   Dashboard     Anchor
```

**◇ Trace layer** — universal, passive, append-only. Hooks into any harness's event lifecycle to write provenance receipts on every tool call. Works via MCP (Model Context Protocol), hooks, or callbacks. A few hundred lines per adapter. This is the adoption wedge.

**◇ Guard layer** — harness-specific, active. Checks capability grants before trust-boundary actions. Can block unauthorized tool calls. The harness opts into being governed, not just observed. This is where the real governance value lives.

**Both layers are designed, not shipped.** A Rust prototype exists; it is not a workspace member, does not currently compile, and is not published yet. A `zp-mcp-server` giving trace-layer coverage to any MCP-capable harness is the intended shape and does not exist yet.

`docs/design/HOST-BROKER-2026-08.md` §3.4 argues the guard layer should own the tool endpoint rather than hook the harness lifecycle — a hook the harness can skip is not a boundary.

**◈ External Anchor** — `zp-anchor` defines the `TruthAnchor` trait; `zp-anchor-ots` implements it against OpenTimestamps and is the default floor, chosen because enabling it requires no account and no funded balance, so an air-gapped deployment anchors too. Hedera HCS is supported as a configured backend for the property OTS lacks — a third party confirming a commitment exists without the operator producing the proof — and is ◇ not yet built. Full offline verification of an OTS proof (replay against a Bitcoin header) is ◇ likewise pending; the crate reports an unverified proof as unverified rather than claiming otherwise. See [`docs/design/ANCHOR-BACKEND-SELECTION-2026-08.md`](docs/design/ANCHOR-BACKEND-SELECTION-2026-08.md).

## Get Started

### ZeroPoint Core (Rust)

Building needs the Protocol Buffers compiler, `protoc`. On macOS: `brew install protobuf`. On Debian or Ubuntu, which also need the D-Bus, USB and OpenBLAS headers: `sudo apt-get install -y protobuf-compiler libdbus-1-dev libusb-1.0-0-dev libopenblas-dev pkg-config`.

```bash
git clone https://github.com/zeropoint-foundation/zeropoint.git
cd zeropoint
cargo build --workspace
cargo test --workspace

# Install the `zp` binary, create a Genesis identity, launch the server
cargo install --path crates/zp-cli
zp init
zp serve
```

The server starts on `http://localhost:3000`. Try evaluating a governance guard:

```bash
curl -X POST http://localhost:3000/api/v1/evaluate \
  -H "Content-Type: application/json" \
  -d '{"action": "deploy surveillance toolkit", "trust_tier": "Tier1"}'
```

## Core Primitives

| Primitive | What it does |
|-----------|-------------|
| **Identity** | Ed25519 + X25519 keypairs. You are your key, not your account. Destination-hash addressing for mesh routing. |
| **Receipts** | Blake3 hash-chained, Ed25519-signed records of governed actions. Tamper-evident by construction. 16µs per signed receipt. |
| **Capabilities** | Scoped, time-bound, delegatable authorization grants with constraint evaluation. Standing delegation with automated lease renewal. |
| **Governance** | Constitutional rules enforced at the protocol level. Guard → Policy → Audit pipeline. Non-removable invariants. |
| **Fleet** | Heterogeneous node registry with heartbeat, lease renewal, policy distribution. Rust, Python, and TypeScript nodes in the same mesh. |
| **Mesh** | Reticulum transport — the RNS 1.6.1 wire byte for byte, checked against reference vectors and a live `rnsd`. Announces, links, capability exchange, policy sync, reputation. |

## What's Running Today

This is not vaporware. The fleet is live:

- **ZP Core** (Rust) on workstation — governance gate, receipt chain, fleet registry, SSE event stream, cockpit dashboard
- **Fleet heartbeat** every 30 seconds between nodes
- **Standing delegation** with automated lease renewal every 2 hours, Ed25519-signed
- **45 Rust crates** in the workspace and more than 3,000 tests (December 2026). What has been *proven*, as distinct from tested, is on the [Status page](https://zeropoint.global/status)
- **16µs** per signed receipt, **47K entries/sec** chain verification

What is *not* running is marked ◇ above and enumerated in [`docs/design/THREAT-MODEL-2026-08.md`](docs/design/THREAT-MODEL-2026-08.md) §6.

## Project Structure

```
zeropoint/
├── crates/
│   ├── zp-core          # Identity, receipts, capabilities, trust tiers
│   ├── zp-audit         # Blake3 hash-chained audit trail, hybrid-signed epoch seals
│   ├── zp-trust         # Ed25519 signing primitives
│   ├── zp-policy        # WASM policy engine + constitutional rules
│   ├── zp-mesh          # Mesh networking: identity, links, routing, discovery
│   ├── zp-receipt       # Receipt building, signing, hashing, verification
│   ├── zp-pipeline      # GovernanceGate: Guard → Policy → Execute → Audit
│   ├── zp-host          # The host boundary: gated spawn / write / http
│   ├── zp-keys          # Genesis → Operator → Agent Ed25519 certificate chain
│   ├── zp-discipline    # Discipline-pin tests: structural invariants, CI-enforced
│   ├── zp-server        # Axum HTTP/WebSocket API server + fleet management
│   ├── zp-anchor        # Truth anchoring trait; zp-anchor-ots is the OpenTimestamps backend
│   ├── zp-verify        # Chain verification + trajectory attestation
│   ├── zp-cli           # Command-line interface (serve, verify, doctor, scan, delegate)
│   └── execution-engine # Sandboxed command execution
├── policies/            # Default governance gate WASM policies
├── proto/               # Wire formats
└── docs/                # KEEL (the canonical spec), threat model, standards research
```

## Mesh Network

Every participant in ZeroPoint — core, edge node, agent framework, service — communicates via the mesh transport layer (`zp-mesh`). The mesh provides:

| Layer | What |
|-------|------|
| **Identity** | X25519 + Ed25519 keypairs (Reticulum layout; `rnid` identity files load directly), 128-bit identity hashes and named destinations |
| **Links** | Reticulum's link handshake: ephemeral X25519 + HKDF into AES-256-CBC/HMAC, forward secret |
| **Envelopes** | Signed, typed message carriers (receipts, delegations, announces) |
| **Discovery** | Dual-backend: Web relay (privacy-preserving) + Reticulum broadcast |
| **Capability Exchange** | Bilateral negotiation during link establishment |
| **Policy Sync** | WASM policy modules propagate across the mesh |
| **Reputation** | Observable behavior → weighted scores → policy-gated decisions |

A ZeroPoint node joins the same [Reticulum](https://reticulum.network) network as `rnsd`, MeshChat, Sideband or NomadNet — announces, links and encrypted packets interoperate (`crates/zp-mesh/tests/rnsd_interop.rs`). LXMF messaging, which those apps speak on top of Reticulum, is not implemented.

## Interactive Demos

The [zeropoint.global](https://zeropoint.global) site includes live demos:

- **[Lab](https://zeropoint.global/lab/)** — Simulations, the chain visualizer and the Trust Triangle
- **[Technical Exhibits](https://zeropoint.global/exhibits)** — Evaluate guards, inspect policy decisions, explore delegation chains against a running server
- **[Courses](https://zeropoint.global/learn)** — Learn ZeroPoint from first principles

## Documentation

| Resource | Link |
|----------|------|
| Project Site | [zeropoint.global](https://zeropoint.global) |
| Whitepaper | [Version 2.4, December 2026](https://zeropoint.global/whitepaper) |
| **Status** | [What is verified, tested, and not yet live](https://zeropoint.global/status) |
| **Threat Model** | [docs/design/THREAT-MODEL-2026-08.md](docs/design/THREAT-MODEL-2026-08.md) |
| Host Boundary Design | [docs/design/HOST-BROKER-2026-08.md](docs/design/HOST-BROKER-2026-08.md) |
| Isolation Precedent | [docs/design/WHONIX-LESSONS.md](docs/design/WHONIX-LESSONS.md) |
| Contributing | [CONTRIBUTING.md](CONTRIBUTING.md) |
| Security Policy | [SECURITY.md](SECURITY.md) |

## Standards and research consulted

ZeroPoint's design has been checked against public standards work on AI and agent security from several traditions: NIST, OWASP and MITRE, and China's, including the TC260 technical reports on agent and embodied-AI security and the CACR guide to cryptography in generative AI systems (2026).

Our comparison with the Chinese framework found the same architectural shape: cryptographic identity, delegation that narrows, anchored records, staged decision authority. It differs in one place, which is where authority terminates. That framework roots it in institutional registration. ZeroPoint roots it in a key the operator holds.

The comparison is in [`docs/research/`](docs/research/). Where each source document came from, its hash and its terms are recorded in [`docs/review/sources/`](docs/review/sources/), so the comparison can be checked; the documents themselves are not redistributed here.

## License

MIT / Apache-2.0

---

<p align="center">
  <em>Trust shouldn't be a feature. It should be the substrate.</em><br>
  A project of the <a href="https://zeropoint.global">ZeroPoint Open Foundation</a>
</p>
