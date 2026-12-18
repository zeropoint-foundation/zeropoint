# zp-mesh

Sovereign mesh transport for ZeroPoint agents, compatible with the [Reticulum Network Stack](https://reticulum.network).

Agents discover each other, establish encrypted links, and exchange governance artifacts (receipts, delegations, audit challenges, reputation summaries, policy modules) over any physical medium — LoRa, WiFi, HaLow, Ethernet, serial, or TCP tunnels. The wire is Reticulum's (RNS 1.6.1), byte for byte: a ZeroPoint node joins a stock `rnsd` network, exchanges announces, brings up links and sends identity-encrypted packets with Reticulum peers. That claim is checked, not asserted — see **Reticulum Conformance** below.

## Design Principles

**Sovereign.** No DNS, certificate authorities, ISPs, or cloud infrastructure required.

**Identity = Keypair.** An identity is an X25519 key and an Ed25519 key; its hash is SHA-256(x25519_pub ‖ ed25519_pub)[0:16]. A *destination* — what packets are addressed to — is SHA-256(name_hash ‖ identity_hash)[0:16], where `name_hash` is SHA-256("app.aspect…")[0:10].

**Encrypted by Default.** A packet to a destination is encrypted to its identity (ephemeral X25519 + `Token`); a link carries an ephemeral-key session with forward secrecy. Only announces, link requests and keepalives travel in the clear, as in the reference.

**Medium-Agnostic.** The same protocol runs over LoRa at 300 baud or fiber at 1 Gbps.

**Receipt-Native.** All agent exchanges produce verifiable receipts.

## Modules

### identity.rs — Cryptographic Identity

`MeshIdentity` holds an agent's X25519 encryption key and Ed25519 signing key. `generate()` creates a random identity; `from_ed25519_secret()` derives a deterministic one from a `zp-trust` seed; `from_rns_private_key()` / `rns_private_key()` load and export the 64-byte `x25519_prv ‖ ed25519_prv` layout of a Reticulum identity file, so an identity made with `rnid` works here and vice versa. `identity_hash()` is SHA-256(x25519_pub ‖ ed25519_pub)[0:16] (`destination_hash()` is kept as an alias — it keys the peer registry). `decrypt()` opens `RNS.Identity.encrypt` ciphertexts.

`PeerIdentity` is a known peer (public keys only), constructed from an announce's 64-byte combined key; `encrypt()` produces `ephemeral_x25519_pub(32) ‖ Token`, the reference's identity encryption (HKDF-SHA256 with the identity hash as salt, 64-byte key, AES-256-CBC).

### token.rs — Reticulum's Token

`Token` is the reference's modified Fernet: `iv(16) ‖ AES-CBC(PKCS7) ‖ HMAC-SHA256(32)`, 48 bytes of overhead, AES-128 for 32-byte keys and AES-256 for 64-byte keys. Identity encryption and links both use it.

### destination.rs — Routing Primitives

`DestinationHash` is the 128-bit address. `name_hash(app, aspects)`, `DestinationHash::from_name_and_identity`, and `DestinationHash::plain` are `RNS.Destination`'s formulas. `Destination::agent` is the destination every ZeroPoint agent announces: `zeropoint.agent.receipts` under its identity. `DestinationType` selects the encryption mode (Single, Group, Plain, Link).

### announce.rs — Announces

`Announce::build` / `Announce::parse` are `Destination._announce` and `Identity.validate_announce`:

```
announce_data = pubkey(64) ‖ name_hash(10) ‖ random(5)+time(5) ‖ [ratchet(32)] ‖ sig(64) ‖ app_data
signed_data   = destination(16) ‖ pubkey ‖ name_hash ‖ random ‖ [ratchet] ‖ app_data
```

ZeroPoint's `SignedAnnounce` envelope (capabilities, `announced_at`, nonce — Seam 8) rides as `app_data`, so the Reticulum signature covers it and the replay check is unchanged. Announces from non-ZeroPoint destinations (no envelope) still register the destination and identity.

### stamps.rs — Announce Stamps (RNS 1.x)

Reticulum 1.x appends `0xC1 ‖ flags ‖ stamp(14) ‖ link_cost(2)` to announces: a proof-of-work stamp generated once per destination. `stamps.rs` reproduces the reference's fixed-point cost arithmetic, `stamp_value` / `stamp_valid`, and a multi-threaded `generate_announce_stamp`. The reference validates stamps and does not yet enforce them; so does this crate. A node generates its stamp in the background on first start (`MeshConfig::announce_stamp_value`, default 25.0) and persists it in `mesh.db`.

### packet.rs — Wire-Format Datagrams

`RNS.Packet.pack` / `unpack`:

```
HEADER_1: flags(1) hops(1) destination(16)                   context(1) data
HEADER_2: flags(1) hops(1) transport_id(16) destination(16)  context(1) data
```

The flags byte is `ifac ‖ header_type ‖ context_flag ‖ transport_type ‖ dest_type(2) ‖ packet_type(2)`. The context byte is always present; bit 5 is the reference's ratchet flag, not a "context present" flag. Hops start at 0 and are incremented by each transport node (and by the runtime on receipt). `PacketContext` is a transparent byte carrying the reference's values (`LRPROOF`, `LRRTT`, `LINKCLOSE`, `LINKIDENTIFY`, `KEEPALIVE`, …); ZeroPoint's three private contexts sit at `0xF0–0xF2`, which the reference does not assign.

MTU 500; `MDU` 464; `ENCRYPTED_MDU` 383 (plaintext in an identity-encrypted packet); `LINK_MDU` 431 (plaintext in a link packet). A signed receipt envelope is ~254 bytes in the dense wire form, so it travels in one identity-encrypted packet with no link; `MeshNode::send_to_peer` uses an active link when there is one and refuses an oversize plaintext rather than sending a packet a Reticulum node would drop.

### link.rs — Encrypted Bidirectional Channels

`RNS.Link`'s handshake, with ephemeral keys on both sides:

```
Initiator → LINKREQUEST          eph_x25519_pub(32) ‖ eph_ed25519_pub(32) ‖ mtu/mode(3)
Responder → PROOF ctx LRPROOF    sig(64) ‖ eph_x25519_pub(32) ‖ mtu/mode(3), signed with the destination identity
Initiator → DATA  ctx LRRTT      msgpack(rtt), link-encrypted  → both sides Active
Initiator → DATA  ctx LINKIDENTIFY  (ZeroPoint nodes identify themselves; Reticulum initiators are anonymous until they do)
```

`link_id` is the truncated hash of the request packet (signalling bytes excluded). The session key is HKDF-SHA256(X25519 shared, salt = link_id, 64 bytes) into a `Token` (AES-256-CBC + HMAC). Keepalive (`0xFF`/`0xFE`) and `LINKCLOSE` (encrypted link id) follow the reference. Keys are zeroised on drop. Links carry capability negotiation after establishment, and `MeshNode::send_to_peer` prefers an active link to a peer.

The lifecycle is the reference's `__watchdog_job` as a pure step, `Link::watchdog(now)`, driven from the runtime tick (`MeshNode::link_watchdog`): establishment timeouts (initiator 6 s + 6 s × hops; responder 6 s × hops + 360 s), an RTT-derived keepalive (`clamp(rtt × 360/1.75, 5 s, 360 s)`, stale at 2×), `0xFF` from an idle initiator answered by `0xFE`, `Stale` after no inbound for the stale time, and `LINKCLOSE` + `Closed` after a grace of `4 × rtt + 5 s`. One deliberate deviation, documented at `should_reply_keepalive`: the responder answers a ping that lands within an RTT of the reference's exact gate, so pings are never left unanswered by a hair. Witnessed against a stock `rnsd` (`tests/rnsd_interop.rs` step 6): both links survive 11 s idle — past the reference's 10 s stale time at that RTT — and a `LINKCLOSE` from either side removes the link on the other.

### envelope.rs — Governance Artifact Transport

Wraps receipts, delegations, and other governance artifacts for mesh transmission. Full JSON receipts (2-4 KB) don't fit a 500-byte packet, so `CompactReceipt` carries the essential fields. Since 2026-11 both `MeshEnvelope` and `CompactReceipt` serialise through hand-written impls as positional msgpack arrays with binary fields — `[type, sender:bin16, seq, ts, payload:bin, sig:bin64]`, and inside it `ch` as bin32, `sg` as bin64, the receipt id elided when it is `{prefix}-{content_hash}`. A signed execution receipt is 160 bytes compact and 254 enveloped (it was 346 and 559 in the named form), under `ENCRYPTED_MDU`. `ENVELOPE_OVERHEAD_MAX` (107) and `MAX_COMPACT_RECEIPT_SIZE` (`LINK_MDU − 107`) are the budget, pinned by tests. The pre-2026-11 named form is refused by name on receipt. `CompactDelegation` similarly compresses capability grants.

`MeshEnvelope` is the signed outer wrapper carrying envelope type, sender address, sequence number, timestamp, msgpack payload, and a 64-byte Ed25519 signature. Envelope types include Receipt, Delegation, PolicyAdvertisement, PolicyChunk, AuditChallenge, AuditResponse, AuditAttestation, ReputationSummary, and several others.

### transport.rs — Agent Transport Bridge

`MeshNode` is the high-level transport interface. It manages interfaces, peers, announced destinations, links, delegations, audit attestations, and reputation state. Key operations include `announce()` (a stamped Reticulum announce of `zeropoint.agent.receipts` carrying the capabilities envelope), `send_to_peer()` (identity-encrypted single packet, or over an active link), `initiate_link()` / `send_on_link()` / `close_link()`, `send_receipt()` and `broadcast_receipt()`, `send_delegation()`, `send_audit_challenge()` and `send_audit_response()`, `record_reputation_signal()` and `compute_peer_reputation()`, `broadcast_reputation_summary()`, `advertise_policies()` and `request_policies()`, and `establish_link()` for capability negotiation. The runtime drives the inbound half of the link handshake (`handle_link_request`, `handle_link_proof`, `handle_link_packet`).

### interface.rs — Physical Medium Abstraction

The `Interface` trait abstracts over physical media: `send()`, `recv()`, `is_online()`, `stats()`. `InterfaceType` covers LoRa (500 MTU, 5 kbps), WiFi (1500 MTU, 100 Mbps), HaLow, Ethernet, Serial, TcpTunnel, UdpBroadcast, and Loopback. `LoopbackInterface` (receives its own sends) and `PairInterface` (two ends of one wire, for two-runtime tests) are provided for testing.

### ifac.rs — Interface Access Codes

`RNS.Transport.handle_outgoing_ifac` / `handle_ifac`: join a Reticulum network that has a `network_name` and/or `passphrase`. The key is `HKDF(SHA256(SHA256(name)‖SHA256(pass)), salt = IFAC_SALT)`, the code is the tail of an Ed25519 signature over the packet, inserted after the header bytes with the rest masked; a packet with a bad or missing code is refused and counted (`InterfaceStats::ifac_violations`). `Ifac::derive`, `wrap`, `unwrap`; vector-pinned against the reference's own functions.

### resource.rs — Payloads Larger Than a Packet

`RNS.Resource` for one segment (up to 1 MiB − 1): the sender bz2-compresses when it helps, encrypts the stream under the link, cuts it into 464-byte parts and advertises `{t,d,n,h,r,o,i,l,q,f,m}`; the receiver requests parts by 4-byte map hash a window at a time (4, growing to 10), asks for hashmap updates past the first 74, reassembles, verifies `SHA256(data‖random_hash)` and proves with `SHA256(data‖hash)`. Pure state machines that return the packets to send; `MeshNode::send_resource` and `send_to_peer` (for anything over `LINK_MDU`) drive them. Vector-pinned against the reference's own `Resource` class and witnessed both ways against a stock `rnsd`.

### tcp.rs — HDLC over TCP

Bridges internet TCP to the mesh via Reticulum-compatible HDLC framing: `[FLAG(0x7E)] [escaped_data] [FLAG(0x7E)]`. Bytes 0x7E and 0x7D are escaped with XOR 0x20. `HdlcDecoder` is a stateful stream decoder that reassembles frames. `TcpServerInterface` and `TcpClientInterface` implement the `Interface` trait; `bind_with` / `connect_with` take an `Ifac` for networks with an access code.

### reputation.rs — Peer Trust Scoring

Multi-dimensional reputation scoring from governance evidence. `ReputationSignal` records a single evidence point in one of four categories: AuditAttestation, DelegationChain, PolicyCompliance, or ReceiptExchange, with Positive or Negative polarity.

`PeerReputation` is a per-peer ledger that accumulates signals (FIFO eviction at 100 per category). `compute_score()` produces a `ReputationScore` with an overall score (0.0–1.0), a `ReputationGrade` (Unknown, Poor, Fair, Good, Excellent), per-category breakdowns, and signal counts. Exponential time decay with a 30-day half-life favors recent evidence. Category weights are configurable (defaults: audit 0.35, policy 0.25, delegation 0.20, receipt 0.20).

### consensus.rs — Distributed Voting

Receipt-based multi-peer consensus. A `Proposal` is sent to designated voters with a threshold (Unanimous, Majority, or K-of-N). Each voter returns a `Vote` (accept or reject with reason). `ConsensusRound` tracks votes and evaluates the outcome.

### capability_exchange.rs — Link-Time Negotiation

Bilateral capability agreement when establishing a link. Each side presents a `CapabilityRequest` (what they want + what they offer) and a `CapabilityPolicy` (what they're willing to grant). The `negotiate()` function evaluates both directions and produces a `NegotiationResult` with grants for each side.

### policy_sync.rs — WASM Policy Propagation

Agents advertise available policy modules (`PolicyAdvertisement`), request specific modules by content hash (`PolicyPullRequest`), transfer WASM bytes in `CHUNK_DATA_SIZE` (205-byte) chunks (`PolicyChunk`, sized so a chunk envelope fits one link packet), and negotiate enforced policies via proposals and agreements.

### runtime.rs — Mesh Event Loop

`MeshRuntime` runs a background Tokio task that polls all attached interfaces, increments hops on receipt, handles announces (verify, register destination and identity), link requests, proofs and link packets, decrypts data addressed to our destination (identity- or link-encrypted), dispatches envelopes by type, and feeds a channel for pipeline consumption. Configurable poll interval (default 50ms) and batch size (default 100 packets per cycle). Each announce also teaches the path table (next hop, hops, interface; `PathEntry`), and `MeshNode::send_routed` inserts packets for destinations more than one hop away into transport as `HEADER_2 | TRANSPORT` toward the next hop, on the interface the path came from — witnessed across a two-`rnsd` relay. A completed resource is delivered into the same envelope path as link data. Each tick also runs the link watchdog. `RuntimeStats` counts links established, link errors, decrypt errors, keepalives sent, links gone stale and links timed out alongside envelopes (`zp mesh status` prints them).

### store.rs — SQLite Persistence

`MeshStore` provides durable storage for mesh state across restarts. Six tables: peers (identity + capabilities), reputation_signals, delegation_chains, audit_attestations, policy_agreements, and destination_stamps (the announce stamp, generated once). `open_memory()` for testing, `open(path)` for persistent storage. `MeshNode` integrates via `save_to_store()` and `load_from_store()`.

## Reticulum Conformance

The reference implementation (RNS, Python) is the specification. Two instruments keep this crate on it:

- `tests/rns_conformance.rs` — 17 cases against golden vectors in `tests/interop/rns-1.6.1-vectors.json`, generated from a headless `RNS.Reticulum` by `tests/interop/generate_vectors.py` with pinned keys, randomness and time. Identity hashes, name and destination hashes, header bytes, the announce (stamped and unstamped) reproduced byte-identical, stamp arithmetic, identity-encryption ciphertext, link id, link key, proof signature, RTT and link-data packets.
- `tests/rnsd_interop.rs` — a live `zp-mesh` node joining a stock `RNS.Reticulum` instance (`tests/interop/rns_peer.py`) over TCP: announces both ways (unstamped and stamped), identity-encrypted packets both ways, links both ways with identify, data over links both ways. `#[ignore]`d by default because it needs `python3` with `rns` on PATH: `cargo test -p zp-mesh --test rnsd_interop -- --ignored`.

What is not yet covered, with exits, is in `docs/design/RETICULUM-CONFORMANCE-2026-11.md` §6: payloads larger than one packet (envelope densification landed 2026-11-28, §6b; link lifecycle, IFAC, HEADER_2 origination and `Resource` landed 2026-11-29, §6c–f; multi-segment resources remain) and link-request stamps. Regenerate the vectors only when the reference version changes, and say which.
