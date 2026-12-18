//! Discipline: no *new* `reqwest::Client` outside the host boundary.
//!
//! # Why
//!
//! `docs/design/EGRESS-GOVERNANCE-2026-11.md` §6. Every outbound HTTP call
//! that goes through `zp_host::HostContext::http_request*` is evaluated by
//! the gate (destination policy, per-hop redirect gating, model overrides)
//! and receipted. A `reqwest::Client` constructed anywhere else is a second
//! door: whatever it sends is not on the chain and is not subject to the
//! egress policy. The Qwen 3.8 observations that motivated the egress work
//! are precisely requests that would slip through such a door.
//!
//! # What this pin is — a ratchet, not a verdict
//!
//! On 2026-11-15 there were ~50 construction sites outside `zp-host`,
//! grouped below. Each is either (a) the inference path itself — ZP calling
//! the model, which is the governed *subject*, not an agent effect; (b) a
//! CLI or heartbeat talking to ZP's own loopback server; or (c) a
//! deliberately ungoverned infrastructure client (OTS anchoring, pricing
//! lookups). Routing all of them through the host boundary is work for a
//! later pass, and some of them should stay as they are. This pin does not
//! decide that. It freezes the **set of files** that may construct a client,
//! so the next ungoverned fetch cannot be added by accident. Removing a file
//! from the allowlist when it is cleaned up is the ratchet tightening.
//!
//! # What it cannot catch
//!
//! * A client built from a re-exported alias, a wrapper function, or
//!   `hyper` directly. Line-based regex; the usual caveat.
//! * A *new* `reqwest::Client` inside an already-allowlisted file. The
//!   allowlist is per file, not per site. Review has to carry that.
//!
//! # Scope
//!
//! `crates/**/*.rs` excluding this file and the allowlist below.

use zp_discipline::Discipline;

#[test]
fn no_new_ungoverned_http_clients() {
    Discipline::new("no_new_ungoverned_http_clients")
        .cite_invariant("EGRESS-GOVERNANCE-2026-11 §6 (governed fetch)")
        .rationale(
            "Outbound HTTP that bypasses zp_host::HostContext is not gated, \
             not receipted, and not subject to the egress policy. Construct \
             requests as zp_host::HttpRequest and send them through the host \
             boundary. If a client genuinely must exist outside it, add the \
             file here with a one-line justification — that is the review.",
        )
        .forbid_pattern(r"\breqwest::Client::(new|builder)\s*\(")
        .forbid_pattern(r"\breqwest::ClientBuilder::new\s*\(")
        .skip_lines_containing("forbid_pattern")
        .skip_lines_containing("//")
        // ── The boundary itself ──────────────────────────────────────────
        .allow_path("crates/zp-host/src/system.rs")
        // ── (a) Inference plumbing. Audited 2026-11-15: no file here sends
        //        to a cloud provider ungated. Upstream inference leaves via
        //        zp-server/proxy.rs → state.host.http_request (gated,
        //        receipted, egress policy). The Regent posts to that proxy
        //        on loopback; the remaining clients here list or poll local
        //        Ollama (/api/tags, /api/ps). zp-llm/anthropic.rs is the one
        //        direct cloud client and is unused by the server path. ─────
        .allow_path("crates/zp-llm/src/providers/proxy.rs")
        .allow_path("crates/zp-llm/src/providers/anthropic.rs")
        .allow_path("crates/zp-regent/src/inference.rs")
        .allow_path("crates/zp-regent/src/evaluation.rs")
        .allow_path("crates/zp-regent/src/awareness.rs")
        .allow_path("crates/zp-server/src/proxy.rs")
        // ── (b) ZP talking to its own loopback server / tools ────────────
        .allow_path("crates/zp-cli/src/main.rs")
        .allow_path("crates/zp-cli/src/commands.rs")
        .allow_path("crates/zp-server/src/lib.rs")
        .allow_path("crates/zp-server/src/heartbeat.rs")
        .allow_path("crates/zp-server/src/lease_heartbeat.rs")
        .allow_path("crates/zp-server/src/tool_ports.rs")
        .allow_path("crates/zp-server/src/governed_launch.rs")
        .allow_path("crates/zp-server/src/onboard/verify.rs")
        .allow_path("crates/zp-server/src/onboard/detect.rs")
        // ── (c) Operator-initiated infrastructure, deliberately outside the
        //        gate: provider key validation, pricing refresh, OTS
        //        anchoring (and the CLI's onboarding checks in (b)). Fixed,
        //        operator-chosen hosts; no model chooses or reaches them.
        //        `zp egress reconcile` lists them as known infrastructure
        //        rather than findings. ───────────────────────────────────
        .allow_path("crates/zp-anchor-ots/src/lib.rs")
        .allow_path("crates/zp-engine/src/validate.rs")
        .allow_path("crates/zp-engine/src/pricing.rs")
        // ── Tests and the excluded reference demo ────────────────────────
        .allow_path("crates/zp-hardening-tests/tests/")
        .allow_path("crates/trust-triangle/")
        .allow_path("crates/zp-discipline/tests/no_new_ungoverned_http_clients.rs")
        .assert();
}
