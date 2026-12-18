//! Discipline: a gate decision MUST NOT be appended to the chain by hand.
//! Pre-effect gate appends route through the crate's canonical
//! seal-or-refuse boundary.
//!
//! # Why
//!
//! `docs/design/HOST-BROKER-2026-08.md` §1: a process running agent-directed
//! code "cannot cause a host effect … except by asking a process it does not
//! control, which records the request in the chain **before the effect
//! occurs** and **refuses if the chain cannot record it**." §1 names the
//! failure mode precisely — failing *open* is "the effect happens and no
//! verifiable record of it exists."
//!
//! The refusal half is the part that rots quietly. Appending is visible in
//! review; *not refusing when the append failed* is a missing `return` that
//! looks like working code and produces no symptom until the chain is
//! already unwritable — at which point the effects are happening unrecorded,
//! which is the only state the invariant exists to prevent.
//!
//! # What this pin actually catches
//!
//! The literal form `append(gate_result` — a gate decision handed straight
//! to an `AuditStore`. What it enforces is narrower than "gate appends are
//! correct": the append happens in exactly one place, and that place is
//! covered by a test asserting a refused seal writes nothing
//! (`zp_server::chain_seal::tests::readonly_store_refuses_and_writes_nothing`).
//! Correctness lives in the helper; this pin keeps callers from
//! reimplementing it.
//!
//! # What it cannot catch — stated so nobody reads the green as more
//!
//! 1. **Control flow.** It cannot check that the caller `return`s on
//!    failure. The broken form and the fixed form differ only by a `return`
//!    on the following line, which no regex over a single line can see.
//! 2. **A call rustfmt split across lines.** `Discipline` matches line by
//!    line, so `audit.append(\n    gate_result.unsealed.clone(),\n)` never
//!    matches — `\s*` does not cross a newline. A long enough receiver name
//!    is enough to trigger that formatting. The obvious fix, pinning the
//!    continuation line `^\s*gate_result\.unsealed`, is not available:
//!    both *correct* call sites pass `gate_result.unsealed.clone(),` on its
//!    own line, so that pattern fires on the fixed form and not the broken
//!    one. Pinning it would invert the pin.
//!
//! What this leaves is a pin that catches the careless restatement and
//! misses the deliberate or the unlucky one. That is worth having and is
//! not worth mistaking for a proof. The effect-level guarantee is P1b's
//! `fail_closed` test, which is still open.
//!
//! Note also that this pin carries **no `skip_lines_containing("//")`**,
//! unlike most pins in this directory. Prose quoting the forbidden form is
//! rare enough here that the allowlist on `crates/zp-discipline/tests/`
//! covers it, and the skip would otherwise exempt any real call site that
//! happened to carry a trailing comment.
//!
//! # History (the reason this is a pin and not a convention)
//!
//! `zp_host::system::SystemHostContext::seal_or_refuse` held this discipline
//! from the day it was written: *"an effect the chain cannot record is an
//! effect this crate will not perform."* `zp-server` had no equivalent, and
//! both of its pre-effect append sites — the Regent's tool dispatch
//! (`regent.rs`) and the inference proxy (`proxy.rs`) — open-coded the lock,
//! the append and the two failure branches. Both swallowed the
//! rejected-append case and dispatched anyway.
//!
//! They were fixed on 2026-09-16, separately and by hand, in two different
//! shapes. That is the drift this pin closes: not the bug, which is already
//! fixed, but the *third* site written the same way next quarter.
//!
//! # Scope
//!
//! Pre-effect appends only. Sites that record an effect which has already
//! occurred (`proxy.rs`'s forward-failed and `ApiCallProxied` receipts) can
//! refuse nothing, take no `gate_result`, and are deliberately outside this
//! pin. They are tracked under `HOST-BROKER` §10 as a separate class.
//!
//! # Allowlist
//!
//! - `crates/zp-server/src/chain_seal.rs` — the canonical site. Note it does
//!   not in fact match the pattern (it takes an already-extracted
//!   `UnsealedEntry`, not a `gate_result`); the entry is here so that the
//!   canonical path stays sanctioned if its signature changes.
//! - `crates/zp-host/src/` — holds the same discipline through its own
//!   `seal_or_refuse`. Matches nothing today, for the same reason.
//! - `crates/zp-discipline/tests/` — pin files quote forbidden forms in
//!   prose and in their own declarations.
//!
//! This pin lands **green with an empty violation set**, which is the
//! intended shape: there is nowhere left for it to fire except a new site.

use zp_discipline::Discipline;

#[test]
fn gate_receipts_must_route_through_the_canonical_seal() {
    Discipline::new("gate_receipts_must_route_through_chain_seal")
        .cite_invariant(
            "HOST-BROKER-2026-08 §1 — record before the effect; refuse if the chain cannot record",
        )
        .rationale(
            "A hand-rolled gate append is two failure branches (poisoned \
             lock, rejected append) that each have to remember to return \
             before the effect. Both zp-server sites forgot, in different \
             ways, and were fixed separately. zp_server::chain_seal::\
             seal_or_refuse is the single boundary: it logs at error, returns \
             SealFailure on every path that wrote nothing, and carries the \
             test asserting a refused seal appends no entry. Route new gate \
             appends through it rather than restating it.",
        )
        // Reference form: `audit.append(gate_result.unsealed.clone())`,
        // `store.append(gate_result.unsealed.clone())`.
        .forbid_pattern(r"append\(\s*gate_result")
        // ── Canonical sites ───────────────────────────────────────────────
        .allow_path("crates/zp-server/src/chain_seal.rs")
        .allow_path("crates/zp-host/src/")
        // ── Pin files quote forbidden forms in prose ──────────────────────
        .allow_path("crates/zp-discipline/tests/")
        // No line-skips: see the module doc. The allowlist above already
        // covers this pin's own prose, and a `//` skip would exempt a real
        // call site carrying a trailing comment.
        .assert();
}
