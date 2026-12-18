//! Discipline: nothing outside the dispatch layer may construct an attestation.
//!
//! # Why
//!
//! The substrate records acts two ways. `act:attested:*` means it dispatched
//! the act and observed the outcome. `act:testified:*` means an actor said so
//! and nothing checked. Both belong on the chain — an external agent that
//! edits files leaves no trace otherwise, and on 2026-09-09 this substrate
//! held 862,000 receipts about its own heartbeat and none about the two days
//! it was repaired.
//!
//! But a corpus where a claim is indistinguishable from an observation reads
//! as evidence and is not. This substrate draws that line everywhere else —
//! derived versus declared, measured versus asserted — and blurring it in the
//! record of acts would be the same defect in the place it would matter most.
//!
//! `Act::attested` requires the dispatch receipt id, so attestation is not
//! constructible by a caller who does not hold one. That is the primary
//! guarantee and it is structural. This pin is the source-level companion:
//! it keeps the constructor out of the HTTP and CLI surfaces entirely, so
//! nobody can arrange to have a receipt id to hand and call it anyway.
//!
//! If a future dispatch path in zp-server legitimately needs to attest, it
//! should live in the tool-dispatch module and this pin should be narrowed to
//! name it — deliberately, in a commit that says so, rather than by the pin
//! quietly not covering it.

use zp_discipline::Discipline;

#[test]
fn attestation_is_not_constructible_from_a_request_handler() {
    Discipline::new("attestation_is_not_constructible_from_a_request_handler")
        .cite_invariant("P9 (the system acts, the operator signs) — provenance edition")
        .rationale(
            "Act::attested asserts the substrate observed an act. Reachable from an HTTP \
             handler or the CLI, it would let a caller claim first-hand knowledge the \
             substrate does not have, and testimony would become indistinguishable from \
             observation in the one record where the difference is the point.",
        )
        .scan_extensions(&["rs"])
        .restrict_to_paths(&["crates/zp-server/src/lib.rs", "crates/zp-cli/src/main.rs"])
        .forbid_pattern(r"Act::attested")
        .skip_lines_containing("//")
        .assert();
}
