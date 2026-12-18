//! Discipline: the declared parameter contract is checked where the tool is
//! actually reached, not only where a signature is requested.
//!
//! # Why
//!
//! `DelegationSummary::params_violation` was added on 2026-08-04 after the
//! compose tier produced `self_configure {"config": "…"}` — a payload living
//! entirely inside a field the tool does not have. Granting it would have
//! reached the no-parameters branch, returned the current configuration and
//! reported success while recording nothing.
//!
//! The check landed on one path. Until 2026-09-29 it had exactly one call
//! site, `compose_proposal` in `zp-regent`, which builds
//! `Intent::RequestApproval`. The direct `Intent::Execute` path runs through
//! `ServerIntentExecutor::dispatch_tool` and checked nothing, so the same payload was
//! refused by name when the Regent asked for a signature and silently
//! swallowed when she executed directly.
//!
//! That asymmetry ran along the authority boundary the wrong way: the path
//! requiring an operator signature was defended, and the path that does not
//! was open. Observed 2026-09-28 —
//! `self_configure {"reasoning_model": "qwen3.8:27b-mlx"}` changed nothing,
//! wrote no receipt, and was reported to the operator as a completed
//! reconfiguration. Recorded in
//! `docs/design/CONFABULATED-TOOL-DISPATCH-2026-09.md` §2b.
//!
//! This pin is positive rather than forbidding, so it does not use
//! `Discipline`'s forbid-pattern scanner: it asserts the check is *present*
//! in `dispatch_tool`'s preamble, ahead of the `match tool` that routes to
//! the arms. A refactor that moves the guard below the match, or drops it,
//! fails here with this citation rather than silently restoring the 2026-08-04
//! failure mode.
//!
//! Locating the file: via `zp_discipline::workspace_root()` rather than this
//! crate's own `CARGO_MANIFEST_DIR`. `no_build_time_paths_at_runtime` ratchets
//! on the number of exempted build-time-path sites, and that function already
//! holds the one exemption — a second copy here would grow the ratchet to buy
//! nothing.

#[test]
fn dispatch_tool_checks_the_contract_before_routing() {
    let src = zp_discipline::workspace_root().join("crates/zp-server/src/regent.rs");

    let text =
        std::fs::read_to_string(&src).unwrap_or_else(|e| panic!("read {}: {e}", src.display()));

    let fn_at = text
        .find("async fn dispatch_tool(")
        .expect("ServerIntentExecutor::dispatch_tool should exist in zp-server/src/regent.rs");
    let body = &text[fn_at..];

    let match_at = body
        .find("\n        match tool {")
        .expect("dispatch_tool should route on `match tool`");
    let preamble = &body[..match_at];

    assert!(
        preamble.contains("params_violation"),
        "dispatch_tool routes to its tool arms without checking the declared \
         parameter contract. A call naming a parameter the tool cannot read \
         then reaches a no-op branch and is reported as a success — the \
         2026-08-04 failure, reproduced 2026-09-28. Call \
         `DelegationSummary::contract_only(..).params_violation(..)` against \
         TOOL_PARAMS before the match, and return `RegentError::Rejected`. \
         See CONFABULATED-TOOL-DISPATCH-2026-09 §2b."
    );

    assert!(
        preamble.contains("RegentError::Rejected"),
        "dispatch_tool checks the contract but does not refuse with \
         `RegentError::Rejected`. That variant exists for precisely this case \
         — nothing was attempted, so nothing failed, and the fix is a \
         different call rather than a retry. Reporting it as `Execution` puts \
         a malformed call in the same bucket as a poisoned lock."
    );
}
