//! Discipline: every key in `admission.toml` must be able to match a real event.
//!
//! # Why
//!
//! A chain event is `<family> <payload>` — a colon-delimited family followed
//! by free-form detail. 38 emitting families across the workspace use that
//! shape, and `zp_regent::context` parses it deliberately
//! (`invariant:<name>:<verdict> severity=<sev> <detail>`).
//!
//! `zp_ontology::admission::disposition` classifies on the family alone, via
//! `event_family` — everything up to the first whitespace. So a table key
//! containing whitespace can never match anything, ever. It is not a rule
//! with no traffic; it is a rule with no reachable input, and it will sit in
//! the table looking like a decision that was made.
//!
//! This is not hypothetical. The first version of `disposition` matched
//! against the whole event string, and `cognitive:initiative:warranted` — a
//! `[founds]` key, emitted 25,652+ times on ALPHA — matched zero of them,
//! because every emission appended ` source=… warrant=… resolvable=…`. The
//! census built to find the problem then reported the key as *absent from the
//! chain*, which was false in the direction that hides the bug: it read an
//! unreachable rule as an aspirational one. Nobody would have looked again.
//!
//! The inverse pin — "events must not contain whitespace" — would be wrong.
//! It would fail 38 emitters and contradict a documented format. Payload
//! after the family is correct; a key that pretends payload is identity is
//! not.
//!
//! `zp-ontology`'s own `keys_are_whitespace_free` is the runtime companion,
//! the same pairing `no_serde_preserve_order` has with
//! `canonical::tests::preserve_order_not_enabled`. This is the source-level
//! half: the property cannot be broken in the table itself.

use zp_discipline::Discipline;

#[test]
fn no_admission_key_contains_whitespace() {
    Discipline::new("no_admission_key_contains_whitespace")
        .cite_invariant("MODEL-ADMISSION-PIPELINE §10.6 (producer-consumer agreement)")
        .rationale(
            "disposition() matches on the event family — everything before the first \
             whitespace — so a table key containing whitespace can never match any \
             event. It reads as a decision that was made and is a rule with no \
             reachable input.",
        )
        .scan_extensions(&["toml"])
        .restrict_to_paths(&["crates/zp-ontology/admission.toml"])
        // A key is a quoted string at the start of a line, before `=`. Catch
        // any whitespace inside the quotes.
        .forbid_pattern(r#"^\s*"[^"]*\s[^"]*"\s*="#)
        .skip_lines_containing("#")
        .assert();
}
