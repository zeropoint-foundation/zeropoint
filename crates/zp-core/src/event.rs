//! Chain events as structured facts, not opaque strings.
//!
//! # What a chain event actually is
//!
//! `AuditAction::SystemEvent { event }` carries a string of the form
//!
//! ```text
//! <family> <payload>
//! ```
//!
//! where `<family>` is a colon-delimited identifier and `<payload>` is
//! free-form detail. 38 emitting families across the workspace use that
//! shape. Real examples, verbatim from the ALPHA chain:
//!
//! ```text
//! cognitive:initiative:warranted:timer warrant=none resolvable=false
//! chain:canary:missed chain_reader 1 probe_ms=8 probed_entries=100
//! invariant:vault_custody:verified severity=ok vault holds 176 secrets
//! regent:tool:completed:chain_query | success=true   (pre-2026-09-17)
//! regent:tool:completed:chain_query | result=ok output_bytes=1973
//! regent:tool:failed:propose | class=unknown_tool bytes=22
//! emission_coherence:summary {"cycle_id":"regent","finding_count":1}
//! ```
//!
//! # Why this exists
//!
//! Until now nothing parsed the payload. `zp_ontology::admission` split the
//! family off and discarded the rest; `zp_regent::context::GroundFinding`
//! hand-rolled a parser for one family. Across 856,611 receipts the substrate
//! has been emitting structured key-value facts about itself — `severity`,
//! `probe_ms`, `success`, `warrant`, `resolvable`, `violations`, `findings`,
//! `tokens_input` — and throwing every one of them away at the reader.
//!
//! That mattered concretely. `warrant=none resolvable=false` distinguishes
//! the Regent waking on a timer from the Regent waking because a declared
//! severity floor was crossed — 21,391 of the first against 4,261 of the
//! second on ALPHA — and it was found by accident while chasing an unrelated
//! matching bug. It is the only salience signal the substrate emits, and it
//! was invisible. There is no reason to assume it is the only one.
//!
//! # The parsing rule, and what it cannot do
//!
//! A value is a **single whitespace-delimited token**. Anything not part of a
//! `key=token` pair accumulates into `detail`, in order.
//!
//! This matches the convention emitters already follow — `severity=ok vault
//! holds 176 secrets` means severity is `ok` and the rest is prose, which is
//! exactly how `GroundFinding::parse` reads it.
//!
//! It is wrong for free-form values. `regent:arc:stalled cycles=3
//! progress=compact the chain down to the last 1000 entries` yields
//! `progress = "compact"` with the remainder in `detail`. That is a stated
//! limitation rather than a silent one: the value is not lost, it is in
//! `detail`, and no numeric or boolean attribute anyone would compute on has
//! this shape. A parser that guessed which values were free-form would be
//! confidently wrong instead of plainly incomplete.
//!
//! Parsing is lossless — see `parsing_preserves_every_token`. Every token of
//! the original except the `|` separator survives as the family, as part of
//! an attribute, or in `detail`. A reader that quietly dropped content would
//! be the same defect this module exists to remove.

use std::collections::BTreeMap;

/// A chain event split into the parts a consumer can reason about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventFacts<'a> {
    /// The colon-delimited identity: everything before the first whitespace.
    pub family: &'a str,
    /// `key=value` pairs found in the payload. Last occurrence of a repeated
    /// key wins — a duplicate is an emitter defect, and picking the last is
    /// at least deterministic.
    pub attrs: BTreeMap<&'a str, &'a str>,
    /// Everything else, in order: positional tokens, prose, JSON blobs.
    pub detail: String,
}

impl<'a> EventFacts<'a> {
    pub fn parse(event: &'a str) -> Self {
        let mut it = event.split_whitespace();
        let family = it.next().unwrap_or("");
        let mut attrs = BTreeMap::new();
        let mut detail_parts: Vec<&str> = Vec::new();

        // A JSON payload is one value, not a sequence of tokens. Once one
        // starts, everything after it is detail — splitting a blob on spaces
        // would manufacture nonsense keys from its contents.
        let mut in_json = false;

        for tok in it {
            if in_json {
                detail_parts.push(tok);
                continue;
            }
            if tok == "|" {
                continue; // separator punctuation, carries nothing
            }
            if tok.starts_with('{') || tok.starts_with('[') {
                in_json = true;
                detail_parts.push(tok);
                continue;
            }
            match split_attr(tok) {
                Some((k, v)) => {
                    attrs.insert(k, v);
                }
                None => detail_parts.push(tok),
            }
        }

        Self {
            family,
            attrs,
            detail: detail_parts.join(" "),
        }
    }

    pub fn get(&self, key: &str) -> Option<&'a str> {
        self.attrs.get(key).copied()
    }

    /// `true`/`false` only. Anything else is `None` rather than a guess —
    /// treating an unparseable value as `false` is how an alarm goes quiet.
    pub fn bool(&self, key: &str) -> Option<bool> {
        match self.get(key)? {
            "true" => Some(true),
            "false" => Some(false),
            _ => None,
        }
    }

    pub fn int(&self, key: &str) -> Option<i64> {
        self.get(key)?.parse().ok()
    }

    pub fn num(&self, key: &str) -> Option<f64> {
        self.get(key)?.parse().ok()
    }
}

/// A token is an attribute iff it starts with an identifier followed by `=`.
///
/// Requiring the identifier shape stops prose from becoming keys: in
/// `progress=compact the chain down`, `the` and `chain` are not attributes,
/// and `a=b=c` yields key `a` with value `b=c` rather than being split twice.
fn split_attr(tok: &str) -> Option<(&str, &str)> {
    let eq = tok.find('=')?;
    let (k, v) = tok.split_at(eq);
    if k.is_empty() {
        return None;
    }
    let mut chars = k.chars();
    let first = chars.next()?;
    if !(first.is_ascii_alphabetic() || first == '_') {
        return None;
    }
    if !chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.' || c == '-') {
        return None;
    }
    Some((k, &v[1..]))
}

/// The identity half of a chain event: everything before the first whitespace.
///
/// Kept as a free function because callers that only need to classify a
/// receipt should not have to build the whole fact set.
pub fn event_family(event: &str) -> &str {
    match event.find(char::is_whitespace) {
        Some(i) => &event[..i],
        None => event,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Verbatim strings from the ALPHA chain, 2026-09-08.
    const REAL: &[&str] = &[
        "cognitive:initiative:warranted source=timer warrant=none resolvable=false",
        "chain:canary:missed chain_reader 1 probe_ms=8 probed_entries=100",
        "invariant:vault_custody:verified severity=ok vault holds 176 secrets",
        "regent:tool:completed:chain_query | success=true",
        "regent:tool:refused:unsigned | tool=browser_use",
        "regent:arc:stalled cycles=3 progress=compact the chain down to the last 1000 entries",
        "emission_coherence:summary {\"cycle_id\":\"regent\",\"finding_count\":1}",
        "system:startup version=0.1.0 pid=4242 port=17010",
        "chain:canary",
    ];

    #[test]
    fn family_is_everything_before_the_first_whitespace() {
        assert_eq!(event_family("chain:canary:missed"), "chain:canary:missed");
        assert_eq!(
            event_family("chain:canary:missed reader 1"),
            "chain:canary:missed"
        );
        assert_eq!(event_family(""), "");
        for e in REAL {
            assert_eq!(EventFacts::parse(e).family, event_family(e));
        }
    }

    #[test]
    fn the_salience_signal_is_readable() {
        // The reason this module exists.
        let f = EventFacts::parse(
            "cognitive:initiative:warranted source=timer warrant=none resolvable=false",
        );
        assert_eq!(f.get("source"), Some("timer"));
        assert_eq!(f.get("warrant"), Some("none"));
        assert_eq!(f.bool("resolvable"), Some(false));
    }

    #[test]
    fn numbers_and_positional_tokens_coexist() {
        let f =
            EventFacts::parse("chain:canary:missed chain_reader 1 probe_ms=8 probed_entries=100");
        assert_eq!(f.int("probe_ms"), Some(8));
        assert_eq!(f.int("probed_entries"), Some(100));
        assert_eq!(f.detail, "chain_reader 1");
    }

    #[test]
    fn a_value_is_one_token_and_the_prose_is_detail() {
        // Matches GroundFinding::parse's reading of the same family.
        let f = EventFacts::parse(
            "invariant:vault_custody:verified severity=ok vault holds 176 secrets",
        );
        assert_eq!(f.get("severity"), Some("ok"));
        assert_eq!(f.detail, "vault holds 176 secrets");
    }

    #[test]
    fn free_form_values_are_truncated_and_the_rest_is_kept() {
        // The stated limitation, pinned so it stays stated. `progress` is
        // prose; nothing computes on it, and the text is not lost.
        let f = EventFacts::parse(
            "regent:arc:stalled cycles=3 progress=compact the chain down to the last 1000 entries",
        );
        assert_eq!(f.int("cycles"), Some(3));
        assert_eq!(f.get("progress"), Some("compact"));
        assert_eq!(f.detail, "the chain down to the last 1000 entries");
    }

    #[test]
    fn the_outcome_families_parse() {
        // The shapes `zp-server` emits from 2026-09-17 per
        // OUTCOME-RECORDING-2026-09 §5. The `success=true` fixture above is
        // kept as the historical spelling: it is verbatim chain content and
        // stays parseable, which is what forward-only means for a reader.
        let ok =
            EventFacts::parse("regent:tool:completed:chain_query | result=ok output_bytes=1973");
        assert_eq!(ok.family, "regent:tool:completed:chain_query");
        assert_eq!(ok.get("result"), Some("ok"));
        assert_eq!(ok.int("output_bytes"), Some(1973));

        let failed = EventFacts::parse("regent:tool:failed:propose | class=unknown_tool bytes=22");
        assert_eq!(failed.family, "regent:tool:failed:propose");
        assert_eq!(failed.get("class"), Some("unknown_tool"));
        assert_eq!(failed.int("bytes"), Some(22));
        assert_eq!(failed.detail, "");
    }

    #[test]
    fn pipes_are_punctuation_and_json_is_one_blob() {
        let f = EventFacts::parse("regent:tool:completed:chain_query | success=true");
        assert_eq!(f.bool("success"), Some(true));
        assert_eq!(f.detail, "");

        let f = EventFacts::parse("emission_coherence:summary {\"cycle_id\":\"regent\"}");
        assert!(f.attrs.is_empty(), "JSON must not be split into keys");
        assert_eq!(f.detail, "{\"cycle_id\":\"regent\"}");
    }

    #[test]
    fn prose_never_becomes_a_key() {
        let f = EventFacts::parse("some:family the quick brown fox");
        assert!(f.attrs.is_empty());
        assert_eq!(f.detail, "the quick brown fox");
        // An `=` inside a value does not split twice.
        let f = EventFacts::parse("some:family url=http://x/?a=b");
        assert_eq!(f.get("url"), Some("http://x/?a=b"));
    }

    #[test]
    fn unparseable_values_are_none_not_a_default() {
        // Reading a malformed value as `false` or `0` is how an alarm goes
        // quiet without anyone deciding it should.
        let f = EventFacts::parse("some:family success=maybe count=lots");
        assert_eq!(f.bool("success"), None);
        assert_eq!(f.int("count"), None);
        assert_eq!(f.get("success"), Some("maybe"));
    }

    #[test]
    fn parsing_preserves_every_token() {
        // Losslessness. A reader that silently drops content is the defect
        // this module was built to remove; it should not introduce one.
        for e in REAL {
            let f = EventFacts::parse(e);
            let mut seen: Vec<String> = vec![f.family.to_string()];
            for (k, v) in &f.attrs {
                seen.push(format!("{k}={v}"));
            }
            seen.extend(f.detail.split_whitespace().map(str::to_string));
            for tok in e.split_whitespace() {
                if tok == "|" {
                    continue; // separator, deliberately dropped
                }
                let kept = seen.iter().any(|s| s == tok)
                    // free-form values survive split across attr and detail
                    || f.attrs.iter().any(|(k, v)| tok == format!("{k}={v}"))
                    || f.detail.contains(tok);
                assert!(kept, "token {tok:?} was lost parsing {e:?}");
            }
        }
    }
}
