//! Discipline: every `dispatch_tool` arm that touches `params` validates it,
//! through an idiom this pin can name.
//!
//! # Why
//!
//! `tool_contracts_are_enforced_on_dispatch` pins that the declared contract
//! is *checked* before routing. It says nothing about whether a given arm's
//! declaration and its reads agree, and nothing at all about arms that read
//! `params` without a declaration. Both gaps are the shape of the six defects
//! recorded in `docs/design/SEAM-VERIFICATION-GAP-2026-10.md`: a component
//! that works, a seam nobody checks.
//!
//! D3 (2026-09-28) was the first gap. `self_configure` declared `model` and
//! the handler read `model`, so the pair agreed — but every other surface
//! taught `reasoning_model`, and a call using that name was refused by the
//! contract as unknown. The fix widened both at once. Nothing would have
//! caught them drifting apart.
//!
//! The second gap was found building this pin, 2026-10-15. An earlier draft
//! classified arms by searching their span for `params.get("…")` and for
//! `self.dispatch_*(params)`. It reported seventeen arms: six contracted and
//! agreeing, eight taking no parameters, three delegating to typed parsers.
//! The count of eight was wrong. `model_evaluate` hands `params` whole across
//! a crate boundary —
//! `zp_regent::evaluation::dispatch_model_evaluate(&self.inference, params, …)`
//! — which matches neither pattern, so an arm that reads a required `model`
//! and an optional `collapse` was counted as reading nothing. The draft pin
//! passed. That is the failure mode this arc has produced three times now:
//! a check whose blind spot is invisible because the blind spot is green.
//!
//! So the classification here is exhaustive rather than enumerative. The
//! question asked of each arm is first "does its span mention `params` at
//! all", and only then "by which idiom". An arm that mentions `params` and
//! matches no idiom fails this pin. A new way of reaching parameters cannot
//! be added silently; it has to be taught to this file, which is the point.
//!
//! The three idioms:
//!
//!   1. *Name-plucking* — `params.get("x")` in the arm itself. These must
//!      have a `TOOL_PARAMS` entry, and the plucked names must equal
//!      required ∪ optional exactly. Surplus declaration means a caller is
//!      taught a knob that does nothing; surplus reads mean a correctly-named
//!      call is refused as unknown. D3 was the second.
//!
//!   2. *Handing `params` to a validator* — `f(params)` or `f(…, params, …)`.
//!      These are not required to declare a contract: the callee validates by
//!      construction, refusing a missing or wrong-shaped field with
//!      `RegentError::Rejected` and naming it. Declaring the same field names
//!      a second time in `TOOL_PARAMS` would fork the facts, which is the
//!      disease rather than the cure. What this pin requires instead is that
//!      the callee is findable and that it does refuse — a parser that fills
//!      defaults with `unwrap_or` in place of refusing is the same no-op
//!      branch wearing a type.
//!
//!   3. *Not touching `params`* — nothing required.
//!
//! # Residue
//!
//! Idiom 2 arms are checked for presence, not for surplus. A call carrying
//! `{"model": "…", "temperture": 0.5}` reaches `dispatch_model_evaluate`,
//! satisfies its required field, and has the misspelled knob dropped without
//! a word — the silent-drop half of D3, still open on that path. Closing it
//! means deriving the contract from the parser rather than declaring it
//! beside the parser; that is nominated as a successor action, not smuggled
//! in here.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

const SERVER_REGENT: &str = "crates/zp-server/src/regent.rs";

/// Body of `dispatch_tool`'s `match tool` block, brace-bounded.
///
/// Bounded by counting braces rather than by searching for the closing
/// indentation: an earlier draft took the last arm's span to the end of the
/// file and attributed `chart_generate`'s parameters to `substrate_validate`.
fn match_body(text: &str) -> &str {
    let fn_at = text
        .find("async fn dispatch_tool(")
        .expect("ServerIntentExecutor::dispatch_tool should exist in zp-server/src/regent.rs");
    let match_at = fn_at
        + text[fn_at..]
            .find("\n        match tool {")
            .expect("dispatch_tool should route on `match tool`");
    let start = match_at + "\n        match tool {".len();
    let mut depth = 1usize;
    let bytes = text.as_bytes();
    let mut i = start;
    while depth > 0 {
        assert!(i < bytes.len(), "`match tool` block is not brace-balanced");
        match bytes[i] {
            b'{' => depth += 1,
            b'}' => depth -= 1,
            _ => {}
        }
        i += 1;
    }
    &text[start..i - 1]
}

/// `("name", span)` for each arm head sitting at the match's own indentation.
fn arms(body: &str) -> Vec<(String, &str)> {
    let mut heads: Vec<(String, usize)> = Vec::new();
    for (offset, line) in line_offsets(body) {
        let Some(rest) = line.strip_prefix("            \"") else {
            continue;
        };
        let Some(end) = rest.find('"') else { continue };
        let name = &rest[..end];
        if !rest[end..]
            .trim_start_matches('"')
            .trim_start()
            .starts_with("=>")
        {
            continue;
        }
        if name.is_empty() || !name.bytes().all(|b| b.is_ascii_lowercase() || b == b'_') {
            continue;
        }
        heads.push((name.to_string(), offset));
    }
    let mut out = Vec::with_capacity(heads.len());
    for (k, (name, start)) in heads.iter().enumerate() {
        let end = heads.get(k + 1).map_or(body.len(), |h| h.1);
        out.push((name.clone(), &body[*start..end]));
    }
    out
}

fn line_offsets(s: &str) -> Vec<(usize, &str)> {
    let mut out = Vec::new();
    let mut at = 0usize;
    for line in s.split_inclusive('\n') {
        out.push((at, line.trim_end_matches('\n')));
        at += line.len();
    }
    out
}

/// Names plucked by `params.get("…")` inside this span.
fn plucked(span: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let mut rest = span;
    while let Some(at) = rest.find("params") {
        rest = &rest[at + "params".len()..];
        let tail = rest.trim_start();
        let Some(tail) = tail.strip_prefix('.') else {
            continue;
        };
        let tail = tail.trim_start();
        let Some(tail) = tail.strip_prefix("get(") else {
            continue;
        };
        let tail = tail.trim_start();
        let Some(tail) = tail.strip_prefix('"') else {
            continue;
        };
        if let Some(end) = tail.find('"') {
            out.insert(tail[..end].to_string());
        }
    }
    out
}

/// Callee paths handed `params` as a whole argument, e.g. `f(params)` or
/// `zp_regent::evaluation::f(&self.inference, params, …)`.
///
/// Found by walking backwards from each bare `params` argument to the call's
/// opening paren, so an argument in any position is seen. `params.get` and
/// `&params["x"]` are not whole-argument uses and are skipped.
fn handed_to(span: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let bytes = span.as_bytes();
    let mut i = 0usize;
    while let Some(at) = span[i..].find("params") {
        let at = i + at;
        i = at + "params".len();
        let before = span[..at].chars().last().unwrap_or(' ');
        if before.is_alphanumeric() || before == '_' {
            continue;
        }
        let after = span[i..].trim_start().chars().next().unwrap_or(' ');
        if after == '.' || after == '[' {
            continue;
        }
        // Walk back to the enclosing open paren at depth zero.
        let mut depth = 0i32;
        let mut j = at;
        let open = loop {
            if j == 0 {
                break None;
            }
            j -= 1;
            match bytes[j] {
                b')' | b']' | b'}' => depth += 1,
                b'(' if depth == 0 => break Some(j),
                b'(' | b'[' | b'{' => depth -= 1,
                b';' if depth == 0 => break None,
                _ => {}
            }
        };
        let Some(open) = open else { continue };
        let head: String = span[..open]
            .chars()
            .rev()
            .take_while(|c| c.is_alphanumeric() || *c == '_' || *c == ':' || *c == '.')
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect();
        let head = head.trim_start_matches('.').to_string();
        if !head.is_empty() {
            out.insert(head);
        }
    }
    out
}

/// Resolve a callee path to the file that defines it.
///
/// `self.f` / `Self::f` / bare `f` live in `zp-server/src/regent.rs`;
/// `crate::m::f` in `zp-server/src/m.rs`; `zp_x::m::f` in `zp-x/src/m.rs`.
fn callee_source(root: &Path, path: &str) -> Option<(PathBuf, String)> {
    let path = path
        .trim_start_matches("self.")
        .trim_start_matches("Self::");
    let segs: Vec<&str> = path.split("::").filter(|s| !s.is_empty()).collect();
    let (name, mods) = segs.split_last()?;
    if mods.is_empty() {
        return Some((root.join(SERVER_REGENT), name.to_string()));
    }
    let (crate_seg, rest) = mods.split_first()?;
    let dir = if *crate_seg == "crate" {
        root.join("crates/zp-server/src")
    } else if let Some(stripped) = crate_seg.strip_prefix("zp_") {
        root.join(format!("crates/zp-{}/src", stripped.replace('_', "-")))
    } else {
        return None;
    };
    if rest.is_empty() {
        return Some((dir.join("lib.rs"), name.to_string()));
    }
    let mut file = dir;
    for seg in &rest[..rest.len() - 1] {
        file = file.join(seg);
    }
    let last = rest[rest.len() - 1];
    let flat = file.join(format!("{last}.rs"));
    let nested = file.join(last).join("mod.rs");
    let chosen = if flat.exists() { flat } else { nested };
    Some((chosen, name.to_string()))
}

/// The body of `fn <name>` in `text`, brace-bounded from its first `{`.
fn fn_body(text: &str, name: &str) -> Option<String> {
    let needle = format!("fn {name}(");
    let at = text.find(&needle)?;
    let open = at + text[at..].find('{')?;
    let bytes = text.as_bytes();
    let mut depth = 0i32;
    let mut i = open;
    loop {
        if i >= bytes.len() {
            return None;
        }
        match bytes[i] {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return Some(text[open..=i].to_string());
                }
            }
            _ => {}
        }
        i += 1;
    }
}

/// `TOOL_PARAMS` as `(tool, required ∪ optional)`.
fn declared(text: &str) -> Vec<(String, BTreeSet<String>)> {
    let at = text
        .find("const TOOL_PARAMS:")
        .expect("TOOL_PARAMS should be declared in zp-server/src/regent.rs");
    // `= &[` and not the first `[`: the first one opens the *type*
    // annotation, `&[(&str, &[&str], &[&str])]`. Bounding that instead of the
    // value parses an empty table, every contracted tool then reads as
    // undeclared, and the pin fails with six fabricated findings. Caught
    // 2026-10-15 by running this algorithm against the real file before
    // trusting it.
    let open = at
        + text[at..]
            .find("= &[")
            .expect("TOOL_PARAMS should be initialised with `= &[`")
        + "= &".len();
    let bytes = text.as_bytes();
    let mut depth = 0i32;
    let mut i = open;
    let close = loop {
        match bytes[i] {
            b'[' => depth += 1,
            b']' => {
                depth -= 1;
                if depth == 0 {
                    break i;
                }
            }
            _ => {}
        }
        i += 1;
    };
    let table = &text[open + 1..close];
    // Entries are `( "tool", &[..], &[..] )`, so every quoted string in an
    // entry after the first is a parameter name.
    let mut out: Vec<(String, BTreeSet<String>)> = Vec::new();
    let mut strings: Vec<String> = Vec::new();
    let mut depth = 0i32;
    let mut chars = table.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    let (tool, params) = strings.split_first().map_or_else(
                        || (String::new(), BTreeSet::new()),
                        |(t, rest)| (t.clone(), rest.iter().cloned().collect()),
                    );
                    if !tool.is_empty() {
                        out.push((tool, params));
                    }
                    strings.clear();
                }
            }
            '"' => {
                let mut s = String::new();
                while let Some(c) = chars.next() {
                    if c == '"' {
                        break;
                    }
                    if c == '\\' {
                        chars.next();
                        continue;
                    }
                    s.push(c);
                }
                strings.push(s);
            }
            '/' => {
                // Skip `//` comments: they carry quoted parameter names in prose.
                if chars.peek() == Some(&'/') {
                    for c in chars.by_ref() {
                        if c == '\n' {
                            break;
                        }
                    }
                }
            }
            _ => {}
        }
    }
    out
}

/// Names of `parse_*` functions called in this body.
fn parse_hops(body: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let mut rest = body;
    while let Some(at) = rest.find("parse_") {
        let before = rest[..at].chars().last().unwrap_or(' ');
        rest = &rest[at..];
        let name: String = rest
            .chars()
            .take_while(|c| c.is_alphanumeric() || *c == '_')
            .collect();
        rest = &rest[name.len()..];
        if !(before.is_alphanumeric() || before == '_') && rest.starts_with('(') {
            out.insert(name);
        }
    }
    out
}

#[test]
fn every_dispatch_arm_that_reads_params_validates_them() {
    let root = zp_discipline::workspace_root();
    let src = root.join(SERVER_REGENT);
    let text =
        std::fs::read_to_string(&src).unwrap_or_else(|e| panic!("read {}: {e}", src.display()));

    let body = match_body(&text);
    let arms = arms(body);

    // Fail-green guard. Every classifying check in this arc that broke, broke
    // by matching nothing and reporting agreement. If the arm extractor stops
    // finding arms, or stops finding ones known to be there, that is a broken
    // pin and not a clean dispatcher.
    assert!(
        arms.len() >= 15,
        "found only {} arms in `match tool` — the extractor is broken, not the \
         dispatcher. This pin reported agreement across an arm it could not see \
         once already (2026-10-15, `model_evaluate`); a shrinking arm count is \
         the same failure arriving earlier.",
        arms.len()
    );
    for known in [
        "self_configure",
        "model_evaluate",
        "chart_generate",
        "chain_query",
    ] {
        assert!(
            arms.iter().any(|(n, _)| n == known),
            "arm `{known}` was not found by the extractor. Either it was renamed \
             — in which case update this list — or the extractor's shape \
             assumption no longer holds and every result below is unreliable."
        );
    }

    let table = declared(&text);
    let mut unseen: BTreeSet<String> = table.iter().map(|(t, _)| t.clone()).collect();
    let mut problems: Vec<String> = Vec::new();
    let mut tally = (0usize, 0usize, 0usize);

    for (tool, span) in &arms {
        unseen.remove(tool);
        let plucks = plucked(span);
        let handed = handed_to(span);
        let touches = span.contains("params");
        let decl = table.iter().find(|(t, _)| t == tool).map(|(_, p)| p);

        if !touches {
            tally.2 += 1;
            if let Some(decl) = decl {
                if !decl.is_empty() {
                    problems.push(format!(
                        "`{tool}` declares {decl:?} in TOOL_PARAMS but its arm never \
                         mentions `params`. A caller taught those names sends them and \
                         nothing reads them."
                    ));
                }
            }
            continue;
        }

        if !plucks.is_empty() {
            tally.0 += 1;
            match decl {
                None => problems.push(format!(
                    "`{tool}` reads {plucks:?} out of `params` but declares no \
                     TOOL_PARAMS entry, so the contract check before the match skips \
                     it entirely. A call that misspells any of those names reaches \
                     this arm and takes the absent-parameter path."
                )),
                Some(decl) if decl != &plucks => {
                    let undeclared: Vec<_> = plucks.difference(decl).collect();
                    let unread: Vec<_> = decl.difference(&plucks).collect();
                    problems.push(format!(
                        "`{tool}`: contract and reads disagree. Read but not declared: \
                         {undeclared:?} — a correctly-named call carrying these is \
                         refused as unknown, which is D3 (2026-09-28). Declared but \
                         not read: {unread:?} — a caller is taught a knob that does \
                         nothing."
                    ));
                }
                Some(_) => {}
            }
            continue;
        }

        if !handed.is_empty() {
            tally.1 += 1;
            for callee in &handed {
                let Some((file, name)) = callee_source(&root, callee) else {
                    problems.push(format!(
                        "`{tool}` hands `params` to `{callee}`, whose defining file this \
                         pin cannot resolve. Unresolvable means unchecked: teach \
                         `callee_source` the path shape rather than leaving the arm \
                         silently trusted."
                    ));
                    continue;
                };
                let Ok(callee_text) = std::fs::read_to_string(&file) else {
                    problems.push(format!(
                        "`{tool}` hands `params` to `{callee}`, resolved to {} — which \
                         does not read.",
                        file.display()
                    ));
                    continue;
                };
                let Some(body) = fn_body(&callee_text, &name) else {
                    problems.push(format!(
                        "`{tool}` hands `params` to `{callee}`, but `fn {name}` was not \
                         found in {}.",
                        file.display()
                    ));
                    continue;
                };
                // One hop, because a thin arm helper delegates its validation to
                // a typed parser: `dispatch_chart_generate` is three lines and
                // `parse_chart_spec` does the refusing. The hop reads *that
                // function's* body. An earlier draft asked whether the file
                // contained `Rejected` anywhere, which is satisfied by any
                // unrelated parser in the same module — mutating
                // `parse_chart_spec`'s refusals to `Execution` left the pin
                // green. A looseness that survives the mutation it was written
                // to catch is worse than no check, since it also reports safety.
                let refuses = body.contains("RegentError::Rejected")
                    || parse_hops(&body)
                        .iter()
                        .filter_map(|hop| fn_body(&callee_text, hop))
                        .any(|hop_body| hop_body.contains("RegentError::Rejected"));
                if !refuses {
                    problems.push(format!(
                        "`{tool}` hands `params` to `{callee}` and declares no contract, \
                         which is only sound if `{name}` refuses malformed input. It \
                         contains no `RegentError::Rejected`. A callee that fills \
                         defaults instead of refusing is the no-op branch of 2026-08-04 \
                         wearing a type."
                    ));
                }
            }
            continue;
        }

        problems.push(format!(
            "`{tool}` mentions `params` but matches no recognized idiom — neither \
             `params.get(\"…\")` in the arm nor handing `params` to a validating \
             callee. This is the case that must not pass quietly: an arm reading \
             parameters by an idiom this pin cannot see is classified as reading \
             none, which is how `model_evaluate` went uncounted on 2026-10-15. \
             Either route it through an existing idiom or teach this file the new one."
        ));
    }

    for orphan in &unseen {
        problems.push(format!(
            "TOOL_PARAMS declares `{orphan}`, which has no arm in `match tool`. The \
             contract check will refuse malformed calls to a tool that cannot be \
             reached, and the tool list teaches a capability that does not dispatch."
        ));
    }

    assert!(
        problems.is_empty(),
        "dispatch arms and their parameter contracts disagree \
         ({} name-plucking, {} delegating, {} parameter-free of {} arms):\n\n  - {}\n\n\
         See docs/design/SEAM-VERIFICATION-GAP-2026-10.md §5.1.",
        tally.0,
        tally.1,
        tally.2,
        arms.len(),
        problems.join("\n  - ")
    );
}
