//! Discipline: the structural invariants of egress governance stay true.
//!
//! # Why
//!
//! `docs/design/EGRESS-GOVERNANCE-2026-11.md` Phase 4. Phases 1–3 closed
//! three routes by which a model's tool call could reach a host the operator
//! did not permit: an `ApiCall` with no destination rule, a redirect the HTTP
//! client followed after a single gate evaluation, and a sandboxed child with
//! unenforced `NetConnect`. Each fix is one or two lines that a refactor can
//! undo without any test noticing behaviourally — the effect-observing tests
//! in `zp-host/tests/egress.rs` and `execution-engine/tests/egress_proxy.rs`
//! exercise today's call paths, not tomorrow's. These pins hold the shape.
//!
//! # The invariants
//!
//! 1. `send_http` builds its client with `redirect::Policy::none()`, and its
//!    only caller is `gated_send`. A second caller would be an ungated send;
//!    a default client would follow redirects after one evaluation.
//! 2. The host paths that build a `PolicyContext` from a request carry the
//!    request's `origin_model` through — never a literal `None` — so per-model
//!    overrides bind on direct HTTP, redirect hops, and tunnels.
//! 3. `EgressRule` is in the default rule set, after the constitutional rules
//!    and before `DefaultAllowRule`.
//! 4. The macOS seatbelt profile denies network before the (conditional)
//!    proxy-port allow, and opens no network unconditionally. Seatbelt is
//!    last-match-wins; reversing the order would open everything.
//! 5. `SandboxConfig::default()` turns OS isolation on for macOS and Linux
//!    and sets `require_os_egress_enforcement: true`; its serde default is
//!    `true` too. Flipping either makes granted network advisory again.
//! 6. The server's gate is built from `EgressPolicy::resolve(...)` — the
//!    operator's egress.toml — never from the bare default constructors.
//! 7. The host-firewall backstop files in `docs/design/` (Little Snitch
//!    `.lsrules`, plain blocklist) name exactly `BUILTIN_DENYLIST`.
//! 8. The Regent's `browser_use` gates each navigation (`goto_url`'s URL and
//!    the `js` action's focused-tab URL) through `gate_browser_navigation`.
//!
//! # Blind-spot guard
//!
//! Every check first asserts it located its anchor (the function, the rule
//! list, the profile literal). A renamed function fails here loudly instead
//! of passing silently with nothing scanned.
//!
//! # What it cannot catch
//!
//! Textual. A send path built from a helper this file does not know about,
//! or a profile assembled elsewhere, is outside its view. The ratchet in
//! `no_new_ungoverned_http_clients.rs` covers new HTTP clients; review covers
//! the rest.

use std::path::Path;
use zp_discipline::workspace_root;

fn read(rel: &str) -> String {
    let p = workspace_root().join(rel);
    std::fs::read_to_string(&p)
        .unwrap_or_else(|e| panic!("egress pin: cannot read {}: {e}", p.display()))
}

/// The body of the first `fn <name>` (sync or async, any visibility) in
/// `src`: from the signature to the matching closing brace. Brace counting
/// ignores braces inside string literals and `//` comments, which is enough
/// for the files this pin reads.
fn fn_body<'a>(src: &'a str, name: &str, file: &str) -> &'a str {
    let needle = format!("fn {name}(");
    let start = src.find(&needle).unwrap_or_else(|| {
        panic!("egress pin: `fn {name}` not found in {file} — renamed? teach this pin")
    });
    let open = start
        + src[start..]
            .find('{')
            .unwrap_or_else(|| panic!("egress pin: `fn {name}` in {file} has no body"));
    let bytes = src.as_bytes();
    let (mut depth, mut i) = (0i32, open);
    let (mut in_str, mut in_line_comment) = (false, false);
    while i < bytes.len() {
        let c = bytes[i];
        if in_line_comment {
            if c == b'\n' {
                in_line_comment = false;
            }
        } else if in_str {
            if c == b'\\' {
                i += 1;
            } else if c == b'"' {
                in_str = false;
            }
        } else if c == b'/' && bytes.get(i + 1) == Some(&b'/') {
            in_line_comment = true;
        } else if c == b'"' {
            in_str = true;
        } else if c == b'{' {
            depth += 1;
        } else if c == b'}' {
            depth -= 1;
            if depth == 0 {
                return &src[start..=i];
            }
        }
        i += 1;
    }
    panic!("egress pin: unbalanced braces scanning `fn {name}` in {file}");
}

/// Strip `//` comments so prose mentioning a pattern does not satisfy or
/// violate a check.
fn code_only(s: &str) -> String {
    s.lines()
        .map(|l| match l.find("//") {
            Some(i) => &l[..i],
            None => l,
        })
        .collect::<Vec<_>>()
        .join("\n")
}

// ── 1. send_http never follows redirects; only gated_send calls it ─────────

#[test]
fn send_http_follows_no_redirects_and_has_one_caller() {
    const FILE: &str = "crates/zp-host/src/system.rs";
    let src = read(FILE);

    let send = code_only(fn_body(&src, "send_http", FILE));
    assert!(
        send.contains("Client::builder()"),
        "egress pin: send_http no longer builds a reqwest client via Client::builder() — \
         the check below would pass vacuously; teach this pin the new construction"
    );
    assert!(
        send.contains("redirect(reqwest::redirect::Policy::none())"),
        "egress pin: send_http must build its client with \
         .redirect(reqwest::redirect::Policy::none()). With reqwest's default policy the \
         client follows up to 10 redirects after a single gate evaluation \
         (EGRESS-GOVERNANCE-2026-11 §4.3)."
    );
    assert!(
        !send.contains("Client::new()"),
        "egress pin: send_http must not fall back to a default Client (Client-new) — it follows redirects"
    );

    let code = code_only(&src);
    let callers = code.matches("Self::send_http(").count();
    let gated = code_only(fn_body(&src, "gated_send", FILE));
    assert_eq!(
        callers, 1,
        "egress pin: send_http must have exactly one caller (gated_send); found {callers}. \
         Any other caller sends without re-gating redirect hops."
    );
    assert!(
        gated.contains("Self::send_http("),
        "egress pin: the one send_http caller must be gated_send"
    );

    for f in ["http_request", "http_request_streaming"] {
        let body = code_only(fn_body(&src, f, FILE));
        assert!(
            body.contains("gated_send("),
            "egress pin: {f} must route through gated_send"
        );
    }
}

// ── 2. origin_model is carried, not reset, on host egress paths ────────────

#[test]
fn host_egress_paths_carry_origin_model() {
    const FILE: &str = "crates/zp-host/src/system.rs";
    let src = read(FILE);
    for f in ["gated_send", "open_tunnel"] {
        let body = code_only(fn_body(&src, f, FILE));
        assert!(
            body.contains("origin_model:"),
            "egress pin: {f} builds no PolicyContext with origin_model — anchor lost?"
        );
        assert!(
            !body.contains("origin_model: None"),
            "egress pin: {f} sets origin_model: None. It must carry the request's \
             origin_model so per-model egress overrides apply (EGRESS-GOVERNANCE §6)."
        );
    }
}

// ── 3. EgressRule sits in the default rules, before DefaultAllow ───────────

#[test]
fn egress_rule_is_in_default_rules_before_default_allow() {
    const FILE: &str = "crates/zp-policy/src/engine.rs";
    let src = read(FILE);

    let defaults = code_only(fn_body(&src, "default_rules", FILE));
    assert!(
        defaults.contains("rules_with_egress("),
        "egress pin: default_rules must build its list via rules_with_egress so the \
         default engine carries an EgressRule"
    );

    let rules = code_only(fn_body(&src, "rules_with_egress", FILE));
    let at = |needle: &str| {
        rules
            .find(needle)
            .unwrap_or_else(|| panic!("egress pin: `{needle}` not found in rules_with_egress"))
    };
    let harm = at("HarmPrincipleRule::new()");
    let sovereignty = at("SovereigntyRule::new()");
    let egress = at("EgressRule::new(");
    let default_allow = at("DefaultAllowRule");
    assert!(
        harm < egress && sovereignty < egress,
        "egress pin: EgressRule must follow the constitutional rules"
    );
    assert!(
        egress < default_allow,
        "egress pin: EgressRule must precede DefaultAllowRule"
    );
}

// ── 4. Seatbelt: deny network before the conditional proxy-port allow ──────

#[test]
fn seatbelt_profile_denies_network_before_any_allow() {
    const FILE: &str = "crates/execution-engine/src/sandbox.rs";
    let src = read(FILE);
    let wrapper = fn_body(&src, "build_sandbox_wrapper", FILE);

    let macos_at = wrapper
        .find("#[cfg(target_os = \"macos\")]\n    {")
        .expect("egress pin: macOS branch of build_sandbox_wrapper not found");
    let macos = &wrapper[macos_at..];
    let lit_start = macos
        .find("r#\"(version 1)")
        .expect("egress pin: seatbelt profile literal not found in the macOS branch");
    let lit_end = lit_start
        + macos[lit_start..]
            .find("\"#")
            .expect("egress pin: seatbelt profile literal unterminated");
    let profile = &macos[lit_start..lit_end];

    let pos = |needle: &str| {
        profile
            .find(needle)
            .unwrap_or_else(|| panic!("egress pin: seatbelt profile lacks `{needle}`"))
    };
    let deny_net = pos("(deny network*)");
    let first_slot = pos("{}");
    assert!(
        deny_net < first_slot,
        "egress pin: (deny network*) must precede the network_rule slot. Seatbelt is \
         last-match-wins; the proxy-port allow has to come after the deny."
    );
    assert!(
        !profile.contains("(allow network"),
        "egress pin: the profile literal opens network unconditionally. Network allows \
         belong only in network_rule, emitted when an egress proxy exists."
    );

    let rule = code_only(macos);
    assert!(
        rule.contains("network-outbound (remote tcp"),
        "egress pin: the conditional proxy-port rule is gone from the macOS branch"
    );

    // Linux branch keeps the network namespace.
    assert!(
        wrapper.contains("\"--net\""),
        "egress pin: the Linux branch no longer passes --net to unshare"
    );
}

// ── Anchor self-check: the files exist where this pin expects ──────────────

#[test]
fn sandbox_defaults_enforce_isolation_and_egress() {
    let file = "crates/execution-engine/src/sandbox.rs";
    let src = read(file);
    let code = code_only(&src);
    let body = fn_body(&code, "default", file);
    assert!(
        body.contains(r#"use_os_isolation: cfg!(any(target_os = "linux", target_os = "macos"))"#),
        "egress pin: SandboxConfig::default() must enable OS isolation on macOS and Linux"
    );
    assert!(
        body.contains("require_os_egress_enforcement: true"),
        "egress pin: SandboxConfig::default() must require OS egress enforcement"
    );
    assert!(
        code.contains(r#"#[serde(default = "default_true")]"#)
            && code.contains("fn default_true() -> bool"),
        "egress pin: require_os_egress_enforcement must deserialize to true when absent"
    );
}

#[test]
fn server_gate_uses_the_operators_egress_policy() {
    let file = "crates/zp-server/src/lib.rs";
    let code = code_only(&read(file));
    assert!(
        code.contains("zp_policy::EgressPolicy::resolve(Some(&config.home_dir))"),
        "egress pin: zp-server must resolve the operator egress policy at boot"
    );
    for bare in ["GovernanceGate::new(&identity", "PolicyEngine::with_wasm("] {
        assert!(
            !code.contains(bare),
            "egress pin: `{bare}` builds the server gate with the default egress \
             policy and ignores egress.toml; use with_egress_policy / with_egress"
        );
    }
}

#[test]
fn firewall_backstop_matches_builtin_denylist() {
    let code = code_only(&read("crates/zp-policy/src/egress.rs"));
    let decl = code
        .find("pub const BUILTIN_DENYLIST: &[&str] = &[")
        .expect("egress pin: BUILTIN_DENYLIST declaration not found");
    let list = &code[decl..];
    let list = &list[list.find("= &[").unwrap() + 4..list.find("];").unwrap()];
    let mut builtin: Vec<String> = list
        .split(',')
        .map(|s| s.trim().trim_matches('"').to_string())
        .filter(|s| !s.is_empty())
        .collect();
    builtin.sort();
    assert!(
        !builtin.is_empty(),
        "egress pin: BUILTIN_DENYLIST parsed empty"
    );

    let mut plain: Vec<String> = read("docs/design/zeropoint-egress-blocklist.txt")
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(str::to_string)
        .collect();
    plain.sort();
    assert_eq!(
        plain, builtin,
        "egress pin: zeropoint-egress-blocklist.txt drifted from BUILTIN_DENYLIST"
    );

    // Textual, like the rest of this file: the deny rule's
    // "remote-domains": [ ... ] array. One deny rule is expected.
    let ls = read("docs/design/zeropoint-egress.lsrules");
    assert!(
        ls.contains(r#""action": "deny""#) && ls.contains(r#""process": "any""#),
        "egress pin: zeropoint-egress.lsrules must hold a deny rule for any process"
    );
    let at = ls
        .find(r#""remote-domains""#)
        .expect("egress pin: lsrules has no remote-domains");
    let arr = &ls[at..];
    let arr = &arr[arr.find('[').unwrap() + 1..arr.find(']').unwrap()];
    let mut domains: Vec<String> = arr
        .split(',')
        .map(|s| s.trim().trim_matches('"').to_string())
        .filter(|s| !s.is_empty())
        .collect();
    domains.sort();
    assert_eq!(
        domains, builtin,
        "egress pin: zeropoint-egress.lsrules drifted from BUILTIN_DENYLIST"
    );
}

#[test]
fn regent_browser_navigation_is_gated() {
    let file = "crates/zp-server/src/regent.rs";
    let code = code_only(&read(file));
    let helper = fn_body(&code, "gate_browser_navigation", file);
    assert!(
        helper.contains("ActionType::ApiCall") && helper.contains("seal_or_refuse"),
        "egress pin: gate_browser_navigation must evaluate an ApiCall and seal it"
    );
    let arm = code
        .find("\"browser_use\" =>")
        .expect("egress pin: browser_use dispatch arm not found");
    let calls = code[arm..].matches("self.gate_browser_navigation(").count();
    assert!(
        calls >= 2,
        "egress pin: browser_use must gate both goto_url and js navigations (found {calls})"
    );
}

#[test]
fn pin_anchors_exist() {
    for f in [
        "crates/zp-host/src/system.rs",
        "crates/zp-policy/src/engine.rs",
        "crates/zp-policy/src/egress.rs",
        "crates/execution-engine/src/sandbox.rs",
    ] {
        assert!(
            Path::new(&workspace_root().join(f)).is_file(),
            "egress pin: expected {f}"
        );
    }
}
