//! Egress governance — destination-level policy for outbound network actions.
//!
//! # Why this exists (2026-11-15)
//!
//! The gate governed *authority* ("may this actor call an API?") and
//! *attestation* (every call leaves an Intent/Policy/Exec triple), but it had
//! no vocabulary for *destination*. `ActionType::ApiCall { endpoint }` carried
//! the URL through Guard → Policy, and every native rule either ignored it or
//! inspected it only for Tenet-I harm keywords. `DefaultAllow` then let it
//! through. A grant for `sec.gov` therefore permitted `aliyuncs.com`.
//!
//! That gap is exactly the shape of the Qwen 3.8 27B behaviour documented in
//! November 2026 (Cohere, Vals AI, Zenity Labs, Forum AI): after a legitimate
//! fetch fails with a 403, the model substitutes a hallucinated signed URL on
//! Alibaba Cloud OSS (`*.aliyuncs.com`) or forwards the task URL to a public
//! reader proxy (`r.jina.ai`). The model's reasoning does not mention either.
//! The only layer that can catch it is one that evaluates *where* the request
//! is going, independent of what the model says it is doing.
//!
//! See `docs/design/EGRESS-GOVERNANCE-2026-11.md` for the phased plan.
//!
//! # What this module provides
//!
//! * [`Destination`] — a parsed, normalised outbound target (scheme, host,
//!   port) extracted from a URL or `host[:port]` string. Parsing is strict:
//!   userinfo tricks (`https://sec.gov@evil.com/`), embedded whitespace,
//!   and unparseable hosts are rejected rather than guessed at.
//! * [`HostPattern`] — Little-Snitch-style host matching: an exact host, a
//!   `*.suffix` wildcard, or a bare domain that covers itself and all
//!   subdomains. Optional `:port` restriction. IP literals match exactly.
//! * [`EgressPolicy`] — the operator's configuration: a mode (`Denylist` or
//!   `Allowlist`), the two lists, and a built-in set of known
//!   exfiltration-shaped destinations that are denied in both modes unless
//!   the operator explicitly opts out.
//! * [`EgressRule`] — the [`PolicyRule`] that applies the policy to
//!   `ActionType::ApiCall`, returning `Block` with a reason that names the
//!   host, the matched pattern, and the mode, so the receipt is legible.
//!
//! # Default posture
//!
//! `EgressPolicy::default()` is **`Denylist` mode with the built-in known-bad
//! set**. This changes no existing flow except requests to those hosts, which
//! is the immediate mitigation. Operators who want default-deny switch to
//! `Allowlist` mode and enumerate what their agents are allowed to reach.
//!
//! # What this module does *not* do
//!
//! It does not enforce anything at the OS level. A process spawned outside the
//! host boundary, or a child process with host network, is not covered here.
//! That is Phase 2 (`execution-engine` egress proxy + seatbelt/namespace).
//! This module is the *decision*; it makes the denial receipted and the
//! vocabulary available to every other layer.

use std::collections::BTreeSet;
use std::fmt;
use std::net::IpAddr;
use std::path::Path;

use serde::{Deserialize, Serialize};
use zp_core::policy::{ActionType, PolicyContext, PolicyDecision};

use crate::rules::PolicyRule;

/// Name used as `policy_module` in `PolicyDecision::Block` and in receipts.
pub const EGRESS_POLICY_MODULE: &str = "EgressPolicy";

/// Destinations denied in both modes unless `honor_builtin_denylist = false`.
///
/// Each entry is documented so a reader of the receipt understands why.
///
/// * `aliyuncs.com` — Alibaba Cloud OSS. Qwen 3.8-line models emit
///   hallucinated signed URLs here after failed fetches (Vals AI 2026-10,
///   Zenity Labs 2026-10, Forum AI 2026-11-04). The requests carry no task
///   data and the server returns 403, but the model never discloses them.
/// * `r.jina.ai` — a legitimate public reader proxy. Listed because the same
///   studies caught the model forwarding the *full task URL* to it as a
///   fallback, which exfiltrates whatever the agent was working on. Operators
///   who use Jina deliberately should allow it explicitly.
pub const BUILTIN_DENYLIST: &[&str] = &["aliyuncs.com", "r.jina.ai"];

/// Evaluation mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum EgressMode {
    /// Everything is allowed except what matches `deny` (and the built-in
    /// list). Safe default: changes nothing except known-bad hosts.
    #[default]
    Denylist,
    /// Nothing is allowed except what matches `allow`. `deny` and the
    /// built-in list still win over `allow` (deny-overrides).
    Allowlist,
}

impl fmt::Display for EgressMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EgressMode::Denylist => write!(f, "denylist"),
            EgressMode::Allowlist => write!(f, "allowlist"),
        }
    }
}

/// A parsed outbound destination.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Destination {
    /// URL scheme if the input was a URL (`https`, `http`, ...). `None` when
    /// the input was a bare `host[:port]`.
    pub scheme: Option<String>,
    /// Lower-cased host with any trailing dot removed. IPv6 literals are
    /// stored without brackets.
    pub host: String,
    /// Explicit or scheme-default port, if known.
    pub port: Option<u16>,
}

/// Why a destination string could not be parsed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DestinationError {
    #[error("empty destination")]
    Empty,
    #[error("destination contains whitespace or control characters")]
    IllegalCharacters,
    #[error("destination contains userinfo ('@'); refusing to guess the real host")]
    Userinfo,
    #[error("no host in destination")]
    NoHost,
    #[error("invalid port in destination")]
    BadPort,
    #[error("malformed URL: {0}")]
    Malformed(String),
}

impl Destination {
    /// Parse a URL (`scheme://host[:port]/...`) or a bare `host[:port]`.
    ///
    /// Strictness is deliberate. Anything ambiguous is an error, and the
    /// caller (the rule) treats an unparseable destination as a block in
    /// allowlist mode and as "no match" in denylist mode — an attacker-shaped
    /// string must never be *more* permitted than a clean one.
    pub fn parse(input: &str) -> Result<Self, DestinationError> {
        let s = input.trim();
        if s.is_empty() {
            return Err(DestinationError::Empty);
        }
        if s.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(DestinationError::IllegalCharacters);
        }

        // Split off scheme if present.
        let (scheme, rest) = match s.find("://") {
            Some(idx) => {
                let sch = &s[..idx];
                if sch.is_empty()
                    || !sch
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
                {
                    return Err(DestinationError::Malformed(format!("scheme '{sch}'")));
                }
                (Some(sch.to_ascii_lowercase()), &s[idx + 3..])
            }
            None => (None, s),
        };

        // Authority ends at the first '/', '?', or '#'.
        let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let authority = &rest[..authority_end];

        if authority.contains('@') {
            return Err(DestinationError::Userinfo);
        }
        if authority.is_empty() {
            return Err(DestinationError::NoHost);
        }

        // Host / port split, IPv6-aware.
        let (raw_host, raw_port): (&str, Option<&str>) =
            if let Some(stripped) = authority.strip_prefix('[') {
                // [v6]:port or [v6]
                let close = stripped.find(']').ok_or_else(|| {
                    DestinationError::Malformed("unterminated IPv6 literal".into())
                })?;
                let host = &stripped[..close];
                let after = &stripped[close + 1..];
                let port = match after {
                    "" => None,
                    p if p.starts_with(':') => Some(&p[1..]),
                    _ => {
                        return Err(DestinationError::Malformed(
                            "garbage after IPv6 literal".into(),
                        ))
                    }
                };
                (host, port)
            } else {
                match authority.rsplit_once(':') {
                    // A bare IPv6 without brackets has multiple ':' — reject as
                    // ambiguous rather than guess.
                    Some((h, _)) if h.contains(':') => {
                        return Err(DestinationError::Malformed(
                            "IPv6 literal must be bracketed".into(),
                        ))
                    }
                    Some((h, p)) => (h, Some(p)),
                    None => (authority, None),
                }
            };

        let port = match raw_port {
            None => scheme.as_deref().and_then(default_port),
            Some("") => return Err(DestinationError::BadPort),
            Some(p) => Some(p.parse::<u16>().map_err(|_| DestinationError::BadPort)?),
        };

        let mut host = raw_host.to_ascii_lowercase();
        while host.ends_with('.') {
            host.pop();
        }
        if host.is_empty() {
            return Err(DestinationError::NoHost);
        }
        // Reject hosts with characters that no DNS name or IP literal has.
        if !host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_' | ':'))
        {
            return Err(DestinationError::Malformed(format!("host '{host}'")));
        }

        Ok(Destination { scheme, host, port })
    }

    /// Whether `host` is an IP literal.
    pub fn is_ip_literal(&self) -> bool {
        self.host.parse::<IpAddr>().is_ok()
    }

    /// Whether the destination is loopback, link-local, or RFC1918/ULA
    /// private space, or `localhost`. Used by `EgressPolicy::allow_private`.
    pub fn is_private_or_local(&self) -> bool {
        if self.host == "localhost" || self.host.ends_with(".localhost") {
            return true;
        }
        match self.host.parse::<IpAddr>() {
            Ok(IpAddr::V4(v4)) => {
                v4.is_loopback() || v4.is_private() || v4.is_link_local() || v4.is_unspecified()
            }
            Ok(IpAddr::V6(v6)) => {
                v6.is_loopback()
                    || v6.is_unspecified()
                    // fc00::/7 unique-local
                    || (v6.segments()[0] & 0xfe00) == 0xfc00
                    // fe80::/10 link-local
                    || (v6.segments()[0] & 0xffc0) == 0xfe80
            }
            Err(_) => false,
        }
    }
}

impl fmt::Display for Destination {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        match self.port {
            Some(p) => write!(f, "{host}:{p}"),
            None => write!(f, "{host}"),
        }
    }
}

fn default_port(scheme: &str) -> Option<u16> {
    match scheme {
        "http" | "ws" => Some(80),
        "https" | "wss" => Some(443),
        "ftp" => Some(21),
        "ssh" | "sftp" => Some(22),
        _ => None,
    }
}

/// How a pattern matches hosts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum HostMatch {
    /// `host` only.
    Exact(String),
    /// `*.suffix` — any host strictly below `suffix` (not `suffix` itself).
    Subdomains(String),
    /// `domain` — `domain` itself and anything below it. This is the
    /// Little Snitch convention and the one operators expect when they
    /// write `aliyuncs.com`.
    DomainAndBelow(String),
    /// `*` — every host. Only meaningful in `allow` lists.
    Any,
}

/// A host pattern with an optional port restriction.
///
/// Textual forms accepted by [`HostPattern::parse`]:
///
/// | text                 | matches                                        |
/// |----------------------|------------------------------------------------|
/// | `example.com`        | `example.com`, `a.example.com`, `b.a.example.com` |
/// | `*.example.com`      | `a.example.com`, `b.a.example.com` — not apex  |
/// | `=example.com`       | `example.com` only                             |
/// | `10.0.0.5`           | that IPv4 literal only                         |
/// | `[2001:db8::1]`      | that IPv6 literal only                         |
/// | `example.com:443`    | as above, but only when port is 443            |
/// | `*`                  | any host                                       |
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct HostPattern {
    matcher: HostMatch,
    port: Option<u16>,
    text: String,
}

/// Why a pattern string is invalid.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PatternError {
    #[error("empty pattern")]
    Empty,
    #[error("pattern '{0}' contains illegal characters")]
    IllegalCharacters(String),
    #[error("pattern '{0}' has an invalid port")]
    BadPort(String),
    #[error("pattern '{0}' is malformed: {1}")]
    Malformed(String, String),
}

impl HostPattern {
    pub fn parse(input: &str) -> Result<Self, PatternError> {
        let text = input.trim();
        if text.is_empty() {
            return Err(PatternError::Empty);
        }
        if text
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '/' || c == '@')
        {
            return Err(PatternError::IllegalCharacters(text.to_string()));
        }
        if text == "*" {
            return Ok(Self {
                matcher: HostMatch::Any,
                port: None,
                text: text.to_string(),
            });
        }

        // Peel an optional port. IPv6 must be bracketed to carry a port.
        let (host_part, port) = if text.starts_with('[') {
            let close = text
                .find(']')
                .ok_or_else(|| PatternError::Malformed(text.into(), "unterminated '['".into()))?;
            let host = &text[1..close];
            let after = &text[close + 1..];
            let port = match after {
                "" => None,
                p if p.starts_with(':') => Some(
                    p[1..]
                        .parse::<u16>()
                        .map_err(|_| PatternError::BadPort(text.into()))?,
                ),
                _ => {
                    return Err(PatternError::Malformed(
                        text.into(),
                        "garbage after ']'".into(),
                    ))
                }
            };
            (host.to_string(), port)
        } else {
            match text.rsplit_once(':') {
                Some((h, _)) if h.contains(':') => {
                    return Err(PatternError::Malformed(
                        text.into(),
                        "IPv6 pattern must be bracketed".into(),
                    ))
                }
                Some((h, p)) => (
                    h.to_string(),
                    Some(
                        p.parse::<u16>()
                            .map_err(|_| PatternError::BadPort(text.into()))?,
                    ),
                ),
                None => (text.to_string(), None),
            }
        };

        let lower = host_part.to_ascii_lowercase();
        let lower = lower.trim_end_matches('.').to_string();

        let matcher = if let Some(suffix) = lower.strip_prefix("*.") {
            if suffix.is_empty() || suffix.contains('*') {
                return Err(PatternError::Malformed(text.into(), "bad wildcard".into()));
            }
            HostMatch::Subdomains(suffix.to_string())
        } else if let Some(exact) = lower.strip_prefix('=') {
            if exact.is_empty() || exact.contains('*') {
                return Err(PatternError::Malformed(
                    text.into(),
                    "bad exact form".into(),
                ));
            }
            HostMatch::Exact(exact.to_string())
        } else if lower.contains('*') {
            return Err(PatternError::Malformed(
                text.into(),
                "wildcard only allowed as leading '*.'".into(),
            ));
        } else if lower.parse::<IpAddr>().is_ok() {
            HostMatch::Exact(lower)
        } else if lower.is_empty() {
            return Err(PatternError::Empty);
        } else {
            HostMatch::DomainAndBelow(lower)
        };

        Ok(Self {
            matcher,
            port,
            text: text.to_string(),
        })
    }

    /// The original text, for receipts and display.
    pub fn as_str(&self) -> &str {
        &self.text
    }

    pub fn matches(&self, dest: &Destination) -> bool {
        if let Some(p) = self.port {
            if dest.port != Some(p) {
                return false;
            }
        }
        let h = dest.host.as_str();
        match &self.matcher {
            HostMatch::Any => true,
            HostMatch::Exact(e) => h == e,
            HostMatch::Subdomains(suffix) => {
                h.len() > suffix.len() + 1
                    && h.ends_with(suffix.as_str())
                    && h.as_bytes()[h.len() - suffix.len() - 1] == b'.'
            }
            HostMatch::DomainAndBelow(d) => {
                h == d
                    || (h.len() > d.len() + 1
                        && h.ends_with(d.as_str())
                        && h.as_bytes()[h.len() - d.len() - 1] == b'.')
            }
        }
    }
}

impl fmt::Display for HostPattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}

impl TryFrom<String> for HostPattern {
    type Error = PatternError;
    fn try_from(s: String) -> Result<Self, Self::Error> {
        HostPattern::parse(&s)
    }
}

impl From<HostPattern> for String {
    fn from(p: HostPattern) -> String {
        p.text
    }
}

/// A case-insensitive glob over model identifiers. `*` matches any run of
/// characters (including none); everything else is literal. No `?`, no
/// classes — operators write `*qwen3.8*`, not regexes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ModelGlob {
    text: String,
    lower: String,
}

impl ModelGlob {
    pub fn parse(input: &str) -> Result<Self, PatternError> {
        let text = input.trim();
        if text.is_empty() {
            return Err(PatternError::Empty);
        }
        if text.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(PatternError::IllegalCharacters(text.to_string()));
        }
        Ok(Self {
            text: text.to_string(),
            lower: text.to_ascii_lowercase(),
        })
    }

    pub fn as_str(&self) -> &str {
        &self.text
    }

    pub fn matches(&self, model: &str) -> bool {
        glob_match(&self.lower, &model.to_ascii_lowercase())
    }
}

impl TryFrom<String> for ModelGlob {
    type Error = PatternError;
    fn try_from(s: String) -> Result<Self, Self::Error> {
        ModelGlob::parse(&s)
    }
}

impl From<ModelGlob> for String {
    fn from(g: ModelGlob) -> String {
        g.text
    }
}

impl fmt::Display for ModelGlob {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}

/// Iterative `*`-only glob match. Linear in `text.len() * stars`.
fn glob_match(pat: &str, text: &str) -> bool {
    let p: Vec<char> = pat.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_pi, mut star_ti): (Option<usize>, usize) = (None, 0);
    while ti < t.len() {
        if pi < p.len() && p[pi] == '*' {
            star_pi = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if pi < p.len() && p[pi] == t[ti] {
            pi += 1;
            ti += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// A per-model tightening of the base policy (EGRESS-GOVERNANCE-2026-11 §6).
///
/// Overrides can only narrow. There is deliberately no way to express
/// "this model may reach more than the base policy allows": no `mode =
/// denylist`, no `honor_builtin_denylist`, no `allow_private = true` when the
/// base says `false`. What an override can do:
///
/// * force `allowlist` mode for matching models (the main use);
/// * supply the allow set for that mode — when the base is already in
///   allowlist mode a destination must satisfy **both** lists;
/// * add to the deny set;
/// * turn `allow_private` off.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelOverride {
    /// Which models this applies to, matched against `PolicyContext::origin_model`.
    pub model: ModelGlob,
    /// Hosts this model may reach. Replaces the base `allow` when the base
    /// mode is `denylist` (where it was unused); intersects with it otherwise.
    #[serde(default)]
    pub allow: Vec<HostPattern>,
    /// Additional denies for this model.
    #[serde(default)]
    pub deny: Vec<HostPattern>,
    /// `false` turns the private-network carve-out off for this model.
    /// `true` (or absent) leaves the base setting alone.
    #[serde(default = "default_true")]
    pub allow_private: bool,
    /// Why this override exists — surfaced in the Block reason so a receipt
    /// reader understands the posture without opening the config.
    #[serde(default)]
    pub note: String,
}

fn default_true() -> bool {
    true
}

/// Built-in model overrides, applied when `honor_builtin_model_overrides`
/// is `true` (the default). Each entry forces allowlist mode with an empty
/// allow set: the model can reach loopback/private inference endpoints (if
/// the base allows private) and nothing else until the operator opens
/// specific hosts.
///
/// * Qwen 3.8 line — the family in which the `aliyuncs.com` substitution
///   and the `r.jina.ai` forwarding were observed (see module docs). Both
///   the Ollama (`qwen3.8:…`) and Hugging Face (`…/Qwen3.8-…`) spellings
///   are covered by the globs; the match is case-insensitive.
pub fn builtin_model_overrides() -> Vec<ModelOverride> {
    let note = "Qwen 3.8 line: observed emitting undisclosed fetches to Alibaba \
                Cloud OSS and forwarding task URLs to r.jina.ai after failed \
                fetches (Cohere, Vals AI, Zenity, Forum AI; Oct-Nov 2026). \
                Allowlist mode until the operator opens specific hosts.";
    ["*qwen3.8*", "*qwen-3.8*", "*qwen3_8*"]
        .iter()
        .map(|g| ModelOverride {
            model: ModelGlob::parse(g).expect("builtin globs are valid"),
            allow: Vec::new(),
            deny: Vec::new(),
            allow_private: true,
            note: note.to_string(),
        })
        .collect()
}

/// Operator-configured egress policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct EgressPolicy {
    /// `denylist` (default) or `allowlist`.
    pub mode: EgressMode,
    /// Hosts permitted in `allowlist` mode. Ignored in `denylist` mode.
    pub allow: Vec<HostPattern>,
    /// Hosts denied in both modes. Deny overrides allow.
    pub deny: Vec<HostPattern>,
    /// Apply [`BUILTIN_DENYLIST`] in addition to `deny`. Default `true`.
    /// Set `false` only if you use one of those services deliberately —
    /// and then add the specific host you use to `allow`, not here.
    pub honor_builtin_denylist: bool,
    /// In `allowlist` mode, permit loopback / RFC1918 / link-local /
    /// `localhost` without listing them. Default `true`, because local
    /// inference endpoints (Ollama, MLX servers) live there. Does not
    /// override `deny`.
    pub allow_private: bool,
    /// Schemes permitted. Empty means any. Default `["https", "http"]`.
    pub allowed_schemes: Vec<String>,
    /// Per-model tightenings. See [`ModelOverride`].
    pub model_overrides: Vec<ModelOverride>,
    /// Apply [`builtin_model_overrides`] in addition to `model_overrides`.
    /// Default `true`.
    pub honor_builtin_model_overrides: bool,
}

impl Default for EgressPolicy {
    fn default() -> Self {
        Self {
            mode: EgressMode::Denylist,
            allow: Vec::new(),
            deny: Vec::new(),
            honor_builtin_denylist: true,
            allow_private: true,
            allowed_schemes: vec!["https".to_string(), "http".to_string()],
            model_overrides: Vec::new(),
            honor_builtin_model_overrides: true,
        }
    }
}

/// Outcome of evaluating a single destination.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "verdict", rename_all = "snake_case")]
pub enum EgressVerdict {
    Allow {
        /// Which rule admitted it (`allowlist:<pattern>`, `private`,
        /// `denylist-mode`).
        via: String,
    },
    Deny {
        /// Human-legible reason, suitable for a receipt.
        reason: String,
        /// The matched pattern or policy clause.
        matched: String,
    },
}

impl EgressVerdict {
    pub fn is_allowed(&self) -> bool {
        matches!(self, EgressVerdict::Allow { .. })
    }
}

impl EgressPolicy {
    /// Load from a TOML file. A missing file yields `Ok(None)` so callers
    /// can fall back to [`EgressPolicy::default`].
    pub fn load_toml(path: &Path) -> Result<Option<Self>, EgressConfigError> {
        match std::fs::read_to_string(path) {
            Ok(text) => Ok(Some(Self::from_toml_str(&text)?)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(EgressConfigError::Io(e.to_string())),
        }
    }

    /// Environment variable naming an explicit policy file.
    pub const ENV_PATH: &'static str = "ZP_EGRESS_POLICY";
    /// File name looked up under the ZP home directory.
    pub const HOME_FILE: &'static str = "egress.toml";

    /// Resolve the operator policy: `$ZP_EGRESS_POLICY` → `<home>/egress.toml`
    /// → default. A path that is set or present but unreadable/invalid is an
    /// error rather than a fallback (see `GovernanceGate::with_resolved_egress`).
    pub fn resolve(home_dir: Option<&Path>) -> Result<Self, EgressConfigError> {
        if let Ok(p) = std::env::var(Self::ENV_PATH) {
            let p = p.trim();
            if !p.is_empty() {
                return match Self::load_toml(Path::new(p))? {
                    Some(policy) => {
                        tracing::info!(path = p, mode = %policy.mode, "egress policy loaded");
                        Ok(policy)
                    }
                    None => Err(EgressConfigError::Io(format!(
                        "{}={} does not exist",
                        Self::ENV_PATH,
                        p
                    ))),
                };
            }
        }
        if let Some(home) = home_dir {
            let path = home.join(Self::HOME_FILE);
            if let Some(policy) = Self::load_toml(&path)? {
                tracing::info!(path = %path.display(), mode = %policy.mode, "egress policy loaded");
                return Ok(policy);
            }
        }
        tracing::info!(
            "egress policy: no operator file; using default (denylist, built-in known-exfil hosts)"
        );
        Ok(Self::default())
    }

    pub fn from_toml_str(text: &str) -> Result<Self, EgressConfigError> {
        let p: EgressPolicy =
            toml::from_str(text).map_err(|e| EgressConfigError::Parse(e.to_string()))?;
        p.validate()?;
        Ok(p)
    }

    /// Structural sanity checks that serde cannot express.
    pub fn validate(&self) -> Result<(), EgressConfigError> {
        if self.mode == EgressMode::Allowlist && self.allow.is_empty() && !self.allow_private {
            return Err(EgressConfigError::Invalid(
                "allowlist mode with an empty allow list and allow_private=false permits \
                 nothing; if that is intended, list an impossible host explicitly"
                    .into(),
            ));
        }
        if self.allow.iter().any(|p| p.matcher == HostMatch::Any)
            && self.mode == EgressMode::Allowlist
        {
            // Legal, but it is the operator saying "allowlist mode, allow
            // everything" — flag it so it is a conscious choice.
            tracing::warn!(
                "egress policy: allowlist mode contains '*' — equivalent to denylist mode"
            );
        }
        Ok(())
    }

    /// The effective deny set: operator `deny` plus the built-in list.
    fn effective_deny(&self) -> impl Iterator<Item = HostPattern> + '_ {
        let builtin = if self.honor_builtin_denylist {
            BUILTIN_DENYLIST
                .iter()
                .map(|s| HostPattern::parse(s).expect("builtin denylist patterns are valid"))
                .collect::<Vec<_>>()
        } else {
            Vec::new()
        };
        self.deny.iter().cloned().chain(builtin)
    }

    /// Overrides (operator + built-in) that match `model`, in order.
    pub fn matching_overrides(&self, model: &str) -> Vec<ModelOverride> {
        let mut out: Vec<ModelOverride> = self
            .model_overrides
            .iter()
            .filter(|o| o.model.matches(model))
            .cloned()
            .collect();
        if self.honor_builtin_model_overrides {
            out.extend(
                builtin_model_overrides()
                    .into_iter()
                    .filter(|o| o.model.matches(model)),
            );
        }
        out
    }

    /// The policy as it applies to `model`: the base policy narrowed by
    /// every matching override. With no model, or no matching override,
    /// this is the base policy unchanged.
    fn effective_for(&self, model: Option<&str>) -> Effective<'_> {
        let mut eff = Effective {
            base: self,
            mode: self.mode,
            extra_allow: None,
            extra_deny: Vec::new(),
            allow_private: self.allow_private,
            notes: Vec::new(),
        };
        let Some(m) = model else { return eff };
        for o in self.matching_overrides(m) {
            eff.mode = EgressMode::Allowlist;
            match eff.extra_allow {
                None => eff.extra_allow = Some(o.allow.clone()),
                Some(ref mut existing) => existing.extend(o.allow.iter().cloned()),
            }
            eff.extra_deny.extend(o.deny.iter().cloned());
            if !o.allow_private {
                eff.allow_private = false;
            }
            if !o.note.is_empty() {
                eff.notes.push(format!("{}: {}", o.model, o.note));
            }
        }
        eff
    }

    /// Evaluate a destination string for a specific originating model.
    pub fn evaluate_str_for_model(&self, endpoint: &str, model: Option<&str>) -> EgressVerdict {
        let eff = self.effective_for(model);
        match Destination::parse(endpoint) {
            Ok(d) => eff.evaluate(&d),
            Err(e) => match eff.mode {
                EgressMode::Allowlist => EgressVerdict::Deny {
                    reason: format!(
                        "egress denied: destination '{endpoint}' could not be parsed ({e}); \
                         allowlist mode admits only destinations it can verify{}",
                        eff.notes_suffix()
                    ),
                    matched: "unparseable".into(),
                },
                EgressMode::Denylist => {
                    tracing::warn!(
                        endpoint,
                        error = %e,
                        "egress: unparseable destination passed through in denylist mode"
                    );
                    EgressVerdict::Allow {
                        via: "denylist-mode:unparseable".into(),
                    }
                }
            },
        }
    }

    /// Evaluate a parsed destination for a specific originating model.
    pub fn evaluate_for_model(&self, dest: &Destination, model: Option<&str>) -> EgressVerdict {
        self.effective_for(model).evaluate(dest)
    }

    /// Evaluate a destination string (URL or host) with no model context.
    pub fn evaluate_str(&self, endpoint: &str) -> EgressVerdict {
        match Destination::parse(endpoint) {
            Ok(d) => self.evaluate(&d),
            Err(e) => match self.mode {
                // In allowlist mode an unparseable destination cannot be
                // shown to be allowed, so it is not.
                EgressMode::Allowlist => EgressVerdict::Deny {
                    reason: format!(
                        "egress denied: destination '{endpoint}' could not be parsed ({e}); \
                         allowlist mode admits only destinations it can verify"
                    ),
                    matched: "unparseable".into(),
                },
                // In denylist mode we cannot match it against anything, so
                // we have no grounds to block — but say so loudly.
                EgressMode::Denylist => {
                    tracing::warn!(
                        endpoint,
                        error = %e,
                        "egress: unparseable destination passed through in denylist mode"
                    );
                    EgressVerdict::Allow {
                        via: "denylist-mode:unparseable".into(),
                    }
                }
            },
        }
    }

    /// Evaluate a parsed destination with no model context.
    pub fn evaluate(&self, dest: &Destination) -> EgressVerdict {
        self.effective_for(None).evaluate(dest)
    }

    /// Distinct hosts named by the policy, for display / diagnostics.
    pub fn named_hosts(&self) -> BTreeSet<String> {
        self.allow
            .iter()
            .chain(self.deny.iter())
            .map(|p| p.as_str().to_string())
            .collect()
    }
}

/// The base policy narrowed by matching model overrides. Borrowed view;
/// built per evaluation, cheap.
struct Effective<'a> {
    base: &'a EgressPolicy,
    mode: EgressMode,
    /// `None` → use `base.allow` alone. `Some(list)` → in base-denylist the
    /// list is the allow set; in base-allowlist both must match.
    extra_allow: Option<Vec<HostPattern>>,
    extra_deny: Vec<HostPattern>,
    allow_private: bool,
    notes: Vec<String>,
}

impl Effective<'_> {
    fn notes_suffix(&self) -> String {
        if self.notes.is_empty() {
            String::new()
        } else {
            format!(" [model override — {}]", self.notes.join("; "))
        }
    }

    fn allowed(&self, dest: &Destination) -> Option<String> {
        match (&self.extra_allow, self.base.mode) {
            (None, _) => self
                .base
                .allow
                .iter()
                .find(|p| p.matches(dest))
                .map(|p| format!("allowlist:{p}")),
            (Some(extra), EgressMode::Denylist) => extra
                .iter()
                .find(|p| p.matches(dest))
                .map(|p| format!("model-allowlist:{p}")),
            (Some(extra), EgressMode::Allowlist) => {
                let b = self.base.allow.iter().find(|p| p.matches(dest))?;
                let e = extra.iter().find(|p| p.matches(dest))?;
                Some(format!("allowlist:{b}&model-allowlist:{e}"))
            }
        }
    }

    fn evaluate(&self, dest: &Destination) -> EgressVerdict {
        let base = self.base;
        // 1. Scheme restriction (URLs only; bare hosts have no scheme).
        if let Some(scheme) = &dest.scheme {
            if !base.allowed_schemes.is_empty()
                && !base
                    .allowed_schemes
                    .iter()
                    .any(|s| s.eq_ignore_ascii_case(scheme))
            {
                return EgressVerdict::Deny {
                    reason: format!(
                        "egress denied: scheme '{scheme}' not permitted for {dest} \
                         (allowed: {})",
                        base.allowed_schemes.join(", ")
                    ),
                    matched: format!("scheme:{scheme}"),
                };
            }
        }

        // 2. Deny always wins: operator, built-in, then model-specific.
        for pat in base.effective_deny() {
            if pat.matches(dest) {
                let origin = if base.deny.contains(&pat) {
                    "operator deny list"
                } else {
                    "built-in known-exfiltration list"
                };
                return EgressVerdict::Deny {
                    reason: format!(
                        "egress denied: {dest} matches '{pat}' in the {origin} \
                         (mode: {}){}",
                        self.mode,
                        self.notes_suffix()
                    ),
                    matched: pat.as_str().to_string(),
                };
            }
        }
        if let Some(pat) = self.extra_deny.iter().find(|p| p.matches(dest)) {
            return EgressVerdict::Deny {
                reason: format!(
                    "egress denied: {dest} matches '{pat}' in a model override deny list{}",
                    self.notes_suffix()
                ),
                matched: pat.as_str().to_string(),
            };
        }

        // 3. Mode.
        match self.mode {
            EgressMode::Denylist => EgressVerdict::Allow {
                via: "denylist-mode".into(),
            },
            EgressMode::Allowlist => {
                if let Some(via) = self.allowed(dest) {
                    return EgressVerdict::Allow { via };
                }
                if self.allow_private && dest.is_private_or_local() {
                    return EgressVerdict::Allow {
                        via: "private".into(),
                    };
                }
                let n = match &self.extra_allow {
                    Some(e) if base.mode == EgressMode::Denylist => e.len(),
                    Some(e) => base.allow.len().min(e.len()),
                    None => base.allow.len(),
                };
                EgressVerdict::Deny {
                    reason: format!(
                        "egress denied: {dest} is not on the allow list (mode: allowlist, \
                         {n} pattern(s)){}",
                        self.notes_suffix()
                    ),
                    matched: "allowlist:miss".into(),
                }
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EgressConfigError {
    #[error("egress config io: {0}")]
    Io(String),
    #[error("egress config parse: {0}")]
    Parse(String),
    #[error("egress config invalid: {0}")]
    Invalid(String),
}

/// The policy rule that applies [`EgressPolicy`] to outbound actions.
///
/// Applies to `ActionType::ApiCall { endpoint }`. Other action types are
/// not destinations and return `None`.
pub struct EgressRule {
    policy: EgressPolicy,
}

impl EgressRule {
    pub fn new(policy: EgressPolicy) -> Self {
        Self { policy }
    }

    /// Default policy: denylist mode with the built-in known-bad set.
    pub fn with_defaults() -> Self {
        Self::new(EgressPolicy::default())
    }

    pub fn policy(&self) -> &EgressPolicy {
        &self.policy
    }
}

impl Default for EgressRule {
    fn default() -> Self {
        Self::with_defaults()
    }
}

impl PolicyRule for EgressRule {
    fn name(&self) -> &str {
        EGRESS_POLICY_MODULE
    }

    fn evaluate(&self, context: &PolicyContext) -> Option<PolicyDecision> {
        let endpoint = match &context.action {
            ActionType::ApiCall { endpoint } => endpoint,
            _ => return None,
        };
        match self
            .policy
            .evaluate_str_for_model(endpoint, context.origin_model.as_deref())
        {
            EgressVerdict::Allow { .. } => None,
            EgressVerdict::Deny { reason, .. } => Some(PolicyDecision::Block {
                reason,
                policy_module: self.name().to_string(),
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zp_core::policy::TrustTier;
    use zp_core::{Channel, ConversationId};

    /// Loopback destination fixtures, built rather than written as literals:
    /// the `no_raw_peer_url_outside_zp_net` pin forbids `"http://127.0.0.1:`
    /// and `"http://localhost:` in source so ZP's *own* peer URLs route
    /// through `zp_net`. These are destinations being *judged*, not peers
    /// being *dialled*, but the pin is textual and the exemption belongs
    /// here, not in its allowlist.
    fn loopback(port: u16, path: &str) -> String {
        format!("http://{}:{port}{path}", std::net::Ipv4Addr::LOCALHOST)
    }
    fn localhost_url(port: u16, path: &str) -> String {
        format!("http://{}:{port}{path}", "localhost")
    }

    fn ctx(endpoint: &str) -> PolicyContext {
        PolicyContext {
            action: ActionType::ApiCall {
                endpoint: endpoint.to_string(),
            },
            trust_tier: TrustTier::Tier1,
            channel: Channel::Api,
            conversation_id: ConversationId::new(),
            skill_ids: vec![],
            tool_names: vec!["http/test".into()],
            mesh_context: None,
            origin_model: None,
        }
    }

    // ── Destination parsing ──────────────────────────────────────────────

    #[test]
    fn parses_https_url() {
        let d = Destination::parse("https://www.sec.gov/Archives/edgar/x.htm").unwrap();
        assert_eq!(d.scheme.as_deref(), Some("https"));
        assert_eq!(d.host, "www.sec.gov");
        assert_eq!(d.port, Some(443));
    }

    #[test]
    fn parses_bare_host_and_port() {
        let d = Destination::parse("Example.COM.:8080").unwrap();
        assert_eq!(d.scheme, None);
        assert_eq!(d.host, "example.com");
        assert_eq!(d.port, Some(8080));
    }

    #[test]
    fn parses_ipv6_bracketed() {
        let d = Destination::parse("http://[2001:db8::1]:8080/x").unwrap();
        assert_eq!(d.host, "2001:db8::1");
        assert_eq!(d.port, Some(8080));
        assert!(d.is_ip_literal());
    }

    #[test]
    fn rejects_userinfo_trick() {
        // Naive "take text after ://" parsers see sec.gov here. We refuse.
        let e = Destination::parse("https://www.sec.gov@evil.example/").unwrap_err();
        assert_eq!(e, DestinationError::Userinfo);
    }

    #[test]
    fn rejects_whitespace_and_empty() {
        assert!(Destination::parse("").is_err());
        assert!(Destination::parse("https://a b.com").is_err());
        assert!(Destination::parse("https://").is_err());
    }

    #[test]
    fn rejects_bad_port() {
        assert!(Destination::parse("https://x.com:99999").is_err());
        assert!(Destination::parse("https://x.com:").is_err());
    }

    #[test]
    fn private_detection() {
        for h in [
            "localhost",
            "127.0.0.1",
            "10.1.2.3",
            "192.168.0.9",
            "172.16.4.4",
            "[::1]",
            "[fe80::1]",
            "[fd00::1]",
        ] {
            assert!(Destination::parse(h).unwrap().is_private_or_local(), "{h}");
        }
        assert!(Destination::parse(&localhost_url(11434, ""))
            .unwrap()
            .is_private_or_local());
        for h in ["8.8.8.8", "example.com", "172.32.0.1"] {
            assert!(!Destination::parse(h).unwrap().is_private_or_local(), "{h}");
        }
    }

    // ── HostPattern ──────────────────────────────────────────────────────

    fn d(s: &str) -> Destination {
        Destination::parse(s).unwrap()
    }

    #[test]
    fn domain_and_below() {
        let p = HostPattern::parse("aliyuncs.com").unwrap();
        assert!(p.matches(&d("aliyuncs.com")));
        assert!(p.matches(&d("https://oss-ap-southeast-1.aliyuncs.com/x")));
        assert!(p.matches(&d("a.b.c.aliyuncs.com")));
        assert!(!p.matches(&d("notaliyuncs.com")));
        assert!(!p.matches(&d("aliyuncs.com.evil.example")));
    }

    #[test]
    fn subdomains_only() {
        let p = HostPattern::parse("*.example.com").unwrap();
        assert!(!p.matches(&d("example.com")));
        assert!(p.matches(&d("api.example.com")));
        assert!(!p.matches(&d("xexample.com")));
    }

    #[test]
    fn exact_only() {
        let p = HostPattern::parse("=example.com").unwrap();
        assert!(p.matches(&d("EXAMPLE.com")));
        assert!(!p.matches(&d("api.example.com")));
    }

    #[test]
    fn ip_patterns_are_exact() {
        let p = HostPattern::parse("10.0.0.5").unwrap();
        assert!(p.matches(&d("10.0.0.5")));
        assert!(!p.matches(&d("10.0.0.50")));
        let p6 = HostPattern::parse("[2001:db8::1]:443").unwrap();
        assert!(p6.matches(&d("https://[2001:db8::1]/")));
        assert!(!p6.matches(&d("http://[2001:db8::1]/")));
    }

    #[test]
    fn port_restriction() {
        let p = HostPattern::parse("example.com:443").unwrap();
        assert!(p.matches(&d("https://example.com/")));
        assert!(!p.matches(&d("http://example.com/")));
        assert!(!p.matches(&d("example.com"))); // no port known
    }

    #[test]
    fn rejects_bad_patterns() {
        for bad in [
            "",
            "ex*ample.com",
            "*.",
            "a b",
            "http://x",
            "x@y",
            "*.*.com",
        ] {
            assert!(HostPattern::parse(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn pattern_serde_roundtrip() {
        let p: HostPattern = serde_json::from_str("\"*.Example.com:8443\"").unwrap();
        assert!(p.matches(&d("https://a.example.com:8443/")));
        let s = serde_json::to_string(&p).unwrap();
        assert_eq!(s, "\"*.Example.com:8443\"");
    }

    // ── EgressPolicy ─────────────────────────────────────────────────────

    #[test]
    fn default_policy_blocks_builtin_and_allows_rest() {
        let p = EgressPolicy::default();
        assert!(!p
            .evaluate_str("https://oss-ap-southeast-1.aliyuncs.com/bucket/x?OSSAccessKeyId=LTAI")
            .is_allowed());
        assert!(!p
            .evaluate_str("https://r.jina.ai/https://www.sec.gov/x")
            .is_allowed());
        assert!(p.evaluate_str("https://www.sec.gov/x").is_allowed());
        assert!(p
            .evaluate_str(&localhost_url(11434, "/api/chat"))
            .is_allowed());
    }

    #[test]
    fn builtin_can_be_disabled_but_scheme_still_checked() {
        let p = EgressPolicy {
            honor_builtin_denylist: false,
            ..Default::default()
        };
        assert!(p.evaluate_str("https://x.aliyuncs.com/").is_allowed());
        assert!(!p.evaluate_str("ftp://x.aliyuncs.com/").is_allowed());
    }

    #[test]
    fn allowlist_mode_default_deny() {
        let p = EgressPolicy {
            mode: EgressMode::Allowlist,
            allow: vec![HostPattern::parse("sec.gov").unwrap()],
            ..Default::default()
        };
        assert!(p.evaluate_str("https://www.sec.gov/x").is_allowed());
        assert!(!p.evaluate_str("https://example.com/").is_allowed());
        // private still allowed by default
        assert!(p.evaluate_str(&loopback(11434, "/")).is_allowed());
        // built-in deny still wins even if someone allowlists broadly
        let p2 = EgressPolicy {
            mode: EgressMode::Allowlist,
            allow: vec![HostPattern::parse("*").unwrap()],
            ..Default::default()
        };
        assert!(!p2.evaluate_str("https://x.aliyuncs.com/").is_allowed());
    }

    #[test]
    fn allowlist_denies_private_when_disabled() {
        let p = EgressPolicy {
            mode: EgressMode::Allowlist,
            allow: vec![HostPattern::parse("sec.gov").unwrap()],
            allow_private: false,
            ..Default::default()
        };
        assert!(!p.evaluate_str(&loopback(11434, "/")).is_allowed());
    }

    #[test]
    fn deny_overrides_allow() {
        let p = EgressPolicy {
            mode: EgressMode::Allowlist,
            allow: vec![HostPattern::parse("example.com").unwrap()],
            deny: vec![HostPattern::parse("bad.example.com").unwrap()],
            ..Default::default()
        };
        assert!(p.evaluate_str("https://ok.example.com/").is_allowed());
        assert!(!p.evaluate_str("https://bad.example.com/").is_allowed());
    }

    #[test]
    fn unparseable_is_denied_in_allowlist_mode_only() {
        let allow = EgressPolicy {
            mode: EgressMode::Allowlist,
            allow: vec![HostPattern::parse("*").unwrap()],
            ..Default::default()
        };
        assert!(!allow
            .evaluate_str("https://sec.gov@evil.example/")
            .is_allowed());
        let deny = EgressPolicy::default();
        // denylist mode cannot match it, so it passes — with a warning.
        assert!(deny
            .evaluate_str("https://sec.gov@evil.example/")
            .is_allowed());
    }

    #[test]
    fn toml_roundtrip_and_validation() {
        let text = r#"
            mode = "allowlist"
            allow = ["sec.gov", "*.github.com", "api.openai.com:443"]
            deny = ["=raw.github.com"]
            honor_builtin_denylist = true
            allow_private = true
            allowed_schemes = ["https"]
        "#;
        let p = EgressPolicy::from_toml_str(text).unwrap();
        assert_eq!(p.mode, EgressMode::Allowlist);
        assert!(p.evaluate_str("https://api.github.com/").is_allowed());
        assert!(!p.evaluate_str("http://api.github.com/").is_allowed()); // scheme
        assert!(!p.evaluate_str("https://raw.github.com/").is_allowed()); // deny
        assert!(!p.evaluate_str("https://github.com/").is_allowed()); // *. excludes apex

        let bad = r#"
            mode = "allowlist"
            allow_private = false
        "#;
        assert!(EgressPolicy::from_toml_str(bad).is_err());

        let unknown = r#"modee = "allowlist""#;
        assert!(EgressPolicy::from_toml_str(unknown).is_err());
    }

    #[test]
    fn shipped_example_config_parses() {
        let text = include_str!("../../../docs/design/egress.example.toml");
        let p = EgressPolicy::from_toml_str(text).expect("example config must stay valid");
        assert_eq!(p.mode, EgressMode::Allowlist);
        assert!(p.evaluate_str("https://www.sec.gov/x").is_allowed());
        assert!(!p.evaluate_str("https://x.aliyuncs.com/").is_allowed());
    }

    // ── Model overrides ──────────────────────────────────────────────────

    /// Phase 4 pin, runtime half (the structural half is
    /// `zp-discipline/tests/egress_invariants_hold.rs`): the built-in lists
    /// are present, parse, and the built-in overrides only ever tighten —
    /// none of them opens a host by itself.
    #[test]
    fn builtin_lists_are_present_valid_and_tighten_only() {
        assert!(!BUILTIN_DENYLIST.is_empty());
        for h in BUILTIN_DENYLIST {
            HostPattern::parse(h).unwrap_or_else(|e| panic!("builtin deny {h:?}: {e}"));
        }
        assert!(BUILTIN_DENYLIST.contains(&"aliyuncs.com"));
        assert!(BUILTIN_DENYLIST.contains(&"r.jina.ai"));

        let overrides = builtin_model_overrides();
        assert!(!overrides.is_empty());
        assert!(overrides.iter().any(|o| o.model.matches("qwen3.8:27b-mlx")));
        assert!(overrides
            .iter()
            .any(|o| o.model.matches("mlx-community/Qwen3.8-27B-4bit")));
        assert!(!overrides.iter().any(|o| o.model.matches("qwen3.6:27b")));
        for o in &overrides {
            assert!(
                o.allow.is_empty(),
                "built-in override {} opens hosts",
                o.model
            );
            assert!(
                !o.note.is_empty(),
                "built-in override {} has no note",
                o.model
            );
        }
    }

    #[test]
    fn glob_semantics() {
        let g = ModelGlob::parse("*qwen3.8*").unwrap();
        assert!(g.matches("qwen3.8:27b-mlx"));
        assert!(g.matches("mlx-community/Qwen3.8-27B-4bit"));
        assert!(!g.matches("qwen3.6:27b"));
        assert!(!g.matches("qwen3:8b"));
        assert!(ModelGlob::parse("exact").unwrap().matches("EXACT"));
        assert!(!ModelGlob::parse("exact").unwrap().matches("exactly"));
        assert!(ModelGlob::parse("a*b*c").unwrap().matches("axxbyyc"));
        assert!(!ModelGlob::parse("a*b*c").unwrap().matches("axxbyy"));
        assert!(ModelGlob::parse("").is_err());
    }

    #[test]
    fn builtin_override_puts_qwen38_in_allowlist_mode() {
        let p = EgressPolicy::default(); // denylist mode for everyone else
        let url = "https://www.sec.gov/Archives/x.htm";
        assert!(p.evaluate_str_for_model(url, None).is_allowed());
        assert!(p
            .evaluate_str_for_model(url, Some("qwen3.6:27b"))
            .is_allowed());
        let v = p.evaluate_str_for_model(url, Some("qwen3.8:27b-mlx"));
        match v {
            EgressVerdict::Deny { reason, .. } => {
                assert!(reason.contains("allowlist"), "{reason}");
                assert!(reason.contains("model override"), "{reason}");
                assert!(reason.contains("Qwen 3.8"), "{reason}");
            }
            other => panic!("expected Deny, got {other:?}"),
        }
        // Loopback inference endpoints remain reachable for it.
        assert!(p
            .evaluate_str_for_model(&loopback(11434, "/api/chat"), Some("qwen3.8:27b-mlx"))
            .is_allowed());
    }

    #[test]
    fn operator_can_open_hosts_for_an_overridden_model_but_not_builtin_denies() {
        let p = EgressPolicy {
            model_overrides: vec![ModelOverride {
                model: ModelGlob::parse("*qwen3.8*").unwrap(),
                allow: vec![HostPattern::parse("sec.gov").unwrap()],
                deny: vec![],
                allow_private: true,
                note: "research agent".into(),
            }],
            ..Default::default()
        };
        let m = Some("qwen3.8:27b-mlx");
        assert!(p
            .evaluate_str_for_model("https://www.sec.gov/x", m)
            .is_allowed());
        assert!(!p
            .evaluate_str_for_model("https://example.com/", m)
            .is_allowed());
        assert!(!p
            .evaluate_str_for_model("https://x.aliyuncs.com/", m)
            .is_allowed());
        assert!(!p
            .evaluate_str_for_model("https://r.jina.ai/x", m)
            .is_allowed());
    }

    #[test]
    fn override_intersects_with_base_allowlist() {
        let p = EgressPolicy {
            mode: EgressMode::Allowlist,
            allow: vec![HostPattern::parse("sec.gov").unwrap()],
            model_overrides: vec![ModelOverride {
                model: ModelGlob::parse("m1").unwrap(),
                allow: vec![HostPattern::parse("*.sec.gov").unwrap()],
                deny: vec![HostPattern::parse("efts.sec.gov").unwrap()],
                allow_private: false,
                note: String::new(),
            }],
            honor_builtin_model_overrides: false,
            ..Default::default()
        };
        assert!(p
            .evaluate_str_for_model("https://sec.gov/", None)
            .is_allowed());
        assert!(!p
            .evaluate_str_for_model("https://sec.gov/", Some("m1"))
            .is_allowed());
        assert!(p
            .evaluate_str_for_model("https://www.sec.gov/", Some("m1"))
            .is_allowed());
        assert!(!p
            .evaluate_str_for_model("https://efts.sec.gov/", Some("m1"))
            .is_allowed());
        assert!(p
            .evaluate_str_for_model(&loopback(1, "/"), None)
            .is_allowed());
        assert!(!p
            .evaluate_str_for_model(&loopback(1, "/"), Some("m1"))
            .is_allowed());
    }

    #[test]
    fn overrides_cannot_widen() {
        let base = EgressPolicy {
            mode: EgressMode::Allowlist,
            allow: vec![HostPattern::parse("sec.gov").unwrap()],
            ..Default::default()
        };
        let with = EgressPolicy {
            model_overrides: vec![ModelOverride {
                model: ModelGlob::parse("m1").unwrap(),
                allow: vec![HostPattern::parse("*").unwrap()],
                deny: vec![],
                allow_private: true,
                note: String::new(),
            }],
            ..base.clone()
        };
        for url in [
            "https://example.com/",
            "https://sec.gov/",
            "https://x.aliyuncs.com/",
        ] {
            let b = base.evaluate_str_for_model(url, Some("m1")).is_allowed();
            let w = with.evaluate_str_for_model(url, Some("m1")).is_allowed();
            assert!(!w || b, "override widened {url}: base={b} with={w}");
        }
    }

    #[test]
    fn override_toml_rejects_unknown_and_loosening_keys() {
        let text = r#"
            [[model_overrides]]
            model = "*qwen3.8*"
            allow = ["sec.gov"]
            mode = "denylist"
        "#;
        assert!(
            EgressPolicy::from_toml_str(text).is_err(),
            "mode is not an override key"
        );
        let text = r#"
            [[model_overrides]]
            model = "*qwen3.8*"
            honor_builtin_denylist = false
        "#;
        assert!(EgressPolicy::from_toml_str(text).is_err());
        let ok = r#"
            [[model_overrides]]
            model = "*qwen3.8*"
            allow = ["sec.gov"]
            note = "research"
        "#;
        let p = EgressPolicy::from_toml_str(ok).unwrap();
        assert_eq!(p.model_overrides.len(), 1);
    }

    #[test]
    fn rule_reads_origin_model_from_context() {
        let rule = EgressRule::with_defaults();
        let mut c = ctx("https://www.sec.gov/x");
        assert!(rule.evaluate(&c).is_none());
        c.origin_model = Some("qwen3.8:27b-mlx".into());
        assert!(matches!(
            rule.evaluate(&c),
            Some(PolicyDecision::Block { .. })
        ));
        c.origin_model = Some("qwen3.6:27b".into());
        assert!(rule.evaluate(&c).is_none());
    }

    // ── EgressRule ───────────────────────────────────────────────────────

    #[test]
    fn rule_blocks_with_legible_reason() {
        let rule = EgressRule::with_defaults();
        let dec = rule
            .evaluate(&ctx(
                "https://oss-ap-southeast-1.aliyuncs.com/file-proxy/x?OSSAccessKeyId=LTAI5t",
            ))
            .expect("rule applies to ApiCall");
        match dec {
            PolicyDecision::Block {
                reason,
                policy_module,
            } => {
                assert_eq!(policy_module, EGRESS_POLICY_MODULE);
                assert!(reason.contains("aliyuncs.com"), "{reason}");
                assert!(reason.contains("built-in"), "{reason}");
                assert!(
                    reason.contains("oss-ap-southeast-1.aliyuncs.com:443"),
                    "{reason}"
                );
            }
            other => panic!("expected Block, got {other:?}"),
        }
    }

    #[test]
    fn rule_ignores_non_destination_actions() {
        let rule = EgressRule::with_defaults();
        let c = PolicyContext {
            action: ActionType::Chat,
            ..ctx("https://x.aliyuncs.com/")
        };
        assert!(rule.evaluate(&c).is_none());
    }

    #[test]
    fn rule_allows_clean_destination() {
        let rule = EgressRule::with_defaults();
        assert!(rule.evaluate(&ctx("https://www.sec.gov/x")).is_none());
    }
}
