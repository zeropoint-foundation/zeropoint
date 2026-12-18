//! `zp egress reconcile` — join a host firewall's connection log against the
//! chain's egress receipts (EGRESS-GOVERNANCE-2026-11 §7, Phase 4c).
//!
//! # What it answers
//!
//! "Did any byte leave a ZeroPoint process without passing the gate?" The
//! substrate cannot answer that about itself: a client that bypasses the
//! host boundary also bypasses the chain. The firewall sees every socket, so
//! the two records check each other.
//!
//! # Inputs
//!
//! * A Little Snitch `log-traffic` CSV export (`sudo littlesnitch log-traffic
//!   --begin-date … --end-date …`). Its header row is
//!   `date,direction,uid,ipAddress,remoteHostname,protocol,port,connectCount,
//!   denyCount,byteCountIn,byteCountOut,connectingExecutable,
//!   parentAppExecutable`. Columns are found by name, so extra or reordered
//!   columns are fine; Portmaster / Little Snitch for Linux exports can be
//!   converted to the same header.
//! * The audit chain. Allow receipts for `ApiCall` carry `egress=<host>:<port>`
//!   in their conditions (gate, 2026-11-15); Block receipts name the host in
//!   their `egress denied: …` reason.
//!
//! # Classification of each ZP-owned, outbound, non-local connection row
//!
//! | Class                   | Meaning                                         |
//! |-------------------------|-------------------------------------------------|
//! | `receipted`             | an Allow receipt for that host(+port) in window |
//! | `blocked_but_connected` | only a Block receipt matches — **gate bypassed**|
//! | `infrastructure`        | known non-inference infrastructure (OTS, declared) |
//! | `unreceipted`           | no receipt at all — **bytes left ungated**      |
//!
//! The two bold classes are findings; the
//! command exits 1 when any exist, so it can run from a schedule.
//!
//! # Limits, stated plainly
//!
//! * Attribution is by executable name. A sandboxed child's interpreter
//!   (`python3`, `sh`) is not attributed to ZP; under the default seatbelt
//!   it can only reach the egress proxy, whose upstream connection is made
//!   by the `zp` process and *is* attributed.
//! * Little Snitch rows are aggregated statistics; the timestamp is the
//!   bucket's, hence the matching window (default ±120 s).
//! * Matching is by host name (or IP when the firewall has no name). A
//!   receipt for `api.openai.com` does not vouch for a different host the
//!   same request was redirected to — but each redirect hop is gated and
//!   receipted separately, so it gets its own receipt.

use chrono::{DateTime, Local, NaiveDateTime, TimeZone, Utc};
use std::collections::BTreeMap;
use zp_core::audit::AuditEntry;
use zp_core::policy::PolicyDecision;

/// Hosts ZP reaches deliberately outside the gate and never sends inference
/// to: OpenTimestamps anchoring, ZeroPoint's own sites, and the lookup
/// services `zp-engine/validate.rs` checks keys against. Suffix match on a
/// dot boundary. See the ratchet in
/// `zp-discipline/tests/no_new_ungoverned_http_clients.rs`, category (c).
///
/// Inference providers (api.openai.com, api.anthropic.com, api.groq.com, …)
/// are deliberately **not** here. Inference to them goes through the gated
/// proxy and must have a receipt; an unreceipted connection to one is the
/// finding this command exists for. Provider key checks (`zp onboard`, key
/// validation) do show up as unreceipted provider connections — accept them
/// for a known window with `--infra <host>`.
///
/// The operator's own sites are not here either: this binary does not know
/// whose they are. Declare them once under `[deployment] egress_known_hosts`
/// in config.toml, or per run with `--infra`.
pub const KNOWN_INFRASTRUCTURE: &[&str] = &[
    // OpenTimestamps calendars
    "calendar.opentimestamps.org",
    "pool.opentimestamps.org",
    "calendar.eternitywall.com",
    // Non-inference services validate.rs checks keys against
    "api.tavily.com",
    "google.serper.dev",
    "api-atlas.nomic.ai",
    "api.voyageai.com",
    "huggingface.co",
    "mainnet-public.mirrornode.hedera.com",
];

/// One outbound row from the firewall log.
#[derive(Debug, Clone, PartialEq)]
pub struct Connection {
    pub at: DateTime<Utc>,
    /// Remote host name if the firewall resolved one, else the IP.
    pub host: String,
    pub ip: String,
    pub port: Option<u16>,
    /// Connections that were allowed through (connectCount − denyCount).
    pub allowed: u64,
    pub executable: String,
    pub parent: String,
}

/// A destination named by a receipt.
#[derive(Debug, Clone, PartialEq)]
pub struct ReceiptDest {
    pub at: DateTime<Utc>,
    pub host: String,
    pub port: Option<u16>,
    pub allowed: bool,
    pub entry_hash: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Class {
    Receipted,
    Infrastructure,
    BlockedButConnected,
    Unreceipted,
}

impl Class {
    pub fn as_str(self) -> &'static str {
        match self {
            Class::Receipted => "receipted",
            Class::Infrastructure => "infrastructure",
            Class::BlockedButConnected => "blocked_but_connected",
            Class::Unreceipted => "unreceipted",
        }
    }
    pub fn is_finding(self) -> bool {
        matches!(self, Class::BlockedButConnected | Class::Unreceipted)
    }
}

#[derive(Debug, Clone)]
pub struct Verdict {
    pub conn: Connection,
    pub class: Class,
    /// The receipt that matched, if any.
    pub receipt: Option<String>,
}

pub struct Options {
    /// ± seconds around a connection's timestamp to look for a receipt.
    pub window_secs: i64,
    /// Executable basenames (or path fragments) that count as ZeroPoint.
    pub processes: Vec<String>,
    /// Extra infrastructure host suffixes.
    pub infra: Vec<String>,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            window_secs: 120,
            processes: vec!["zp".into(), "zp-hostd".into(), "/zeropoint/".into()],
            infra: vec![],
        }
    }
}

// ── CSV ──────────────────────────────────────────────────────────────────

/// Split one CSV record, honouring double quotes and `""` escapes.
fn split_csv(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quoted = false;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        match (c, quoted) {
            ('"', true) if chars.peek() == Some(&'"') => {
                cur.push('"');
                chars.next();
            }
            ('"', _) => quoted = !quoted,
            (',', false) => out.push(std::mem::take(&mut cur)),
            _ => cur.push(c),
        }
    }
    out.push(cur);
    out.into_iter().map(|s| s.trim().to_string()).collect()
}

fn parse_time(s: &str, utc: bool) -> Option<DateTime<Utc>> {
    if let Ok(t) = DateTime::parse_from_rfc3339(s) {
        return Some(t.with_timezone(&Utc));
    }
    let naive = NaiveDateTime::parse_from_str(s, "%Y-%m-%d %H:%M:%S")
        .or_else(|_| NaiveDateTime::parse_from_str(s, "%Y-%m-%d %H:%M:%S%.f"))
        .ok()?;
    if utc {
        Some(Utc.from_utc_datetime(&naive))
    } else {
        Local
            .from_local_datetime(&naive)
            .earliest()
            .map(|t| t.with_timezone(&Utc))
    }
}

/// Parse a Little Snitch `log-traffic` CSV (or anything with its header).
/// Returns outbound rows only; inbound rows and rows with no allowed
/// connection are dropped. Unparseable rows are counted, not fatal.
pub fn parse_connections(text: &str, utc: bool) -> Result<(Vec<Connection>, usize), String> {
    let mut lines = text.lines().filter(|l| !l.trim().is_empty());
    let header = lines.next().ok_or("empty log: no header row")?;
    let cols: Vec<String> = split_csv(header)
        .into_iter()
        .map(|c| c.to_lowercase())
        .collect();
    let idx = |name: &str| cols.iter().position(|c| c == &name.to_lowercase());
    let need = |name: &str| idx(name).ok_or_else(|| format!("log has no '{name}' column"));
    let (c_date, c_dir, c_ip) = (need("date")?, need("direction")?, need("ipAddress")?);
    let c_host = idx("remoteHostname");
    let c_port = idx("port");
    let c_conn = idx("connectCount");
    let c_deny = idx("denyCount");
    let c_exe = need("connectingExecutable")?;
    let c_parent = idx("parentAppExecutable");

    let mut out = Vec::new();
    let mut bad = 0usize;
    for line in lines {
        let f = split_csv(line);
        let get = |i: Option<usize>| i.and_then(|i| f.get(i)).cloned().unwrap_or_default();
        if !get(Some(c_dir)).eq_ignore_ascii_case("out") {
            continue;
        }
        let Some(at) = parse_time(&get(Some(c_date)), utc) else {
            bad += 1;
            continue;
        };
        let connects: u64 = get(c_conn).parse().unwrap_or(1);
        let denies: u64 = get(c_deny).parse().unwrap_or(0);
        let allowed = connects.saturating_sub(denies);
        if allowed == 0 {
            continue;
        }
        let ip = get(Some(c_ip));
        let named = get(c_host);
        let host = if named.is_empty() { ip.clone() } else { named };
        out.push(Connection {
            at,
            host: normalise_host(&host),
            ip,
            port: get(c_port).parse().ok(),
            allowed,
            executable: get(Some(c_exe)),
            parent: get(c_parent),
        });
    }
    Ok((out, bad))
}

fn normalise_host(h: &str) -> String {
    h.trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_lowercase()
}

/// `host:port`, `[v6]:port` or bare host → (host, port).
fn split_host_port(s: &str) -> (String, Option<u16>) {
    if let Some(rest) = s.strip_prefix('[') {
        if let Some((h, tail)) = rest.split_once(']') {
            return (
                normalise_host(h),
                tail.strip_prefix(':').and_then(|p| p.parse().ok()),
            );
        }
    }
    match s.rsplit_once(':') {
        Some((h, p)) if !h.contains(':') => match p.parse() {
            Ok(port) => (normalise_host(h), Some(port)),
            Err(_) => (normalise_host(s), None),
        },
        _ => (normalise_host(s), None),
    }
}

// ── Receipts ─────────────────────────────────────────────────────────────

/// The destination a Block reason names, if it is an egress-rule block.
fn blocked_destination(reason: &str) -> Option<(String, Option<u16>)> {
    let rest = reason.strip_prefix("egress denied: ")?;
    if rest.starts_with("destination '") {
        return None; // unparseable endpoint: nothing to match a socket to
    }
    let token = if let Some(after) = rest.strip_prefix("scheme '") {
        after.split(" for ").nth(1)?.split_whitespace().next()?
    } else {
        rest.split_whitespace().next()?
    };
    Some(split_host_port(token))
}

/// Destinations named by egress receipts in `entries`.
pub fn receipt_destinations(entries: &[AuditEntry]) -> Vec<ReceiptDest> {
    let mut out = Vec::new();
    for e in entries {
        match &e.policy_decision {
            PolicyDecision::Allow { conditions } => {
                for c in conditions {
                    if let Some(d) = c.strip_prefix(zp_policy::EGRESS_CONDITION_PREFIX) {
                        let (host, port) = split_host_port(d);
                        out.push(ReceiptDest {
                            at: e.timestamp,
                            host,
                            port,
                            allowed: true,
                            entry_hash: e.entry_hash.clone(),
                        });
                    }
                }
            }
            PolicyDecision::Block { reason, .. } => {
                if let Some((host, port)) = blocked_destination(reason) {
                    out.push(ReceiptDest {
                        at: e.timestamp,
                        host,
                        port,
                        allowed: false,
                        entry_hash: e.entry_hash.clone(),
                    });
                }
            }
            _ => {}
        }
    }
    out
}

// ── Classification ───────────────────────────────────────────────────────

fn is_local(host: &str) -> bool {
    if host == "localhost" || host.ends_with(".local") {
        return true;
    }
    match host.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(v4)) => {
            v4.is_loopback() || v4.is_private() || v4.is_link_local() || v4.is_unspecified()
        }
        Ok(std::net::IpAddr::V6(v6)) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || (v6.segments()[0] & 0xfe00) == 0xfc00 // ULA
                || (v6.segments()[0] & 0xffc0) == 0xfe80 // link-local
        }
        Err(_) => false,
    }
}

fn suffix_match(host: &str, suffix: &str) -> bool {
    let suffix = suffix.trim_start_matches('.').to_lowercase();
    host == suffix || host.ends_with(&format!(".{suffix}"))
}

fn is_zp_process(c: &Connection, processes: &[String]) -> bool {
    [c.executable.as_str(), c.parent.as_str()]
        .iter()
        .any(|exe| {
            if exe.is_empty() {
                return false;
            }
            let base = exe.rsplit('/').next().unwrap_or(exe);
            processes.iter().any(|p| {
                if p.contains('/') {
                    exe.contains(p.as_str())
                } else {
                    base == p
                }
            })
        })
}

/// Classify every ZP-owned, outbound, non-local connection.
pub fn reconcile(conns: &[Connection], receipts: &[ReceiptDest], opt: &Options) -> Vec<Verdict> {
    let window = chrono::Duration::seconds(opt.window_secs);
    let near = |r: &ReceiptDest, c: &Connection| {
        (r.host == c.host || r.host == normalise_host(&c.ip))
            && (r.port.is_none() || c.port.is_none() || r.port == c.port)
            && (r.at - c.at).abs() <= window
    };
    conns
        .iter()
        .filter(|c| is_zp_process(c, &opt.processes) && !is_local(&c.host) && !is_local(&c.ip))
        .map(|c| {
            if let Some(r) = receipts.iter().find(|r| r.allowed && near(r, c)) {
                return Verdict {
                    conn: c.clone(),
                    class: Class::Receipted,
                    receipt: Some(r.entry_hash.clone()),
                };
            }
            if let Some(r) = receipts.iter().find(|r| !r.allowed && near(r, c)) {
                return Verdict {
                    conn: c.clone(),
                    class: Class::BlockedButConnected,
                    receipt: Some(r.entry_hash.clone()),
                };
            }
            let infra = KNOWN_INFRASTRUCTURE
                .iter()
                .map(|s| s.to_string())
                .chain(opt.infra.iter().cloned())
                .any(|s| suffix_match(&c.host, &s));
            Verdict {
                conn: c.clone(),
                class: if infra {
                    Class::Infrastructure
                } else {
                    Class::Unreceipted
                },
                receipt: None,
            }
        })
        .collect()
}

/// Per-class, per-host totals for the report.
pub fn summarise(verdicts: &[Verdict]) -> BTreeMap<(Class, String), (u64, usize)> {
    let mut m: BTreeMap<(Class, String), (u64, usize)> = BTreeMap::new();
    for v in verdicts {
        let e = m.entry((v.class, v.conn.host.clone())).or_default();
        e.0 += v.conn.allowed;
        e.1 += 1;
    }
    m
}

#[cfg(test)]
mod tests {
    use super::*;

    const HDR: &str = "date,direction,uid,ipAddress,remoteHostname,protocol,port,connectCount,denyCount,byteCountIn,byteCountOut,connectingExecutable,parentAppExecutable";

    fn t(s: &str) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339(s).unwrap().with_timezone(&Utc)
    }

    fn rd(at: &str, host: &str, port: u16, allowed: bool) -> ReceiptDest {
        ReceiptDest {
            at: t(at),
            host: host.into(),
            port: Some(port),
            allowed,
            entry_hash: format!("h-{host}"),
        }
    }

    #[test]
    fn parses_little_snitch_csv_by_header_name() {
        let log = format!(
            "{HDR}\n\
             2026-11-15 12:00:00,out,501,104.18.1.1,api.openai.com,6,443,3,0,100,200,/usr/local/bin/zp,\n\
             2026-11-15 12:00:00,in,501,10.0.0.2,,6,22,1,0,0,0,/usr/sbin/sshd,\n\
             2026-11-15 12:00:30,out,501,47.1.1.1,,6,443,2,2,0,0,/usr/local/bin/zp,\n\
             2026-11-15 12:01:00,out,501,8.8.8.8,\"dns.google\",17,53,1,0,1,1,\"/Applications/My, App.app/x\",\n\
             garbage,out,501,1.1.1.1,,6,443,1,0,0,0,zp,\n"
        );
        let (rows, bad) = parse_connections(&log, true).unwrap();
        assert_eq!(bad, 1, "the garbage date row is counted, not fatal");
        assert_eq!(
            rows.len(),
            2,
            "inbound and fully-denied rows are dropped: {rows:?}"
        );
        assert_eq!(rows[0].host, "api.openai.com");
        assert_eq!(rows[0].port, Some(443));
        assert_eq!(rows[0].allowed, 3);
        assert_eq!(rows[0].at, t("2026-11-15T12:00:00Z"));
        assert_eq!(
            rows[1].executable, "/Applications/My, App.app/x",
            "quoted comma survives"
        );
    }

    #[test]
    fn missing_required_column_is_an_error() {
        assert!(parse_connections("date,direction\n", true).is_err());
    }

    #[test]
    fn block_reasons_yield_their_destination() {
        assert_eq!(
            blocked_destination(
                "egress denied: www.sec.gov:443 is not on the allow list (mode: allowlist)"
            ),
            Some(("www.sec.gov".into(), Some(443)))
        );
        assert_eq!(
            blocked_destination("egress denied: bucket.oss-cn-hangzhou.aliyuncs.com:443 matches 'aliyuncs.com' in the built-in deny list"),
            Some(("bucket.oss-cn-hangzhou.aliyuncs.com".into(), Some(443)))
        );
        assert_eq!(
            blocked_destination("egress denied: scheme 'ftp' not permitted for files.example.com:21 (allowed: https)"),
            Some(("files.example.com".into(), Some(21)))
        );
        assert_eq!(
            blocked_destination("egress denied: [2001:db8::1]:443 is not on the allow list"),
            Some(("2001:db8::1".into(), Some(443)))
        );
        assert_eq!(
            blocked_destination("egress denied: destination 'x' could not be parsed (bad)"),
            None
        );
        assert_eq!(blocked_destination("rate limited"), None);
    }

    fn conn(at: &str, host: &str, port: u16, exe: &str) -> Connection {
        Connection {
            at: t(at),
            host: host.into(),
            ip: "203.0.113.9".into(),
            port: Some(port),
            allowed: 1,
            executable: exe.into(),
            parent: String::new(),
        }
    }

    #[test]
    fn classifies_receipted_bypassed_infra_and_unreceipted() {
        let conns = vec![
            conn(
                "2026-11-15T12:00:00Z",
                "api.groq.com",
                443,
                "/usr/local/bin/zp",
            ),
            conn(
                "2026-11-15T12:00:00Z",
                "bucket.aliyuncs.com",
                443,
                "/Users/alice/projects/zeropoint/target/release/zp",
            ),
            conn(
                "2026-11-15T12:00:00Z",
                "alice.btc.calendar.opentimestamps.org",
                443,
                "zp",
            ),
            conn("2026-11-15T12:00:00Z", "r.jina.ai", 443, "zp"),
            conn("2026-11-15T12:00:00Z", "r.jina.ai", 443, "/usr/bin/curl"), // not ZP
            conn("2026-11-15T12:00:00Z", "127.0.0.1", 11434, "zp"),          // local
            conn("2026-11-15T12:10:00Z", "api.groq.com", 443, "zp"),         // outside window
        ];
        let receipts = vec![
            rd("2026-11-15T12:00:40Z", "api.groq.com", 443, true),
            rd("2026-11-15T11:59:50Z", "bucket.aliyuncs.com", 443, false),
        ];
        let v = reconcile(&conns, &receipts, &Options::default());
        let classes: Vec<_> = v.iter().map(|v| (v.conn.host.as_str(), v.class)).collect();
        assert_eq!(
            classes,
            vec![
                ("api.groq.com", Class::Receipted),
                ("bucket.aliyuncs.com", Class::BlockedButConnected),
                (
                    "alice.btc.calendar.opentimestamps.org",
                    Class::Infrastructure
                ),
                ("r.jina.ai", Class::Unreceipted),
                ("api.groq.com", Class::Unreceipted),
            ]
        );
        assert_eq!(v.iter().filter(|v| v.class.is_finding()).count(), 3);
    }

    #[test]
    fn port_must_agree_when_both_sides_know_it() {
        let c = vec![conn("2026-11-15T12:00:00Z", "example.com", 8443, "zp")];
        let r = vec![rd("2026-11-15T12:00:00Z", "example.com", 443, true)];
        assert_eq!(
            reconcile(&c, &r, &Options::default())[0].class,
            Class::Unreceipted
        );
    }

    #[test]
    fn suffix_match_respects_dot_boundary() {
        assert!(suffix_match(
            "a.pool.opentimestamps.org",
            "pool.opentimestamps.org"
        ));
        assert!(!suffix_match(
            "evilpool.opentimestamps.org.attacker.net",
            "opentimestamps.org"
        ));
        assert!(!suffix_match("notexample.org", "example.org"));
    }
}
