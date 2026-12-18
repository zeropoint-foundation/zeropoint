//! Reproduce the server's P2 findings using the server's own verifier, then
//! name the exact field and byte that moved in each one.
//!
//! Two facts are established and neither explains the boot log:
//!
//!   * `tools/chain-check/p2_probe.py` -- every row's raw column bytes hash
//!     to its stored `entry_hash`. The chain is intact.
//!   * an earlier version of this example -- every row deserializes into the
//!     current `ActorId` / `AuditAction` / `PolicyDecision` / `Receipt`.
//!     There is no schema drift.
//!
//! Yet `zp serve` reports ~201 P2 "content hash mismatch -- possible
//! tampering" findings against `audit_entries` on boot.
//!
//! So this does not reimplement anything. It opens the store with
//! `AuditStore::open_readonly` and calls `verify_with_catalog()` -- the same
//! call `zp serve` makes at startup and `zp verify` makes on demand. Whatever
//! comes back is definitionally what the server sees; there is no copy of the
//! read path here that could drift from the real one.
//!
//! Then, for every P2 finding, it canonicalises all nine components of the
//! hash preimage twice: once from the parsed type (what the server hashes)
//! and once straight from the stored column text (what sealing hashed). The
//! preimage is built from exactly those nine things, so whichever pair
//! differs IS the bug, with no inference left over.
//!
//! An earlier version of this file gated the hash comparison behind a
//! deserialization check, so it only looked at rows it already believed were
//! broken and reported a clean bill of health. Measuring only where you
//! expect the fault is how you confirm a wrong hypothesis.
//!
//! Read-only. Safe against the live server.
//!
//! Usage:
//!   cargo run --release -p zp-audit --example schema_readability
//!   cargo run --release -p zp-audit --example schema_readability -- --db /path/to/audit.db
//!   cargo run --release -p zp-audit --example schema_readability -- --samples 6

use std::collections::BTreeMap;

use rusqlite::{Connection, OpenFlags};
use serde_json::Value;
use zp_core::{
    canonical_string, ActorId, AuditAction, AuditEntry, AuditId, ConversationId, PolicyDecision,
    Receipt,
};

const COLS: &str = "rowid, id, timestamp, prev_hash, entry_hash, actor, action, \
                    conversation_id, policy_decision, policy_module, receipt, signatures";

/// One column's contribution to the preimage, canonicalised both ways.
struct FieldCheck {
    name: &'static str,
    /// The stored column text, verbatim, and the parsed value re-serialized
    /// the same way it was written. Differs when the bytes moved for any
    /// reason -- including ones the canonical form normalises away.
    raw: Option<(String, String)>,
    /// What the original sealing hashed: the stored text, reparsed as a bare
    /// `Value` (lossless -- no domain types involved).
    stored: String,
    /// What the server hashes today: the value after a round trip through
    /// the Rust type.
    roundtrip: String,
}

impl FieldCheck {
    /// Hash-relevant divergence: the canonical (sorted-key) forms differ.
    fn differs(&self) -> bool {
        self.stored != self.roundtrip
    }

    /// Byte-level divergence against the stored text. A field can be
    /// canonically equal and still differ here -- that is precisely the
    /// case where re-serialization has changed the bytes under us.
    fn raw_differs(&self) -> bool {
        matches!(&self.raw, Some((a, b)) if a != b)
    }
}

fn canon_raw(raw: &str) -> String {
    match serde_json::from_str::<Value>(raw) {
        Ok(v) => canonical_string(&v),
        Err(e) => format!("<unparseable: {e}>"),
    }
}

/// Re-serialize a parsed value the way the column was originally written
/// (`serde_json::to_string`), so it can be compared against the stored text
/// with NOTHING normalised on either side.
///
/// This is the comparison that matters and the one the canonical form
/// cannot make. `canon_raw` parses the stored text and re-emits it with
/// today's serde_json; `canon_typed` does the same to the parsed value. Any
/// difference between today's serialization and the serialization that
/// sealed the row -- number formatting above all, since `Value::Number`
/// keeps an f64 and not the literal -- is erased by both sides before the
/// comparison happens. The stored column text is the only surviving witness
/// to what sealing actually hashed.
fn reser<T: serde::Serialize>(v: &T) -> String {
    serde_json::to_string(v).unwrap_or_else(|e| format!("<unserializable: {e}>"))
}

fn canon_typed<T: serde::Serialize>(v: &T) -> String {
    match serde_json::to_value(v) {
        Ok(v) => canonical_string(&v),
        Err(e) => format!("<unserializable: {e}>"),
    }
}

fn first_divergence(a: &str, b: &str) -> Option<usize> {
    a.bytes().zip(b.bytes()).position(|(x, y)| x != y).or({
        if a.len() == b.len() {
            None
        } else {
            Some(a.len().min(b.len()))
        }
    })
}

fn window(s: &str, at: usize, span: usize) -> String {
    let start = at.saturating_sub(span / 2);
    let end = (at + span).min(s.len());
    // Nudge to char boundaries so slicing can't panic mid-diagnostic.
    let start = (start..=at).find(|i| s.is_char_boundary(*i)).unwrap_or(0);
    let end = (end..=s.len())
        .find(|i| s.is_char_boundary(*i))
        .unwrap_or(s.len());
    format!("{}{}", if start > 0 { "..." } else { "" }, &s[start..end])
}

struct Report {
    /// Rows the verifier examined (live table only -- that is its scope).
    entries_checked: usize,
    /// Findings grouped by catalog rule, as the server would log them.
    by_rule: BTreeMap<String, u64>,
    /// P2 rows, grouped by which preimage field moved in CANONICAL form.
    by_field: BTreeMap<&'static str, u64>,
    /// P2 rows, grouped by which field's BYTES differ from the stored column
    /// text. This is the comparison that survives normalisation.
    by_field_raw: BTreeMap<&'static str, u64>,
    /// Timestamp span of affected rows: tight points at a code or dependency
    /// version, scattered points at the data.
    first_ts: Option<String>,
    last_ts: Option<String>,
    /// P2 rows where nothing diverged -- would place the fault inside
    /// `compute_entry_hash` rather than in any input to it.
    unexplained: u64,
    /// P2 entry ids the verifier named but no row carries. Should be zero;
    /// non-zero would mean the verifier and this lookup disagree about which
    /// table they are reading.
    not_found: u64,
    samples: Vec<String>,
}

/// Pull one row back by its `entry_hash`, from whichever table holds it.
fn row_by_hash(conn: &Connection, entry_hash: &str) -> rusqlite::Result<Option<StoredRow>> {
    for table in ["audit_entries", "audit_entries_archive"] {
        if !table_exists(conn, table) {
            continue;
        }
        let sql = format!("SELECT {COLS} FROM {table} WHERE entry_hash = ?1 LIMIT 1");
        let mut stmt = conn.prepare(&sql)?;
        let mut rows = stmt.query([entry_hash])?;
        if let Some(row) = rows.next()? {
            return Ok(Some(StoredRow {
                table,
                rowid: row.get(0)?,
                id: row.get(1)?,
                timestamp: row.get(2)?,
                prev_hash: row.get(3)?,
                entry_hash: row.get(4)?,
                actor: row.get(5)?,
                action: row.get(6)?,
                conversation_id: row.get(7)?,
                policy_decision: row.get(8)?,
                policy_module: row.get(9)?,
                receipt: row.get(10)?,
            }));
        }
    }
    Ok(None)
}

struct StoredRow {
    table: &'static str,
    rowid: i64,
    id: String,
    timestamp: String,
    prev_hash: String,
    entry_hash: String,
    actor: String,
    action: String,
    conversation_id: String,
    policy_decision: String,
    policy_module: String,
    receipt: Option<String>,
}

/// Rebuild the entry exactly as `export_chain` does, then compare every
/// preimage component against the stored text.
fn localise(r: &StoredRow) -> (Vec<FieldCheck>, String) {
    let id = uuid::Uuid::parse_str(&r.id).unwrap_or_else(|_| uuid::Uuid::nil());
    let timestamp = chrono::DateTime::parse_from_rfc3339(&r.timestamp)
        .ok()
        .map(|dt| dt.with_timezone(&chrono::Utc))
        .unwrap_or_else(chrono::Utc::now);
    let actor: ActorId =
        serde_json::from_str(&r.actor).unwrap_or_else(|_| ActorId::System("unknown".to_string()));
    let action: AuditAction =
        serde_json::from_str(&r.action).unwrap_or_else(|_| AuditAction::SystemEvent {
            event: "unknown".to_string(),
        });
    let conversation_id = ConversationId(
        uuid::Uuid::parse_str(&r.conversation_id).unwrap_or_else(|_| uuid::Uuid::nil()),
    );
    let policy_decision: PolicyDecision =
        serde_json::from_str(&r.policy_decision).unwrap_or_else(|_| PolicyDecision::Block {
            reason: "unknown".to_string(),
            policy_module: "unknown".to_string(),
        });
    let receipt: Option<Receipt> = r
        .receipt
        .as_ref()
        .and_then(|json| serde_json::from_str(json).ok());

    let entry = AuditEntry {
        id: AuditId(id),
        timestamp,
        prev_hash: r.prev_hash.clone(),
        entry_hash: r.entry_hash.clone(),
        actor,
        action,
        conversation_id,
        policy_decision,
        policy_module: r.policy_module.clone(),
        receipt,
        signatures: Vec::new(),
    };

    let checks = vec![
        FieldCheck {
            name: "id",
            raw: None,
            stored: r.id.clone(),
            roundtrip: entry.id.0.to_string(),
        },
        FieldCheck {
            name: "timestamp",
            raw: None,
            stored: r.timestamp.clone(),
            roundtrip: entry.timestamp.to_rfc3339(),
        },
        FieldCheck {
            name: "prev_hash",
            raw: None,
            stored: r.prev_hash.clone(),
            roundtrip: entry.prev_hash.clone(),
        },
        FieldCheck {
            name: "conversation_id",
            raw: None,
            stored: r.conversation_id.clone(),
            roundtrip: entry.conversation_id.0.to_string(),
        },
        FieldCheck {
            name: "policy_module",
            raw: None,
            stored: r.policy_module.clone(),
            roundtrip: entry.policy_module.clone(),
        },
        FieldCheck {
            name: "actor",
            raw: Some((r.actor.clone(), reser(&entry.actor))),
            stored: canon_raw(&r.actor),
            roundtrip: canon_typed(&entry.actor),
        },
        FieldCheck {
            name: "action",
            raw: Some((r.action.clone(), reser(&entry.action))),
            stored: canon_raw(&r.action),
            roundtrip: canon_typed(&entry.action),
        },
        FieldCheck {
            name: "policy_decision",
            raw: Some((r.policy_decision.clone(), reser(&entry.policy_decision))),
            stored: canon_raw(&r.policy_decision),
            roundtrip: canon_typed(&entry.policy_decision),
        },
        FieldCheck {
            name: "receipt",
            raw: match (&r.receipt, &entry.receipt) {
                (Some(stored), Some(parsed)) => Some((stored.clone(), reser(parsed))),
                _ => None,
            },
            stored: r
                .receipt
                .as_deref()
                .map(canon_raw)
                .unwrap_or_else(|| "null".into()),
            roundtrip: entry
                .receipt
                .as_ref()
                .map(canon_typed)
                .unwrap_or_else(|| "null".into()),
        },
    ];
    (checks, zp_audit::chain::recompute_entry_hash(&entry))
}

fn table_exists(conn: &Connection, name: &str) -> bool {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name=?1)",
        [name],
        |r| r.get::<_, i64>(0),
    )
    .unwrap_or(0)
        == 1
}

fn main() {
    // Resolve the data dir the way the server does — honouring ZP_DATA_DIR
    // and ZP_HOME — rather than assuming ~/ZeroPoint/data. A diagnostic that
    // silently reads a different database than the one being complained about
    // is worse than no diagnostic.
    let mut db = zp_core::paths::data_dir()
        .map(|d| d.join("audit.db").to_string_lossy().into_owned())
        .unwrap_or_default();
    let mut max_samples = 4usize;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--db" => db = args.next().unwrap_or(db),
            "--samples" => {
                max_samples = args
                    .next()
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(max_samples)
            }
            other => {
                eprintln!("unknown argument: {other}");
                std::process::exit(2);
            }
        }
    }

    if db.is_empty() {
        eprintln!("could not resolve a data dir — pass --db explicitly");
        std::process::exit(2);
    }
    if !std::path::Path::new(&db).exists() {
        eprintln!("no such DB: {db}\n(pass --db; the server logs its data dir at boot)");
        std::process::exit(2);
    }

    println!("db: {db}");
    println!("verifier: AuditStore::verify_with_catalog() -- the server's own call");
    println!();

    // The server's verifier, not a copy of it.
    let store = match zp_audit::AuditStore::open_readonly(&db) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("cannot open store: {e}");
            std::process::exit(2);
        }
    };
    let vreport = match store.verify_with_catalog() {
        Ok(r) => r,
        Err(e) => {
            eprintln!("verify_with_catalog failed: {e}");
            std::process::exit(2);
        }
    };

    let mut rep = Report {
        entries_checked: vreport.entries_checked,
        by_rule: BTreeMap::new(),
        by_field: BTreeMap::new(),
        by_field_raw: BTreeMap::new(),
        first_ts: None,
        last_ts: None,
        unexplained: 0,
        not_found: 0,
        samples: Vec::new(),
    };
    for f in &vreport.findings {
        *rep.by_rule.entry(f.rule.clone()).or_insert(0) += 1;
    }

    println!(
        "entries examined: {}   (scope: whatever verify_with_catalog reads)",
        rep.entries_checked
    );
    println!(
        "signature checks: {}   failures: {}",
        vreport.signature_checks, vreport.signature_failures
    );
    println!("findings by rule:");
    for (rule, n) in &rep.by_rule {
        println!("    {rule:<6} {n:>8}");
    }
    println!();

    // A separate read-only handle for pulling raw column text back.
    let conn = match Connection::open_with_flags(
        format!("file:{db}?mode=ro"),
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI,
    ) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("cannot open {db} for row lookup: {e}");
            std::process::exit(2);
        }
    };

    for f in vreport.findings.iter().filter(|f| f.rule == "P2") {
        let row = match row_by_hash(&conn, &f.entry_id) {
            Ok(Some(r)) => r,
            Ok(None) => {
                rep.not_found += 1;
                continue;
            }
            Err(e) => {
                eprintln!("lookup of {} failed: {e}", f.entry_id);
                continue;
            }
        };
        let (checks, recomputed) = localise(&row);
        let diverged: Vec<&FieldCheck> = checks.iter().filter(|c| c.differs()).collect();
        let raw_diverged: Vec<&FieldCheck> = checks.iter().filter(|c| c.raw_differs()).collect();
        if diverged.is_empty() && raw_diverged.is_empty() {
            rep.unexplained += 1;
        }
        for c in &diverged {
            *rep.by_field.entry(c.name).or_insert(0) += 1;
        }
        for c in &raw_diverged {
            *rep.by_field_raw.entry(c.name).or_insert(0) += 1;
        }
        if rep.first_ts.is_none() {
            rep.first_ts = Some(row.timestamp.clone());
        }
        rep.last_ts = Some(row.timestamp.clone());

        if rep.samples.len() < max_samples {
            let mut s = String::new();
            s.push_str(&format!(
                "--- {} rowid {} @ {} ---\n",
                row.table, row.rowid, row.timestamp
            ));
            s.push_str(&format!("    stored hash      {}\n", row.entry_hash));
            s.push_str(&format!("    server recompute {recomputed}\n"));
            if diverged.is_empty() && raw_diverged.is_empty() {
                s.push_str(
                    "    NO field diverged, canonically or byte-for-byte -- the fault is\n                 inside compute_entry_hash itself, not in any input to it.\n",
                );
            }
            for c in &raw_diverged {
                let (sealed, today) = c.raw.as_ref().unwrap();
                s.push_str(&format!(
                    "    field `{}` -- STORED BYTES vs RE-SERIALIZED TODAY:\n",
                    c.name
                ));
                s.push_str(&format!(
                    "        canonically equal: {}  <- why the sorted-form check missed it\n",
                    !c.differs()
                ));
                match first_divergence(sealed, today) {
                    Some(at) => {
                        s.push_str(&format!("        at byte {at}\n"));
                        s.push_str(&format!("        sealed: {}\n", window(sealed, at, 140)));
                        s.push_str(&format!("        today:  {}\n", window(today, at, 140)));
                    }
                    None => s.push_str("        (equal -- comparison logic is wrong)\n"),
                }
            }
            for c in &diverged {
                s.push_str(&format!("    field `{}` differs:\n", c.name));
                match first_divergence(&c.stored, &c.roundtrip) {
                    Some(at) => {
                        s.push_str(&format!("        at byte {at}\n"));
                        s.push_str(&format!(
                            "        sealed:    {}\n",
                            window(&c.stored, at, 120)
                        ));
                        s.push_str(&format!(
                            "        roundtrip: {}\n",
                            window(&c.roundtrip, at, 120)
                        ));
                    }
                    None => s.push_str("        (equal bytes -- comparison logic is wrong)\n"),
                }
            }
            rep.samples.push(s);
        }
    }

    let p2 = rep.by_rule.get("P2").copied().unwrap_or(0);
    if p2 > 0 {
        if let (Some(f), Some(l)) = (&rep.first_ts, &rep.last_ts) {
            println!("P2 rows span: {f}  ..  {l}");
            println!();
        }
        println!("P2 rows, by which field's STORED BYTES differ from re-serializing:");
        if rep.by_field_raw.is_empty() {
            println!("    (none)");
        }
        let mut vr: Vec<_> = rep.by_field_raw.iter().collect();
        vr.sort_by(|a, b| b.1.cmp(a.1));
        for (field, n) in vr {
            println!("    {field:<20} {n:>8}");
        }
        println!();
        println!("P2 rows, by which field differs in CANONICAL form:");
        if rep.by_field.is_empty() {
            println!("    (none -- if the raw tally above is non-empty, the change is one");
            println!("     that canonicalising through today's serde_json erases: the");
            println!("     serialization moved, not the value)");
        }
        let mut v: Vec<_> = rep.by_field.iter().collect();
        v.sort_by(|a, b| b.1.cmp(a.1));
        for (field, n) in v {
            println!("    {field:<20} {n:>8}");
        }
        println!("    (a row can appear under more than one field)");
        println!();
        if rep.unexplained > 0 {
            println!(
                "{} P2 row(s) mismatched with no field diverging in EITHER comparison --\n                 the fault is in compute_entry_hash's shape, not its inputs.",
                rep.unexplained
            );
            println!();
        }
        if rep.not_found > 0 {
            println!(
                "{} P2 entry id(s) matched no row in either table -- the verifier and\n                 this lookup disagree about what they are reading.",
                rep.not_found
            );
            println!();
        }
    }

    for s in &rep.samples {
        println!("{s}");
    }

    println!("{}", "=".repeat(72));
    if p2 == 0 {
        // Zero is the correct state, and this branch used to insinuate
        // otherwise -- it told the operator to go looking for a wrong data
        // dir, because it was written while P2 findings were still expected.
        // A diagnostic that reads a clean result as a probable mistake is the
        // same defect it exists to catch.
        println!("No P2 findings: content hashes reproduce for every entry the");
        println!("verifier read. Since serde_json/float_roundtrip landed, this is");
        println!("the expected result -- the chain was always intact and the");
        println!("reader now agrees with it.");
        if rep.by_rule.contains_key("P1") {
            println!();
            println!("The P1 finding is separate and still open: verify_with_catalog");
            println!("reads `audit_entries` only, so the live window's first row looks");
            println!("parentless when its parent is in `audit_entries_archive`. The");
            println!("seam itself is sound -- p2_probe.py walks both tables and reports");
            println!("zero breaks.");
        }
    } else {
        println!("{p2} P2 finding(s), reproduced through the server's own verifier.");
        println!("The raw bytes verified clean independently, so each of these is a");
        println!("read-path artifact. The field named above is where it happens.");
    }
}
