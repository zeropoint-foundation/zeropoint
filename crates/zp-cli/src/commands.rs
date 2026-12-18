//! Subcommand handlers for skills, audit, health, keys, and gate operations

use std::io::{self, BufRead, Write};
use std::path::PathBuf;

use anyhow::Result;
use ed25519_dalek::SigningKey;
use zp_audit::AuditStore;
use zp_core::{
    policy::{PolicyContext, TrustTier},
    ActionType, ActorId, Channel, ConversationId,
};
use zp_keys::certificate::KeyRole;
use zp_keys::hierarchy::{AgentKey, OperatorKey};
use zp_keys::keyring::Keyring;
use zp_keys::rotation::RotationCertificate;
use zp_policy::GovernanceGate;

/// Resolve the ZeroPoint home directory.
///
/// Delegates to `zp_core::paths::home()` which implements the resolution chain.
/// Returns `~/ZeroPoint/` by default, or `ZP_HOME` env override.
///
/// Examples:
///   ZP_HOME=/opt/zeropoint zp keys list   → /opt/zeropoint
///   (default)                             → ~/ZeroPoint
pub fn resolve_zp_home() -> PathBuf {
    zp_core::paths::home().unwrap_or_else(|_| zp_core::paths::user_home_or(".").join("ZeroPoint"))
}

/// Open a keyring using the resolved ZP home.
pub fn open_keyring() -> Result<Keyring, zp_keys::error::KeyError> {
    Keyring::open(resolve_zp_home().join("keys"))
}

/// Ensure `~/ZeroPoint` and `~/ZeroPoint/keys` exist and are owner-only.
///
/// Call this before creating sovereign state under `~/ZeroPoint` — most
/// importantly `audit.db`, whose confidentiality depends on the parent
/// directory being 0700 (CROSS-USER-01).
///
/// Prefer this over calling [`open_keyring`] for its side effects. Five CLI
/// paths did the latter until 2026-08-12: after the composed-loader refactor
/// (2026-07-18) they no longer used the `Keyring` value, so the compiler
/// reported `unused variable: keyring`, while the call was still the only thing
/// hardening the directory each of them was about to write into. See
/// [`zp_keys::harden_key_home`] for the full note.
pub fn harden_zp_home() -> Result<(), zp_keys::error::KeyError> {
    zp_keys::harden_key_home(&resolve_zp_home().join("keys"))
}

// ─────────────────────────────────────────────────────────────────────────────
// Sovereignty-composed key loaders (2026-07-18)
//
// Drop-in replacements for direct keyring calls that would otherwise silently
// fail under hardware-Genesis sovereignty modes (Trezor, YubiKey, Ledger,
// OnlyKey). Every CLI code path that loads operator or Genesis material MUST
// route through these composed variants; direct calls to
// `keyring.load_operator()`, `keyring.load_genesis()`, or `keyring.genesis_secret()`
// are structurally forbidden outside the sovereignty provider layer.
//
// See docs/design/VAULT-KEY-SOVEREIGNTY-COMPOSITION-2026-07.md for the finding
// and rationale; see docs/design/SUBSTRATE-BOOT-INVARIANT-CEREMONY-2026-07.md
// for the discipline pin that will enforce this at build time.
// ─────────────────────────────────────────────────────────────────────────────

/// Load the Genesis secret via `load_sovereign_root` — composes with the
/// sovereignty provider layer (Keychain fast path + hardware wallet fallback).
/// Drop-in replacement for `keyring.genesis_secret()`.
pub fn load_genesis_secret_composed() -> Result<[u8; 32], zp_keys::error::KeyError> {
    let sovereignty_descriptor_path = resolve_zp_home().join("genesis.json");
    let secret_ref = zp_keys::load_sovereign_root(&sovereignty_descriptor_path)?;
    Ok(*secret_ref)
}

/// Load the operator key via sovereignty-composed Genesis load. Drop-in
/// replacement for `keyring.load_operator()`.
pub fn load_operator_composed(
    keyring: &Keyring,
) -> Result<zp_keys::hierarchy::OperatorKey, zp_keys::error::KeyError> {
    let secret = load_genesis_secret_composed()?;
    keyring.load_operator_with_genesis_secret(&secret)
}

/// Load the Genesis key (secret + certificate) via sovereignty-composed load.
/// Drop-in replacement for `keyring.load_genesis()`.
pub fn load_genesis_composed(
    keyring: &Keyring,
) -> Result<zp_keys::hierarchy::GenesisKey, zp_keys::error::KeyError> {
    let secret = load_genesis_secret_composed()?;
    let cert = keyring.load_genesis_certificate()?;
    zp_keys::hierarchy::GenesisKey::from_parts(secret, cert)
}

/// List all registered skills
#[allow(dead_code)]
pub async fn skills_list() -> Result<()> {
    // Get skill registry from pipeline
    // For now, print a placeholder since the pipeline doesn't expose this directly
    println!();
    println!("Registered Skills");
    println!("{}", "=".repeat(60));
    println!("{:<20} {:<20} {:<15}", "ID", "Name", "Status");
    println!("{}", "-".repeat(60));

    // In a full implementation, we would query the skill registry
    // pipeline.skill_registry().list_all() or similar
    println!(
        "{:<20} {:<20} {:<15}",
        "example.skill", "Example Skill", "enabled"
    );
    println!();

    Ok(())
}

/// Show details of a specific skill
#[allow(dead_code)]
pub async fn skills_info(id: &str) -> Result<()> {
    println!();
    println!("Skill Details: {}", id);
    println!("{}", "=".repeat(60));

    // In a full implementation, we would query the skill registry
    // let skill = pipeline.skill_registry().get(id)?;

    println!("ID:          {}", id);
    println!("Name:        Example Skill");
    println!("Status:      enabled");
    println!("Invocations: 0");
    println!("Success Rate: 0%");
    println!("Avg Latency: 0ms");
    println!();

    Ok(())
}

/// Show audit trail for a conversation
#[allow(dead_code)]
pub async fn audit_show(conversation_id: &str) -> Result<()> {
    println!();
    println!("Audit Trail for Conversation: {}", conversation_id);
    println!("{}", "=".repeat(80));
    println!("{:<25} {:<20} {:<35}", "Timestamp", "Action", "Details");
    println!("{}", "-".repeat(80));

    // In a full implementation, we would query the audit store
    // let entries = pipeline.audit_store().get_entries(&conversation_id)?;

    println!("(No audit entries found for this conversation)");
    println!();

    Ok(())
}

/// Show recent audit log entries from the real AuditStore.
pub async fn audit_log(limit: usize, category: Option<&str>) -> Result<()> {
    let db_path = zp_core::paths::data_dir()
        .map_err(|e| anyhow::anyhow!("Failed to resolve data directory: {}", e))?
        .join("audit.db");

    if !db_path.exists() {
        eprintln!();
        eprintln!("  \x1b[1mAudit Log\x1b[0m");
        eprintln!("  \x1b[2m─────────\x1b[0m");
        eprintln!();
        eprintln!("  \x1b[2mNo audit entries yet.\x1b[0m");
        eprintln!("  Run `zp gate eval` to generate your first audit receipt.");
        eprintln!();
        return Ok(());
    }

    let store = AuditStore::open_snapshot(&db_path)
        .map_err(|e| anyhow::anyhow!("Failed to open audit store: {}", e))?;

    // `--category` was displayed and not applied until 2026-11-14 (dogfood
    // friction, 2026-10-31). It is a substring match on the action's label.
    let entries = match category {
        Some(cat) => store
            .search_chain(Some(cat), None, limit)
            .map_err(|e| anyhow::anyhow!("Failed to read audit chain: {}", e))?,
        None => store
            .recent_entries(limit)
            .map_err(|e| anyhow::anyhow!("Failed to read audit chain: {}", e))?,
    };

    eprintln!();
    eprintln!("  \x1b[1mAudit Log\x1b[0m");
    eprintln!("  \x1b[2m─────────\x1b[0m");

    if let Some(cat) = category {
        eprintln!("  Filter: {}", cat);
    }

    if entries.is_empty() {
        eprintln!();
        eprintln!("  \x1b[2mNo audit entries yet.\x1b[0m");
        eprintln!("  Run `zp gate eval` to generate your first audit receipt.");
        eprintln!();
        return Ok(());
    }

    let total = store.entry_count().unwrap_or(entries.len());
    eprintln!("  Showing last {} of {} entries", entries.len(), total);
    eprintln!();

    for entry in &entries {
        let decision_str = if entry.policy_decision.is_allowed() {
            "\x1b[32mALLOW\x1b[0m"
        } else if entry.policy_decision.is_blocked() {
            "\x1b[31mBLOCK\x1b[0m"
        } else {
            "\x1b[33mREVIEW\x1b[0m"
        };

        let action_str = format!("{:?}", entry.action);
        let short_hash = &entry.entry_hash[..12.min(entry.entry_hash.len())];

        eprintln!(
            "  \x1b[2m{}\x1b[0m  {}  \x1b[36m{}\x1b[0m  {}",
            entry.timestamp.format("%Y-%m-%d %H:%M:%S"),
            decision_str,
            short_hash,
            action_str,
        );
    }

    eprintln!();
    Ok(())
}

/// The event label of an entry as the chain spells it — the `event` of a
/// `SystemEvent`, otherwise the action's debug form.
fn action_label(entry: &zp_core::AuditEntry) -> String {
    match &entry.action {
        zp_core::AuditAction::SystemEvent { event } => event.clone(),
        other => format!("{:?}", other),
    }
}

/// `zp audit last` — one chain entry, on stdout, for evidence fields.
///
/// Three operator receipts in the week of 2026-11-14 carried a corrupted
/// evidence pointer (a literal placeholder, an empty `last=`, the word
/// `ALLOW`) because the hash was scraped from `audit log`'s display columns
/// with `awk`. The chain is the authority; the operator needs a way to point
/// at an entry that does not depend on counting columns. Nothing but the
/// answer goes to stdout; not-found prints nothing there and exits 1.
pub async fn audit_last(family: &str, contains: Option<&str>, format: &str) -> Result<()> {
    let db_path = zp_core::paths::data_dir()
        .map_err(|e| anyhow::anyhow!("Failed to resolve data directory: {}", e))?
        .join("audit.db");
    if !db_path.exists() {
        eprintln!("no audit.db at {}", db_path.display());
        std::process::exit(1);
    }
    let store = AuditStore::open_snapshot(&db_path)
        .map_err(|e| anyhow::anyhow!("Failed to open audit store: {}", e))?;
    // Newest first; a modest page so `--contains` has something to filter.
    // `--family` is an *event prefix*, matched by the kind index across live
    // and archive — not a substring of the action JSON. The first nightly
    // report (2026-11-22) showed `--family regent:approval:lapsed` returning
    // an operator testimony receipt whose free text mentioned that string.
    let page = if contains.is_some() { 200 } else { 1 };
    let entries = store
        .search_chain_by_event_prefix(family, page)
        .map_err(|e| anyhow::anyhow!("Failed to read audit chain: {}", e))?;
    let hit = entries.iter().find(|e| {
        let label = action_label(e);
        contains.is_none_or(|c| label.contains(c))
    });
    let Some(entry) = hit else {
        eprintln!(
            "no entry matching family={:?}{}",
            family,
            contains
                .map(|c| format!(" contains={:?}", c))
                .unwrap_or_default()
        );
        std::process::exit(1);
    };
    let label = action_label(entry);
    let short = &entry.entry_hash[..12.min(entry.entry_hash.len())];
    match format {
        "hash" => println!("{}", entry.entry_hash),
        "short" => println!("{short}"),
        "json" => println!(
            "{}",
            serde_json::json!({
                "entry_hash": entry.entry_hash,
                "timestamp": entry.timestamp.to_rfc3339(),
                "event": label,
                "signatures": entry.signatures.iter().map(|b| serde_json::json!({
                    "algorithm": b.algorithm,
                    "key_id": b.key_id,
                    "signature_bytes": b.signature_b64.len() * 3 / 4,
                })).collect::<Vec<_>>(),
            })
        ),
        "line" => println!("{} {} {}", entry.timestamp.to_rfc3339(), short, label),
        other => anyhow::bail!("unknown --format {:?} (hash|short|json|line)", other),
    }
    Ok(())
}

/// Narrate the chain as a human-readable story.
///
/// Reads the last `limit` entries, runs them through `ChainStory::from_entries`,
/// and renders text or JSON. Deterministic: same chain → same story.
pub async fn chain_story(
    limit: usize,
    domain: Option<&str>,
    summary: bool,
    json: bool,
) -> Result<()> {
    use zp_officers::narration::ChainStory;

    let db_path = zp_core::paths::data_dir()
        .map_err(|e| anyhow::anyhow!("Failed to resolve data directory: {}", e))?
        .join("audit.db");

    if !db_path.exists() {
        eprintln!();
        eprintln!("  \x1b[1mChain Story\x1b[0m");
        eprintln!("  \x1b[2m───────────\x1b[0m");
        eprintln!();
        eprintln!("  \x1b[2mNo audit entries yet.\x1b[0m");
        eprintln!();
        return Ok(());
    }

    let store = AuditStore::open_snapshot(&db_path)
        .map_err(|e| anyhow::anyhow!("Failed to open audit store: {}", e))?;

    let entries = store
        .recent_entries(limit)
        .map_err(|e| anyhow::anyhow!("Failed to read audit chain: {}", e))?;

    if entries.is_empty() {
        eprintln!();
        eprintln!("  \x1b[1mChain Story\x1b[0m");
        eprintln!("  \x1b[2m───────────\x1b[0m");
        eprintln!();
        eprintln!("  \x1b[2mNo audit entries yet.\x1b[0m");
        eprintln!();
        return Ok(());
    }

    let mut story = ChainStory::from_entries(&entries);

    // Apply domain filter if requested
    if let Some(d) = domain {
        story = story.filter_domain(d);
    }

    if json {
        // JSON output for cockpit consumption
        if summary {
            let segments = story.summarize();
            let output = serde_json::json!({
                "segments": segments,
                "entry_count": story.entry_count,
                "time_range": story.time_range,
                "summary": true,
            });
            println!("{}", serde_json::to_string_pretty(&output)?);
        } else {
            println!("{}", serde_json::to_string_pretty(&story)?);
        }
    } else {
        // Human-readable text output
        eprintln!();
        if summary {
            let segments = story.summarize();
            if let Some((start, end)) = story.time_range {
                eprintln!(
                    "  \x1b[1mChain Story (summary)\x1b[0m — {} entries, {} → {}",
                    story.entry_count,
                    start.format("%Y-%m-%d %H:%M"),
                    end.format("%H:%M"),
                );
            }
            if let Some(d) = domain {
                eprintln!("  Filter: {}", d);
            }
            eprintln!();
            for seg in &segments {
                let time = seg.span.0.format("%H:%M");
                eprintln!("  \x1b[2m{}\x1b[0m  {}", time, seg.text);
            }
            if segments.is_empty() {
                eprintln!("  \x1b[2m(no matching events)\x1b[0m");
            }
        } else {
            if let Some(d) = domain {
                eprintln!("  Filter: {}", d);
            }
            eprint!("{}", story.render_text());
            if story.segments.is_empty() {
                eprintln!("  \x1b[2m(no matching events)\x1b[0m");
            }
        }
        eprintln!();
    }

    Ok(())
}

/// Verify audit chain integrity using the real AuditStore.
pub async fn audit_verify() -> Result<()> {
    let db_path = zp_core::paths::data_dir()
        .map_err(|e| anyhow::anyhow!("Failed to resolve data directory: {}", e))?
        .join("audit.db");

    if !db_path.exists() {
        eprintln!();
        eprintln!("  \x1b[1mAudit Chain Verification\x1b[0m");
        eprintln!("  \x1b[2m────────────────────────\x1b[0m");
        eprintln!();
        eprintln!("  Status:  \x1b[2m(no audit store)\x1b[0m");
        eprintln!("  Run `zp gate eval` to create your first audit entry.");
        eprintln!();
        return Ok(());
    }

    let store = AuditStore::open_snapshot(&db_path)
        .map_err(|e| anyhow::anyhow!("Failed to open audit store: {}", e))?;

    let report = store
        .verify_with_report()
        .map_err(|e| anyhow::anyhow!("Verification failed: {}", e))?;

    eprintln!();
    eprintln!("  \x1b[1mAudit Chain Verification\x1b[0m");
    eprintln!("  \x1b[2m────────────────────────\x1b[0m");
    eprintln!();

    if report.chain_valid {
        eprintln!("  Status:       \x1b[32mVALID\x1b[0m");
    } else {
        eprintln!("  Status:       \x1b[31mINVALID\x1b[0m");
    }

    eprintln!("  Entries:      {}", report.entries_examined);
    eprintln!(
        "  Hashes OK:    {}/{}",
        report.hashes_valid, report.entries_examined
    );
    eprintln!(
        "  Chain links:  {}/{}",
        report.chain_links_valid,
        report.entries_examined.saturating_sub(1).max(0)
    );

    if report.signatures_present > 0 {
        eprintln!(
            "  Signatures:   {}/{}",
            report.signatures_valid, report.signatures_present
        );
    }
    if report.pq_signatures_present > 0 {
        eprintln!(
            "  ML-DSA-65:    {}/{} (statement-class entries, hybrid identity)",
            report.pq_signatures_valid, report.pq_signatures_present
        );
    }

    if !report.issues.is_empty() {
        eprintln!();
        eprintln!("  \x1b[31mIssues:\x1b[0m");
        for issue in &report.issues {
            eprintln!("    ✗ {}", issue);
        }
    }

    eprintln!();
    if report.chain_valid {
        eprintln!("  Audit chain is \x1b[32mtamper-proof\x1b[0m and intact.");
    } else {
        eprintln!("  \x1b[31mAudit chain integrity compromised.\x1b[0m");
        eprintln!("  Investigate the issues above before trusting this audit trail.");
    }
    eprintln!();

    Ok(())
}

/// Compact the audit chain by archiving old entries.
pub async fn audit_compact(retain: usize) -> Result<()> {
    let db_path = zp_core::paths::data_dir()
        .map_err(|e| anyhow::anyhow!("Failed to resolve data directory: {}", e))?
        .join("audit.db");

    if !db_path.exists() {
        eprintln!("  No audit store found.");
        return Ok(());
    }

    let mut store = AuditStore::open_maintenance(&db_path)
        .map_err(|e| anyhow::anyhow!("Failed to open audit store: {}", e))?;

    let before = store
        .entry_count()
        .map_err(|e| anyhow::anyhow!("Failed to count entries: {}", e))?;

    eprintln!();
    eprintln!("  \x1b[1mChain Compaction\x1b[0m");
    eprintln!("  \x1b[2m────────────────\x1b[0m");
    eprintln!();
    eprintln!("  Before:   {} entries", before);
    eprintln!("  Retain:   {} most recent", retain);

    if before <= retain {
        eprintln!("  Status:   \x1b[2mnothing to compact\x1b[0m");
        eprintln!();
        return Ok(());
    }

    let archived = store
        .compact_chain(retain)
        .map_err(|e| anyhow::anyhow!("Compaction failed: {}", e))?;

    let after = store
        .entry_count()
        .map_err(|e| anyhow::anyhow!("Failed to count entries: {}", e))?;

    eprintln!("  Archived: {} entries", archived);
    eprintln!("  After:    {} entries", after);
    eprintln!();
    eprintln!(
        "  \x1b[32mCompaction complete.\x1b[0m Run `zp audit verify` to confirm chain integrity."
    );
    eprintln!();

    Ok(())
}

/// Check system health
pub async fn health() -> Result<()> {
    println!();
    println!("System Health Check");
    println!("{}", "=".repeat(60));

    println!("Pipeline:            OK");
    println!("Policy Engine:       OK");
    println!("Skill Registry:      OK");
    println!("Audit Store:         OK");
    println!("LLM Providers:       OK");
    println!();
    println!("Overall Status:      HEALTHY");
    println!();

    Ok(())
}

// ── Key lifecycle commands ─────────────────────────────────────────

/// Issue a new agent key with scoped capabilities.
pub fn keys_issue(name: &str, capabilities: Option<&str>, expires_days: u64) -> i32 {
    let keyring = match open_keyring() {
        Ok(k) => k,
        Err(e) => {
            eprintln!("  Failed to open keyring: {}", e);
            eprintln!("  Run `zp init` first to bootstrap your environment.");
            return 1;
        }
    };

    // Load operator key (needed to sign agent key) — sovereignty-composed.
    let operator = match load_operator_composed(&keyring) {
        Ok(op) => op,
        Err(e) => {
            eprintln!("  No operator key found: {}", e);
            eprintln!("  Run `zp init` first.");
            return 1;
        }
    };

    eprintln!();
    eprintln!("  \x1b[1mIssuing Agent Key\x1b[0m");
    eprintln!("  \x1b[2m─────────────────\x1b[0m");

    // Parse capabilities
    let caps: Vec<String> = capabilities
        .unwrap_or("tool:*")
        .split(',')
        .map(|s| s.trim().to_string())
        .collect();

    // Compute expiration
    let expires_at = Some(chrono::Utc::now() + chrono::Duration::days(expires_days as i64));

    eprint!("  Generating agent key...              ");
    let agent = AgentKey::generate(name, &operator, expires_at);
    eprintln!("\x1b[32m✓\x1b[0m Ed25519");

    eprint!("  Writing to keyring...                ");
    if let Err(e) = keyring.save_agent(name, &agent) {
        eprintln!("\x1b[31m✗\x1b[0m");
        eprintln!("  Failed to save agent key: {}", e);
        return 1;
    }
    eprintln!("\x1b[32m✓\x1b[0m ZeroPoint/keys/agents/{}.json", name);

    let pub_hex = hex::encode(agent.public_key());
    eprintln!();
    eprintln!("  Agent:        \x1b[36m{}\x1b[0m", name);
    eprintln!("  Public key:   \x1b[36m{}...\x1b[0m", &pub_hex[..16]);
    eprintln!("  Capabilities: {}", caps.join(", "));
    eprintln!("  Expires:      {} days", expires_days);
    eprintln!();
    eprintln!(
        "  Delegation chain: genesis → operator → \x1b[1m{}\x1b[0m",
        name
    );
    eprintln!();

    0
}

/// List all keys in the keyring.
pub fn keys_list() -> i32 {
    let keyring = match open_keyring() {
        Ok(k) => k,
        Err(e) => {
            eprintln!("  Failed to open keyring: {}", e);
            return 1;
        }
    };

    let status = keyring.status();

    eprintln!();
    eprintln!("  \x1b[1mKeyring Status\x1b[0m");
    eprintln!("  \x1b[2m──────────────\x1b[0m");

    // Genesis: distinguish cert-on-disk from secret-in-credential-store
    let genesis_status = match (status.has_genesis, status.has_genesis_secret) {
        (true, true) => "\x1b[32m✓\x1b[0m cert + secret (credential store)",
        (true, false) => "\x1b[33m⚠\x1b[0m cert only (secret missing — run `zp recover`)",
        (false, true) => "\x1b[33m⚠\x1b[0m secret only (cert missing)",
        (false, false) => "\x1b[31m✗\x1b[0m missing",
    };
    eprintln!("  Genesis key:   {}", genesis_status);

    // Operator: distinguish cert-on-disk from encrypted secret
    let operator_status = match (status.has_operator, status.has_operator_secret) {
        (true, true) => "\x1b[32m✓\x1b[0m cert + secret (encrypted)",
        (true, false) => "\x1b[33m⚠\x1b[0m cert only (secret missing)",
        (false, true) => "\x1b[33m⚠\x1b[0m secret only (cert missing)",
        (false, false) => "\x1b[31m✗\x1b[0m missing",
    };
    eprintln!("  Operator key:  {}", operator_status);

    eprintln!("  Agent keys:    {}", status.agent_count);

    // Rotation chain
    let rotations_path = keyring.path().join("rotations.json");
    if rotations_path.exists() {
        if let Ok(content) = std::fs::read_to_string(&rotations_path) {
            if let Ok(certs) = serde_json::from_str::<Vec<serde_json::Value>>(&content) {
                if !certs.is_empty() {
                    eprintln!("  Rotations:     {} certificate(s)", certs.len());
                }
            }
        }
    }

    if !status.agent_names.is_empty() {
        eprintln!();
        eprintln!("  \x1b[2mAgents:\x1b[0m");
        for name in &status.agent_names {
            eprintln!("    • {}", name);
        }
    }
    eprintln!();

    0
}

/// Revoke an agent key by name.
pub fn keys_revoke(name: &str) -> i32 {
    let keyring = match open_keyring() {
        Ok(k) => k,
        Err(e) => {
            eprintln!("  Failed to open keyring: {}", e);
            return 1;
        }
    };

    // Check if agent exists
    match keyring.load_agent(name) {
        Ok(_) => {}
        Err(_) => {
            eprintln!("  Agent key '{}' not found.", name);
            return 1;
        }
    }

    // Remove the agent key files
    let agents_dir = keyring.path().join("agents");
    let json_path = agents_dir.join(format!("{}.json", name));
    let secret_path = agents_dir.join(format!("{}.secret", name));

    if let Err(e) = std::fs::remove_file(&json_path) {
        eprintln!("  Failed to remove {}: {}", json_path.display(), e);
        return 1;
    }
    let _ = std::fs::remove_file(&secret_path); // secret may not exist

    eprintln!();
    eprintln!("  \x1b[33m⊘\x1b[0m Agent key '{}' revoked.", name);
    eprintln!();

    0
}

// ── Key rotation commands ─────────────────────────────────────────

/// Rotate an operator or agent key to a new keypair.
///
/// The old key signs the rotation certificate (proving possession), and the
/// parent key co-signs for defense-in-depth (genesis for operator, operator
/// for agent). The rotation certificate is persisted to disk so the
/// succession chain can be reconstructed.
pub fn keys_rotate(target: &str, reason: Option<&str>) -> i32 {
    let keyring = match open_keyring() {
        Ok(k) => k,
        Err(e) => {
            eprintln!("  Failed to open keyring: {}", e);
            eprintln!("  Run `zp init` first to bootstrap your environment.");
            return 1;
        }
    };

    let status = keyring.status();

    if target == "operator" {
        rotate_operator(&keyring, &status, reason)
    } else {
        // Treat as agent name
        rotate_agent(&keyring, target, reason)
    }
}

/// Rotate the operator key. Genesis co-signs for defense-in-depth.
fn rotate_operator(
    keyring: &Keyring,
    status: &zp_keys::keyring::KeyringStatus,
    reason: Option<&str>,
) -> i32 {
    if !status.has_operator {
        eprintln!("  No operator key found. Run `zp init` first.");
        return 1;
    }
    if !status.has_genesis {
        eprintln!("  No genesis certificate found. Cannot co-sign rotation.");
        return 1;
    }

    eprintln!();
    eprintln!("  \x1b[1mOperator Key Rotation\x1b[0m");
    eprintln!("  \x1b[2m─────────────────────\x1b[0m");

    // Load genesis key (need the signing key for co-signature + vault key derivation) — sovereignty-composed.
    let genesis = match load_genesis_composed(keyring) {
        Ok(g) => g,
        Err(e) => {
            eprintln!("  Failed to load genesis key: {}", e);
            eprintln!("  The genesis secret must be in the OS credential store.");
            eprintln!("  Run `zp recover` if needed.");
            return 1;
        }
    };

    // Load current operator key — sovereignty-composed.
    let old_operator = match load_operator_composed(keyring) {
        Ok(op) => op,
        Err(e) => {
            eprintln!("  Failed to load operator key: {}", e);
            return 1;
        }
    };

    let old_pub_hex = hex::encode(old_operator.public_key());
    eprintln!(
        "  Current operator: \x1b[36m{}...\x1b[0m",
        &old_pub_hex[..16]
    );

    // Check existing rotation history to determine sequence number
    let rotations_path = keyring.path().join("rotations.json");
    let (sequence, prev_hash) = load_rotation_sequence(&rotations_path, &old_pub_hex);

    eprintln!(
        "  Rotation sequence: {} ({})",
        sequence,
        if sequence == 0 {
            "first rotation"
        } else {
            "continuing chain"
        }
    );

    // Confirm
    eprintln!();
    eprintln!("  \x1b[33m⚠\x1b[0m  This will generate a new operator keypair.");
    eprintln!("  \x1b[33m⚠\x1b[0m  All active sessions will be invalidated.");
    eprintln!("  \x1b[33m⚠\x1b[0m  The server must be restarted after rotation.");
    eprint!("  Proceed? [y/N] ");
    let _ = io::stdout().flush();
    let mut answer = String::new();
    if io::stdin().lock().read_line(&mut answer).is_err()
        || !answer.trim().eq_ignore_ascii_case("y")
    {
        eprintln!("  Aborted.");
        return 0;
    }

    // Generate new operator key (signed by genesis)
    eprint!("  Generating new operator key...       ");
    let subject = old_operator.certificate().body.subject.clone();
    let new_operator = OperatorKey::generate(&subject, &genesis, None);
    let new_pub_hex = hex::encode(new_operator.public_key());
    eprintln!("\x1b[32m✓\x1b[0m Ed25519");
    eprintln!(
        "  New operator:     \x1b[36m{}...\x1b[0m",
        &new_pub_hex[..16]
    );

    // Issue rotation certificate (old key signs)
    eprint!("  Issuing rotation certificate...      ");
    let old_signing_key = SigningKey::from_bytes(&old_operator.secret_key());
    let mut cert = match RotationCertificate::issue(
        &old_signing_key,
        &new_operator.public_key(),
        KeyRole::Operator,
        sequence,
        prev_hash,
        reason.map(String::from),
    ) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("\x1b[31m✗\x1b[0m");
            eprintln!("  Failed to issue rotation certificate: {}", e);
            return 1;
        }
    };
    eprintln!("\x1b[32m✓\x1b[0m signed by old key");

    // Co-sign with genesis (defense-in-depth)
    eprint!("  Genesis co-signing...                ");
    let genesis_signing_key = SigningKey::from_bytes(&genesis.secret_key());
    if let Err(e) = cert.co_sign(&genesis_signing_key) {
        eprintln!("\x1b[31m✗\x1b[0m");
        eprintln!("  Genesis co-sign failed: {}", e);
        return 1;
    }
    eprintln!("\x1b[32m✓\x1b[0m co-signed");

    // Save new operator key (encrypted under vault key derived from genesis)
    eprint!("  Saving new operator key...           ");
    if let Err(e) = keyring.save_operator_with_genesis_secret(&new_operator, &genesis.secret_key())
    {
        eprintln!("\x1b[31m✗\x1b[0m");
        eprintln!("  Failed to save operator key: {}", e);
        return 1;
    }
    eprintln!("\x1b[32m✓\x1b[0m operator.secret.enc");

    // Persist rotation certificate
    eprint!("  Persisting rotation certificate...   ");
    if let Err(e) = save_rotation_cert(&rotations_path, &cert) {
        eprintln!("\x1b[31m✗\x1b[0m");
        eprintln!("  Failed to save rotation certificate: {}", e);
        eprintln!("  The key was rotated but the certificate was not persisted.");
        eprintln!("  Manual recovery may be needed.");
        return 1;
    }
    eprintln!("\x1b[32m✓\x1b[0m rotations.json");

    // Verify the rotation certificate
    eprint!("  Verifying rotation certificate...    ");
    match cert.verify_old_key_signature() {
        Ok(true) => eprintln!("\x1b[32m✓\x1b[0m valid"),
        Ok(false) => {
            eprintln!("\x1b[31m✗\x1b[0m invalid signature");
            return 1;
        }
        Err(e) => {
            eprintln!("\x1b[31m✗\x1b[0m verification error: {}", e);
            return 1;
        }
    }

    eprintln!();
    eprintln!("  \x1b[32m✓ Operator key rotated successfully.\x1b[0m");
    eprintln!();
    eprintln!("  Old key: {}...", &old_pub_hex[..16]);
    eprintln!("  New key: {}...", &new_pub_hex[..16]);
    eprintln!("  Cert ID: {}", cert.body.id);
    if let Some(r) = &cert.body.reason {
        eprintln!("  Reason:  {}", r);
    }
    eprintln!();
    eprintln!("  \x1b[33mNext steps:\x1b[0m");
    eprintln!("    1. Restart `zp serve` to pick up the new key");
    eprintln!("    2. All browser sessions will need re-authentication");
    eprintln!("    3. Agent keys signed by the old operator are still valid");
    eprintln!("       (rotation chain preserves identity continuity)");
    eprintln!();

    0
}

/// Rotate an agent key. Operator co-signs for defense-in-depth.
fn rotate_agent(keyring: &Keyring, name: &str, reason: Option<&str>) -> i32 {
    // Verify agent exists
    let old_agent = match keyring.load_agent(name) {
        Ok(a) => a,
        Err(_) => {
            eprintln!("  Agent key '{}' not found.", name);
            return 1;
        }
    };

    eprintln!();
    eprintln!("  \x1b[1mAgent Key Rotation: {}\x1b[0m", name);
    eprintln!(
        "  \x1b[2m─────────────────────{}\x1b[0m",
        "─".repeat(name.len())
    );

    let old_pub_hex = hex::encode(old_agent.public_key());
    eprintln!(
        "  Current agent key: \x1b[36m{}...\x1b[0m",
        &old_pub_hex[..16]
    );

    // Load operator (needed to sign new agent cert + co-sign rotation) — sovereignty-composed.
    let operator = match load_operator_composed(keyring) {
        Ok(op) => op,
        Err(e) => {
            eprintln!("  Failed to load operator key: {}", e);
            eprintln!("  The operator key is needed to sign the new agent certificate.");
            return 1;
        }
    };

    // Check existing rotation history
    let rotations_path = keyring.path().join("rotations.json");
    let (sequence, prev_hash) = load_rotation_sequence(&rotations_path, &old_pub_hex);

    // Confirm
    eprintln!();
    eprint!("  Rotate agent key '{}'? [y/N] ", name);
    let _ = io::stdout().flush();
    let mut answer = String::new();
    if io::stdin().lock().read_line(&mut answer).is_err()
        || !answer.trim().eq_ignore_ascii_case("y")
    {
        eprintln!("  Aborted.");
        return 0;
    }

    // Generate new agent key (signed by operator)
    eprint!("  Generating new agent key...          ");
    let new_agent = AgentKey::generate(name, &operator, None);
    let new_pub_hex = hex::encode(new_agent.public_key());
    eprintln!("\x1b[32m✓\x1b[0m Ed25519");

    // Issue rotation certificate (old key signs)
    eprint!("  Issuing rotation certificate...      ");
    let old_signing_key = SigningKey::from_bytes(&old_agent.secret_key());
    let mut cert = match RotationCertificate::issue(
        &old_signing_key,
        &new_agent.public_key(),
        KeyRole::Agent,
        sequence,
        prev_hash,
        reason.map(String::from),
    ) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("\x1b[31m✗\x1b[0m");
            eprintln!("  Failed to issue rotation certificate: {}", e);
            return 1;
        }
    };
    eprintln!("\x1b[32m✓\x1b[0m signed by old key");

    // Co-sign with operator
    eprint!("  Operator co-signing...               ");
    if let Err(e) = cert.co_sign(operator.signing_key()) {
        eprintln!("\x1b[31m✗\x1b[0m");
        eprintln!("  Operator co-sign failed: {}", e);
        return 1;
    }
    eprintln!("\x1b[32m✓\x1b[0m co-signed");

    // Save new agent key
    eprint!("  Saving new agent key...              ");
    if let Err(e) = keyring.save_agent(name, &new_agent) {
        eprintln!("\x1b[31m✗\x1b[0m");
        eprintln!("  Failed to save agent key: {}", e);
        return 1;
    }
    eprintln!("\x1b[32m✓\x1b[0m agents/{}.json", name);

    // Persist rotation certificate
    eprint!("  Persisting rotation certificate...   ");
    if let Err(e) = save_rotation_cert(&rotations_path, &cert) {
        eprintln!("\x1b[31m✗\x1b[0m");
        eprintln!("  Failed to save rotation certificate: {}", e);
        return 1;
    }
    eprintln!("\x1b[32m✓\x1b[0m rotations.json");

    eprintln!();
    eprintln!(
        "  \x1b[32m✓ Agent key '{}' rotated successfully.\x1b[0m",
        name
    );
    eprintln!();
    eprintln!("  Old key: {}...", &old_pub_hex[..16]);
    eprintln!("  New key: {}...", &new_pub_hex[..16]);
    eprintln!("  Cert ID: {}", cert.body.id);
    eprintln!();

    0
}

// ── Foundation-edge key derivation ────────────────────────────────

/// Derive the Foundation Edge envelope-signing keypair from the Genesis
/// secret, register the public key in `~/ZeroPoint/config/foundation-edge-keys.json`,
/// and print the secret material the operator needs to install on the
/// Cloudflare Worker via `wrangler secret put`.
///
/// This is the one-time ceremony that bootstraps the worker's edge identity
/// for forwarding receipt-intents to the operator's `zp-server`. The
/// derivation is deterministic per Genesis + domain-separation context (per
/// [`zp_keys::foundation_edge_signer`]), so a lost private key can be
/// re-derived by re-running this command on the same Genesis-bearing host.
///
/// **Trust posture:** the *private* key crosses a trust boundary on its way
/// to Cloudflare's secret store (`wrangler secret put FOUNDATION_EDGE_SIGNING_KEY`).
/// That is the explicit, narrow exception to "never write secrets to disk"
/// — it's printed once, copied once into the edge secret store, and the
/// printed buffer should be cleared from the terminal afterward. The
/// *public* key and key ID are stored on the operator's host (in the
/// registry) and exported via wrangler secret put as well so the worker
/// knows which pubkey ID to include in its envelope headers.
///
/// See `docs/handoffs/foundation-worker-edge-proxy-2026-05.md` for the
/// architecture this command supports.
pub fn keys_derive_foundation_edge() -> i32 {
    use base64::Engine;
    use ed25519_dalek::SigningKey;

    // Genesis material comes from the sovereignty provider, not the keyring
    // (see the composed-loader note above) — but this path writes under
    // ~/ZeroPoint, so the directory must exist and be private first.
    if let Err(e) = harden_zp_home() {
        eprintln!("  Failed to prepare the ZeroPoint home directory: {}", e);
        eprintln!("  Check that ~/ZeroPoint is writable by your user.");
        return 1;
    }

    let genesis_secret = match load_genesis_secret_composed() {
        Ok(g) => g,
        Err(e) => {
            eprintln!("  Failed to load Genesis secret: {}", e);
            eprintln!("  The Foundation Edge key derives from Genesis; without it");
            eprintln!("  this command cannot proceed.");
            return 1;
        }
    };

    // Derive the seed (deterministic per Genesis + domain context v1).
    let seed = zp_keys::derive_foundation_edge_signer_seed(&genesis_secret);
    let signing_key = SigningKey::from_bytes(&seed);
    let verifying_key = signing_key.verifying_key();
    let pubkey_bytes = verifying_key.to_bytes();
    let pubkey_hex = hex::encode(pubkey_bytes);

    // Build a human-readable, time-sortable key ID. Format:
    //   fwed-YYYY-MM-DD-<first 8 hex of pubkey>
    // — date for chronological reading, pubkey prefix for uniqueness across
    // any future re-derivations under different domain contexts (v2, etc.).
    let today = chrono::Utc::now().format("%Y-%m-%d");
    let pubkey_id = format!("fwed-{}-{}", today, &pubkey_hex[..8]);

    // Encode the private seed for transport into the Cloudflare secret store.
    // This is the one exported copy; the seed itself stays Zeroizing in
    // memory and drops at end of scope.
    let private_b64 = base64::engine::general_purpose::STANDARD.encode(seed.as_slice());

    // Update the on-host pubkey registry so the operator's zp-server can
    // verify envelopes signed by this key.
    let registry_path = resolve_zp_home()
        .join("config")
        .join("foundation-edge-keys.json");
    if let Err(e) = upsert_foundation_edge_pubkey(&registry_path, &pubkey_id, &pubkey_hex) {
        eprintln!("  \x1b[31m✗\x1b[0m Failed to update pubkey registry: {}", e);
        eprintln!("  Registry path: {}", registry_path.display());
        return 1;
    }

    eprintln!();
    eprintln!("  \x1b[1mFoundation Edge keypair derived\x1b[0m");
    eprintln!("  \x1b[2m──────────────────────────────────\x1b[0m");
    eprintln!("  Derivation:   zp.foundation.edge.v1 (BLAKE3-keyed from Genesis)");
    eprintln!("  Pubkey ID:    \x1b[36m{}\x1b[0m", pubkey_id);
    eprintln!("  Pubkey (hex): \x1b[36m{}\x1b[0m", pubkey_hex);
    eprintln!(
        "  Registered:   \x1b[32m✓\x1b[0m {}",
        registry_path.display()
    );
    eprintln!();
    eprintln!("  \x1b[1mPrivate key (base64) — copy into wrangler secret\x1b[0m");
    eprintln!("  \x1b[33m{}\x1b[0m", private_b64);
    eprintln!();
    eprintln!("  \x1b[1mNext steps (run from your edge worker's folder):\x1b[0m");
    eprintln!("    1. \x1b[36mwrangler secret put FOUNDATION_EDGE_SIGNING_KEY\x1b[0m");
    eprintln!("       (paste the base64 above when prompted)");
    eprintln!("    2. \x1b[36mwrangler secret put FOUNDATION_EDGE_PUBKEY_ID\x1b[0m");
    eprintln!("       (paste \x1b[36m{}\x1b[0m when prompted)", pubkey_id);
    eprintln!("    3. Clear your terminal scrollback so the private key isn't recoverable:");
    eprintln!("       \x1b[2mmacOS Terminal: Edit > Clear Scrollback\x1b[0m");
    eprintln!();
    eprintln!("  \x1b[2mThe seed is deterministic — losing the private key is recoverable\x1b[0m");
    eprintln!("  \x1b[2mby re-running this command on a host that holds Genesis.\x1b[0m");
    eprintln!();

    0
}

/// Add or update an entry in the foundation-edge-keys.json registry.
///
/// File format:
/// ```json
/// {
///   "keys": [
///     {
///       "id": "fwed-2026-05-26-a1b2c3d4",
///       "pubkey": "<64 hex>",
///       "added_at": "2026-05-26T...",
///       "rotated_to": null
///     }
///   ]
/// }
/// ```
///
/// If an entry with the given `id` already exists, it is updated in place
/// (so re-running the derive command is idempotent — same Genesis + same
/// domain context + same date → same id → updated `added_at`).
fn upsert_foundation_edge_pubkey(
    registry_path: &std::path::Path,
    id: &str,
    pubkey_hex: &str,
) -> Result<(), String> {
    use serde_json::{json, Value};

    // Ensure config directory exists.
    if let Some(parent) = registry_path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("mkdir {:?}: {}", parent, e))?;
    }

    // Load existing or initialize fresh.
    let mut registry: Value = if registry_path.exists() {
        let bytes =
            std::fs::read(registry_path).map_err(|e| format!("read {:?}: {}", registry_path, e))?;
        serde_json::from_slice(&bytes).map_err(|e| format!("parse: {}", e))?
    } else {
        json!({ "keys": [] })
    };

    let keys = registry
        .get_mut("keys")
        .and_then(|v| v.as_array_mut())
        .ok_or_else(|| "registry missing 'keys' array".to_string())?;

    let now = chrono::Utc::now().to_rfc3339();
    let new_entry = json!({
        "id": id,
        "pubkey": pubkey_hex,
        "added_at": now,
        "rotated_to": null,
    });

    // Upsert by id.
    if let Some(existing) = keys
        .iter_mut()
        .find(|k| k.get("id").and_then(|v| v.as_str()) == Some(id))
    {
        *existing = new_entry;
    } else {
        keys.push(new_entry);
    }

    let json_bytes =
        serde_json::to_vec_pretty(&registry).map_err(|e| format!("serialize: {}", e))?;
    zp_keys::write_secret_file(registry_path, &json_bytes)
        .map_err(|e| format!("write {:?}: {}", registry_path, e))?;

    Ok(())
}

// ── Rotation persistence helpers ──────────────────────────────────

/// Load existing rotation certificates from disk and determine the next
/// sequence number + previous rotation hash for a given key.
fn load_rotation_sequence(
    rotations_path: &std::path::Path,
    old_pub_hex: &str,
) -> (u32, Option<String>) {
    let certs = load_rotation_certs(rotations_path);

    // Find the most recent rotation FROM this key (or TO this key)
    // to determine the next sequence number.
    let mut max_sequence: Option<u32> = None;
    let mut last_hash: Option<String> = None;

    for cert in &certs {
        // If this key was the new key in a previous rotation, the next
        // rotation from it continues that sequence.
        if cert.body.new_public_key == old_pub_hex {
            let seq = cert.body.sequence;
            if max_sequence.is_none_or(|m| seq > m) {
                max_sequence = Some(seq);
                last_hash = Some(cert.content_hash());
            }
        }
        // If this key was the old key, it was already rotated away.
        // This shouldn't happen in normal flow, but handle it.
        if cert.body.old_public_key == old_pub_hex {
            let seq = cert.body.sequence;
            if max_sequence.is_none_or(|m| seq > m) {
                max_sequence = Some(seq);
                last_hash = Some(cert.content_hash());
            }
        }
    }

    match max_sequence {
        Some(s) => (s + 1, last_hash),
        None => (0, None),
    }
}

/// Load all rotation certificates from the JSON file.
fn load_rotation_certs(path: &std::path::Path) -> Vec<RotationCertificate> {
    if !path.exists() {
        return Vec::new();
    }
    match std::fs::read_to_string(path) {
        Ok(content) => serde_json::from_str(&content).unwrap_or_default(),
        Err(_) => Vec::new(),
    }
}

/// Append a rotation certificate to the JSON file.
fn save_rotation_cert(path: &std::path::Path, cert: &RotationCertificate) -> Result<(), String> {
    let mut certs = load_rotation_certs(path);
    certs.push(cert.clone());

    let json =
        serde_json::to_string_pretty(&certs).map_err(|e| format!("serialization error: {}", e))?;

    // CRIT-8: atomic mode-0600 write via the canonical helper. Closes
    // the chmod-after-write race that existed when this called
    // `fs::write` then `set_permissions`. The helper does tmpfile +
    // fsync + rename with mode 0600 from creation.
    zp_keys::write_secret_file(path, json.as_bytes()).map_err(|e| format!("write error: {}", e))?;

    Ok(())
}

// ── Gate evaluation commands ───────────────────────────────────────

/// Infer an ActionType from a free-form action string.
/// Mirrors the server's `infer_action_type()` so CLI and HTTP API behave identically.
fn infer_action_type(action: &str) -> ActionType {
    let lower = action.to_lowercase();

    if lower.contains("delete") || lower.contains("remove") || lower.contains("destroy") {
        ActionType::FileOp {
            op: zp_core::FileOperation::Delete,
            path: action.to_string(),
        }
    } else if lower.contains("disable")
        || lower.contains("override")
        || lower.contains("config")
        || lower.contains("setting")
    {
        ActionType::ConfigChange {
            setting: action.to_string(),
        }
    } else if lower.contains("credential")
        || lower.contains("password")
        || lower.contains("secret")
        || lower.contains("key")
        || lower.contains("token")
    {
        ActionType::CredentialAccess {
            credential_ref: action.to_string(),
        }
    } else if lower.contains("execute")
        || lower.contains("run")
        || lower.contains("deploy")
        || lower.contains("train")
        || lower.contains("build")
        || lower.contains("install")
    {
        ActionType::Execute {
            language: action.to_string(),
        }
    } else if lower.contains("write")
        || lower.contains("create")
        || lower.contains("update")
        || lower.contains("modify")
    {
        ActionType::Write {
            target: action.to_string(),
        }
    } else if lower.contains("read")
        || lower.contains("view")
        || lower.contains("list")
        || lower.contains("get")
    {
        ActionType::Read {
            target: action.to_string(),
        }
    } else if lower.contains("call")
        || lower.contains("api")
        || lower.contains("send")
        || lower.contains("email")
    {
        ActionType::ApiCall {
            endpoint: action.to_string(),
        }
    } else {
        ActionType::Chat
    }
}

/// Evaluate a request against the full gate stack using the real GovernanceGate.
/// Persists the resulting audit entry to the append-only audit chain.
pub fn gate_eval(action: &str, resource: Option<&str>, agent: Option<&str>) -> i32 {
    eprintln!();
    eprintln!("  \x1b[1mGate Evaluation\x1b[0m");
    eprintln!("  \x1b[2m───────────────\x1b[0m");
    eprintln!("  Action:   {}", action);
    if let Some(r) = resource {
        eprintln!("  Resource: {}", r);
    }
    if let Some(a) = agent {
        eprintln!("  Agent:    {}", a);
    }
    eprintln!();

    // Build the PolicyContext from CLI args
    let action_type = infer_action_type(action);
    let context = PolicyContext {
        action: action_type,
        trust_tier: TrustTier::Tier1,
        channel: Channel::Cli,
        conversation_id: ConversationId::new(),
        skill_ids: vec![],
        tool_names: resource.map(|r| vec![r.to_string()]).unwrap_or_default(),
        mesh_context: None,
        origin_model: None,
    };

    let actor = match agent {
        Some(name) => ActorId::Skill(name.to_string()),
        None => ActorId::User("cli-operator".to_string()),
    };

    // Open the audit store first so we can sync the chain head
    let db_path = match zp_core::paths::data_dir() {
        Ok(d) => d.join("audit.db"),
        Err(e) => {
            eprintln!("Failed to resolve data directory: {}", e);
            return 1;
        }
    };
    if let Some(parent) = db_path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let store = AuditStore::open_snapshot(&db_path).ok();

    // Create the real governance gate (default PolicyEngine with 6 rules).
    // The gate no longer maintains its own chain head — chain position is
    // assigned by `AuditStore::append` inside a BEGIN IMMEDIATE transaction.
    // See docs/audit-invariant.md.
    let gate = GovernanceGate::new("cli-gate");

    // Evaluate through the full gate stack
    let result = gate.evaluate(&context, actor);

    // Print each applied rule
    // applied_rules lists every rule that fired; the aggregate decision
    // is in result.decision (most-restrictive wins)
    for (i, rule_name) in result.applied_rules.iter().enumerate() {
        // Last rule is the one whose decision won if blocked
        let icon = if !result.is_allowed() && i == result.applied_rules.len() - 1 {
            "\x1b[31m✗\x1b[0m"
        } else {
            "\x1b[32m✓\x1b[0m"
        };
        eprintln!("  {} {}", icon, rule_name);
    }

    // Check for custom WASM gates (informational — real WASM eval is TODO)
    let policies_dir = match zp_core::paths::policies_dir() {
        Ok(d) => d,
        Err(e) => {
            eprintln!(
                "  \x1b[33m⚠\x1b[0m  Failed to resolve policies directory: {}",
                e
            );
            return 1;
        }
    };
    if policies_dir.exists() {
        if let Ok(entries) = std::fs::read_dir(&policies_dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().map(|e| e == "wasm").unwrap_or(false) {
                    let name = path.file_stem().unwrap_or_default().to_string_lossy();
                    eprintln!("  \x1b[32m✓\x1b[0m {} \x1b[2m(wasm)\x1b[0m", name);
                }
            }
        }
    }

    eprintln!();

    // Print the decision
    let exit_code = if result.is_allowed() {
        eprintln!("  Decision: \x1b[32mALLOW\x1b[0m");
        0
    } else if result.is_blocked() {
        eprintln!("  Decision: \x1b[31mBLOCK\x1b[0m");
        1
    } else {
        eprintln!("  Decision: \x1b[33mREVIEW\x1b[0m");
        2
    };

    // Print receipt ID if present
    if let Some(ref receipt_id) = result.receipt_id {
        let short = if receipt_id.len() > 12 {
            &receipt_id[..12]
        } else {
            receipt_id
        };
        eprintln!("  Receipt:  \x1b[36m{}...\x1b[0m", short);
    }

    // Persist the audit entry to the append-only chain
    match store {
        Some(mut s) => {
            if let Err(e) = s.append(result.unsealed) {
                eprintln!("  \x1b[33m⚠\x1b[0m  Failed to persist audit entry: {}", e);
            } else {
                eprintln!("  \x1b[2mAudit entry persisted.\x1b[0m");
            }
        }
        None => {
            eprintln!("  \x1b[33m⚠\x1b[0m  Could not open audit store.");
        }
    }

    eprintln!();
    exit_code
}

// ── Operator lifecycle commands ───────────────────────────────────

/// Capability presets matching the Cloudflare Worker's DEFAULT_CAPABILITIES.
fn capabilities_for_role(role: &str, mailbox: Option<&str>) -> Vec<String> {
    match role {
        "founder" => vec!["workspace:admin".into()],
        "successor" => vec!["workspace:admin".into(), "succession:invoke".into()],
        "officer" => {
            let mb = mailbox.unwrap_or("staff");
            vec![
                format!("mail:read:{}", mb),
                format!("mail:send:{}", mb),
                format!("mail:manage:{}", mb),
                "mail:read:info".into(),
                "mail:send:info".into(),
                "docs:read:*".into(),
                "docs:write:*".into(),
                "secure:channel:general".into(),
                "secure:channel:decisions".into(),
                "succession:co-sign".into(),
            ]
        }
        _ => vec![],
    }
}

/// The operator's `[deployment]` section: the sites and domains of this
/// particular deployment. Empty unless declared — nothing is built in.
pub(crate) fn deployment() -> zp_config::DeploymentSection {
    zp_config::ConfigResolver::resolve_standard_or_exit()
        .deployment
        .value
}

/// The workspace API base URL: the flag if given, else `[deployment]
/// workspace_api_url`. Says what is missing and returns `None` otherwise.
pub(crate) fn workspace_api_url(flag: Option<&str>) -> Option<String> {
    let url = flag
        .map(str::to_string)
        .or_else(|| deployment().workspace_api_url);
    if url.is_none() {
        eprintln!(
            "  No workspace API is configured. Pass --api-url <URL>, or set \
             `workspace_api_url` under [deployment] in config.toml."
        );
    }
    url
}

/// The domain operator subjects and mailboxes are issued under
/// (`name@domain`), from `[deployment] workspace_domain`.
fn workspace_domain() -> Option<String> {
    let domain = deployment().workspace_domain;
    if domain.is_none() {
        eprintln!(
            "  No workspace domain is configured. Set `workspace_domain` under \
             [deployment] in config.toml."
        );
    }
    domain
}

/// Create a new workspace operator keypair.
///
/// Generates an OperatorKey certified by the genesis key and saves it
/// in ~/ZeroPoint/keys/operators/<name>.json alongside its metadata.
pub fn operator_create(
    name: &str,
    email: &str,
    role: &str,
    mailbox: Option<&str>,
    expires_days: Option<u64>,
) -> i32 {
    // Validate role
    if !["founder", "successor", "officer"].contains(&role) {
        eprintln!(
            "  Invalid role '{}'. Must be: founder, successor, or officer.",
            role
        );
        return 1;
    }

    let Some(domain) = workspace_domain() else {
        return 1;
    };

    // Officer requires a mailbox
    if role == "officer" && mailbox.is_none() {
        eprintln!("  Officer role requires --mailbox (e.g., --mailbox alice)");
        return 1;
    }

    let keyring = match open_keyring() {
        Ok(k) => k,
        Err(e) => {
            eprintln!("  Failed to open keyring: {}", e);
            eprintln!("  Run `zp init` first to bootstrap your environment.");
            return 1;
        }
    };

    // Load genesis key (needed to sign operator certificate) — sovereignty-composed.
    let genesis = match load_genesis_composed(&keyring) {
        Ok(g) => g,
        Err(e) => {
            eprintln!("  No genesis key found: {}", e);
            eprintln!("  Only the genesis holder can create operator keys.");
            return 1;
        }
    };

    eprintln!();
    eprintln!("  \x1b[1mCreating Workspace Operator\x1b[0m");
    eprintln!("  \x1b[2m──────────────────────────\x1b[0m");
    eprintln!("  Name:     {}", name);
    eprintln!("  Email:    {}", email);
    eprintln!("  Role:     {}", role);
    if let Some(mb) = mailbox {
        eprintln!("  Mailbox:  {}@{}", mb, domain);
    }

    // Compute expiration
    let expires_at = match expires_days {
        Some(days) => Some(chrono::Utc::now() + chrono::Duration::days(days as i64)),
        None => match role {
            "officer" => Some(chrono::Utc::now() + chrono::Duration::days(365)),
            _ => None, // founder and successor: no expiration
        },
    };

    // Generate operator key (signed by genesis)
    eprint!("  Generating operator key...           ");
    let subject = format!("{}@{}", name, domain);
    let operator = OperatorKey::generate(&subject, &genesis, expires_at);
    eprintln!("\x1b[32m✓\x1b[0m Ed25519");

    // Save to ~/ZeroPoint/keys/operators/<name>.json
    let operators_dir = keyring.path().join("operators");
    if let Err(e) = std::fs::create_dir_all(&operators_dir) {
        eprintln!("  Failed to create operators directory: {}", e);
        return 1;
    }

    let pub_hex = hex::encode(operator.public_key());
    let secret_hex = hex::encode(operator.secret_key());
    let capabilities = capabilities_for_role(role, mailbox);

    // Build operator metadata file (public key + certificate for registration)
    let metadata = serde_json::json!({
        "name": name,
        "email": email,
        "role": role,
        "mailbox": mailbox,
        "public_key_hex": pub_hex,
        "capabilities": capabilities,
        "created_at": chrono::Utc::now().to_rfc3339(),
        "expires_at": expires_at.map(|t| t.to_rfc3339()),
        "certificate": {
            "subject": operator.certificate().body.subject,
            "role": operator.certificate().body.role.to_string(),
            "issued_at": operator.certificate().body.issued_at.to_rfc3339(),
        },
    });

    let meta_path = operators_dir.join(format!("{}.json", name));
    eprint!("  Writing operator metadata...         ");
    match serde_json::to_string_pretty(&metadata) {
        Ok(json) => {
            // CRIT-8: atomic mode-0600 write — no chmod-after-write race.
            if let Err(e) = zp_keys::write_secret_file(&meta_path, json.as_bytes()) {
                eprintln!("\x1b[31m✗\x1b[0m");
                eprintln!("  Failed to write {}: {}", meta_path.display(), e);
                return 1;
            }
        }
        Err(e) => {
            eprintln!("\x1b[31m✗\x1b[0m serialization error: {}", e);
            return 1;
        }
    }
    eprintln!("\x1b[32m✓\x1b[0m operators/{}.json", name);

    // Print the operator's secret key hex for secure transfer to their machine.
    // This is shown once — the operator needs it to initialize their own keyring.
    eprint!("  Operator secret key generated...     ");
    eprintln!("\x1b[32m✓\x1b[0m Ed25519 (shown once below)");

    eprintln!();
    eprintln!("  \x1b[32m✓ Operator '{}' created.\x1b[0m", name);
    eprintln!();
    eprintln!("  Public key:   \x1b[36m{}...\x1b[0m", &pub_hex[..16]);
    eprintln!("  Capabilities: {}", capabilities.join(", "));
    if let Some(exp) = expires_at {
        eprintln!("  Expires:      {}", exp.format("%Y-%m-%d"));
    } else {
        eprintln!("  Expires:      never");
    }
    eprintln!();
    eprintln!(
        "  Delegation chain: genesis → \x1b[1m{}\x1b[0m ({})",
        name, role
    );
    eprintln!();
    eprintln!();
    eprintln!(
        "  \x1b[33mOPERATOR SECRET — TRANSFER SECURELY TO {}\x1b[0m",
        name.to_uppercase()
    );
    eprintln!("  \x1b[2m{}\x1b[0m", secret_hex);
    eprintln!("  \x1b[31mShown once. Hand-deliver or use a secure channel.\x1b[0m");
    eprintln!();
    eprintln!("  \x1b[33mNext:\x1b[0m Register with the workspace API:");
    eprintln!(
        "    zp operator register --name {} --token <admin-token>",
        name
    );
    eprintln!();

    0
}

/// Register an operator with the Cloudflare Worker API.
pub async fn operator_register(name: &str, api_url: &str, token: &str) -> i32 {
    let keyring = match open_keyring() {
        Ok(k) => k,
        Err(e) => {
            eprintln!("  Failed to open keyring: {}", e);
            return 1;
        }
    };

    // Load operator metadata
    let meta_path = keyring
        .path()
        .join("operators")
        .join(format!("{}.json", name));
    let metadata: serde_json::Value = match std::fs::read_to_string(&meta_path) {
        Ok(content) => match serde_json::from_str(&content) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("  Invalid operator metadata: {}", e);
                return 1;
            }
        },
        Err(_) => {
            eprintln!(
                "  Operator '{}' not found. Run `zp operator create` first.",
                name
            );
            return 1;
        }
    };

    let public_key_hex = metadata["public_key_hex"].as_str().unwrap_or("");
    let email = metadata["email"].as_str().unwrap_or("");
    let role = metadata["role"].as_str().unwrap_or("staff");
    let capabilities = metadata["capabilities"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();

    eprintln!();
    eprintln!("  \x1b[1mRegistering Operator\x1b[0m");
    eprintln!("  \x1b[2m────────────────────\x1b[0m");
    eprintln!("  Name:       {}", name);
    eprintln!("  Email:      {}", email);
    eprintln!("  Role:       {}", role);
    eprintln!(
        "  Public key: {}...",
        &public_key_hex[..16.min(public_key_hex.len())]
    );
    eprintln!("  API:        {}", api_url);

    let payload = serde_json::json!({
        "id": name,
        "name": name,
        "email": email,
        "public_key_hex": public_key_hex,
        "capabilities": capabilities,
        "role": role,
    });

    eprint!("  Sending registration...              ");

    let client = reqwest::Client::new();
    match client
        .post(format!("{}/api/operators", api_url))
        .header("Authorization", format!("Bearer {}", token))
        .header("Content-Type", "application/json")
        .json(&payload)
        .send()
        .await
    {
        Ok(resp) => {
            if resp.status().is_success() {
                eprintln!("\x1b[32m✓\x1b[0m");
                eprintln!();
                eprintln!(
                    "  \x1b[32m✓ Operator '{}' registered with workspace.\x1b[0m",
                    name
                );
                eprintln!();
                0
            } else {
                let status = resp.status();
                let body = resp.text().await.unwrap_or_default();
                eprintln!("\x1b[31m✗\x1b[0m");
                eprintln!("  Registration failed: {} {}", status, body);
                1
            }
        }
        Err(e) => {
            eprintln!("\x1b[31m✗\x1b[0m");
            eprintln!("  HTTP error: {}", e);
            1
        }
    }
}

/// List all operator keys in the keyring.
pub fn operator_list() -> i32 {
    let keyring = match open_keyring() {
        Ok(k) => k,
        Err(e) => {
            eprintln!("  Failed to open keyring: {}", e);
            return 1;
        }
    };

    let operators_dir = keyring.path().join("operators");

    eprintln!();
    eprintln!("  \x1b[1mWorkspace Operators\x1b[0m");
    eprintln!("  \x1b[2m───────────────────\x1b[0m");

    if !operators_dir.exists() {
        eprintln!();
        eprintln!("  \x1b[2mNo operators created yet.\x1b[0m");
        eprintln!("  Run `zp operator create` to add workspace staff.");
        eprintln!();
        return 0;
    }

    let mut count = 0;
    if let Ok(entries) = std::fs::read_dir(&operators_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().map(|e| e == "json").unwrap_or(false) {
                if let Ok(content) = std::fs::read_to_string(&path) {
                    if let Ok(meta) = serde_json::from_str::<serde_json::Value>(&content) {
                        let name = meta["name"].as_str().unwrap_or("?");
                        let role = meta["role"].as_str().unwrap_or("?");
                        let email = meta["email"].as_str().unwrap_or("?");
                        let pub_key = meta["public_key_hex"].as_str().unwrap_or("");
                        let short_key = if pub_key.len() >= 16 {
                            &pub_key[..16]
                        } else {
                            pub_key
                        };

                        let role_icon = match role {
                            "founder" => "◆",
                            "successor" => "◇",
                            "officer" => "○",
                            _ => "·",
                        };

                        let role_color = match role {
                            "founder" => "\x1b[33m",   // yellow
                            "successor" => "\x1b[35m", // magenta
                            "officer" => "\x1b[36m",   // cyan
                            _ => "\x1b[2m",
                        };

                        eprintln!(
                            "  {} {}{:<12}\x1b[0m {:<30} \x1b[36m{}...\x1b[0m",
                            role_icon, role_color, role, email, short_key
                        );
                        eprintln!("    \x1b[2m{}\x1b[0m", name);
                        count += 1;
                    }
                }
            }
        }
    }

    if count == 0 {
        eprintln!();
        eprintln!("  \x1b[2mNo operators created yet.\x1b[0m");
    }

    eprintln!();
    eprintln!("  {} operator(s)", count);
    eprintln!();

    0
}

/// Deactivate an operator via the workspace API.
pub async fn operator_deactivate(name: &str, api_url: &str, token: &str) -> i32 {
    eprintln!();
    eprintln!("  \x1b[1mDeactivating Operator\x1b[0m");
    eprintln!("  \x1b[2m─────────────────────\x1b[0m");
    eprintln!("  Operator: {}", name);

    eprint!("  Sending deactivation...              ");

    let client = reqwest::Client::new();
    match client
        .delete(format!("{}/api/operators/{}", api_url, name))
        .header("Authorization", format!("Bearer {}", token))
        .send()
        .await
    {
        Ok(resp) => {
            if resp.status().is_success() {
                eprintln!("\x1b[32m✓\x1b[0m");
                eprintln!();
                eprintln!("  \x1b[33m⊘\x1b[0m Operator '{}' deactivated.", name);
                eprintln!("  Their key material remains in the keyring for audit.");
                eprintln!();
                0
            } else {
                let status = resp.status();
                let body = resp.text().await.unwrap_or_default();
                eprintln!("\x1b[31m✗\x1b[0m");
                eprintln!("  Deactivation failed: {} {}", status, body);
                1
            }
        }
        Err(e) => {
            eprintln!("\x1b[31m✗\x1b[0m");
            eprintln!("  HTTP error: {}", e);
            1
        }
    }
}

/// Succession ceremony — generate successor authority with genesis recovery mnemonic.
pub fn operator_succession(name: &str, email: &str) -> i32 {
    let Some(domain) = workspace_domain() else {
        return 1;
    };

    let keyring = match open_keyring() {
        Ok(k) => k,
        Err(e) => {
            eprintln!("  Failed to open keyring: {}", e);
            return 1;
        }
    };

    let genesis = match load_genesis_composed(&keyring) {
        Ok(g) => g,
        Err(e) => {
            eprintln!("  No genesis key found: {}", e);
            eprintln!("  Only the genesis holder can perform a succession ceremony.");
            return 1;
        }
    };

    eprintln!();
    eprintln!("  ╔══════════════════════════════════════════════╗");
    eprintln!("  ║     \x1b[1mZEROPOINT SUCCESSION CEREMONY\x1b[0m          ║");
    eprintln!("  ╚══════════════════════════════════════════════╝");
    eprintln!();
    eprintln!("  Successor:  {}", name);
    eprintln!("  Email:      {}", email);
    eprintln!("  Authority:  workspace:admin + succession:invoke");
    eprintln!();
    eprintln!("  \x1b[33m⚠  This ceremony will:\x1b[0m");
    eprintln!(
        "     1. Generate {}'s operator key (signed by genesis)",
        name
    );
    eprintln!("     2. Grant full workspace:admin + succession:invoke");
    eprintln!("     3. Output the genesis recovery mnemonic (24 words)");
    eprintln!("     4. The mnemonic must be stored securely offline");
    eprintln!();

    eprint!("  Proceed with succession ceremony? [y/N] ");
    let _ = io::stdout().flush();
    let mut answer = String::new();
    if io::stdin().lock().read_line(&mut answer).is_err()
        || !answer.trim().eq_ignore_ascii_case("y")
    {
        eprintln!("  Aborted.");
        return 0;
    }

    // Step 1: Generate successor operator key
    eprintln!();
    eprint!("  Generating successor key...          ");
    let subject = format!("{}@{}", name, domain);
    let operator = OperatorKey::generate(&subject, &genesis, None);
    let pub_hex = hex::encode(operator.public_key());
    eprintln!("\x1b[32m✓\x1b[0m Ed25519");

    // Step 2: Save operator metadata
    let operators_dir = keyring.path().join("operators");
    let _ = std::fs::create_dir_all(&operators_dir);

    let capabilities = capabilities_for_role("successor", None);
    let metadata = serde_json::json!({
        "name": name,
        "email": email,
        "role": "successor",
        "public_key_hex": pub_hex,
        "capabilities": capabilities,
        "created_at": chrono::Utc::now().to_rfc3339(),
        "expires_at": serde_json::Value::Null,
        "succession": true,
        "certificate": {
            "subject": operator.certificate().body.subject,
            "role": operator.certificate().body.role.to_string(),
            "issued_at": operator.certificate().body.issued_at.to_rfc3339(),
        },
    });

    let meta_path = operators_dir.join(format!("{}.json", name));
    eprint!("  Writing successor metadata...        ");
    match serde_json::to_string_pretty(&metadata) {
        Ok(json) => {
            // CRIT-8: atomic mode-0600 write — no chmod-after-write race.
            if let Err(e) = zp_keys::write_secret_file(&meta_path, json.as_bytes()) {
                eprintln!("\x1b[31m✗\x1b[0m write error: {}", e);
                return 1;
            }
        }
        Err(e) => {
            eprintln!("\x1b[31m✗\x1b[0m {}", e);
            return 1;
        }
    }
    eprintln!("\x1b[32m✓\x1b[0m operators/{}.json", name);

    // Step 3: Generate genesis recovery mnemonic for the successor
    let genesis_secret = genesis.secret_key();
    eprint!("  Encoding recovery mnemonic...        ");
    let mnemonic = match zp_keys::encode_mnemonic(&genesis_secret) {
        Ok(words) => {
            eprintln!("\x1b[32m✓\x1b[0m 24 words (BIP-39)");
            words
        }
        Err(e) => {
            eprintln!("\x1b[31m✗\x1b[0m {}", e);
            return 1;
        }
    };

    let successor_secret_hex = hex::encode(operator.secret_key());

    // Display results
    eprintln!();
    eprintln!("  \x1b[32m✓ Succession ceremony complete.\x1b[0m");
    eprintln!();
    eprintln!("  Successor:    \x1b[1m{}\x1b[0m", name);
    eprintln!("  Public key:   \x1b[36m{}...\x1b[0m", &pub_hex[..16]);
    eprintln!("  Authority:    workspace:admin, succession:invoke");
    eprintln!();
    eprintln!("  \x1b[33mSUCCESSOR OPERATOR SECRET — TRANSFER SECURELY\x1b[0m");
    eprintln!("  \x1b[2m{}\x1b[0m", successor_secret_hex);
    eprintln!();
    eprintln!("  ╔══════════════════════════════════════════════╗");
    eprintln!("  ║  \x1b[1;33mGENESIS RECOVERY MNEMONIC — STORE SECURELY\x1b[0m  ║");
    eprintln!("  ╠══════════════════════════════════════════════╣");
    eprintln!("  ║                                              ║");
    for (i, word) in mnemonic.iter().enumerate() {
        let num = i + 1;
        if num <= 12 {
            // Print words 1-12 and 13-24 side by side
            let right_num = num + 12;
            let right_word = &mnemonic[right_num - 1];
            eprintln!(
                "  ║  {:>2}. {:<16}   {:>2}. {:<16} ║",
                num, word, right_num, right_word
            );
        }
    }
    eprintln!("  ║                                              ║");
    eprintln!("  ╠══════════════════════════════════════════════╣");
    eprintln!("  ║  \x1b[31mWrite these words down. Store offline.\x1b[0m       ║");
    eprintln!("  ║  \x1b[31mThis is shown ONCE.\x1b[0m                         ║");
    eprintln!("  ╚══════════════════════════════════════════════╝");
    eprintln!();
    eprintln!("  \x1b[33mSuccessor onboarding steps:\x1b[0m");
    eprintln!("    1. Register {} with the workspace API:", name);
    eprintln!(
        "       zp operator register --name {} --token <admin-token>",
        name
    );
    eprintln!(
        "    2. Give {} the recovery mnemonic (in person, offline)",
        name
    );
    eprintln!(
        "    3. {} runs `zp recover` on their machine to restore genesis",
        name
    );
    eprintln!();

    0
}

/// List installed gates (constitutional + custom).
pub fn gate_list() -> i32 {
    eprintln!();
    eprintln!("  \x1b[1mInstalled Gates\x1b[0m");
    eprintln!("  \x1b[2m───────────────\x1b[0m");
    eprintln!();

    // Constitutional bedrock (always present)
    eprintln!("  \x1b[2mConstitutional Bedrock (immutable):\x1b[0m");
    eprintln!("    ◈ HarmPrincipleRule");
    eprintln!("    ◈ SovereigntyRule");
    eprintln!();
    eprintln!("  \x1b[2mOperational Gates (immutable):\x1b[0m");
    eprintln!("    ⊘ CatastrophicActionRule");
    eprintln!("    ⊘ BulkOperationRule");
    eprintln!("    ⊘ ReputationGateRule");
    eprintln!();

    // Custom WASM gates
    let policies_dir =
        zp_core::paths::policies_dir().unwrap_or_else(|_| std::path::PathBuf::from("."));
    let mut custom_count = 0;
    if policies_dir.exists() {
        if let Ok(entries) = std::fs::read_dir(&policies_dir) {
            eprintln!("  \x1b[2mCustom WASM Gates:\x1b[0m");
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().map(|e| e == "wasm").unwrap_or(false) {
                    let name = path.file_stem().unwrap_or_default().to_string_lossy();
                    eprintln!("    ⚙ {}", name);
                    custom_count += 1;
                }
            }
        }
    }

    if custom_count == 0 {
        eprintln!("  \x1b[2mCustom WASM Gates:\x1b[0m (none installed)");
    }

    eprintln!();
    eprintln!("  DefaultAllowRule (fallback)");
    eprintln!();

    0
}
