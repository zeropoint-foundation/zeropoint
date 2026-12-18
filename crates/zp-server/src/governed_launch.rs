//! One preparation path for every governed launch, and the readiness
//! contract that decides whether a tool may be offered as a service.
//!
//! Until 2026-11-01 a governed tool could be launched two ways, and the two
//! did not agree. `zp configure exec` unlocked the sovereign root in the CLI
//! process (a hardware touch per invocation), resolved vault env, opened
//! `audit.db` with its own signer to write the launch receipt and the
//! bead-zero, opened the port registry directly, and spawned detached. The
//! cockpit tile endpoint used the daemon's held vault key, injected a
//! different set of routing vars, validated the vault schema, resolved the
//! model tier, re-granted the delegation — and never wrote `tool:launched`.
//! A third path, `zp run`, was the only one that read the manifest's
//! `[launch]` section. Same tool, three environments, two chain writers.
//!
//! This module is the one path. [`prepare`] does everything a governed
//! launch needs *except* the `spawn()`: resolve, validate, register, record
//! the command, emit the launch receipt, canonicalize, capture version. It
//! returns the complete child environment and the *effective* command —
//! the manifest's `[launch]` when one is declared, else what the caller
//! passed. Two callers spawn from it: the cockpit tile (detached, daemon
//! side) and `zp configure exec` (attached, CLI side — the child must be the
//! CLI's child because callers like AutoSwarm identify it by parent-child
//! relationship and speak to it over its stdio).
//!
//! # Readiness (2026-11-12)
//!
//! A tool is not a service until it has proven it can start. Ember was
//! offered on a tile for a week while `next start` exited in under a second
//! every time — a Linux `node_modules` in a Mac repo, then no `.next` build,
//! then the wrong cwd — and the only place the reason lived was a log file
//! the chain never saw. [`verify`] runs the dry start: declared paths exist,
//! command resolves, spawn on the allocated port, health answers, stop. The
//! verdict is a `tool:preflight:passed|failed:<name>` receipt with the
//! reason, cached on the registry binding, and the cockpit launch gate
//! refuses a tool whose latest verdict is not a pass. Absence of a verdict
//! is a refusal too: the tile shows "verify", not "launch".
//!
//! The daemon is the only writer to the chain and the only holder of the
//! vault key. There is no CLI fallback: governed exec with the governor
//! down is a half-state, and it says so. Operator rulings 2026-11-01 and
//! 2026-11-12.

use crate::{tool_chain, tool_ports, AppState};
use axum::{
    extract::{Path as AxumPath, State},
    http::StatusCode,
    Json,
};
use serde::Deserialize;
use std::path::{Path, PathBuf};
use tracing::{error, info, warn};
use zp_core::paths as zp_paths;
use zp_engine::capability::ToolManifest;

/// Vars the substrate owns. A vault value for any of these is ignored at
/// launch: port allocation and governance flags are the substrate's to set.
pub const ZP_OWNED_VARS: &[&str] = &[
    "PORT",
    "HTTP_PORT",
    "WEBUI_PORT",
    "APP_PORT",
    "SERVER_PORT",
    "LISTEN_PORT",
    "API_PORT",
    "GATEWAY_PORT",
    "GATEWAY_AUTH_TOKEN",
    "ZP_MANAGED",
    "ZP_GOVERNED",
    "ZP_SESSION_TOKEN",
];

/// Everything a spawn needs, produced by the daemon.
pub struct LaunchPrep {
    /// Lower-cased registry name.
    pub name: String,
    /// Effective executable — the manifest's `[launch].command` when
    /// declared, else the caller's.
    pub command: String,
    /// Effective arguments, same rule.
    pub args: Vec<String>,
    /// Complete child environment. Apply over the inherited environment.
    pub env: Vec<(String, String)>,
    /// The tool's web UI port (binding.web_ui_port()).
    pub ui_port: u16,
    /// Working directory to launch in.
    pub work_dir: PathBuf,
    /// Receipt id of `tool:launched:<name>`, if the chain took it.
    pub launch_receipt: Option<String>,
    /// True when this call created the registry binding.
    pub registered_now: bool,
    /// True when this call emitted the bead-zero.
    pub canon_emitted: bool,
    /// Version provenance captured at launch (best-effort).
    pub version: tool_ports::ToolVersionInfo,
    /// Agent key bound to the binding, for the cockpit's re-grant.
    pub agent_key: Option<String>,
    /// Count of vault-resolved vars (names only ever leave the daemon).
    pub vault_var_count: usize,
    /// Health path from the manifest, if declared.
    pub health_path: Option<String>,
    /// Whether the manifest's `[launch]` was used as the command.
    pub command_from_manifest: bool,
}

type Rejection = (StatusCode, Json<serde_json::Value>);

fn reject(status: StatusCode, error: String, hint: Option<&str>) -> Rejection {
    let mut v = serde_json::json!({ "error": error });
    if let Some(h) = hint {
        v["hint"] = serde_json::Value::String(h.to_string());
    }
    (status, Json(v))
}

/// Resolve a recorded or supplied working dir, expanding a leading `~/`.
fn resolve_work_dir(cwd: Option<&str>, name: &str) -> PathBuf {
    match cwd {
        Some(d) if d.starts_with("~/") => zp_paths::user_home().unwrap_or_default().join(&d[2..]),
        Some(d) => PathBuf::from(d),
        None => zp_paths::user_home()
            .map(|h| h.join("projects").join(name))
            .unwrap_or_default(),
    }
}

/// Locate the tool's manifest: the working dir first, then
/// `$ZP_SOURCE_DIR/tools/<name>/` (default `~/projects/zeropoint`).
fn find_manifest(lower: &str, work_dir: &Path) -> Option<(PathBuf, ToolManifest)> {
    let source_dir = PathBuf::from(std::env::var("ZP_SOURCE_DIR").unwrap_or_else(|_| {
        zp_paths::user_home()
            .map(|h| h.join("projects/zeropoint").display().to_string())
            .unwrap_or_default()
    }));
    let candidates = [
        work_dir.join(".zp-configure.toml"),
        source_dir
            .join("tools")
            .join(lower)
            .join(".zp-configure.toml"),
    ];
    for candidate in &candidates {
        if candidate.exists() {
            match zp_engine::capability::load_manifest(candidate) {
                Ok(m) => {
                    info!(tool = %lower, path = %candidate.display(), "Loaded manifest");
                    return Some((candidate.clone(), m));
                }
                Err(e) => warn!(tool = %lower, path = %candidate.display(), error = %e,
                                "Failed to parse manifest — ignoring"),
            }
        }
    }
    None
}

/// Does `command` resolve to something runnable from `work_dir`?
/// Absolute or relative path that exists, or a name on PATH.
fn command_resolves(command: &str, work_dir: &Path) -> bool {
    let p = Path::new(command);
    if p.is_absolute() {
        return p.exists();
    }
    if command.contains('/') {
        return work_dir.join(p).exists();
    }
    tool_ports::resolve_binary_path(command).is_some()
}

/// Prepare a governed launch. See the module doc for what this owns.
///
/// `via` names the caller for receipts (`zp-configure-exec`, `cockpit`,
/// `verify`). `record_command`: whether the effective command becomes the
/// tool's replay command for cockpit relaunch — true for first registration
/// and detached launches, false for an attached ad-hoc exec (five
/// `exec --name ember -- cat` stdio tests once left `cat` as ember's
/// service command).
pub fn prepare(
    state: &AppState,
    name: &str,
    command: &str,
    args: &[String],
    cwd: Option<&str>,
    via: &str,
    record_command: bool,
) -> Result<LaunchPrep, Rejection> {
    let lower = name.trim().to_lowercase();
    if lower.is_empty() {
        return Err(reject(
            StatusCode::BAD_REQUEST,
            "tool name is required".into(),
            None,
        ));
    }
    let caller_work_dir = resolve_work_dir(cwd, &lower);
    let existing = state.0.port_registry.get_assigned(&lower);
    let registered_now = existing.is_none();

    // ── Manifest: the declaration, authoritative for the service command ─
    let manifest = find_manifest(&lower, &caller_work_dir);
    let launch_spec = manifest.as_ref().and_then(|(_, m)| m.launch.clone());
    let manifest_dir = manifest
        .as_ref()
        .and_then(|(p, _)| p.parent().map(|d| d.to_path_buf()));
    let use_manifest_cmd = launch_spec.is_some() && (record_command || registered_now);
    let (command, args, work_dir): (String, Vec<String>, PathBuf) =
        match (&launch_spec, use_manifest_cmd) {
            (Some(spec), true) => {
                let base = manifest_dir
                    .clone()
                    .unwrap_or_else(|| caller_work_dir.clone());
                let wd = match spec.working_dir.as_deref() {
                    Some(d) if Path::new(d).is_absolute() => PathBuf::from(d),
                    Some(d) => base.join(d),
                    None => base,
                };
                (spec.command.clone(), spec.args.clone(), wd)
            }
            _ => (command.to_string(), args.to_vec(), caller_work_dir.clone()),
        };
    let health_path = launch_spec.as_ref().and_then(|s| s.health_path.clone());

    // ── Vault env (daemon-held key; no ceremony) ─────────────────────────
    let mut tool_env: std::collections::HashMap<String, Vec<u8>> = Default::default();
    let mut vault_keys_for_hygiene: Vec<String> = Vec::new();
    match state.0.vault_key.get().and_then(|k| k.as_ref()) {
        Some(vault_key) => {
            let vault_path = zp_paths::vault_path()
                .unwrap_or_else(|_| PathBuf::from(&state.0.data_dir).join("vault.json"));
            match zp_trust::CredentialVault::load_or_create(&vault_key.key, &vault_path) {
                Ok(vault) => {
                    match vault.resolve_tool_env(&lower) {
                        Ok(env) => tool_env = env,
                        Err(e) => warn!(tool = %lower, "Could not resolve vault env: {}", e),
                    }
                    vault_keys_for_hygiene = vault
                        .list()
                        .into_iter()
                        .filter(|k| k.contains(&lower))
                        .collect();
                }
                Err(e) => warn!("Could not load vault for launch: {}", e),
            }
        }
        None => warn!("Vault key not held by this daemon; launching without vault env"),
    }

    // ── Registry: first launch allocates, later launches confirm ─────────
    let binding = match existing {
        Some(b) => b,
        None => {
            if tool_env.is_empty() && launch_spec.is_none() {
                // Neither credentials to govern nor a declaration to honor:
                // not a governed tool yet, and launching it as one would
                // record a governance that is not there.
                return Err(reject(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    format!("Tool '{lower}' has no vault config and no manifest [launch] section"),
                    Some("Add tools/<name>/.zp-configure.toml with a [launch] section, or `zp configure vault-set-tool-env`."),
                ));
            }
            let mut port_vars: Vec<(String, Option<u16>)> = tool_env
                .iter()
                .filter(|(k, _)| *k == "PORT" || k.ends_with("_PORT"))
                .map(|(k, v)| {
                    let preferred = std::str::from_utf8(v)
                        .ok()
                        .and_then(|s| s.trim().parse::<u16>().ok());
                    (k.clone(), preferred)
                })
                .collect();
            port_vars.sort_by_key(|(k, _)| match k.as_str() {
                "HTTP_PORT" => 0u8,
                "PORT" => 1,
                _ => 2,
            });
            let primary_var = port_vars
                .first()
                .map(|(k, _)| k.clone())
                .unwrap_or_else(|| "PORT".to_string());
            let preferred_port = port_vars.first().and_then(|(_, p)| *p);
            let extra_vars: Vec<String> =
                port_vars.iter().skip(1).map(|(k, _)| k.clone()).collect();
            state
                .0
                .port_registry
                .allocate_or_existing(
                    &lower,
                    0,
                    &primary_var,
                    &extra_vars,
                    preferred_port,
                    tool_ports::PreferenceSource::Manifest,
                )
                .map_err(|e| {
                    reject(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        format!("port registry could not allocate a binding for '{lower}': {e}"),
                        None,
                    )
                })?
        }
    };
    let cwd_str = work_dir.to_str().map(|s| s.to_string());
    if record_command || registered_now {
        if let Err(e) =
            state
                .0
                .port_registry
                .store_launch_command(&lower, &command, &args, cwd_str.as_deref())
        {
            warn!(tool = %lower, "could not store launch command: {}", e);
        }
    }

    // ── Vault schema validation + hygiene ────────────────────────────────
    let mut vault_default_model: Option<String> = None;
    if let Some(m) = tool_env.get("ZP_DEFAULT_MODEL") {
        vault_default_model = std::str::from_utf8(m).ok().map(str::to_string);
    }
    if let Some((_, ref m)) = manifest {
        if !m.vault_schema.is_empty() {
            let violations = zp_engine::capability::validate_tool_env(&m.vault_schema, &tool_env);
            for v in &violations {
                if v.severity == "error" {
                    error!(tool = %lower, var = %v.var, "Vault schema violation: {}", v.message);
                } else {
                    warn!(tool = %lower, var = %v.var, "Vault schema warning: {}", v.message);
                }
            }
            let error_count = violations.iter().filter(|v| v.severity == "error").count();
            if error_count > 0 {
                let summary: Vec<String> = violations
                    .iter()
                    .filter(|v| v.severity == "error")
                    .map(|v| format!("{}: {}", v.var, v.message))
                    .collect();
                let detail = format!(
                    "tool={} errors={} violations=[{}]",
                    lower,
                    error_count,
                    summary.join("; ")
                );
                let _ = tool_chain::emit_tool_receipt(
                    &state.0.audit_store,
                    &format!("tool:preflight:vault_validation_failed:{lower}"),
                    Some(&detail),
                );
            }
        }
        if !vault_keys_for_hygiene.is_empty() {
            for f in zp_engine::capability::audit_vault_keys(&lower, &vault_keys_for_hygiene) {
                if f.severity == "error" {
                    error!(tool = %lower, category = f.category, key = %f.key, "Vault hygiene: {}", f.message);
                } else {
                    warn!(tool = %lower, category = f.category, key = %f.key, "Vault hygiene: {}", f.message);
                }
            }
        }
    }

    // ── Environment: one recipe ──────────────────────────────────────────
    let ui_port = binding.web_ui_port();
    let gateway_port = binding
        .extra_ports
        .get("GATEWAY_PORT")
        .copied()
        .unwrap_or(binding.proxy_target());
    let mut env: Vec<(String, String)> = vec![
        ("PORT".into(), ui_port.to_string()),
        (binding.port_var.clone(), binding.port.to_string()),
        ("GATEWAY_PORT".into(), gateway_port.to_string()),
        ("GATEWAY_AUTH_TOKEN".into(), binding.auth_token.clone()),
        ("ZP_MANAGED".into(), "1".into()),
        ("ZP_GOVERNED".into(), "1".into()),
        // Governed tools bind loopback; the proxy is the only route in.
        // Next.js and most Node servers honor HOSTNAME/HOST; others ignore
        // it harmlessly. (Ember was found on *:9100 on 2026-11-12.)
        ("HOSTNAME".into(), "127.0.0.1".into()),
        ("HOST".into(), "127.0.0.1".into()),
        (
            "ZP_SESSION_TOKEN".into(),
            state.0.session_auth.current_token(),
        ),
    ];
    let mut vault_var_names: Vec<String> = Vec::new();
    for (var, val) in &tool_env {
        if ZP_OWNED_VARS.contains(&var.as_str()) {
            continue;
        }
        if let Ok(s) = std::str::from_utf8(val) {
            env.push((var.clone(), s.to_string()));
            vault_var_names.push(var.clone());
        }
    }
    vault_var_names.sort();

    // Three-tier model resolution: chain preference > vault default > tool default.
    {
        let chain_model = tool_chain::query_chain_model_preference(&state.0.audit_store, &lower);
        let (resolved, source) = if let Some(m) = chain_model {
            (Some(m), "chain_preference")
        } else if let Some(m) = vault_default_model {
            (Some(m), "vault_default")
        } else {
            (None, "tool_default")
        };
        if let Some(ref m) = resolved {
            env.push(("ZP_MODEL_ID".into(), m.clone()));
        }
        tool_chain::emit_model_resolved_receipt(
            &state.0.audit_store,
            &lower,
            resolved.as_deref(),
            source,
            Some(&state.0.identity.signing_key),
        );
    }

    // ── Version provenance (best-effort) ─────────────────────────────────
    let bin_path = tool_ports::resolve_binary_path(&command);
    let version = tool_ports::capture_tool_version(Some(work_dir.as_path()), bin_path.as_deref());
    let _ = state
        .0
        .port_registry
        .store_tool_version(&lower, version.clone());

    // ── Bead-zero: first registration only ───────────────────────────────
    //
    // `query_bead_zeros` and the emitter's own idempotency check both scan
    // the last 500 lifecycle entries, so a tool older than the window looks
    // unborn and gets a second bead-zero — ember was re-canonicalized on
    // 2026-11-01 and 2026-11-11 this way. An existing binding is proof the
    // tool was already born; the bounded window is a separate defect.
    let mut canon_emitted = false;
    if registered_now {
        let bead_zeros = tool_chain::query_bead_zeros(&state.0.audit_store);
        if !bead_zeros.contains_key(&format!("tool:{lower}")) {
            let initial_state = serde_json::json!({
                "tool": lower,
                "path": cwd_str,
                "canonicalized_at": chrono::Utc::now().to_rfc3339(),
            });
            canon_emitted = tool_chain::emit_signed_canonicalization_receipt(
                &state.0.audit_store,
                "tool",
                &lower,
                &initial_state,
                None,
                via,
                Some(&state.0.identity.signing_key),
            )
            .is_some();
        }
    }

    // ── Launch receipt: names only, never values ─────────────────────────
    let detail =
        format!(
        "via={} mode={} source={} command={} args={} cwd={} vault_vars=[{}] commit={}{} binary={}",
        via,
        if record_command || registered_now { "service" } else { "adhoc" },
        if use_manifest_cmd { "manifest" } else { "caller" },
        command,
        serde_json::to_string(&args).unwrap_or_else(|_| "[]".into()),
        cwd_str.as_deref().unwrap_or("-"),
        vault_var_names.join(","),
        version.source_commit.as_deref().unwrap_or("-"),
        if version.source_dirty.unwrap_or(false) { "(dirty)" } else { "" },
        version.binary_hash.as_deref().map(|h| &h[..h.len().min(16)]).unwrap_or("-"),
    );
    let launch_receipt = tool_chain::emit_tool_receipt_as(
        &state.0.audit_store,
        via,
        &format!("tool:launched:{lower}"),
        Some(&detail),
    );

    Ok(LaunchPrep {
        name: lower,
        command,
        args,
        env,
        ui_port,
        work_dir,
        launch_receipt,
        registered_now,
        canon_emitted,
        version,
        agent_key: binding.agent_key.clone(),
        vault_var_count: vault_var_names.len(),
        health_path,
        command_from_manifest: use_manifest_cmd,
    })
}

// ── Readiness ────────────────────────────────────────────────────────────

/// Outcome of a readiness run. `checks` is every step with its verdict so
/// the operator sees what passed as well as what did not.
pub struct Verdict {
    pub passed: bool,
    pub reason: String,
    pub checks: Vec<(String, bool, String)>,
    pub receipt: Option<String>,
}

/// Prove a tool can start. Manifest required; declared paths must exist;
/// command must resolve; dry start must answer on `health_path` within
/// `ready_timeout_secs`; then stop. Verdict goes to the chain and to the
/// registry cache that the launch gate reads.
pub async fn verify(state: &AppState, name: &str) -> Verdict {
    let lower = name.trim().to_lowercase();
    let mut checks: Vec<(String, bool, String)> = Vec::new();
    let fail = |checks: &mut Vec<(String, bool, String)>, step: &str, why: String| -> Verdict {
        checks.push((step.to_string(), false, why.clone()));
        Verdict {
            passed: false,
            reason: format!("{step}: {why}"),
            checks: checks.clone(),
            receipt: None,
        }
    };

    // 1. Manifest with [launch] and a health path.
    let registry_cwd = state
        .0
        .port_registry
        .get_assigned(&lower)
        .and_then(|b| b.launch_command.and_then(|lc| lc.working_dir));
    let probe_dir = resolve_work_dir(registry_cwd.as_deref(), &lower);
    let Some((manifest_path, manifest)) = find_manifest(&lower, &probe_dir) else {
        return fail(
            &mut checks,
            "manifest",
            format!(
                "no .zp-configure.toml for '{lower}' (looked in {} and tools/{lower}/)",
                probe_dir.display()
            ),
        );
    };
    checks.push(("manifest".into(), true, manifest_path.display().to_string()));
    let Some(spec) = manifest.launch.clone() else {
        return fail(
            &mut checks,
            "launch",
            "manifest has no [launch] section".into(),
        );
    };
    let Some(health_path) = spec.health_path.clone() else {
        return fail(
            &mut checks,
            "health_path",
            "[launch] declares no health_path; readiness cannot be proven".into(),
        );
    };
    let manifest_dir = manifest_path
        .parent()
        .map(|d| d.to_path_buf())
        .unwrap_or_default();
    let work_dir = match spec.working_dir.as_deref() {
        Some(d) if Path::new(d).is_absolute() => PathBuf::from(d),
        Some(d) => manifest_dir.join(d),
        None => manifest_dir.clone(),
    };
    checks.push((
        "working_dir".into(),
        work_dir.is_dir(),
        work_dir.display().to_string(),
    ));
    if !work_dir.is_dir() {
        return fail(&mut checks, "working_dir", "does not exist".into());
    }

    // 2. Declared paths (build artifacts).
    for rel in &spec.requires_paths {
        let p = work_dir.join(rel);
        if !p.exists() {
            return fail(
                &mut checks,
                "requires_paths",
                format!("missing {} — build the tool first", p.display()),
            );
        }
        checks.push(("requires_paths".into(), true, rel.clone()));
    }

    // 3. Command resolves.
    if !command_resolves(&spec.command, &work_dir) {
        return fail(
            &mut checks,
            "command",
            format!("'{}' not found from {}", spec.command, work_dir.display()),
        );
    }
    checks.push(("command".into(), true, spec.command.clone()));

    // 4. Dry start through the one path (adhoc: does not touch the replay command).
    let prep = match prepare(
        state,
        &lower,
        &spec.command,
        &spec.args,
        work_dir.to_str(),
        "verify",
        false,
    ) {
        Ok(p) => p,
        Err((_, Json(v))) => {
            return fail(
                &mut checks,
                "prepare",
                v["error"].as_str().unwrap_or("prepare failed").to_string(),
            );
        }
    };
    let logs_dir = PathBuf::from(&state.0.data_dir).join("logs");
    let _ = std::fs::create_dir_all(&logs_dir);
    let log_path = logs_dir.join(format!("{lower}.verify.log"));

    // The dry start crosses the host boundary like every other variable-program
    // spawn (discipline pin `no_raw_variable_spawn_outside_zp_host`): the gate
    // evaluates, a receipt is sealed, then the effect occurs. The tool sees the
    // daemon's environment plus the launch recipe, the same as a tile launch.
    let mut env_full: Vec<(String, String)> = std::env::vars()
        .filter(|(k, _)| !prep.env.iter().any(|(pk, _)| pk == k))
        .collect();
    env_full.extend(prep.env.iter().cloned());
    let req = zp_host::SpawnRequest::new(
        prep.command.clone(),
        prep.args.clone(),
        prep.work_dir.to_string_lossy().to_string(),
        "zp-verify",
        format!("exec/{lower}"),
    )
    .with_env_vars(env_full);
    let spawned = match state.0.host.spawn_process(req).await {
        Ok(s) => s,
        Err(e) => return fail(&mut checks, "spawn", e.to_string()),
    };
    let mut child = spawned.child;
    let pid = child.id().unwrap_or(0);
    checks.push(("spawn".into(), true, format!("pid {pid}")));

    // Capture stdout/stderr to the verify log so a failure carries its tail.
    if let Ok(f) = tokio::fs::File::create(&log_path).await {
        if let Some(mut out) = child.stdout.take() {
            if let Ok(mut f_out) = f.try_clone().await {
                tokio::spawn(async move {
                    let _ = tokio::io::copy(&mut out, &mut f_out).await;
                });
            }
        }
        if let Some(mut err) = child.stderr.take() {
            let mut f_err = f;
            tokio::spawn(async move {
                let _ = tokio::io::copy(&mut err, &mut f_err).await;
            });
        }
    }

    // 5. Health within timeout; the child exiting early is a failure with its tail.
    let timeout = std::time::Duration::from_secs(spec.ready_timeout_secs.unwrap_or(30));
    let url = zp_net::peer_url_with_path("127.0.0.1", prep.ui_port, &health_path);
    let client = reqwest::Client::builder()
        .connect_timeout(std::time::Duration::from_millis(800))
        .timeout(std::time::Duration::from_secs(2))
        .build()
        .ok();
    let started = std::time::Instant::now();
    let mut healthy = false;
    let mut early_exit: Option<String> = None;
    let mut wait_fut = Box::pin(child.wait());
    while started.elapsed() < timeout {
        tokio::select! {
            status = &mut wait_fut => {
                let code = match status {
                    Ok(st) => st.code().map(|c| c.to_string()).unwrap_or_else(|| "signal".into()),
                    Err(e) => format!("wait_error:{e}"),
                };
                early_exit = Some(format!(
                    "exited code={} before health: {}",
                    code,
                    crate::tail_log_for_receipt(&log_path, 3)
                ));
                break;
            }
            _ = tokio::time::sleep(std::time::Duration::from_millis(500)) => {
                if let Some(c) = &client {
                    if let Ok(r) = c.get(&url).send().await {
                        if r.status().is_success() {
                            healthy = true;
                            break;
                        }
                    }
                }
            }
        }
    }

    // 6. Stop the dry-start process regardless.
    if early_exit.is_none() && pid > 0 {
        let _ = crate::kill_tool_process(&lower, pid);
        let _ = wait_fut.await;
    }

    let (passed, reason) = if let Some(e) = early_exit {
        (false, e)
    } else if healthy {
        (
            true,
            format!("healthy at {} in {} ms", url, started.elapsed().as_millis()),
        )
    } else {
        (
            false,
            format!(
                "no 2xx from {} within {}s: {}",
                url,
                timeout.as_secs(),
                crate::tail_log_for_receipt(&log_path, 3)
            ),
        )
    };
    checks.push(("health".into(), passed, reason.clone()));

    // 7. Verdict → chain → cache.
    let event = if passed {
        format!("tool:preflight:passed:{lower}")
    } else {
        format!("tool:preflight:failed:{lower}")
    };
    let detail = format!(
        "via=verify command={} args={} cwd={} health={} {}",
        prep.command,
        serde_json::to_string(&prep.args).unwrap_or_default(),
        prep.work_dir.display(),
        health_path,
        reason.replace(' ', "_")
    );
    let receipt =
        tool_chain::emit_tool_receipt_as(&state.0.audit_store, "zp-verify", &event, Some(&detail));
    let _ = state.0.port_registry.set_preflight(
        &lower,
        tool_ports::PreflightRecord {
            passed,
            at: chrono::Utc::now().timestamp(),
            receipt: receipt.clone(),
            reason: if passed {
                String::new()
            } else {
                reason.clone()
            },
        },
    );
    Verdict {
        passed,
        reason,
        checks,
        receipt,
    }
}

/// Launch gate: a tool may be offered as a service only with a passing
/// verdict on record. `Err` carries the refusal the cockpit should show.
pub fn require_ready(state: &AppState, lower: &str) -> Result<(), Rejection> {
    match state.0.port_registry.get_assigned(lower).and_then(|b| b.preflight) {
        Some(p) if p.passed => Ok(()),
        Some(p) => Err(reject(
            StatusCode::PRECONDITION_FAILED,
            format!("'{lower}' failed readiness: {}", p.reason),
            Some("Fix the cause, then `zp tool verify <name>`."),
        )),
        None => Err(reject(
            StatusCode::PRECONDITION_FAILED,
            format!("'{lower}' has not been verified as a service"),
            Some("Run `zp tool verify <name>` — a tool is offered only after it has proven it can start."),
        )),
    }
}

/// `POST /api/v1/tools/:name/verify`
pub async fn tool_verify_handler(
    State(state): State<AppState>,
    AxumPath(name): AxumPath<String>,
) -> Json<serde_json::Value> {
    let v = verify(&state, &name).await;
    Json(serde_json::json!({
        "name": name.to_lowercase(),
        "passed": v.passed,
        "reason": v.reason,
        "receipt": v.receipt,
        "checks": v.checks.iter().map(|(s, ok, d)| serde_json::json!({"step": s, "ok": ok, "detail": d})).collect::<Vec<_>>(),
    }))
}

// ── HTTP surface for `zp configure exec` ─────────────────────────────────

#[derive(Deserialize)]
pub struct ExecPrepareRequest {
    pub name: String,
    pub command: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub cwd: Option<String>,
    #[serde(default)]
    pub detach: bool,
    /// Record the service command and return — no env, no receipts. The
    /// `--detach` path sets this and then calls `/tools/launch`, which runs
    /// the one real `prepare()`.
    #[serde(default)]
    pub record_only: bool,
}

/// `POST /api/v1/tools/exec/prepare` — everything but the spawn.
pub async fn exec_prepare_handler(
    State(state): State<AppState>,
    Json(body): Json<ExecPrepareRequest>,
) -> Result<Json<serde_json::Value>, Rejection> {
    if body.record_only {
        let lower = body.name.trim().to_lowercase();
        if state.0.port_registry.get_assigned(&lower).is_some() {
            let work_dir = resolve_work_dir(body.cwd.as_deref(), &lower);
            let cwd_str = work_dir.to_str().map(|s| s.to_string());
            state
                .0
                .port_registry
                .store_launch_command(&lower, &body.command, &body.args, cwd_str.as_deref())
                .map_err(|e| {
                    reject(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        format!("could not record service command for '{lower}': {e}"),
                        None,
                    )
                })?;
            return Ok(Json(
                serde_json::json!({ "name": lower, "recorded": true, "work_dir": work_dir.display().to_string() }),
            ));
        }
    }
    let prep = prepare(
        &state,
        &body.name,
        &body.command,
        &body.args,
        body.cwd.as_deref(),
        "zp-configure-exec",
        body.detach,
    )?;
    let env: serde_json::Map<String, serde_json::Value> = prep
        .env
        .iter()
        .map(|(k, v)| (k.clone(), serde_json::Value::String(v.clone())))
        .collect();
    Ok(Json(serde_json::json!({
        "name": prep.name,
        "command": prep.command,
        "args": prep.args,
        "command_from_manifest": prep.command_from_manifest,
        "env": env,
        "port": prep.ui_port,
        "work_dir": prep.work_dir.display().to_string(),
        "launch_receipt": prep.launch_receipt,
        "registered_now": prep.registered_now,
        "canon_emitted": prep.canon_emitted,
        "vault_var_count": prep.vault_var_count,
        "source_commit": prep.version.source_commit,
        "source_dirty": prep.version.source_dirty,
        "binary_hash": prep.version.binary_hash,
    })))
}

#[derive(Deserialize)]
pub struct ExecReportRequest {
    pub name: String,
    pub pid: u32,
    /// `started` | `exited`
    pub phase: String,
    #[serde(default)]
    pub code: Option<i32>,
}

/// `POST /api/v1/tools/exec/report` — the CLI tells the daemon what its
/// attached child did.
pub async fn exec_report_handler(
    State(state): State<AppState>,
    Json(body): Json<ExecReportRequest>,
) -> Result<Json<serde_json::Value>, Rejection> {
    let lower = body.name.trim().to_lowercase();
    match body.phase.as_str() {
        "started" => {
            if let Err(e) = state.0.port_registry.update_pid(&lower, body.pid) {
                return Err(reject(
                    StatusCode::NOT_FOUND,
                    format!("cannot bind pid for '{lower}': {e}"),
                    Some("prepare must precede report"),
                ));
            }
            if body.pid > 0 {
                state
                    .0
                    .sensor_handle
                    .watch_pid(body.pid, lower.clone())
                    .await;
            }
            Ok(Json(serde_json::json!({ "ok": true, "phase": "started" })))
        }
        "exited" => {
            let detail = format!(
                "pid={} code={}",
                body.pid,
                body.code
                    .map(|c| c.to_string())
                    .unwrap_or_else(|| "signal".into())
            );
            let receipt = tool_chain::emit_tool_receipt_as(
                &state.0.audit_store,
                "zp-configure-exec",
                &format!("tool:exited:{lower}"),
                Some(&detail),
            );
            state
                .0
                .port_registry
                .release(&lower, tool_ports::ReleaseReason::GracefulExit);
            Ok(Json(
                serde_json::json!({ "ok": true, "phase": "exited", "receipt": receipt }),
            ))
        }
        other => Err(reject(
            StatusCode::BAD_REQUEST,
            format!("unknown phase: {other}"),
            Some("phase must be started or exited"),
        )),
    }
}
