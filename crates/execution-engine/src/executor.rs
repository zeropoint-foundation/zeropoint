//! Runtime executors — one per language (Python, Node.js, Shell).
//!
//! Each executor knows how to:
//! 1. Detect if its runtime is installed
//! 2. Set up a sandboxed execution environment
//! 3. Run code and capture output
//! 4. Report resource usage

use crate::egress_proxy::{EgressProxy, GrantSet};
use crate::error::{ExecutionError, ExecutionResult};
use crate::sandbox::SandboxConfig;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;
use zp_host::HostContext;

/// Supported execution runtimes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Runtime {
    Python,
    #[serde(alias = "node", alias = "javascript")]
    NodeJs,
    #[serde(alias = "bash", alias = "sh", alias = "zsh", alias = "terminal")]
    Shell,
}

impl Runtime {
    /// Canonical string identifier
    pub fn as_str(&self) -> &'static str {
        match self {
            Runtime::Python => "python",
            Runtime::NodeJs => "nodejs",
            Runtime::Shell => "shell",
        }
    }

    /// Parse from a string, with alias support (matching the shim's runtime field)
    pub fn from_str_loose(s: &str) -> Option<Self> {
        match s {
            "python" | "python3" => Some(Runtime::Python),
            "nodejs" | "node" | "javascript" => Some(Runtime::NodeJs),
            "shell" | "bash" | "sh" | "zsh" | "terminal" => Some(Runtime::Shell),
            _ => None,
        }
    }

    /// Default file extension for this runtime
    pub fn extension(&self) -> &'static str {
        match self {
            Runtime::Python => "py",
            Runtime::NodeJs => "js",
            Runtime::Shell => "sh",
        }
    }
}

/// Result of a single code execution
#[derive(Debug, Clone)]
pub struct ExecOutput {
    pub stdout: String,
    pub stderr: String,
    pub exit_code: i32,
    pub wall_ms: u64,
    pub timed_out: bool,
}

/// Detect available runtimes on the host system.
///
/// Returns a Vec of (Runtime, version_string, binary_path) for each detected runtime.
/// Errors during detection are logged via tracing rather than silently ignored,
/// so operators can diagnose missing runtimes from logs.
pub async fn detect_runtimes() -> Vec<(Runtime, String, PathBuf)> {
    let mut found = Vec::new();

    for (runtime, candidates) in [
        (Runtime::Python, vec!["python3", "python"]),
        (Runtime::NodeJs, vec!["node"]),
        (Runtime::Shell, vec!["bash", "sh"]),
    ] {
        let mut detected = false;
        for cmd in &candidates {
            match tokio::process::Command::new("which")
                .arg(cmd)
                .output()
                .await
            {
                Ok(output) if output.status.success() => {
                    let path = String::from_utf8_lossy(&output.stdout).trim().to_string();
                    // Get version
                    let version_flag = match runtime {
                        Runtime::Python => "--version",
                        Runtime::NodeJs => "--version",
                        Runtime::Shell => "--version",
                    };
                    let version = match tokio::process::Command::new(cmd)
                        .arg(version_flag)
                        .output()
                        .await
                    {
                        Ok(o) => {
                            let out = String::from_utf8_lossy(&o.stdout);
                            let err = String::from_utf8_lossy(&o.stderr);
                            // Python prints to stderr on some systems
                            let combined = if out.trim().is_empty() { err } else { out };
                            combined
                                .trim()
                                .lines()
                                .next()
                                .unwrap_or("unknown")
                                .to_string()
                        }
                        Err(e) => {
                            tracing::warn!(
                                "Runtime {} found at {} but version check failed: {}",
                                runtime.as_str(),
                                path,
                                e
                            );
                            "unknown".to_string()
                        }
                    };

                    found.push((runtime, version, PathBuf::from(path)));
                    detected = true;
                    break; // Use the first found candidate for each runtime
                }
                Ok(_) => {
                    // `which` ran but didn't find the binary — not an error, try next candidate
                }
                Err(e) => {
                    tracing::debug!(
                        "Failed to run `which {}` for runtime {}: {}",
                        cmd,
                        runtime.as_str(),
                        e
                    );
                }
            }
        }
        if !detected {
            tracing::info!(
                "Runtime {} not detected on this host (checked candidates: {:?})",
                runtime.as_str(),
                candidates
            );
        }
    }

    found
}

/// Execute code in a sandboxed subprocess.
///
/// This is the core execution function. It:
/// 1. Writes the code to a file in the sandbox via `host.write_file()`
/// 2. Builds the full argv (sandbox wrapper + interpreter + runtime args)
/// 3. Spawns the process via `host.spawn_process()` with isolated env
/// 4. Captures stdout/stderr with output limits
/// 5. Enforces timeout via tokio::time::timeout
/// 6. Returns ExecOutput with timing
///
/// Both file write and process spawn pass through the governance gate and
/// emit audit receipts before any side effect executes (Commitment A).
///
/// If the config carries any `NetConnect` grant, an egress proxy is started
/// for the lifetime of the child and the child is routed through it
/// (EGRESS-GOVERNANCE-2026-11 §5; see `egress_proxy.rs` and the `NetConnect`
/// table in `sandbox.rs`). The proxy is torn down when the child exits.
pub async fn execute_sandboxed(
    runtime: Runtime,
    code: &str,
    sandbox_dir: &Path,
    interpreter_path: &Path,
    config: &SandboxConfig,
    host: Arc<dyn HostContext>,
) -> ExecutionResult<ExecOutput> {
    let start = Instant::now();

    // ── Stage 0: egress posture ────────────────────────────────────────────
    let grants = GrantSet::from_config(config);
    let egress = if grants.is_empty() {
        if !config.use_os_isolation {
            tracing::warn!(
                runtime = runtime.as_str(),
                "execution-engine: no NetConnect grants and no OS isolation — \
                 child inherits the host network ungoverned (see sandbox.rs NetConnect table)"
            );
        }
        None
    } else {
        if !config.use_os_isolation {
            if config.require_os_egress_enforcement {
                return Err(ExecutionError::SandboxError(
                    "NetConnect granted but use_os_isolation is off and \
                     require_os_egress_enforcement is set; refusing to run with \
                     advisory-only egress"
                        .to_string(),
                ));
            }
            tracing::warn!(
                runtime = runtime.as_str(),
                "execution-engine: NetConnect granted without OS isolation — egress proxy \
                 is advisory (cooperative clients only); enable use_os_isolation to enforce"
            );
        }
        let proxy = EgressProxy::start_for_model(
            Arc::clone(&host),
            grants,
            "execution-engine",
            format!("egress-proxy/{}", runtime.as_str()),
            config.origin_model.clone(),
        )
        .await
        .map_err(|e| ExecutionError::SandboxError(format!("egress proxy: {e}")))?;
        Some(proxy)
    };
    let egress_port = egress.as_ref().map(|p| p.addr().port());

    // ── Stage 1: write code to sandbox via governed host boundary ─────────
    let code_file = sandbox_dir.join(format!("exec.{}", runtime.extension()));
    host.write_file(zp_host::WriteRequest::new(
        &code_file,
        code.as_bytes().to_vec(),
        zp_host::WriteMode::Create,
        "execution-engine",
        format!("sandbox/{}.{}", runtime.as_str(), runtime.extension()),
    ))
    .await
    .map_err(|e| ExecutionError::SpawnFailed(format!("write code file: {}", e)))?;

    // ── Stage 2: build argv (sandbox wrapper + interpreter + runtime args) ─
    let sandbox_wrapper = crate::sandbox::build_sandbox_wrapper(config, sandbox_dir, egress_port);

    let (program, mut args) = if sandbox_wrapper.is_empty() {
        (interpreter_path.to_string_lossy().to_string(), vec![])
    } else {
        (sandbox_wrapper[0].clone(), sandbox_wrapper[1..].to_vec())
    };

    // If using a wrapper, the interpreter is an arg to the wrapper.
    if !sandbox_wrapper.is_empty() {
        args.push(interpreter_path.to_string_lossy().to_string());
    }

    // Runtime-specific args
    match runtime {
        Runtime::Python => {
            args.push("-u".to_string()); // Unbuffered
            args.push(code_file.to_string_lossy().to_string());
        }
        Runtime::NodeJs => {
            args.push("--max-old-space-size=256".to_string()); // Limit V8 heap
            args.push(code_file.to_string_lossy().to_string());
        }
        Runtime::Shell => {
            args.push(code_file.to_string_lossy().to_string());
        }
    }

    // ── Stage 3: build isolated env (env_clear + minimal set) ─────────────
    let mut env_vars = vec![
        (
            "HOME".to_string(),
            sandbox_dir.to_string_lossy().to_string(),
        ),
        (
            "TMPDIR".to_string(),
            sandbox_dir.to_string_lossy().to_string(),
        ),
        ("PATH".to_string(), minimal_path()),
        ("LANG".to_string(), "en_US.UTF-8".to_string()),
    ];
    for (key, value) in &config.env_vars {
        env_vars.push((key.clone(), value.clone()));
    }
    // Proxy variables last, so an operator env entry cannot override them.
    if let Some(p) = &egress {
        env_vars.retain(|(k, _)| !k.to_ascii_lowercase().ends_with("_proxy"));
        env_vars.extend(p.env_vars());
    }

    // ── Stage 4: spawn via governed host boundary ──────────────────────────
    let spawn_req = zp_host::SpawnRequest::new(
        program,
        args,
        sandbox_dir.to_string_lossy().to_string(),
        "execution-engine",
        format!("exec/{}", runtime.as_str()),
    )
    .with_env_vars(env_vars);

    let outcome = run_child(host.as_ref(), spawn_req, config, start).await;

    // ── Stage 5: tear down the egress proxy on every path ─────────────────
    if let Some(p) = egress {
        let s = p.stats();
        tracing::info!(
            tunnels = s.tunnels_opened.load(std::sync::atomic::Ordering::Relaxed),
            http = s.http_relayed.load(std::sync::atomic::Ordering::Relaxed),
            denied_grant = s.denied_by_grant.load(std::sync::atomic::Ordering::Relaxed),
            denied_gate = s.denied_by_gate.load(std::sync::atomic::Ordering::Relaxed),
            "execution-engine: egress proxy summary"
        );
        p.shutdown().await;
    }

    outcome
}

/// Spawn through the host boundary, wait with timeout, collect output.
async fn run_child(
    host: &dyn HostContext,
    spawn_req: zp_host::SpawnRequest,
    config: &SandboxConfig,
    start: Instant,
) -> ExecutionResult<ExecOutput> {
    let spawn_result = host
        .spawn_process(spawn_req)
        .await
        .map_err(|e| ExecutionError::SpawnFailed(format!("{}", e)))?;

    let mut child = spawn_result.child;

    // Take stdout/stderr handles before waiting so we can still kill on timeout.
    // `wait_with_output()` consumes `child`, preventing a later `kill()`.
    let child_stdout = child.stdout.take();
    let child_stderr = child.stderr.take();

    let timeout = tokio::time::Duration::from_millis(config.timeout_ms);
    let result = tokio::time::timeout(timeout, child.wait()).await;

    let wall_ms = start.elapsed().as_millis() as u64;

    match result {
        Ok(Ok(status)) => {
            // Read captured output from the pipes
            use tokio::io::AsyncReadExt;
            let mut stdout_buf = Vec::new();
            let mut stderr_buf = Vec::new();
            if let Some(mut out) = child_stdout {
                let _ = out.read_to_end(&mut stdout_buf).await;
            }
            if let Some(mut err) = child_stderr {
                let _ = err.read_to_end(&mut stderr_buf).await;
            }

            let stdout = String::from_utf8_lossy(&stdout_buf);
            let stderr = String::from_utf8_lossy(&stderr_buf);

            // Check output limits
            if stdout.len() + stderr.len() > config.max_output_bytes {
                return Err(ExecutionError::OutputLimitExceeded(
                    stdout.len() + stderr.len(),
                    config.max_output_bytes,
                ));
            }

            Ok(ExecOutput {
                stdout: stdout.to_string(),
                stderr: stderr.to_string(),
                exit_code: status.code().unwrap_or(-1),
                wall_ms,
                timed_out: false,
            })
        }
        Ok(Err(e)) => Err(ExecutionError::IoError(e)),
        Err(_) => {
            // Timeout — kill the process (child is still alive since wait() doesn't consume it)
            let _ = child.kill().await;
            Err(ExecutionError::Timeout(config.timeout_ms))
        }
    }
}

/// Minimal PATH for sandboxed execution — only essential runtime dirs.
fn minimal_path() -> String {
    if cfg!(target_os = "macos") {
        // Include Homebrew paths for Apple Silicon (/opt/homebrew) and Intel (/usr/local)
        "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin".to_string()
    } else {
        "/usr/local/bin:/usr/bin:/bin".to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_runtime_from_str_loose() {
        assert_eq!(Runtime::from_str_loose("python"), Some(Runtime::Python));
        assert_eq!(Runtime::from_str_loose("python3"), Some(Runtime::Python));
        assert_eq!(Runtime::from_str_loose("node"), Some(Runtime::NodeJs));
        assert_eq!(Runtime::from_str_loose("nodejs"), Some(Runtime::NodeJs));
        assert_eq!(Runtime::from_str_loose("javascript"), Some(Runtime::NodeJs));
        assert_eq!(Runtime::from_str_loose("bash"), Some(Runtime::Shell));
        assert_eq!(Runtime::from_str_loose("terminal"), Some(Runtime::Shell));
        assert_eq!(Runtime::from_str_loose("lua"), None);
    }

    #[test]
    fn test_runtime_extension() {
        assert_eq!(Runtime::Python.extension(), "py");
        assert_eq!(Runtime::NodeJs.extension(), "js");
        assert_eq!(Runtime::Shell.extension(), "sh");
    }
}
