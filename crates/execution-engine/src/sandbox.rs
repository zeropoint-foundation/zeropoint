//! Sandbox configuration and OS-level process isolation.
//!
//! This module provides the security boundary that replaces Docker.
//! Each execution gets a fresh sandbox with:
//! - Isolated temp directory (the only writable filesystem)
//! - No network access by default
//! - CPU and memory limits
//! - Restricted environment variables
//! - No access to host filesystem beyond the sandbox root

use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::PathBuf;

/// Capabilities that an execution can request (Deno-style permissions).
/// Each must be explicitly granted by the execution policy.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SandboxCapability {
    /// Read files from the sandbox directory
    ReadSandbox,
    /// Write files to the sandbox directory
    WriteSandbox,
    /// Read from specific host paths (e.g., data files)
    ReadHostPath(PathBuf),
    /// Network access to specific hosts
    NetConnect(String),
    /// Spawn child processes (restricted to runtime interpreter)
    SpawnProcess,
    /// Access environment variables
    ReadEnv,
    /// Write to stdout (always granted, but tracked)
    Stdout,
    /// Import pip/npm packages from a pre-approved allowlist
    ImportPackage(String),
}

/// Configuration for a single execution sandbox.
///
/// ## Enforcement Status
///
/// Some fields are fully enforced today, others are declared for policy use
/// but require additional OS infrastructure (cgroups, seccomp) to enforce:
///
/// | Field              | Enforced | Mechanism                          |
/// |--------------------|----------|------------------------------------|
/// | timeout_ms         | Yes      | tokio::time::timeout + SIGKILL     |
/// | max_output_bytes   | Yes      | Checked after execution            |
/// | use_os_isolation   | Yes      | unshare/sandbox-exec               |
/// | env_vars           | Yes      | Passed to subprocess env           |
/// | memory_limit_bytes | Planned  | Requires cgroups v2 on Linux       |
/// | max_cpu_ms         | Planned  | Requires cgroups v2 on Linux       |
/// | capabilities       | Partial  | Used for policy checks, not all OS-enforced |
/// | └ NetConnect(host) | See below| Egress proxy (`egress_proxy.rs`)   |
/// | readonly_mounts    | Planned  | Requires mount namespace setup     |
///
/// ### `NetConnect` enforcement status (EGRESS-GOVERNANCE-2026-11 §5)
///
/// When any `NetConnect` grant is present the engine starts a per-execution
/// loopback egress proxy and points the child at it via `*_PROXY` variables.
/// Every destination the child reaches through it is grant-checked here and
/// policy-checked + receipted at the host boundary.
///
/// | Platform / mode                     | Child can reach           | Status      |
/// |-------------------------------------|---------------------------|-------------|
/// | macOS, `use_os_isolation = true` (default) | proxy port only (seatbelt; verified 2026-11-15) | **Enforced**|
/// | macOS, `use_os_isolation = false`   | refused when `require_os_egress_enforcement` (default); else anything, proxy by convention | Refused / advisory |
/// | Linux, `use_os_isolation = true` (default) | nothing (`unshare --net`; proxy not yet bridged into the namespace — Phase 2b) | Deny-by-construction |
/// | Linux, `use_os_isolation = false`   | refused when `require_os_egress_enforcement` (default); else anything, proxy by convention | Refused / advisory |
///
/// "Advisory" means cooperative clients (curl, Python `requests`/`httpx`,
/// Node `undici`, Go `net/http`) honour the variables and are therefore
/// governed; a client that ignores them is not. The honest fix is OS
/// isolation; the advisory mode exists so macOS defaults keep working while
/// operators turn it on.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxConfig {
    /// Maximum wall-clock execution time in milliseconds.
    /// **Enforced**: via `tokio::time::timeout` + SIGKILL on timeout.
    pub timeout_ms: u64,

    /// Maximum memory usage in bytes (0 = unlimited).
    /// **Planned**: requires cgroups v2 integration on Linux. Currently declared
    /// for policy use and will be enforced when cgroup support is added.
    pub memory_limit_bytes: u64,

    /// Maximum stdout + stderr combined output in bytes.
    /// **Enforced**: checked after execution completes.
    pub max_output_bytes: usize,

    /// Maximum CPU time in milliseconds (user + sys).
    /// **Planned**: requires cgroups v2 integration on Linux. Currently declared
    /// for policy use and will be enforced when cgroup support is added.
    pub max_cpu_ms: u64,

    /// Capabilities granted to this execution.
    /// **Partial**: used for policy decisions (e.g., whether to grant network),
    /// but not all capabilities map to OS-level enforcement yet.
    pub capabilities: HashSet<SandboxCapability>,

    /// Environment variables to pass to the subprocess.
    /// **Enforced**: subprocess env is cleared and only these vars are set.
    pub env_vars: Vec<(String, String)>,

    /// Additional paths to mount read-only into the sandbox.
    /// **Planned**: requires mount namespace setup. Currently declared for
    /// policy use and will be enforced when namespace mounts are implemented.
    pub readonly_mounts: Vec<PathBuf>,

    /// Whether to use OS-level isolation (namespaces/seccomp on Linux).
    /// **Enforced**: controls whether `unshare`/`sandbox-exec` wrapper is used.
    pub use_os_isolation: bool,

    /// Refuse to run a `NetConnect`-granted execution when the OS wrapper is
    /// off (i.e. when egress enforcement would only be advisory).
    /// Default `true` (also when absent from a serialized config): "network
    /// was granted" implies "network is enforced". An operator who must run
    /// advisory-only sets it to `false` explicitly. See the table above.
    #[serde(default = "default_true")]
    pub require_os_egress_enforcement: bool,

    /// The model whose tool call requested this execution, if any. Flows
    /// through the egress proxy into every `HttpRequest`/`TunnelRequest` it
    /// makes, and from there into `PolicyContext::origin_model`, so the
    /// egress policy's per-model overrides apply to the child's traffic.
    #[serde(default)]
    pub origin_model: Option<String>,
}

fn default_true() -> bool {
    true
}

impl Default for SandboxConfig {
    fn default() -> Self {
        let mut capabilities = HashSet::new();
        capabilities.insert(SandboxCapability::ReadSandbox);
        capabilities.insert(SandboxCapability::WriteSandbox);
        capabilities.insert(SandboxCapability::Stdout);

        Self {
            timeout_ms: 30_000,                    // 30 seconds
            memory_limit_bytes: 256 * 1024 * 1024, // 256 MB
            max_output_bytes: 1024 * 1024,         // 1 MB
            max_cpu_ms: 30_000,                    // 30 seconds CPU time
            capabilities,
            env_vars: vec![],
            readonly_mounts: vec![],
            // On by default on both platforms (macOS since 2026-11-15, once
            // the allow-default/deny-network seatbelt profile was verified on
            // ALPHA; Linux uses unshare). With it on, a child has no network
            // except the egress proxy's one loopback port, and no writes
            // outside its sandbox dir and the temp dirs. `internal()` is the
            // deliberate exception for ZP's own trusted work.
            use_os_isolation: cfg!(any(target_os = "linux", target_os = "macos")),
            // "Network was granted" implies "network is enforced": a
            // NetConnect-granted execution with isolation switched off is
            // refused rather than run with advisory-only egress.
            require_os_egress_enforcement: true,
            origin_model: None,
        }
    }
}

impl SandboxConfig {
    /// Create a restrictive config for untrusted code (default for A0)
    pub fn untrusted() -> Self {
        Self::default()
    }

    /// Create a permissive config for ZP-internal operations
    pub fn internal() -> Self {
        Self {
            timeout_ms: 120_000,
            memory_limit_bytes: 1024 * 1024 * 1024, // 1 GB
            max_output_bytes: 10 * 1024 * 1024,     // 10 MB
            use_os_isolation: false,
            // Trusted ZP-internal work runs unisolated by design, so it
            // cannot also demand OS enforcement of its grants.
            require_os_egress_enforcement: false,
            ..Self::default()
        }
    }

    /// Whether any `NetConnect` grant is present — i.e. whether this
    /// execution gets an egress proxy at all.
    pub fn has_net_grants(&self) -> bool {
        self.capabilities
            .iter()
            .any(|c| matches!(c, SandboxCapability::NetConnect(_)))
    }

    /// Check if a capability is granted
    pub fn has_capability(&self, cap: &SandboxCapability) -> bool {
        self.capabilities.contains(cap)
    }

    /// Grant a capability
    pub fn grant(&mut self, cap: SandboxCapability) -> &mut Self {
        self.capabilities.insert(cap);
        self
    }

    /// Deny a capability
    pub fn deny(&mut self, cap: &SandboxCapability) -> &mut Self {
        self.capabilities.remove(cap);
        self
    }
}

/// Build the OS-level sandbox command wrapper.
///
/// On Linux: uses `unshare` for namespace isolation + `timeout` for limits.
/// On macOS: uses `sandbox-exec` with a restrictive profile.
/// Fallback: just uses `timeout` (basic, no namespace isolation).
///
/// `egress_port`: when the execution has an egress proxy, the loopback port
/// it listens on. The macOS profile then allows outbound TCP to that port and
/// nothing else. On Linux the `--net` namespace has no route to the host's
/// loopback, so the port is unused until the Phase 2b bridge lands.
pub fn build_sandbox_wrapper(
    config: &SandboxConfig,
    _sandbox_dir: &std::path::Path,
    egress_port: Option<u16>,
) -> Vec<String> {
    let timeout_secs = config.timeout_ms / 1000;
    #[cfg(not(target_os = "macos"))]
    let _ = egress_port;

    if !config.use_os_isolation {
        // No OS isolation — just timeout
        #[cfg(target_os = "macos")]
        return vec![
            "perl".to_string(),
            "-e".to_string(),
            format!("alarm {}; exec @ARGV or die \"exec: $!\"", timeout_secs),
            "--".to_string(),
        ];

        #[cfg(not(target_os = "macos"))]
        return vec![
            "timeout".to_string(),
            "--signal=KILL".to_string(),
            format!("{}s", timeout_secs),
        ];
    }

    #[cfg(target_os = "linux")]
    {
        // Linux: unshare for namespace isolation
        // --net: new network namespace (no network by default)
        // --mount: new mount namespace (isolated filesystem view)
        // --pid --fork: new PID namespace
        // `--mount` was described in the comment above from the beginning and
        // was never in the emitted argv (found 2026-08-14). The child
        // therefore ran with a full view of the host filesystem at the
        // invoking user's permissions, while `src/lib.rs` advertised
        // "Filesystem: tmpdir only, no host access". Adding it makes the
        // child's mount namespace its own, so later `readonly_mounts` work
        // has a namespace to act on rather than needing one created first.
        //
        // Note what this does and does not buy. A private mount namespace
        // means the child's mount *changes* do not propagate to the host —
        // it does not by itself restrict what the child can read. Actual
        // confinement needs a bind-mount set built inside the namespace, which
        // is `readonly_mounts` and is still "Planned" in the table above. This
        // is the prerequisite, not the feature.
        let mut wrapper = vec![
            "unshare".to_string(),
            "--net".to_string(),   // No network
            "--mount".to_string(), // Private mount namespace (see above)
            "--pid".to_string(),
            "--fork".to_string(),
        ];

        // Add timeout inside the namespace
        wrapper.extend([
            "timeout".to_string(),
            "--signal=KILL".to_string(),
            format!("{}s", timeout_secs),
        ]);

        // TODO: Add seccomp filter for syscall restriction
        // TODO: Add cgroup limits for memory

        wrapper
    }

    #[cfg(target_os = "macos")]
    {
        // macOS: sandbox-exec (seatbelt).
        //
        // Shape: `(allow default)` + explicit denies, NOT `(deny default)` +
        // explicit allows. The deny-default profile this replaced (2026-11-15)
        // never ran on current macOS: dyld could not come up under it and the
        // child died with SIGABRT before `sh` started — which is also why
        // `use_os_isolation` defaulted to false here and the wrapper was
        // "unreliable". Verified by hand on macOS 26 / Apple Silicon:
        //
        //   (allow default)(deny network*)                  → sh runs; curl → 7
        //   + (allow network-outbound (remote tcp "localhost:P")) → curl P → 200,
        //                                                     curl elsewhere → 7
        //   via `perl -e 'alarm..; exec @ARGV'`              → runs
        //
        // What this profile guarantees, and what it does not:
        //   * Network: denied in every direction. If an egress proxy exists,
        //     exactly one outbound TCP door to its loopback port is opened.
        //     No DNS, no inbound, no other hosts. This is the property the
        //     egress work needs (EGRESS-GOVERNANCE-2026-11 §5).
        //   * Writes: denied except the sandbox dir, /tmp, /dev and the
        //     per-user temp root (/private/var/folders) where the sandbox dir
        //     normally lives.
        //   * Reads: NOT restricted. `(allow default)` lets the child read
        //     the host filesystem at the invoking user's permissions. The
        //     previous profile claimed otherwise and did not run at all; the
        //     honesty table above marks `readonly_mounts` as Planned, and
        //     that is still true. Read confinement on macOS needs a profile
        //     built from Apple's own `system.sb` imports, which is its own
        //     piece of work.
        //
        // GNU `timeout` is not available on macOS by default, so perl's
        // `alarm` enforces the wall clock.
        let network_rule = match egress_port {
            Some(port) => format!("(allow network-outbound (remote tcp \"localhost:{port}\"))\n"),
            None => String::new(),
        };
        let profile = format!(
            r#"(version 1)
(allow default)
(deny network*)
{}(deny file-write*)
(allow file-write* (subpath "{}"))
(allow file-write* (subpath "/private/tmp") (subpath "/tmp") (subpath "/dev") (subpath "/private/var/folders"))
"#,
            network_rule,
            _sandbox_dir.display()
        );

        vec![
            "sandbox-exec".to_string(),
            "-p".to_string(),
            profile,
            "perl".to_string(),
            "-e".to_string(),
            format!("alarm {}; exec @ARGV or die \"exec: $!\"", timeout_secs),
            "--".to_string(),
        ]
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        // Fallback: timeout only
        vec![
            "timeout".to_string(),
            "--signal=KILL".to_string(),
            format!("{}s", timeout_secs),
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_config() {
        let config = SandboxConfig::default();
        assert_eq!(config.timeout_ms, 30_000);
        assert!(config.has_capability(&SandboxCapability::ReadSandbox));
        assert!(config.has_capability(&SandboxCapability::WriteSandbox));
        assert!(config.has_capability(&SandboxCapability::Stdout));
        assert!(!config.has_capability(&SandboxCapability::NetConnect("any".to_string())));
    }

    #[test]
    fn isolation_and_enforcement_are_on_by_default() {
        let config = SandboxConfig::default();
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        assert!(config.use_os_isolation, "OS isolation must default on");
        assert!(config.require_os_egress_enforcement);
        // A serialized config written before the field existed still gets
        // the enforcing value, not `false`.
        let mut v = serde_json::to_value(&config).unwrap();
        v.as_object_mut()
            .unwrap()
            .remove("require_os_egress_enforcement");
        let back: SandboxConfig = serde_json::from_value(v).unwrap();
        assert!(back.require_os_egress_enforcement);
        // `internal()` is the one deliberate exception.
        assert!(!SandboxConfig::internal().use_os_isolation);
    }

    #[test]
    fn test_has_net_grants() {
        let mut config = SandboxConfig::default();
        assert!(!config.has_net_grants());
        config.grant(SandboxCapability::NetConnect("api.github.com".into()));
        assert!(config.has_net_grants());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_profile_opens_only_the_proxy_port() {
        let config = SandboxConfig {
            use_os_isolation: true,
            ..Default::default()
        };
        let dir = std::path::Path::new("/tmp/zp-sbx");
        let none = build_sandbox_wrapper(&config, dir, None).join("\n");
        assert!(!none.contains("network-outbound"));
        let some = build_sandbox_wrapper(&config, dir, Some(43121)).join("\n");
        assert!(some.contains("(allow network-outbound (remote tcp \"localhost:43121\"))"));
        assert!(some.contains("(deny network*)"));
        assert!(some.contains("(deny file-write*)"));
        // The network deny must precede the port allow: seatbelt is
        // last-match-wins for overlapping rules.
        let deny_at = some.find("(deny network*)").unwrap();
        let allow_at = some.find("(allow network-outbound").unwrap();
        assert!(deny_at < allow_at);
    }

    #[test]
    fn test_grant_deny() {
        let mut config = SandboxConfig::default();
        config.grant(SandboxCapability::ReadEnv);
        assert!(config.has_capability(&SandboxCapability::ReadEnv));
        config.deny(&SandboxCapability::ReadEnv);
        assert!(!config.has_capability(&SandboxCapability::ReadEnv));
    }
}
