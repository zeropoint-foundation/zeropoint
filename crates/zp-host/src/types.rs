//! Request/result types for host-function calls.
//!
//! These are intentionally minimal — they carry only what the host boundary
//! needs to enforce policy and emit receipts.  Caller-level context (WebSocket
//! sinks, streaming adapters) stays in the surface layer (exec_ws.rs, etc.).

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::child::HostChild;
/// One definition of stdin wiring, shared with the wire crate.
pub use zp_host_proto::StdinMode;

/// A request to spawn a process through the governed host boundary.
///
/// Callers are responsible for input validation (allowlist checking, metachar
/// rejection, path canonicalization) BEFORE constructing a `SpawnRequest`.
/// The host boundary enforces policy (gate evaluation + receipt); it does not
/// re-validate the command string.
///
/// Use `SpawnRequest::from_validated` (or construct directly) once you hold a
/// `ValidatedCommand`-equivalent (program + args already checked).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpawnRequest {
    /// The program to execute (must be an absolute path or a name on PATH).
    /// No shell interpretation — passed directly as argv[0].
    pub program: String,

    /// Arguments to the program (argv[1..]).
    pub args: Vec<String>,

    /// Working directory for the spawned process.  Must be canonicalized and
    /// within the substrate's home directory before construction.
    pub cwd: String,

    /// Human-readable actor label (e.g. "exec_ws", "agent:example-tool").
    /// Used as the `ActorId` in gate evaluation and in audit receipts.
    pub actor_label: String,

    /// Tool name reported to the gate context (`tool_names` field).
    /// Convention: `"exec/<program_name>"`.
    pub tool_name: String,

    /// Environment variables for the spawned process.
    ///
    /// - `None` (default): inherit the current process environment.
    /// - `Some(vars)`: clear the environment completely, then set only these
    ///   variables.  Used by execution-engine to enforce sandbox isolation
    ///   (`env_clear()` + minimal PATH/HOME/TMPDIR/LANG).
    pub env_vars: Option<Vec<(String, String)>>,

    /// How the child's stdin is wired.
    ///
    /// - `Null` (default): stdin closed — today's behaviour.
    /// - `Piped`: the caller writes to the child via `HostChild::stdin`. Needed
    ///   by the browser-harness path in `zp-server/src/regent.rs`, which feeds
    ///   the child a script.
    #[serde(default)]
    pub stdin: StdinMode,
}

impl SpawnRequest {
    /// Convenience constructor for exec_ws-style callers that already have a
    /// parsed, validated program + args.  Environment is inherited (None).
    pub fn new(
        program: impl Into<String>,
        args: Vec<String>,
        cwd: impl Into<String>,
        actor_label: impl Into<String>,
        tool_name: impl Into<String>,
    ) -> Self {
        Self {
            program: program.into(),
            args,
            cwd: cwd.into(),
            actor_label: actor_label.into(),
            tool_name: tool_name.into(),
            env_vars: None,
            stdin: StdinMode::Null,
        }
    }

    /// Pipe the child's stdin so the caller can write to it via
    /// `HostChild::stdin`.
    pub fn with_stdin_piped(mut self) -> Self {
        self.stdin = StdinMode::Piped;
        self
    }

    /// Set an explicit, isolated environment (env_clear + these vars only).
    /// Used by execution-engine to enforce sandbox isolation.
    pub fn with_env_vars(mut self, vars: Vec<(String, String)>) -> Self {
        self.env_vars = Some(vars);
        self
    }
}

/// The result of a successful `HostContext::spawn_process` call.
///
/// The gate has already been consulted and its decision recorded on-chain.
/// The child process has been spawned with stdout/stderr piped.
pub struct SpawnResult {
    /// The spawned child, wherever it lives — in this process (`SystemHostContext`)
    /// or in the broker (`BrokerClient`). Stdout and stderr are piped; stdin is
    /// closed unless the request asked for `StdinMode::Piped`. The caller is
    /// responsible for consuming output and calling `child.wait()` to reap it.
    pub child: HostChild,

    /// The audit chain entry_hash of the gate decision receipt.
    ///
    /// `None` only if the audit store couldn't be locked (transient mutex
    /// failure) — the gate still allowed the spawn, but the receipt didn't
    /// land.  Callers should log a warning in this case.
    pub gate_receipt_hash: Option<String>,
}

// ── File write types ──────────────────────────────────────────────────────────

/// Whether to truncate-and-create or append to an existing file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum WriteMode {
    /// Create the file (or truncate if it exists) and write content.
    Create,
    /// Create the file if it doesn't exist; append content if it does.
    Append,
}

/// A request to write or append to a file through the governed host boundary.
///
/// The caller is responsible for path canonicalization before construction.
/// The host boundary enforces policy (gate evaluation + receipt) but does not
/// re-validate the path.
#[derive(Debug, Clone)]
pub struct WriteRequest {
    /// Destination path.  Must be canonicalized and within the substrate's
    /// home directory before construction.
    pub path: PathBuf,

    /// Content to write (Create) or append (Append).
    pub content: Vec<u8>,

    /// Write mode — create/truncate or append.
    pub mode: WriteMode,

    /// Human-readable actor label (e.g. "write_env_zp", "agent:example-tool").
    /// Used as the `ActorId` in gate evaluation and in audit receipts.
    pub actor_label: String,

    /// Short human-readable description for the audit receipt
    /// (e.g. "tool env config", "session token").
    pub description: String,
}

impl WriteRequest {
    pub fn new(
        path: impl Into<PathBuf>,
        content: impl Into<Vec<u8>>,
        mode: WriteMode,
        actor_label: impl Into<String>,
        description: impl Into<String>,
    ) -> Self {
        Self {
            path: path.into(),
            content: content.into(),
            mode,
            actor_label: actor_label.into(),
            description: description.into(),
        }
    }
}

/// Result of a successful `HostContext::write_file` call.
#[derive(Debug)]
pub struct WriteResult {
    /// Audit chain entry_hash of the gate decision receipt.  `None` if the
    /// audit store was unreachable (transient mutex failure).
    pub gate_receipt_hash: Option<String>,
    /// Number of bytes written.
    pub bytes_written: usize,
}

// ── HTTP request types ────────────────────────────────────────────────────────

/// HTTP method for an outbound request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum HttpMethod {
    Get,
    Post,
    Put,
    Delete,
    Patch,
    Head,
    Options,
}

impl std::fmt::Display for HttpMethod {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            HttpMethod::Get => "GET",
            HttpMethod::Post => "POST",
            HttpMethod::Put => "PUT",
            HttpMethod::Delete => "DELETE",
            HttpMethod::Patch => "PATCH",
            HttpMethod::Head => "HEAD",
            HttpMethod::Options => "OPTIONS",
        };
        write!(f, "{}", s)
    }
}

/// A request to make an outbound HTTP call through the governed host boundary.
///
/// Use `HttpRequest::new` for standard (buffered) calls or
/// `HttpRequest::for_streaming` for SSE / long-lived connections.
#[derive(Debug, Clone)]
pub struct HttpRequest {
    /// Full target URL (scheme + host + path + query).
    pub url: String,

    /// HTTP method.
    pub method: HttpMethod,

    /// Request headers as (name, value) pairs.
    pub headers: Vec<(String, String)>,

    /// Request body (may be empty).
    pub body: Vec<u8>,

    /// Human-readable actor label used in gate evaluation and audit receipts.
    pub actor_label: String,

    /// Short description for audit receipts (e.g. "anthropic/messages proxy").
    pub description: String,

    /// Request timeout in milliseconds.
    /// - `Some(ms)`: applies a timeout to the outbound request.
    /// - `None`: no timeout (use for SSE / streaming responses).
    pub timeout_ms: Option<u64>,

    /// When true, disables system proxy settings.
    /// Use for requests to loopback / LAN tool processes.
    pub no_proxy: bool,

    /// Model on whose behalf this request is made, when it originated from a
    /// model's tool call. Carried into `PolicyContext::origin_model` so the
    /// egress policy can tighten by model (EGRESS-GOVERNANCE-2026-11 §6).
    pub origin_model: Option<String>,
}

impl HttpRequest {
    /// Standard buffered request — 30 s timeout, system proxy enabled.
    pub fn new(
        url: impl Into<String>,
        method: HttpMethod,
        headers: Vec<(String, String)>,
        body: impl Into<Vec<u8>>,
        actor_label: impl Into<String>,
        description: impl Into<String>,
    ) -> Self {
        Self {
            url: url.into(),
            method,
            headers,
            body: body.into(),
            actor_label: actor_label.into(),
            description: description.into(),
            timeout_ms: Some(30_000),
            no_proxy: false,
            origin_model: None,
        }
    }

    /// Override the ceiling on an already-built request.
    ///
    /// `new()`'s 30s is right for a buffered API call and wrong for an LLM
    /// completion: on 2026-09-09 a 26B model was taking up to 17.7s for a
    /// *single* token under load, so every real completion the proxy forwarded
    /// died at 30s and was logged as "error sending request" — the same
    /// string a dead backend produces. `for_streaming()` is the wrong tool
    /// for that case (it also disables the system proxy). This lets a caller
    /// keep the buffered semantics and say how long it is prepared to wait.
    pub fn with_timeout(mut self, timeout_ms: Option<u64>) -> Self {
        self.timeout_ms = timeout_ms;
        self
    }

    /// Attribute the request to the model whose tool call produced it.
    pub fn with_origin_model(mut self, model: Option<String>) -> Self {
        self.origin_model = model;
        self
    }

    /// Streaming request — no timeout, proxy disabled.
    /// Use for SSE and long-lived connections to local tool processes.
    pub fn for_streaming(
        url: impl Into<String>,
        method: HttpMethod,
        headers: Vec<(String, String)>,
        body: impl Into<Vec<u8>>,
        actor_label: impl Into<String>,
        description: impl Into<String>,
    ) -> Self {
        Self {
            url: url.into(),
            method,
            headers,
            body: body.into(),
            actor_label: actor_label.into(),
            description: description.into(),
            timeout_ms: None,
            no_proxy: true,
            origin_model: None,
        }
    }
}

/// Result of a successful `HostContext::http_request` call.
#[derive(Debug)]
pub struct HttpResult {
    /// HTTP status code.
    pub status: u16,

    /// Response body (fully buffered).
    pub body: Vec<u8>,

    /// Audit chain entry_hash of the gate decision receipt.
    pub gate_receipt_hash: Option<String>,
}

/// Request to open a governed TCP tunnel to `host:port`.
///
/// This is the host verb behind `CONNECT` in the execution engine's egress
/// proxy (EGRESS-GOVERNANCE-2026-11 §5). The *host* resolves the name and
/// makes the connection; the sandboxed child only ever talks to the proxy.
/// The gate evaluates `ActionType::ApiCall { endpoint: "host:port" }` — a
/// bare destination, so `EgressPolicy`'s scheme check does not apply and the
/// host/port rules do — and the decision is sealed before any connect.
#[derive(Debug, Clone)]
pub struct TunnelRequest {
    /// Destination host (DNS name or IP literal, no brackets).
    pub host: String,
    /// Destination port.
    pub port: u16,
    /// Actor label for the gate and the receipt.
    pub actor_label: String,
    /// Short description for the receipt (e.g. `egress-proxy/python`).
    pub description: String,
    /// Connect timeout. `None` = 10 s.
    pub connect_timeout_ms: Option<u64>,
    /// Model on whose behalf the tunnel is opened, if any.
    pub origin_model: Option<String>,
}

impl TunnelRequest {
    pub fn new(
        host: impl Into<String>,
        port: u16,
        actor_label: impl Into<String>,
        description: impl Into<String>,
    ) -> Self {
        Self {
            host: host.into(),
            port,
            actor_label: actor_label.into(),
            description: description.into(),
            connect_timeout_ms: None,
            origin_model: None,
        }
    }

    pub fn with_origin_model(mut self, model: Option<String>) -> Self {
        self.origin_model = model;
        self
    }

    /// The destination as the gate sees it.
    pub fn endpoint(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

/// Result of a successful `HostContext::open_tunnel` call.
#[derive(Debug)]
pub struct TunnelResult {
    /// The connected socket. The caller owns it.
    pub stream: tokio::net::TcpStream,
    /// Audit chain entry_hash of the gate decision receipt.
    pub gate_receipt_hash: String,
}

// ── Wire conversions (zp-host-proto) ─────────────────────────────────────────
//
// The local types stay the public API; the wire types are what crosses the
// socket. Conversions are total in both directions so `BrokerClient` and
// `zp-hostd` never hand-assemble a struct.

impl From<WriteMode> for zp_host_proto::WriteMode {
    fn from(m: WriteMode) -> Self {
        match m {
            WriteMode::Create => Self::Create,
            WriteMode::Append => Self::Append,
        }
    }
}
impl From<zp_host_proto::WriteMode> for WriteMode {
    fn from(m: zp_host_proto::WriteMode) -> Self {
        match m {
            zp_host_proto::WriteMode::Create => Self::Create,
            zp_host_proto::WriteMode::Append => Self::Append,
        }
    }
}
impl From<HttpMethod> for zp_host_proto::HttpMethod {
    fn from(m: HttpMethod) -> Self {
        use zp_host_proto::HttpMethod as W;
        match m {
            HttpMethod::Get => W::Get,
            HttpMethod::Post => W::Post,
            HttpMethod::Put => W::Put,
            HttpMethod::Delete => W::Delete,
            HttpMethod::Patch => W::Patch,
            HttpMethod::Head => W::Head,
            HttpMethod::Options => W::Options,
        }
    }
}
impl From<zp_host_proto::HttpMethod> for HttpMethod {
    fn from(m: zp_host_proto::HttpMethod) -> Self {
        use zp_host_proto::HttpMethod as W;
        match m {
            W::Get => HttpMethod::Get,
            W::Post => HttpMethod::Post,
            W::Put => HttpMethod::Put,
            W::Delete => HttpMethod::Delete,
            W::Patch => HttpMethod::Patch,
            W::Head => HttpMethod::Head,
            W::Options => HttpMethod::Options,
        }
    }
}
impl From<SpawnRequest> for zp_host_proto::SpawnReq {
    fn from(r: SpawnRequest) -> Self {
        Self {
            program: r.program,
            args: r.args,
            cwd: r.cwd,
            actor_label: r.actor_label,
            tool_name: r.tool_name,
            env_vars: r.env_vars,
            stdin: r.stdin,
        }
    }
}
impl From<zp_host_proto::SpawnReq> for SpawnRequest {
    fn from(r: zp_host_proto::SpawnReq) -> Self {
        Self {
            program: r.program,
            args: r.args,
            cwd: r.cwd,
            actor_label: r.actor_label,
            tool_name: r.tool_name,
            env_vars: r.env_vars,
            stdin: r.stdin,
        }
    }
}
impl From<WriteRequest> for zp_host_proto::WriteReq {
    fn from(r: WriteRequest) -> Self {
        Self {
            path: r.path,
            content: r.content,
            mode: r.mode.into(),
            actor_label: r.actor_label,
            description: r.description,
        }
    }
}
impl From<zp_host_proto::WriteReq> for WriteRequest {
    fn from(r: zp_host_proto::WriteReq) -> Self {
        Self {
            path: r.path,
            content: r.content,
            mode: r.mode.into(),
            actor_label: r.actor_label,
            description: r.description,
        }
    }
}
impl From<HttpRequest> for zp_host_proto::HttpReq {
    fn from(r: HttpRequest) -> Self {
        Self {
            url: r.url,
            method: r.method.into(),
            headers: r.headers,
            body: r.body,
            actor_label: r.actor_label,
            description: r.description,
            timeout_ms: r.timeout_ms,
            no_proxy: r.no_proxy,
            origin_model: r.origin_model,
        }
    }
}
impl From<zp_host_proto::HttpReq> for HttpRequest {
    fn from(r: zp_host_proto::HttpReq) -> Self {
        Self {
            url: r.url,
            method: r.method.into(),
            headers: r.headers,
            body: r.body,
            actor_label: r.actor_label,
            description: r.description,
            timeout_ms: r.timeout_ms,
            no_proxy: r.no_proxy,
            origin_model: r.origin_model,
        }
    }
}
