//! Capability-based resolution engine — the heart of MVC (Minimum Viable Credentials).
//!
//! Instead of matching raw env var names, this module thinks in abstract **capabilities**
//! that providers satisfy. A tool declares what capabilities it needs (via `.zp-configure.toml`),
//! and the engine resolves each one to whichever provider the user actually has keys for.
//!
//! ## Architecture
//!
//! ```text
//! .zp-configure.toml   →  ToolManifest (parsed)
//!                              ↓
//! CredentialVault       →  resolve_tool() → ResolvedTool
//! providers-default.toml       ↑               ↓
//!                        ProviderProfile    .env file
//! ```
//!
//! ## Confidence tiers
//!
//! - **High**: Manifest-declared capability, resolved to a provider with vault key
//! - **Medium**: Inferred capability or ambiguous provider selection
//! - **Low / NeedsAttention**: Engine hit its knowledge boundary — honest punt

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fmt;
use std::path::Path;
use std::str::FromStr;

// ============================================================================
// Capability enum
// ============================================================================

/// Abstract capability that a provider can satisfy.
///
/// The engine resolves tool requirements to providers by matching capabilities,
/// not env var names. This decouples "what does the tool need" from "how does
/// provider X expose its API key."
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Capability {
    // ── Language & Reasoning ─────────────────────────────────
    /// Frontier-class model for complex tasks
    ReasoningLlm,
    /// Lightweight model for high-volume, low-latency tasks
    FastLlm,
    /// Code-specialized model
    CodeLlm,
    /// 100K+ token context window
    LongContextLlm,

    // ── Vision & Image ───────────────────────────────────────
    /// Image understanding — OCR, scene description, visual Q&A
    Vision,
    /// Image creation from text prompts
    ImageGen,
    /// Inpainting, outpainting, style transfer on existing images
    ImageEdit,

    // ── Audio ────────────────────────────────────────────────
    /// Text-to-speech
    Tts,
    /// Automatic speech recognition / transcription
    Asr,
    /// Music and sound effect generation
    AudioGen,
    /// Voice cloning and custom voice synthesis
    VoiceClone,

    // ── Video & 3D ───────────────────────────────────────────
    /// Video generation from text or image prompts
    VideoGen,
    /// Video manipulation — trimming, compositing, style transfer
    VideoEdit,
    /// Video analysis — scene detection, temporal Q&A
    VideoUnderstanding,
    /// 3D model and scene generation
    #[serde(rename = "3d_gen")]
    ThreeDGen,

    // ── Retrieval & Search ───────────────────────────────────
    /// Vector embeddings for semantic search, RAG, clustering
    Embedding,
    /// Real-time web search
    WebSearch,
    /// Result reranking for improved retrieval precision
    Reranking,

    // ── Infrastructure ───────────────────────────────────────
    /// Relational database (PostgreSQL, MySQL, SQLite)
    Database,
    /// Vector database for embedding storage and ANN search
    VectorDb,
    /// Graph database for knowledge graphs and traversals
    GraphDb,
    /// In-memory cache (Redis, Valkey)
    Cache,
    /// Binary/file storage (S3, R2, GCS)
    ObjectStorage,
    /// Async message passing (RabbitMQ, Kafka, NATS)
    MessageQueue,

    // ── Observability & Auth ─────────────────────────────────
    /// LLM call tracing, cost tracking, prompt versioning
    Observability,
    /// OAuth2 social login
    AuthOauth,
    /// API authentication and key management
    AuthApi,

    // ── Specialized Agent Capabilities ───────────────────────
    /// Headless browser automation
    Browser,
    /// Sandboxed code execution
    CodeExecution,
    /// Document format conversion
    FileConversion,
    /// Email sending and receiving
    Email,
    /// Distributed ledger for receipts and attestation
    Ledger,

    // ── Messaging Channels ───────────────────────────────────
    /// Slack bot integration
    MessagingSlack,
    /// Telegram bot integration
    MessagingTelegram,
    /// Signal bot integration
    MessagingSignal,

    // ── Document Processing ──────────────────────────────────
    /// AI-powered PDF/document parsing and extraction
    PdfProcessing,
}

impl Capability {
    /// All known capabilities, for iteration.
    pub const ALL: &'static [Capability] = &[
        Self::ReasoningLlm,
        Self::FastLlm,
        Self::CodeLlm,
        Self::LongContextLlm,
        Self::Vision,
        Self::ImageGen,
        Self::ImageEdit,
        Self::Tts,
        Self::Asr,
        Self::AudioGen,
        Self::VoiceClone,
        Self::VideoGen,
        Self::VideoEdit,
        Self::VideoUnderstanding,
        Self::ThreeDGen,
        Self::Embedding,
        Self::WebSearch,
        Self::Reranking,
        Self::Database,
        Self::VectorDb,
        Self::GraphDb,
        Self::Cache,
        Self::ObjectStorage,
        Self::MessageQueue,
        Self::Observability,
        Self::AuthOauth,
        Self::AuthApi,
        Self::Browser,
        Self::CodeExecution,
        Self::FileConversion,
        Self::Email,
        Self::Ledger,
        Self::MessagingSlack,
        Self::MessagingTelegram,
        Self::MessagingSignal,
        Self::PdfProcessing,
    ];

    /// Returns the string slug as used in TOML files and manifests.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::ReasoningLlm => "reasoning_llm",
            Self::FastLlm => "fast_llm",
            Self::CodeLlm => "code_llm",
            Self::LongContextLlm => "long_context_llm",
            Self::Vision => "vision",
            Self::ImageGen => "image_gen",
            Self::ImageEdit => "image_edit",
            Self::Tts => "tts",
            Self::Asr => "asr",
            Self::AudioGen => "audio_gen",
            Self::VoiceClone => "voice_clone",
            Self::VideoGen => "video_gen",
            Self::VideoEdit => "video_edit",
            Self::VideoUnderstanding => "video_understanding",
            Self::ThreeDGen => "3d_gen",
            Self::Embedding => "embedding",
            Self::WebSearch => "web_search",
            Self::Reranking => "reranking",
            Self::Database => "database",
            Self::VectorDb => "vector_db",
            Self::GraphDb => "graph_db",
            Self::Cache => "cache",
            Self::ObjectStorage => "object_storage",
            Self::MessageQueue => "message_queue",
            Self::Observability => "observability",
            Self::AuthOauth => "auth_oauth",
            Self::AuthApi => "auth_api",
            Self::Browser => "browser",
            Self::CodeExecution => "code_execution",
            Self::FileConversion => "file_conversion",
            Self::Email => "email",
            Self::Ledger => "ledger",
            Self::MessagingSlack => "messaging_slack",
            Self::MessagingTelegram => "messaging_telegram",
            Self::MessagingSignal => "messaging_signal",
            Self::PdfProcessing => "pdf_processing",
        }
    }

    /// Whether this is an LLM-class capability (may share providers).
    pub fn is_llm(&self) -> bool {
        matches!(
            self,
            Self::ReasoningLlm
                | Self::FastLlm
                | Self::CodeLlm
                | Self::LongContextLlm
                | Self::Vision
        )
    }

    /// Whether this capability typically requires external credentials.
    /// Local-only capabilities (database, code_execution) often don't.
    pub fn typically_needs_credentials(&self) -> bool {
        !matches!(
            self,
            Self::Database
                | Self::CodeExecution
                | Self::FileConversion
                | Self::Cache
                | Self::Browser
        )
    }
}

impl fmt::Display for Capability {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.as_str())
    }
}

impl FromStr for Capability {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "reasoning_llm" => Ok(Self::ReasoningLlm),
            "fast_llm" => Ok(Self::FastLlm),
            "code_llm" => Ok(Self::CodeLlm),
            "long_context_llm" => Ok(Self::LongContextLlm),
            "vision" => Ok(Self::Vision),
            "image_gen" => Ok(Self::ImageGen),
            "image_edit" => Ok(Self::ImageEdit),
            "tts" => Ok(Self::Tts),
            "asr" => Ok(Self::Asr),
            "audio_gen" => Ok(Self::AudioGen),
            "voice_clone" => Ok(Self::VoiceClone),
            "video_gen" => Ok(Self::VideoGen),
            "video_edit" => Ok(Self::VideoEdit),
            "video_understanding" => Ok(Self::VideoUnderstanding),
            "3d_gen" => Ok(Self::ThreeDGen),
            "embedding" => Ok(Self::Embedding),
            "web_search" => Ok(Self::WebSearch),
            "reranking" => Ok(Self::Reranking),
            "database" => Ok(Self::Database),
            "vector_db" => Ok(Self::VectorDb),
            "graph_db" => Ok(Self::GraphDb),
            "cache" => Ok(Self::Cache),
            "object_storage" => Ok(Self::ObjectStorage),
            "message_queue" => Ok(Self::MessageQueue),
            "observability" => Ok(Self::Observability),
            "auth_oauth" => Ok(Self::AuthOauth),
            "auth_api" => Ok(Self::AuthApi),
            "browser" => Ok(Self::Browser),
            "code_execution" => Ok(Self::CodeExecution),
            "file_conversion" => Ok(Self::FileConversion),
            "email" => Ok(Self::Email),
            "ledger" => Ok(Self::Ledger),
            "messaging_slack" => Ok(Self::MessagingSlack),
            "messaging_telegram" => Ok(Self::MessagingTelegram),
            "messaging_signal" => Ok(Self::MessagingSignal),
            "pdf_processing" => Ok(Self::PdfProcessing),
            other => Err(format!("unknown capability: {other}")),
        }
    }
}

// ============================================================================
// Confidence
// ============================================================================

/// Resolution confidence tier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    /// Engine hit its knowledge boundary — needs human review
    Low,
    /// Inferred or partially ambiguous resolution
    Medium,
    /// Manifest-declared, resolved with vault key
    High,
}

impl fmt::Display for Confidence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::High => write!(f, "high"),
            Self::Medium => write!(f, "medium"),
            Self::Low => write!(f, "low"),
        }
    }
}

// ============================================================================
// Tool Manifest (.zp-configure.toml)
// ============================================================================

/// Top-level `.zp-configure.toml` manifest.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolManifest {
    /// Tool metadata
    pub tool: ToolMeta,

    /// Required capabilities — tool won't function without these
    #[serde(default)]
    pub required: Vec<CapabilityRequirement>,

    /// Optional capabilities — enhance the tool but aren't essential
    #[serde(default)]
    pub optional: Vec<CapabilityRequirement>,

    /// Secrets the engine should auto-generate (random passwords, salts)
    #[serde(default)]
    pub auto_generate: Option<AutoGenerate>,

    /// Aggregator deluxe mode preferences
    #[serde(default)]
    pub deluxe: Option<DeluxeConfig>,

    /// Provider-specific env var mappings
    #[serde(default)]
    pub provider_overrides: Vec<ProviderOverride>,

    /// Runtime capability verification — endpoints ZP probes after launch
    /// to confirm credentials are not just delivered but actually working.
    #[serde(default)]
    pub verification: Option<VerificationConfig>,

    /// Vault schema — per-var format constraints for launch-time validation.
    /// Validation runs automatically on every vault-set-tool-env AND every
    /// tool launch. Violations are loud: error! log + preflight:failed receipt.
    #[serde(default)]
    pub vault_schema: Vec<VaultVarSchema>,

    /// Configurable parameters with defaults (P6-1: capability-configured receipts).
    /// When present, the configure path emits a ConfigurationClaim receipt for each
    /// parameter, recording the value applied (default or override).
    #[serde(default)]
    pub configurable: Vec<ConfigurableParam>,

    /// F5: capability envelope — declarations the gate consults during evaluation.
    /// Missing section parses as `CapabilityEnvelope::default()` (all `Unknown`),
    /// which the gate treats conservatively (same as `Irreversible`).
    #[serde(default)]
    pub capabilities: CapabilityEnvelope,

    /// Universal launch spec — `zp run <name>` uses this to exec the tool.
    /// Optional: tools without a `[launch]` section can still be exec'd via
    /// `zp configure exec --name <name> -- <cmd>`.
    #[serde(default)]
    pub launch: Option<LaunchSpec>,
}

// ============================================================================
// LaunchSpec — [launch] section
// ============================================================================

/// How to launch this tool via `zp run <name>`.
///
/// Security constraint: vault references (`${vault:...}`) are FORBIDDEN in
/// all launch fields. They are only permitted in `[[provider_overrides]] env_map`.
/// The parser rejects any launch field containing a vault reference.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LaunchSpec {
    /// Executable to run (e.g., "cargo", "python3", "./run.sh").
    pub command: String,

    /// Arguments passed to the command.
    #[serde(default)]
    pub args: Vec<String>,

    /// Working directory for the child process.
    /// Relative paths are resolved against the manifest's directory.
    /// Defaults to the manifest's directory when absent.
    #[serde(default)]
    pub working_dir: Option<String>,

    /// Readiness: HTTP path the tool answers 2xx on once it is up, probed on
    /// the port ZP allocated (e.g. "/health", "/api/health"). Required for
    /// `zp tool verify` to pass; a tool with no health path cannot be
    /// proven ready and is not offered as a service.
    #[serde(default)]
    pub health_path: Option<String>,

    /// Readiness: seconds to wait for `health_path` before declaring the
    /// dry start failed. Default 30.
    #[serde(default)]
    pub ready_timeout_secs: Option<u64>,

    /// Readiness: paths (relative to working_dir) that must exist before a
    /// start is attempted — a build artifact, typically. Ember's
    /// `.next/BUILD_ID` is the canonical case: without it `next start` exits
    /// in under a second and the cockpit reports a crash loop.
    #[serde(default)]
    pub requires_paths: Vec<String>,

    /// Parent env inheritance policy.
    #[serde(default)]
    pub inherit_env: Option<InheritEnv>,
}

/// Declares which additional env vars (beyond the default whitelist) the
/// child process should inherit from the parent shell.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct InheritEnv {
    /// Extra env var names to pass through from the parent environment.
    #[serde(default)]
    pub extra: Vec<String>,
}

/// Validate a `LaunchSpec` for forbidden vault references.
///
/// Returns `Err` with a location message if any vault ref is found in
/// `command`, `args`, or `working_dir`. The `env_map` in
/// `[[provider_overrides]]` is the only permitted location for vault refs.
pub fn validate_launch_spec_no_vault_refs(spec: &LaunchSpec) -> Result<(), String> {
    const SENTINEL: &str = "${vault:";

    if spec.command.contains(SENTINEL) {
        return Err(
            "vault references are only allowed in [[provider_overrides]] env_map; \
             found in [launch].command"
                .to_string(),
        );
    }

    for (i, arg) in spec.args.iter().enumerate() {
        if arg.contains(SENTINEL) {
            return Err(format!(
                "vault references are only allowed in [[provider_overrides]] env_map; \
                 found in [launch].args[{i}]"
            ));
        }
    }

    if let Some(wd) = &spec.working_dir {
        if wd.contains(SENTINEL) {
            return Err(
                "vault references are only allowed in [[provider_overrides]] env_map; \
                 found in [launch].working_dir"
                    .to_string(),
            );
        }
    }

    Ok(())
}

/// Load and parse a `.zp-configure.toml` manifest, rejecting vault refs in
/// the `[launch]` section.
///
/// This is the security-hardened entry point. All code that validates launch
/// manifests should call this instead of calling `load_manifest` directly.
pub fn load_manifest_validated(path: &Path) -> Result<ToolManifest, ManifestError> {
    let manifest = load_manifest(path)?;
    if let Some(ref launch) = manifest.launch {
        validate_launch_spec_no_vault_refs(launch)
            .map_err(|msg| ManifestError::VaultRefInLaunch(path.to_path_buf(), msg))?;
    }
    Ok(manifest)
}

/// Load and parse a `.zp-configure.toml` manifest from raw bytes, rejecting
/// vault refs in the `[launch]` section.
pub fn load_manifest_bytes_validated(bytes: &[u8]) -> Result<ToolManifest, String> {
    let content = std::str::from_utf8(bytes).map_err(|e| format!("invalid UTF-8: {e}"))?;
    let manifest: ToolManifest =
        toml::from_str(content).map_err(|e| format!("parse error: {e}"))?;
    if let Some(ref launch) = manifest.launch {
        validate_launch_spec_no_vault_refs(launch)?;
    }
    Ok(manifest)
}

/// F5 capability envelope — properties of a tool's actions that the
/// governance gate uses as additional inputs to its existing evaluation.
///
/// Currently carries only `reversibility`. Future envelope fields (data
/// egress, rate limits, side-effect domain) belong here.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CapabilityEnvelope {
    /// Whether the tool's actions can be undone after the fact.
    /// Treated conservatively when absent — see `Reversibility::Unknown`.
    #[serde(default)]
    pub reversibility: Reversibility,
}

/// F5 reversibility classification for a tool's actions.
///
/// The substrate uses this as an additional input to the existing trust-tier
/// gate, not as a new gate of its own. Irreversible actions require a higher
/// tier than reversible ones for the same operator to invoke them.
///
/// Vocabulary note: this describes a *property* of the action (whether it
/// can be undone), not a verdict on whether the action is well-formed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reversibility {
    /// Effects can be cleanly undone (e.g., a search, a read, an in-memory
    /// cache write). Allowed from any trust tier.
    Reversible,
    /// Some effects are reversible, some not. Treated as `Irreversible` by
    /// the gate — conservative is the only safe default for partial.
    Partial,
    /// Effects cannot be undone (e.g., sending a payment, deleting a row,
    /// publishing a message). Requires trust tier ≥ 1.
    Irreversible,
    /// The manifest didn't declare a value, or it predates F5. Treated as
    /// `Irreversible` — silence is conservative, not permissive.
    #[default]
    Unknown,
}

impl Reversibility {
    /// Effective classification used by the gate. `Partial` and `Unknown`
    /// both fold to `Irreversible` because that's the safe-by-default
    /// reading: only an explicit `Reversible` declaration unlocks the
    /// permissive path.
    pub fn effective(self) -> Reversibility {
        match self {
            Reversibility::Reversible => Reversibility::Reversible,
            _ => Reversibility::Irreversible,
        }
    }

    /// Stable string form used in receipt claims and CLI output.
    /// `Reversible` ↔ `"reversible"`, etc.
    pub fn as_str(self) -> &'static str {
        match self {
            Reversibility::Reversible => "reversible",
            Reversibility::Partial => "partial",
            Reversibility::Irreversible => "irreversible",
            Reversibility::Unknown => "unknown",
        }
    }

    /// Inverse of `as_str`. Unknown values (and any unrecognized string)
    /// return `Unknown` rather than erroring — chains older than F5 use it.
    #[allow(clippy::should_implement_trait)]
    pub fn from_str(s: &str) -> Reversibility {
        match s {
            "reversible" => Reversibility::Reversible,
            "partial" => Reversibility::Partial,
            "irreversible" => Reversibility::Irreversible,
            _ => Reversibility::Unknown,
        }
    }

    /// True iff the action requires the operator to be trust tier ≥ 1.
    /// Equivalent to `effective() != Reversible`.
    pub fn requires_elevated_tier(self) -> bool {
        !matches!(self.effective(), Reversibility::Reversible)
    }
}

/// A configurable parameter declared in the tool manifest.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfigurableParam {
    /// Parameter name (e.g., "max_tokens", "temperature", "model")
    pub name: String,
    /// Human-readable description
    #[serde(default)]
    pub description: String,
    /// Default value (applied if operator doesn't override)
    pub default: serde_json::Value,
    /// Allowed values (empty = any value)
    #[serde(default)]
    pub allowed_values: Vec<serde_json::Value>,
    /// The env var this maps to (e.g., "MAX_TOKENS")
    #[serde(default)]
    pub env_var: Option<String>,
}

// ── Vault Variable Schema ─────────────────────────────────────────────

/// Per-variable format constraint declared in the tool manifest.
///
/// Validation runs at two points:
///   1. `vault-set-tool-env` — post-write verification.
///   2. `tool_launch_handler` — pre-injection validation.
///
/// Violations at either point are loud: `error!` log, and at launch time,
/// a `tool:preflight:failed` receipt is emitted to the audit chain.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultVarSchema {
    /// Env var name (e.g., "ANTHROPIC_API_KEY")
    pub var: String,

    /// Semantic field type — determines default validation behavior.
    #[serde(default = "default_field_type")]
    pub field_type: VaultFieldType,

    /// Whether this var must be present and non-empty for the tool to function.
    #[serde(default)]
    pub required: bool,

    /// Minimum plaintext length (bytes). Violations are errors.
    #[serde(default)]
    pub min_length: Option<usize>,

    /// Maximum plaintext length (bytes). Violations are errors.
    #[serde(default)]
    pub max_length: Option<usize>,

    /// Required prefix (e.g., "sk-ant-"). Case-sensitive.
    #[serde(default)]
    pub prefix: Option<String>,

    /// Exhaustive list of allowed values. Empty = any value.
    #[serde(default)]
    pub allowed_values: Vec<String>,

    /// If true, this var is set by the substrate at launch time —
    /// vault-stored values are skipped (ZP_OWNED_VARS). Documented here
    /// so the audit knows not to flag it as missing from the vault.
    #[serde(default)]
    pub substrate_owned: bool,

    /// Suggested vault ref path. If set, `vault-audit` will recommend
    /// converting a direct value to a ref for credential rotation safety.
    #[serde(default)]
    pub recommend_ref: Option<String>,

    /// Human-readable notes for operators.
    #[serde(default)]
    pub notes: Option<String>,
}

fn default_field_type() -> VaultFieldType {
    VaultFieldType::Config
}

/// Semantic type for vault variables — drives default validation rules.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VaultFieldType {
    /// API key or token — must be non-empty when required.
    ApiKey,
    /// Service URL — should start with http:// or https://.
    Url,
    /// Database connection string — should start with postgres://, mysql://, etc.
    ConnectionString,
    /// Cryptographic secret (HMAC key, signing salt) — must be non-empty when required.
    Secret,
    /// Boolean toggle — "true" or "false".
    Toggle,
    /// Non-secret configuration value — no default validation.
    Config,
}

/// A single validation violation found during vault schema checking.
#[derive(Debug, Clone, Serialize)]
pub struct VaultVarViolation {
    /// The env var name that failed validation.
    pub var: String,
    /// Severity: "error" (blocks readiness) or "warning" (logged but not blocking).
    pub severity: &'static str,
    /// Human-readable description of the violation.
    pub message: String,
}

impl std::fmt::Display for VaultVarViolation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "[{}] {}: {}", self.severity, self.var, self.message)
    }
}

/// Validate resolved tool env vars against the manifest's vault schema.
///
/// Returns a list of violations. An empty list means all checks passed.
/// Called by `tool_launch_handler` before injection and by
/// `vault-set-tool-env` after storage.
pub fn validate_tool_env(
    schema: &[VaultVarSchema],
    env: &std::collections::HashMap<String, Vec<u8>>,
) -> Vec<VaultVarViolation> {
    let mut violations = Vec::new();

    for rule in schema {
        // Skip substrate-owned vars — they aren't in the vault.
        if rule.substrate_owned {
            continue;
        }

        let value = env.get(&rule.var);

        // --- Presence check ---
        match value {
            None if rule.required => {
                violations.push(VaultVarViolation {
                    var: rule.var.clone(),
                    severity: "error",
                    message: "required but missing from vault".to_string(),
                });
                continue;
            }
            None => continue, // Optional and absent — fine.
            Some(_) => {}
        }

        let bytes = value.unwrap();
        let len = bytes.len();

        // --- Empty check ---
        if len == 0 && rule.required {
            violations.push(VaultVarViolation {
                var: rule.var.clone(),
                severity: "error",
                message: "required but vault value is empty (0 bytes)".to_string(),
            });
            continue;
        }

        if len == 0 {
            // Optional and empty — warn but don't block.
            violations.push(VaultVarViolation {
                var: rule.var.clone(),
                severity: "warning",
                message: "vault value is empty (0 bytes)".to_string(),
            });
            continue;
        }

        let text = match std::str::from_utf8(bytes) {
            Ok(s) => s,
            Err(_) => {
                violations.push(VaultVarViolation {
                    var: rule.var.clone(),
                    severity: "error",
                    message: "vault value is not valid UTF-8".to_string(),
                });
                continue;
            }
        };

        // --- Length checks ---
        if let Some(min) = rule.min_length {
            if len < min {
                violations.push(VaultVarViolation {
                    var: rule.var.clone(),
                    severity: "error",
                    message: format!("too short: {} bytes (minimum {})", len, min),
                });
            }
        }

        if let Some(max) = rule.max_length {
            if len > max {
                violations.push(VaultVarViolation {
                    var: rule.var.clone(),
                    severity: "error",
                    message: format!("too long: {} bytes (maximum {})", len, max),
                });
            }
        }

        // --- Prefix check ---
        if let Some(ref prefix) = rule.prefix {
            if !text.starts_with(prefix.as_str()) {
                violations.push(VaultVarViolation {
                    var: rule.var.clone(),
                    severity: "error",
                    message: format!(
                        "expected prefix '{}', got '{}'",
                        prefix,
                        &text[..text.len().min(prefix.len() + 4)]
                    ),
                });
            }
        }

        // --- Allowed values check ---
        if !rule.allowed_values.is_empty() && !rule.allowed_values.contains(&text.to_string()) {
            violations.push(VaultVarViolation {
                var: rule.var.clone(),
                severity: "error",
                message: format!(
                    "value '{}' not in allowed set: {:?}",
                    text, rule.allowed_values
                ),
            });
        }

        // --- Field-type-specific checks ---
        match rule.field_type {
            VaultFieldType::Url
                if !text.starts_with("http://")
                    && !text.starts_with("https://")
                    && !text.is_empty() =>
            {
                violations.push(VaultVarViolation {
                    var: rule.var.clone(),
                    severity: "warning",
                    message: format!(
                        "URL field doesn't start with http:// or https:// (got '{}')",
                        &text[..text.len().min(30)]
                    ),
                });
            }
            VaultFieldType::ConnectionString if !text.contains("://") => {
                violations.push(VaultVarViolation {
                    var: rule.var.clone(),
                    severity: "warning",
                    message: "connection string missing :// scheme separator".to_string(),
                });
            }
            VaultFieldType::Toggle
                if text != "true" && text != "false" && text != "1" && text != "0" =>
            {
                violations.push(VaultVarViolation {
                    var: rule.var.clone(),
                    severity: "warning",
                    message: format!("toggle should be true/false/1/0, got '{}'", text),
                });
            }
            _ => {}
        }
    }

    violations
}

/// Validate a single variable against the manifest's vault schema.
///
/// Used by `vault-set-tool-env` for post-write verification of a single var.
/// Returns violations for just the named var, or empty if no schema rule exists.
pub fn validate_single_var(
    schema: &[VaultVarSchema],
    var: &str,
    value: &[u8],
) -> Vec<VaultVarViolation> {
    let mut env = std::collections::HashMap::new();
    env.insert(var.to_string(), value.to_vec());
    validate_tool_env(schema, &env)
}

// ── Vault Hygiene Audit ──────────────────────────────────────────────

/// A finding from the vault hygiene audit.
#[derive(Debug, Clone, Serialize)]
pub struct VaultAuditFinding {
    /// The vault key that has a problem.
    pub key: String,
    /// Severity: "error", "warning", or "info".
    pub severity: &'static str,
    /// Category of finding.
    pub category: &'static str,
    /// Human-readable description.
    pub message: String,
}

impl std::fmt::Display for VaultAuditFinding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "[{}] {}: {} ({})",
            self.severity, self.category, self.message, self.key
        )
    }
}

/// Audit a tool's vault keys for hygiene issues.
///
/// Checks for problems that `validate_tool_env` can't catch because they
/// exist at the vault structure level, not the value level:
///   - Orphaned keys in wrong namespace
///   - Malformed key names
///   - Leaked secrets in key names
///   - Duplicate keys across namespaces
///
/// `all_keys` should be the full set of vault key names (not values —
/// the audit checks names only, so no decryption needed).
pub fn audit_vault_keys(tool: &str, all_keys: &[String]) -> Vec<VaultAuditFinding> {
    let mut findings = Vec::new();
    let canonical_prefix = format!("tools/{}/", tool);
    let orphan_prefix = format!("providers/tools/{}/", tool);

    // Known API key prefixes that should never appear in key NAMES.
    let secret_patterns = [
        "sk-ant-", "sk-", "ghp_", "gho_", "xoxb-", "xapp-", "xoxp-", "AIza", "AKIA", "tvly-",
    ];

    for key in all_keys {
        // --- Malformed key names: contains '=' ---
        if key.contains('=') {
            findings.push(VaultAuditFinding {
                key: key.clone(),
                severity: "error",
                category: "malformed_key",
                message:
                    "key name contains '=' — likely a value was concatenated into the key name"
                        .to_string(),
            });
        }

        // --- Leaked secrets in key names ---
        for pattern in &secret_patterns {
            // Only flag if the pattern appears in the key's leaf segment
            // (after the last '/'), not in namespace prefixes.
            if let Some(leaf) = key.rsplit('/').next() {
                if leaf.contains(pattern) && leaf.len() > 20 {
                    findings.push(VaultAuditFinding {
                        key: key.clone(),
                        severity: "error",
                        category: "leaked_secret",
                        message: format!(
                            "key name contains what looks like a secret (matches '{}'). \
                             The secret is in plaintext in vault.json. Rotate it.",
                            pattern
                        ),
                    });
                    break; // One finding per key is enough.
                }
            }
        }

        // --- Orphaned namespace ---
        if key.starts_with(&orphan_prefix) {
            let var = &key[orphan_prefix.len()..];
            let canonical = format!("{}{}", canonical_prefix, var);
            let has_canonical = all_keys.iter().any(|k| k == &canonical);

            findings.push(VaultAuditFinding {
                key: key.clone(),
                severity: if has_canonical { "warning" } else { "error" },
                category: "orphaned_namespace",
                message: if has_canonical {
                    format!(
                        "duplicate in orphaned namespace — canonical key '{}' exists. \
                         This key is never injected (resolve_tool_env only reads tools/{{tool}}/).",
                        canonical
                    )
                } else {
                    format!(
                        "key in orphaned namespace — resolve_tool_env only reads '{}*'. \
                         This key is never injected.",
                        canonical_prefix
                    )
                },
            });
        }
    }

    findings
}

// ── Capability Verification ────────────────────────────────────────────

/// Runtime verification config — declares how ZP can probe the tool
/// after launch to confirm credentials made it through the tool's
/// internal resolution chain.
///
/// Three tiers of confidence:
///   Tier 0: `tool:configured` — .env exists (always available)
///   Tier 1: `providers_endpoint` — runtime loaded the providers
///   Tier 2: `endpoints` — per-capability auth actually works
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerificationConfig {
    /// Endpoint that returns which providers loaded at runtime.
    /// Response should be a JSON object keyed by provider ID.
    /// Example: `/api/server-providers` → `{ "openai": { "models": [...] } }`
    #[serde(default)]
    pub providers_endpoint: Option<String>,

    /// Per-capability verify endpoints.
    /// Key = capability name (must match a `[[required]]` or `[[optional]]` entry).
    /// Value = path to probe (e.g., `/api/verify-model`).
    /// ZP sends a request and checks for 2xx.
    #[serde(default)]
    pub endpoints: HashMap<String, String>,

    /// Per-capability probe configuration (method, headers, body).
    /// Key = capability name. If absent, defaults to GET with no extra headers.
    #[serde(default)]
    pub probes: HashMap<String, ProbeConfig>,

    /// Max seconds to wait after health-up before running verification.
    /// Gives the tool time to finish internal init (DB migrations, etc.).
    /// Default: 5
    #[serde(default = "default_verify_delay")]
    pub delay_secs: u64,

    /// Number of retry attempts if a probe fails (network error or 5xx).
    /// Default: 3
    #[serde(default = "default_verify_retries")]
    pub retries: u32,
}

fn default_verify_delay() -> u64 {
    5
}
fn default_verify_retries() -> u32 {
    3
}

/// How to probe a specific capability's verify endpoint.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProbeConfig {
    /// HTTP method — `GET` or `POST`. Default: `GET`.
    #[serde(default = "default_probe_method")]
    pub method: String,

    /// Extra headers to send with the probe.
    #[serde(default)]
    pub headers: HashMap<String, String>,

    /// JSON body for POST probes.
    #[serde(default)]
    pub body: Option<String>,
}

fn default_probe_method() -> String {
    "GET".to_string()
}

/// Tool metadata from [tool] section.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolMeta {
    pub name: String,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub description: String,
}

/// A single capability requirement (used for both required and optional).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapabilityRequirement {
    /// The abstract capability needed
    pub capability: String,

    /// Env vars this capability maps to in the tool
    #[serde(default)]
    pub env_vars: Vec<String>,

    /// Additional config vars set dynamically when this capability resolves
    /// (e.g., Agent Zero's `A0_SET_*` pattern)
    #[serde(default)]
    pub config_vars: HashMap<String, String>,

    /// Preferred providers, in priority order
    #[serde(default)]
    pub prefer: Vec<String>,

    /// If set, this capability can share a provider with another capability
    #[serde(default)]
    pub shared_with: Option<String>,

    /// Env var that holds the model name
    #[serde(default)]
    pub model_env: Option<String>,

    /// Default model when no preference is set
    #[serde(default)]
    pub model_default: Option<String>,

    /// Default values for env vars
    #[serde(default)]
    pub defaults: HashMap<String, String>,

    /// Flags needing human attention (OAuth flows, platform app creation, etc.)
    #[serde(default)]
    pub attention: Option<String>,

    /// Whether a local default is available (e.g., local PostgreSQL)
    #[serde(default)]
    pub local_default: bool,

    /// Human-readable notes
    #[serde(default)]
    pub notes: Option<String>,

    /// Backend groups — for tools using the backend selector pattern
    #[serde(default)]
    pub backend_groups: Vec<BackendGroup>,

    /// Auto-generate credential for this capability's env vars
    #[serde(default)]
    pub auto_generate: Vec<String>,
}

/// Backend-specific variable group for the backend selector pattern.
///
/// When a tool uses `LLM_BACKEND=anthropic` to select its provider,
/// only that backend's env vars get populated.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackendGroup {
    /// Backend identifier (matches a provider id or a meta-backend like "openai_compatible")
    pub backend: String,

    /// Env vars specific to this backend
    #[serde(default)]
    pub env_vars: Vec<String>,

    /// Default values for this backend's vars
    #[serde(default)]
    pub defaults: HashMap<String, String>,

    /// Flags needing human attention (OAuth flows, special setup, etc.)
    #[serde(default)]
    pub attention: Option<String>,

    /// Notes about this backend
    #[serde(default)]
    pub notes: Option<String>,
}

/// Auto-generatable secrets section.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AutoGenerate {
    /// Env var names to fill with random secrets
    #[serde(default)]
    pub secrets: Vec<String>,
}

/// Aggregator deluxe mode configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeluxeConfig {
    /// Whether the tool benefits from aggregator routing
    #[serde(default)]
    pub prefer_aggregator: bool,

    /// Which backend to use for aggregator mode (for backend selector tools)
    #[serde(default)]
    pub aggregator_backend: Option<String>,

    /// Notes about deluxe mode behavior
    #[serde(default)]
    pub notes: Option<String>,
}

/// Provider-specific env var mappings.
///
/// When a capability resolves to provider X, this tells the engine exactly
/// which env vars to set and what values to use.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProviderOverride {
    /// Provider ID this override applies to
    pub provider: String,

    /// Env var → value mappings (may contain `${vault:provider/field}` references)
    #[serde(default)]
    pub env_map: HashMap<String, String>,

    /// Additional env vars to set alongside the env_map
    #[serde(default)]
    pub also_set: HashMap<String, String>,

    /// Capabilities that share this provider's key
    #[serde(default)]
    pub shares: Vec<String>,

    /// Custom base URL (for aggregators masquerading as OpenAI)
    #[serde(default)]
    pub custom_base_url: Option<String>,

    /// Notes
    #[serde(default)]
    pub notes: Option<String>,
}

// ============================================================================
// Manifest loading
// ============================================================================

/// Load and parse a `.zp-configure.toml` manifest from disk.
pub fn load_manifest(path: &Path) -> Result<ToolManifest, ManifestError> {
    let content =
        std::fs::read_to_string(path).map_err(|e| ManifestError::Io(path.to_path_buf(), e))?;
    toml::from_str(&content).map_err(|e| ManifestError::Parse(path.to_path_buf(), e))
}

/// F5: read just the reversibility declaration from a tool directory.
///
/// Looks for `.zp-configure.toml` under `tool_dir`. Returns `Unknown` if
/// the manifest is missing or unparseable — F5 is additive and must not
/// fail tools that haven't yet declared a capability envelope.
pub fn reversibility_for_tool_dir(tool_dir: &Path) -> Reversibility {
    let manifest_path = tool_dir.join(".zp-configure.toml");
    if !manifest_path.exists() {
        return Reversibility::Unknown;
    }
    match load_manifest(&manifest_path) {
        Ok(m) => m.capabilities.reversibility,
        Err(_) => Reversibility::Unknown,
    }
}

/// Errors from manifest loading.
#[derive(Debug)]
pub enum ManifestError {
    Io(std::path::PathBuf, std::io::Error),
    Parse(std::path::PathBuf, toml::de::Error),
    /// Vault reference found in a [launch] field where it is forbidden.
    VaultRefInLaunch(std::path::PathBuf, String),
}

impl fmt::Display for ManifestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(path, e) => write!(f, "cannot read {}: {}", path.display(), e),
            Self::Parse(path, e) => write!(f, "invalid manifest {}: {}", path.display(), e),
            Self::VaultRefInLaunch(path, msg) => {
                write!(f, "security error in {}: {}", path.display(), msg)
            }
        }
    }
}

impl std::error::Error for ManifestError {}

// ============================================================================
// Resolution types
// ============================================================================

/// Result of resolving a single capability requirement.
#[derive(Debug, Clone, Serialize)]
pub struct CapabilityResolution {
    /// The capability that was resolved
    pub capability: String,
    /// Whether it was required or optional
    pub required: bool,
    /// Resolution outcome
    pub status: ResolutionStatus,
    /// Confidence in this resolution
    pub confidence: Confidence,
    /// Env vars to write into the tool's .env
    pub env_vars: HashMap<String, String>,
    /// Notes or warnings for the user
    pub notes: Vec<String>,
}

/// Outcome of resolving a single capability.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ResolutionStatus {
    /// Resolved — provider found in vault, env vars populated
    Resolved { provider_id: String },
    /// Shared — reusing another capability's provider
    Shared {
        shared_with: String,
        provider_id: String,
    },
    /// Default — using local or built-in default (no vault key needed)
    DefaultLocal,
    /// Auto-generated — random secrets filled in
    AutoGenerated,
    /// Missing — no provider in vault satisfies this capability
    Missing,
    /// Needs attention — human review required (OAuth, platform setup, etc.)
    NeedsAttention { reason: String },
}

/// Complete resolution result for a tool.
#[derive(Debug, Clone, Serialize)]
pub struct ResolvedTool {
    /// Tool name from manifest
    pub name: String,
    /// Path to tool directory
    pub path: std::path::PathBuf,
    /// All capability resolutions (required + optional)
    pub capabilities: Vec<CapabilityResolution>,
    /// Whether the tool can function (all required capabilities resolved)
    pub ready: bool,
    /// Overall confidence (min of required capability confidences)
    pub confidence: Confidence,
    /// Whether deluxe/aggregator mode was applied
    pub deluxe_mode: bool,
    /// Missing required capabilities
    pub missing_required: Vec<String>,
    /// Capabilities flagged for attention
    pub needs_attention: Vec<String>,
    /// Complete env var map to write
    pub env_output: HashMap<String, String>,
}

// ============================================================================
// Provider resolution
// ============================================================================

/// Resolve a single capability against the provider catalog and vault.
///
/// The resolution algorithm:
/// 1. Check the requirement's `prefer` list in order
/// 2. For each preferred provider, check if the vault has a key
/// 3. Fall back to any provider with the capability and a vault key
/// 4. If `shared_with` is set, try reusing that capability's provider
/// 5. If `local_default` is set, use the default without credentials
/// 6. Return Missing if nothing works
pub fn resolve_capability(
    requirement: &CapabilityRequirement,
    catalog: &[super::providers::ProviderProfile],
    vault_providers: &[String],
    already_resolved: &HashMap<String, String>,
) -> CapabilityResolution {
    let capability_str = &requirement.capability;

    // Parse capability for matching against catalog
    let target_cap = capability_str.clone();

    // Check if this requires human attention
    if let Some(ref attention) = requirement.attention {
        return CapabilityResolution {
            capability: capability_str.clone(),
            required: true, // caller sets this
            status: ResolutionStatus::NeedsAttention {
                reason: attention.clone(),
            },
            confidence: Confidence::Low,
            env_vars: requirement.defaults.clone(),
            notes: vec![format!("Requires setup: {attention}")],
        };
    }

    // Check local defaults first (database, code_execution, etc.)
    if requirement.local_default {
        return CapabilityResolution {
            capability: capability_str.clone(),
            required: true,
            status: ResolutionStatus::DefaultLocal,
            confidence: Confidence::High,
            env_vars: requirement.defaults.clone(),
            notes: vec!["Using local default".into()],
        };
    }

    // Check shared_with — can we reuse another capability's provider?
    if let Some(ref shared) = requirement.shared_with {
        if let Some(provider_id) = already_resolved.get(shared) {
            if provider_has_capability(catalog, provider_id, &target_cap) {
                return CapabilityResolution {
                    capability: capability_str.clone(),
                    required: true,
                    status: ResolutionStatus::Shared {
                        shared_with: shared.clone(),
                        provider_id: provider_id.clone(),
                    },
                    confidence: Confidence::High,
                    env_vars: requirement.defaults.clone(),
                    notes: vec![format!("Sharing provider with {shared}")],
                };
            }
        }
    }

    // Try preferred providers in order
    for pref in &requirement.prefer {
        if vault_providers.contains(pref) && provider_has_capability(catalog, pref, &target_cap) {
            return CapabilityResolution {
                capability: capability_str.clone(),
                required: true,
                status: ResolutionStatus::Resolved {
                    provider_id: pref.clone(),
                },
                confidence: Confidence::High,
                env_vars: HashMap::new(), // caller applies provider_overrides
                notes: vec![format!("Resolved to preferred provider: {pref}")],
            };
        }
    }

    // Fall back to any provider with this capability and a vault key
    for provider in catalog {
        if vault_providers.contains(&provider.id)
            && provider_has_capability_profile(provider, &target_cap)
        {
            return CapabilityResolution {
                capability: capability_str.clone(),
                required: true,
                status: ResolutionStatus::Resolved {
                    provider_id: provider.id.clone(),
                },
                confidence: Confidence::Medium,
                env_vars: HashMap::new(),
                notes: vec![format!(
                    "Resolved to available provider: {} (not in prefer list)",
                    provider.id
                )],
            };
        }
    }

    // Nothing resolved
    CapabilityResolution {
        capability: capability_str.clone(),
        required: true,
        status: ResolutionStatus::Missing,
        confidence: Confidence::Low,
        env_vars: HashMap::new(),
        notes: vec![format!(
            "No provider in vault satisfies capability '{capability_str}'"
        )],
    }
}

/// Resolve an entire tool manifest against the vault.
///
/// This is the main entry point for MVC resolution. Given a manifest and
/// the user's vault contents, it returns a complete resolution plan.
pub fn resolve_tool(
    manifest: &ToolManifest,
    tool_path: &Path,
    catalog: &[super::providers::ProviderProfile],
    vault_providers: &[String],
) -> ResolvedTool {
    let mut capabilities = Vec::new();
    let mut already_resolved: HashMap<String, String> = HashMap::new();
    let mut env_output: HashMap<String, String> = HashMap::new();
    let mut missing_required = Vec::new();
    let mut needs_attention = Vec::new();
    let mut all_ready = true;
    let mut min_confidence = Confidence::High;

    // Resolve required capabilities
    for req in &manifest.required {
        let mut resolution = resolve_capability(req, catalog, vault_providers, &already_resolved);
        resolution.required = true;

        match &resolution.status {
            ResolutionStatus::Resolved { provider_id } => {
                already_resolved.insert(req.capability.clone(), provider_id.clone());
                // Apply provider overrides
                apply_provider_overrides(
                    &manifest.provider_overrides,
                    provider_id,
                    &mut env_output,
                );
            }
            ResolutionStatus::Shared { provider_id, .. } => {
                already_resolved.insert(req.capability.clone(), provider_id.clone());
            }
            ResolutionStatus::DefaultLocal => {
                env_output.extend(resolution.env_vars.clone());
            }
            ResolutionStatus::Missing => {
                all_ready = false;
                missing_required.push(req.capability.clone());
            }
            ResolutionStatus::NeedsAttention { reason } => {
                all_ready = false;
                needs_attention.push(format!("{}: {}", req.capability, reason));
                env_output.extend(resolution.env_vars.clone());
            }
            ResolutionStatus::AutoGenerated => {}
        }

        if resolution.confidence < min_confidence {
            min_confidence = resolution.confidence;
        }

        capabilities.push(resolution);
    }

    // Resolve optional capabilities
    for req in &manifest.optional {
        let mut resolution = resolve_capability(req, catalog, vault_providers, &already_resolved);
        resolution.required = false;

        match &resolution.status {
            ResolutionStatus::Resolved { provider_id } => {
                already_resolved.insert(req.capability.clone(), provider_id.clone());
                apply_provider_overrides(
                    &manifest.provider_overrides,
                    provider_id,
                    &mut env_output,
                );
            }
            ResolutionStatus::Shared { provider_id, .. } => {
                already_resolved.insert(req.capability.clone(), provider_id.clone());
            }
            ResolutionStatus::DefaultLocal => {
                env_output.extend(resolution.env_vars.clone());
            }
            ResolutionStatus::NeedsAttention { reason } => {
                needs_attention.push(format!("{}: {}", req.capability, reason));
                env_output.extend(resolution.env_vars.clone());
            }
            _ => {} // Optional missing is fine
        }

        capabilities.push(resolution);
    }

    // Apply auto-generated secrets
    if let Some(ref auto_gen) = manifest.auto_generate {
        for secret_var in &auto_gen.secrets {
            let value = generate_secret(32);
            env_output.insert(secret_var.clone(), value);
        }
    }

    // Apply static defaults from all resolved capabilities
    for req in manifest.required.iter().chain(manifest.optional.iter()) {
        for (k, v) in &req.defaults {
            env_output.entry(k.clone()).or_insert_with(|| v.clone());
        }
    }

    ResolvedTool {
        name: manifest.tool.name.clone(),
        path: tool_path.to_path_buf(),
        capabilities,
        ready: all_ready,
        confidence: min_confidence,
        deluxe_mode: false, // set by caller after aggregator check
        missing_required,
        needs_attention,
        env_output,
    }
}

// ============================================================================
// Aggregator / Deluxe mode
// ============================================================================

/// Check if an aggregator can satisfy ≥80% of required capabilities,
/// making it worthwhile to use deluxe mode.
pub fn check_deluxe_mode(
    manifest: &ToolManifest,
    catalog: &[super::providers::ProviderProfile],
    vault_providers: &[String],
) -> Option<DeluxeCandidate> {
    let deluxe = manifest.deluxe.as_ref()?;
    if !deluxe.prefer_aggregator {
        return None;
    }

    // Find aggregators in vault
    let aggregators: Vec<&super::providers::ProviderProfile> = catalog
        .iter()
        .filter(|p| p.aggregator.unwrap_or(false) && vault_providers.contains(&p.id))
        .collect();

    for agg in aggregators {
        let caps = &agg.capabilities;
        let required_count = manifest.required.len();
        if required_count == 0 {
            continue;
        }

        let covered = manifest
            .required
            .iter()
            .filter(|req| caps.iter().any(|c| c == &req.capability))
            .count();

        let coverage = covered as f32 / required_count as f32;

        if coverage >= 0.8 {
            return Some(DeluxeCandidate {
                aggregator_id: agg.id.clone(),
                aggregator_name: agg.name.clone(),
                coverage_percent: (coverage * 100.0) as u8,
                covered_capabilities: manifest
                    .required
                    .iter()
                    .filter(|req| caps.iter().any(|c| c == &req.capability))
                    .map(|req| req.capability.clone())
                    .collect(),
                uncovered_capabilities: manifest
                    .required
                    .iter()
                    .filter(|req| !caps.iter().any(|c| c == &req.capability))
                    .map(|req| req.capability.clone())
                    .collect(),
            });
        }
    }

    None
}

/// A viable aggregator for deluxe mode.
#[derive(Debug, Clone, Serialize)]
pub struct DeluxeCandidate {
    pub aggregator_id: String,
    pub aggregator_name: String,
    pub coverage_percent: u8,
    pub covered_capabilities: Vec<String>,
    pub uncovered_capabilities: Vec<String>,
}

// ============================================================================
// Helpers
// ============================================================================

/// Check if a provider (by id) has a specific capability in the catalog.
fn provider_has_capability(
    catalog: &[super::providers::ProviderProfile],
    provider_id: &str,
    capability: &str,
) -> bool {
    catalog
        .iter()
        .find(|p| p.id == provider_id)
        .map(|p| p.capabilities.iter().any(|c| c == capability))
        .unwrap_or(false)
}

/// Check if a provider profile has a specific capability.
fn provider_has_capability_profile(
    provider: &super::providers::ProviderProfile,
    capability: &str,
) -> bool {
    provider.capabilities.iter().any(|c| c == capability)
}

/// Apply provider_overrides for a resolved provider.
fn apply_provider_overrides(
    overrides: &[ProviderOverride],
    provider_id: &str,
    env_output: &mut HashMap<String, String>,
) {
    for ov in overrides {
        if ov.provider == provider_id {
            for (k, v) in &ov.env_map {
                // Skip vault references — those are resolved at write time
                if !v.starts_with("${vault:") {
                    env_output.insert(k.clone(), v.clone());
                }
            }
            for (k, v) in &ov.also_set {
                env_output.insert(k.clone(), v.clone());
            }
        }
    }
}

/// Generate a cryptographically random secret (hex-encoded).
fn generate_secret(bytes: usize) -> String {
    use std::io::Read;
    let mut buf = vec![0u8; bytes];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        let _ = f.read_exact(&mut buf);
    }
    buf.iter().map(|b| format!("{b:02x}")).collect()
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capability_roundtrip() {
        for cap in Capability::ALL {
            let s = cap.as_str();
            let parsed: Capability = s.parse().unwrap();
            assert_eq!(*cap, parsed, "roundtrip failed for {s}");
        }
    }

    #[test]
    fn capability_serde_roundtrip() {
        for cap in Capability::ALL {
            let json = serde_json::to_string(cap).unwrap();
            let parsed: Capability = serde_json::from_str(&json).unwrap();
            assert_eq!(*cap, parsed);
        }
    }

    #[test]
    fn unknown_capability_errors() {
        assert!("nonexistent_cap".parse::<Capability>().is_err());
    }

    #[test]
    fn confidence_ordering() {
        assert!(Confidence::Low < Confidence::Medium);
        assert!(Confidence::Medium < Confidence::High);
    }

    #[test]
    fn parse_minimal_manifest() {
        let toml_str = r#"
            [tool]
            name = "test-tool"
            version = "0.1"
            description = "A test"

            [[required]]
            capability = "reasoning_llm"
            env_vars = ["OPENAI_API_KEY"]
            prefer = ["anthropic", "openai"]
        "#;

        let manifest: ToolManifest = toml::from_str(toml_str).unwrap();
        assert_eq!(manifest.tool.name, "test-tool");
        assert_eq!(manifest.required.len(), 1);
        assert_eq!(manifest.required[0].capability, "reasoning_llm");
        assert_eq!(manifest.required[0].prefer, vec!["anthropic", "openai"]);
    }

    #[test]
    fn parse_manifest_with_all_sections() {
        let toml_str = r#"
            [tool]
            name = "full-tool"
            version = "0.1"
            description = "A full manifest"

            [[required]]
            capability = "reasoning_llm"
            env_vars = ["API_KEY"]
            prefer = ["anthropic"]
            model_env = "MODEL_NAME"
            model_default = "claude-sonnet-4-20250514"

            [[optional]]
            capability = "embedding"
            env_vars = []
            shared_with = "reasoning_llm"

            [[optional]]
            capability = "web_search"
            env_vars = ["TAVILY_API_KEY"]
            prefer = ["tavily"]

            [auto_generate]
            secrets = ["AUTH_SECRET", "ENCRYPTION_KEY"]

            [deluxe]
            prefer_aggregator = true

            [[provider_overrides]]
            provider = "anthropic"
            env_map = { API_KEY = "${vault:anthropic/api_key}" }
            also_set = { MODEL_NAME = "claude-sonnet-4-20250514" }

            [[provider_overrides]]
            provider = "openrouter"
            env_map = { API_KEY = "${vault:openrouter/api_key}" }
            shares = ["embedding"]
        "#;

        let manifest: ToolManifest = toml::from_str(toml_str).unwrap();
        assert_eq!(manifest.tool.name, "full-tool");
        assert_eq!(manifest.required.len(), 1);
        assert_eq!(manifest.optional.len(), 2);
        assert_eq!(manifest.auto_generate.as_ref().unwrap().secrets.len(), 2);
        assert!(manifest.deluxe.as_ref().unwrap().prefer_aggregator);
        assert_eq!(manifest.provider_overrides.len(), 2);
        assert_eq!(manifest.provider_overrides[1].shares, vec!["embedding"]);
    }

    #[test]
    fn generate_secret_produces_correct_length() {
        let s = generate_secret(16);
        assert_eq!(s.len(), 32); // 16 bytes = 32 hex chars
    }

    // ── F5: reversibility parsing ────────────────────────────────────

    fn parse_with_capabilities(value: &str) -> ToolManifest {
        let toml_str = format!(
            r#"
                [tool]
                name = "rev-test"
                version = "0.1.0"
                description = "x"

                [capabilities]
                reversibility = "{}"
            "#,
            value
        );
        toml::from_str(&toml_str).expect("manifest with capabilities parses")
    }

    #[test]
    fn reversibility_parses_all_four_values() {
        assert_eq!(
            parse_with_capabilities("reversible")
                .capabilities
                .reversibility,
            Reversibility::Reversible
        );
        assert_eq!(
            parse_with_capabilities("partial")
                .capabilities
                .reversibility,
            Reversibility::Partial
        );
        assert_eq!(
            parse_with_capabilities("irreversible")
                .capabilities
                .reversibility,
            Reversibility::Irreversible
        );
        assert_eq!(
            parse_with_capabilities("unknown")
                .capabilities
                .reversibility,
            Reversibility::Unknown
        );
    }

    #[test]
    fn reversibility_defaults_to_unknown_when_section_absent() {
        let toml_str = r#"
            [tool]
            name = "no-caps"
            version = "0.1.0"
            description = "x"
        "#;
        let m: ToolManifest = toml::from_str(toml_str).unwrap();
        assert_eq!(m.capabilities.reversibility, Reversibility::Unknown);
    }

    #[test]
    fn reversibility_defaults_to_unknown_when_field_absent() {
        let toml_str = r#"
            [tool]
            name = "no-rev"
            version = "0.1.0"
            description = "x"

            [capabilities]
        "#;
        let m: ToolManifest = toml::from_str(toml_str).unwrap();
        assert_eq!(m.capabilities.reversibility, Reversibility::Unknown);
    }

    #[test]
    fn unknown_and_partial_fold_to_irreversible_for_gate() {
        assert_eq!(
            Reversibility::Unknown.effective(),
            Reversibility::Irreversible
        );
        assert_eq!(
            Reversibility::Partial.effective(),
            Reversibility::Irreversible
        );
        assert_eq!(
            Reversibility::Irreversible.effective(),
            Reversibility::Irreversible
        );
        assert_eq!(
            Reversibility::Reversible.effective(),
            Reversibility::Reversible
        );
    }

    #[test]
    fn requires_elevated_tier_only_for_non_reversible() {
        assert!(!Reversibility::Reversible.requires_elevated_tier());
        assert!(Reversibility::Partial.requires_elevated_tier());
        assert!(Reversibility::Irreversible.requires_elevated_tier());
        assert!(Reversibility::Unknown.requires_elevated_tier());
    }

    // ── LaunchSpec / [launch] section tests ──────────────────────────────

    #[test]
    fn test_launch_section_parsed_correctly() {
        let toml_str = r#"
            [tool]
            name = "my-tool"
            version = "0.1"
            description = "x"

            [launch]
            command = "cargo"
            args = ["run", "--release", "--", "run", "--cli-only"]
            working_dir = "."

            [launch.inherit_env]
            extra = ["AWS_REGION", "DOCKER_HOST"]
        "#;

        let manifest: ToolManifest = toml::from_str(toml_str).unwrap();
        let launch = manifest.launch.as_ref().expect("[launch] section present");
        assert_eq!(launch.command, "cargo");
        assert_eq!(
            launch.args,
            vec!["run", "--release", "--", "run", "--cli-only"]
        );
        assert_eq!(launch.working_dir.as_deref(), Some("."));
        let extra = launch
            .inherit_env
            .as_ref()
            .map(|ie| ie.extra.as_slice())
            .unwrap_or_default();
        assert_eq!(extra, &["AWS_REGION", "DOCKER_HOST"]);
    }

    #[test]
    fn test_vault_ref_in_command_rejected() {
        let spec = LaunchSpec {
            command: "${vault:some/secret}".to_string(),
            args: vec![],
            working_dir: None,
            inherit_env: None,
            health_path: None,
            ready_timeout_secs: None,
            requires_paths: Vec::new(),
        };
        let err = validate_launch_spec_no_vault_refs(&spec).unwrap_err();
        assert!(
            err.contains("[launch].command"),
            "error should mention location: {err}"
        );
    }

    #[test]
    fn test_vault_ref_in_args_rejected() {
        let spec = LaunchSpec {
            command: "cargo".to_string(),
            args: vec![
                "run".to_string(),
                "--release".to_string(),
                "${vault:openai/api_key}".to_string(),
            ],
            working_dir: None,
            inherit_env: None,
            health_path: None,
            ready_timeout_secs: None,
            requires_paths: Vec::new(),
        };
        let err = validate_launch_spec_no_vault_refs(&spec).unwrap_err();
        // The error message should call out args[2]
        assert!(
            err.contains("[launch].args[2]"),
            "error should mention location: {err}"
        );
        assert!(
            err.contains("vault references are only allowed"),
            "error should be actionable: {err}"
        );
    }

    #[test]
    fn test_vault_ref_in_working_dir_rejected() {
        let spec = LaunchSpec {
            command: "cargo".to_string(),
            args: vec![],
            working_dir: Some("${vault:some/path}".to_string()),
            inherit_env: None,
            health_path: None,
            ready_timeout_secs: None,
            requires_paths: Vec::new(),
        };
        let err = validate_launch_spec_no_vault_refs(&spec).unwrap_err();
        assert!(
            err.contains("[launch].working_dir"),
            "error should mention location: {err}"
        );
    }

    #[test]
    fn test_clean_launch_spec_passes_validation() {
        let spec = LaunchSpec {
            command: "cargo".to_string(),
            args: vec!["run".to_string(), "--release".to_string()],
            working_dir: Some(".".to_string()),
            inherit_env: Some(InheritEnv {
                extra: vec!["AWS_REGION".to_string()],
            }),
            health_path: None,
            ready_timeout_secs: None,
            requires_paths: Vec::new(),
        };
        assert!(validate_launch_spec_no_vault_refs(&spec).is_ok());
    }

    #[test]
    fn test_manifest_without_launch_is_valid() {
        let toml_str = r#"
            [tool]
            name = "no-launch"
            version = "0.1"
            description = "x"
        "#;
        let manifest: ToolManifest = toml::from_str(toml_str).unwrap();
        assert!(manifest.launch.is_none());
    }
}
