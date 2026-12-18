//! Error types for the Regent cognitive layer.

/// Errors from Regent operations.
#[derive(Debug, thiserror::Error)]
pub enum RegentError {
    #[error("inference error: {0}")]
    Inference(String),

    #[error("chain read error: {0}")]
    ChainRead(String),

    #[error("officer query error: {0}")]
    OfficerQuery(String),

    #[error("receipt emission error: {0}")]
    ReceiptEmission(String),

    #[error("context window exceeded: {current} tokens > {limit} limit")]
    ContextOverflow { current: usize, limit: usize },

    #[error("no inference backend available")]
    NoBackend,

    #[error("operator intervention required: {reason}")]
    OperatorRequired { reason: String },

    #[error("delegation insufficient for action: {action}")]
    InsufficientDelegation { action: String },

    #[error("tool execution error: {0}")]
    Execution(String),

    /// The call itself was malformed: a required parameter missing, an enum
    /// value the dispatcher does not accept, a spec that cannot be rendered.
    /// Nothing was attempted, so nothing failed — the caller is wrong, and
    /// the fix is a different call rather than a retry.
    ///
    /// Split out of `Execution` on 2026-09-20 after every failure the
    /// outcome family had recorded came back `class=execution`: a bucket
    /// holding both "the review queue lock is poisoned" and "you passed an
    /// action that does not exist" answers neither question.
    ///
    /// Distinct from the gate's `regent:tool:refused`, which is a
    /// delegation decision about a well-formed call.
    #[error("rejected: {0}")]
    Rejected(String),

    #[error("intent parse error: {0}")]
    IntentParse(String),
}
