//! Error types for the host-function boundary.

use thiserror::Error;

/// Errors from HostContext operations.
#[derive(Debug, Error)]
pub enum HostError {
    /// The governance gate blocked the action before it could be executed.
    ///
    /// The gate decision receipt has already been written to the audit chain
    /// before this error is returned, so the denial is always on-chain.
    #[error("Gate denied: {reason}")]
    GateDenied { reason: String },

    /// The OS rejected the side effect (spawn failed, file write failed,
    /// permission denied, etc.).  The gate allowed the action; this is a
    /// post-gate I/O failure.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// The audit store rejected the receipt append.  The action was NOT
    /// executed — the host treats an unappendable audit chain as fatal for
    /// governed actions (signing-is-gravity: a receipt that can't land means
    /// the action can't be authorized).
    #[error("Audit store rejected receipt: {0}")]
    AuditError(String),

    /// The outbound HTTP call failed before a response arrived — but NOT by
    /// running out the caller's ceiling; that is [`HostError::HttpTimedOut`].
    ///
    /// Display names the *kind* of failure. It did not until 2026-09-09:
    /// `reqwest::Error`'s own Display is `error sending request for url (…)`
    /// for every request-phase failure — refused, reset, timed out — with
    /// the distinguishing fact in `.source()` and the `is_*()` predicates.
    /// Every consumer that logged `%e` therefore printed the same string for
    /// "the backend is down" and "the backend is slower than I am patient",
    /// and the proxy printed thirty of them in fourteen minutes while the
    /// heartbeat, hitting the same URL, reported the backend healthy 21 times
    /// in a row. Both were right. The log line was what lied, by omission.
    #[error("HTTP request failed ({}): {}", http_failure_kind(.0), .0)]
    Http(#[from] reqwest::Error),

    /// The request was sent and no complete response arrived within the
    /// caller's ceiling. The host WAS reachable — this is a statement about
    /// patience, and it carries the number so a reader can judge whether the
    /// patience was reasonable without going to the source for the constant.
    #[error("HTTP request timed out after {ceiling_ms}ms; host was reachable: {url}")]
    HttpTimedOut { url: String, ceiling_ms: u64 },

    /// The server answered with a redirect chain longer than the host is
    /// willing to follow. Every hop that *was* followed went back through
    /// the gate and is on-chain (EGRESS-GOVERNANCE-2026-11 §Phase 1); this
    /// is the ceiling, not a denial. `last_url` is the hop that was not
    /// followed.
    #[error("Redirect limit ({hops}) reached; next hop not followed: {last_url}")]
    RedirectLimit { last_url: String, hops: usize },

    /// The broker could not take a position: socket absent, unresponsive past
    /// the client's ceiling, chain unwritable on the broker side, or a
    /// protocol fault. `HOST-BROKER` §7: this never means "proceed". No
    /// effect occurred.
    #[error("Host broker unavailable — no effect performed: {reason}")]
    BrokerUnavailable { reason: String },

    /// The broker authorized and sealed the effect, attempted it, and the OS
    /// or network refused. The gate receipt exists. `kind` is the broker's
    /// classification (`io`, `http:<kind>`, `http_timed_out`).
    #[error("Effect failed at the host ({kind}): {message}")]
    Remote {
        kind: String,
        message: String,
        gate_receipt_hash: Option<String>,
    },
}

/// One word for what a `reqwest::Error` actually was. The same four-way
/// split the heartbeat probe adopted the same afternoon; kept in lockstep
/// deliberately so a reader learns one vocabulary.
pub fn http_failure_kind(e: &reqwest::Error) -> &'static str {
    if e.is_connect() {
        if e.is_timeout() {
            "connect_timeout"
        } else {
            "connect_refused"
        }
    } else if e.is_timeout() {
        "no_response"
    } else if e.is_request() {
        "transport"
    } else if e.is_body() || e.is_decode() {
        "body"
    } else {
        "other"
    }
}

impl HostError {
    /// Short machine-readable label for an HTTP failure, for receipts.
    /// `None` for non-HTTP variants.
    pub fn http_reason(&self) -> Option<&'static str> {
        match self {
            HostError::Http(e) => Some(http_failure_kind(e)),
            HostError::HttpTimedOut { .. } => Some("timed_out"),
            HostError::Remote { kind, .. } if kind.starts_with("http") => Some("remote"),
            _ => None,
        }
    }
}
