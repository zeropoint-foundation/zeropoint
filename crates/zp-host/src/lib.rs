//! `zp-host` — the host-function boundary for ZeroPoint's WASM trust layer.
//!
//! ## What this crate is
//!
//! Every privileged side effect (process spawn, file write, network call)
//! must pass through a [`HostContext`] implementation.  The type system makes
//! ambient authority unrepresentable in production call paths:
//!
//! - There is no `Command::new` accessible to callers of this crate's public
//!   API.  The only spawn path is `HostContext::spawn_process`.
//! - `SystemHostContext` always consults the governance gate and always emits
//!   an audit receipt — these invariants hold by construction, not by
//!   convention.
//!
//! ## Architecture reference
//!
//! See `docs/ARCHITECTURE-2026-04.md` Part I §2 Commitment A and Part II
//! §Phase 1.  This crate is the Phase 1 deliverable: the host-function trait
//! and its first canonical implementation.
//!
//! ## Two implementations, one trait (2026-10, HOST-BROKER §10 Phase 2)
//!
//! - [`SystemHostContext`] — gate → seal → effect, in this process. The
//!   original. Correct, and only as strong as the caller's choice to use it.
//! - [`BrokerClient`] — the same four methods over the broker socket. The
//!   effect happens in `zp-hostd`, a process the agent does not control, or
//!   it does not happen. `HOST-BROKER-2026-08.md` §3.
//!
//! [`build_host`] picks between them from `ZP_BROKER_REQUIRED` (§7's staged
//! rollout); dependents call it instead of naming an implementation.
//!
//! ## Extension pattern
//!
//! To port a new privileged action:
//!
//! 1. Add a method to [`HostContext`] in `context.rs`.
//! 2. Implement it in [`SystemHostContext`] following the gate-receipt-exec
//!    pattern in `system.rs`.
//! 3. Replace the direct syscall at the call site with `host.<new_method>()`.
//!
//! Each new method reduces the ambient-authority surface by one more class of
//! side effect.

pub mod child;
pub mod client;
pub mod context;
pub mod error;
pub mod select;
pub mod system;
pub mod types;

pub use child::{HostChild, HostExitStatus, HostPipeReader, HostPipeWriter};
pub use client::BrokerClient;
pub use context::HostContext;
pub use error::HostError;
pub use select::{build_host, build_host_with_mode, BrokerMode, ShadowHost};
pub use system::SystemHostContext;
pub use types::{
    HttpMethod, HttpRequest, HttpResult, SpawnRequest, SpawnResult, TunnelRequest, TunnelResult,
    WriteMode, WriteRequest, WriteResult,
};
