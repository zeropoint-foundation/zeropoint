//! `zp-hostd` binary — resolve config, load the sovereign root, open the
//! signed chain, bind the socket, serve.
//!
//! Startup order is the §7 order: the chain must be writable before the socket
//! exists. A broker whose socket is up but whose store is not is a broker that
//! answers `Unavailable` to everything, which is honest but useless; better
//! that the socket not exist until it can be meant.

use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result};
use clap::Parser;
use tokio::net::UnixListener;
use tracing::{info, warn};
use zp_audit::AuditStore;
use zp_policy::GovernanceGate;

/// The host broker. See `docs/design/HOST-BROKER-2026-08.md`.
#[derive(Parser, Debug)]
#[command(name = "zp-hostd", version, about)]
struct Args {
    /// Socket path. Default: `$ZP_HOST_SOCKET`, else `$ZP_HOME/run/host.sock`.
    #[arg(long, env = "ZP_HOST_SOCKET")]
    socket: Option<PathBuf>,

    /// Data directory holding `audit.db`. Default: the resolved `data_dir`.
    #[arg(long)]
    data_dir: Option<PathBuf>,

    /// Home directory holding `genesis.json`. Default: the resolved `home_dir`.
    #[arg(long)]
    home_dir: Option<PathBuf>,

    /// Name recorded as the gate instance in receipts.
    ///
    /// `zp-server` uses its identity's `destination_hash`; aligning the two is
    /// a Phase 3 item (the broker will derive it from the same identity). Until
    /// then this is a label, and receipts from the broker are distinguishable
    /// from in-process ones by it — which is useful during the rollout.
    #[arg(long, default_value = "zp-hostd")]
    gate_name: String,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let args = Args::parse();

    // Paths: explicit flags win; otherwise the same resolver zp-server uses.
    let (data_dir, home_dir) = match (args.data_dir.clone(), args.home_dir.clone()) {
        (Some(d), Some(h)) => (d, h),
        (d, h) => {
            let cfg = zp_config::ConfigResolver::resolve_standard()
                .map_err(|e| anyhow::anyhow!("resolve config: {e}"))?;
            (
                d.unwrap_or_else(|| cfg.data_dir.value.clone()),
                h.unwrap_or_else(|| cfg.home_dir.value.clone()),
            )
        }
    };
    let socket = match args.socket {
        Some(p) => p,
        None => zp_host::client::default_socket_path()
            .map_err(|e| anyhow::anyhow!("socket path: {e}"))?,
    };

    // Sovereign root → audit signer → signed store. Same derivation as
    // zp-server and zp-cli; one secret load, one ceremony.
    let genesis_path = home_dir.join("genesis.json");
    let genesis_secret = zp_keys::load_sovereign_root(&genesis_path)
        .with_context(|| format!("load sovereign root from {}", genesis_path.display()))?;
    let audit_seed = zp_keys::derive_audit_signer_seed(genesis_secret);
    let audit_signer = zp_audit::AuditSigner::from_seed(&audit_seed);
    let audit_path = data_dir.join("audit.db");
    let store = AuditStore::open_signed(&audit_path, audit_signer)
        .with_context(|| format!("open signed audit store at {}", audit_path.display()))?;
    info!(path = %audit_path.display(), "zp-hostd: chain open (signed)");

    let gate = Arc::new(GovernanceGate::new(&args.gate_name));
    let host = zp_host::SystemHostContext::new(gate, Arc::new(Mutex::new(store)));
    let broker = zp_hostd::Broker::new(host);

    // Socket: parent dir, stale-file removal, bind, mode 0600.
    if let Some(parent) = socket.parent() {
        tokio::fs::create_dir_all(parent)
            .await
            .with_context(|| format!("create {}", parent.display()))?;
    }
    if tokio::fs::metadata(&socket).await.is_ok() {
        // A stale socket from a previous run. If a live broker held it,
        // bind would still fail below — we do not steal a live socket.
        match tokio::net::UnixStream::connect(&socket).await {
            Ok(_) => anyhow::bail!(
                "another zp-hostd is live on {}; refusing to start a second",
                socket.display()
            ),
            Err(_) => {
                warn!(path = %socket.display(), "zp-hostd: removing stale socket");
                tokio::fs::remove_file(&socket).await.ok();
            }
        }
    }
    let listener =
        UnixListener::bind(&socket).with_context(|| format!("bind {}", socket.display()))?;
    tokio::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600))
        .await
        .with_context(|| format!("chmod 0600 {}", socket.display()))?;
    info!(path = %socket.display(), gate = %args.gate_name, "zp-hostd: listening");

    let shutdown = async {
        let ctrl_c = tokio::signal::ctrl_c();
        #[cfg(unix)]
        {
            let mut term =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                    .expect("install SIGTERM handler");
            tokio::select! {
                _ = ctrl_c => {},
                _ = term.recv() => {},
            }
        }
        #[cfg(not(unix))]
        {
            let _ = ctrl_c.await;
        }
    };

    let result = zp_hostd::serve(listener, broker, shutdown).await;
    tokio::fs::remove_file(&socket).await.ok();
    info!("zp-hostd: stopped");
    result.map_err(Into::into)
}
