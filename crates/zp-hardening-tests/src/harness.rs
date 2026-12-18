//! Test harness — boots zp-server in-process for regression replay.
//!
//! Two modes:
//! 1. `TestApp` — in-process Router for fast HTTP-only tests (no network).
//! 2. `TestServer` — real TCP listener for WebSocket tests.

use axum::body::Body;
use axum::http::{Request, Response, StatusCode};
use axum::Router;
use std::net::SocketAddr;
use tokio::net::TcpListener;
use tower::ServiceExt;

/// In-process test app — wraps the Axum router for `oneshot` requests.
///
/// Each test gets its own `TestApp` with an isolated temp data directory,
/// so tests never interfere with each other or with a running ZP instance.
pub struct TestApp {
    pub router: Router,
    pub config: zp_server::ServerConfig,
    /// The live session token the server holds. Use with `get_authed` /
    /// `post_json_authed` to exercise auth-protected endpoints.
    pub session_token: String,
    _temp_dir: tempfile::TempDir,
}

impl TestApp {
    /// Create a new test app with an isolated temporary data directory.
    ///
    /// The server is configured with:
    /// - LLM disabled (no external API calls)
    /// - Random high port (irrelevant for oneshot tests, but set for consistency)
    /// - Dashboard open disabled
    /// - Bind to 127.0.0.1
    pub async fn new() -> Self {
        // Seam 11 + follow-up: install the in-memory mock keyring
        // BEFORE any zp-keys code runs. Idempotent. Sets
        // ZP_KEYCHAIN_TEST_NAMESPACE=1 internally as defense in depth.
        // Eliminates the macOS Keychain prompt that fires on every
        // cargo rebuild and the silent-replacement-failure pattern
        // where the kernel rejects writes from a re-signed test binary.
        zp_keys::test_helpers::install_mock_keyring();

        let temp_dir = tempfile::TempDir::new().expect("failed to create temp dir");
        let data_dir = temp_dir.path().join("data");
        std::fs::create_dir_all(&data_dir).expect("failed to create data dir");

        // Create a minimal home directory structure with canon permissions (0700)
        // so enforce_canon_permissions() doesn't process::exit(1) the test runner.
        let home_dir = temp_dir.path().to_path_buf();
        let keys_dir = home_dir.join("keys");
        std::fs::create_dir_all(&keys_dir).expect("failed to create keys dir");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&home_dir, std::fs::Permissions::from_mode(0o700))
                .expect("failed to chmod home_dir");
            std::fs::set_permissions(&keys_dir, std::fs::Permissions::from_mode(0o700))
                .expect("failed to chmod keys_dir");
        }

        let config = zp_server::ServerConfig {
            bind_addr: "127.0.0.1".to_string(),
            port: 0, // unused for oneshot tests
            data_dir: data_dir.to_string_lossy().to_string(),
            home_dir,
            open_dashboard: false,
            llm_enabled: false,
            // Inference is off for hardening tests, so these are inert — but
            // they are stated rather than defaulted so that a future change to
            // the substrate's model election cannot silently alter what these
            // tests exercise.
            llm_provider: "ollama".to_string(),
            llm_model: "test-model".to_string(),
            llm_escalation_model: String::new(),
            llm_supports_tools: false,
            operator_name: "hardening-test".to_string(),
            bridge_dir: None,
            officers_enabled: false,
            officers_sweep_interval_secs: 900,
            officers_steward_enabled: true,
            officers_cleo_enabled: true,
            officers_forge_enabled: false,
            officers_sentinel_enabled: false,
            officers_aegis_enabled: false,
            cartographer_enabled: false,
            regent_enabled: false,
            regent_inference_endpoint: zp_config::REGENT_INFERENCE_ENDPOINT_SENTINEL.to_string(),
            // HARNESS-SEAM S4 unification (2026-09-01): these are inert
            // (regent_enabled: false, above) and deliberately distinct from
            // both the real ZpConfig default and any operator-set value, for
            // the same reason llm_model uses "test-model" rather than a real
            // model name above -- this fixture is explicitly, permanently
            // exempted from the S4 discipline pin (see its doc comment).
            regent_reasoning_model: "test-reasoning-model".to_string(),
            regent_routing_model: "test-routing-model".to_string(),
            regent_loop_interval_secs: 60,
            regent_display_name: "Regent".to_string(),
            acknowledged_listeners: Vec::new(),
            deployment: Default::default(),
            regent_inference_api_key: None,
        };

        let state = zp_server::AppState::init(&config).await;

        // Bootstrap mode: AppState::init opens the audit store read-only when
        // no genesis.json is present in the temp home dir. HTTP handlers call
        // emit_tool_receipt / emit_delegation_receipt which silently return None
        // on a read-only store — chain never grows and gate prereq checks see an
        // empty store. Swap to a writable unsigned store here so the full HTTP
        // → gate → chain path is exercisable without a sovereignty ceremony.
        // Same pattern as GateHarness in tests/receipt_lifecycle.rs.
        {
            let writable_db = data_dir.join("audit-writable.db");
            let writable = zp_audit::AuditStore::open_unsigned(&writable_db)
                .expect("writable unsigned audit store");
            *state.0.audit_store.lock().unwrap() = writable;
            // Since 2026-11-13 the read paths (audit entries, lease prereq,
            // verify) go through `audit_reader`, a second read-only
            // connection. Left on the original file it reads an empty chain
            // while the writer fills this one — every stress assertion then
            // sees count=0 and every gate call denies. Same file, both ways.
            let reader = zp_audit::AuditStore::open_readonly(&writable_db)
                .expect("read-only view of the writable store");
            *state.0.audit_reader.lock().unwrap() = reader;
        }

        let session_token = state.session_token();
        let router = zp_server::build_app(state, &config);

        Self {
            router,
            config,
            session_token,
            _temp_dir: temp_dir,
        }
    }

    /// Send an HTTP request through the router and return the response.
    ///
    /// This is the core test primitive. Each call clones the router (Axum
    /// routers are cheaply cloneable) and sends one request through it.
    pub async fn request(&self, req: Request<Body>) -> Response<Body> {
        self.router
            .clone()
            .oneshot(req)
            .await
            .expect("oneshot request failed")
    }

    /// Convenience: GET a path, return status code + JSON body.
    pub async fn get(&self, path: &str) -> (StatusCode, serde_json::Value) {
        let req = Request::builder()
            .method("GET")
            .uri(path)
            .body(Body::empty())
            .unwrap();
        let resp = self.request(req).await;
        let status = resp.status();
        let body = collect_body(resp).await;
        let json = serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null);
        (status, json)
    }

    /// Convenience: POST JSON to a path, return status code + JSON body.
    pub async fn post_json(
        &self,
        path: &str,
        payload: serde_json::Value,
    ) -> (StatusCode, serde_json::Value) {
        let req = Request::builder()
            .method("POST")
            .uri(path)
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_vec(&payload).unwrap()))
            .unwrap();
        let resp = self.request(req).await;
        let status = resp.status();
        let body = collect_body(resp).await;
        let json = serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null);
        (status, json)
    }

    /// Convenience: POST JSON with Authorization header.
    pub async fn post_json_authed(
        &self,
        path: &str,
        payload: serde_json::Value,
        token: &str,
    ) -> (StatusCode, serde_json::Value) {
        let req = Request::builder()
            .method("POST")
            .uri(path)
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {}", token))
            .body(Body::from(serde_json::to_vec(&payload).unwrap()))
            .unwrap();
        let resp = self.request(req).await;
        let status = resp.status();
        let body = collect_body(resp).await;
        let json = serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null);
        (status, json)
    }

    /// Convenience: GET with Authorization header.
    pub async fn get_authed(&self, path: &str, token: &str) -> (StatusCode, serde_json::Value) {
        let req = Request::builder()
            .method("GET")
            .uri(path)
            .header("authorization", format!("Bearer {}", token))
            .body(Body::empty())
            .unwrap();
        let resp = self.request(req).await;
        let status = resp.status();
        let body = collect_body(resp).await;
        let json = serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null);
        (status, json)
    }
}

/// A test server with a real TCP listener for WebSocket tests.
///
/// WebSocket upgrades require a real HTTP connection, so these tests
/// bind to a random port on localhost and connect via tokio-tungstenite.
pub struct TestServer {
    pub addr: SocketAddr,
    pub config: zp_server::ServerConfig,
    pub session_token: String,
    _temp_dir: tempfile::TempDir,
    _server_handle: tokio::task::JoinHandle<()>,
}

impl TestServer {
    /// Boot a real server on a random port. Returns once the listener is ready.
    pub async fn new() -> Self {
        // Seam 11 + follow-up: install the in-memory mock keyring
        // BEFORE any zp-keys code runs. Idempotent. Sets
        // ZP_KEYCHAIN_TEST_NAMESPACE=1 internally as defense in depth.
        // Eliminates the macOS Keychain prompt that fires on every
        // cargo rebuild and the silent-replacement-failure pattern
        // where the kernel rejects writes from a re-signed test binary.
        zp_keys::test_helpers::install_mock_keyring();

        let temp_dir = tempfile::TempDir::new().expect("failed to create temp dir");
        let data_dir = temp_dir.path().join("data");
        std::fs::create_dir_all(&data_dir).expect("failed to create data dir");

        let home_dir = temp_dir.path().to_path_buf();
        let keys_dir = home_dir.join("keys");
        std::fs::create_dir_all(&keys_dir).expect("failed to create keys dir");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&home_dir, std::fs::Permissions::from_mode(0o700))
                .expect("failed to chmod home_dir");
            std::fs::set_permissions(&keys_dir, std::fs::Permissions::from_mode(0o700))
                .expect("failed to chmod keys_dir");
        }

        // Bind to port 0 to get a random available port
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("failed to bind");
        let addr = listener.local_addr().expect("failed to get local addr");

        let config = zp_server::ServerConfig {
            bind_addr: "127.0.0.1".to_string(),
            port: addr.port(),
            data_dir: data_dir.to_string_lossy().to_string(),
            home_dir,
            open_dashboard: false,
            llm_enabled: false,
            // Inference is off for hardening tests, so these are inert — but
            // they are stated rather than defaulted so that a future change to
            // the substrate's model election cannot silently alter what these
            // tests exercise.
            llm_provider: "ollama".to_string(),
            llm_model: "test-model".to_string(),
            llm_escalation_model: String::new(),
            llm_supports_tools: false,
            operator_name: "hardening-test".to_string(),
            bridge_dir: None,
            officers_enabled: false,
            officers_sweep_interval_secs: 900,
            officers_steward_enabled: true,
            officers_cleo_enabled: true,
            officers_forge_enabled: false,
            officers_sentinel_enabled: false,
            officers_aegis_enabled: false,
            cartographer_enabled: false,
            regent_enabled: false,
            regent_inference_endpoint: zp_config::REGENT_INFERENCE_ENDPOINT_SENTINEL.to_string(),
            // HARNESS-SEAM S4 unification (2026-09-01): these are inert
            // (regent_enabled: false, above) and deliberately distinct from
            // both the real ZpConfig default and any operator-set value, for
            // the same reason llm_model uses "test-model" rather than a real
            // model name above -- this fixture is explicitly, permanently
            // exempted from the S4 discipline pin (see its doc comment).
            regent_reasoning_model: "test-reasoning-model".to_string(),
            regent_routing_model: "test-routing-model".to_string(),
            regent_loop_interval_secs: 60,
            regent_display_name: "Regent".to_string(),
            acknowledged_listeners: Vec::new(),
            deployment: Default::default(),
            regent_inference_api_key: None,
        };

        let state = zp_server::AppState::init(&config).await;
        let session_token = state.session_token();
        let app = zp_server::build_app(state, &config);

        let server_handle = tokio::spawn(async move {
            axum::serve(listener, app).await.ok();
        });

        Self {
            addr,
            config,
            session_token,
            _temp_dir: temp_dir,
            _server_handle: server_handle,
        }
    }

    /// Base URL for HTTP requests (e.g., "http://127.0.0.1:12345").
    pub fn base_url(&self) -> String {
        format!("http://{}", self.addr)
    }

    /// WebSocket URL (e.g., "ws://127.0.0.1:12345/ws/exec").
    pub fn ws_url(&self, path: &str) -> String {
        format!("ws://{}{}?token={}", self.addr, path, self.session_token)
    }
}

/// Collect a response body into bytes.
async fn collect_body(resp: Response<Body>) -> Vec<u8> {
    use http_body_util::BodyExt;
    let body = resp.into_body();
    let collected = body.collect().await.expect("failed to collect body");
    collected.to_bytes().to_vec()
}
