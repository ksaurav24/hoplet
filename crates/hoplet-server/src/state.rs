use std::{
    path::PathBuf,
    str::FromStr,
    sync::{Arc, RwLock},
    time::{Duration, Instant},
};

use anyhow::{Context, Result};
use hoplet_api::{ServerMode, TailscaleInfo};
use sqlx::{
    SqlitePool,
    sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous},
};

use crate::{
    crypto::Vault,
    deploy::Deployer,
    events::EventBus,
    proxy::Proxy,
    runtime::{EngineInfo, Runtime},
};

#[derive(Debug, Clone)]
pub struct SystemSnapshot {
    pub engine: Option<EngineInfo>,
    pub proxy_ready: bool,
    pub cpu_percent: f32,
    pub memory_used: u64,
    pub memory_total: u64,
    pub disk_used: u64,
    pub disk_total: u64,
    pub sampled_at: Instant,
}

#[derive(Debug, Clone)]
pub struct NetworkSnapshot {
    pub public_ip: Option<String>,
    pub lan_addresses: Vec<String>,
    pub tailscale: Option<TailscaleInfo>,
    pub sampled_at: Instant,
}

#[derive(Debug, Clone, Default)]
pub struct ProxySyncStatus {
    /// Counts from the configuration accepted on the most recent successful sync.
    pub applied_routes: std::sync::Arc<std::collections::HashMap<String, u32>>,
    pub last_sync_ok: Option<bool>,
    pub last_sync_error: Option<String>,
    pub last_sync_at: Option<String>,
}

/// Process-local in-memory caches for expensive host, engine, proxy, and
/// network probes so frequent dashboard polling never blocks on live I/O.
#[derive(Default)]
pub struct RuntimeCaches {
    pub system: RwLock<Option<SystemSnapshot>>,
    pub system_refresh: tokio::sync::Mutex<()>,
    pub network: RwLock<Option<NetworkSnapshot>>,
    pub network_refresh: tokio::sync::Mutex<()>,
    pub proxy_refresh: tokio::sync::Mutex<()>,
    pub proxy_sync: RwLock<ProxySyncStatus>,
    /// Bounded ring of recent portable snapshot restore reports (org_id, report)
    /// for polling asynchronous database dump and app deploy outcomes.
    pub snapshot_restores:
        RwLock<std::collections::VecDeque<(String, hoplet_api::SnapshotRestoreReport)>>,
    /// Concurrency limiter for remote MCP (`/mcp`) tool executions.
    pub mcp_limiter: crate::routes::mcp_http::McpLimiter,
    /// Wakes the off-site copier when there is something new to do.
    pub offsite_wake: tokio::sync::Notify,
}

impl RuntimeCaches {
    pub fn record_proxy_sync_ok(&self, routes: std::collections::HashMap<String, u32>) {
        let mut guard = self.proxy_sync.write().unwrap_or_else(|p| p.into_inner());
        guard.applied_routes = std::sync::Arc::new(routes);
        guard.last_sync_ok = Some(true);
        guard.last_sync_error = None;
        guard.last_sync_at = Some(now());
    }

    pub fn record_proxy_sync_err(&self, err: impl Into<String>) {
        let mut guard = self.proxy_sync.write().unwrap_or_else(|p| p.into_inner());
        guard.last_sync_ok = Some(false);
        guard.last_sync_error = Some(err.into());
        guard.last_sync_at = Some(now());
    }

    pub fn proxy_sync_status(&self) -> ProxySyncStatus {
        self.proxy_sync
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }
}

#[derive(Debug, Clone)]
pub struct Config {
    pub data_dir: PathBuf,
    /// Mark the session cookie `Secure`. On when the dashboard is served over HTTPS.
    pub secure_cookies: bool,
    /// GitHub API base, no trailing slash.
    pub github_api: String,
    /// GitHub web base, no trailing slash.
    pub github_web: String,
    /// Seconds between branch polls; 0 turns polling off.
    pub poll_interval: u64,
    /// Allow alert webhooks to connect to loopback/private/link-local addresses.
    pub allow_private_alerts: bool,
    /// Allow Git clone and poller to connect to loopback/private/link-local addresses.
    pub allow_private_git: bool,
    /// Allow backup storage on loopback and link-local addresses.
    pub allow_local_storage: bool,
    /// Serve the interactive Scalar API docs at `/api/docs` (authenticated).
    pub enable_api_docs: bool,
    /// `full` serves the embedded dashboard alongside the API; `headless` serves the API only.
    pub mode: ServerMode,
    /// Loopback port Hoplet itself listens on (used for activator and Caddy TLS ask callbacks).
    pub listen_port: u16,
}

#[derive(Clone)]
pub struct AppState {
    pub db: SqlitePool,
    pub vault: Vault,
    pub config: Arc<Config>,
    pub runtime: Arc<dyn Runtime>,
    pub proxy: Arc<dyn Proxy>,
    pub deploys: Arc<Deployer>,
    /// Who may open the dashboard; see `access::guard`.
    pub access: crate::access::DashboardAccess,
    pub caches: Arc<RuntimeCaches>,
    /// Process-local org-scoped event bus for `GET /api/v1/events`.
    pub events: Arc<EventBus>,
    /// Process-local zero-DB-write idle tracker & single-flight wake coordinator.
    pub idle: Arc<crate::activator::IdleTracker>,
}

pub async fn open_db(url: &str) -> Result<SqlitePool> {
    let opts = SqliteConnectOptions::from_str(url)?
        .create_if_missing(true)
        .foreign_keys(true)
        .journal_mode(SqliteJournalMode::Wal)
        .synchronous(SqliteSynchronous::Normal)
        .busy_timeout(Duration::from_secs(5))
        .pragma("cache_size", "-16000")
        .pragma("mmap_size", "67108864");
    let pool = SqlitePoolOptions::new()
        .max_connections(8)
        .connect_with(opts)
        .await
        .with_context(|| format!("opening database {url}"))?;
    sqlx::migrate!("./migrations")
        .run(&pool)
        .await
        .context("running migrations")?;
    Ok(pool)
}

/// RFC 3339 UTC with millisecond precision. Fixed width, so stored
/// timestamps compare correctly as strings.
pub fn now() -> String {
    ts(time::OffsetDateTime::now_utc())
}

pub fn ts(t: time::OffsetDateTime) -> String {
    hoplet_api::timestamp(t)
}

pub fn new_id() -> String {
    uuid::Uuid::now_v7().to_string()
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;
    use crate::proxy::Route;
    use hoplet_api::DashboardDomain;

    pub const TOKEN: &str = "hoplet_test_device";

    #[derive(Default)]
    pub struct RecordingProxy(pub std::sync::Mutex<Vec<Route>>);

    #[async_trait::async_trait]
    impl Proxy for RecordingProxy {
        async fn ready(&self) -> bool {
            true
        }

        async fn apply(
            &self,
            routes: &[Route],
            _: Option<&DashboardDomain>,
            _: &[String],
        ) -> Result<()> {
            *self.0.lock().unwrap() = routes.to_vec();
            Ok(())
        }

        fn ports(&self) -> (u16, u16) {
            (80, 443)
        }
    }

    pub async fn test_state() -> (tempfile::TempDir, AppState, Arc<RecordingProxy>) {
        let dir = tempfile::tempdir().unwrap();
        let db = open_db(&format!(
            "sqlite://{}",
            dir.path().join("hoplet.db").display()
        ))
        .await
        .unwrap();
        sqlx::raw_sql(
            "INSERT INTO organizations (id, name, slug) VALUES ('org', 'Acme', 'acme');
             INSERT INTO projects (id, org_id, name, slug) VALUES ('project', 'org', 'Demo', 'demo');
             INSERT INTO users (id, email, name, password_hash)
                 VALUES ('owner', 'owner@example.test', 'Owner', 'unused');
             INSERT INTO memberships (org_id, user_id, role) VALUES ('org', 'owner', 'owner');",
        )
        .execute(&db).await.unwrap();
        sqlx::query(
            "INSERT INTO api_tokens (id, org_id, user_id, name, token_hash, prefix, role, kind)
             VALUES ('test', 'org', 'owner', 'test', ?, 'hoplet_test', 'owner', 'device')",
        )
        .bind(crate::crypto::hash_token(TOKEN))
        .execute(&db)
        .await
        .unwrap();
        let proxy = Arc::new(RecordingProxy::default());
        let socket = dir.path().join("unused-engine.sock");
        std::fs::File::create(&socket).unwrap();
        let state = AppState {
            db,
            vault: Vault::open(dir.path()).unwrap(),
            runtime: Arc::new(
                crate::runtime::docker::DockerRuntime::connect(socket.to_str()).unwrap(),
            ),
            proxy: proxy.clone(),
            deploys: Arc::new(Deployer::new().unwrap()),
            access: Default::default(),
            caches: Default::default(),
            events: Default::default(),
            idle: Default::default(),
            config: Arc::new(Config {
                data_dir: dir.path().into(),
                secure_cookies: false,
                github_api: "http://127.0.0.1".into(),
                github_web: "https://github.com".into(),
                poll_interval: 0,
                allow_private_alerts: false,
                allow_private_git: false,
                allow_local_storage: false,
                enable_api_docs: false,
                mode: ServerMode::Headless,
                listen_port: 7460,
            }),
        };
        state.access.set_blocked_bridges(Vec::new());
        (dir, state, proxy)
    }

    pub async fn serve(router: axum::Router) -> (String, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        serve_on(listener, router)
    }

    /// Like [`test_state`], but binds `127.0.0.1:0` first and sets `config.listen_port`
    /// so loopback self-calls (such as `/mcp`) hit this test server instead of 7460.
    pub async fn test_state_with_listener() -> (
        tempfile::TempDir,
        AppState,
        Arc<RecordingProxy>,
        tokio::net::TcpListener,
    ) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (dir, mut state, proxy) = test_state().await;
        state.config = Arc::new(Config {
            listen_port: port,
            ..(*state.config).clone()
        });
        (dir, state, proxy, listener)
    }

    pub fn serve_on(
        listener: tokio::net::TcpListener,
        router: axum::Router,
    ) -> (String, tokio::task::JoinHandle<()>) {
        let url = format!("http://{}", listener.local_addr().unwrap());
        let task = tokio::spawn(async move {
            axum::serve(
                listener,
                router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .await
            .unwrap();
        });
        (url, task)
    }
}
