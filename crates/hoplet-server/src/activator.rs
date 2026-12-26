//! Scale-to-zero (`sleep_after`) idle tracker, sweeper, Caddy access log listener,
//! and single-flight wake activator (`/__hoplet/wake/<app_id>`).

use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::RwLock,
    time::{Duration, Instant},
};

use anyhow::{Context, Result};
use axum::{
    body::Body,
    extract::{ConnectInfo, Path, Request, State},
    http::{HeaderValue, Method, StatusCode, header},
    response::{Html, IntoResponse, Response},
};
use sqlx::Row;
use tokio::{
    io::{AsyncBufReadExt, BufReader},
    sync::watch,
};

use crate::{
    deploy, proxy,
    runtime::ContainerState,
    state::{AppState, now},
};

const SWEEP_INTERVAL: Duration = Duration::from_secs(30);
const WAKE_TIMEOUT: Duration = Duration::from_secs(30);
const BROWSER_HOLD_MS: u64 = 800;
const RECENTLY_WOKE_GRACE: Duration = Duration::from_secs(15);

/// Internal header injected by Caddy's `WakeActivator` route and verified on loopback.
pub const WAKE_SECRET_HEADER: &str = "x-hoplet-wake-secret";
/// Optional internal header carrying a per-domain container port for wake forwarding.
pub const TARGET_CONTAINER_PORT_HEADER: &str = "x-hoplet-container-port";

type WakeWatchRx = watch::Receiver<Option<std::result::Result<u16, String>>>;

/// Process-local idle tracker with zero DB writes per request and O(apps) memory.
pub struct IdleTracker {
    /// Per-boot secret shared only with host Caddy to authenticate `/__hoplet/wake/*`.
    wake_secret: String,
    /// app_id -> (monotonic last request Instant, RFC3339 wall timestamp)
    last_request: RwLock<HashMap<String, (Instant, String)>>,
    /// lowercase hostname -> sorted list of `(path_prefix, app_id)` (longest prefix first, `/` last)
    host_to_app: RwLock<HashMap<String, Vec<(String, String)>>>,
    /// app_id -> in-flight wake watch receiver (race-free single-flight)
    waking: tokio::sync::Mutex<HashMap<String, WakeWatchRx>>,
    /// app_id -> completion instant so requests already in-flight at Caddy during reload succeed
    recently_woke: RwLock<HashMap<String, Instant>>,
}

impl Default for IdleTracker {
    fn default() -> Self {
        Self {
            wake_secret: crate::crypto::random_token(24),
            last_request: RwLock::new(HashMap::new()),
            host_to_app: RwLock::new(HashMap::new()),
            waking: tokio::sync::Mutex::new(HashMap::new()),
            recently_woke: RwLock::new(HashMap::new()),
        }
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn normalize_path_prefix(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() || trimmed == "/" {
        "/".to_string()
    } else if trimmed.starts_with('/') {
        trimmed.to_string()
    } else {
        format!("/{trimmed}")
    }
}

fn path_matches_prefix(path: &str, prefix: &str) -> bool {
    if prefix.is_empty() || prefix == "/" {
        return true;
    }
    path == prefix
        || path
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with('/'))
}

impl IdleTracker {
    pub fn wake_secret(&self) -> &str {
        &self.wake_secret
    }

    pub fn verify_wake_secret(&self, candidate: &str) -> bool {
        !self.wake_secret.is_empty()
            && constant_time_eq(self.wake_secret.as_bytes(), candidate.as_bytes())
    }

    pub fn record_app_hit(&self, app_id: &str) {
        self.last_request
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .insert(app_id.to_string(), (Instant::now(), now()));
    }

    pub fn record_host_hit(&self, host: &str, uri: &str) {
        let lower = host
            .split(':')
            .next()
            .unwrap_or(host)
            .trim()
            .to_ascii_lowercase();
        let req_path = uri.split('?').next().unwrap_or("/");
        let req_path = if req_path.is_empty() { "/" } else { req_path };
        let app_id = {
            let guard = self.host_to_app.read().unwrap_or_else(|p| p.into_inner());
            guard.get(&lower).and_then(|entries| {
                entries
                    .iter()
                    .find(|(prefix, _)| path_matches_prefix(req_path, prefix))
                    .map(|(_, id)| id.clone())
            })
        };
        if let Some(id) = app_id {
            self.record_app_hit(&id);
        }
    }

    pub fn update_host_map(&self, mut map: HashMap<String, Vec<(String, String)>>) {
        for entries in map.values_mut() {
            for (prefix, _) in entries.iter_mut() {
                *prefix = normalize_path_prefix(prefix);
            }
            entries.sort_by(|a, b| {
                let a_root = a.0 == "/";
                let b_root = b.0 == "/";
                a_root
                    .cmp(&b_root)
                    .then_with(|| b.0.len().cmp(&a.0.len()))
                    .then_with(|| a.0.cmp(&b.0))
            });
            entries.dedup();
        }
        *self.host_to_app.write().unwrap_or_else(|p| p.into_inner()) = map;
    }

    pub fn idle_for(&self, app_id: &str) -> Option<Duration> {
        self.last_request
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .get(app_id)
            .map(|(t, _)| t.elapsed())
    }

    pub fn last_request_at(&self, app_id: &str) -> Option<String> {
        self.last_request
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .get(app_id)
            .map(|(_, ts)| ts.clone())
    }

    pub fn mark_recently_woke(&self, app_id: &str) {
        let mut guard = self
            .recently_woke
            .write()
            .unwrap_or_else(|p| p.into_inner());
        let now_inst = Instant::now();
        guard.retain(|_, t| now_inst.saturating_duration_since(*t) < RECENTLY_WOKE_GRACE);
        guard.insert(app_id.to_string(), now_inst);
    }

    pub async fn is_waking_or_recently_woke(&self, app_id: &str) -> bool {
        if self.waking.lock().await.contains_key(app_id) {
            return true;
        }
        let guard = self.recently_woke.read().unwrap_or_else(|p| p.into_inner());
        guard
            .get(app_id)
            .is_some_and(|t| t.elapsed() < RECENTLY_WOKE_GRACE)
    }
}

/// Bind an ephemeral loopback TCP listener for Caddy JSON access logs.
///
/// Loopback TCP works seamlessly with containerized Caddy (`--network host`)
/// without needing bind mounts or socket permission changes under `data_dir`.
pub async fn bind_access_log_listener() -> Option<(tokio::net::TcpListener, SocketAddr)> {
    match tokio::net::TcpListener::bind("127.0.0.1:0").await {
        Ok(listener) => match listener.local_addr() {
            Ok(addr) => Some((listener, addr)),
            Err(e) => {
                tracing::debug!(error = %e, "could not read caddy access log listener addr");
                None
            }
        },
        Err(e) => {
            tracing::debug!(error = %e, "could not bind caddy access log listener");
            None
        }
    }
}

/// Listen on `listener` for Caddy JSON access logs and record idle hits.
pub async fn access_log_listener(listener: tokio::net::TcpListener, state: AppState) {
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            tokio::time::sleep(Duration::from_millis(250)).await;
            continue;
        };
        let idle = state.idle.clone();
        tokio::spawn(async move {
            let mut lines = BufReader::new(stream).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(&line)
                    && let Some(req) = v.get("request")
                    && let Some(host) = req.get("host").and_then(|h| h.as_str())
                {
                    let uri = req.get("uri").and_then(|u| u.as_str()).unwrap_or("/");
                    idle.record_host_hit(host, uri);
                }
            }
        });
    }
}

/// Every 30 seconds, stop running non-static, non-Compose apps that have been idle longer than
/// `sleep_after_secs` and have no sibling worker (`from_service`).
pub async fn idle_sweeper(state: AppState) {
    loop {
        tokio::time::sleep(SWEEP_INTERVAL).await;
        if let Err(e) = sweep_once(&state).await {
            tracing::warn!(error = %format!("{e:#}"), "idle sweeper tick failed");
        }
    }
}

pub async fn sweep_once(state: &AppState) -> Result<usize> {
    let rows = sqlx::query(
        "SELECT a.id, a.org_id, a.slug, a.project_id, a.sleep_after_secs, a.updated_at,
                d.id AS deployment_id, d.container_id
           FROM apps a
           JOIN deployments d ON d.id = a.current_deployment_id
          WHERE a.status = 'running'
            AND a.sleeping = 0
            AND a.service_kind = 'server'
            AND a.build_type != 'compose'
            AND a.sleep_after_secs IS NOT NULL
            AND a.sleep_after_secs > 0
            AND d.container_id IS NOT NULL
            AND NOT EXISTS (
                SELECT 1 FROM apps w
                 WHERE w.project_id = a.project_id
                   AND w.from_service = a.name
                   AND w.status = 'running'
            )",
    )
    .fetch_all(&state.db)
    .await?;

    let mut put_to_sleep = 0usize;
    for r in rows {
        let app_id: String = r.get("id");
        let org_id: String = r.get("org_id");
        let slug: String = r.get("slug");
        let dep_id: String = r.get("deployment_id");
        let sleep_after = u64::try_from(r.get::<i64, _>("sleep_after_secs")).unwrap_or(0);
        if sleep_after == 0 {
            continue;
        }
        let cid: String = r.get("container_id");
        let idle = match state.idle.idle_for(&app_id) {
            Some(d) => d,
            None => {
                // Fall back to `updated_at` when no request has hit since server start.
                let updated: String = r.get("updated_at");
                hoplet_api::parse_timestamp(&updated)
                    .ok()
                    .and_then(|dt| (time::OffsetDateTime::now_utc() - dt).try_into().ok())
                    .unwrap_or_default()
            }
        };
        if idle < Duration::from_secs(sleep_after) {
            continue;
        }

        // Stop (not remove!) so wake is fast (< 1.5s).
        if let Err(e) = state.runtime.stop(&cid, 10).await {
            tracing::warn!(app = %slug, error = %format!("{e:#}"), "stopping idle container");
            continue;
        }
        let flushed_last_req = state.idle.last_request_at(&app_id);
        if let Some(ts) = flushed_last_req {
            sqlx::query("UPDATE apps SET sleeping = 1, last_request_at = ? WHERE id = ?")
                .bind(ts)
                .bind(&app_id)
                .execute(&state.db)
                .await?;
        } else {
            sqlx::query(
                "UPDATE apps SET sleeping = 1, last_request_at = COALESCE(last_request_at, ?) WHERE id = ?",
            )
            .bind(now())
            .bind(&app_id)
            .execute(&state.db)
            .await?;
        }
        state.events.publish(
            org_id,
            "app.slept",
            format!("Slept {slug}"),
            None,
            Some(app_id.clone()),
            Some(dep_id),
            Some("sleeping".into()),
        );
        tracing::info!(app = %slug, idle_secs = idle.as_secs(), "put idle app to sleep");
        put_to_sleep += 1;
    }

    if put_to_sleep > 0 {
        let _ = proxy::sync(state).await;
    }
    Ok(put_to_sleep)
}

/// Wake a sleeping app with race-free single-flight deduplication and return its loopback `host_port`.
pub async fn wake_app(state: &AppState, app_id: &str) -> Result<u16> {
    enum Role {
        Leader(watch::Sender<Option<std::result::Result<u16, String>>>),
        Follower(WakeWatchRx),
    }

    let role = {
        let mut map = state.idle.waking.lock().await;
        if let Some(existing_rx) = map.get(app_id) {
            Role::Follower(existing_rx.clone())
        } else {
            let (tx, rx) = watch::channel(None);
            map.insert(app_id.to_string(), rx);
            Role::Leader(tx)
        }
    };

    match role {
        Role::Follower(mut rx) => {
            let waited = tokio::time::timeout(WAKE_TIMEOUT, async {
                rx.wait_for(|v| v.is_some())
                    .await
                    .ok()
                    .and_then(|guard| guard.clone())
            })
            .await;
            match waited {
                Ok(Some(Ok(port))) => Ok(port),
                Ok(Some(Err(msg))) => anyhow::bail!("{msg}"),
                Ok(None) => current_host_port(state, app_id).await,
                Err(_) => anyhow::bail!("app did not finish waking in time"),
            }
        }
        Role::Leader(tx) => {
            let res = wake_app_inner(state, app_id).await;
            let broadcast = match &res {
                Ok(port) => Ok(*port),
                Err(e) => Err(format!("{e:#}")),
            };
            {
                let mut map = state.idle.waking.lock().await;
                map.remove(app_id);
            }
            let _ = tx.send(Some(broadcast));
            res
        }
    }
}

async fn wake_app_inner(state: &AppState, app_id: &str) -> Result<u16> {
    let row = sqlx::query(
        "SELECT a.port, a.health_path, a.sleeping, a.org_id, a.slug,
                d.id AS deployment_id, d.container_id, d.host_port
           FROM apps a
           JOIN deployments d ON d.id = a.current_deployment_id
          WHERE a.id = ?",
    )
    .bind(app_id)
    .fetch_optional(&state.db)
    .await?
    .context("app has no active deployment to wake")?;

    let dep_id: String = row.get("deployment_id");
    let cid: String = row
        .get::<Option<String>, _>("container_id")
        .context("deployment has no container")?;
    let port = u16::try_from(row.get::<i64, _>("port")).unwrap_or(3000);
    let health_path: Option<String> = row.get("health_path");
    let org_id: String = row.get("org_id");
    let slug: String = row.get("slug");

    // Start the stopped container.
    let health = state.runtime.health(&cid).await?;
    let needs_start = !matches!(
        health.as_ref().map(|h| &h.state),
        Some(ContainerState::Running)
    );
    if needs_start {
        state
            .runtime
            .start(&cid)
            .await
            .context("starting sleeping container")?;
    }

    let after = state
        .runtime
        .health(&cid)
        .await?
        .context("container missing after wake")?;
    let host_port = after
        .host_port
        .or_else(|| {
            row.get::<Option<i64>, _>("host_port")
                .and_then(|p| u16::try_from(p).ok())
        })
        .context("container has no published loopback port")?;

    // Wait for health before routing traffic.
    let (tx, _rx) = tokio::sync::mpsc::channel(32);
    let sink = crate::runtime::LogSink::new(tx);
    let started = crate::runtime::Started {
        id: cid.clone(),
        host_port,
    };
    deploy::wait_container_healthy(state, &started, port, health_path.as_deref(), &sink).await?;

    sqlx::query("UPDATE deployments SET host_port = ? WHERE id = ?")
        .bind(i64::from(host_port))
        .bind(&dep_id)
        .execute(&state.db)
        .await?;
    sqlx::query("UPDATE apps SET sleeping = 0, last_request_at = ?, updated_at = ? WHERE id = ?")
        .bind(now())
        .bind(now())
        .bind(app_id)
        .execute(&state.db)
        .await?;

    state.idle.record_app_hit(app_id);
    state.idle.mark_recently_woke(app_id);
    let _ = proxy::sync(state).await;
    state.events.publish(
        org_id,
        "app.woke",
        format!("Woke {slug}"),
        None,
        Some(app_id.to_string()),
        Some(dep_id),
        Some("running".into()),
    );
    Ok(host_port)
}

async fn current_host_port(state: &AppState, app_id: &str) -> Result<u16> {
    let port: Option<i64> = sqlx::query_scalar(
        "SELECT d.host_port FROM apps a JOIN deployments d ON d.id = a.current_deployment_id
          WHERE a.id = ? AND a.sleeping = 0",
    )
    .bind(app_id)
    .fetch_optional(&state.db)
    .await?
    .flatten();
    port.and_then(|p| u16::try_from(p).ok())
        .ok_or_else(|| anyhow::anyhow!("app did not finish waking in time"))
}

const WAKING_HTML: &str = r#"<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Waking up…</title>
  <style>
    body { font-family: system-ui, -apple-system, sans-serif; background: #141413; color: #f4f3ef;
           display: grid; place-items: center; min-height: 100vh; margin: 0; }
    .card { text-align: center; padding: 2rem; max-width: 24rem; border: 1px solid #2b2a27; border-radius: 12px; }
    .dot { display: inline-block; width: 10px; height: 10px; border-radius: 50%; background: #10b981;
           margin-right: 8px; animation: pulse 1.2s infinite; }
    .dot.fail { background: #ef4444; animation: none; }
    @keyframes pulse { 0%,100% { opacity: 1; } 50% { opacity: .35; } }
    p { color: #a19e96; font-size: 0.9rem; margin: 0.5rem 0 0; }
    button { margin-top: 1rem; padding: 0.5rem 1rem; border-radius: 8px; border: 1px solid #3f3d38;
             background: #23221f; color: #f4f3ef; font: inherit; font-size: 0.875rem; cursor: pointer; }
    button:hover { background: #2d2c28; }
    [hidden] { display: none !important; }
  </style>
</head>
<body>
  <div class="card">
    <div><span id="dot" class="dot"></span><strong id="title">Waking up…</strong></div>
    <p id="msg">This app scaled to zero while idle. Retrying automatically.</p>
    <button id="retry" type="button" hidden>Retry now</button>
    <noscript><p>JavaScript is disabled. Reload this page in a few seconds.</p></noscript>
  </div>
  <script>
    (function () {
      var KEY = 'hoplet_wake_state:' + location.pathname;
      var MAX_ATTEMPTS = 15;
      var WINDOW_MS = 45000;
      var now = Date.now();
      var state = { count: 0, started: now };
      try {
        var raw = sessionStorage.getItem(KEY);
        if (raw) {
          var parsed = JSON.parse(raw);
          if (parsed && now - parsed.started < WINDOW_MS) state = parsed;
        }
      } catch (_) {}
      var btn = document.getElementById('retry');
      btn.addEventListener('click', function () {
        try { sessionStorage.removeItem(KEY); } catch (_) {}
        location.reload();
      });
      if (state.count >= MAX_ATTEMPTS) {
        document.getElementById('dot').className = 'dot fail';
        document.getElementById('title').textContent = 'App did not wake in time';
        document.getElementById('msg').textContent = 'The app took longer than 30 seconds to start. Check logs or retry.';
        btn.hidden = false;
        return;
      }
      state.count += 1;
      try { sessionStorage.setItem(KEY, JSON.stringify(state)); } catch (_) {}
      setTimeout(function () { location.reload(); }, 2000);
    })();
  </script>
</body>
</html>"#;

/// Axum handler mounted at `/__hoplet/wake/{app_id}` and `/__hoplet/wake/{app_id}/{*rest}`.
pub async fn wake_proxy_root(
    State(state): State<AppState>,
    Path(app_id): Path<String>,
    req: Request,
) -> Response {
    handle_wake_proxy(state, app_id, String::new(), req).await
}

pub async fn wake_proxy_path(
    State(state): State<AppState>,
    Path((app_id, rest)): Path<(String, String)>,
    req: Request,
) -> Response {
    handle_wake_proxy(state, app_id, rest, req).await
}

/// Checks whether a request to `/__hoplet/wake/*` came directly from local Caddy with our per-boot secret.
pub fn is_authorized_wake_request(state: &AppState, req: &Request) -> bool {
    let is_loopback = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .is_some_and(|c| c.0.ip().is_loopback());
    if !is_loopback {
        return false;
    }
    req.headers()
        .get(WAKE_SECRET_HEADER)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|s| state.idle.verify_wake_secret(s))
}

async fn resolve_wake_target_port(
    state: &AppState,
    app_id: &str,
    primary_host_port: u16,
    requested_container_port: Option<u16>,
) -> Option<u16> {
    let Some(cport) = requested_container_port else {
        return Some(primary_host_port);
    };
    let row = sqlx::query(
        "SELECT a.port, d.container_id
           FROM apps a
           JOIN deployments d ON d.id = a.current_deployment_id
          WHERE a.id = ?",
    )
    .bind(app_id)
    .fetch_optional(&state.db)
    .await
    .ok()
    .flatten();
    let r = row?;
    let app_port = u16::try_from(r.get::<i64, _>("port")).unwrap_or(0);
    if cport == app_port {
        return Some(primary_host_port);
    }
    let cid = r.get::<Option<String>, _>("container_id")?;
    state
        .runtime
        .published_port_once(&cid, cport)
        .await
        .ok()
        .flatten()
}

async fn handle_wake_proxy(
    state: AppState,
    app_id: String,
    rest: String,
    req: Request,
) -> Response {
    // Defense in depth: only host Caddy over loopback with our per-boot wake secret may call this.
    if !is_authorized_wake_request(&state, &req) {
        return (StatusCode::FORBIDDEN, "Wake activator is internal only.").into_response();
    }

    // Only allow waking/proxying apps that are actually sleeping or mid-wake.
    let sleeping_row: Option<i64> =
        sqlx::query_scalar("SELECT sleeping FROM apps WHERE id = ? AND status = 'running'")
            .bind(&app_id)
            .fetch_optional(&state.db)
            .await
            .ok()
            .flatten();
    let is_sleeping = sleeping_row == Some(1);
    if !is_sleeping && !state.idle.is_waking_or_recently_woke(&app_id).await {
        return (StatusCode::FORBIDDEN, "App is not sleeping.").into_response();
    }

    let requested_container_port = req
        .headers()
        .get(TARGET_CONTAINER_PORT_HEADER)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<u16>().ok())
        .filter(|&p| p > 0);

    // Only serve the auto-reloading HTML waiting card for safe browser GET/HEAD navigations so
    // POST/PUT/PATCH/DELETE payloads are never lost or converted to GET.
    let wants_html = matches!(*req.method(), Method::GET | Method::HEAD)
        && req
            .headers()
            .get(header::ACCEPT)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|a| a.contains("text/html"));

    let st_clone = state.clone();
    let id_clone = app_id.clone();
    let wake_task = tokio::spawn(async move { wake_app(&st_clone, &id_clone).await });

    let primary_port = if wants_html {
        // Hold browser request up to 800 ms; if still waking, show bounded auto-retry page.
        match tokio::time::timeout(Duration::from_millis(BROWSER_HOLD_MS), wake_task).await {
            Ok(Ok(Ok(port))) => port,
            Ok(Ok(Err(e))) => {
                tracing::warn!(app = %app_id, error = %format!("{e:#}"), "wake failed");
                return (
                    StatusCode::SERVICE_UNAVAILABLE,
                    [(header::RETRY_AFTER, HeaderValue::from_static("5"))],
                    "App failed to wake. Retry shortly.",
                )
                    .into_response();
            }
            Ok(Err(_)) => {
                return (StatusCode::SERVICE_UNAVAILABLE, "Wake interrupted").into_response();
            }
            Err(_) => {
                return (
                    StatusCode::SERVICE_UNAVAILABLE,
                    [(header::RETRY_AFTER, HeaderValue::from_static("2"))],
                    Html(WAKING_HTML),
                )
                    .into_response();
            }
        }
    } else {
        match tokio::time::timeout(WAKE_TIMEOUT, wake_task).await {
            Ok(Ok(Ok(port))) => port,
            _ => {
                return (
                    StatusCode::SERVICE_UNAVAILABLE,
                    [(header::RETRY_AFTER, HeaderValue::from_static("5"))],
                    "App is waking up; retry shortly.",
                )
                    .into_response();
            }
        }
    };

    let Some(port) =
        resolve_wake_target_port(&state, &app_id, primary_port, requested_container_port).await
    else {
        return (
            StatusCode::BAD_GATEWAY,
            "Requested app port is unavailable.",
        )
            .into_response();
    };

    // Forward the held request to the newly awake container on 127.0.0.1:<port>,
    // preserving the original `Host` header while stripping internal wake headers.
    let query = req
        .uri()
        .query()
        .map(|q| format!("?{q}"))
        .unwrap_or_default();
    let forward_path = if rest.is_empty() {
        format!("/{query}")
    } else {
        format!("/{rest}{query}")
    };
    let target_url = format!("http://127.0.0.1:{port}{forward_path}");
    let method = req.method().clone();
    let headers = req.headers().clone();
    let body_bytes = match axum::body::to_bytes(req.into_body(), 10 * 1024 * 1024).await {
        Ok(b) => b,
        Err(_) => return StatusCode::PAYLOAD_TOO_LARGE.into_response(),
    };

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap_or_default();
    let mut out_req = client.request(method, &target_url).body(body_bytes);
    for (k, v) in headers.iter() {
        let name = k.as_str();
        if name.eq_ignore_ascii_case(WAKE_SECRET_HEADER)
            || name.eq_ignore_ascii_case(TARGET_CONTAINER_PORT_HEADER)
        {
            continue;
        }
        out_req = out_req.header(k, v);
    }
    match out_req.send().await {
        Ok(resp) => {
            let status = resp.status();
            let resp_headers = resp.headers().clone();
            let bytes = resp.bytes().await.unwrap_or_default();
            let mut builder = Response::builder().status(status);
            for (k, v) in resp_headers.iter() {
                builder = builder.header(k, v);
            }
            builder
                .body(Body::from(bytes))
                .unwrap_or_else(|_| StatusCode::BAD_GATEWAY.into_response())
        }
        Err(e) => {
            tracing::warn!(error = %e, "proxying held request after wake");
            (StatusCode::BAD_GATEWAY, "Upstream unavailable after wake").into_response()
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    use axum::{Router, body::Bytes, extract::Request as AxumRequest, routing::any};
    use hoplet_api::Access;

    use super::*;
    use crate::runtime::{ContainerState, Health};

    struct WakeTestRuntime {
        upstream_port: u16,
        starts: Arc<AtomicUsize>,
        stops: Arc<AtomicUsize>,
    }

    #[async_trait::async_trait]
    impl crate::runtime::Runtime for WakeTestRuntime {
        async fn info(&self) -> anyhow::Result<crate::runtime::EngineInfo> {
            Ok(crate::runtime::EngineInfo {
                name: "docker".into(),
                version: "27.0".into(),
            })
        }
        async fn pull(&self, _: &str, _: &crate::runtime::LogSink) -> anyhow::Result<()> {
            Ok(())
        }
        async fn build(
            &self,
            _: crate::runtime::BuildSpec,
            _: &crate::runtime::LogSink,
        ) -> anyhow::Result<()> {
            Ok(())
        }
        async fn build_plan(
            &self,
            _: crate::runtime::PlanSpec,
            _: &crate::runtime::LogSink,
        ) -> anyhow::Result<()> {
            Ok(())
        }
        async fn run(
            &self,
            _: &crate::runtime::ContainerSpec,
        ) -> anyhow::Result<crate::runtime::Started> {
            anyhow::bail!("unused")
        }
        async fn state(&self, _: &str) -> anyhow::Result<ContainerState> {
            Ok(ContainerState::Running)
        }
        async fn health(&self, _: &str) -> anyhow::Result<Option<Health>> {
            Ok(Some(Health {
                previous_uptime_secs: None,
                state: if self.starts.load(Ordering::SeqCst) > 0 {
                    ContainerState::Running
                } else {
                    ContainerState::Exited(Some(0))
                },
                restart_count: 0,
                oom_killed: false,
                exit_code: Some(0),
                host_port: Some(self.upstream_port),
            }))
        }
        async fn start(&self, _: &str) -> anyhow::Result<()> {
            tokio::time::sleep(Duration::from_millis(30)).await;
            self.starts.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
        async fn stop(&self, _: &str, _: u32) -> anyhow::Result<()> {
            self.stops.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
        async fn remove(&self, _: &str) -> anyhow::Result<()> {
            Ok(())
        }
        fn logs_with(&self, _: &str, _: crate::runtime::LogOptions) -> crate::runtime::LogStream {
            Box::pin(futures_util::stream::empty())
        }
        async fn list_by_label(&self, _: &str, _: &str) -> anyhow::Result<Vec<String>> {
            Ok(vec![])
        }
        async fn remove_volume(&self, _: &str) -> anyhow::Result<()> {
            Ok(())
        }
        async fn remove_network(&self, _: &str) -> anyhow::Result<()> {
            Ok(())
        }
        async fn shell(&self, _: &str, _: u16, _: u16) -> anyhow::Result<crate::runtime::Shell> {
            anyhow::bail!("unused")
        }
        async fn image_id(&self, _: &str) -> anyhow::Result<Option<String>> {
            Ok(None)
        }
        async fn usage(&self, _: &str) -> anyhow::Result<Option<crate::runtime::Usage>> {
            Ok(None)
        }
        async fn resize_shell(&self, _: &str, _: u16, _: u16) -> anyhow::Result<()> {
            Ok(())
        }
        async fn exec(
            &self,
            _: &str,
            _: Vec<String>,
            _: Vec<String>,
            _: Option<crate::runtime::ByteReader>,
            _: crate::runtime::ByteWriter,
        ) -> anyhow::Result<crate::runtime::ExecOutcome> {
            anyhow::bail!("unused")
        }
    }

    #[tokio::test]
    async fn wake_proxy_enforces_secret_sleeping_guard_preserves_host_and_large_post_under_lan_access()
     {
        // Echo upstream returning the Host header, path, and request body length.
        let echo_router = Router::new().fallback(any(|req: AxumRequest| async move {
            let host = req
                .headers()
                .get(header::HOST)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string();
            let leaked_secret = req.headers().contains_key(WAKE_SECRET_HEADER);
            let path = req.uri().path().to_string();
            let body: Bytes = axum::body::to_bytes(req.into_body(), 10 * 1024 * 1024)
                .await
                .unwrap();
            axum::Json(serde_json::json!({
                "host": host,
                "path": path,
                "body_len": body.len(),
                "leaked_secret": leaked_secret,
            }))
        }));
        let echo_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_port = echo_listener.local_addr().unwrap().port();
        let echo_task = tokio::spawn(async move {
            axum::serve(echo_listener, echo_router).await.unwrap();
        });

        let (_dir, mut state, _proxy) = crate::state::test_support::test_state().await;
        let starts = Arc::new(AtomicUsize::new(0));
        let stops = Arc::new(AtomicUsize::new(0));
        state.runtime = Arc::new(WakeTestRuntime {
            upstream_port,
            starts: starts.clone(),
            stops,
        });
        sqlx::raw_sql(
            "INSERT INTO apps (id, org_id, project_id, name, slug, source_kind, image, port, status, sleeping, current_deployment_id, webhook_secret)
             VALUES
               ('app-sleep', 'org', 'project', 'Sleepy', 'sleepy', 'image', 'nginx:alpine', 80, 'running', 1, 'dep-sleep', 's'),
               ('app-awake', 'org', 'project', 'Awake', 'awake', 'image', 'nginx:alpine', 80, 'running', 0, 'dep-awake', 's');",
        )
        .execute(&state.db)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO deployments (id, org_id, app_id, status, trigger, container_id, host_port)
             VALUES
               ('dep-sleep', 'org', 'app-sleep', 'running', 'manual', 'cid-sleep', ?),
               ('dep-awake', 'org', 'app-awake', 'running', 'manual', 'cid-awake', ?)",
        )
        .bind(i64::from(upstream_port))
        .bind(i64::from(upstream_port))
        .execute(&state.db)
        .await
        .unwrap();

        let secret = state.idle.wake_secret().to_string();
        let access = state.access.clone();
        let (base, server_task) =
            crate::state::test_support::serve(crate::routes::app(state)).await;
        let http = reqwest::Client::new();

        // 1. Under public dashboard access, missing wake secret is rejected with 403 (prevents SSRF bypass).
        access.set(Access::Public);
        let no_secret = http
            .get(format!("{base}/__hoplet/wake/app-awake/secret"))
            .send()
            .await
            .unwrap();
        assert_eq!(no_secret.status(), StatusCode::FORBIDDEN);

        // 2. Even with valid wake secret, awake (non-sleeping) apps are rejected with 403.
        let awake_res = http
            .get(format!("{base}/__hoplet/wake/app-awake/secret"))
            .header(WAKE_SECRET_HEADER, &secret)
            .send()
            .await
            .unwrap();
        assert_eq!(awake_res.status(), StatusCode::FORBIDDEN);

        // 3. Under LAN dashboard access, missing secret with public X-Forwarded-For is blocked by access::guard (403).
        access.set(Access::Lan);
        let lan_no_secret = http
            .get(format!("{base}/__hoplet/wake/app-sleep/hello"))
            .header("x-forwarded-for", "198.51.100.42")
            .send()
            .await
            .unwrap();
        assert_eq!(lan_no_secret.status(), StatusCode::FORBIDDEN);

        // 4. Under LAN dashboard access, loopback Caddy with valid secret and public X-Forwarded-For
        //    wakes the sleeping app, preserves Host, strips X-Hoplet-Wake-Secret, and forwards >2 MB POST bodies.
        let payload = vec![b'x'; 2_500_000];
        let woke_res = http
            .post(format!("{base}/__hoplet/wake/app-sleep/upload"))
            .header(WAKE_SECRET_HEADER, &secret)
            .header("x-forwarded-for", "198.51.100.42")
            .header(header::HOST, "sleepy.example.test")
            .header(header::ACCEPT, "text/html,application/json")
            .body(payload)
            .send()
            .await
            .unwrap();
        assert_eq!(woke_res.status(), StatusCode::OK);
        let echoed: serde_json::Value = woke_res.json().await.unwrap();
        assert_eq!(echoed["host"], "sleepy.example.test");
        assert_eq!(echoed["path"], "/upload");
        assert_eq!(echoed["body_len"], 2_500_000);
        assert_eq!(echoed["leaked_secret"], false);
        assert_eq!(starts.load(Ordering::SeqCst), 1);

        server_task.abort();
        echo_task.abort();
    }

    #[tokio::test]
    async fn sweep_once_skips_compose_flushes_last_request_and_emits_app_slept() {
        let (_dir, mut state, _proxy) = crate::state::test_support::test_state().await;
        let stops = Arc::new(AtomicUsize::new(0));
        state.runtime = Arc::new(WakeTestRuntime {
            upstream_port: 1,
            starts: Arc::new(AtomicUsize::new(1)),
            stops: stops.clone(),
        });
        sqlx::raw_sql(
            "INSERT INTO apps (id, org_id, project_id, name, slug, source_kind, build_type, image, port, status, sleeping, sleep_after_secs, current_deployment_id, webhook_secret, updated_at)
             VALUES
               ('app-std', 'org', 'project', 'Std', 'std', 'image', 'auto', 'nginx:alpine', 80, 'running', 0, 1, 'dep-std', 's', '2020-01-01T00:00:00Z'),
               ('app-comp', 'org', 'project', 'Comp', 'comp', 'git', 'compose', NULL, 80, 'running', 0, 1, 'dep-comp', 's', '2020-01-01T00:00:00Z');
             INSERT INTO deployments (id, org_id, app_id, status, trigger, container_id, host_port)
             VALUES
               ('dep-std', 'org', 'app-std', 'running', 'manual', 'cid-std', 22001),
               ('dep-comp', 'org', 'app-comp', 'running', 'manual', 'cid-comp', 22002);",
        )
        .execute(&state.db)
        .await
        .unwrap();

        let mut rx = state.events.subscribe();
        let slept = sweep_once(&state).await.unwrap();
        assert_eq!(slept, 1);
        assert_eq!(stops.load(Ordering::SeqCst), 1);

        let (std_sleep, std_last): (i64, Option<String>) =
            sqlx::query_as("SELECT sleeping, last_request_at FROM apps WHERE id = 'app-std'")
                .fetch_one(&state.db)
                .await
                .unwrap();
        let comp_sleep: i64 = sqlx::query_scalar("SELECT sleeping FROM apps WHERE id = 'app-comp'")
            .fetch_one(&state.db)
            .await
            .unwrap();
        assert_eq!(std_sleep, 1);
        assert!(std_last.is_some());
        assert_eq!(comp_sleep, 0);

        let ev = rx.try_recv().unwrap();
        assert_eq!(ev.event.kind, "app.slept");
        assert_eq!(ev.event.app_id.as_deref(), Some("app-std"));
    }

    #[tokio::test]
    async fn unavailable_explicit_wake_target_never_uses_primary_port() {
        let (_dir, state, _proxy) = crate::state::test_support::test_state().await;
        assert_eq!(
            resolve_wake_target_port(&state, "missing", 8080, Some(9000)).await,
            None
        );
        assert_eq!(
            resolve_wake_target_port(&state, "missing", 8080, None).await,
            Some(8080)
        );
    }

    #[tokio::test]
    async fn single_flight_wake_delivers_port_to_concurrent_followers() {
        let echo_router = Router::new().fallback(any(|| async { "ok" }));
        let echo_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_port = echo_listener.local_addr().unwrap().port();
        let echo_task = tokio::spawn(async move {
            axum::serve(echo_listener, echo_router).await.unwrap();
        });

        let (_dir, mut state, _proxy) = crate::state::test_support::test_state().await;
        let starts = Arc::new(AtomicUsize::new(0));
        state.runtime = Arc::new(WakeTestRuntime {
            upstream_port,
            starts: starts.clone(),
            stops: Arc::new(AtomicUsize::new(0)),
        });
        sqlx::raw_sql(
            "INSERT INTO apps (id, org_id, project_id, name, slug, source_kind, image, port, status, sleeping, current_deployment_id, webhook_secret)
             VALUES ('app-sf', 'org', 'project', 'SF', 'sf', 'image', 'nginx:alpine', 80, 'running', 1, 'dep-sf', 's');",
        )
        .execute(&state.db)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO deployments (id, org_id, app_id, status, trigger, container_id, host_port)
             VALUES ('dep-sf', 'org', 'app-sf', 'running', 'manual', 'cid-sf', ?)",
        )
        .bind(i64::from(upstream_port))
        .execute(&state.db)
        .await
        .unwrap();

        let (r1, r2, r3) = tokio::join!(
            wake_app(&state, "app-sf"),
            wake_app(&state, "app-sf"),
            wake_app(&state, "app-sf"),
        );
        assert_eq!(r1.unwrap(), upstream_port);
        assert_eq!(r2.unwrap(), upstream_port);
        assert_eq!(r3.unwrap(), upstream_port);
        assert_eq!(starts.load(Ordering::SeqCst), 1);

        echo_task.abort();
    }
}
