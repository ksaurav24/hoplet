//! The deployment pipeline.
//!
//! Deployments are rows in SQLite with status `queued`; one worker takes them
//! oldest first. A deployment builds or pulls an image, starts a new
//! container beside the old one, waits for it to answer, switches the proxy,
//! and only then stops the old container. A failed deployment never touches
//! the container that is already serving.

use std::{
    collections::HashMap,
    path::{Component, Path},
    process::Stdio,
    sync::Arc,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, anyhow, bail};
use futures_util::StreamExt;
use sqlx::{QueryBuilder, Row};
use tokio::{
    io::{AsyncBufReadExt, BufReader},
    sync::{Notify, Semaphore, mpsc, watch},
};

use crate::{
    proxy,
    runtime::{
        BuildSpec, ContainerSpec, ContainerState, LogMsg, LogSink, PlanSpec, Started, VolumeMount,
    },
    state::{AppState, new_id, now},
};

pub const LABEL_APP: &str = "hoplet.app";
/// Dockerfile path an app starts with. When it is missing, Railpack builds.
pub const DEFAULT_DOCKERFILE: &str = "Dockerfile";
pub const LABEL_DEPLOYMENT: &str = "hoplet.deployment";
pub const LABEL_MANAGED: &str = "hoplet.managed";

const DEPLOY_TIMEOUT: Duration = Duration::from_secs(30 * 60);
const CLONE_TIMEOUT: Duration = Duration::from_secs(10 * 60);
const RELEASE_TIMEOUT: Duration = Duration::from_secs(10 * 60);
const HEALTH_TIMEOUT: Duration = Duration::from_secs(90);
/// How long the old container gets to finish in-flight requests.
const STOP_GRACE_SECS: u32 = 10;
/// Maximum concurrent deployments across different apps.
const MAX_CONCURRENT_DEPLOYS: usize = 4;
/// Number of most recent finished deployments per app whose raw build logs are kept.
const RETAIN_LOG_DEPLOYMENTS_PER_APP: i64 = 30;

/// Compute dynamic build concurrency: `max(1, floor(free_RAM / 1.5 GiB))`, capped at CPU count.
fn auto_build_concurrency() -> usize {
    let Ok(mut sys) = sysinfo::System::new() else {
        return 1;
    };
    sys.refresh_memory();
    let free = sys.available_memory().max(sys.free_memory());
    let cpus = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    let slot_bytes: u64 = 1536 * 1024 * 1024; // 1.5 GiB
    let by_ram = usize::try_from(free / slot_bytes).unwrap_or(1).max(1);
    by_ram.min(cpus).clamp(1, MAX_CONCURRENT_DEPLOYS)
}

/// Wakes the worker and per-deployment log followers.
pub struct Deployer {
    queued: Notify,
    /// Per-deployment watch channels bumped whenever log lines or status change.
    activity: std::sync::Mutex<HashMap<String, watch::Sender<u64>>>,
    http: reqwest::Client,
    /// Active deployment cancellation handles keyed by deployment id.
    cancels: std::sync::Mutex<HashMap<String, watch::Sender<bool>>>,
    /// Signalled when the server is shutting down so in-flight swaps can clean
    /// up and restore any paused stateful containers before process exit.
    shutdown: watch::Sender<bool>,
    /// Permits for concurrent deployments across different apps.
    slots: Arc<Semaphore>,
    /// Dynamic RAM-bounded lock protecting heavy Git/Railpack source builds.
    build_lock: Arc<Semaphore>,
    /// Count of builds currently waiting for a build permit (for queue position logs).
    build_waiting: std::sync::atomic::AtomicUsize,
}

impl Deployer {
    pub fn new() -> Result<Self> {
        let concurrency = auto_build_concurrency();
        Ok(Self {
            queued: Notify::new(),
            activity: std::sync::Mutex::new(HashMap::new()),
            http: reqwest::Client::builder()
                .timeout(Duration::from_secs(3))
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .context("building health check client")?,
            cancels: std::sync::Mutex::new(HashMap::new()),
            shutdown: watch::channel(false).0,
            slots: Arc::new(Semaphore::new(MAX_CONCURRENT_DEPLOYS)),
            build_lock: Arc::new(Semaphore::new(concurrency)),
            build_waiting: std::sync::atomic::AtomicUsize::new(0),
        })
    }

    /// Signal the deployment worker to stop starting new deployments, abort
    /// any in-flight build/health-check, and restore paused stateful containers.
    pub async fn shutdown(&self) {
        let _ = self.shutdown.send(true);
        self.queued.notify_waiters();
        let _ = tokio::time::timeout(
            Duration::from_secs(15),
            self.slots.acquire_many(MAX_CONCURRENT_DEPLOYS as u32),
        )
        .await;
    }

    pub fn is_shutting_down(&self) -> bool {
        *self.shutdown.borrow()
    }

    pub fn subscribe_shutdown(&self) -> watch::Receiver<bool> {
        self.shutdown.subscribe()
    }

    /// A receiver that changes whenever `deployment_id`'s state or logs change.
    pub fn subscribe_deployment(&self, deployment_id: &str) -> watch::Receiver<u64> {
        let mut map = self.activity.lock().unwrap_or_else(|p| p.into_inner());
        map.retain(|_, tx| tx.receiver_count() > 0);
        map.entry(deployment_id.to_string())
            .or_insert_with(|| watch::channel(0).0)
            .subscribe()
    }

    pub fn touch_deployment(&self, deployment_id: &str) {
        let mut map = self.activity.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(tx) = map.get(deployment_id) {
            tx.send_modify(|n| *n = n.wrapping_add(1));
            if tx.receiver_count() == 0 {
                map.remove(deployment_id);
            }
        }
    }

    fn register_cancel(&self, deployment_id: &str) -> watch::Receiver<bool> {
        let (tx, rx) = watch::channel(false);
        self.cancels
            .lock()
            .expect("cancel lock")
            .insert(deployment_id.to_string(), tx);
        rx
    }

    fn unregister_cancel(&self, deployment_id: &str) {
        self.cancels
            .lock()
            .expect("cancel lock")
            .remove(deployment_id);
    }

    /// Signals a currently running deployment to cancel. Returns `true` if a
    /// live worker handle was signalled.
    pub fn signal_cancel(&self, deployment_id: &str) -> bool {
        if let Some(tx) = self.cancels.lock().expect("cancel lock").get(deployment_id) {
            let _ = tx.send(true);
            true
        } else {
            false
        }
    }
}

pub struct NewDeployment<'a> {
    pub org_id: &'a str,
    pub app_id: &'a str,
    pub trigger: &'a str,
    pub created_by: Option<&'a str>,
    /// Reuse this image instead of building or pulling the app's source.
    pub image_ref: Option<&'a str>,
    /// With `image_ref`: the exact image to run, when the engine still has it.
    pub image_id: Option<&'a str>,
    /// Optional staged local source directory for `hoplet up --remote-build`.
    pub source_dir: Option<&'a str>,
    /// Commit known at enqueue time, before a checkout.
    pub commit_sha: Option<&'a str>,
    /// Optional short label/message recorded on the deployment.
    pub commit_msg: Option<&'a str>,
}

/// Queue a deployment (optionally seeding initial pre-enqueue logs such as
/// synchronous image load / binary wrap output) and wake the worker.
pub async fn enqueue_with_logs(
    state: &AppState,
    d: NewDeployment<'_>,
    initial_logs: &[(&str, &str)],
) -> Result<String, sqlx::Error> {
    let id = new_id();
    let ts = now();
    sqlx::query(
        "INSERT INTO deployments (id, org_id, app_id, status, trigger, image_ref, image_id, source_dir, commit_sha, commit_msg, created_by, created_at)
         VALUES (?, ?, ?, 'queued', ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&id)
    .bind(d.org_id)
    .bind(d.app_id)
    .bind(d.trigger)
    .bind(d.image_ref)
    .bind(d.image_id)
    .bind(d.source_dir)
    .bind(d.commit_sha)
    .bind(d.commit_msg)
    .bind(d.created_by)
    .bind(&ts)
    .execute(&state.db)
    .await?;

    if !initial_logs.is_empty() {
        let mut qb: QueryBuilder<sqlx::Sqlite> = QueryBuilder::new(
            "INSERT INTO deployment_logs (deployment_id, seq, ts, stream, line) ",
        );
        qb.push_values(
            initial_logs.iter().enumerate(),
            |mut b, (idx, (stream, line))| {
                b.push_bind(&id)
                    .push_bind((idx + 1) as i64)
                    .push_bind(&ts)
                    .push_bind(*stream)
                    .push_bind(*line);
            },
        );
        if let Err(e) = qb.build().execute(&state.db).await {
            tracing::error!(error = %e, "seeding initial deployment logs");
        }
    }

    state.deploys.queued.notify_one();
    state.deploys.touch_deployment(&id);
    Ok(id)
}

/// Queue a deployment and wake the worker. Returns the deployment id.
/// Fails with a unique constraint error (mapped to 409 Conflict) if an active
/// deployment already exists for `d.app_id`.
pub async fn enqueue(state: &AppState, d: NewDeployment<'_>) -> Result<String, sqlx::Error> {
    enqueue_with_logs(state, d, &[]).await
}

/// Whether `e` is a SQLite unique-constraint violation from the active-deployment index.
pub fn is_active_deploy_conflict(e: &sqlx::Error) -> bool {
    matches!(e, sqlx::Error::Database(db) if db.is_unique_violation())
}

/// Recover deployments that were interrupted by a server restart or crash,
/// removing any half-started containers and resuming any stateful app
/// containers that were paused for a volume swap.
pub async fn recover(state: &AppState) {
    let interrupted_rows = sqlx::query(
        "SELECT id, app_id, source_dir FROM deployments WHERE status IN ('building', 'deploying')",
    )
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();

    for r in &interrupted_rows {
        let dep_id: String = r.get("id");
        if let Ok(cids) = state.runtime.list_by_label(LABEL_DEPLOYMENT, &dep_id).await {
            for cid in cids {
                let _ = state.runtime.remove(&cid).await;
            }
        }
        if let Some(sd) = r.get::<Option<String>, _>("source_dir") {
            let _ = tokio::fs::remove_dir_all(&sd).await;
        }
    }

    let interrupted = sqlx::query(
        "UPDATE deployments SET status = 'failed', finished_at = ?,
                error = 'Hoplet restarted while this deployment was running. Deploy again.'
          WHERE status IN ('building', 'deploying')",
    )
    .bind(now())
    .execute(&state.db)
    .await;
    if let Err(e) = interrupted {
        tracing::error!(error = %e, "could not reset interrupted deployments");
    }
    let _ = sqlx::query(
        "UPDATE apps SET status = CASE WHEN current_deployment_id IS NULL THEN 'failed' ELSE 'running' END
          WHERE status = 'deploying'
            AND id NOT IN (SELECT app_id FROM deployments WHERE status = 'queued')",
    )
    .execute(&state.db)
    .await;

    // Ensure every running app's live container is actually started (a stateful
    // app stopped mid-deploy before a hard kill would otherwise stay exited)
    // and its recorded loopback port matches the engine.
    let live_apps = sqlx::query(
        "SELECT a.id AS app_id, d.id AS deployment_id, d.container_id, d.host_port
           FROM apps a JOIN deployments d ON d.id = a.current_deployment_id
          WHERE a.status = 'running' AND d.container_id IS NOT NULL",
    )
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();

    for r in live_apps {
        let dep_id: String = r.get("deployment_id");
        let cid: String = r.get("container_id");
        let stored_port: Option<i64> = r.get("host_port");
        if let Ok(Some(health)) = state.runtime.health(&cid).await {
            if matches!(
                health.state,
                ContainerState::Exited(_) | ContainerState::Other(_)
            ) {
                let _ = state.runtime.start(&cid).await;
            }
            if let Ok(Some(after)) = state.runtime.health(&cid).await
                && let Some(live_port) = after.host_port
                && stored_port != Some(i64::from(live_port))
            {
                let _ = sqlx::query("UPDATE deployments SET host_port = ? WHERE id = ?")
                    .bind(i64::from(live_port))
                    .bind(&dep_id)
                    .execute(&state.db)
                    .await;
            }
        }
    }
}

/// Run the deployment worker until the process exits.
///
/// Up to [`MAX_CONCURRENT_DEPLOYS`] deployments across different apps may run
/// simultaneously (e.g. rollbacks and prebuilt image deploys proceed without
/// waiting behind another app's source build), while Git/Railpack builds
/// remain serialized by `build_lock` to protect RAM on small VPSes.
pub async fn worker(state: AppState) {
    recover(&state).await;
    if let Err(e) = proxy::sync(&state).await {
        tracing::warn!(error = %format!("{e:#}"), "proxy not updated at startup");
    }

    let mut shutdown_rx = state.deploys.subscribe_shutdown();
    loop {
        if state.deploys.is_shutting_down() {
            break;
        }
        let permit = tokio::select! {
            p = state.deploys.slots.clone().acquire_owned() => match p {
                Ok(p) => p,
                Err(_) => break,
            },
            _ = shutdown_rx.wait_for(|&s| s) => break,
        };
        if state.deploys.is_shutting_down() {
            drop(permit);
            break;
        }
        let next = sqlx::query_scalar::<_, String>(
            "SELECT id FROM deployments WHERE status = 'queued' ORDER BY created_at, id LIMIT 1",
        )
        .fetch_optional(&state.db)
        .await;
        match next {
            Ok(Some(id)) => {
                // Atomically claim the queued row so the loop can immediately
                // look for another app's queued deployment without double-spawning.
                let claimed = sqlx::query(
                    "UPDATE deployments SET status = 'building', started_at = COALESCE(started_at, ?)
                      WHERE id = ? AND status = 'queued'",
                )
                .bind(now())
                .bind(&id)
                .execute(&state.db)
                .await;
                match claimed {
                    Ok(res) if res.rows_affected() == 1 => {
                        state.deploys.touch_deployment(&id);
                        if let Ok(Some((org_id, app_id, name))) = sqlx::query_as::<_, (String, String, String)>(
                            "SELECT a.org_id, a.id, a.name FROM apps a JOIN deployments d ON d.app_id = a.id WHERE d.id = ?",
                        )
                        .bind(&id)
                        .fetch_optional(&state.db)
                        .await
                        {
                            state.events.publish(
                                org_id,
                                "deploy.started",
                                format!("Deploying {name}"),
                                None,
                                Some(app_id),
                                Some(id.clone()),
                                Some("building".into()),
                            );
                        }
                        let st = state.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            run(&st, &id).await;
                        });
                    }
                    Ok(_) => drop(permit),
                    Err(e) => {
                        drop(permit);
                        tracing::error!(error = %e, "claiming queued deployment");
                        tokio::time::sleep(Duration::from_secs(1)).await;
                    }
                }
            }
            Ok(None) => {
                drop(permit);
                tokio::select! {
                    _ = state.deploys.queued.notified() => {}
                    _ = shutdown_rx.wait_for(|&s| s) => break,
                }
            }
            Err(e) => {
                drop(permit);
                tracing::error!(error = %e, "reading the deployment queue");
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        }
    }
}

struct AppRow {
    id: String,
    name: String,
    slug: String,
    source_kind: String,
    build_type: hoplet_api::BuildType,
    image: Option<String>,
    git_url: Option<String>,
    git_branch: Option<String>,
    dockerfile_path: String,
    compose_path: String,
    compose_service: Option<String>,
    port: u16,
    memory_mb: Option<u32>,
    memory_high_mb: Option<u32>,
    cpu_millis: Option<u32>,
    health_path: Option<String>,
    health_grace_secs: Option<u32>,
    current_deployment_id: Option<String>,
    project_id: String,
    org_id: String,
    command: Option<Vec<String>>,
    entrypoint: Option<Vec<String>>,
    extra_networks: Vec<String>,
    framework: Option<String>,
    service_kind: String,
    build_cmd: Option<String>,
    start_cmd: Option<String>,
    release_cmd: Option<String>,
    from_service: Option<String>,
    static_config: Option<hoplet_api::StaticSiteSpec>,
    build_env: Vec<(String, String)>,
    runtime_opts: Option<hoplet_api::RuntimeOptionsSpec>,
    adopted_from: Option<String>,
}

/// An image or staged source fixed when the deployment was queued.
struct Preset {
    commit_msg: Option<String>,
    image_ref: Option<String>,
    image_id: Option<String>,
    source_dir: Option<String>,
}

fn parse_json_vec(raw: Option<String>) -> Option<Vec<String>> {
    let s = raw?;
    serde_json::from_str::<Vec<String>>(&s)
        .ok()
        .filter(|v| !v.is_empty())
}

async fn load_app(state: &AppState, deployment_id: &str) -> Result<(AppRow, Preset)> {
    let r = sqlx::query(
        "SELECT a.id, a.name, a.slug, a.source_kind, a.build_type, a.image, a.git_url, a.git_branch,
                a.dockerfile_path, a.compose_path, a.compose_service,
                a.port, a.memory_mb, a.memory_high_mb, a.cpu_millis, a.health_path, a.health_grace_secs,
                a.current_deployment_id, a.project_id, a.org_id, a.command, a.entrypoint, a.extra_networks,
                a.framework, a.service_kind, a.build_cmd, a.start_cmd, a.release_cmd, a.from_service,
                a.static_config_json, a.build_env_json, a.runtime_opts_json, a.adopted_from,
                d.commit_msg, d.image_ref, d.image_id, d.source_dir
           FROM deployments d JOIN apps a ON a.id = d.app_id
          WHERE d.id = ?",
    )
    .bind(deployment_id)
    .fetch_one(&state.db)
    .await
    .context("loading the app")?;
    let build_env: Vec<(String, String)> = r
        .get::<Option<String>, _>("build_env_json")
        .and_then(|j| serde_json::from_str::<std::collections::BTreeMap<String, String>>(&j).ok())
        .map(|m| m.into_iter().collect())
        .unwrap_or_default();
    let app = AppRow {
        id: r.get("id"),
        name: r.get("name"),
        slug: r.get("slug"),
        source_kind: r.get("source_kind"),
        build_type: hoplet_api::BuildType::parse(r.get::<String, _>("build_type").as_str())
            .unwrap_or_default(),
        image: r.get("image"),
        git_url: r.get("git_url"),
        git_branch: r.get("git_branch"),
        dockerfile_path: r.get("dockerfile_path"),
        compose_path: r.get("compose_path"),
        compose_service: r.get("compose_service"),
        port: u16::try_from(r.get::<i64, _>("port")).context("app port out of range")?,
        memory_mb: r
            .get::<Option<i64>, _>("memory_mb")
            .and_then(|v| u32::try_from(v).ok()),
        memory_high_mb: r
            .get::<Option<i64>, _>("memory_high_mb")
            .and_then(|v| u32::try_from(v).ok()),
        cpu_millis: r
            .get::<Option<i64>, _>("cpu_millis")
            .and_then(|v| u32::try_from(v).ok()),
        health_path: r.get("health_path"),
        health_grace_secs: r
            .get::<Option<i64>, _>("health_grace_secs")
            .and_then(|v| u32::try_from(v).ok()),
        current_deployment_id: r.get("current_deployment_id"),
        project_id: r.get("project_id"),
        org_id: r.get("org_id"),
        command: parse_json_vec(r.get("command")),
        entrypoint: parse_json_vec(r.get("entrypoint")),
        extra_networks: parse_json_vec(r.get("extra_networks")).unwrap_or_default(),
        framework: r.get("framework"),
        service_kind: r.get("service_kind"),
        build_cmd: r.get("build_cmd"),
        start_cmd: r.get("start_cmd"),
        release_cmd: r.get("release_cmd"),
        from_service: r.get("from_service"),
        static_config: r
            .get::<Option<String>, _>("static_config_json")
            .and_then(|j| serde_json::from_str(&j).ok()),
        build_env,
        runtime_opts: r
            .get::<Option<String>, _>("runtime_opts_json")
            .and_then(|j| serde_json::from_str(&j).ok()),
        adopted_from: r.get("adopted_from"),
    };
    let preset = Preset {
        commit_msg: r.get("commit_msg"),
        image_ref: r.get("image_ref"),
        image_id: r.get("image_id"),
        source_dir: r.get("source_dir"),
    };
    Ok((app, preset))
}

async fn run(state: &AppState, deployment_id: &str) {
    if state.deploys.is_shutting_down() {
        return;
    }
    let (tx, rx) = mpsc::channel::<LogMsg>(1024);
    let log = LogSink::new(tx);
    let writer = tokio::spawn(write_logs(state.clone(), deployment_id.to_string(), rx));
    let mut cancel_rx = state.deploys.register_cancel(deployment_id);
    let mut shutdown_rx = state.deploys.subscribe_shutdown();

    let cancelled;
    let shutting_down;
    let outcome = tokio::select! {
        res = tokio::time::timeout(DEPLOY_TIMEOUT, pipeline(state, deployment_id, &log)) => {
            cancelled = false;
            shutting_down = false;
            match res {
                Ok(r) => r,
                Err(_) => Err(anyhow!(
                    "the deployment took longer than 30 minutes and was stopped"
                )),
            }
        }
        _ = cancel_rx.wait_for(|&c| c) => {
            cancelled = true;
            shutting_down = false;
            Ok(())
        }
        _ = shutdown_rx.wait_for(|&s| s) => {
            cancelled = false;
            shutting_down = true;
            Err(anyhow!("Hoplet restarted while this deployment was running. Deploy again."))
        }
    };
    state.deploys.unregister_cancel(deployment_id);

    if cancelled || shutting_down || outcome.is_err() {
        cleanup_aborted_deployment(state, deployment_id, &log).await;
    }

    if cancelled {
        log.line("deploy", "Deployment cancelled").await;
        let _ = sqlx::query(
            "UPDATE deployments SET status = 'cancelled', error = 'Cancelled by user', finished_at = ?
              WHERE id = ? AND status IN ('queued', 'building', 'deploying')",
        )
        .bind(now())
        .bind(deployment_id)
        .execute(&state.db)
        .await;
        let _ = sqlx::query(
            "UPDATE apps SET updated_at = ?,
                    status = CASE WHEN current_deployment_id IS NULL THEN 'idle' ELSE 'running' END
              WHERE id = (SELECT app_id FROM deployments WHERE id = ?) AND status = 'deploying'",
        )
        .bind(now())
        .bind(deployment_id)
        .execute(&state.db)
        .await;
    } else if let Err(e) = &outcome {
        // The alternate form includes the cause chain, which is what tells
        // the user whether the image, the build or the container failed.
        let message = format!("{e:#}");
        let is_oom = message.contains("OOM-killed") || message.contains("exit 137");
        log.line("deploy", format!("Deployment failed: {message}"))
            .await;
        if !shutting_down {
            crate::telemetry::deploy_failed(log.stage(), &message);
        }
        let res = sqlx::query(
            "UPDATE deployments SET status = 'failed', error = ?, oom_killed = ?, finished_at = ? WHERE id = ?",
        )
        .bind(&message)
        .bind(i64::from(is_oom))
        .bind(now())
        .bind(deployment_id)
        .execute(&state.db)
        .await;
        if let Err(e) = res {
            tracing::error!(error = %e, "recording a failed deployment");
        }
        let app: Option<(String, String, String)> = sqlx::query_as(
            "SELECT a.org_id, a.id, a.name FROM apps a JOIN deployments d ON d.app_id = a.id
              WHERE d.id = ?",
        )
        .bind(deployment_id)
        .fetch_optional(&state.db)
        .await
        .ok()
        .flatten();
        if let Some((org_id, app_id, name)) = app {
            crate::alerts::notify(
                state,
                &org_id,
                crate::alerts::Alert {
                    event: hoplet_api::AlertEvent::DeployFailed,
                    title: format!("Deploying {name} failed"),
                    detail: message.clone(),
                    target: Some(app_id),
                },
            );
        }
        let _ = sqlx::query(
            "UPDATE apps SET updated_at = ?,
                    status = CASE WHEN current_deployment_id IS NULL THEN 'failed' ELSE 'running' END
              WHERE id = (SELECT app_id FROM deployments WHERE id = ?) AND status = 'deploying'",
        )
        .bind(now())
        .bind(deployment_id)
        .execute(&state.db)
        .await;
    }

    drop(log);
    let _ = writer.await;
    prune_old_deployment_logs(&state.db, deployment_id).await;
    state.deploys.touch_deployment(deployment_id);
}

/// Keeps raw build/deploy log lines bounded to the most recent
/// [`RETAIN_LOG_DEPLOYMENTS_PER_APP`] finished deployments per app while
/// preserving all deployment metadata rows.
async fn prune_old_deployment_logs(db: &sqlx::SqlitePool, deployment_id: &str) {
    let app_id: Option<String> = sqlx::query_scalar("SELECT app_id FROM deployments WHERE id = ?")
        .bind(deployment_id)
        .fetch_optional(db)
        .await
        .ok()
        .flatten();
    let Some(app_id) = app_id else {
        return;
    };
    if let Err(e) = sqlx::query(
        "DELETE FROM deployment_logs
          WHERE deployment_id IN (
            SELECT id FROM deployments
             WHERE app_id = ?1
               AND status NOT IN ('queued', 'building', 'deploying')
               AND id != COALESCE((SELECT current_deployment_id FROM apps WHERE id = ?1), '')
             ORDER BY created_at DESC, id DESC
             LIMIT -1 OFFSET ?2
          )",
    )
    .bind(&app_id)
    .bind(RETAIN_LOG_DEPLOYMENTS_PER_APP)
    .execute(db)
    .await
    {
        tracing::warn!(error = %e, app = %app_id, "pruning old deployment logs");
    }
}

async fn set_status(state: &AppState, deployment_id: &str, status: &str) -> Result<()> {
    sqlx::query(
        "UPDATE deployments SET status = ?, started_at = COALESCE(started_at, ?) WHERE id = ?",
    )
    .bind(status)
    .bind(now())
    .bind(deployment_id)
    .execute(&state.db)
    .await?;
    state.deploys.touch_deployment(deployment_id);
    Ok(())
}

/// Memory limit for apps that do not set one.
pub const DEFAULT_APP_MEMORY_MB: u32 = 512;

/// Builds and pulls stop below this much free space on the data disk, before
/// a full disk can corrupt the database or the running apps.
pub const MIN_FREE_DISK: u64 = 1024 * 1024 * 1024;

/// Free bytes when they are below [`MIN_FREE_DISK`]. An unknown total
/// (`0`, for example on an unsupported filesystem) never blocks.
pub fn short_of_disk(total: u64, used: u64) -> Option<u64> {
    let free = total.saturating_sub(used);
    (total > 0 && free < MIN_FREE_DISK).then_some(free)
}

/// Fail early, with a useful message, when the data disk is nearly full.
pub async fn ensure_disk_space(state: &AppState) -> Result<()> {
    ensure_disk_space_with_engine(state, None).await
}

async fn ensure_disk_space_with_engine(state: &AppState, engine_name: Option<&str>) -> Result<()> {
    let dir = state.config.data_dir.clone();
    let (disk_used, disk_total) =
        tokio::task::spawn_blocking(move || crate::metrics::sample_disk(&dir)).await?;
    if let Some(free) = short_of_disk(disk_total, disk_used) {
        let engine = match engine_name {
            Some(name) => name.to_owned(),
            None => state
                .runtime
                .info()
                .await
                .map(|e| e.name)
                .unwrap_or_else(|_| "docker".into()),
        };
        bail!(
            "only {} MB free on the disk that holds {}. Remove old backups, or run \
             `{engine} system prune` if the engine stores its images on the same disk, \
             then try again",
            free / (1024 * 1024),
            state.config.data_dir.display()
        );
    }
    Ok(())
}

async fn pipeline(state: &AppState, deployment_id: &str, log: &LogSink) -> Result<()> {
    let (app, preset) = load_app(state, deployment_id).await?;
    let short = &deployment_id[deployment_id.len().saturating_sub(8)..];

    set_status(state, deployment_id, "building").await?;
    sqlx::query("UPDATE apps SET status = 'deploying', updated_at = ? WHERE id = ?")
        .bind(now())
        .bind(&app.id)
        .execute(&state.db)
        .await?;

    let engine = state.runtime.info().await.context(
        "the container engine is not reachable. Check that Docker or Podman is running and that Hoplet can use its socket",
    )?;
    log.line(
        "deploy",
        format!("Using {} {}", engine.name, engine.version),
    )
    .await;
    ensure_disk_space_with_engine(state, Some(&engine.name)).await?;

    // ---- image / static build
    // A rollback runs the exact image it ran before, if the engine still has it.
    let pinned = match &preset.image_id {
        Some(id) => state.runtime.image_id(id).await?,
        None => None,
    };

    // Docker Compose stack path: runs multi-service stack via `docker compose` / `podman compose`.
    if app.build_type == hoplet_api::BuildType::Compose {
        return run_compose_pipeline(state, deployment_id, &app, &preset, log).await;
    }

    // Static / SPA site path: served directly by Caddy (0 MB idle RAM, no container!).
    // If a prebuilt OCI image was uploaded explicitly (e.g. Build Locally & Deploy),
    // run that container image instead of trying to run a static build on the server.
    if (app.build_type == hoplet_api::BuildType::Spa || app.service_kind == "static")
        && preset.image_ref.is_none()
    {
        return run_static_pipeline(state, deployment_id, &app, &preset, log).await;
    }

    // `from_service` path: reuse a sibling service's live image without rebuilding.
    let from_image = if preset.image_ref.is_none()
        && preset.source_dir.is_none()
        && let Some(sibling) = app.from_service.as_deref()
    {
        let row: Option<(Option<String>, Option<String>)> = sqlx::query_as(
            "SELECT d.image_ref, d.image_id
               FROM apps a
               JOIN deployments d ON d.id = a.current_deployment_id
              WHERE a.project_id = ? AND a.name = ? AND a.parent_app_id IS NULL",
        )
        .bind(&app.project_id)
        .bind(sibling)
        .fetch_optional(&state.db)
        .await?;
        let Some((Some(img_ref), img_id)) = row else {
            bail!(
                "service `{}` reuses image from `{sibling}`, but `{sibling}` has no live deployment yet",
                app.name
            );
        };
        log.line(
            "build",
            format!("Reusing image from service `{sibling}` ({img_ref})"),
        )
        .await;
        Some((img_ref, img_id))
    } else {
        None
    };

    let mut local_adopted_image_id: Option<String> = None;
    let image = if let Some((img_ref, _)) = &from_image {
        img_ref.clone()
    } else if let Some(source_dir) = preset.source_dir.as_deref() {
        let _build_permit = acquire_build_permit(state, log).await?;
        let tag = format!("hoplet/{}:{short}", app.slug);
        let res = build_from_local_dir(state, &app, Path::new(source_dir), &tag, log).await;
        let _ = tokio::fs::remove_dir_all(source_dir).await;
        res?;
        tag
    } else {
        match (preset.image_ref, app.source_kind.as_str()) {
            (Some(image), _) if pinned.is_some() => {
                log.line("build", format!("Reusing image {image}")).await;
                image
            }
            (Some(image), "git" | "local") => {
                log.line("build", format!("Reusing image {image}")).await;
                image
            }
            (Some(image), _) => {
                log.enter("pull");
                log.line("build", format!("Pulling {image}")).await;
                local_adopted_image_id =
                    pull_or_reuse_local_adopted(state, &app, &image, log).await?;
                image
            }
            (None, "git") => {
                let _build_permit = acquire_build_permit(state, log).await?;
                let tag = format!("hoplet/{}:{short}", app.slug);
                build_from_git(state, deployment_id, &app, &tag, log).await?;
                tag
            }
            (None, "local") => {
                bail!("local apps are deployed from your workstation with `hoplet up`");
            }
            (None, _) => {
                let image = app.image.clone().context("the app has no image set")?;
                log.enter("pull");
                log.line("build", format!("Pulling {image}")).await;
                local_adopted_image_id =
                    pull_or_reuse_local_adopted(state, &app, &image, log).await?;
                image
            }
        }
    };
    let image_id = match pinned
        .or(local_adopted_image_id)
        .or_else(|| from_image.and_then(|(_, id)| id))
    {
        Some(id) => id,
        None => state.runtime.image_id(&image).await?.with_context(|| {
            format!("the image {image} is not available after pulling or building it")
        })?,
    };
    sqlx::query("UPDATE deployments SET image_ref = ?, image_id = ? WHERE id = ?")
        .bind(&image)
        .bind(&image_id)
        .bind(deployment_id)
        .execute(&state.db)
        .await?;

    // ---- container
    set_status(state, deployment_id, "deploying").await?;
    log.enter("start");
    let env = load_and_resolve_env(state, &app).await?;
    let volumes = resolve_volumes(state, &app.id, &image_id, log).await?;

    // ---- release command (migrations etc.) runs in a one-off container BEFORE traffic switch
    if let Some(release_cmd) = app.release_cmd.as_deref().filter(|s| !s.trim().is_empty()) {
        log.enter("release_command");
        log.line("deploy", format!("Running release command: {release_cmd}"))
            .await;
        let release_spec = ContainerSpec {
            name: format!("hoplet-rel-{}-{short}", app.slug),
            image: image_id.clone(),
            port: app.port,
            env: env.clone(),
            labels: HashMap::from([
                (LABEL_MANAGED.to_string(), "true".to_string()),
                (LABEL_DEPLOYMENT.to_string(), deployment_id.to_string()),
                ("hoplet.release".to_string(), "true".to_string()),
            ]),
            memory_mb: Some(app.memory_mb.unwrap_or(DEFAULT_APP_MEMORY_MB)),
            cpu_millis: app.cpu_millis,
            command: Some(vec!["sh".into(), "-c".into(), release_cmd.to_string()]),
            entrypoint: None,
            network: Some(project_network(&app.project_id)),
            aliases: Vec::new(),
            extra_networks: app.extra_networks.clone(),
            volumes: volumes.clone(),
            runtime_opts: app.runtime_opts.clone(),
        };
        let code = state
            .runtime
            .run_oneshot(&release_spec, RELEASE_TIMEOUT, log)
            .await
            .context("running release command")?;
        if code != 0 {
            bail!(
                "release command `{release_cmd}` exited with code {code}; aborting deploy (previous version kept)"
            );
        }
        log.line("deploy", "Release command succeeded").await;
        log.enter("start");
    }

    let start_command = app.command.clone().or_else(|| {
        app.start_cmd
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|cmd| {
                // Prefix simple commands with `exec` so the app process becomes PID 1
                // and handles SIGTERM immediately instead of stalling 10s in `sh`.
                let is_simple = !cmd.starts_with("exec ")
                    && !cmd.contains("&&")
                    && !cmd.contains("||")
                    && !cmd.contains(';')
                    && !cmd.contains('|')
                    && !cmd.contains('\n');
                let shell_cmd = if is_simple {
                    format!("exec {cmd}")
                } else {
                    cmd.to_string()
                };
                vec!["sh".into(), "-c".into(), shell_cmd]
            })
    });
    let spec = ContainerSpec {
        name: format!("hoplet-{}-{short}", app.slug),
        image: image_id.clone(),
        port: app.port,
        env,
        labels: HashMap::from([
            (LABEL_MANAGED.to_string(), "true".to_string()),
            (LABEL_APP.to_string(), app.id.clone()),
            (LABEL_DEPLOYMENT.to_string(), deployment_id.to_string()),
        ]),
        // Small servers must survive one leaky app, so nothing runs unbounded.
        memory_mb: Some(app.memory_mb.unwrap_or(DEFAULT_APP_MEMORY_MB)),
        cpu_millis: app.cpu_millis,
        command: start_command,
        entrypoint: app.entrypoint.clone(),
        // Shared with the project's databases, so apps reach them by name.
        network: Some(project_network(&app.project_id)),
        aliases: vec![app.slug.clone()],
        extra_networks: app.extra_networks.clone(),
        volumes: volumes.clone(),
        runtime_opts: app.runtime_opts.clone(),
    };

    // Two containers must never write one volume, so stateful apps with writable
    // mounts stop the old container first and accept a few seconds of downtime.
    let has_writable_volumes = volumes.iter().any(|v| !v.read_only);
    let mut paused = Vec::new();
    if has_writable_volumes {
        for id in state.runtime.list_by_label(LABEL_APP, &app.id).await? {
            log.line(
                "deploy",
                "Stopping the running container: this app has writable volumes",
            )
            .await;
            state.runtime.stop(&id, STOP_GRACE_SECS).await?;
            paused.push(id);
        }
    }

    log.line("deploy", format!("Starting container {}", spec.name))
        .await;
    let started = match state.runtime.run(&spec).await {
        Ok(started) => started,
        Err(e) => {
            resume(state, &paused, log).await;
            return Err(e);
        }
    };

    // Best-effort cgroup v2 memory.high throttle threshold.
    if let Some(high_mb) = app.memory_high_mb {
        let high_bytes = hoplet_config::units::mb_to_bytes(high_mb);
        match crate::budget::apply_cgroup_memory_high(&started.id, high_bytes) {
            Ok(true) => {
                log.line(
                    "deploy",
                    format!("Applied cgroup v2 memory.high = {high_mb}M"),
                )
                .await;
            }
            _ => {}
        }
    }

    if let Err(e) = wait_healthy(state, &started, &app, log).await {
        tail_container(state, &started.id, log).await;
        let _ = state.runtime.remove(&started.id).await;
        resume(state, &paused, log).await;
        return Err(e);
    }

    // ---- switch
    let previous = app
        .current_deployment_id
        .as_deref()
        .filter(|p| *p != deployment_id);
    let mut tx = state.db.begin().await?;
    sqlx::query(
        "UPDATE deployments SET status = 'running', container_id = ?, host_port = ?, finished_at = ?
          WHERE id = ?",
    )
    .bind(&started.id)
    .bind(i64::from(started.host_port))
    .bind(now())
    .bind(deployment_id)
    .execute(&mut *tx)
    .await?;
    if let Some(prev) = previous {
        sqlx::query(
            "UPDATE deployments SET status = 'superseded' WHERE id = ? AND status = 'running'",
        )
        .bind(prev)
        .execute(&mut *tx)
        .await?;
    }
    sqlx::query(
        "UPDATE apps SET status = 'running', current_deployment_id = ?, restart_count = 0,
                     sleeping = 0, secrets_restart_needed = 0, config_restart_needed = 0,
                     last_crash_at = NULL, last_crash_reason = NULL, updated_at = ? WHERE id = ?",
    )
    .bind(deployment_id)
    .bind(now())
    .bind(&app.id)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;

    state.events.publish(
        &app.org_id,
        "deploy.finished",
        format!("Deployed {}", app.slug),
        None,
        Some(app.id.clone()),
        Some(deployment_id.to_owned()),
        Some("running".into()),
    );

    match proxy::sync(state).await {
        Ok(()) => log.line("deploy", "Proxy routes updated").await,
        Err(e) => {
            log.line(
                "deploy",
                format!(
                    "Warning: the proxy was not updated ({e:#}). The app is running on 127.0.0.1:{} \
                     and its domains will work once the proxy is reachable.",
                    started.host_port
                ),
            )
            .await;
        }
    }

    log.line("deploy", format!("Live on 127.0.0.1:{}", started.host_port))
        .await;

    // ---- retire everything else that belongs to this app
    // Traffic has already switched to the new container, so graceful draining/removal of old
    // stateless containers runs in the background instead of adding up to 10s to every deploy.
    let stale_ids: Vec<String> = state
        .runtime
        .list_by_label(LABEL_APP, &app.id)
        .await
        .unwrap_or_default()
        .into_iter()
        .filter(|id| *id != started.id)
        .collect();
    if !stale_ids.is_empty() {
        let runtime = state.runtime.clone();
        let retire = async move {
            for id in stale_ids {
                if let Err(e) = runtime.stop(&id, STOP_GRACE_SECS).await {
                    tracing::warn!(error = %format!("{e:#}"), "stopping an old container");
                }
                if let Err(e) = runtime.remove(&id).await {
                    tracing::warn!(error = %format!("{e:#}"), "removing an old container");
                }
            }
        };
        if has_writable_volumes {
            retire.await;
        } else {
            tokio::spawn(retire);
        }
    }
    Ok(())
}

/// Pull an OCI image, falling back to the local engine image when redeploying
/// an adopted app whose image was built locally (no remote registry manifest).
async fn pull_or_reuse_local_adopted(
    state: &AppState,
    app: &AppRow,
    image: &str,
    log: &LogSink,
) -> Result<Option<String>> {
    match state.runtime.pull(image, log).await {
        Ok(()) => Ok(None),
        Err(pull_err) if app.adopted_from.is_some() => {
            if let Ok(Some(local_id)) = state.runtime.image_id(image).await {
                log.line(
                    "build",
                    format!(
                        "Pull failed for adopted image {image} ({pull_err:#}); reusing local engine image {local_id}"
                    ),
                )
                .await;
                return Ok(Some(local_id));
            }
            if let Some(cur_dep_id) = app.current_deployment_id.as_deref() {
                let prev_image_id: Option<String> = sqlx::query_scalar(
                    "SELECT image_id FROM deployments WHERE id = ? AND image_id IS NOT NULL",
                )
                .bind(cur_dep_id)
                .fetch_optional(&state.db)
                .await
                .ok()
                .flatten();
                if let Some(prev_id) = prev_image_id
                    && !prev_id.is_empty()
                {
                    if let Ok(Some(resolved)) = state.runtime.image_id(&prev_id).await {
                        log.line(
                            "build",
                            format!(
                                "Pull failed for adopted image {image} ({pull_err:#}); reusing local adopted image {resolved}"
                            ),
                        )
                        .await;
                        return Ok(Some(resolved));
                    }
                    log.line(
                        "build",
                        format!(
                            "Pull failed for adopted image {image} ({pull_err:#}); reusing previous adopted image id {prev_id}"
                        ),
                    )
                    .await;
                    return Ok(Some(prev_id));
                }
            }
            Err(pull_err)
        }
        Err(pull_err) => Err(pull_err),
    }
}

/// Restart containers stopped for a stateful swap after the new one failed.
async fn resume(state: &AppState, ids: &[String], log: &LogSink) {
    for id in ids {
        match state.runtime.start(id).await {
            Ok(()) => log.line("deploy", "Restarted the previous container").await,
            Err(e) => {
                log.line(
                    "deploy",
                    format!("Could not restart the previous container: {e:#}"),
                )
                .await;
            }
        }
    }
}

/// Remove any half-started container from an aborted/failed deployment and
/// make sure the app's previous live container (if it was paused for a volume
/// swap) is running again.
async fn cleanup_aborted_deployment(state: &AppState, deployment_id: &str, log: &LogSink) {
    let is_live: Option<String> =
        sqlx::query_scalar("SELECT id FROM apps WHERE current_deployment_id = ?")
            .bind(deployment_id)
            .fetch_optional(&state.db)
            .await
            .ok()
            .flatten();
    if is_live.is_some() {
        return;
    }
    if let Ok(ids) = state
        .runtime
        .list_by_label(LABEL_DEPLOYMENT, deployment_id)
        .await
    {
        for id in ids {
            let _ = state.runtime.remove(&id).await;
        }
    }
    let prev_cid: Option<String> = sqlx::query_scalar(
        "SELECT prev.container_id
           FROM deployments cur
           JOIN apps a ON a.id = cur.app_id
           JOIN deployments prev ON prev.id = a.current_deployment_id
          WHERE cur.id = ? AND prev.container_id IS NOT NULL",
    )
    .bind(deployment_id)
    .fetch_optional(&state.db)
    .await
    .ok()
    .flatten();
    if let Some(cid) = prev_cid
        && let Ok(Some(h)) = state.runtime.health(&cid).await
        && !matches!(h.state, ContainerState::Running)
    {
        resume(state, std::slice::from_ref(&cid), log).await;
    }
}

/// Volume/bind mounts attached to an app.
async fn app_volumes(state: &AppState, app_id: &str) -> Result<Vec<VolumeMount>> {
    let rows = sqlx::query(
        "SELECT name, mount_path, read_only FROM app_volumes WHERE app_id = ? ORDER BY mount_path",
    )
    .bind(app_id)
    .fetch_all(&state.db)
    .await?;
    Ok(rows
        .into_iter()
        .map(|r| VolumeMount {
            source: r.get("name"),
            target: r.get("mount_path"),
            read_only: r.get::<i64, _>("read_only") != 0,
        })
        .collect())
}

/// Everything to mount for this deployment: the volumes the app configures plus one
/// for each path the image declares with `VOLUME`. Left alone, the engine would give
/// every new container an empty unnamed volume there and the app's data would vanish
/// on the next deploy.
pub(crate) async fn resolve_volumes(
    state: &AppState,
    app_id: &str,
    image_id: &str,
    log: &LogSink,
) -> Result<Vec<VolumeMount>> {
    let clean = |path: &str| match path.trim_end_matches('/') {
        "" => "/".to_string(),
        p => p.to_string(),
    };
    let kept: Vec<(String, String)> =
        sqlx::query_as("SELECT mount_path, name FROM app_image_volumes WHERE app_id = ?")
            .bind(app_id)
            .fetch_all(&state.db)
            .await?;

    // The app now configures a path that Hoplet was already keeping. Hand the data
    // over so the setting does not switch the app to an empty volume.
    for (path, name) in &kept {
        let mut tx = state.db.begin().await?;
        let taken_over = sqlx::query(
            "UPDATE app_volumes SET name = ?
              WHERE app_id = ? AND mount_path = ? AND kind = 'volume' AND owned = 1",
        )
        .bind(name)
        .bind(app_id)
        .bind(path)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if taken_over > 0 {
            sqlx::query("DELETE FROM app_image_volumes WHERE app_id = ? AND mount_path = ?")
                .bind(app_id)
                .bind(path)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
    }

    let mut volumes = app_volumes(state, app_id).await?;
    let mut declared: Vec<String> = state
        .runtime
        .image_volumes(image_id)
        .await?
        .iter()
        .map(|p| clean(p))
        .filter(|p| p.starts_with('/') && p != "/")
        .filter(|p| !volumes.iter().any(|v| clean(&v.target) == *p))
        .collect();
    declared.sort();
    declared.dedup();
    if declared.is_empty() {
        return Ok(volumes);
    }

    // Unnamed volumes of the containers this deployment replaces.
    let mut unnamed: HashMap<String, String> = HashMap::new();
    for id in state.runtime.list_by_label(LABEL_APP, app_id).await? {
        if let Some(container) = state.runtime.inspect_container_full(&id).await? {
            for m in container.mounts {
                if m.kind == "volume" && is_unnamed_volume(&m.source) {
                    unnamed.insert(clean(&m.destination), m.source);
                }
            }
        }
    }

    for path in declared {
        let name = match kept.iter().find(|(p, _)| *p == path) {
            Some((_, name)) => name.clone(),
            None => {
                let name = unnamed
                    .remove(&path)
                    .unwrap_or_else(|| format!("hoplet-app-{}", crate::state::new_id()));
                sqlx::query(
                    "INSERT INTO app_image_volumes (app_id, mount_path, name, created_at)
                     VALUES (?, ?, ?, ?)",
                )
                .bind(app_id)
                .bind(&path)
                .bind(&name)
                .bind(now())
                .execute(&state.db)
                .await?;
                log.line(
                    "deploy",
                    format!("Keeping {path} between deploys: the image declares it as a volume"),
                )
                .await;
                name
            }
        };
        volumes.push(VolumeMount::rw(name, path));
    }
    Ok(volumes)
}

/// Engines name volumes nobody named with 64 hex characters.
fn is_unnamed_volume(name: &str) -> bool {
    name.len() == 64 && name.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Delete an app's Hoplet-owned named volumes. Preserves adopted host bind mounts
/// and pre-existing external volumes (`owned = 0` or `kind = 'bind'`).
pub async fn remove_app_volumes(state: &AppState, app_id: &str) -> Result<()> {
    let owned: Vec<String> = sqlx::query_scalar(
        "SELECT name FROM app_volumes WHERE app_id = ? AND kind = 'volume' AND owned = 1
         UNION SELECT name FROM app_image_volumes WHERE app_id = ?",
    )
    .bind(app_id)
    .bind(app_id)
    .fetch_all(&state.db)
    .await?;
    for name in owned {
        state.runtime.remove_volume(&name).await?;
    }
    Ok(())
}

async fn acquire_build_permit<'a>(
    state: &'a AppState,
    log: &LogSink,
) -> Result<tokio::sync::SemaphorePermit<'a>> {
    use std::sync::atomic::Ordering;
    if let Ok(p) = state.deploys.build_lock.try_acquire() {
        return Ok(p);
    }
    let pos = state.deploys.build_waiting.fetch_add(1, Ordering::SeqCst) + 1;
    log.line(
        "build",
        format!("Build queued (position #{pos}); waiting for a build slot"),
    )
    .await;
    let permit = state
        .deploys
        .build_lock
        .acquire()
        .await
        .context("build queue closed");
    state.deploys.build_waiting.fetch_sub(1, Ordering::SeqCst);
    permit
}

async fn run_static_pipeline(
    state: &AppState,
    deployment_id: &str,
    app: &AppRow,
    preset: &Preset,
    log: &LogSink,
) -> Result<()> {
    let static_cfg = app
        .static_config
        .clone()
        .unwrap_or_else(|| hoplet_api::StaticSiteSpec {
            output: "dist".into(),
            spa: true,
            headers: std::collections::BTreeMap::new(),
            redirects: Vec::new(),
        });
    let build_cmd = app
        .build_cmd
        .clone()
        .unwrap_or_else(|| "npm run build".into());

    let _permit = acquire_build_permit(state, log).await?;
    let builds = state.config.data_dir.join("builds");
    tokio::fs::create_dir_all(&builds).await?;
    let work = tempfile::Builder::new()
        .prefix("static-")
        .tempdir_in(&builds)?;
    let export_dir = work.path().join("out");

    let source_dir = if let Some(sd) = preset.source_dir.as_deref() {
        Path::new(sd).to_path_buf()
    } else if app.source_kind == "git" {
        let checkout = work.path().join("src");
        clone_git_repo(state, deployment_id, app, &checkout, log).await?;
        checkout
    } else {
        bail!("static site requires a local upload or Git repository");
    };

    log.line(
        "build",
        format!(
            "Static build strategy: `{build_cmd}` → `{}` (served directly by Caddy, 0 MB RAM)",
            static_cfg.output
        ),
    )
    .await;

    let build_env = resolve_env_entries(state, app, &app.build_env).await?;
    log.enter("build");
    let build_res = state
        .runtime
        .build_static_export(
            &source_dir,
            &build_cmd,
            &static_cfg.output,
            &build_env,
            &export_dir,
            log,
        )
        .await;

    if let Some(sd) = preset.source_dir.as_deref() {
        let _ = tokio::fs::remove_dir_all(sd).await;
    }
    build_res?;

    set_status(state, deployment_id, "deploying").await?;
    log.enter("route");
    let data_dir = state.config.data_dir.clone();
    let app_id = app.id.clone();
    let dep_id = deployment_id.to_string();
    let (current_link, stats) = tokio::task::spawn_blocking(move || {
        crate::static_site::activate_static_release(&data_dir, &app_id, &dep_id, &export_dir)
    })
    .await
    .context("activating static release")??;

    log.line(
        "deploy",
        format!(
            "Pre-compressed {}/{} static assets (.br/.zst/.gz) and swapped symlink atomically",
            stats.files_compressed, stats.files_total
        ),
    )
    .await;

    let current_str = current_link.display().to_string();
    let release_str =
        crate::static_site::release_dir(&state.config.data_dir, &app.id, deployment_id)
            .display()
            .to_string();
    let previous = app
        .current_deployment_id
        .as_deref()
        .filter(|p| *p != deployment_id);
    let mut tx = state.db.begin().await?;
    sqlx::query(
        "UPDATE deployments SET status = 'running', static_dir = ?, finished_at = ? WHERE id = ?",
    )
    .bind(&release_str)
    .bind(now())
    .bind(deployment_id)
    .execute(&mut *tx)
    .await?;
    if let Some(prev) = previous {
        sqlx::query(
            "UPDATE deployments SET status = 'superseded' WHERE id = ? AND status = 'running'",
        )
        .bind(prev)
        .execute(&mut *tx)
        .await?;
    }
    sqlx::query(
        "UPDATE apps SET status = 'running', current_deployment_id = ?, static_root = ?,
                     sleeping = 0, secrets_restart_needed = 0, updated_at = ? WHERE id = ?",
    )
    .bind(deployment_id)
    .bind(&current_str)
    .bind(now())
    .bind(&app.id)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;

    let _ = proxy::sync(state).await;
    state.events.publish(
        &app.org_id,
        "deploy.finished",
        format!("Deployed static site {}", app.slug),
        None,
        Some(app.id.clone()),
        Some(deployment_id.to_owned()),
        Some("running".into()),
    );
    log.line("deploy", "Static site live via Caddy (0 MB idle RAM)")
        .await;
    Ok(())
}

/// Deploy a Docker Compose stack from a Git repo, staged local upload, or existing staged dir.
async fn run_compose_pipeline(
    state: &AppState,
    deployment_id: &str,
    app: &AppRow,
    preset: &Preset,
    log: &LogSink,
) -> Result<()> {
    let short = &deployment_id[deployment_id.len().saturating_sub(8)..];
    let live_dir = crate::compose::app_compose_dir(&state.config.data_dir, &app.id);
    let compose_parent = state.config.data_dir.join("compose");
    tokio::fs::create_dir_all(&compose_parent)
        .await
        .context("creating compose directory")?;

    let fast_restart = preset
        .commit_msg
        .as_deref()
        .is_some_and(|m| m == "Restart compose stack" || m == "Start compose stack")
        && preset.source_dir.is_none()
        && live_dir.is_dir();

    let (work_dir, staged_temp): (std::path::PathBuf, Option<std::path::PathBuf>) = if fast_restart
    {
        log.line(
            "deploy",
            "Reusing staged Docker Compose stack for fast start/restart",
        )
        .await;
        (live_dir.clone(), None)
    } else {
        let _permit = acquire_build_permit(state, log).await?;
        let next_dir = compose_parent.join(format!("{}.next-{short}", app.id));
        if next_dir.exists() {
            let _ = tokio::fs::remove_dir_all(&next_dir).await;
        }
        if let Some(sd) = preset.source_dir.as_deref() {
            let src = Path::new(sd);
            if tokio::fs::rename(src, &next_dir).await.is_err() {
                let src_owned = src.to_path_buf();
                let dst_owned = next_dir.clone();
                tokio::task::spawn_blocking(move || copy_tree(&src_owned, &dst_owned))
                    .await
                    .context("copying uploaded compose context")??;
                let _ = tokio::fs::remove_dir_all(src).await;
            }
            let check = next_dir.clone();
            tokio::task::spawn_blocking(move || verify_no_symlinks(&check))
                .await
                .context("verifying uploaded compose context safety")??;
        } else if app.source_kind == "git" {
            clone_git_repo(state, deployment_id, app, &next_dir, log).await?;
        } else if app.source_kind == "local"
            && let Some(recipe) = crate::catalog_stacks::recipe(&app.compose_path)
        {
            tokio::fs::create_dir(&next_dir).await?;
            tokio::fs::write(next_dir.join(&app.compose_path), recipe).await?;
            log.line(
                "build",
                format!("Using bundled recipe {}", app.compose_path),
            )
            .await;
        } else {
            bail!("Docker Compose apps require a Git repository or local folder upload");
        }
        (next_dir.clone(), Some(next_dir))
    };

    // Resolve user-configured env vars (including vault: secrets & ${databases.*.url})
    // without force-injecting PORT unless the user set it.
    let raw_env = load_env(state, &app.id).await?;
    let env = resolve_env_entries(state, app, &raw_env).await?;

    // Swap staged directory into its stable path BEFORE `compose up` so relative paths,
    // bind mounts, and `.hoplet.env` remain valid after the deployment finishes. Keep `backup_dir`
    // until `compose_up` and `wait_healthy` succeed so a broken deploy never clobbers the
    // previous healthy stack's staged files and `.hoplet.env`.
    let (active_dir, backup_dir) = if let Some(next_dir) = staged_temp {
        let backup_dir = compose_parent.join(format!("{}.prev-{short}", app.id));
        if backup_dir.exists() {
            let _ = tokio::fs::remove_dir_all(&backup_dir).await;
        }
        let had_live = live_dir.exists();
        if had_live {
            tokio::fs::rename(&live_dir, &backup_dir)
                .await
                .context("rotating previous compose directory")?;
        }
        if let Err(e) = tokio::fs::rename(&next_dir, &live_dir).await {
            if had_live {
                let _ = tokio::fs::rename(&backup_dir, &live_dir).await;
            }
            let _ = tokio::fs::remove_dir_all(&next_dir).await;
            return Err(e).context("activating compose staging directory");
        }
        (live_dir.clone(), had_live.then_some(backup_dir))
    } else {
        (work_dir, None)
    };

    let restore_backup = |live: std::path::PathBuf, backup: Option<std::path::PathBuf>| async move {
        if let Some(bak) = backup
            && bak.exists()
        {
            let _ = tokio::fs::remove_dir_all(&live).await;
            let _ = tokio::fs::rename(&bak, &live).await;
        }
    };

    set_status(state, deployment_id, "deploying").await?;
    log.enter("start");
    let outcome = match crate::compose::compose_up(
        state,
        &active_dir,
        &app.compose_path,
        app.compose_service.as_deref(),
        &app.id,
        &app.name,
        &app.slug,
        &app.project_id,
        deployment_id,
        app.port,
        &env,
        !fast_restart,
        log,
    )
    .await
    {
        Ok(o) => o,
        Err(e) => {
            restore_backup(live_dir, backup_dir).await;
            return Err(e);
        }
    };

    let started = Started {
        id: outcome.primary_container_id.clone(),
        host_port: outcome.host_port,
    };
    if let Err(e) = wait_healthy(state, &started, app, log).await {
        tail_container(state, &started.id, log).await;
        restore_backup(live_dir, backup_dir).await;
        return Err(e);
    }

    if let Some(bak) = backup_dir
        && bak.exists()
    {
        let _ = tokio::fs::remove_dir_all(&bak).await;
    }

    let previous = app
        .current_deployment_id
        .as_deref()
        .filter(|p| *p != deployment_id);
    let mut tx = state.db.begin().await?;
    sqlx::query(
        "UPDATE deployments SET status = 'running', container_id = ?, host_port = ?, finished_at = ?
          WHERE id = ?",
    )
    .bind(&started.id)
    .bind(i64::from(started.host_port))
    .bind(now())
    .bind(deployment_id)
    .execute(&mut *tx)
    .await?;
    if let Some(prev) = previous {
        sqlx::query(
            "UPDATE deployments SET status = 'superseded' WHERE id = ? AND status = 'running'",
        )
        .bind(prev)
        .execute(&mut *tx)
        .await?;
    }
    sqlx::query(
        "UPDATE apps SET status = 'running', current_deployment_id = ?, restart_count = 0,
                     sleeping = 0, secrets_restart_needed = 0, config_restart_needed = 0,
                     last_crash_at = NULL, last_crash_reason = NULL, updated_at = ? WHERE id = ?",
    )
    .bind(deployment_id)
    .bind(now())
    .bind(&app.id)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;

    log.line(
        "deploy",
        format!(
            "Compose stack {} (primary service: {}) is live",
            outcome.resolved_file, outcome.primary_service
        ),
    )
    .await;

    state.events.publish(
        &app.org_id,
        "deploy.finished",
        format!("Deployed compose stack {}", app.slug),
        None,
        Some(app.id.clone()),
        Some(deployment_id.to_owned()),
        Some("running".into()),
    );

    match proxy::sync(state).await {
        Ok(()) => log.line("deploy", "Proxy routes updated").await,
        Err(e) => {
            log.line(
                "deploy",
                format!(
                    "Warning: the proxy was not updated ({e:#}). Ingress service `{}` is running on 127.0.0.1:{}.",
                    outcome.primary_service, started.host_port
                ),
            )
            .await;
        }
    }

    // Retire any leftover non-compose containers from earlier build types (e.g. if switched from Dockerfile -> Compose).
    let live_dep_cids: std::collections::HashSet<String> = state
        .runtime
        .list_by_label(LABEL_DEPLOYMENT, deployment_id)
        .await
        .unwrap_or_default()
        .into_iter()
        .collect();
    let stale_ids: Vec<String> = state
        .runtime
        .list_by_label(LABEL_APP, &app.id)
        .await
        .unwrap_or_default()
        .into_iter()
        .filter(|id| *id != started.id && !live_dep_cids.contains(id))
        .collect();
    if !stale_ids.is_empty() {
        let runtime = state.runtime.clone();
        tokio::spawn(async move {
            for id in stale_ids {
                let _ = runtime.stop(&id, STOP_GRACE_SECS).await;
                let _ = runtime.remove(&id).await;
            }
        });
    }

    log.line(
        "deploy",
        format!(
            "Compose stack live ({} services) · ingress `{}` on 127.0.0.1:{}",
            outcome.service_names.len(),
            outcome.primary_service,
            started.host_port
        ),
    )
    .await;
    Ok(())
}

fn copy_tree(src: &Path, dst: &Path) -> Result<()> {
    std::fs::create_dir_all(dst)?;
    for entry in std::fs::read_dir(src)? {
        let entry = entry?;
        let ft = entry.file_type()?;
        if ft.is_symlink() {
            bail!("symbolic links are not allowed in uploaded compose context");
        }
        let from = entry.path();
        let to = dst.join(entry.file_name());
        if ft.is_dir() {
            copy_tree(&from, &to)?;
        } else if ft.is_file() {
            std::fs::copy(&from, &to)?;
        }
    }
    Ok(())
}

async fn load_and_resolve_env(state: &AppState, app: &AppRow) -> Result<Vec<(String, String)>> {
    let raw = load_env(state, &app.id).await?;
    let mut env = resolve_env_entries(state, app, &raw).await?;
    if !env.iter().any(|(k, _)| k == "PORT") {
        env.push(("PORT".into(), app.port.to_string()));
    }
    // Framework runtime defaults:
    let fw = app.framework.as_deref().unwrap_or("");
    if fw == "nextjs" && !env.iter().any(|(k, _)| k == "HOSTNAME") {
        env.push(("HOSTNAME".into(), "0.0.0.0".into()));
    }
    if matches!(fw, "django" | "flask" | "fastapi" | "python")
        && !env.iter().any(|(k, _)| k == "WEB_CONCURRENCY")
    {
        let cpus = std::thread::available_parallelism()
            .map(|n| n.get() as u32)
            .unwrap_or(2);
        let mem_bytes = app.memory_mb.map(hoplet_config::units::mb_to_bytes);
        let workers = hoplet_config::detect::recommended_python_concurrency(mem_bytes, cpus);
        env.push(("WEB_CONCURRENCY".into(), workers.to_string()));
    }
    if fw == "django" {
        let domains: Vec<String> =
            sqlx::query_scalar("SELECT host FROM domains WHERE app_id = ? ORDER BY host")
                .bind(&app.id)
                .fetch_all(&state.db)
                .await
                .unwrap_or_default();
        if !domains.is_empty() {
            if !env.iter().any(|(k, _)| k == "ALLOWED_HOSTS") {
                let mut hosts = domains.clone();
                hosts.push("127.0.0.1".into());
                hosts.push("localhost".into());
                env.push(("ALLOWED_HOSTS".into(), hosts.join(",")));
            }
            if !env.iter().any(|(k, _)| k == "CSRF_TRUSTED_ORIGINS") {
                let origins: Vec<String> = domains.iter().map(|h| format!("https://{h}")).collect();
                env.push(("CSRF_TRUSTED_ORIGINS".into(), origins.join(",")));
            }
        }
    }
    Ok(env)
}

async fn resolve_env_entries(
    state: &AppState,
    app: &AppRow,
    entries: &[(String, String)],
) -> Result<Vec<(String, String)>> {
    let mut out = Vec::with_capacity(entries.len());
    for (k, raw_v) in entries {
        let mut val = raw_v.clone();
        if let Some(vault_path) = val.trim().strip_prefix("vault:") {
            let path = vault_path.trim();
            let enc: Option<String> = sqlx::query_scalar(
                "SELECT value_enc FROM project_secrets WHERE project_id = ? AND path = ?",
            )
            .bind(&app.project_id)
            .bind(path)
            .fetch_optional(&state.db)
            .await?;
            let Some(enc) = enc else {
                bail!(
                    "env {k} references `vault:{path}` which does not exist (run `hoplet secrets set {path}`)"
                );
            };
            val = state
                .vault
                .decrypt(&enc)
                .with_context(|| format!("decrypting vault:{path}"))?;
        } else if val.contains("${services.") || val.contains("${databases.") {
            val = resolve_interpolations(state, &app.project_id, &val).await?;
        }
        out.push((k.clone(), val));
    }
    Ok(out)
}

async fn resolve_interpolations(state: &AppState, project_id: &str, input: &str) -> Result<String> {
    let mut result = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(start) = rest.find("${") {
        result.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        let Some(end) = after.find('}') else {
            result.push_str(&rest[start..]);
            return Ok(result);
        };
        let expr = after[..end].trim();
        if let Some(svc_part) = expr.strip_prefix("services.")
            && let Some(svc_name) = svc_part.strip_suffix(".url")
        {
            let row: Option<(String, i64)> = sqlx::query_as(
                "SELECT slug, port FROM apps WHERE project_id = ? AND name = ? AND parent_app_id IS NULL",
            )
            .bind(project_id)
            .bind(svc_name)
            .fetch_optional(&state.db)
            .await?;
            if let Some((slug, port)) = row {
                result.push_str(&format!("http://{slug}:{port}"));
            } else {
                bail!("interpolation `${{{expr}}}`: service `{svc_name}` not found");
            }
        } else if let Some(db_part) = expr.strip_prefix("databases.")
            && let Some(db_name) = db_part.strip_suffix(".url")
        {
            let row = sqlx::query(
                "SELECT engine, slug, port, username, db_name, password_enc
                   FROM databases WHERE project_id = ? AND name = ?",
            )
            .bind(project_id)
            .bind(db_name)
            .fetch_optional(&state.db)
            .await?;
            if let Some(r) = row {
                let engine = hoplet_api::DatabaseEngine::parse(r.get("engine"))
                    .unwrap_or(hoplet_api::DatabaseEngine::Postgres);
                let password = state.vault.decrypt(&r.get::<String, _>("password_enc"))?;
                let host: String = r.get("slug");
                let port = u16::try_from(r.get::<i64, _>("port")).unwrap_or(5432);
                let username: String = r.get("username");
                let db_name_col: String = r.get("db_name");
                let url = crate::databases::engine_spec(engine).url(
                    &username,
                    &password,
                    &host,
                    port,
                    &db_name_col,
                );
                result.push_str(&url);
            } else {
                bail!("interpolation `${{{expr}}}`: database `{db_name}` not found");
            }
        } else {
            result.push_str(&format!("${{{expr}}}"));
        }
        rest = &after[end + 1..];
    }
    result.push_str(rest);
    Ok(result)
}

async fn load_env(state: &AppState, app_id: &str) -> Result<Vec<(String, String)>> {
    let rows = sqlx::query("SELECT key, value_enc FROM env_vars WHERE app_id = ? ORDER BY key")
        .bind(app_id)
        .fetch_all(&state.db)
        .await?;
    rows.iter()
        .map(|r| {
            let key: String = r.get("key");
            let value = state
                .vault
                .decrypt(&r.get::<String, _>("value_enc"))
                .with_context(|| format!("decrypting environment variable {key}"))?;
            Ok((key, value))
        })
        .collect()
}

/// Wait until a freshly started container passes health checks (2 consecutive
/// passes on HTTP `health_path` or TCP port). Shared by `deploy` and `adopt`.
pub async fn wait_container_healthy(
    state: &AppState,
    started: &Started,
    port: u16,
    health_path: Option<&str>,
    log: &LogSink,
) -> Result<()> {
    wait_container_healthy_with_timeout(state, started, port, health_path, HEALTH_TIMEOUT, log)
        .await
}

pub async fn wait_container_healthy_with_timeout(
    state: &AppState,
    started: &Started,
    port: u16,
    health_path: Option<&str>,
    timeout: Duration,
    log: &LogSink,
) -> Result<()> {
    const BACKOFF_MS: &[u64] = &[100, 150, 250, 500, 700];
    let what = match health_path {
        Some(path) => format!("GET {path} on port {port}"),
        None => format!("port {port}"),
    };
    log.enter("health_check");
    log.line("deploy", format!("Waiting for {what}")).await;
    let begin = Instant::now();
    // An engine's port forwarder can accept connections before the process
    // listens, so one success is not enough: the container must also still
    // be running on the next look.
    let mut passes = 0;
    let mut attempt: usize = 0;
    let mut last_http_status: Option<u16> = None;
    loop {
        match state.runtime.state(&started.id).await? {
            ContainerState::Exited(code) => bail!(
                "the container exited{} before it became healthy. Its last output is above",
                code.map(|c| format!(" with code {c}")).unwrap_or_default()
            ),
            ContainerState::Missing => bail!("the container disappeared before it became healthy"),
            ContainerState::Running | ContainerState::Other(_) => {}
        }
        let ok = match health_path {
            Some(path) => {
                let url = format!("http://127.0.0.1:{}{path}", started.host_port);
                match state.deploys.http.get(&url).send().await {
                    Ok(r) => {
                        let code = r.status().as_u16();
                        last_http_status = Some(code);
                        code < 400
                    }
                    Err(_) => false,
                }
            }
            None => tcp_ready(started.host_port).await,
        };
        passes = if ok { passes + 1 } else { 0 };
        if passes >= 2 {
            log.line(
                "deploy",
                format!("Healthy after {:.1}s", begin.elapsed().as_secs_f32()),
            )
            .await;
            return Ok(());
        }
        if begin.elapsed() > timeout {
            if let Some(code) = last_http_status {
                bail!(
                    "{what} returned HTTP {code} for {}s (expected 2xx/3xx). Check the health path and container logs",
                    timeout.as_secs(),
                );
            }
            bail!(
                "nothing answered on {what} within {}s. Check that the app listens on 0.0.0.0:{port} \
                 (not 127.0.0.1) and that the port setting matches",
                timeout.as_secs(),
            );
        }
        let delay_ms = if passes > 0 {
            100
        } else {
            BACKOFF_MS[attempt.min(BACKOFF_MS.len() - 1)]
        };
        attempt += 1;
        tokio::time::sleep(Duration::from_millis(delay_ms)).await;
    }
}

/// Wait until the new container answers, or explain why it does not.
async fn wait_healthy(
    state: &AppState,
    started: &Started,
    app: &AppRow,
    log: &LogSink,
) -> Result<()> {
    let deadline =
        HEALTH_TIMEOUT + Duration::from_secs(u64::from(app.health_grace_secs.unwrap_or(0)));
    wait_container_healthy_with_timeout(
        state,
        started,
        app.port,
        app.health_path.as_deref(),
        deadline,
        log,
    )
    .await
}

/// The engine network shared by one project's apps and databases. Projects
/// cannot reach each other's containers.
pub fn project_network(project_id: &str) -> String {
    let tail = &project_id[project_id.len().saturating_sub(12)..];
    format!("hoplet-{tail}")
}

/// Whether something really listens behind a published loopback port.
///
/// Docker's port forwarder accepts a connection even when nothing listens in
/// the container yet, then closes it. So after connecting we wait briefly:
/// a close means "not yet", silence or data means a real server holds it.
pub async fn tcp_ready(host_port: u16) -> bool {
    use tokio::io::AsyncReadExt;
    let connect = tokio::net::TcpStream::connect(("127.0.0.1", host_port));
    let Ok(Ok(mut stream)) = tokio::time::timeout(Duration::from_secs(2), connect).await else {
        return false;
    };
    let mut byte = [0u8; 1];
    match tokio::time::timeout(Duration::from_millis(150), stream.read(&mut byte)).await {
        Err(_) => true,
        Ok(Ok(n)) => n > 0,
        Ok(Err(_)) => false,
    }
}

/// Copy the container's last output into the deployment log.
async fn tail_container(state: &AppState, id: &str, log: &LogSink) {
    let mut lines = state.runtime.logs(id, 40, false);
    while let Some(Ok(msg)) = lines.next().await {
        log.line(msg.stream, msg.line).await;
    }
}

// --------------------------------------------------------- local source build

/// Build an image from a staged local context uploaded by `hoplet up --remote-build`.
/// Supports `Dockerfile`, `Containerfile`, or Railpack auto-detection.
async fn build_from_local_dir(
    state: &AppState,
    app: &AppRow,
    context: &Path,
    tag: &str,
    log: &LogSink,
) -> Result<()> {
    log.enter("detect");
    validate_relative_path(&app.dockerfile_path).map_err(|m| anyhow!(m))?;
    let ctx_check = context.to_path_buf();
    tokio::task::spawn_blocking(move || verify_no_symlinks(&ctx_check))
        .await
        .context("verifying uploaded context safety")??;

    // Resolve Dockerfile or Containerfile unless BuildType::Railpack explicitly skips Dockerfiles.
    let chosen_dockerfile = if app.build_type == hoplet_api::BuildType::Railpack {
        None
    } else {
        let candidates: Vec<&str> = if app.dockerfile_path == DEFAULT_DOCKERFILE {
            vec![DEFAULT_DOCKERFILE, "Containerfile"]
        } else {
            vec![app.dockerfile_path.as_str()]
        };
        let mut found = None;
        for candidate in candidates {
            let meta = tokio::fs::symlink_metadata(context.join(candidate)).await;
            match meta {
                Ok(m) if m.file_type().is_symlink() => {
                    bail!("the {candidate} path cannot be a symbolic link");
                }
                Ok(m) if m.is_file() => {
                    found = Some(candidate.to_string());
                    break;
                }
                _ => {}
            }
        }
        found
    };

    let Some(dockerfile) = chosen_dockerfile else {
        if app.build_type == hoplet_api::BuildType::Dockerfile
            || (app.build_type == hoplet_api::BuildType::Auto
                && app.dockerfile_path != DEFAULT_DOCKERFILE)
        {
            bail!(
                "no Dockerfile found at {} in the uploaded directory. Check the Dockerfile path or switch build type to Railpack in settings",
                app.dockerfile_path
            );
        }
        let detected = hoplet_config::detect_dir(context);
        log.line(
            "build",
            format!(
                "Detected {} ({}) · strategy: Railpack",
                detected.framework_label, detected.runtime
            ),
        )
        .await;
        for hint in &detected.hints {
            log.line("build", format!("Hint: {}", hint.message)).await;
        }
        let builds = state.config.data_dir.join("builds");
        tokio::fs::create_dir_all(&builds).await?;
        let work = tempfile::Builder::new()
            .prefix("local-plan-")
            .tempdir_in(&builds)?;
        let bin = crate::railpack::binary(&state.config.data_dir, log).await?;
        let plan_dir = work.path().join("plan");
        let resolved_build_env = resolve_env_entries(state, app, &app.build_env).await?;
        let prep_opts = crate::railpack::PrepareOptions {
            build_cmd: app.build_cmd.as_deref().or(detected.build_cmd.as_deref()),
            start_cmd: app.start_cmd.as_deref().or(detected.start_cmd.as_deref()),
            packages: None,
            build_env: &resolved_build_env,
        };
        crate::railpack::prepare_with(&bin, context, &plan_dir, &prep_opts, log).await?;
        log.enter("build");
        log.line("build", format!("Building {tag}")).await;
        return state
            .runtime
            .build_plan(
                PlanSpec {
                    context: context.to_path_buf(),
                    plan_dir,
                    work_dir: work.path().to_path_buf(),
                    frontend: crate::railpack::FRONTEND.to_string(),
                    tag: tag.to_string(),
                    build_args: resolved_build_env,
                    cache_key: Some(format!("hoplet-app-{}", app.id)),
                },
                log,
            )
            .await;
    };

    let resolved_build_env = resolve_env_entries(state, app, &app.build_env).await?;
    log.line(
        "build",
        format!("Building {tag} from uploaded context ({dockerfile})"),
    )
    .await;
    state
        .runtime
        .build(
            BuildSpec {
                context: context.to_path_buf(),
                dockerfile,
                tag: tag.to_string(),
                labels: HashMap::from([
                    (LABEL_MANAGED.to_string(), "true".to_string()),
                    (LABEL_APP.to_string(), app.id.clone()),
                ]),
                build_args: resolved_build_env,
            },
            log,
        )
        .await
}

// ------------------------------------------------------------------ git build

/// Shallow-clone `app`'s Git repository into `checkout` using safe Git flags and
/// GitHub App auth when available, verify no symlinks, and record commit SHA/subject.
async fn clone_git_repo(
    state: &AppState,
    deployment_id: &str,
    app: &AppRow,
    checkout: &Path,
    log: &LogSink,
) -> Result<()> {
    let url = app
        .git_url
        .as_deref()
        .context("the app has no repository URL set")?;
    validate_git_url_with(url, state.config.allow_private_git).map_err(|m| anyhow!(m))?;
    validate_git_remote_ip(url, state.config.allow_private_git).await?;

    log.enter("clone");
    log.line("build", format!("Cloning {url}")).await;
    let mut cmd = tokio::process::Command::new("git");
    cmd.args(GIT_SAFE_CONFIG)
        .args(["clone", "--depth", "1", "--single-branch", "--no-tags"]);
    if let Some(branch) = app.git_branch.as_deref().filter(|b| !b.is_empty()) {
        cmd.args(["--branch", branch]);
    }
    cmd.arg("--").arg(url).arg(checkout);

    let auth = crate::github::clone_auth(state, &app.org_id, url).await;
    match &auth {
        Ok(Some(env)) => {
            log.line("build", "Using the GitHub App's access to this repository")
                .await;
            cmd.envs(env.iter().map(|(k, v)| (k.as_str(), v.as_str())));
        }
        Ok(None) => {}
        Err(e) => {
            log.line(
                "build",
                format!("Could not get GitHub App access ({e:#}); trying without it"),
            )
            .await;
        }
    }
    run_logged(cmd, CLONE_TIMEOUT, log).await.context(
        "git clone failed. Check the repository URL and branch, and that the repository is \
         public or the GitHub App is installed on it",
    )?;
    log.enter("detect");

    let checkout_for_check = checkout.to_path_buf();
    tokio::task::spawn_blocking(move || verify_no_symlinks(&checkout_for_check))
        .await
        .context("verifying checkout safety")??;

    let sha = git_output(checkout, &["rev-parse", "HEAD"])
        .await
        .unwrap_or_default();
    let msg = git_output(checkout, &["log", "-1", "--pretty=%s"])
        .await
        .unwrap_or_default();
    if !sha.is_empty() {
        log.line(
            "build",
            format!("Commit {} {msg}", &sha[..sha.len().min(10)]),
        )
        .await;
        sqlx::query("UPDATE deployments SET commit_sha = ?, commit_msg = ? WHERE id = ?")
            .bind(&sha)
            .bind(msg.chars().take(200).collect::<String>())
            .bind(deployment_id)
            .execute(&state.db)
            .await?;
    }
    Ok(())
}

async fn build_from_git(
    state: &AppState,
    deployment_id: &str,
    app: &AppRow,
    tag: &str,
    log: &LogSink,
) -> Result<()> {
    validate_relative_path(&app.dockerfile_path).map_err(|m| anyhow!(m))?;

    let builds = state.config.data_dir.join("builds");
    tokio::fs::create_dir_all(&builds)
        .await
        .context("creating the build directory")?;
    let dir = tempfile::Builder::new()
        .prefix("build-")
        .tempdir_in(&builds)
        .context("creating a build directory")?;
    let checkout = dir.path().join("src");

    clone_git_repo(state, deployment_id, app, &checkout, log).await?;

    let chosen_dockerfile = if app.build_type == hoplet_api::BuildType::Railpack {
        None
    } else {
        let candidates: Vec<&str> = if app.dockerfile_path == DEFAULT_DOCKERFILE {
            vec![DEFAULT_DOCKERFILE, "Containerfile"]
        } else {
            vec![app.dockerfile_path.as_str()]
        };
        let mut found = None;
        for candidate in candidates {
            match tokio::fs::symlink_metadata(checkout.join(candidate)).await {
                Ok(m) if m.file_type().is_symlink() => {
                    bail!("the Dockerfile path cannot be a symbolic link");
                }
                Ok(m) if m.is_file() => {
                    found = Some(candidate.to_string());
                    break;
                }
                _ => {}
            }
        }
        found
    };

    let Some(dockerfile) = chosen_dockerfile else {
        // Explicit Dockerfile mode (or a custom path in Auto mode) must fail clearly
        // instead of silently falling back to Railpack.
        if app.build_type == hoplet_api::BuildType::Dockerfile
            || (app.build_type == hoplet_api::BuildType::Auto
                && app.dockerfile_path != DEFAULT_DOCKERFILE)
        {
            bail!(
                "no Dockerfile found at {} in the repository. Set the Dockerfile path or switch build type to Railpack in the app's settings",
                app.dockerfile_path
            );
        }
        let detected = hoplet_config::detect_dir(&checkout);
        log.line(
            "build",
            format!(
                "Detected {} ({}) · strategy: Railpack",
                detected.framework_label, detected.runtime
            ),
        )
        .await;
        for hint in &detected.hints {
            log.line("build", format!("Hint: {}", hint.message)).await;
        }
        let bin = crate::railpack::binary(&state.config.data_dir, log).await?;
        let plan_dir = dir.path().join("plan");
        let resolved_build_env = resolve_env_entries(state, app, &app.build_env).await?;
        let prep_opts = crate::railpack::PrepareOptions {
            build_cmd: app.build_cmd.as_deref().or(detected.build_cmd.as_deref()),
            start_cmd: app.start_cmd.as_deref().or(detected.start_cmd.as_deref()),
            packages: None,
            build_env: &resolved_build_env,
        };
        crate::railpack::prepare_with(&bin, &checkout, &plan_dir, &prep_opts, log).await?;
        log.enter("build");
        log.line("build", format!("Building {tag}")).await;
        return state
            .runtime
            .build_plan(
                PlanSpec {
                    context: checkout,
                    plan_dir,
                    work_dir: dir.path().to_path_buf(),
                    frontend: crate::railpack::FRONTEND.to_string(),
                    tag: tag.to_string(),
                    build_args: resolved_build_env,
                    cache_key: Some(format!("hoplet-app-{}", app.id)),
                },
                log,
            )
            .await;
    };

    let resolved_build_env = resolve_env_entries(state, app, &app.build_env).await?;
    log.enter("build");
    log.line("build", format!("Building {tag} ({dockerfile})"))
        .await;
    state
        .runtime
        .build(
            BuildSpec {
                context: checkout,
                dockerfile,
                tag: tag.to_string(),
                labels: HashMap::from([
                    (LABEL_MANAGED.to_string(), "true".to_string()),
                    (LABEL_APP.to_string(), app.id.clone()),
                ]),
                build_args: resolved_build_env,
            },
            log,
        )
        .await
    // `dir` is removed here, on success and on failure.
}

/// Run a command, sending its output to the log. Fails on a non-zero exit.
async fn run_logged(
    mut cmd: tokio::process::Command,
    limit: Duration,
    log: &LogSink,
) -> Result<()> {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_ASKPASS", "true")
        .kill_on_drop(true);
    let mut child = cmd
        .spawn()
        .context("starting git. Is git installed on this server?")?;
    let out = child.stdout.take().expect("stdout is piped");
    let err = child.stderr.take().expect("stderr is piped");
    let pump = |reader: Box<dyn tokio::io::AsyncRead + Send + Unpin>, log: LogSink| async move {
        let mut lines = BufReader::new(reader).lines();
        while let Ok(Some(line)) = lines.next_line().await {
            log.line("build", line).await;
        }
    };
    let work = async {
        let (_, _, status) = tokio::join!(
            pump(Box::new(out), log.clone()),
            pump(Box::new(err), log.clone()),
            child.wait()
        );
        status
    };
    let status = tokio::time::timeout(limit, work)
        .await
        .map_err(|_| anyhow!("timed out after {}s", limit.as_secs()))??;
    if !status.success() {
        bail!("exited with {status}");
    }
    Ok(())
}

async fn git_output(dir: &Path, args: &[&str]) -> Option<String> {
    let out = tokio::process::Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .await
        .ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// Strict git configuration flags shared by `git clone` and `git ls-remote`.
pub const GIT_SAFE_CONFIG: &[&str] = &[
    "-c",
    "protocol.allow=never",
    "-c",
    "protocol.https.allow=always",
    "-c",
    "protocol.ssh.allow=always",
    "-c",
    "http.followRedirects=false",
    "-c",
    "core.symlinks=false",
];

/// Extract `(host, port)` from an `https://`, `ssh://`, or `git@host:path` URL.
pub fn git_url_host_port(url: &str) -> Option<(String, u16)> {
    if url.starts_with("https://") || url.starts_with("ssh://") {
        let parsed = url::Url::parse(url).ok()?;
        let host = parsed.host_str()?.to_owned();
        let default_port = if parsed.scheme() == "ssh" { 22 } else { 443 };
        return Some((host, parsed.port().unwrap_or(default_port)));
    }
    if let Some((user_host, _path)) = url.split_once(':')
        && let Some((_user, host)) = user_host.split_once('@')
        && !host.is_empty()
    {
        return Some((host.to_owned(), 22));
    }
    None
}

/// Resolve the Git host and refuse loopback, private, link-local, or CGNAT IPs
/// unless `allow_private` is enabled.
pub async fn validate_git_remote_ip(url: &str, allow_private: bool) -> Result<()> {
    let Some((host, port)) = git_url_host_port(url) else {
        bail!("the repository URL has no valid host");
    };
    crate::access::resolve_and_validate_host(&host, port, allow_private)
        .await
        .context("checking the repository host address")?;
    Ok(())
}

/// Reject any symbolic links anywhere inside the checked-out worktree (ignoring `.git`).
fn verify_no_symlinks(root: &Path) -> Result<()> {
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir)
            .with_context(|| format!("inspecting checkout {}", dir.display()))?
        {
            let entry = entry?;
            let name = entry.file_name();
            if dir == root && name == ".git" {
                continue;
            }
            let ft = entry.file_type()?;
            if ft.is_symlink() {
                bail!("repository checkout contains a symbolic link, which is not allowed");
            }
            if ft.is_dir() {
                stack.push(entry.path());
            }
        }
    }
    Ok(())
}

/// Accept only remote repositories over HTTPS or SSH, blocking loopback/private
/// hosts by default.
#[cfg(test)]
pub fn validate_git_url(url: &str) -> Result<(), &'static str> {
    validate_git_url_with(url, false)
}

/// Accept only remote repositories over HTTPS or SSH.
///
/// Local paths, `file`/`ext` transports, and (unless `allow_private` is true)
/// internal/loopback hosts are rejected up front.
pub fn validate_git_url_with(url: &str, allow_private: bool) -> Result<(), &'static str> {
    if url.len() > 512 || url.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("the repository URL contains spaces or control characters");
    }
    if url.starts_with('-') {
        return Err("the repository URL cannot start with a dash");
    }
    if let Some(rest) = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("ssh://"))
    {
        if rest.is_empty() || rest.starts_with('/') || rest.starts_with('-') {
            return Err("the repository URL has no host");
        }
        let Ok(parsed) = url::Url::parse(url) else {
            return Err("the repository URL is not valid");
        };
        let Some(host) = parsed.host_str().filter(|h| !h.is_empty()) else {
            return Err("the repository URL has no host");
        };
        if !allow_private && crate::access::is_blocked_hostname(host) {
            return Err("the repository URL cannot point to a loopback, private, or local address");
        }
        return Ok(());
    }
    // scp-style: git@host:owner/repo.git
    if let Some((user_host, path)) = url.split_once(':')
        && let Some((user, host)) = user_host.split_once('@')
        && !user.is_empty()
        && !host.is_empty()
        && !path.is_empty()
        && !path.starts_with('/')
        && user
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        && host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.')
    {
        if !allow_private && crate::access::is_blocked_hostname(host) {
            return Err("the repository URL cannot point to a loopback, private, or local address");
        }
        return Ok(());
    }
    Err("use an https:// or ssh:// repository URL, or the git@host:owner/repo form")
}

/// A path inside the repository: relative, with no `..` and no root.
pub fn validate_relative_path(path: &str) -> Result<(), &'static str> {
    if path.is_empty() || path.len() > 255 || path.chars().any(char::is_control) {
        return Err("the path is empty, too long, or contains control characters");
    }
    if Path::new(path)
        .components()
        .all(|c| matches!(c, Component::Normal(_) | Component::CurDir))
    {
        Ok(())
    } else {
        Err("the path must stay inside the repository (no leading / and no ..)")
    }
}

// ----------------------------------------------------------------------- logs

/// Persist log lines in batched single-statement multi-row inserts so a chatty
/// build costs minimal overhead and a transient `SQLITE_FULL` error can never
/// strand an uncommitted transaction lock in the connection pool.
async fn write_logs(state: AppState, deployment_id: String, mut rx: mpsc::Receiver<LogMsg>) {
    let mut seq: i64 = sqlx::query_scalar(
        "SELECT COALESCE(MAX(seq), 0) FROM deployment_logs WHERE deployment_id = ?",
    )
    .bind(&deployment_id)
    .fetch_one(&state.db)
    .await
    .unwrap_or(0);
    let mut batch = Vec::with_capacity(100);
    while let Some(first) = rx.recv().await {
        batch.push(first);
        while batch.len() < 100 {
            match rx.try_recv() {
                Ok(m) => batch.push(m),
                Err(_) => break,
            }
        }
        let ts = now();
        let mut qb: QueryBuilder<sqlx::Sqlite> = QueryBuilder::new(
            "INSERT INTO deployment_logs (deployment_id, seq, ts, stream, line) ",
        );
        qb.push_values(&batch, |mut b, m| {
            seq += 1;
            b.push_bind(&deployment_id)
                .push_bind(seq)
                .push_bind(&ts)
                .push_bind(m.stream)
                .push_bind(&m.line);
        });
        if let Err(e) = qb.build().execute(&state.db).await {
            tracing::error!(error = %e, "writing deployment logs");
        }
        batch.clear();
        state.deploys.touch_deployment(&deployment_id);
    }
}

/// Stop and remove every container of an app. Used by stop and delete.
pub async fn remove_app_containers(state: &AppState, app_id: &str) -> Result<()> {
    let _ = crate::compose::compose_down(state, app_id, false).await;
    for id in state.runtime.list_by_label(LABEL_APP, app_id).await? {
        state.runtime.stop(&id, STOP_GRACE_SECS).await?;
        state.runtime.remove(&id).await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disk_guard_threshold() {
        const GB: u64 = 1024 * 1024 * 1024;
        assert_eq!(short_of_disk(100 * GB, 10 * GB), None);
        assert_eq!(short_of_disk(100 * GB, 99 * GB + GB / 2), Some(GB / 2));
        assert_eq!(
            short_of_disk(100 * GB, 99 * GB),
            None,
            "exactly 1 GiB free is allowed"
        );
        assert_eq!(short_of_disk(0, 0), None, "unknown totals never block");
        assert_eq!(
            short_of_disk(GB, 2 * GB),
            Some(0),
            "used above total saturates"
        );
    }

    #[test]
    fn git_urls() {
        for ok in [
            "https://github.com/acme/app.git",
            "ssh://git@github.com/acme/app.git",
            "git@github.com:acme/app.git",
        ] {
            assert!(validate_git_url(ok).is_ok(), "{ok}");
        }
        for bad in [
            "",
            "/etc",
            "file:///etc",
            "ext::sh -c id",
            "--upload-pack=touch /tmp/x",
            "-oProxyCommand=id@host:x",
            "https://",
            "https://-evil",
            "http://github.com/acme/app",
            "git@github.com:/abs",
            "https://github.com/a b",
            "https://127.0.0.1/acme/app.git",
            "https://169.254.169.254/latest/meta-data",
            "ssh://git@10.0.0.1/acme/app.git",
            "git@localhost:acme/app.git",
        ] {
            assert!(validate_git_url(bad).is_err(), "{bad}");
        }
        assert!(validate_git_url_with("https://10.0.0.1/acme/app.git", true).is_ok());
    }

    #[test]
    fn verify_no_symlinks_rejects_symlinks_in_checkout() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("README.md"), "ok").unwrap();
        assert!(verify_no_symlinks(dir.path()).is_ok());

        std::os::unix::fs::symlink("/etc/passwd", dir.path().join("Dockerfile")).unwrap();
        assert!(verify_no_symlinks(dir.path()).is_err());
    }

    #[test]
    fn relative_paths() {
        for ok in ["Dockerfile", "docker/Dockerfile.prod", "./Dockerfile"] {
            assert!(validate_relative_path(ok).is_ok(), "{ok}");
        }
        for bad in ["", "/Dockerfile", "../Dockerfile", "a/../../b"] {
            assert!(validate_relative_path(bad).is_err(), "{bad}");
        }
    }

    #[tokio::test]
    async fn recover_removes_interrupted_container_and_resumes_paused_stateful_app() {
        use std::sync::{Arc, Mutex};

        #[derive(Default)]
        struct MockState {
            removed: Vec<String>,
            started: Vec<String>,
            prev_running: bool,
        }

        struct MockRuntime(Arc<Mutex<MockState>>);

        #[async_trait::async_trait]
        impl crate::runtime::Runtime for MockRuntime {
            async fn info(&self) -> Result<crate::runtime::EngineInfo> {
                Ok(crate::runtime::EngineInfo {
                    name: "docker".into(),
                    version: "27.0".into(),
                })
            }
            async fn pull(&self, _: &str, _: &LogSink) -> Result<()> {
                Ok(())
            }
            async fn build(&self, _: BuildSpec, _: &LogSink) -> Result<()> {
                Ok(())
            }
            async fn build_plan(&self, _: PlanSpec, _: &LogSink) -> Result<()> {
                Ok(())
            }
            async fn run(&self, _: &ContainerSpec) -> Result<Started> {
                bail!("unused")
            }
            async fn state(&self, id: &str) -> Result<ContainerState> {
                Ok(self
                    .health(id)
                    .await?
                    .map_or(ContainerState::Missing, |h| h.state))
            }
            async fn health(&self, id: &str) -> Result<Option<crate::runtime::Health>> {
                let s = self.0.lock().unwrap();
                if id == "cid-prev" {
                    Ok(Some(crate::runtime::Health {
                        previous_uptime_secs: None,
                        state: if s.prev_running {
                            ContainerState::Running
                        } else {
                            ContainerState::Exited(Some(0))
                        },
                        restart_count: 0,
                        oom_killed: false,
                        exit_code: Some(0),
                        host_port: Some(24567),
                    }))
                } else {
                    Ok(None)
                }
            }
            async fn start(&self, id: &str) -> Result<()> {
                let mut s = self.0.lock().unwrap();
                s.started.push(id.to_string());
                if id == "cid-prev" {
                    s.prev_running = true;
                }
                Ok(())
            }
            async fn stop(&self, _: &str, _: u32) -> Result<()> {
                Ok(())
            }
            async fn remove(&self, id: &str) -> Result<()> {
                self.0.lock().unwrap().removed.push(id.to_string());
                Ok(())
            }
            fn logs_with(
                &self,
                _: &str,
                _: crate::runtime::LogOptions,
            ) -> crate::runtime::LogStream {
                Box::pin(futures_util::stream::empty())
            }
            async fn list_by_label(&self, label: &str, value: &str) -> Result<Vec<String>> {
                if label == LABEL_DEPLOYMENT && value == "dep-interrupted" {
                    Ok(vec!["cid-half-new".into()])
                } else {
                    Ok(vec![])
                }
            }
            async fn remove_volume(&self, _: &str) -> Result<()> {
                Ok(())
            }
            async fn remove_network(&self, _: &str) -> Result<()> {
                Ok(())
            }
            async fn shell(&self, _: &str, _: u16, _: u16) -> Result<crate::runtime::Shell> {
                bail!("unused")
            }
            async fn image_id(&self, _: &str) -> Result<Option<String>> {
                Ok(None)
            }
            async fn usage(&self, _: &str) -> Result<Option<crate::runtime::Usage>> {
                Ok(None)
            }
            async fn resize_shell(&self, _: &str, _: u16, _: u16) -> Result<()> {
                Ok(())
            }
            async fn exec(
                &self,
                _: &str,
                _: Vec<String>,
                _: Vec<String>,
                _: Option<crate::runtime::ByteReader>,
                _: crate::runtime::ByteWriter,
            ) -> Result<crate::runtime::ExecOutcome> {
                bail!("unused")
            }
        }

        struct NoopProxy;
        #[async_trait::async_trait]
        impl crate::proxy::Proxy for NoopProxy {
            async fn ready(&self) -> bool {
                true
            }
            async fn apply(
                &self,
                _: &[crate::proxy::Route],
                _: Option<&hoplet_api::DashboardDomain>,
                _: &[String],
            ) -> Result<()> {
                Ok(())
            }
            fn ports(&self) -> (u16, u16) {
                (80, 443)
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let db = crate::state::open_db(&format!(
            "sqlite://{}",
            dir.path().join("hoplet.db").display()
        ))
        .await
        .unwrap();
        let vault = crate::crypto::Vault::open(dir.path()).unwrap();
        let mock = Arc::new(Mutex::new(MockState::default()));
        let state = AppState {
            db: db.clone(),
            vault,
            config: Arc::new(crate::state::Config {
                data_dir: dir.path().to_path_buf(),
                secure_cookies: false,
                github_api: "http://127.0.0.1".into(),
                github_web: "http://127.0.0.1".into(),
                poll_interval: 0,
                allow_private_alerts: false,
                allow_private_git: false,
                allow_local_storage: false,
                enable_api_docs: false,
                mode: hoplet_api::ServerMode::Full,
                listen_port: 7460,
            }),
            runtime: Arc::new(MockRuntime(mock.clone())),
            proxy: Arc::new(NoopProxy),
            deploys: Arc::new(Deployer::new().unwrap()),
            access: crate::access::DashboardAccess::default(),
            caches: Arc::new(crate::state::RuntimeCaches::default()),
            events: Arc::new(crate::events::EventBus::new()),
            idle: Arc::new(crate::activator::IdleTracker::default()),
        };

        sqlx::query("INSERT INTO organizations (id, name, slug) VALUES ('org1', 'Acme', 'acme')")
            .execute(&db)
            .await
            .unwrap();
        sqlx::query("INSERT INTO projects (id, org_id, name, slug, description, created_at) VALUES ('p1', 'org1', 'Alpha', 'alpha', '', '2026-11-22T00:00:00Z')")
            .execute(&db)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO apps (id, org_id, project_id, name, slug, source_kind, image, dockerfile_path, port, status, current_deployment_id, webhook_secret, created_at, updated_at)
             VALUES ('app1', 'org1', 'p1', 'Web', 'web', 'image', 'nginx:alpine', 'Dockerfile', 80, 'deploying', 'dep-prev', 'sec', '2026-11-22T00:00:00Z', '2026-11-22T00:00:00Z')",
        )
        .execute(&db)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO deployments (id, org_id, app_id, status, trigger, container_id, host_port, created_at)
             VALUES ('dep-prev', 'org1', 'app1', 'running', 'manual', 'cid-prev', 20001, '2026-11-22T00:00:00Z'),
                    ('dep-interrupted', 'org1', 'app1', 'deploying', 'manual', NULL, NULL, '2026-11-22T00:01:00Z')",
        )
        .execute(&db)
        .await
        .unwrap();

        recover(&state).await;

        {
            let s = mock.lock().unwrap();
            assert_eq!(s.removed, vec!["cid-half-new".to_string()]);
            assert_eq!(s.started, vec!["cid-prev".to_string()]);
            assert!(s.prev_running);
        }
        let app_status: String = sqlx::query_scalar("SELECT status FROM apps WHERE id = 'app1'")
            .fetch_one(&db)
            .await
            .unwrap();
        assert_eq!(app_status, "running");

        let (dep_status, port): (String, i64) = sqlx::query_as(
            "SELECT (SELECT status FROM deployments WHERE id = 'dep-interrupted'),
                    (SELECT host_port FROM deployments WHERE id = 'dep-prev')",
        )
        .fetch_one(&db)
        .await
        .unwrap();
        assert_eq!(dep_status, "failed");
        assert_eq!(port, 24567);
    }

    #[tokio::test]
    async fn prune_old_deployment_logs_keeps_latest_30_and_current() {
        let dir = tempfile::tempdir().unwrap();
        let db = crate::state::open_db(&format!(
            "sqlite://{}",
            dir.path().join("hoplet.db").display()
        ))
        .await
        .unwrap();
        sqlx::query("INSERT INTO organizations (id, name, slug) VALUES ('org1', 'Acme', 'acme')")
            .execute(&db)
            .await
            .unwrap();
        sqlx::query("INSERT INTO projects (id, org_id, name, slug, description, created_at) VALUES ('p1', 'org1', 'Alpha', 'alpha', '', '2026-11-22T00:00:00Z')")
            .execute(&db)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO apps (id, org_id, project_id, name, slug, source_kind, image, dockerfile_path, port, status, current_deployment_id, webhook_secret, created_at, updated_at)
             VALUES ('app1', 'org1', 'p1', 'Web', 'web', 'image', 'nginx:alpine', 'Dockerfile', 80, 'running', 'dep-001', 'sec', '2026-11-22T00:00:00Z', '2026-11-22T00:00:00Z')",
        )
        .execute(&db)
        .await
        .unwrap();
        for i in 1..=35 {
            let id = format!("dep-{i:03}");
            let ts = format!("2026-11-22T00:{i:02}:00.000Z");
            let status = if i == 1 { "running" } else { "superseded" };
            sqlx::query(
                "INSERT INTO deployments (id, org_id, app_id, status, trigger, created_at) VALUES (?, 'org1', 'app1', ?, 'manual', ?)",
            )
            .bind(&id)
            .bind(status)
            .bind(&ts)
            .execute(&db)
            .await
            .unwrap();
            sqlx::query(
                "INSERT INTO deployment_logs (deployment_id, seq, ts, stream, line) VALUES (?, 1, ?, 'build', 'line')",
            )
            .bind(&id)
            .bind(&ts)
            .execute(&db)
            .await
            .unwrap();
        }
        prune_old_deployment_logs(&db, "dep-035").await;

        let kept: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM deployment_logs")
            .fetch_one(&db)
            .await
            .unwrap();
        assert_eq!(kept, 31);
        let current_kept: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM deployment_logs WHERE deployment_id = 'dep-001'",
        )
        .fetch_one(&db)
        .await
        .unwrap();
        assert_eq!(current_kept, 1);
        let dep_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM deployments")
            .fetch_one(&db)
            .await
            .unwrap();
        assert_eq!(dep_count, 35);
    }

    #[tokio::test]
    async fn wait_container_healthy_reports_http_500_and_adopted_pull_reuses_local_image() {
        use tokio::io::AsyncWriteExt;

        struct PullFailRuntime;
        #[async_trait::async_trait]
        impl crate::runtime::Runtime for PullFailRuntime {
            async fn info(&self) -> Result<crate::runtime::EngineInfo> {
                Ok(crate::runtime::EngineInfo {
                    name: "docker".into(),
                    version: "27".into(),
                })
            }
            async fn pull(&self, image: &str, _: &LogSink) -> Result<()> {
                bail!("pull access denied for {image}")
            }
            async fn build(&self, _: BuildSpec, _: &LogSink) -> Result<()> {
                Ok(())
            }
            async fn build_plan(&self, _: PlanSpec, _: &LogSink) -> Result<()> {
                Ok(())
            }
            async fn run(&self, _: &ContainerSpec) -> Result<Started> {
                bail!("unused")
            }
            async fn state(&self, _: &str) -> Result<ContainerState> {
                Ok(ContainerState::Running)
            }
            async fn health(&self, _: &str) -> Result<Option<crate::runtime::Health>> {
                Ok(None)
            }
            async fn start(&self, _: &str) -> Result<()> {
                Ok(())
            }
            async fn stop(&self, _: &str, _: u32) -> Result<()> {
                Ok(())
            }
            async fn remove(&self, _: &str) -> Result<()> {
                Ok(())
            }
            fn logs_with(
                &self,
                _: &str,
                _: crate::runtime::LogOptions,
            ) -> crate::runtime::LogStream {
                Box::pin(futures_util::stream::empty())
            }
            async fn list_by_label(&self, _: &str, _: &str) -> Result<Vec<String>> {
                Ok(vec![])
            }
            async fn remove_volume(&self, _: &str) -> Result<()> {
                Ok(())
            }
            async fn remove_network(&self, _: &str) -> Result<()> {
                Ok(())
            }
            async fn shell(&self, _: &str, _: u16, _: u16) -> Result<crate::runtime::Shell> {
                bail!("unused")
            }
            async fn image_id(&self, tag: &str) -> Result<Option<String>> {
                if tag == "local-coolify:latest" {
                    Ok(Some("sha256:local123".into()))
                } else {
                    Ok(None)
                }
            }
            async fn usage(&self, _: &str) -> Result<Option<crate::runtime::Usage>> {
                Ok(None)
            }
            async fn resize_shell(&self, _: &str, _: u16, _: u16) -> Result<()> {
                Ok(())
            }
            async fn exec(
                &self,
                _: &str,
                _: Vec<String>,
                _: Vec<String>,
                _: Option<crate::runtime::ByteReader>,
                _: crate::runtime::ByteWriter,
            ) -> Result<crate::runtime::ExecOutcome> {
                bail!("unused")
            }
        }
        struct NoopProxy;
        #[async_trait::async_trait]
        impl crate::proxy::Proxy for NoopProxy {
            async fn ready(&self) -> bool {
                true
            }
            async fn apply(
                &self,
                _: &[crate::proxy::Route],
                _: Option<&hoplet_api::DashboardDomain>,
                _: &[String],
            ) -> Result<()> {
                Ok(())
            }
            fn ports(&self) -> (u16, u16) {
                (80, 443)
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let db = crate::state::open_db(&format!(
            "sqlite://{}",
            dir.path().join("hoplet.db").display()
        ))
        .await
        .unwrap();
        let vault = crate::crypto::Vault::open(dir.path()).unwrap();
        let state = AppState {
            db,
            vault,
            config: Arc::new(crate::state::Config {
                data_dir: dir.path().to_path_buf(),
                secure_cookies: false,
                github_api: "https://api.github.com".into(),
                github_web: "https://github.com".into(),
                poll_interval: 0,
                allow_private_alerts: false,
                allow_private_git: false,
                allow_local_storage: false,
                enable_api_docs: false,
                mode: hoplet_api::ServerMode::Full,
                listen_port: 7460,
            }),
            runtime: Arc::new(PullFailRuntime),
            proxy: Arc::new(NoopProxy),
            deploys: Arc::new(Deployer::new().unwrap()),
            access: crate::access::DashboardAccess::default(),
            caches: Arc::new(crate::state::RuntimeCaches::default()),
            events: Arc::new(crate::events::EventBus::new()),
            idle: Arc::new(crate::activator::IdleTracker::default()),
        };

        // 1. P1-9: HTTP 500 server reports status code instead of "nothing answered".
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv = tokio::spawn(async move {
            use tokio::io::AsyncReadExt;
            loop {
                if let Ok((mut sock, _)) = listener.accept().await {
                    let mut buf = [0u8; 512];
                    let _ = sock.read(&mut buf).await;
                    let _ = sock
                        .write_all(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 4\r\nConnection: close\r\n\r\nfail")
                        .await;
                    let _ = sock.shutdown().await;
                }
            }
        });
        let (tx, mut rx) = mpsc::channel(32);
        let drain = tokio::spawn(async move { while rx.recv().await.is_some() {} });
        let log = LogSink::new(tx);
        let err = wait_container_healthy_with_timeout(
            &state,
            &Started {
                id: "c1".into(),
                host_port: port,
            },
            8080,
            Some("/healthz"),
            Duration::from_millis(250),
            &log,
        )
        .await
        .unwrap_err();
        srv.abort();
        assert!(
            err.to_string().contains("returned HTTP 500"),
            "expected HTTP 500 status in error, got: {err}"
        );

        // 2. P1-7: Adopted app with local-only image reuses local engine image when pull fails.
        let mut app = AppRow {
            id: "app1".into(),
            name: "cool".into(),
            slug: "cool".into(),
            source_kind: "image".into(),
            build_type: hoplet_api::BuildType::Auto,
            image: Some("local-coolify:latest".into()),
            git_url: None,
            git_branch: None,
            dockerfile_path: "Dockerfile".into(),
            compose_path: "docker-compose.yml".into(),
            compose_service: None,
            port: 8080,
            memory_mb: Some(512),
            memory_high_mb: None,
            cpu_millis: None,
            health_path: None,
            health_grace_secs: None,
            current_deployment_id: None,
            project_id: "p1".into(),
            org_id: "o1".into(),
            command: None,
            entrypoint: None,
            extra_networks: vec![],
            framework: None,
            service_kind: "server".into(),
            build_cmd: None,
            start_cmd: None,
            release_cmd: None,
            from_service: None,
            static_config: None,
            build_env: vec![],
            runtime_opts: None,
            adopted_from: Some("legacy-coolify".into()),
        };
        let reused = pull_or_reuse_local_adopted(&state, &app, "local-coolify:latest", &log)
            .await
            .unwrap();
        assert_eq!(reused.as_deref(), Some("sha256:local123"));

        // Non-adopted app still errors on pull failure.
        app.adopted_from = None;
        assert!(
            pull_or_reuse_local_adopted(&state, &app, "local-coolify:latest", &log)
                .await
                .is_err()
        );
        drop(log);
        let _ = drain.await;
    }
}
