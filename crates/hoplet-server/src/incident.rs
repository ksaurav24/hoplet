//! Incident bundles: one call that gathers what an agent needs to explain why
//! an app crashed, ran out of memory, or failed to deploy.
//!
//! The bundle is built from Hoplet's own records and the live container. It
//! carries environment variable names but never their values, and every log
//! line and error message is redacted against the app's secret values before it
//! leaves this module. Classification and hints are plain functions so they can
//! be tested without an engine.

use std::time::Duration;

use futures_util::StreamExt;
use hoplet_api::{
    AppCrash, AppStatus, DeploymentStatus, IncidentApp, IncidentBundle, IncidentContainer,
    IncidentDeployment, IncidentEnvVar, IncidentLogs, IncidentNetwork, IncidentResources,
    IncidentTrigger, RootCauseHint,
};
use sqlx::Row;

use crate::{
    deploy::DEFAULT_APP_MEMORY_MB,
    error::{ApiError, ApiResult},
    routes::apps::load_app,
    runtime::{ContainerState, Health, LogOptions},
    state::{AppState, now},
};

/// Container log lines read before compaction.
pub const LOG_WINDOW_LINES: u32 = 400;
/// Upper bound on the bytes of `logs.lines`.
pub const MAX_LOG_BYTES: usize = 16 * 1024;
/// The last lines before the failure are always kept, whatever they say.
const KEEP_TAIL_LINES: usize = 50;
/// Most error and signal lines kept; the newest win.
const MAX_SIGNAL_LINES: usize = 60;
const MAX_LINE_CHARS: usize = 512;
const FAILED_LOG_TAIL: i64 = 30;
const RESTART_LOOP_AT: i64 = 3;
const LOG_READ_LIMIT: Duration = Duration::from_secs(5);
const REDACTED: &str = "[REDACTED]";
/// Ordinary (non-secret) values shorter than this are hidden only where they are
/// assigned to their key, so that a value like `1` does not garble every log line.
const ORDINARY_VALUE_MIN_CHARS: usize = 8;
const SIGNAL_WORDS: [&str; 12] = [
    "panic",
    "fatal",
    "error",
    "exception",
    "traceback",
    "killed",
    "segmentation fault",
    "out of memory",
    "address already in use",
    "refused",
    "denied",
    "failed",
];
const SENSITIVE_KEYS: [&str; 8] = [
    "password",
    "passwd",
    "secret",
    "token",
    "api_key",
    "api-key",
    "apikey",
    "authorization",
];

/// Secret values in every form a log line may print them: whole, each line of a
/// multi-line value, JSON-escaped, and percent-encoded. Built once per bundle.
#[derive(Debug, Clone, Default)]
pub struct SecretSet {
    /// Hidden wherever they appear, longest first.
    values: Vec<String>,
    /// `(key, value)` pairs hidden only as `key=value`, `key: value` or `"key": "value"`.
    assignments: Vec<(String, String)>,
}

impl SecretSet {
    pub fn new(values: &[String], assignments: &[(String, String)]) -> Self {
        let mut all: Vec<String> = values
            .iter()
            .filter(|v| !v.is_empty())
            .flat_map(|v| segments(v))
            .flat_map(|s| encodings(&s))
            .filter(|s| !s.is_empty())
            .collect();
        all.sort_unstable();
        all.dedup();
        all.sort_by_key(|s| std::cmp::Reverse(s.len()));
        let assignments = assignments
            .iter()
            .filter(|(k, v)| !k.is_empty() && !v.is_empty())
            .cloned()
            .collect();
        Self {
            values: all,
            assignments,
        }
    }
}

/// The whole value, plus each of its lines when it spans several (a PEM key is
/// logged one line at a time).
fn segments(secret: &str) -> Vec<String> {
    let mut out = vec![secret.to_owned()];
    if secret.contains('\n') {
        out.extend(
            secret
                .lines()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned),
        );
    }
    out
}

/// The forms a secret takes once a logger has escaped it.
fn encodings(raw: &str) -> Vec<String> {
    let json = serde_json::to_string(raw)
        .ok()
        .and_then(|j| j.get(1..j.len().saturating_sub(1)).map(str::to_owned))
        .unwrap_or_default();
    let upper = percent_encode(raw, false);
    let plus = upper.replace("%20", "+");
    vec![raw.to_owned(), json, percent_encode(raw, true), upper, plus]
}

fn percent_encode(raw: &str, lowercase_hex: bool) -> String {
    let mut out = String::with_capacity(raw.len() * 3);
    for b in raw.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else if lowercase_hex {
            out.push_str(&format!("%{b:02x}"));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Stopped and sleeping apps are down on purpose. Their container is
/// expected to be gone, so it is never reported as a crash.
fn is_parked(sleeping: bool, status: AppStatus) -> bool {
    sleeping || status == AppStatus::Stopped
}

/// Build the incident bundle for one app of the caller's organization.
pub async fn build(state: &AppState, org_id: &str, app_id: &str) -> ApiResult<IncidentBundle> {
    let app = load_app(state, org_id, app_id).await?;
    let mb = 1024 * 1024;
    let parked = is_parked(app.sleeping, app.status);

    let (env, secrets) = inventory(state, org_id, app_id, &app).await?;
    let settings_at = settings_changed_at(state, &app.project_id, &env).await?;
    // The live container, if the app has one.
    let container_id: Option<String> = match &app.current_deployment_id {
        Some(dep) => sqlx::query_scalar("SELECT container_id FROM deployments WHERE id = ?")
            .bind(dep)
            .fetch_optional(&state.db)
            .await?
            .flatten(),
        None => None,
    };
    let (health, inspect_error) = match container_id.as_deref() {
        Some(cid) => match state.runtime.health(cid).await {
            Ok(h) => (h, None),
            Err(_) => (None, Some("Container inspection unavailable".into())),
        },
        None => (None, None),
    };
    let mut crash_history=sqlx::query("SELECT at,reason,restarts,oom_killed,exit_code FROM app_crashes WHERE app_id=? ORDER BY at DESC LIMIT 10")
        .bind(app_id).fetch_all(&state.db).await?.iter().map(|r|{
            let reason:String=r.get("reason");
            let (oom,code)=parse_crash_reason(&reason);
            hoplet_api::IncidentCrash{at:r.get("at"),reason,restarts:r.get::<i64,_>("restarts").max(0) as u32,
                oom_killed:r.get::<Option<bool>,_>("oom_killed").unwrap_or(oom),
                exit_code:r.get::<Option<i64>,_>("exit_code").or(code)}
        }).collect::<Vec<_>>();
    if let Some(c) = &app.last_crash
        && crash_history.first().is_none_or(|last| last.at != c.at)
    {
        let (oom_killed, exit_code) = parse_crash_reason(&c.reason);
        crash_history.insert(
            0,
            hoplet_api::IncidentCrash {
                at: c.at.clone(),
                reason: c.reason.clone(),
                restarts: c.restarts,
                oom_killed,
                exit_code,
            },
        );
        crash_history.truncate(10);
    }
    let (mut oom_killed, mut exit_code) = live_facts(
        health.as_ref(),
        container_id.is_some(),
        parked,
        app.last_crash.as_ref(),
    );
    if !parked
        && let Some(last) = crash_history.first()
        && app.last_crash.as_ref().is_some_and(|c| c.at == last.at)
    {
        oom_killed |= last.oom_killed;
        if exit_code.unwrap_or_default() == 0 {
            exit_code = last.exit_code.or(exit_code);
        }
    }
    let container = IncidentContainer {
        previous_uptime_secs: health.as_ref().and_then(|h| h.previous_uptime_secs),
        inferred_signal: exit_code
            .filter(|n| (129..=192).contains(n))
            .map(|n| n - 128),
        state: container_state_name(container_id.as_deref(), health.as_ref(), &inspect_error),
        exit_code,
        oom_killed,
        restart_count: health.as_ref().map_or(0, |h| h.restart_count),
        inspect_error,
    };

    // Deployments: the newest one, and the last that went live.
    let latest = sqlx::query(
        "SELECT id, status, trigger, commit_sha, image_ref, error, created_at, finished_at
           FROM deployments WHERE app_id = ? AND org_id = ?
          ORDER BY created_at DESC LIMIT 1",
    )
    .bind(app_id)
    .bind(org_id)
    .fetch_optional(&state.db)
    .await?;
    let healthy: Option<(String, Option<String>)> = sqlx::query_as(
        "SELECT id, finished_at FROM deployments
          WHERE app_id = ? AND org_id = ? AND status = 'running'
          ORDER BY created_at DESC LIMIT 1",
    )
    .bind(app_id)
    .bind(org_id)
    .fetch_optional(&state.db)
    .await?;
    let deployment = match latest {
        Some(r) => {
            let status_raw: String = r.get("status");
            let status = DeploymentStatus::parse(&status_raw);
            let dep_id: String = r.get("id");
            let failed = status == Some(DeploymentStatus::Failed);
            let failed_log_tail = if failed {
                let mut lines: Vec<String> = sqlx::query_scalar(
                    "SELECT line FROM deployment_logs WHERE deployment_id = ?
                      ORDER BY seq DESC LIMIT ?",
                )
                .bind(&dep_id)
                .bind(FAILED_LOG_TAIL)
                .fetch_all(&state.db)
                .await?;
                lines.reverse();
                compact_logs(&lines, &secrets).lines
            } else {
                Vec::new()
            };
            // Settings count as changed when they were written after the last
            // healthy deploy went live. The app row's own timestamp moves on
            // every status change, so it is not used.
            let settings_changed = healthy
                .as_ref()
                .and_then(|(_, finished)| finished.as_deref())
                .is_some_and(|finished| {
                    settings_at
                        .as_deref()
                        .is_some_and(|changed| time_after(changed, finished))
                });
            Some(IncidentDeployment {
                id: dep_id,
                status: status.unwrap_or(DeploymentStatus::Failed),
                trigger: r.get("trigger"),
                commit_sha: r.get("commit_sha"),
                image_ref: r.get("image_ref"),
                error: r
                    .get::<Option<String>, _>("error")
                    .map(|e| redact_line(&e, &secrets)),
                created_at: r.get("created_at"),
                finished_at: r.get("finished_at"),
                last_healthy_deployment_id: healthy.as_ref().map(|(id, _)| id.clone()),
                settings_changed_since_healthy: settings_changed,
                failed_log_tail,
            })
        }
        None => None,
    };

    // The host is shared by every app; its memory pressure can kill any of them.
    let host = crate::metrics::cached_system_snapshot(state).await.ok();

    let incident_time = app
        .last_crash
        .as_ref()
        .map(|c| c.at.as_str())
        .into_iter()
        .chain(
            deployment
                .as_ref()
                .filter(|d| d.status == DeploymentStatus::Failed)
                .map(|d| d.finished_at.as_deref().unwrap_or(&d.created_at)),
        )
        .filter_map(|t| hoplet_api::parse_timestamp(t).ok())
        .max()
        .filter(|t| {
            let age = time::OffsetDateTime::now_utc() - *t;
            let limit = if matches!(container.state.as_str(), "exited" | "missing") {
                60
            } else {
                900
            };
            (0..=limit).contains(&age.whole_seconds())
        });
    let container_lines = match container_id.as_deref() {
        Some(cid) if !parked => {
            read_container_lines(
                state,
                cid,
                LOG_WINDOW_LINES,
                incident_time.map(|t| t.unix_timestamp()),
            )
            .await
        }
        _ => Vec::new(),
    };
    let end = incident_time
        .unwrap_or_else(time::OffsetDateTime::now_utc)
        .unix_timestamp();
    let (peak_memory_bytes, peak_cpu_percent): (Option<i64>, Option<f64>) = sqlx::query_as(
        "SELECT MAX(mem_bytes), MAX(cpu_pct) FROM metrics WHERE scope=? AND ts BETWEEN ? AND ?",
    )
    .bind(crate::metrics::app_scope(app_id))
    .bind(end - 300)
    .bind(end)
    .fetch_one(&state.db)
    .await?;

    let last_probe_http_status = deployment
        .as_ref()
        .and_then(|d| d.error.as_deref())
        .and_then(|e| e.split_once("returned HTTP "))
        .and_then(|(_, rest)| rest.split_whitespace().next()?.parse::<u16>().ok())
        .filter(|s| (100..600).contains(s));
    let sync = state.caches.proxy_sync_status();
    let mut bundle = IncidentBundle {
        incident_id: String::new(),
        generated_at: now(),
        trigger: None,
        app: IncidentApp {
            id: app.id.clone(),
            name: app.name.clone(),
            project_id: app.project_id.clone(),
            project_name: app.project_name.clone(),
            status: app.status,
            sleeping: app.sleeping,
            current_deployment_id: app.current_deployment_id.clone(),
        },
        container,
        crash: app.last_crash.clone(),
        crash_history,
        deployment,
        resources: IncidentResources {
            peak_memory_bytes,
            peak_cpu_percent,
            host_headroom_mb: host
                .as_ref()
                .map(|s| s.memory_total.saturating_sub(s.memory_used) / mb),
            memory_limit_mb: app.memory_mb.unwrap_or(DEFAULT_APP_MEMORY_MB),
            cpu_millis: app.cpu_millis,
            host_memory_used_mb: host.as_ref().map(|s| s.memory_used / mb),
            host_memory_total_mb: host.as_ref().map(|s| s.memory_total / mb),
        },
        network: IncidentNetwork {
            last_probe_http_status,
            proxy_ready: host.as_ref().map(|s| s.proxy_ready),
            proxy_sync_ok: sync.last_sync_ok,
            applied_route_count: (sync.last_sync_ok == Some(true))
                .then(|| sync.applied_routes.get(app_id).copied().unwrap_or_default()),
            port: app.port,
            health_path: app.health_path.clone(),
            host_port: app.host_port,
            live_host_port: health.as_ref().and_then(|h| h.host_port),
            domains: app.domains.clone(),
        },
        env,
        logs: compact_logs(&container_lines, &secrets),
        root_cause_hints: Vec::new(),
        suggested_next_tools: Vec::new(),
    };
    bundle.trigger = classify(&bundle);
    bundle.root_cause_hints = root_cause_hints(&bundle);
    bundle.suggested_next_tools = suggested_tools(&bundle);
    bundle.incident_id = incident_id(&bundle);
    Ok(bundle)
}

/// The bundle for an incident id from an earlier bundle, if the caller's
/// organization owns the app and the incident is still the current one. Older
/// incidents are not kept, so a stale id is a 404.
pub async fn find_incident(
    state: &AppState,
    org_id: &str,
    incident_id: &str,
) -> ApiResult<IncidentBundle> {
    if incident_id.len() > 256 {
        return Err(ApiError::NotFound("incident"));
    }
    // Ids are `inc_{app id}_{key}`. Match the app id as an exact prefix, since app
    // ids may themselves contain underscores.
    let candidates: Vec<String> = sqlx::query_scalar(
        "SELECT id FROM apps WHERE org_id = ?
            AND substr(?, 1, length(id) + 5) = 'inc_' || id || '_'",
    )
    .bind(org_id)
    .bind(incident_id)
    .fetch_all(&state.db)
    .await?;
    for app_id in candidates {
        let bundle = build(state, org_id, &app_id).await?;
        if bundle.incident_id == incident_id {
            return Ok(bundle);
        }
    }
    Err(ApiError::NotFound("incident"))
}

async fn inventory(
    state: &AppState,
    org_id: &str,
    app_id: &str,
    app: &hoplet_api::App,
) -> ApiResult<(Vec<IncidentEnvVar>, SecretSet)> {
    // Secret values first: every later string is redacted against them.
    let env_rows = sqlx::query(
        "SELECT key, value_enc, is_secret, updated_at FROM env_vars
          WHERE app_id = ? AND org_id = ? ORDER BY key",
    )
    .bind(app_id)
    .bind(org_id)
    .fetch_all(&state.db)
    .await?;
    let mut values: Vec<String> = Vec::new();
    let mut assignments: Vec<(String, String)> = Vec::new();
    let mut env = Vec::with_capacity(env_rows.len());
    let head = crate::spec_service::load_head_spec_optional(state, &app.project_id)
        .await
        .map_err(ApiError::Internal)?;
    let service = head.as_ref().and_then(|h| {
        h.services
            .get(&app.slug)
            .or_else(|| h.services.get(&app.name))
    });
    for r in &env_rows {
        let is_secret = r.get::<i64, _>("is_secret") != 0;
        let key: String = r.get("key");
        let value = state
            .vault
            .decrypt(&r.get::<String, _>("value_enc"))
            .map_err(ApiError::Internal)?;
        if is_secret || value.len() >= ORDINARY_VALUE_MIN_CHARS {
            values.push(value);
        } else if !value.is_empty() {
            assignments.push((key.clone(), value));
        }
        let source = match service.and_then(|s| s.env.get(&key)) {
            Some(v) if v.starts_with("vault:") => "secret_ref",
            Some(v) if v.contains("${databases.") => "linked_database",
            _ => "app",
        };
        env.push(IncidentEnvVar {
            source: source.into(),
            key,
            is_secret,
            updated_at: r.get("updated_at"),
        });
    }
    let db_passwords: Vec<String> = sqlx::query_scalar(
        "SELECT password_enc FROM databases WHERE project_id = ? AND org_id = ?
         UNION ALL SELECT value_enc FROM project_secrets WHERE project_id = ?",
    )
    .bind(&app.project_id)
    .bind(org_id)
    .bind(&app.project_id)
    .fetch_all(&state.db)
    .await?;
    for enc in db_passwords {
        let value = state.vault.decrypt(&enc).map_err(ApiError::Internal)?;
        if !value.is_empty() {
            values.push(value);
        }
    }
    Ok((env, SecretSet::new(&values, &assignments)))
}

/// When the app's settings last changed: its env vars or the project spec.
async fn settings_changed_at(
    state: &AppState,
    project_id: &str,
    env: &[IncidentEnvVar],
) -> ApiResult<Option<String>> {
    let spec_at: Option<String> =
        sqlx::query_scalar("SELECT MAX(created_at) FROM spec_revisions WHERE project_id = ?")
            .bind(project_id)
            .fetch_one(&state.db)
            .await?;
    Ok(env
        .iter()
        .map(|e| e.updated_at.clone())
        .chain(spec_at)
        .reduce(|a, b| if time_after(&b, &a) { b } else { a }))
}

/// Whether timestamp `a` is later than `b`. Compares instants when both parse.
fn time_after(a: &str, b: &str) -> bool {
    match (
        hoplet_api::parse_timestamp(a),
        hoplet_api::parse_timestamp(b),
    ) {
        (Ok(a), Ok(b)) => a > b,
        _ => a > b,
    }
}

/// Facts about the live container. Once the restart policy has run, the engine
/// reports only the new run, so an exit code or OOM kill from the last crash
/// comes from the watcher's crash reason instead.
fn live_facts(
    health: Option<&Health>,
    has_container: bool,
    parked: bool,
    crash: Option<&AppCrash>,
) -> (bool, Option<i64>) {
    let engine_oom = health.is_some_and(|h| h.oom_killed);
    let engine_exit = health.and_then(|h| h.exit_code);
    if !has_container || parked {
        return (engine_oom, engine_exit);
    }
    let (crash_oom, crash_exit) = crash
        .map(|c| parse_crash_reason(&c.reason))
        .unwrap_or((false, None));
    (
        engine_oom || crash_oom,
        engine_exit
            .filter(|c| *c != 0)
            .or(crash_exit)
            .or(engine_exit),
    )
}

/// Read the OOM flag and exit code out of the watcher's crash reason text.
fn parse_crash_reason(reason: &str) -> (bool, Option<i64>) {
    let lower = reason.to_ascii_lowercase();
    let oom = lower.contains("out of memory");
    let exit = lower.split_once("exited with code ").and_then(|(_, rest)| {
        rest.split(|c: char| !c.is_ascii_digit())
            .next()?
            .parse::<i64>()
            .ok()
    });
    (oom, exit)
}

/// The latest log lines of a container, for the MCP log resource.
/// The MCP log resource requires server-side redaction even for ordinary env values.
pub async fn redacted_logs(
    state: &AppState,
    org_id: &str,
    id: &str,
    tail: u32,
) -> ApiResult<Vec<String>> {
    let app = load_app(state, org_id, id).await?;
    let (_, secrets) = inventory(state, org_id, id, &app).await?;
    let cid: Option<String> = sqlx::query_scalar(
        "SELECT container_id FROM deployments WHERE id=? AND org_id=? AND app_id=?",
    )
    .bind(&app.current_deployment_id)
    .bind(org_id)
    .bind(id)
    .fetch_optional(&state.db)
    .await?
    .flatten();
    let Some(cid) = cid else { return Ok(vec![]) };
    let lines = read_container_lines(state, &cid, tail, None).await;
    Ok(redact_lines(&lines, &secrets)
        .map(|line| clip(&line))
        .collect())
}

async fn read_container_lines(
    state: &AppState,
    container: &str,
    tail: u32,
    incident: Option<i64>,
) -> Vec<String> {
    let stream = state.runtime.logs_with(
        container,
        LogOptions {
            tail,
            follow: false,
            since: incident.map(|t| t - 300),
            until: incident.map(|t| t + 2),
            timestamps: false,
        },
    );
    let read = stream
        .take(tail as usize)
        .filter_map(|msg| async move {
            msg.ok().map(|m| {
                if m.line.len() > 64 * 1024 {
                    "[oversized line omitted]".into()
                } else {
                    m.line
                }
            })
        })
        .collect::<Vec<_>>();
    tokio::time::timeout(LOG_READ_LIMIT, read)
        .await
        .unwrap_or_default()
}

fn container_state_name(
    container_id: Option<&str>,
    health: Option<&Health>,
    inspect_error: &Option<String>,
) -> String {
    match (container_id, health) {
        (None, _) => "none".into(),
        (Some(_), None) if inspect_error.is_some() => "unknown".into(),
        (Some(_), None) => "missing".into(),
        (Some(_), Some(h)) => match &h.state {
            ContainerState::Running => "running".into(),
            ContainerState::Exited(_) => "exited".into(),
            ContainerState::Missing => "missing".into(),
            ContainerState::Other(s) => s.clone(),
        },
    }
}

// ------------------------------------------------------------ classification

/// What made this an incident, most specific first. `None` means nothing is
/// wrong right now and the bundle is a plain snapshot.
pub fn classify(b: &IncidentBundle) -> Option<IncidentTrigger> {
    if let Some(d) = b.deployment.as_ref()
        && d.status == DeploymentStatus::Failed
        && b.crash
            .as_ref()
            .is_none_or(|c| time_after(d.finished_at.as_deref().unwrap_or(&d.created_at), &c.at))
    {
        return Some(if mentions_health(d.error.as_deref()) {
            IncidentTrigger::HealthcheckFailed
        } else {
            IncidentTrigger::DeployFailed
        });
    }
    if is_parked(b.app.sleeping, b.app.status) {
        return None;
    }
    if b.container.oom_killed {
        return Some(IncidentTrigger::OomKilled);
    }
    if b.container.restart_count >= RESTART_LOOP_AT {
        return Some(IncidentTrigger::RestartLoop);
    }
    let down = matches!(b.container.state.as_str(), "exited" | "missing");
    if down || b.crash.is_some() || b.app.status == AppStatus::Failed {
        return Some(IncidentTrigger::Crash);
    }
    None
}

fn mentions_health(error: Option<&str>) -> bool {
    error.is_some_and(|e| {
        let e = e.to_ascii_lowercase();
        e.contains("healthy")
            || e.contains("health check")
            || e.contains("returned http ")
            || e.contains("healthcheck")
    })
}

fn incident_id(b: &IncidentBundle) -> String {
    let key = match b.trigger {
        Some(IncidentTrigger::HealthcheckFailed | IncidentTrigger::DeployFailed) => {
            b.deployment.as_ref().map(|d| d.id.clone())
        }
        _ => b.crash.as_ref().map(|c| c.at.clone()),
    }
    .unwrap_or_else(|| "live".into());
    format!("inc_{}_{key}", b.app.id)
}

/// Deterministic hints from the facts in the bundle. Codes are stable so agents
/// can branch on them.
pub fn root_cause_hints(b: &IncidentBundle) -> Vec<RootCauseHint> {
    let mut out = Vec::new();
    let hint = |code: &str, summary: String| RootCauseHint {
        code: code.into(),
        summary,
    };
    let c = &b.container;
    let limit = b.resources.memory_limit_mb;
    let logs = b.logs.lines.join("\n").to_ascii_lowercase();
    // Container hints describe a live app. A sleeping or stopped app is down on purpose.
    let live = !is_parked(b.app.sleeping, b.app.status);

    if live && c.oom_killed {
        out.push(hint(
            "oom_killed",
            format!(
                "The kernel killed the container for using more than its {limit} MB memory limit. Raise memory_mb in the app settings or reduce memory use."
            ),
        ));
    }
    if live && c.state == "exited" && !c.oom_killed {
        match c.exit_code {
            Some(137) => out.push(hint(
                "killed_by_signal",
                "The process exited with code 137, which means it was killed by a signal (SIGKILL) rather than returning an error.".into(),
            )),
            Some(code) if code != 0 => out.push(hint(
                "nonzero_exit",
                format!("The process exited with code {code}. The log lines before the exit usually say why."),
            )),
            _ => {}
        }
    }
    if live && c.restart_count >= RESTART_LOOP_AT {
        out.push(hint(
            "crash_loop_backoff",
            format!(
                "The container has restarted {} times and the restart policy is backing off. Fix the crash rather than waiting for it to recover.",
                c.restart_count
            ),
        ));
    }
    if live && c.state == "missing" {
        out.push(hint(
            "container_missing",
            "The container is gone. Deploy the app again to bring it back.".into(),
        ));
    }
    if let Some(d) = b
        .deployment
        .as_ref()
        .filter(|d| d.status == DeploymentStatus::Failed)
    {
        let error = d.error.clone().unwrap_or_default().to_ascii_lowercase();
        if mentions_health(Some(&error)) {
            let path = b
                .network
                .health_path
                .as_deref()
                .map(|p| format!(" at {p}"))
                .unwrap_or_default();
            out.push(hint(
                "healthcheck_timeout",
                format!(
                    "The new version never passed its health check{path}. Check that the app listens on port {} and that the health path answers.",
                    b.network.port
                ),
            ));
        } else if [
            "pull access denied",
            "manifest unknown",
            "repository does not exist",
        ]
        .iter()
        .any(|p| error.contains(p))
        {
            let image = d.image_ref.as_deref().unwrap_or("the app's image");
            out.push(hint(
                "missing_image",
                format!(
                    "{image} could not be pulled. Check the image name, tag and registry access."
                ),
            ));
        } else {
            out.push(hint(
                "deploy_failed",
                "The latest deployment failed. The previous version keeps running. Read its error and failed_log_tail.".into(),
            ));
        }
    }
    if live
        && let (Some(recorded), Some(live_port)) = (b.network.host_port, b.network.live_host_port)
        && recorded != live_port
    {
        let probe = b
            .network
            .last_probe_http_status
            .map(|s| format!(" The last probe returned HTTP {s}."))
            .unwrap_or_default();
        out.push(hint(
            "port_binding_mismatch",
            format!(
                "Hoplet routes to loopback port {recorded}, but the engine publishes the live container on {live_port}.{probe} Redeploy the app so the routes and the container agree."
            ),
        ));
    }
    if logs.contains("address already in use") || logs.contains("eaddrinuse") {
        out.push(hint(
            "port_conflict",
            format!(
                "Something inside the container already uses a port the app tried to bind. Check that the app listens on port {} only once.",
                b.network.port
            ),
        ));
    }
    if (logs.contains("environment variable") || logs.contains("env var"))
        && ["not set", "missing", "required", "undefined"]
            .iter()
            .any(|p| logs.contains(p))
    {
        out.push(hint(
            "missing_env_var",
            "The logs mention a missing environment variable. Compare what the app needs with list_env.".into(),
        ));
    }
    if let (Some(used), Some(total)) = (
        b.resources.host_memory_used_mb,
        b.resources.host_memory_total_mb,
    ) && total > 0
        && used * 10 >= total * 9
    {
        out.push(hint(
            "host_memory_pressure",
            format!(
                "The host is using {used} of {total} MB of memory, so the kernel may kill containers. Check get_metrics."
            ),
        ));
    }
    if b.trigger.is_some()
        && b.deployment
            .as_ref()
            .is_some_and(|d| d.settings_changed_since_healthy)
    {
        out.push(hint(
            "settings_changed",
            "The app's settings changed after its last healthy deployment. Compare them with that deployment before changing code.".into(),
        ));
    }
    out
}

fn suggested_tools(b: &IncidentBundle) -> Vec<String> {
    let mut tools: Vec<&str> = vec!["get_app", "app_logs"];
    let mut add = |t: &'static str| {
        if !tools.contains(&t) {
            tools.push(t);
        }
    };
    if b.deployment.is_some() {
        add("list_deployments");
    }
    for h in &b.root_cause_hints {
        match h.code.as_str() {
            "oom_killed" | "host_memory_pressure" => add("get_metrics"),
            "missing_env_var" | "settings_changed" => add("list_env"),
            "port_conflict" | "port_binding_mismatch" => add("list_domains"),
            "healthcheck_timeout" => {
                add("list_domains");
                add("deployment_logs");
            }
            "deploy_failed" | "missing_image" => {
                add("deployment_logs");
            }
            _ => {}
        }
    }
    tools.into_iter().map(str::to_owned).collect()
}

// ---------------------------------------------------------------- log compaction

/// Redact, collapse repeats, and keep the lines that explain a failure: every
/// error-like line (newest [`MAX_SIGNAL_LINES`]) and the final [`KEEP_TAIL_LINES`],
/// in their original order, within [`MAX_LOG_BYTES`].
pub fn compact_logs(raw: &[String], secrets: &SecretSet) -> IncidentLogs {
    // (redacted line, repeat count, is a signal). Signals are read from the raw
    // line, so a secret that contains a signal word cannot hide the line.
    let mut entries: Vec<(String, u32, bool)> = Vec::new();
    for (line, safe) in raw.iter().zip(redact_lines(raw, secrets)) {
        let clean = clip(&safe);
        let signal = is_signal(line);
        match entries.last_mut() {
            Some((prev, n, sig)) if *prev == clean => {
                *n += 1;
                *sig |= signal;
            }
            _ => entries.push((clean, 1, signal)),
        }
    }
    let rendered: Vec<String> = entries
        .iter()
        .map(|(line, n, _)| {
            if *n > 1 {
                format!("{line} (repeated {n} times)")
            } else {
                line.clone()
            }
        })
        .collect();

    let n = rendered.len();
    let mut keep = vec![false; n];
    for flag in keep.iter_mut().skip(n.saturating_sub(KEEP_TAIL_LINES)) {
        *flag = true;
    }
    let signals: Vec<usize> = (0..n).filter(|&i| entries[i].2).collect();
    for &i in &signals[signals.len().saturating_sub(MAX_SIGNAL_LINES)..] {
        keep[i] = true;
    }
    let mut lines: Vec<String> = (0..n)
        .filter(|&i| keep[i])
        .map(|i| rendered[i].clone())
        .collect();
    let mut truncated = lines.len() < n
        || raw.len() >= LOG_WINDOW_LINES as usize
        || raw.iter().any(|line| line.chars().count() > MAX_LINE_CHARS);

    let mut bytes: usize = lines.iter().map(|l| l.len() + 1).sum();
    while bytes > MAX_LOG_BYTES && lines.len() > 1 {
        bytes -= lines.remove(0).len() + 1;
        truncated = true;
    }
    IncidentLogs {
        untrusted_output: true,
        truncated,
        total_lines: u32::try_from(raw.len()).unwrap_or(u32::MAX),
        bytes: u32::try_from(bytes).unwrap_or(u32::MAX),
        lines,
    }
}

fn is_signal(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    SIGNAL_WORDS.iter().any(|w| lower.contains(w))
}

fn clip(line: &str) -> String {
    if line.chars().count() <= MAX_LINE_CHARS {
        return line.to_owned();
    }
    let mut out: String = line.chars().take(MAX_LINE_CHARS).collect();
    out.push('…');
    out
}

// ---------------------------------------------------------------- redaction

/// Replace every known secret value in every form it may take, then any
/// credential in a URL or after a sensitive key such as `password=`.
pub fn redact_line(line: &str, secrets: &SecretSet) -> String {
    // Mark byte ranges in the original line, then emit one marker per range.
    // Repeated string replacement would let a marker's text match again.
    if line.len() > 64 * 1024 {
        return "[oversized line omitted]".into();
    }
    let mut hidden = vec![false; line.len()];
    for secret in &secrets.values {
        for (i, _) in line.match_indices(secret.as_str()) {
            hidden[i..i + secret.len()].fill(true);
        }
    }
    mark_assignments(line, &secrets.assignments, &mut hidden);
    let mut out = String::new();
    for (i, ch) in line.char_indices() {
        if !hidden[i] {
            out.push(ch);
        } else if i == 0 || !hidden[i - 1] {
            out.push_str(REDACTED);
        }
    }
    hoplet_mcp::resources::scrub_text(&redact_key_values(&out))
}

/// Hide short ordinary values only where they follow their own key.
fn mark_assignments(line: &str, assignments: &[(String, String)], hidden: &mut [bool]) {
    if assignments.is_empty() {
        return;
    }
    // ASCII lowercasing keeps byte offsets identical to `line`.
    let lower = line.to_ascii_lowercase();
    let bytes = line.as_bytes();
    for (key, value) in assignments {
        let key = key.to_ascii_lowercase();
        let mut from = 0;
        while let Some(p) = lower.get(from..).and_then(|rest| rest.find(key.as_str())) {
            let at = from + p;
            let after_key = at + key.len();
            from = after_key;
            if at > 0 && (bytes[at - 1].is_ascii_alphanumeric() || bytes[at - 1] == b'_') {
                continue;
            }
            let sep = skip_quotes_and_spaces(bytes, after_key);
            if !matches!(bytes.get(sep).copied(), Some(b'=' | b':')) {
                continue;
            }
            let start = skip_quotes_and_spaces(bytes, sep + 1);
            let end = start + value.len();
            if line.get(start..end) == Some(value.as_str()) && token_end(bytes, end) == end {
                hidden[start..end].fill(true);
            }
        }
    }
}

fn redact_key_values(line: &str) -> String {
    // ASCII lowercasing keeps byte offsets identical to `line`.
    let lower = line.to_ascii_lowercase();
    let mut out = String::with_capacity(line.len());
    let mut last = 0;
    let mut from = 0;
    while let Some((start, end)) = next_sensitive_value(&lower, from) {
        out.push_str(&line[last..start]);
        out.push_str(REDACTED);
        last = end;
        from = end;
    }
    out.push_str(&line[last..]);
    out
}

fn next_sensitive_value(lower: &str, mut from: usize) -> Option<(usize, usize)> {
    let bytes = lower.as_bytes();
    loop {
        let (at, key_len) = SENSITIVE_KEYS
            .iter()
            .filter_map(|k| lower.get(from..)?.find(k).map(|p| (from + p, k.len())))
            .min_by_key(|(p, _)| *p)?;
        let mut i = at + key_len;
        while i < bytes.len() && matches!(bytes[i], b'"' | b'\'' | b' ') {
            i += 1;
        }
        if i < bytes.len() && matches!(bytes[i], b'=' | b':') {
            i += 1;
            i = skip_quotes_and_spaces(bytes, i);
            let mut end = token_end(bytes, i);
            // `Authorization: Bearer <token>` keeps the scheme and hides the token.
            if matches!(&lower[i..end], "bearer" | "basic") {
                i = skip_quotes_and_spaces(bytes, end);
                end = token_end(bytes, i);
            }
            if end > i {
                return Some((i, end));
            }
        }
        from = at + key_len;
    }
}

fn skip_quotes_and_spaces(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && matches!(bytes[i], b'"' | b'\'' | b' ') {
        i += 1;
    }
    i
}

fn token_end(bytes: &[u8], start: usize) -> usize {
    let mut i = start;
    while i < bytes.len()
        && !matches!(
            bytes[i],
            b' ' | b'\t' | b'"' | b'\'' | b',' | b';' | b'&' | b'}' | b')' | b']' | b'\r' | b'\n'
        )
    {
        i += 1;
    }
    i
}

// A PEM block can span several engine messages.
fn redact_lines<'a>(
    lines: &'a [String],
    secrets: &'a SecretSet,
) -> impl Iterator<Item = String> + 'a {
    let mut pem = false;
    lines.iter().map(move |line| {
        pem |= line.contains("-----BEGIN ") && line.contains("KEY-----");
        if pem {
            pem = !(line.contains("-----END ") && line.contains("KEY-----"));
            return "[REDACTED PEM KEY]".into();
        }
        redact_line(line, secrets)
    })
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;

    fn secrets(list: &[&str]) -> SecretSet {
        let values: Vec<String> = list.iter().map(|s| (*s).to_owned()).collect();
        SecretSet::new(&values, &[])
    }

    fn none() -> SecretSet {
        SecretSet::default()
    }

    fn base_bundle() -> IncidentBundle {
        IncidentBundle {
            incident_id: String::new(),
            generated_at: "2026-12-26T10:00:00.000Z".into(),
            trigger: None,
            app: IncidentApp {
                id: "app1".into(),
                name: "web".into(),
                project_id: "p".into(),
                project_name: "proj".into(),
                status: AppStatus::Running,
                sleeping: false,
                current_deployment_id: Some("dep1".into()),
            },
            container: IncidentContainer {
                previous_uptime_secs: None,
                inferred_signal: None,
                state: "running".into(),
                exit_code: Some(0),
                oom_killed: false,
                restart_count: 0,
                inspect_error: None,
            },
            crash: None,
            crash_history: vec![],
            deployment: None,
            resources: IncidentResources {
                peak_memory_bytes: None,
                peak_cpu_percent: None,
                host_headroom_mb: None,
                memory_limit_mb: 256,
                cpu_millis: None,
                host_memory_used_mb: Some(1000),
                host_memory_total_mb: Some(8000),
            },
            network: IncidentNetwork {
                proxy_ready: None,
                proxy_sync_ok: None,
                applied_route_count: None,
                last_probe_http_status: None,
                port: 3000,
                health_path: Some("/healthz".into()),
                host_port: Some(25000),
                live_host_port: None,
                domains: vec![],
            },
            env: vec![],
            logs: compact_logs(&[], &none()),
            root_cause_hints: vec![],
            suggested_next_tools: vec![],
        }
    }

    fn deployment(status: DeploymentStatus, error: Option<&str>) -> IncidentDeployment {
        IncidentDeployment {
            id: "dep2".into(),
            status,
            trigger: "manual".into(),
            commit_sha: None,
            image_ref: Some("ghcr.io/acme/web:2".into()),
            error: error.map(str::to_owned),
            created_at: "2026-12-26T09:59:00.000Z".into(),
            finished_at: None,
            last_healthy_deployment_id: None,
            settings_changed_since_healthy: false,
            failed_log_tail: vec![],
        }
    }

    fn health(state: ContainerState, oom: bool, exit: Option<i64>) -> Health {
        Health {
            previous_uptime_secs: None,
            state,
            restart_count: 2,
            oom_killed: oom,
            exit_code: exit,
            host_port: None,
        }
    }

    #[test]
    fn redacts_known_secret_values_everywhere_in_a_line() {
        let s = secrets(&["postgres://app:hunter2@db/x", "tok-live-9876"]);
        let line = "boot with postgres://app:hunter2@db/x and token tok-live-9876";
        let out = redact_line(line, &s);
        assert!(
            !out.contains("hunter2") && !out.contains("tok-live-9876"),
            "{out}"
        );
        assert_eq!(out.matches(REDACTED).count(), 2, "{out}");
    }

    #[test]
    fn hides_multiline_url_encoded_and_json_escaped_secrets() {
        let pem = "-----BEGIN KEY-----\nMIIBOgIBAAJBAKj34\n-----END KEY-----";
        let s = secrets(&[pem, "p@ss w", "pa\"ss"]);
        assert_eq!(
            redact_line("key MIIBOgIBAAJBAKj34 loaded", &s),
            "key [REDACTED] loaded"
        );
        assert_eq!(redact_line("GET /?p=p%40ss%20w", &s), "GET /?p=[REDACTED]");
        assert_eq!(
            redact_line(r#"{"msg":"bad pa\"ss"}"#, &s),
            r#"{"msg":"bad [REDACTED]"}"#
        );
    }

    #[test]
    fn short_ordinary_values_are_hidden_only_as_assignments() {
        let pairs = [("LOG_LEVEL".to_owned(), "debug".to_owned())];
        let s = SecretSet::new(&[], &pairs);
        assert_eq!(
            redact_line("LOG_LEVEL=debug booted", &s),
            "LOG_LEVEL=[REDACTED] booted"
        );
        assert_eq!(redact_line("debug mode on", &s), "debug mode on");
    }

    #[test]
    fn shared_scrubbing_covers_unknown_tokens_and_multiline_keys() {
        let lines = vec![
            "https://token@host/path?sig=hidden ghp_123456789012".into(),
            "-----BEGIN PRIVATE KEY-----".into(),
            "sensitive".into(),
            "-----END PRIVATE KEY-----".into(),
            "normal".into(),
        ];
        let safe = redact_lines(&lines, &none()).collect::<Vec<_>>().join(" ");
        for leak in ["token", "hidden", "123456789012", "sensitive", "PRIVATE"] {
            assert!(!safe.contains(leak), "{safe}");
        }
        assert!(safe.ends_with("normal"));
    }
    #[test]
    fn redacts_url_passwords_and_sensitive_key_values() {
        assert_eq!(
            redact_line("connect postgres://app:s3cr3t@db:5432/x", &none()),
            "connect postgres://[REDACTED]@db:5432/x"
        );
        assert_eq!(
            redact_line("DATABASE_PASSWORD=abc123 started", &none()),
            "DATABASE_PASSWORD=[REDACTED] started"
        );
        assert_eq!(
            redact_line(r#"{"api_key": "xyz"}"#, &none()),
            r#"{"api_key": "[REDACTED]"}"#
        );
        assert_eq!(
            redact_line("Authorization: Bearer abc.def", &none()),
            "Authorization: Bearer [REDACTED]"
        );
        // Ordinary text and multibyte values pass through or redact without panicking.
        assert_eq!(
            redact_line("listening on :3000", &none()),
            "listening on :3000"
        );
        assert_eq!(redact_line("password=üü", &none()), "password=[REDACTED]");
    }

    #[test]
    fn a_signal_word_inside_a_secret_still_keeps_its_line() {
        let s = secrets(&["fatal-xyz"]);
        let mut raw = vec!["token fatal-xyz".to_owned()];
        raw.extend((0..80).map(|i| format!("request {i} ok")));
        let out = compact_logs(&raw, &s);
        assert!(
            out.lines.iter().any(|l| l == "token [REDACTED]"),
            "{:?}",
            out.lines
        );
    }

    #[test]
    fn collapses_repeated_lines_and_keeps_signal_and_tail() {
        let repeats = compact_logs(&vec!["ready".to_owned(); 5], &none());
        assert_eq!(repeats.lines, vec!["ready (repeated 5 times)".to_owned()]);

        let mut raw: Vec<String> = vec!["ready".into(); 5];
        raw.insert(2, "ERROR database refused connection".into());
        raw.extend((0..80).map(|i| format!("request {i} ok")));
        let out = compact_logs(&raw, &none());
        assert!(out.lines.iter().any(|l| l.starts_with("ERROR database")));
        assert!(
            !out.lines.iter().any(|l| l.starts_with("ready")),
            "old lines outside the tail are dropped"
        );
        assert_eq!(out.lines.last().map(String::as_str), Some("request 79 ok"));
        assert!(
            out.truncated,
            "some ordinary lines should have been dropped"
        );
        assert_eq!(out.total_lines as usize, raw.len());
        assert!(out.untrusted_output);
    }

    #[test]
    fn compaction_stays_within_the_byte_budget() {
        let raw: Vec<String> = (0..2000)
            .map(|i| format!("ERROR {i} {}", "x".repeat(400)))
            .collect();
        let out = compact_logs(&raw, &none());
        let total: usize = out.lines.iter().map(|l| l.len() + 1).sum();
        assert!(total <= MAX_LOG_BYTES, "{total}");
        assert!(out.truncated);
        assert_eq!(out.bytes as usize, total);
        assert!(out.lines.last().unwrap().starts_with("ERROR 1999"));
    }

    #[test]
    fn healthy_app_has_no_trigger_or_hints() {
        let b = base_bundle();
        assert_eq!(classify(&b), None);
        assert!(root_cause_hints(&b).is_empty());
    }

    #[test]
    fn sleeping_app_with_an_exited_container_is_not_a_crash() {
        let mut b = base_bundle();
        b.app.sleeping = true;
        b.container.state = "exited".into();
        b.container.exit_code = Some(137);
        b.container.inferred_signal = Some(9);
        assert_eq!(classify(&b), None);
        assert!(root_cause_hints(&b).is_empty());
    }

    #[test]
    fn restarted_container_takes_oom_and_exit_from_the_crash_reason() {
        let crash = |reason: &str| AppCrash {
            at: "2026-12-26T10:05:00.000Z".into(),
            reason: reason.into(),
            restarts: 2,
        };
        let exited = health(ContainerState::Exited(None), false, None);
        let running = health(ContainerState::Running, false, Some(0));
        let oom = crash("ran out of memory (limit 256 MB). Raise the memory limit in settings");
        let exit = crash("exited with code 137. Check the logs");

        assert_eq!(
            live_facts(Some(&exited), true, false, Some(&oom)),
            (true, None)
        );
        assert_eq!(
            live_facts(Some(&exited), true, false, Some(&exit)),
            (false, Some(137))
        );
        // Docker resets the exit state when the new run starts.
        assert_eq!(
            live_facts(Some(&running), true, false, Some(&oom)),
            (true, Some(0))
        );
        // Parked apps and apps without a container take nothing from old crashes.
        assert_eq!(
            live_facts(Some(&exited), true, true, Some(&oom)),
            (false, None)
        );
        assert_eq!(live_facts(None, false, false, Some(&oom)), (false, None));
    }

    #[test]
    fn oom_is_named_with_the_limit_and_metrics_tool() {
        let mut b = base_bundle();
        b.container.state = "running".into();
        b.container.oom_killed = true;
        b.container.exit_code = Some(137);
        b.container.restart_count = 1;
        assert_eq!(classify(&b), Some(IncidentTrigger::OomKilled));
        b.trigger = classify(&b);
        let hints = root_cause_hints(&b);
        assert_eq!(hints[0].code, "oom_killed");
        assert!(hints[0].summary.contains("256 MB"), "{}", hints[0].summary);
        b.root_cause_hints = hints;
        assert!(suggested_tools(&b).contains(&"get_metrics".to_owned()));
    }

    #[test]
    fn failed_deploy_before_healthy_is_a_healthcheck_failure() {
        let mut b = base_bundle();
        b.deployment = Some(deployment(
            DeploymentStatus::Failed,
            Some("the container exited with code 1 before it became healthy"),
        ));
        assert_eq!(classify(&b), Some(IncidentTrigger::HealthcheckFailed));
        b.trigger = classify(&b);
        let codes: Vec<_> = root_cause_hints(&b).into_iter().map(|h| h.code).collect();
        assert!(
            codes.contains(&"healthcheck_timeout".to_owned()),
            "{codes:?}"
        );
        assert!(root_cause_hints(&b)[0].summary.contains("/healthz"));
    }

    #[test]
    fn restart_loop_outranks_a_plain_crash_and_missing_image_is_named() {
        let mut b = base_bundle();
        b.container.state = "exited".into();
        b.container.exit_code = Some(1);
        b.container.restart_count = 4;
        b.crash = Some(AppCrash {
            at: "2026-12-26T09:50:00.000Z".into(),
            reason: "exited with code 1".into(),
            restarts: 4,
        });
        assert_eq!(classify(&b), Some(IncidentTrigger::RestartLoop));

        let mut d = deployment(
            DeploymentStatus::Failed,
            Some("pull access denied for ghcr.io/acme/web"),
        );
        d.created_at = "2026-12-26T09:59:00.000Z".into();
        b.deployment = Some(d);
        let codes: Vec<_> = root_cause_hints(&b).into_iter().map(|h| h.code).collect();
        assert!(codes.contains(&"missing_image".to_owned()), "{codes:?}");
    }

    #[test]
    fn a_missing_file_is_not_a_missing_image() {
        let mut b = base_bundle();
        b.deployment = Some(deployment(
            DeploymentStatus::Failed,
            Some("env file .env not found"),
        ));
        let codes: Vec<_> = root_cause_hints(&b).into_iter().map(|h| h.code).collect();
        assert!(!codes.contains(&"missing_image".to_owned()), "{codes:?}");
        assert!(codes.contains(&"deploy_failed".to_owned()), "{codes:?}");
    }

    #[test]
    fn a_recorded_port_that_differs_from_the_live_binding_is_flagged() {
        let mut b = base_bundle();
        b.network.host_port = Some(25000);
        b.network.live_host_port = Some(25001);
        b.network.last_probe_http_status = Some(502);
        let hints = root_cause_hints(&b);
        let hint = hints
            .iter()
            .find(|h| h.code == "port_binding_mismatch")
            .expect("port_binding_mismatch");
        assert!(
            hint.summary.contains("25001") && hint.summary.contains("HTTP 502"),
            "{}",
            hint.summary
        );
        b.root_cause_hints = hints;
        assert!(suggested_tools(&b).contains(&"list_domains".to_owned()));
    }

    #[test]
    fn settings_are_newer_only_when_later_than_the_healthy_deploy() {
        assert!(time_after(
            "2026-12-26T09:00:01.000Z",
            "2026-12-26T09:00:00.000Z"
        ));
        assert!(!time_after(
            "2026-12-26T08:59:59.000Z",
            "2026-12-26T09:00:00.000Z"
        ));
    }

    #[test]
    fn old_crash_does_not_hide_a_newer_failed_deploy() {
        let mut b = base_bundle();
        b.crash = Some(AppCrash {
            at: "2026-12-20T00:00:00.000Z".into(),
            reason: "exited".into(),
            restarts: 1,
        });
        b.deployment = Some(deployment(DeploymentStatus::Failed, Some("build failed")));
        assert_eq!(classify(&b), Some(IncidentTrigger::DeployFailed));
    }

    #[test]
    fn incident_id_is_stable_for_one_incident() {
        let mut b = base_bundle();
        b.container.oom_killed = true;
        b.trigger = classify(&b);
        assert_eq!(incident_id(&b), "inc_app1_live");
        b.crash = Some(AppCrash {
            at: "2026-12-26T10:05:00.000Z".into(),
            reason: "oom".into(),
            restarts: 2,
        });
        assert_eq!(incident_id(&b), "inc_app1_2026-12-26T10:05:00.000Z");
    }

    struct LogRuntime {
        lines: Vec<&'static str>,
    }

    #[async_trait::async_trait]
    impl crate::runtime::Runtime for LogRuntime {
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
            Ok(ContainerState::Exited(Some(137)))
        }
        async fn health(&self, _: &str) -> anyhow::Result<Option<Health>> {
            Ok(Some(Health {
                previous_uptime_secs: Some(82),
                state: ContainerState::Exited(Some(137)),
                restart_count: 3,
                oom_killed: true,
                exit_code: Some(137),
                host_port: None,
            }))
        }
        async fn start(&self, _: &str) -> anyhow::Result<()> {
            Ok(())
        }
        async fn stop(&self, _: &str, _: u32) -> anyhow::Result<()> {
            Ok(())
        }
        async fn remove(&self, _: &str) -> anyhow::Result<()> {
            Ok(())
        }
        fn logs_with(&self, _: &str, opts: LogOptions) -> crate::runtime::LogStream {
            assert_eq!(
                (opts.since, opts.until),
                (None, None),
                "old crashes must not hide current logs"
            );
            let items: Vec<_> = self
                .lines
                .iter()
                .map(|l| {
                    Ok(crate::runtime::LogMsg {
                        stream: "stderr",
                        line: (*l).to_owned(),
                        ts: None,
                    })
                })
                .collect();
            Box::pin(futures_util::stream::iter(items))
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
    async fn endpoint_returns_a_redacted_bundle_without_env_values() {
        let (_dir, mut state, _proxy) = crate::state::test_support::test_state().await;
        state.runtime = Arc::new(LogRuntime {
            lines: vec![
                "listening on 3000",
                "connecting to postgres://app:hunter2-pass@db/x",
                "using token tok-live-9876",
                "panic: out of memory while parsing DATABASE_URL",
                "Killed",
            ],
        });
        let db = state.db.clone();
        sqlx::query(
            "INSERT INTO apps (id, org_id, project_id, name, slug, source_kind, image, dockerfile_path, port, status, current_deployment_id, webhook_secret, created_at, updated_at, restart_count, last_crash_at, last_crash_reason)
             VALUES ('inc-app', 'org', 'project', 'Web', 'web', 'image', 'app:1', 'Dockerfile', 3000, 'running', 'inc-dep', 'sec', '2026-12-26T09:00:00.000Z', '2026-12-26T09:30:00.000Z', 3, '2020-12-26T10:05:00.000Z', 'ran out of memory')",
        )
        .execute(&db)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO deployments (id, org_id, app_id, status, trigger, container_id, created_at, finished_at)
             VALUES ('inc-dep', 'org', 'inc-app', 'running', 'manual', 'cid-inc', '2026-12-26T09:00:00.000Z', '2026-12-26T09:01:00.000Z')",
        )
        .execute(&db)
        .await
        .unwrap();
        for (key, value, secret) in [
            ("DATABASE_URL", "postgres://app:hunter2-pass@db/x", 1),
            ("API_TOKEN", "tok-live-9876", 1),
            ("LOG_LEVEL", "debug-verbose", 0),
        ] {
            sqlx::query(
                "INSERT INTO env_vars (id, org_id, app_id, key, value_enc, is_secret, updated_at)
                 VALUES (?, 'org', 'inc-app', ?, ?, ?, '2026-12-26T09:00:00.000Z')",
            )
            .bind(format!("ev-{key}"))
            .bind(key)
            .bind(state.vault.encrypt(value).unwrap())
            .bind(secret)
            .execute(&db)
            .await
            .unwrap();
        }

        let (base, _server) = crate::state::test_support::serve(crate::routes::app(state)).await;
        let res = reqwest::Client::new()
            .get(format!("{base}/api/v1/apps/inc-app/incident-bundle"))
            .bearer_auth(crate::state::test_support::TOKEN)
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), reqwest::StatusCode::OK);
        let text = res.text().await.unwrap();
        for secret in ["hunter2-pass", "tok-live-9876"] {
            assert!(!text.contains(secret), "secret leaked: {text}");
        }
        let bundle: IncidentBundle = serde_json::from_str(&text).unwrap();
        assert_eq!(bundle.trigger, Some(IncidentTrigger::OomKilled));
        assert_eq!(bundle.container.restart_count, 3);
        assert_eq!(bundle.container.inferred_signal, Some(9));
        assert!(bundle.crash_history[0].oom_killed);
        assert_eq!(bundle.container.previous_uptime_secs, Some(82));
        assert!(
            bundle
                .env
                .iter()
                .any(|e| e.key == "DATABASE_URL" && e.is_secret)
        );
        assert!(bundle.logs.lines.iter().any(|l| l.starts_with("panic:")));
        assert!(
            bundle
                .logs
                .lines
                .iter()
                .any(|l| l == "connecting to [REDACTED]"),
            "{:?}",
            bundle.logs.lines
        );
        assert!(
            bundle
                .root_cause_hints
                .iter()
                .any(|h| h.code == "oom_killed")
        );
        assert!(bundle.incident_id.starts_with("inc_inc-app_"));

        // The same incident is found by its stable id while it is still the latest.
        let found = reqwest::Client::new()
            .get(format!("{base}/api/v1/incidents/{}", bundle.incident_id))
            .bearer_auth(crate::state::test_support::TOKEN)
            .send()
            .await
            .unwrap();
        assert_eq!(found.status(), reqwest::StatusCode::OK);
        let found: IncidentBundle = serde_json::from_str(&found.text().await.unwrap()).unwrap();
        assert_eq!(found.incident_id, bundle.incident_id);

        // An id for an incident that is no longer the latest is not kept.
        let stale = reqwest::Client::new()
            .get(format!(
                "{base}/api/v1/incidents/inc_inc-app_2026-12-01T00:00:00.000Z"
            ))
            .bearer_auth(crate::state::test_support::TOKEN)
            .send()
            .await
            .unwrap();
        assert_eq!(stale.status(), reqwest::StatusCode::NOT_FOUND);
    }
}
