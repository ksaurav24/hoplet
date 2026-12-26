//! Apps and everything that hangs off one: deployments, logs, environment
//! variables and domains.

use std::{collections::HashSet, convert::Infallible, time::Duration};

use axum::{
    Json,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{
        IntoResponse, Response,
        sse::{Event, KeepAlive, Sse},
    },
};
use futures_util::{Stream, StreamExt};
use hoplet_api::{
    Access, AddDomainRequest, App, AppStatus, AppWebhook, BulkSetEnvRequest, ComposeFileView,
    ComposeServiceStatus, CreateAppRequest, Deployment, DeploymentEndEvent, DeploymentLogPage,
    DeploymentStatus, Domain, EnvVar, ErrorBody, IncidentBundle, LogLine, LogStreamStatusEvent,
    RevealedEnvVar, SetEnvVarRequest, SourceKind, TlsMode, UpdateAppRequest,
};
use serde::Deserialize;
use sqlx::Row;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use utoipa_axum::{router::OpenApiRouter, routes};

use crate::{
    auth::{self, Admin, Auth, Developer, MinRole, Viewer},
    crypto::random_token,
    deploy::{self, NewDeployment, validate_git_url_with, validate_relative_path},
    error::{ApiError, ApiResult},
    proxy,
    routes::auth::{slugify, validate_name},
    runtime::LogOptions,
    state::{AppState, new_id, now},
};

pub fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(list_apps, create_app))
        .routes(routes!(resolve_app))
        .routes(routes!(get_app, update_app, delete_app))
        .routes(routes!(deploy_app))
        .routes(routes!(get_webhook))
        .routes(routes!(rotate_webhook))
        .routes(routes!(start_app))
        .routes(routes!(restart_app))
        .routes(routes!(stop_app))
        .routes(routes!(app_logs))
        .routes(routes!(app_incident_bundle))
        .routes(routes!(get_incident))
        .routes(routes!(redacted_logs))
        .routes(routes!(list_deployments))
        .routes(routes!(get_deployment))
        .routes(routes!(rollback))
        .routes(routes!(cancel_deployment))
        .routes(routes!(deployment_logs))
        .routes(routes!(deployment_logs_history))
        .routes(routes!(list_env, set_env))
        .routes(routes!(set_env_bulk))
        .routes(routes!(delete_env))
        .routes(routes!(reveal_env))
        .routes(routes!(list_domains, add_domain))
        .routes(routes!(delete_domain))
        .routes(routes!(list_compose_services))
        .routes(routes!(compose_service_action))
        .routes(routes!(get_compose_file))
}

// ---------------------------------------------------------------- validation

const MAX_ENV_VALUE: usize = 32 * 1024;

fn stored_enum<T>(parsed: Option<T>, kind: &str, raw: &str) -> ApiResult<T> {
    parsed.ok_or_else(|| ApiError::Internal(anyhow::anyhow!("unexpected stored {kind}: {raw:?}")))
}

fn validate_image(image: &str) -> ApiResult<String> {
    let image = image.trim();
    let ok = !image.is_empty()
        && image.len() <= 255
        && image.starts_with(|c: char| c.is_ascii_alphanumeric())
        && image
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "._-/:@".contains(c));
    if ok {
        Ok(image.to_string())
    } else {
        Err(ApiError::validation(
            "enter an image reference such as nginx:1.27 or ghcr.io/acme/api:latest",
        ))
    }
}

fn validate_branch(branch: &str) -> ApiResult<String> {
    let branch = branch.trim();
    let ok = !branch.is_empty()
        && branch.len() <= 200
        && !branch.starts_with('-')
        && !branch.contains("..")
        && branch
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "._-/".contains(c));
    if ok {
        Ok(branch.to_string())
    } else {
        Err(ApiError::validation(
            "the branch name can use letters, digits and . _ - /",
        ))
    }
}

fn validate_port(port: u16) -> ApiResult<u16> {
    if port == 0 {
        return Err(ApiError::validation("the port must be between 1 and 65535"));
    }
    Ok(port)
}

fn validate_health_path(path: &str) -> ApiResult<String> {
    let ok =
        path.starts_with('/') && path.len() <= 200 && path.chars().all(|c| c.is_ascii_graphic());
    if ok {
        Ok(path.to_string())
    } else {
        Err(ApiError::validation(
            "the health check path must start with / and contain no spaces",
        ))
    }
}

fn validate_memory(mb: u32) -> ApiResult<u32> {
    if (16..=1_048_576).contains(&mb) {
        Ok(mb)
    } else {
        Err(ApiError::validation(
            "the memory limit must be at least 16 MB",
        ))
    }
}

fn validate_cpu(millis: u32) -> ApiResult<u32> {
    if (10..=256_000).contains(&millis) {
        Ok(millis)
    } else {
        Err(ApiError::validation(
            "the CPU limit must be at least 10 millicores (0.01 CPU)",
        ))
    }
}

fn validate_env_key(key: &str) -> ApiResult<()> {
    let mut chars = key.chars();
    let ok = key.len() <= 128
        && chars
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_');
    if ok {
        Ok(())
    } else {
        Err(ApiError::validation(
            "variable names use letters, digits and underscores, and cannot start with a digit",
        ))
    }
}

fn validate_env_value(value: &str) -> ApiResult<()> {
    if value.len() > MAX_ENV_VALUE || value.contains('\0') {
        return Err(ApiError::validation(
            "the value must be 32 KB or smaller and contain no NUL bytes",
        ));
    }
    Ok(())
}

fn validate_build_cmd(cmd: &str) -> ApiResult<String> {
    let trimmed = cmd.trim();
    if trimmed.contains('\n') || trimmed.contains('\r') || trimmed.contains('\0') {
        return Err(ApiError::validation(
            "build command must be a single line without newlines or NUL bytes",
        ));
    }
    Ok(trimmed.to_string())
}

const MAX_CREATE_ENV: usize = 64;
const MAX_VOLUMES: usize = 8;

/// Absolute, normalised container paths. System directories and the engine
/// socket are refused so a volume can't shadow or expose them.
fn validate_volumes(paths: &[String]) -> ApiResult<Vec<String>> {
    const FORBIDDEN: &[&str] = &[
        "/", "/bin", "/boot", "/dev", "/etc", "/lib", "/lib64", "/proc", "/run", "/sbin", "/sys",
        "/usr", "/var/run",
    ];
    if paths.len() > MAX_VOLUMES {
        return Err(ApiError::validation(format!(
            "an app can have at most {MAX_VOLUMES} volumes"
        )));
    }
    let mut out: Vec<String> = Vec::with_capacity(paths.len());
    for raw in paths {
        let path = raw.trim().trim_end_matches('/');
        let ok = path.starts_with('/')
            && path.len() <= 255
            && path
                .split('/')
                .skip(1)
                .all(|seg| !seg.is_empty() && seg != "." && seg != "..")
            && path.chars().all(|c| {
                c.is_ascii_alphanumeric() || matches!(c, '/' | '-' | '_' | '.' | '@' | '+')
            });
        if !ok {
            return Err(ApiError::validation(format!(
                "{raw} is not a valid volume path. Use an absolute path such as /data"
            )));
        }
        if FORBIDDEN.contains(&path)
            || path.ends_with(".sock")
            || path.starts_with("/proc/")
            || path.starts_with("/sys/")
        {
            return Err(ApiError::validation(format!("{path} cannot be a volume")));
        }
        if out.iter().any(|p| {
            p == path || path.starts_with(&format!("{p}/")) || p.starts_with(&format!("{path}/"))
        }) {
            return Err(ApiError::validation(format!(
                "{path} overlaps another volume"
            )));
        }
        out.push(path.to_owned());
    }
    Ok(out)
}

/// Normalize a URL routing path prefix (e.g. `"api/"` -> `"/api"`, `""` -> `"/"`).
fn validate_domain_path(raw: &str) -> ApiResult<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "/" {
        return Ok("/".to_string());
    }
    let normalized = if trimmed.starts_with('/') {
        trimmed.trim_end_matches('/').to_string()
    } else {
        format!("/{}", trimmed.trim_end_matches('/'))
    };
    let ok = normalized.len() <= 200
        && !normalized.contains("..")
        && !normalized.contains('?')
        && !normalized.contains('#')
        && normalized.chars().all(|c| c.is_ascii_graphic());
    if ok {
        Ok(normalized)
    } else {
        Err(ApiError::validation(
            "the domain path must start with / and contain no spaces, query strings, or ..",
        ))
    }
}

/// A lowercase DNS name. Rejects anything Caddy could read as a pattern.
pub(crate) fn validate_host(host: &str) -> ApiResult<String> {
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    let label_ok = |l: &str| {
        !l.is_empty()
            && l.len() <= 63
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    };
    if host.len() <= 253 && host.split('.').all(label_ok) {
        Ok(host)
    } else {
        Err(ApiError::validation(
            "enter a hostname such as app.example.com, without a scheme, port or path",
        ))
    }
}

// ---------------------------------------------------------------------- apps

// SQL is assembled with `concat!` so every query stays a compile-time literal.
macro_rules! app_select {
    ($tail:literal) => {
        concat!(
            "SELECT a.id, a.project_id, p.name AS project_name, a.name, a.slug, a.source_kind,
        a.build_type, a.image, a.git_url, a.git_branch, a.dockerfile_path, a.compose_path,
        a.compose_service, a.port, a.memory_mb, a.cpu_millis,
        a.health_path, a.status, a.current_deployment_id, a.created_at, a.updated_at,
        a.restart_count, a.last_crash_at, a.last_crash_reason, a.auto_deploy,
        a.framework, a.service_kind, a.static_config_json, a.build_cmd, a.start_cmd, a.release_cmd, a.from_service,
        a.memory_high_mb, a.sleep_after_secs, a.sleeping, a.last_request_at,
        a.parent_app_id, a.preview_name, a.preview_expires_at, a.secrets_restart_needed,
        d.host_port,
        (SELECT group_concat(h.host, char(10)) FROM
           (SELECT host FROM domains WHERE app_id = a.id ORDER BY host) h) AS domains,
        (SELECT
           (CASE WHEN tls_mode = 'off' THEN 'http://' ELSE 'https://' END) ||
           host ||
           (CASE WHEN port IS NOT NULL THEN ':' || port ELSE '' END) ||
           (CASE WHEN path IS NOT NULL AND path != '' AND path != '/' THEN path ELSE '' END)
         FROM domains WHERE app_id = a.id ORDER BY host, port, path LIMIT 1) AS primary_url,
        (SELECT group_concat(v.mount_path, char(10)) FROM
           (SELECT mount_path FROM app_volumes WHERE app_id = a.id ORDER BY mount_path) v) AS volumes
   FROM apps a
   JOIN projects p ON p.id = a.project_id
   LEFT JOIN deployments d ON d.id = a.current_deployment_id ",
            $tail
        )
    };
}

fn opt_u32(r: &sqlx::sqlite::SqliteRow, col: &str) -> Option<u32> {
    r.get::<Option<i64>, _>(col)
        .and_then(|v| u32::try_from(v).ok())
}

fn app_from_row(r: &sqlx::sqlite::SqliteRow) -> ApiResult<App> {
    let raw_status: &str = r.get("status");
    let status = stored_enum(AppStatus::parse(raw_status), "app status", raw_status)?;
    let raw_source: &str = r.get("source_kind");
    let source_kind = stored_enum(SourceKind::parse(raw_source), "source_kind", raw_source)?;
    Ok(App {
        id: r.get("id"),
        project_id: r.get("project_id"),
        project_name: r.get("project_name"),
        name: r.get("name"),
        slug: r.get("slug"),
        source_kind,
        build_type: r
            .try_get::<String, _>("build_type")
            .ok()
            .and_then(|s| hoplet_api::BuildType::parse(&s))
            .unwrap_or_default(),
        image: r.get("image"),
        git_url: r.get("git_url"),
        git_branch: r.get("git_branch"),
        dockerfile_path: r.get("dockerfile_path"),
        compose_path: r
            .try_get::<String, _>("compose_path")
            .unwrap_or_else(|_| crate::compose::DEFAULT_COMPOSE_FILE.to_string()),
        compose_service: r.try_get("compose_service").ok().flatten(),
        port: u16::try_from(r.get::<i64, _>("port")).unwrap_or(80),
        memory_mb: opt_u32(r, "memory_mb"),
        cpu_millis: opt_u32(r, "cpu_millis"),
        health_path: r.get("health_path"),
        host_port: (status == AppStatus::Running)
            .then(|| {
                r.get::<Option<i64>, _>("host_port")
                    .and_then(|p| u16::try_from(p).ok())
            })
            .flatten(),
        status,
        current_deployment_id: r.get("current_deployment_id"),
        domains: r
            .get::<Option<String>, _>("domains")
            .map(|d| d.lines().map(str::to_owned).collect())
            .unwrap_or_default(),
        primary_url: r.try_get("primary_url").ok().flatten(),
        volumes: r
            .get::<Option<String>, _>("volumes")
            .map(|v| v.lines().map(str::to_owned).collect())
            .unwrap_or_default(),
        last_crash: match (
            r.get::<Option<String>, _>("last_crash_at"),
            r.get::<Option<String>, _>("last_crash_reason"),
        ) {
            (Some(at), Some(reason)) => Some(hoplet_api::AppCrash {
                at,
                reason,
                restarts: u32::try_from(r.get::<i64, _>("restart_count")).unwrap_or(0),
            }),
            _ => None,
        },
        auto_deploy: r.get::<i64, _>("auto_deploy") != 0,
        framework: r.try_get("framework").ok().flatten(),
        service_kind: r
            .try_get::<String, _>("service_kind")
            .ok()
            .and_then(|s| hoplet_api::ServiceKind::parse(&s))
            .unwrap_or_default(),
        static_site: r
            .try_get::<Option<String>, _>("static_config_json")
            .ok()
            .flatten()
            .and_then(|j| serde_json::from_str(&j).ok()),
        build_cmd: r.try_get("build_cmd").ok().flatten(),
        start_cmd: r.try_get("start_cmd").ok().flatten(),
        release_cmd: r.try_get("release_cmd").ok().flatten(),
        from_service: r.try_get("from_service").ok().flatten(),
        memory_high_mb: opt_u32(r, "memory_high_mb"),
        sleep_after_secs: r
            .try_get::<Option<i64>, _>("sleep_after_secs")
            .ok()
            .flatten()
            .and_then(|v| u64::try_from(v).ok()),
        sleeping: r.try_get::<i64, _>("sleeping").unwrap_or(0) != 0,
        last_request_at: r.try_get("last_request_at").ok().flatten(),
        parent_app_id: r.try_get("parent_app_id").ok().flatten(),
        preview_name: r.try_get("preview_name").ok().flatten(),
        preview_expires_at: r.try_get("preview_expires_at").ok().flatten(),
        secrets_restart_needed: r.try_get::<i64, _>("secrets_restart_needed").unwrap_or(0) != 0,
        created_at: r.get("created_at"),
        updated_at: r.get("updated_at"),
    })
}

pub(crate) async fn load_app(state: &AppState, org_id: &str, id: &str) -> ApiResult<App> {
    let row = sqlx::query(app_select!("WHERE a.id = ? AND a.org_id = ?"))
        .bind(id)
        .bind(org_id)
        .fetch_optional(&state.db)
        .await?
        .ok_or(ApiError::NotFound("app"))?;
    app_from_row(&row)
}

/// Fail with 404 unless the app belongs to the caller's organization.
pub(crate) async fn require_app(state: &AppState, org_id: &str, id: &str) -> ApiResult<()> {
    let found: Option<i64> = sqlx::query_scalar("SELECT 1 FROM apps WHERE id = ? AND org_id = ?")
        .bind(id)
        .bind(org_id)
        .fetch_optional(&state.db)
        .await?;
    found.map(|_| ()).ok_or(ApiError::NotFound("app"))
}

async fn deployment_in_progress(state: &AppState, app_id: &str) -> ApiResult<bool> {
    let n: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM deployments WHERE app_id = ? AND status IN ('queued', 'building', 'deploying')",
    )
    .bind(app_id)
    .fetch_one(&state.db)
    .await?;
    Ok(n > 0)
}

async fn sync_proxy(state: &AppState, why: &str) {
    if let Err(e) = proxy::sync(state).await {
        tracing::warn!(error = %format!("{e:#}"), "proxy not updated after {why}");
    }
}

#[derive(Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
struct AppListQuery {
    /// Only apps in this project.
    project_id: Option<String>,
}

#[utoipa::path(get, path = "/api/v1/apps", tag = "apps", params(AppListQuery),
    responses((status = 200, body = Vec<App>)))]
async fn list_apps(
    State(state): State<AppState>,
    auth: Auth<Viewer>,
    Query(q): Query<AppListQuery>,
) -> ApiResult<Json<Vec<App>>> {
    let rows = match q.project_id.as_deref() {
        Some(project_id) => {
            sqlx::query(app_select!(
                "WHERE a.org_id = ?1 AND a.project_id = ?2
                  ORDER BY p.name COLLATE NOCASE, a.name COLLATE NOCASE"
            ))
            .bind(&auth.org_id)
            .bind(project_id)
            .fetch_all(&state.db)
            .await?
        }
        None => {
            sqlx::query(app_select!(
                "WHERE a.org_id = ?1
                  ORDER BY p.name COLLATE NOCASE, a.name COLLATE NOCASE"
            ))
            .bind(&auth.org_id)
            .fetch_all(&state.db)
            .await?
        }
    };
    let apps = rows
        .iter()
        .map(app_from_row)
        .collect::<ApiResult<Vec<_>>>()?;
    Ok(Json(apps))
}

#[derive(Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
struct ResolveAppQuery {
    /// App id, name, slug, or `project/app`.
    #[serde(rename = "ref")]
    r#ref: String,
}

/// Resolve an app by id, name, slug, or `project/app`.
#[utoipa::path(get, path = "/api/v1/apps/resolve", tag = "apps", params(ResolveAppQuery),
    responses((status = 200, body = App), (status = 404, body = ErrorBody), (status = 409, body = ErrorBody)))]
async fn resolve_app(
    State(state): State<AppState>,
    auth: Auth<Viewer>,
    Query(q): Query<ResolveAppQuery>,
) -> ApiResult<Json<App>> {
    let wanted = q.r#ref.trim();
    if wanted.is_empty() {
        return Err(ApiError::validation("ref cannot be empty"));
    }
    let (project_filter, name_filter) = match wanted.split_once('/') {
        Some((p, n)) => (Some(p.trim()), n.trim()),
        None => {
            // Fast path: exact id lookup (skipped when `/` is present, since ids never contain `/`).
            if let Ok(app) = load_app(&state, &auth.org_id, wanted).await {
                return Ok(Json(app));
            }
            (None, wanted)
        }
    };
    let rows = match project_filter {
        Some(project) => {
            sqlx::query(app_select!(
                "WHERE a.org_id = ?1
                   AND (a.name = ?2 COLLATE NOCASE OR a.slug = ?2 COLLATE NOCASE)
                   AND (p.id = ?3 OR p.name = ?3 COLLATE NOCASE OR p.slug = ?3 COLLATE NOCASE)
                 ORDER BY p.name COLLATE NOCASE, a.name COLLATE NOCASE"
            ))
            .bind(&auth.org_id)
            .bind(name_filter)
            .bind(project)
            .fetch_all(&state.db)
            .await?
        }
        None => {
            sqlx::query(app_select!(
                "WHERE a.org_id = ?1
                   AND (a.name = ?2 COLLATE NOCASE OR a.slug = ?2 COLLATE NOCASE)
                 ORDER BY p.name COLLATE NOCASE, a.name COLLATE NOCASE"
            ))
            .bind(&auth.org_id)
            .bind(name_filter)
            .fetch_all(&state.db)
            .await?
        }
    };

    match rows.len() {
        0 => Err(ApiError::NotFound("app")),
        1 => Ok(Json(app_from_row(&rows[0])?)),
        _ => {
            let names: Vec<String> = rows
                .iter()
                .map(|r| {
                    format!(
                        "{}/{}",
                        r.get::<String, _>("project_name"),
                        r.get::<String, _>("name")
                    )
                })
                .collect();
            Err(ApiError::Conflict(format!(
                "{wanted} matches several apps: {}. Use project/app",
                names.join(", ")
            )))
        }
    }
}

/// The source fields of an app after validation.
struct Source {
    image: Option<String>,
    git_url: Option<String>,
    git_branch: Option<String>,
    dockerfile_path: String,
}

#[cfg(test)]
fn validate_source(
    kind: SourceKind,
    image: Option<&str>,
    git_url: Option<&str>,
    git_branch: Option<&str>,
    dockerfile_path: Option<&str>,
) -> ApiResult<Source> {
    validate_source_with(kind, image, git_url, git_branch, dockerfile_path, false)
}

fn validate_source_with(
    kind: SourceKind,
    image: Option<&str>,
    git_url: Option<&str>,
    git_branch: Option<&str>,
    dockerfile_path: Option<&str>,
    allow_private_git: bool,
) -> ApiResult<Source> {
    let dockerfile_path = dockerfile_path
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .unwrap_or(crate::deploy::DEFAULT_DOCKERFILE);
    validate_relative_path(dockerfile_path).map_err(ApiError::validation)?;
    match kind {
        SourceKind::Image => Ok(Source {
            image: Some(validate_image(image.unwrap_or_default())?),
            git_url: None,
            git_branch: None,
            dockerfile_path: dockerfile_path.to_string(),
        }),
        SourceKind::Local => Ok(Source {
            image: None,
            git_url: None,
            git_branch: None,
            dockerfile_path: dockerfile_path.to_string(),
        }),
        SourceKind::Git => {
            let url = git_url.unwrap_or_default().trim();
            validate_git_url_with(url, allow_private_git).map_err(ApiError::validation)?;
            let branch = match git_branch.map(str::trim).filter(|b| !b.is_empty()) {
                Some(b) => Some(validate_branch(b)?),
                None => None,
            };
            Ok(Source {
                image: None,
                git_url: Some(url.to_string()),
                git_branch: branch,
                dockerfile_path: dockerfile_path.to_string(),
            })
        }
    }
}

#[utoipa::path(post, path = "/api/v1/apps", tag = "apps", request_body = CreateAppRequest,
    responses((status = 201, body = App), (status = 404, body = ErrorBody),
        (status = 409, body = ErrorBody), (status = 422, body = ErrorBody)))]
async fn create_app(
    State(state): State<AppState>,
    auth: Auth<Developer>,
    Json(req): Json<CreateAppRequest>,
) -> ApiResult<(StatusCode, Json<App>)> {
    let name = validate_name("app name", &req.name, 64)?;
    if req.auto_deploy == Some(true) && req.source_kind != SourceKind::Git {
        return Err(ApiError::validation(
            "deploy on push needs an app built from a Git repository",
        ));
    }
    let source = validate_source_with(
        req.source_kind,
        req.image.as_deref(),
        req.git_url.as_deref(),
        req.git_branch.as_deref(),
        req.dockerfile_path.as_deref(),
        state.config.allow_private_git,
    )?;
    let port = validate_port(req.port)?;
    let memory_mb = req
        .memory_mb
        .filter(|v| *v != 0)
        .map(validate_memory)
        .transpose()?;
    let cpu_millis = req
        .cpu_millis
        .filter(|v| *v != 0)
        .map(validate_cpu)
        .transpose()?;
    let health_path = req
        .health_path
        .as_deref()
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .map(validate_health_path)
        .transpose()?;

    let volumes = validate_volumes(&req.volumes)?;
    if req.env.len() > MAX_CREATE_ENV {
        return Err(ApiError::validation(format!(
            "set at most {MAX_CREATE_ENV} variables when creating an app"
        )));
    }
    let mut env = Vec::with_capacity(req.env.len());
    for var in &req.env {
        validate_env_key(&var.key)?;
        validate_env_value(&var.value)?;
        if env
            .iter()
            .any(|(k, _, _): &(&str, String, bool)| *k == var.key)
        {
            return Err(ApiError::validation(format!(
                "the variable {} is set twice",
                var.key
            )));
        }
        env.push((
            var.key.as_str(),
            state.vault.encrypt(&var.value)?,
            var.is_secret,
        ));
    }

    let project: Option<i64> =
        sqlx::query_scalar("SELECT 1 FROM projects WHERE id = ? AND org_id = ?")
            .bind(&req.project_id)
            .bind(&auth.org_id)
            .fetch_optional(&state.db)
            .await?;
    if project.is_none() {
        return Err(ApiError::NotFound("project"));
    }
    // Apps and databases share the project's DNS names.
    let slug = slugify(&name);
    let taken: i64 = sqlx::query_scalar(
        "SELECT (SELECT COUNT(*) FROM apps WHERE project_id = ?1 AND (slug = ?2 OR name = ?3))
              + (SELECT COUNT(*) FROM databases WHERE project_id = ?1 AND slug = ?2)",
    )
    .bind(&req.project_id)
    .bind(&slug)
    .bind(&name)
    .fetch_one(&state.db)
    .await?;
    if taken > 0 {
        return Err(ApiError::Conflict(format!(
            "this project already has an app or database called {name}. Choose another name"
        )));
    }
    let server_id: Option<String> =
        sqlx::query_scalar("SELECT id FROM servers WHERE org_id = ? AND kind = 'local' LIMIT 1")
            .bind(&auth.org_id)
            .fetch_optional(&state.db)
            .await?;

    let id = new_id();
    let at = now();
    let webhook_secret_enc = state.vault.encrypt(&random_token(24))?;
    let build_type = if req.source_kind == SourceKind::Image {
        hoplet_api::BuildType::Auto
    } else if let Some(bt) = req.build_type {
        bt
    } else if req.service_kind == Some(hoplet_api::ServiceKind::Static) || req.static_site.is_some()
    {
        hoplet_api::BuildType::Spa
    } else {
        hoplet_api::BuildType::Auto
    };
    let compose_path = req
        .compose_path
        .as_deref()
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .unwrap_or(crate::compose::DEFAULT_COMPOSE_FILE);
    validate_relative_path(compose_path).map_err(ApiError::validation)?;
    let compose_service = match req
        .compose_service
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(svc) => {
            crate::compose::validate_compose_service(svc).map_err(ApiError::validation)?;
            Some(svc.to_string())
        }
        None => None,
    };
    let service_kind = if build_type == hoplet_api::BuildType::Spa {
        hoplet_api::ServiceKind::Static
    } else if build_type != hoplet_api::BuildType::Auto {
        hoplet_api::ServiceKind::Server
    } else {
        req.service_kind.unwrap_or(if req.static_site.is_some() {
            hoplet_api::ServiceKind::Static
        } else {
            hoplet_api::ServiceKind::Server
        })
    }
    .as_str();
    let resolved_static_site = match &req.static_site {
        Some(s) => {
            let out = s.output.trim();
            if !out.is_empty() {
                validate_relative_path(out).map_err(ApiError::validation)?;
            }
            Some(hoplet_api::StaticSiteSpec {
                output: if out.is_empty() {
                    "dist".into()
                } else {
                    out.to_string()
                },
                spa: s.spa,
                headers: s.headers.clone(),
                redirects: s.redirects.clone(),
            })
        }
        None if build_type == hoplet_api::BuildType::Spa => Some(hoplet_api::StaticSiteSpec {
            output: "dist".into(),
            spa: true,
            headers: std::collections::BTreeMap::new(),
            redirects: Vec::new(),
        }),
        None => None,
    };
    let memory_high_mb = req.memory_high_mb.filter(|&v| v > 0).map(i64::from);
    if build_type == hoplet_api::BuildType::Compose && req.sleep_after_secs.is_some_and(|v| v > 0) {
        return Err(ApiError::validation(
            "idle sleep is not supported for Docker Compose stacks",
        ));
    }
    let sleep_after_secs = if build_type == hoplet_api::BuildType::Compose {
        None
    } else {
        req.sleep_after_secs.map(|v| v as i64)
    };
    let static_config_json = resolved_static_site
        .as_ref()
        .and_then(|s| serde_json::to_string(s).ok());
    let build_cmd = req
        .build_cmd
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(validate_build_cmd)
        .transpose()?;
    for (k, v) in &req.build_env {
        validate_env_key(k)?;
        validate_env_value(v)?;
    }
    let build_env_json = if req.build_env.is_empty() {
        None
    } else {
        serde_json::to_string(&req.build_env).ok()
    };
    let runtime_opts_json = req
        .runtime
        .as_ref()
        .and_then(|r| serde_json::to_string(r).ok());
    let health_grace_secs = req.health_grace_secs.map(i64::from);
    let mut tx = state.db.begin().await?;
    sqlx::query(
        "INSERT INTO apps (id, org_id, project_id, server_id, name, slug, source_kind, build_type, image, git_url,
                           git_branch, dockerfile_path, compose_path, compose_service, port, memory_mb, memory_high_mb, cpu_millis, health_path,
                           health_grace_secs, webhook_secret, framework, service_kind, build_cmd, start_cmd,
                           release_cmd, from_service, sleep_after_secs, static_config_json, build_env_json,
                           runtime_opts_json, auto_deploy, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&id)
    .bind(&auth.org_id)
    .bind(&req.project_id)
    .bind(server_id)
    .bind(&name)
    .bind(&slug)
    .bind(req.source_kind.as_str())
    .bind(build_type.as_str())
    .bind(&source.image)
    .bind(&source.git_url)
    .bind(&source.git_branch)
    .bind(&source.dockerfile_path)
    .bind(compose_path)
    .bind(&compose_service)
    .bind(i64::from(port))
    .bind(memory_mb.map(i64::from))
    .bind(memory_high_mb)
    .bind(cpu_millis.map(i64::from))
    .bind(&health_path)
    .bind(health_grace_secs)
    .bind(&webhook_secret_enc)
    .bind(&req.framework)
    .bind(service_kind)
    .bind(&build_cmd)
    .bind(&req.start_cmd)
    .bind(&req.release_cmd)
    .bind(&req.from_service)
    .bind(sleep_after_secs)
    .bind(&static_config_json)
    .bind(&build_env_json)
    .bind(&runtime_opts_json)
    .bind(req.auto_deploy.unwrap_or(false))
    .bind(&at)
    .bind(&at)
    .execute(&mut *tx)
    .await?;
    for path in &volumes {
        let volume_id = new_id();
        sqlx::query(
            "INSERT INTO app_volumes (id, app_id, name, mount_path, created_at) VALUES (?, ?, ?, ?, ?)",
        )
        .bind(&volume_id)
        .bind(&id)
        .bind(format!("hoplet-app-{volume_id}"))
        .bind(path)
        .bind(&at)
        .execute(&mut *tx)
        .await?;
    }
    for (key, value_enc, is_secret) in &env {
        sqlx::query(
            "INSERT INTO env_vars (id, org_id, app_id, key, value_enc, is_secret, updated_at)
             VALUES (?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(new_id())
        .bind(&auth.org_id)
        .bind(&id)
        .bind(key)
        .bind(value_enc)
        .bind(is_secret)
        .bind(&at)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    let _ = crate::spec_service::record_mutation(
        &state,
        &req.project_id,
        auth.spec_origin(),
        Some(&auth.user_id),
        &format!("+service {name}"),
    )
    .await;
    auth.audit(&state, "app.create", Some(&id), Some(&name))
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(load_app(&state, &auth.org_id, &id).await?),
    ))
}

#[utoipa::path(get, path = "/api/v1/apps/{id}", tag = "apps", params(("id" = String, Path)),
    responses((status = 200, body = App), (status = 404, body = ErrorBody)))]
async fn get_app(
    State(state): State<AppState>,
    auth: Auth<Viewer>,
    Path(id): Path<String>,
) -> ApiResult<Json<App>> {
    Ok(Json(load_app(&state, &auth.org_id, &id).await?))
}

/// Change an app's settings. They take effect on the next deployment.
#[utoipa::path(patch, path = "/api/v1/apps/{id}", tag = "apps", params(("id" = String, Path)),
    request_body = UpdateAppRequest,
    responses((status = 200, body = App), (status = 404, body = ErrorBody), (status = 422, body = ErrorBody)))]
async fn update_app(
    State(state): State<AppState>,
    auth: Auth<Developer>,
    Path(id): Path<String>,
    Json(req): Json<UpdateAppRequest>,
) -> ApiResult<Json<App>> {
    let app = load_app(&state, &auth.org_id, &id).await?;
    let name = match &req.name {
        Some(n) => {
            let valid = validate_name("app name", n, 64)?;
            let taken: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM apps WHERE project_id = ? AND id != ? AND lower(name) = lower(?)",
            )
            .bind(&app.project_id)
            .bind(&id)
            .bind(&valid)
            .fetch_one(&state.db)
            .await?;
            if taken > 0 {
                return Err(ApiError::Conflict(format!(
                    "an app named '{valid}' already exists in this project"
                )));
            }
            valid
        }
        None => app.name.clone(),
    };
    let source = validate_source_with(
        app.source_kind,
        req.image.as_deref().or(app.image.as_deref()),
        req.git_url.as_deref().or(app.git_url.as_deref()),
        // An empty branch clears it, which means the repository's default.
        req.git_branch.as_deref().or(app.git_branch.as_deref()),
        req.dockerfile_path
            .as_deref()
            .or(Some(&app.dockerfile_path)),
        state.config.allow_private_git,
    )?;
    let port = validate_port(req.port.unwrap_or(app.port))?;
    let memory_mb = match req.memory_mb {
        Some(0) => None,
        Some(v) => Some(validate_memory(v)?),
        None => app.memory_mb,
    };
    let cpu_millis = match req.cpu_millis {
        Some(0) => None,
        Some(v) => Some(validate_cpu(v)?),
        None => app.cpu_millis,
    };
    let health_path = match req.health_path.as_deref().map(str::trim) {
        Some("") => None,
        Some(p) => Some(validate_health_path(p)?),
        None => app.health_path.clone(),
    };
    let auto_deploy = match req.auto_deploy {
        Some(true) if app.source_kind != hoplet_api::SourceKind::Git => {
            return Err(ApiError::validation(
                "deploy on push needs an app built from a Git repository",
            ));
        }
        Some(v) => v,
        None => app.auto_deploy,
    };
    let next_volumes = req.volumes.as_deref().map(validate_volumes).transpose()?;

    let memory_high_mb = match req.memory_high_mb {
        Some(0) => None,
        Some(v) => Some(validate_memory(v)?),
        None => app.memory_high_mb,
    };
    let build_type = if app.source_kind == SourceKind::Image {
        hoplet_api::BuildType::Auto
    } else if let Some(bt) = req.build_type {
        bt
    } else if req.service_kind == Some(hoplet_api::ServiceKind::Static) {
        hoplet_api::BuildType::Spa
    } else {
        app.build_type
    };
    if build_type == hoplet_api::BuildType::Compose && req.sleep_after_secs.is_some_and(|v| v > 0) {
        return Err(ApiError::validation(
            "idle sleep is not supported for Docker Compose stacks",
        ));
    }
    let sleep_after_secs = if build_type == hoplet_api::BuildType::Compose {
        None
    } else {
        match req.sleep_after_secs {
            Some(v) => Some(v as i64),
            None => app.sleep_after_secs.map(|v| v as i64),
        }
    };
    let compose_path = req
        .compose_path
        .as_deref()
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .unwrap_or(&app.compose_path)
        .to_string();
    validate_relative_path(&compose_path).map_err(ApiError::validation)?;
    let compose_service = match req.compose_service.as_deref().map(str::trim) {
        Some("") => None,
        Some(svc) => {
            crate::compose::validate_compose_service(svc).map_err(ApiError::validation)?;
            Some(svc.to_string())
        }
        None => app.compose_service.clone(),
    };
    let service_kind = if build_type == hoplet_api::BuildType::Spa {
        hoplet_api::ServiceKind::Static
    } else if req.build_type.is_some() && build_type != hoplet_api::BuildType::Auto {
        hoplet_api::ServiceKind::Server
    } else {
        req.service_kind.unwrap_or(app.service_kind)
    }
    .as_str()
    .to_string();
    let static_site = match &req.static_site {
        Some(s) => {
            let out = s.output.trim();
            if !out.is_empty() {
                validate_relative_path(out).map_err(ApiError::validation)?;
            }
            Some(hoplet_api::StaticSiteSpec {
                output: if out.is_empty() {
                    "dist".into()
                } else {
                    out.to_string()
                },
                spa: s.spa,
                headers: s.headers.clone(),
                redirects: s.redirects.clone(),
            })
        }
        None if build_type == hoplet_api::BuildType::Spa => Some(
            app.static_site
                .clone()
                .unwrap_or(hoplet_api::StaticSiteSpec {
                    output: "dist".into(),
                    spa: true,
                    headers: std::collections::BTreeMap::new(),
                    redirects: Vec::new(),
                }),
        ),
        None => app.static_site.clone(),
    };
    let static_config_json = static_site
        .as_ref()
        .and_then(|s| serde_json::to_string(s).ok());
    let framework = req.framework.clone().or(app.framework.clone());
    let opt_clearable = |incoming: &Option<String>, existing: &Option<String>| match incoming
        .as_deref()
        .map(str::trim)
    {
        Some("") => None,
        Some(s) => Some(s.to_string()),
        None => existing.clone(),
    };
    let build_cmd = match opt_clearable(&req.build_cmd, &app.build_cmd) {
        Some(cmd) => Some(validate_build_cmd(&cmd)?),
        None => None,
    };
    let start_cmd = opt_clearable(&req.start_cmd, &app.start_cmd);
    let release_cmd = opt_clearable(&req.release_cmd, &app.release_cmd);
    let from_service = opt_clearable(&req.from_service, &app.from_service);

    let (existing_build_env_json, existing_runtime_opts_json, existing_health_grace_secs): (
        Option<String>,
        Option<String>,
        Option<i64>,
    ) = sqlx::query_as(
        "SELECT build_env_json, runtime_opts_json, health_grace_secs FROM apps WHERE id = ? AND org_id = ?",
    )
    .bind(&id)
    .bind(&auth.org_id)
    .fetch_one(&state.db)
    .await?;

    let build_env_json = match &req.build_env {
        Some(map) => {
            for (k, v) in map {
                validate_env_key(k)?;
                validate_env_value(v)?;
            }
            if map.is_empty() {
                None
            } else {
                serde_json::to_string(map).ok()
            }
        }
        None => existing_build_env_json,
    };
    let runtime_opts_json = match &req.runtime {
        Some(rt) => serde_json::to_string(rt).ok(),
        None => existing_runtime_opts_json,
    };
    let health_grace_secs = match req.health_grace_secs {
        Some(0) => None,
        Some(v) => Some(i64::from(v)),
        None => existing_health_grace_secs,
    };

    // The slug is kept: it names containers and images that already exist.
    let at = now();
    let mut tx = state.db.begin().await?;
    sqlx::query(
        "UPDATE apps SET name = ?, build_type = ?, image = ?, git_url = ?, git_branch = ?,
                dockerfile_path = ?, compose_path = ?, compose_service = ?, port = ?,
                memory_mb = ?, memory_high_mb = ?, cpu_millis = ?, health_path = ?, health_grace_secs = ?,
                auto_deploy = ?, framework = ?, service_kind = ?, static_config_json = ?,
                build_cmd = ?, start_cmd = ?, release_cmd = ?, from_service = ?,
                sleep_after_secs = ?, build_env_json = ?, runtime_opts_json = ?, updated_at = ?
          WHERE id = ? AND org_id = ?",
    )
    .bind(&name)
    .bind(build_type.as_str())
    .bind(&source.image)
    .bind(&source.git_url)
    .bind(&source.git_branch)
    .bind(&source.dockerfile_path)
    .bind(&compose_path)
    .bind(&compose_service)
    .bind(i64::from(port))
    .bind(memory_mb.map(i64::from))
    .bind(memory_high_mb.map(i64::from))
    .bind(cpu_millis.map(i64::from))
    .bind(&health_path)
    .bind(health_grace_secs)
    .bind(auto_deploy)
    .bind(&framework)
    .bind(&service_kind)
    .bind(&static_config_json)
    .bind(&build_cmd)
    .bind(&start_cmd)
    .bind(&release_cmd)
    .bind(&from_service)
    .bind(sleep_after_secs)
    .bind(&build_env_json)
    .bind(&runtime_opts_json)
    .bind(&at)
    .bind(&id)
    .bind(&auth.org_id)
    .execute(&mut *tx)
    .await?;

    if let Some(paths) = next_volumes {
        let existing: Vec<(String, String, String, i64)> =
            sqlx::query_as("SELECT id, mount_path, kind, owned FROM app_volumes WHERE app_id = ?")
                .bind(&id)
                .fetch_all(&mut *tx)
                .await?;
        for (vol_id, mount_path, kind, owned) in &existing {
            // Preserve external / adopted mounts (`owned == 0` or `kind == "bind"`) —
            // never silently drop or overwrite external ownership via the managed-paths array.
            if *owned == 0 || kind == "bind" {
                continue;
            }
            if !paths.iter().any(|p| p == mount_path) {
                sqlx::query("DELETE FROM app_volumes WHERE id = ?")
                    .bind(vol_id)
                    .execute(&mut *tx)
                    .await?;
            }
        }
        for path in &paths {
            if !existing.iter().any(|(_, mp, _, _)| mp == path) {
                let volume_id = new_id();
                sqlx::query(
                    "INSERT INTO app_volumes (id, app_id, name, mount_path, created_at) VALUES (?, ?, ?, ?, ?)",
                )
                .bind(&volume_id)
                .bind(&id)
                .bind(format!("hoplet-app-{volume_id}"))
                .bind(path)
                .bind(&at)
                .execute(&mut *tx)
                .await?;
            }
        }
    }

    tx.commit().await?;
    let _ = crate::spec_service::record_mutation(
        &state,
        &app.project_id,
        auth.spec_origin(),
        Some(&auth.user_id),
        &format!("update {name}"),
    )
    .await;
    auth.audit(&state, "app.update", Some(&id), Some(&name))
        .await?;
    Ok(Json(load_app(&state, &auth.org_id, &id).await?))
}

/// Delete an app, its containers, deployments, variables and domains.
#[utoipa::path(delete, path = "/api/v1/apps/{id}", tag = "apps", params(("id" = String, Path)),
    responses((status = 204), (status = 404, body = ErrorBody), (status = 409, body = ErrorBody)))]
async fn delete_app(
    State(state): State<AppState>,
    auth: Auth<Admin>,
    Path(id): Path<String>,
) -> ApiResult<StatusCode> {
    let app = load_app(&state, &auth.org_id, &id).await?;
    if deployment_in_progress(&state, &id).await? {
        return Err(ApiError::Conflict(
            "a deployment is still in progress. Wait for it to finish, then delete the app".into(),
        ));
    }
    // Containers go first: once the row is gone nothing would remember them.
    let _ = crate::compose::compose_down(&state, &id, true).await;
    deploy::remove_app_containers(&state, &id)
        .await
        .map_err(|e| {
            ApiError::Unavailable(format!(
                "could not remove the app's containers ({e:#}). Nothing was deleted"
            ))
        })?;
    deploy::remove_app_volumes(&state, &id).await.map_err(|e| {
        ApiError::Unavailable(format!(
            "could not remove the app's volumes ({e:#}). Nothing was deleted"
        ))
    })?;
    let static_dir = crate::static_site::app_static_base(&state.config.data_dir, &id);
    if static_dir.exists() {
        let _ = tokio::fs::remove_dir_all(&static_dir).await;
    }
    sqlx::query("DELETE FROM apps WHERE id = ? AND org_id = ?")
        .bind(&id)
        .bind(&auth.org_id)
        .execute(&state.db)
        .await?;
    let _ = crate::spec_service::record_mutation(
        &state,
        &app.project_id,
        auth.spec_origin(),
        Some(&auth.user_id),
        &format!("-service {}", app.name),
    )
    .await;
    sync_proxy(&state, "deleting an app").await;
    auth.audit(&state, "app.delete", Some(&id), Some(&app.name))
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

// --------------------------------------------------------------- deployments

fn deployment_from_row(r: &sqlx::sqlite::SqliteRow) -> ApiResult<Deployment> {
    let raw_status: &str = r.get("status");
    Ok(Deployment {
        id: r.get("id"),
        app_id: r.get("app_id"),
        status: stored_enum(
            DeploymentStatus::parse(raw_status),
            "deployment status",
            raw_status,
        )?,
        trigger: r.get("trigger"),
        image_ref: r.get("image_ref"),
        commit_sha: r.get("commit_sha"),
        commit_msg: r.get("commit_msg"),
        error: r.get("error"),
        created_at: r.get("created_at"),
        started_at: r.get("started_at"),
        finished_at: r.get("finished_at"),
    })
}

macro_rules! deployment_select {
    ($tail:literal) => {
        concat!(
            "SELECT id, app_id, status, trigger, image_ref, commit_sha, commit_msg,
        error, created_at, started_at, finished_at FROM deployments ",
            $tail
        )
    };
}

async fn load_deployment(state: &AppState, org_id: &str, id: &str) -> ApiResult<Deployment> {
    if let Some(row) = sqlx::query(deployment_select!("WHERE id = ? AND org_id = ?"))
        .bind(id)
        .bind(org_id)
        .fetch_optional(&state.db)
        .await?
    {
        return deployment_from_row(&row);
    }
    let trimmed = id.trim();
    if trimmed.len() >= 4
        && trimmed.len() < 36
        && trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-')
    {
        let prefix = format!("{trimmed}%");
        let suffix = format!("%{trimmed}");
        let rows = sqlx::query(deployment_select!(
            "WHERE org_id = ? AND (id LIKE ? OR id LIKE ?) LIMIT 3"
        ))
        .bind(org_id)
        .bind(&prefix)
        .bind(&suffix)
        .fetch_all(&state.db)
        .await?;
        match rows.len() {
            0 => return Err(ApiError::NotFound("deployment")),
            1 => return deployment_from_row(&rows[0]),
            _ => {
                return Err(ApiError::Conflict(format!(
                    "'{trimmed}' matches multiple deployments; use a longer deployment ID"
                )));
            }
        }
    }
    Err(ApiError::NotFound("deployment"))
}

pub(crate) async fn start_deployment<R: MinRole>(
    state: &AppState,
    auth: &Auth<R>,
    app_id: &str,
    trigger: &str,
    image_ref: Option<&str>,
    image_id: Option<&str>,
) -> ApiResult<Deployment> {
    start_deployment_with(
        state, auth, app_id, trigger, image_ref, image_id, None, None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn start_deployment_with<R: MinRole>(
    state: &AppState,
    auth: &Auth<R>,
    app_id: &str,
    trigger: &str,
    image_ref: Option<&str>,
    image_id: Option<&str>,
    source_dir: Option<&str>,
    commit_msg: Option<&str>,
) -> ApiResult<Deployment> {
    start_deployment_with_logs(
        state,
        auth,
        app_id,
        trigger,
        image_ref,
        image_id,
        source_dir,
        commit_msg,
        &[],
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn start_deployment_with_logs<R: MinRole>(
    state: &AppState,
    auth: &Auth<R>,
    app_id: &str,
    trigger: &str,
    image_ref: Option<&str>,
    image_id: Option<&str>,
    source_dir: Option<&str>,
    commit_msg: Option<&str>,
    initial_logs: &[(&str, &str)],
) -> ApiResult<Deployment> {
    if deployment_in_progress(state, app_id).await? {
        return Err(ApiError::Conflict(
            "a deployment is already in progress for this app. Wait for it to finish".into(),
        ));
    }
    let id = deploy::enqueue_with_logs(
        state,
        NewDeployment {
            org_id: &auth.org_id,
            app_id,
            trigger,
            created_by: Some(&auth.user_id),
            image_ref,
            image_id,
            source_dir,
            commit_sha: None,
            commit_msg,
        },
        initial_logs,
    )
    .await
    .map_err(|e| {
        if deploy::is_active_deploy_conflict(&e) {
            ApiError::Conflict(
                "a deployment is already in progress for this app. Wait for it to finish".into(),
            )
        } else {
            e.into()
        }
    })?;
    sqlx::query("UPDATE apps SET status = 'deploying', updated_at = ? WHERE id = ?")
        .bind(now())
        .bind(app_id)
        .execute(&state.db)
        .await?;
    load_deployment(state, &auth.org_id, &id).await
}

fn webhook(id: &str, secret: String) -> AppWebhook {
    AppWebhook {
        path: format!("/api/v1/hooks/apps/{id}"),
        secret,
    }
}

/// The app's push-to-deploy webhook. Reading the secret is audited.
#[utoipa::path(get, path = "/api/v1/apps/{id}/webhook", tag = "deployments", params(("id" = String, Path)),
    responses((status = 200, body = AppWebhook), (status = 404, body = ErrorBody)))]
async fn get_webhook(
    State(state): State<AppState>,
    auth: Auth<Developer>,
    Path(id): Path<String>,
) -> ApiResult<Json<AppWebhook>> {
    let secret_enc: Option<String> =
        sqlx::query_scalar("SELECT webhook_secret FROM apps WHERE id = ? AND org_id = ?")
            .bind(&id)
            .bind(&auth.org_id)
            .fetch_optional(&state.db)
            .await?;
    let secret_enc = secret_enc.ok_or(ApiError::NotFound("app not found"))?;
    let secret = state.vault.decrypt(&secret_enc)?;
    auth.audit(&state, "app.webhook.reveal", Some(&id), None)
        .await?;
    Ok(Json(webhook(&id, secret)))
}

/// Replace the webhook secret. Hooks signed with the old one stop working.
#[utoipa::path(post, path = "/api/v1/apps/{id}/webhook/rotate", tag = "deployments", params(("id" = String, Path)),
    responses((status = 200, body = AppWebhook), (status = 404, body = ErrorBody)))]
async fn rotate_webhook(
    State(state): State<AppState>,
    auth: Auth<Developer>,
    Path(id): Path<String>,
) -> ApiResult<Json<AppWebhook>> {
    let secret = random_token(24);
    let secret_enc = state.vault.encrypt(&secret)?;
    let done = sqlx::query(
        "UPDATE apps SET webhook_secret = ?, updated_at = ? WHERE id = ? AND org_id = ?",
    )
    .bind(&secret_enc)
    .bind(now())
    .bind(&id)
    .bind(&auth.org_id)
    .execute(&state.db)
    .await?;
    if done.rows_affected() == 0 {
        return Err(ApiError::NotFound("app not found"));
    }
    auth.audit(&state, "app.webhook.rotate", Some(&id), None)
        .await?;
    Ok(Json(webhook(&id, secret)))
}

/// Queue a deployment of the app's current source.
#[utoipa::path(post, path = "/api/v1/apps/{id}/deploy", tag = "deployments", params(("id" = String, Path)),
    responses((status = 202, body = Deployment), (status = 404, body = ErrorBody), (status = 409, body = ErrorBody), (status = 422, body = ErrorBody)))]
async fn deploy_app(
    State(state): State<AppState>,
    auth: Auth<Developer>,
    Path(id): Path<String>,
) -> ApiResult<(StatusCode, Json<Deployment>)> {
    let app = load_app(&state, &auth.org_id, &id).await?;
    if app.source_kind == SourceKind::Local
        && !(app.build_type == hoplet_api::BuildType::Compose
            && crate::catalog_stacks::recipe(&app.compose_path).is_some())
    {
        return Err(ApiError::validation(
            "Local apps must be deployed from your workstation via 'hoplet up' or Hoplet Desktop.",
        ));
    }
    let trigger = if auth.via == crate::auth::Via::ApiToken {
        "api"
    } else {
        "manual"
    };
    let d = start_deployment(&state, &auth, &id, trigger, None, None).await?;
    auth.audit(&state, "app.deploy", Some(&id), Some(&d.id))
        .await?;
    Ok((StatusCode::ACCEPTED, Json(d)))
}

/// Atomically switch a Static/SPA app's `current` symlink to an already-built
/// release directory on disk, record a completed deployment row, and sync Caddy.
async fn activate_existing_static_release<R: MinRole>(
    state: &AppState,
    auth: &Auth<R>,
    app: &App,
    target: &Deployment,
    target_static_dir: Option<&str>,
    trigger: &str,
) -> ApiResult<Deployment> {
    if deployment_in_progress(state, &app.id).await? {
        return Err(ApiError::Conflict(
            "a deployment is already in progress for this app. Wait for it to finish".into(),
        ));
    }
    let release_id = target_static_dir
        .and_then(|p| std::path::Path::new(p).file_name())
        .and_then(|n| n.to_str())
        .filter(|n| !n.is_empty() && *n != "current")
        .unwrap_or(&target.id)
        .to_string();

    let data_dir = state.config.data_dir.clone();
    let app_id = app.id.clone();
    let release_for_swap = release_id.clone();
    let current_link = tokio::task::spawn_blocking(move || {
        crate::static_site::rollback_static_release(&data_dir, &app_id, &release_for_swap)
    })
    .await
    .map_err(|e| ApiError::Internal(anyhow::anyhow!("switching static release: {e}")))?
    .map_err(|e| ApiError::validation(e.to_string()))?;

    let current_str = current_link.display().to_string();
    let release_str = crate::static_site::release_dir(&state.config.data_dir, &app.id, &release_id)
        .display()
        .to_string();
    let dep_id = new_id();
    let at = now();
    let previous = app.current_deployment_id.as_deref();
    let mut tx = state.db.begin().await?;
    sqlx::query(
        "INSERT INTO deployments (id, org_id, app_id, status, trigger, static_dir, commit_sha, commit_msg, created_by, created_at, started_at, finished_at)
         VALUES (?, ?, ?, 'running', ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&dep_id)
    .bind(&auth.org_id)
    .bind(&app.id)
    .bind(trigger)
    .bind(&release_str)
    .bind(&target.commit_sha)
    .bind(&target.commit_msg)
    .bind(&auth.user_id)
    .bind(&at)
    .bind(&at)
    .bind(&at)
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
    .bind(&dep_id)
    .bind(&current_str)
    .bind(&at)
    .bind(&app.id)
    .execute(&mut *tx)
    .await?;
    let log_msg = if trigger == "rollback" {
        format!(
            "Rolled back static site to release {} via atomic symlink swap",
            &release_id[release_id.len().saturating_sub(8)..]
        )
    } else {
        format!(
            "Started static site using release {} via atomic symlink swap",
            &release_id[release_id.len().saturating_sub(8)..]
        )
    };
    sqlx::query(
        "INSERT INTO deployment_logs (deployment_id, seq, ts, stream, line) VALUES (?, 1, ?, 'deploy', ?)",
    )
    .bind(&dep_id)
    .bind(&at)
    .bind(&log_msg)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;

    sync_proxy(state, "switching static site release").await;
    state.events.publish(
        &auth.org_id,
        "deploy.finished",
        format!("Switched static site {}", app.slug),
        None,
        Some(app.id.clone()),
        Some(dep_id.clone()),
        Some("running".into()),
    );
    load_deployment(state, &auth.org_id, &dep_id).await
}

/// Deploy the image (or static release) of an earlier deployment again.
#[utoipa::path(post, path = "/api/v1/deployments/{id}/rollback", tag = "deployments",
    params(("id" = String, Path)),
    responses((status = 202, body = Deployment), (status = 404, body = ErrorBody),
        (status = 409, body = ErrorBody), (status = 422, body = ErrorBody)))]
async fn rollback(
    State(state): State<AppState>,
    auth: Auth<Developer>,
    Path(id): Path<String>,
) -> ApiResult<(StatusCode, Json<Deployment>)> {
    let target = load_deployment(&state, &auth.org_id, &id).await?;
    let app = load_app(&state, &auth.org_id, &target.app_id).await?;
    if app.build_type == hoplet_api::BuildType::Compose {
        return Err(ApiError::validation(
            "rollback is not supported for Docker Compose stacks; redeploy a specific branch or commit instead",
        ));
    }
    match target.status {
        hoplet_api::DeploymentStatus::Running => {
            return Err(ApiError::validation(
                "that deployment is already the live one",
            ));
        }
        hoplet_api::DeploymentStatus::Superseded => {}
        _ => {
            return Err(ApiError::validation(
                "only a deployment that was live before can be rolled back to",
            ));
        }
    }
    let (image_id, static_dir): (Option<String>, Option<String>) =
        sqlx::query_as("SELECT image_id, static_dir FROM deployments WHERE id = ?")
            .bind(&target.id)
            .fetch_one(&state.db)
            .await?;

    if (app.build_type == hoplet_api::BuildType::Spa
        || app.service_kind == hoplet_api::ServiceKind::Static)
        && static_dir.is_some()
    {
        let d = activate_existing_static_release(
            &state,
            &auth,
            &app,
            &target,
            static_dir.as_deref(),
            "rollback",
        )
        .await?;
        auth.audit(
            &state,
            "app.rollback",
            Some(&target.app_id),
            Some(&target.id),
        )
        .await?;
        return Ok((StatusCode::ACCEPTED, Json(d)));
    }

    let Some(image) = target.image_ref.clone() else {
        return Err(ApiError::validation(
            "only a deployment that was live before can be rolled back to",
        ));
    };
    let d = start_deployment(
        &state,
        &auth,
        &target.app_id,
        "rollback",
        Some(&image),
        image_id.as_deref(),
    )
    .await?;
    auth.audit(
        &state,
        "app.rollback",
        Some(&target.app_id),
        Some(&target.id),
    )
    .await?;
    Ok((StatusCode::ACCEPTED, Json(d)))
}

/// Start a stopped or failed app, reusing its most recent built image or static release when available.
#[utoipa::path(post, path = "/api/v1/apps/{id}/start", tag = "apps", params(("id" = String, Path)),
    responses((status = 202, body = Deployment), (status = 404, body = ErrorBody), (status = 409, body = ErrorBody)))]
async fn start_app(
    State(state): State<AppState>,
    auth: Auth<Developer>,
    Path(id): Path<String>,
) -> ApiResult<(StatusCode, Json<Deployment>)> {
    let app = load_app(&state, &auth.org_id, &id).await?;
    if app.status == hoplet_api::AppStatus::Running {
        return Err(ApiError::Conflict(format!(
            "{} is already running",
            app.name
        )));
    }
    let trigger = if auth.via == crate::auth::Via::ApiToken {
        "api"
    } else {
        "manual"
    };
    if app.build_type == hoplet_api::BuildType::Spa
        || app.service_kind == hoplet_api::ServiceKind::Static
    {
        let last_static: Option<(String, Option<String>)> = sqlx::query_as(
            "SELECT id, static_dir FROM deployments
              WHERE app_id = ? AND org_id = ? AND static_dir IS NOT NULL
              ORDER BY created_at DESC, id DESC LIMIT 1",
        )
        .bind(&id)
        .bind(&auth.org_id)
        .fetch_optional(&state.db)
        .await?;
        if let Some((dep_id, static_dir)) = last_static {
            let target = load_deployment(&state, &auth.org_id, &dep_id).await?;
            let release_id = static_dir
                .as_deref()
                .and_then(|p| std::path::Path::new(p).file_name())
                .and_then(|n| n.to_str())
                .filter(|n| !n.is_empty() && *n != "current")
                .unwrap_or(&target.id);
            let release_path =
                crate::static_site::release_dir(&state.config.data_dir, &app.id, release_id);
            if release_path.is_dir() {
                let d = activate_existing_static_release(
                    &state,
                    &auth,
                    &app,
                    &target,
                    static_dir.as_deref(),
                    trigger,
                )
                .await?;
                auth.audit(&state, "app.start", Some(&id), Some(&d.id))
                    .await?;
                return Ok((StatusCode::ACCEPTED, Json(d)));
            }
        }
    }
    let (image_ref, image_id, commit_msg) = if app.build_type == hoplet_api::BuildType::Compose {
        (None, None, Some("Start compose stack"))
    } else if app.build_type == hoplet_api::BuildType::Spa {
        (None, None, None)
    } else {
        let last_image: Option<(Option<String>, Option<String>)> = sqlx::query_as(
            "SELECT image_ref, image_id FROM deployments
              WHERE app_id = ? AND org_id = ? AND image_ref IS NOT NULL
              ORDER BY created_at DESC, id DESC LIMIT 1",
        )
        .bind(&id)
        .bind(&auth.org_id)
        .fetch_optional(&state.db)
        .await?;
        let (ir, ii) = last_image.unwrap_or((None, None));
        (ir, ii, None)
    };
    let d = start_deployment_with(
        &state,
        &auth,
        &id,
        trigger,
        image_ref.as_deref(),
        image_id.as_deref(),
        None,
        commit_msg,
    )
    .await?;
    auth.audit(&state, "app.start", Some(&id), Some(&d.id))
        .await?;
    Ok((StatusCode::ACCEPTED, Json(d)))
}

/// Restart an app with a zero-downtime swap reusing its current image.
#[utoipa::path(post, path = "/api/v1/apps/{id}/restart", tag = "apps", params(("id" = String, Path)),
    responses((status = 202, body = Deployment), (status = 404, body = ErrorBody),
        (status = 409, body = ErrorBody), (status = 422, body = ErrorBody)))]
async fn restart_app(
    State(state): State<AppState>,
    auth: Auth<Developer>,
    Path(id): Path<String>,
) -> ApiResult<(StatusCode, Json<Deployment>)> {
    let app = load_app(&state, &auth.org_id, &id).await?;
    if app.build_type == hoplet_api::BuildType::Compose {
        let trigger = if auth.via == crate::auth::Via::ApiToken {
            "api"
        } else {
            "manual"
        };
        let d = start_deployment_with(
            &state,
            &auth,
            &id,
            trigger,
            None,
            None,
            None,
            Some("Restart compose stack"),
        )
        .await?;
        auth.audit(&state, "app.restart", Some(&id), Some(&d.id))
            .await?;
        return Ok((StatusCode::ACCEPTED, Json(d)));
    }
    let source_dep_id = app.current_deployment_id.clone();
    let image_pair: Option<(Option<String>, Option<String>)> = match source_dep_id {
        Some(dep_id) => {
            sqlx::query_as(
                "SELECT image_ref, image_id FROM deployments WHERE id = ? AND org_id = ?",
            )
            .bind(dep_id)
            .bind(&auth.org_id)
            .fetch_optional(&state.db)
            .await?
        }
        None => {
            sqlx::query_as(
                "SELECT image_ref, image_id FROM deployments
                  WHERE app_id = ? AND org_id = ? AND image_ref IS NOT NULL
                  ORDER BY created_at DESC, id DESC LIMIT 1",
            )
            .bind(&id)
            .bind(&auth.org_id)
            .fetch_optional(&state.db)
            .await?
        }
    };
    let Some((Some(image_ref), image_id)) = image_pair else {
        if app.build_type == hoplet_api::BuildType::Spa
            || app.service_kind == hoplet_api::ServiceKind::Static
        {
            return Err(ApiError::validation(
                "Static / SPA apps have no container to restart; Caddy serves them directly",
            ));
        }
        return Err(ApiError::Conflict(format!(
            "{} has not been deployed yet. Deploy it first",
            app.name
        )));
    };
    let trigger = if auth.via == crate::auth::Via::ApiToken {
        "api"
    } else {
        "manual"
    };
    let d = start_deployment(
        &state,
        &auth,
        &id,
        trigger,
        Some(&image_ref),
        image_id.as_deref(),
    )
    .await?;
    auth.audit(&state, "app.restart", Some(&id), Some(&d.id))
        .await?;
    Ok((StatusCode::ACCEPTED, Json(d)))
}

/// Cancel a queued or in-progress deployment.
#[utoipa::path(post, path = "/api/v1/deployments/{id}/cancel", tag = "deployments",
    params(("id" = String, Path)),
    responses((status = 200, body = Deployment), (status = 404, body = ErrorBody), (status = 409, body = ErrorBody)))]
async fn cancel_deployment(
    State(state): State<AppState>,
    auth: Auth<Developer>,
    Path(id): Path<String>,
) -> ApiResult<Json<Deployment>> {
    let dep = load_deployment(&state, &auth.org_id, &id).await?;
    let dep_id = dep.id;
    if dep.status.is_finished() {
        return Err(ApiError::Conflict(
            "this deployment has already finished".into(),
        ));
    }
    let finished_at = now();
    let updated = sqlx::query(
        "UPDATE deployments SET status = 'cancelled', error = 'Cancelled by user', finished_at = ?
          WHERE id = ? AND org_id = ? AND status IN ('queued', 'building', 'deploying')",
    )
    .bind(&finished_at)
    .bind(&dep_id)
    .bind(&auth.org_id)
    .execute(&state.db)
    .await?
    .rows_affected();
    if updated == 0 {
        return Err(ApiError::Conflict(
            "this deployment has already finished".into(),
        ));
    }
    state.deploys.signal_cancel(&dep_id);
    sqlx::query(
        "UPDATE apps SET updated_at = ?,
                status = CASE WHEN current_deployment_id IS NULL THEN 'idle' ELSE 'running' END
          WHERE id = ? AND status = 'deploying'",
    )
    .bind(&finished_at)
    .bind(&dep.app_id)
    .execute(&state.db)
    .await?;
    state.deploys.touch_deployment(&dep_id);
    auth.audit(
        &state,
        "deployment.cancel",
        Some(&dep_id),
        Some(&dep.app_id),
    )
    .await?;
    Ok(Json(load_deployment(&state, &auth.org_id, &dep_id).await?))
}

/// Stop an app's containers and take it off the proxy.
#[utoipa::path(post, path = "/api/v1/apps/{id}/stop", tag = "apps", params(("id" = String, Path)),
    responses((status = 200, body = App), (status = 404, body = ErrorBody), (status = 409, body = ErrorBody)))]
async fn stop_app(
    State(state): State<AppState>,
    auth: Auth<Developer>,
    Path(id): Path<String>,
) -> ApiResult<Json<App>> {
    require_app(&state, &auth.org_id, &id).await?;
    if deployment_in_progress(&state, &id).await? {
        return Err(ApiError::Conflict(
            "a deployment is in progress. Wait for it to finish, then stop the app".into(),
        ));
    }
    // Take the app off the proxy before its container goes away, so the
    // proxy never points at a closed port.
    let mut tx = state.db.begin().await?;
    sqlx::query(
        "UPDATE deployments SET status = 'superseded'
          WHERE id = (SELECT current_deployment_id FROM apps WHERE id = ?) AND status = 'running'",
    )
    .bind(&id)
    .execute(&mut *tx)
    .await?;
    sqlx::query("UPDATE apps SET status = 'stopped', sleeping = 0, current_deployment_id = NULL, updated_at = ? WHERE id = ?")
        .bind(now())
        .bind(&id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    sync_proxy(&state, "stopping an app").await;
    deploy::remove_app_containers(&state, &id).await.map_err(|e| {
        ApiError::Unavailable(format!(
            "the app is off the proxy, but its container could not be stopped ({e:#}). Try again"
        ))
    })?;
    auth.audit(&state, "app.stop", Some(&id), None).await?;
    Ok(Json(load_app(&state, &auth.org_id, &id).await?))
}

#[derive(Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
struct DeploymentListQuery {
    /// Maximum number of deployments to return (1–200, default 50).
    limit: Option<u32>,
    /// Return only deployments created before this deployment id.
    before: Option<String>,
}

#[utoipa::path(get, path = "/api/v1/apps/{id}/deployments", tag = "deployments",
    params(("id" = String, Path), DeploymentListQuery),
    responses((status = 200, body = Vec<Deployment>), (status = 404, body = ErrorBody)))]
async fn list_deployments(
    State(state): State<AppState>,
    auth: Auth<Viewer>,
    Path(id): Path<String>,
    Query(q): Query<DeploymentListQuery>,
) -> ApiResult<Json<Vec<Deployment>>> {
    require_app(&state, &auth.org_id, &id).await?;
    let limit = i64::from(q.limit.unwrap_or(50).clamp(1, 200));
    let rows = match q.before.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(before_id) => {
            let cursor_created: Option<String> = sqlx::query_scalar(
                "SELECT created_at FROM deployments WHERE id = ? AND app_id = ? AND org_id = ?",
            )
            .bind(before_id)
            .bind(&id)
            .bind(&auth.org_id)
            .fetch_optional(&state.db)
            .await?;
            match cursor_created {
                Some(created_at) => {
                    sqlx::query(deployment_select!(
                        "WHERE app_id = ?1 AND org_id = ?2
                           AND (created_at < ?3 OR (created_at = ?3 AND id < ?4))
                         ORDER BY created_at DESC, id DESC LIMIT ?5"
                    ))
                    .bind(&id)
                    .bind(&auth.org_id)
                    .bind(&created_at)
                    .bind(before_id)
                    .bind(limit)
                    .fetch_all(&state.db)
                    .await?
                }
                None => {
                    sqlx::query(deployment_select!(
                        "WHERE app_id = ?1 AND org_id = ?2 AND id < ?3
                         ORDER BY created_at DESC, id DESC LIMIT ?4"
                    ))
                    .bind(&id)
                    .bind(&auth.org_id)
                    .bind(before_id)
                    .bind(limit)
                    .fetch_all(&state.db)
                    .await?
                }
            }
        }
        None => {
            sqlx::query(deployment_select!(
                "WHERE app_id = ?1 AND org_id = ?2 ORDER BY created_at DESC, id DESC LIMIT ?3"
            ))
            .bind(&id)
            .bind(&auth.org_id)
            .bind(limit)
            .fetch_all(&state.db)
            .await?
        }
    };
    Ok(Json(
        rows.iter()
            .map(deployment_from_row)
            .collect::<ApiResult<_>>()?,
    ))
}

#[utoipa::path(get, path = "/api/v1/deployments/{id}", tag = "deployments", params(("id" = String, Path)),
    responses((status = 200, body = Deployment), (status = 404, body = ErrorBody)))]
async fn get_deployment(
    State(state): State<AppState>,
    auth: Auth<Viewer>,
    Path(id): Path<String>,
) -> ApiResult<Json<Deployment>> {
    Ok(Json(load_deployment(&state, &auth.org_id, &id).await?))
}

// ---------------------------------------------------------------------- logs

fn sse(
    rx: mpsc::Receiver<Result<Event, Infallible>>,
) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    Sse::new(ReceiverStream::new(rx)).keep_alive(KeepAlive::new().interval(Duration::from_secs(15)))
}

fn log_event(line: &LogLine) -> Event {
    Event::default()
        .event("log")
        .id(line.seq.to_string())
        .data(serde_json::to_string(line).unwrap_or_default())
}

fn log_status_event(name: &str, status: &LogStreamStatusEvent) -> Event {
    Event::default()
        .event(name)
        .data(serde_json::to_string(status).unwrap_or_default())
}

/// Strip CSI/OSC ANSI escape sequences for plain-text search matching.
fn strip_ansi(raw: &str) -> String {
    if !raw.as_bytes().contains(&0x1b) {
        return raw.to_owned();
    }
    let bytes = raw.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0;
    let mut seg = 0;
    while i < len {
        if bytes[i] == 0x1b {
            out.push_str(&raw[seg..i]);
            i += 1;
            if i < len && bytes[i] == b'[' {
                i += 1;
                while i < len && !(0x40..=0x7e).contains(&bytes[i]) {
                    i += 1;
                }
                if i < len {
                    i += 1;
                }
            } else if i < len && bytes[i] == b']' {
                i += 1;
                while i < len {
                    if bytes[i] == 0x07 {
                        i += 1;
                        break;
                    }
                    if bytes[i] == 0x1b && i + 1 < len && bytes[i + 1] == b'\\' {
                        i += 2;
                        break;
                    }
                    i += 1;
                }
            } else if i < len && bytes[i].is_ascii() {
                i += 1;
            }
            seg = i;
        } else {
            i += 1;
        }
    }
    out.push_str(&raw[seg..len]);
    out
}

#[derive(Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
struct DeploymentLogHistoryQuery {
    /// Return lines strictly before this sequence number (ordered oldest to newest).
    before: Option<i64>,
    /// Return lines strictly after this sequence number (ordered oldest to newest).
    after: Option<i64>,
    /// Optional case-insensitive plain-text substring search across persisted lines.
    q: Option<String>,
    /// Maximum lines to return (1–5000, default 2000).
    limit: Option<u32>,
}

/// Paginated or searchable slice of a deployment's persisted build log.
#[utoipa::path(get, path = "/api/v1/deployments/{id}/logs/history", tag = "deployments",
    params(("id" = String, Path), DeploymentLogHistoryQuery),
    responses((status = 200, body = DeploymentLogPage), (status = 404, body = ErrorBody)))]
async fn deployment_logs_history(
    State(state): State<AppState>,
    auth: Auth<Viewer>,
    Path(id): Path<String>,
    Query(q): Query<DeploymentLogHistoryQuery>,
) -> ApiResult<Json<DeploymentLogPage>> {
    let dep = load_deployment(&state, &auth.org_id, &id).await?;
    let id = dep.id;
    let limit = usize::try_from(q.limit.unwrap_or(2_000).clamp(1, 5_000)).unwrap_or(2_000);

    let (total_lines, first_seq, last_seq): (i64, Option<i64>, Option<i64>) = sqlx::query_as(
        "SELECT COUNT(*), MIN(seq), MAX(seq) FROM deployment_logs WHERE deployment_id = ?",
    )
    .bind(&id)
    .fetch_one(&state.db)
    .await?;

    let needle =
        q.q.as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_lowercase);

    if let Some(needle) = needle {
        let mut cursor = q.after.unwrap_or(0);
        // Freeze the upper bound so a continuously growing log cannot extend this scan.
        let upper = last_seq
            .unwrap_or(0)
            .min(q.before.unwrap_or(i64::MAX).saturating_sub(1));
        let mut lines = Vec::with_capacity(limit.min(512));
        let mut matched_total = 0i64;
        while cursor < upper {
            let rows = sqlx::query(
                "SELECT seq, ts, stream, line FROM deployment_logs
                  WHERE deployment_id = ? AND seq > ? AND seq <= ?
                  ORDER BY seq ASC LIMIT 2000",
            )
            .bind(&id)
            .bind(cursor)
            .bind(upper)
            .fetch_all(&state.db)
            .await?;
            let drained = rows.len() < 2000;
            for r in &rows {
                let seq: i64 = r.get("seq");
                cursor = seq;
                let raw_line: String = r.get("line");
                if strip_ansi(&raw_line).to_lowercase().contains(&needle) {
                    matched_total += 1;
                    if lines.len() < limit {
                        lines.push(LogLine {
                            seq,
                            ts: r.get("ts"),
                            stream: r.get("stream"),
                            line: raw_line,
                        });
                    }
                }
            }
            if drained {
                break;
            }
        }
        let truncated = matched_total > lines.len() as i64;
        return Ok(Json(DeploymentLogPage {
            lines,
            total_lines,
            first_seq,
            last_seq,
            has_more_before: false,
            matched_total,
            truncated,
        }));
    }

    let fetch_limit = (limit + 1) as i64;
    let (mut lines, has_more_before) = if let Some(before_seq) = q.before {
        let rows = sqlx::query(
            "SELECT seq, ts, stream, line FROM deployment_logs
              WHERE deployment_id = ? AND seq < ?
              ORDER BY seq DESC LIMIT ?",
        )
        .bind(&id)
        .bind(before_seq)
        .bind(fetch_limit)
        .fetch_all(&state.db)
        .await?;
        let more = rows.len() > limit;
        let mut out: Vec<LogLine> = rows
            .into_iter()
            .take(limit)
            .map(|r| LogLine {
                seq: r.get("seq"),
                ts: r.get("ts"),
                stream: r.get("stream"),
                line: r.get("line"),
            })
            .collect();
        out.reverse();
        (out, more)
    } else if let Some(after_seq) = q.after {
        let rows = sqlx::query(
            "SELECT seq, ts, stream, line FROM deployment_logs
              WHERE deployment_id = ? AND seq > ?
              ORDER BY seq ASC LIMIT ?",
        )
        .bind(&id)
        .bind(after_seq)
        .bind(limit as i64)
        .fetch_all(&state.db)
        .await?;
        let out: Vec<LogLine> = rows
            .into_iter()
            .map(|r| LogLine {
                seq: r.get("seq"),
                ts: r.get("ts"),
                stream: r.get("stream"),
                line: r.get("line"),
            })
            .collect();
        let more = first_seq.is_some_and(|min_s| out.first().is_some_and(|l| l.seq > min_s));
        (out, more)
    } else {
        let rows = sqlx::query(
            "SELECT seq, ts, stream, line FROM deployment_logs
              WHERE deployment_id = ?
              ORDER BY seq DESC LIMIT ?",
        )
        .bind(&id)
        .bind(fetch_limit)
        .fetch_all(&state.db)
        .await?;
        let more = rows.len() > limit;
        let mut out: Vec<LogLine> = rows
            .into_iter()
            .take(limit)
            .map(|r| LogLine {
                seq: r.get("seq"),
                ts: r.get("ts"),
                stream: r.get("stream"),
                line: r.get("line"),
            })
            .collect();
        out.reverse();
        (out, more)
    };

    let matched_total = total_lines;
    let truncated = (lines.len() as i64) < total_lines;
    // Ensure consistent ascending order even in degenerate cases.
    lines.sort_by_key(|l| l.seq);
    Ok(Json(DeploymentLogPage {
        lines,
        total_lines,
        first_seq,
        last_seq,
        has_more_before,
        matched_total,
        truncated,
    }))
}

#[derive(Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
struct LogQuery {
    /// Send only lines after this sequence number.
    after: Option<i64>,
    /// When `after` is omitted, replay only the last `tail` lines (1–10000).
    tail: Option<u32>,
}

/// A deployment's build and deploy output as server-sent events.
///
/// Sends a `log` event per line (data is a `LogLine`), then one `end` event
/// carrying the final status once the deployment finishes. Reconnecting with
/// `Last-Event-ID` or `?after=` resumes without repeats.
#[utoipa::path(get, path = "/api/v1/deployments/{id}/logs", tag = "deployments",
    params(("id" = String, Path), LogQuery),
    responses((status = 200, content_type = "text/event-stream", body = String),
        (status = 404, body = ErrorBody)))]
async fn deployment_logs(
    State(state): State<AppState>,
    auth: Auth<Viewer>,
    Path(id): Path<String>,
    Query(q): Query<LogQuery>,
    headers: HeaderMap,
) -> ApiResult<Sse<impl Stream<Item = Result<Event, Infallible>>>> {
    let dep = load_deployment(&state, &auth.org_id, &id).await?;
    let id = dep.id;
    let explicit_after = q
        .after
        .or_else(|| headers.get("last-event-id")?.to_str().ok()?.parse().ok());
    let mut after = match (explicit_after, q.tail) {
        (Some(a), _) => a,
        (None, Some(n)) => {
            let tail = i64::from(n.clamp(1, 10_000));
            let max_seq: i64 = sqlx::query_scalar(
                "SELECT COALESCE(MAX(seq), 0) FROM deployment_logs WHERE deployment_id = ?",
            )
            .bind(&id)
            .fetch_one(&state.db)
            .await?;
            (max_seq - tail).max(0)
        }
        (None, None) => 0,
    };

    let snap = auth.snapshot();
    let (tx, rx) = mpsc::channel(256);
    tokio::spawn(async move {
        // Subscribe before reading so a line written between the read and
        // the wait still wakes this task.
        let mut activity = state.deploys.subscribe_deployment(&id);
        let mut auth_tick = tokio::time::interval(Duration::from_secs(30));
        auth_tick.tick().await;
        loop {
            let status: Option<String> =
                sqlx::query_scalar("SELECT status FROM deployments WHERE id = ?")
                    .bind(&id)
                    .fetch_optional(&state.db)
                    .await
                    .ok()
                    .flatten();
            loop {
                let rows = sqlx::query(
                    "SELECT seq, ts, stream, line FROM deployment_logs
                      WHERE deployment_id = ? AND seq > ? ORDER BY seq LIMIT 500",
                )
                .bind(&id)
                .bind(after)
                .fetch_all(&state.db)
                .await
                .unwrap_or_default();
                let drained = rows.len() < 500;
                for r in &rows {
                    let line = LogLine {
                        seq: r.get("seq"),
                        ts: r.get("ts"),
                        stream: r.get("stream"),
                        line: r.get("line"),
                    };
                    after = line.seq;
                    if tx.send(Ok(log_event(&line))).await.is_err() {
                        return; // the client went away
                    }
                }
                if drained {
                    break;
                }
            }
            // The status was read before the lines, so a finished status
            // means every line has been sent.
            let finished = match status.as_deref() {
                None => true, // deleted
                Some(s) => !matches!(s, "queued" | "building" | "deploying"),
            };
            if finished {
                let final_status = status.unwrap_or_else(|| "deleted".into());
                let domains: Vec<String> = sqlx::query_scalar(
                    "SELECT host FROM domains
                      WHERE app_id = (SELECT app_id FROM deployments WHERE id = ?)
                      ORDER BY host",
                )
                .bind(&id)
                .fetch_all(&state.db)
                .await
                .unwrap_or_default();
                let payload = serde_json::to_string(&DeploymentEndEvent {
                    status: final_status,
                    domains,
                })
                .unwrap_or_default();
                let _ = tx
                    .send(Ok(Event::default().event("end").data(payload)))
                    .await;
                return;
            }
            tokio::select! {
                changed = activity.changed() => if changed.is_err() { return },
                _ = auth_tick.tick() => {
                    if !auth::verify_still_valid(&state, &snap, hoplet_api::Role::Viewer).await {
                        return;
                    }
                }
                () = tx.closed() => return,
            }
        }
    });
    Ok(sse(rx))
}

#[derive(Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
struct AppLogQuery {
    /// Number of trailing lines to replay (1–10000, default 200).
    tail: Option<u32>,
    /// Keep streaming live lines after the initial replay (default true).
    follow: Option<bool>,
    /// Only return lines since this time (RFC 3339, Unix seconds, or relative like `10m`, `2h`, `30s`, `1d`).
    since: Option<String>,
    /// Request original container timestamps on each line.
    timestamps: Option<bool>,
    /// Case-insensitive substring filter applied to each log line.
    grep: Option<String>,
    /// For Docker Compose apps: stream logs for one service name, or `"all"` for multiplexed stack logs.
    service: Option<String>,
}

/// Parse a `since` query parameter into Unix seconds.
fn parse_since(raw: &str) -> ApiResult<i64> {
    let raw = raw.trim();
    if let Ok(secs) = raw.parse::<i64>() {
        return Ok(secs);
    }
    if let Ok(dt) = hoplet_api::parse_timestamp(raw) {
        return Ok(dt.unix_timestamp());
    }
    if raw.len() >= 2 {
        let (num, unit) = raw.split_at(raw.len() - 1);
        if let Ok(n) = num.parse::<i64>()
            && n > 0
        {
            let secs = match unit {
                "s" | "S" => Some(n),
                "m" | "M" => n.checked_mul(60),
                "h" | "H" => n.checked_mul(3600),
                "d" | "D" => n.checked_mul(86400),
                _ => None,
            };
            if let Some(delta) = secs {
                return Ok((time::OffsetDateTime::now_utc().unix_timestamp() - delta).max(0));
            }
        }
    }
    Err(ApiError::validation(
        "invalid `since` value; use a duration like 10m or 2h, Unix seconds, or RFC 3339",
    ))
}

/// Bounded, non-streaming log tail for read-only agent context.
#[utoipa::path(get,path="/api/v1/apps/{id}/redacted-logs",tag="apps",
    params(("id"=String,Path),("tail"=Option<u32>,Query)),
    responses((status=200,body=Vec<String>),(status=404,body=ErrorBody)))]
async fn redacted_logs(
    State(state): State<AppState>,
    auth: Auth<Viewer>,
    Path(id): Path<String>,
    Query(q): Query<AppLogQuery>,
) -> ApiResult<Json<Vec<String>>> {
    Ok(Json(
        crate::incident::redacted_logs(
            &state,
            &auth.org_id,
            &id,
            q.tail.unwrap_or(200).clamp(1, 1001),
        )
        .await?,
    ))
}

/// One diagnostic snapshot of an app for debugging a crash, OOM kill, failed
/// deploy or failed health check. Environment values and secrets never appear;
/// log lines are redacted and marked untrusted.
#[utoipa::path(get, path = "/api/v1/apps/{id}/incident-bundle", tag = "apps",
    params(("id" = String, Path)),
    responses((status = 200, body = IncidentBundle), (status = 404, body = ErrorBody)))]
async fn app_incident_bundle(
    State(state): State<AppState>,
    auth: Auth<Viewer>,
    Path(id): Path<String>,
) -> ApiResult<Json<IncidentBundle>> {
    Ok(Json(
        crate::incident::build(&state, &auth.org_id, &id).await?,
    ))
}

/// The latest bundle for an incident id taken from an earlier bundle. Only the
/// current incident is kept, so an id for an older one returns 404.
#[utoipa::path(get, path = "/api/v1/incidents/{incident_id}", tag = "apps",
    params(("incident_id" = String, Path)),
    responses((status = 200, body = IncidentBundle), (status = 404, body = ErrorBody)))]
async fn get_incident(
    State(state): State<AppState>,
    auth: Auth<Viewer>,
    Path(incident_id): Path<String>,
) -> ApiResult<Json<IncidentBundle>> {
    Ok(Json(
        crate::incident::find_incident(&state, &auth.org_id, &incident_id).await?,
    ))
}

/// The running container's output as server-sent events: the last `tail` lines,
/// then live output when `follow=true`. Each `log` event's data is a `LogLine`.
#[utoipa::path(get, path = "/api/v1/apps/{id}/logs", tag = "apps",
    params(("id" = String, Path), AppLogQuery),
    responses((status = 200, content_type = "text/event-stream", body = String),
        (status = 404, body = ErrorBody), (status = 409, body = ErrorBody), (status = 422, body = ErrorBody)))]
async fn app_logs(
    State(state): State<AppState>,
    auth: Auth<Viewer>,
    Path(id): Path<String>,
    Query(q): Query<AppLogQuery>,
) -> ApiResult<Sse<impl Stream<Item = Result<Event, Infallible>>>> {
    let since = q
        .since
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(parse_since)
        .transpose()?;
    let row: Option<(String, Option<String>)> = sqlx::query_as(
        "SELECT a.build_type, d.container_id FROM apps a
           LEFT JOIN deployments d ON d.id = a.current_deployment_id
          WHERE a.id = ? AND a.org_id = ?",
    )
    .bind(&id)
    .bind(&auth.org_id)
    .fetch_optional(&state.db)
    .await?;
    let (build_type_raw, default_container) = row.ok_or(ApiError::NotFound("app"))?;
    let is_compose =
        hoplet_api::BuildType::parse(&build_type_raw) == Some(hoplet_api::BuildType::Compose);
    let requested_service = q
        .service
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    // Build the list of `(optional_service_prefix, container_id)` streams to follow.
    let targets: Vec<(Option<String>, String)> = if let Some(svc) = requested_service {
        if svc.eq_ignore_ascii_case("all") {
            let list = crate::compose::list_service_containers(&state, &id)
                .await
                .unwrap_or_default();
            if list.is_empty() {
                return Err(ApiError::Conflict(
                    "no running compose containers found for this app. Deploy it first".into(),
                ));
            }
            list.into_iter().map(|(s, c)| (Some(s), c)).collect()
        } else {
            crate::compose::validate_compose_service(svc).map_err(ApiError::validation)?;
            let cid = crate::compose::resolve_service_container(&state, &id, svc)
                .await
                .map_err(ApiError::Internal)?
                .ok_or_else(|| ApiError::NotFound("compose service container"))?;
            vec![(None, cid)]
        }
    } else if is_compose {
        let list = crate::compose::list_service_containers(&state, &id)
            .await
            .unwrap_or_default();
        if !list.is_empty() {
            list.into_iter().map(|(s, c)| (Some(s), c)).collect()
        } else if let Some(cid) = default_container {
            vec![(None, cid)]
        } else {
            return Err(ApiError::Conflict(
                "the compose stack is not running, so it has no logs yet. Deploy it first".into(),
            ));
        }
    } else {
        let cid = default_container.ok_or_else(|| {
            ApiError::Conflict(
                "the app is not running, so it has no logs yet. Deploy it first".into(),
            )
        })?;
        vec![(None, cid)]
    };

    let opts = LogOptions {
        tail: q.tail.unwrap_or(200).clamp(1, 10_000),
        follow: q.follow.unwrap_or(true),
        since,
        until: None,
        timestamps: q.timestamps.unwrap_or(false),
    };
    let grep = q.grep.map(|g| g.to_lowercase()).filter(|g| !g.is_empty());

    let snap = auth.snapshot();
    let (tx, rx) = mpsc::channel(256);
    tokio::spawn(async move {
        let mut merged = futures_util::stream::SelectAll::new();
        for (prefix, cid) in targets {
            let s = state
                .runtime
                .logs_with(&cid, opts)
                .map(move |item| (prefix.clone(), item));
            merged.push(s);
        }
        let mut seq = 0i64;
        let mut reported_error_sources: HashSet<Option<String>> = HashSet::new();
        let mut last_source_error: Option<(Option<String>, String)> = None;
        let mut auth_tick = tokio::time::interval(Duration::from_secs(30));
        auth_tick.tick().await;
        loop {
            tokio::select! {
                item = merged.next() => match item {
                    Some((prefix, Ok(msg))) => {
                        let line_text = match prefix {
                            Some(svc) => format!("[{svc}] {}", msg.line),
                            None => msg.line,
                        };
                        if let Some(needle) = &grep
                            && !line_text.to_lowercase().contains(needle)
                        {
                            continue;
                        }
                        seq += 1;
                        let ev = log_event(&LogLine {
                            seq,
                            ts: msg.ts.unwrap_or_else(now),
                            stream: msg.stream.to_string(),
                            line: line_text,
                        });
                        if tx.send(Ok(ev)).await.is_err() {
                            return;
                        }
                    }
                    Some((prefix, Err(err))) => {
                        let msg = match &prefix {
                            Some(svc) => format!("Log stream failed for service '{svc}': {err}"),
                            None => format!("Container log stream failed: {err}"),
                        };
                        last_source_error = Some((prefix.clone(), msg.clone()));
                        if reported_error_sources.insert(prefix.clone()) {
                            let ev = log_status_event(
                                "stream_error",
                                &LogStreamStatusEvent {
                                    reason: "source_error".into(),
                                    message: msg,
                                    source: prefix,
                                    terminal: false,
                                },
                            );
                            if tx.send(Ok(ev)).await.is_err() {
                                return;
                            }
                        }
                    }
                    None => {
                        let end_status = if let Some((source, message)) = last_source_error {
                            LogStreamStatusEvent {
                                reason: "source_error".into(),
                                message,
                                source,
                                terminal: true,
                            }
                        } else if opts.follow {
                            LogStreamStatusEvent {
                                reason: "ended".into(),
                                message: "Container log stream ended (container stopped or detached).".into(),
                                source: None,
                                terminal: true,
                            }
                        } else {
                            LogStreamStatusEvent {
                                reason: "eof".into(),
                                message: "End of requested log tail.".into(),
                                source: None,
                                terminal: true,
                            }
                        };
                        let _ = tx.send(Ok(log_status_event("end", &end_status))).await;
                        return;
                    }
                },
                _ = auth_tick.tick() => {
                    if !auth::verify_still_valid(&state, &snap, hoplet_api::Role::Viewer).await {
                        let _ = tx
                            .send(Ok(log_status_event(
                                "end",
                                &LogStreamStatusEvent {
                                    reason: "auth_expired".into(),
                                    message: "Session expired. Sign in again to resume logs.".into(),
                                    source: None,
                                    terminal: true,
                                },
                            )))
                            .await;
                        return;
                    }
                }
                () = tx.closed() => return,
            }
        }
    });
    Ok(sse(rx))
}

// ------------------------------------------------------------------ env vars

/// An app's variables. Secret values are never included; reveal them one at
/// a time.
#[utoipa::path(get, path = "/api/v1/apps/{id}/env", tag = "env", params(("id" = String, Path)),
    responses((status = 200, body = Vec<EnvVar>), (status = 404, body = ErrorBody)))]
async fn list_env(
    State(state): State<AppState>,
    auth: Auth<Viewer>,
    Path(id): Path<String>,
) -> ApiResult<Json<Vec<EnvVar>>> {
    require_app(&state, &auth.org_id, &id).await?;
    let rows = sqlx::query(
        "SELECT key, value_enc, is_secret, updated_at FROM env_vars WHERE app_id = ? ORDER BY key",
    )
    .bind(&id)
    .fetch_all(&state.db)
    .await?;
    let vars = rows
        .iter()
        .map(|r| {
            let is_secret: bool = r.get("is_secret");
            let value = if is_secret {
                None
            } else {
                Some(state.vault.decrypt(&r.get::<String, _>("value_enc"))?)
            };
            Ok(EnvVar {
                key: r.get("key"),
                value,
                is_secret,
                updated_at: r.get("updated_at"),
            })
        })
        .collect::<ApiResult<Vec<_>>>()?;
    Ok(Json(vars))
}

const MAX_BULK_ENV: usize = 256;

async fn finalize_env_mutation(
    state: &AppState,
    auth: &Auth<Developer>,
    app_id: &str,
    action_title: String,
    detail: String,
) {
    let _ = sqlx::query(
        "UPDATE apps SET secrets_restart_needed = 1
          WHERE id = ? AND org_id = ? AND status = 'running'",
    )
    .bind(app_id)
    .bind(&auth.org_id)
    .execute(&state.db)
    .await;

    if let Ok(Some(project_id)) =
        sqlx::query_scalar::<_, String>("SELECT project_id FROM apps WHERE id = ? AND org_id = ?")
            .bind(app_id)
            .bind(&auth.org_id)
            .fetch_optional(&state.db)
            .await
    {
        let _ = crate::spec_service::record_mutation(
            state,
            &project_id,
            "api",
            Some(&auth.user_id),
            &detail,
        )
        .await;
    }

    state.events.publish(
        &auth.org_id,
        "env.updated",
        action_title,
        Some(detail),
        Some(app_id.to_string()),
        None,
        None,
    );
}

async fn apply_bulk_env(
    state: &AppState,
    auth: &Auth<Developer>,
    id: &str,
    req: BulkSetEnvRequest,
) -> ApiResult<Vec<EnvVar>> {
    require_app(state, &auth.org_id, id).await?;
    if req.vars.len() > MAX_BULK_ENV {
        return Err(ApiError::validation(format!(
            "set at most {MAX_BULK_ENV} variables in one request"
        )));
    }
    let mut prepared = Vec::with_capacity(req.vars.len());
    for var in &req.vars {
        validate_env_key(&var.key)?;
        validate_env_value(&var.value)?;
        if prepared
            .iter()
            .any(|(k, _, _, _): &(&str, String, bool, &str)| *k == var.key)
        {
            return Err(ApiError::validation(format!(
                "the variable {} is set twice",
                var.key
            )));
        }
        prepared.push((
            var.key.as_str(),
            state.vault.encrypt(&var.value)?,
            var.is_secret,
            var.value.as_str(),
        ));
    }

    let at = now();
    let mut tx = state.db.begin().await?;
    if req.replace {
        sqlx::query("DELETE FROM env_vars WHERE app_id = ? AND org_id = ?")
            .bind(id)
            .bind(&auth.org_id)
            .execute(&mut *tx)
            .await?;
    }
    let mut saved = Vec::with_capacity(prepared.len());
    for (key, value_enc, is_secret, plain_value) in prepared {
        sqlx::query(
            "INSERT INTO env_vars (id, org_id, app_id, key, value_enc, is_secret, updated_at)
             VALUES (?, ?, ?, ?, ?, ?, ?)
             ON CONFLICT (app_id, key) DO UPDATE SET
                value_enc = excluded.value_enc, is_secret = excluded.is_secret, updated_at = excluded.updated_at",
        )
        .bind(new_id())
        .bind(&auth.org_id)
        .bind(id)
        .bind(key)
        .bind(&value_enc)
        .bind(is_secret)
        .bind(&at)
        .execute(&mut *tx)
        .await?;
        saved.push(EnvVar {
            key: key.to_string(),
            value: (!is_secret).then(|| plain_value.to_string()),
            is_secret,
            updated_at: at.clone(),
        });
    }
    tx.commit().await?;

    let detail = format!("{} variable(s)", saved.len());
    auth.audit(state, "env.set_bulk", Some(id), Some(&detail))
        .await?;
    finalize_env_mutation(
        state,
        auth,
        id,
        format!("Updated {} environment variable(s)", saved.len()),
        detail,
    )
    .await;
    Ok(saved)
}

/// Create or replace one variable, or atomically update a batch (`{"vars": [...]}`).
/// Takes effect on the next deployment.
#[utoipa::path(put, path = "/api/v1/apps/{id}/env", tag = "env", params(("id" = String, Path)),
    request_body = SetEnvVarRequest,
    responses((status = 200, body = EnvVar), (status = 404, body = ErrorBody), (status = 422, body = ErrorBody)))]
async fn set_env(
    State(state): State<AppState>,
    auth: Auth<Developer>,
    Path(id): Path<String>,
    Json(raw): Json<serde_json::Value>,
) -> ApiResult<Response> {
    if raw.get("vars").is_some() {
        let req: BulkSetEnvRequest = serde_json::from_value(raw)
            .map_err(|e| ApiError::validation(format!("invalid bulk env payload: {e}")))?;
        let saved = apply_bulk_env(&state, &auth, &id, req).await?;
        return Ok(Json(saved).into_response());
    }
    let req: SetEnvVarRequest = serde_json::from_value(raw)
        .map_err(|e| ApiError::validation(format!("invalid env payload: {e}")))?;
    require_app(&state, &auth.org_id, &id).await?;
    validate_env_key(&req.key)?;
    validate_env_value(&req.value)?;
    let at = now();
    sqlx::query(
        "INSERT INTO env_vars (id, org_id, app_id, key, value_enc, is_secret, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT (app_id, key) DO UPDATE SET
            value_enc = excluded.value_enc, is_secret = excluded.is_secret, updated_at = excluded.updated_at",
    )
    .bind(new_id())
    .bind(&auth.org_id)
    .bind(&id)
    .bind(&req.key)
    .bind(state.vault.encrypt(&req.value)?)
    .bind(req.is_secret)
    .bind(&at)
    .execute(&state.db)
    .await?;
    // The key is recorded, never the value.
    auth.audit(&state, "env.set", Some(&id), Some(&req.key))
        .await?;
    finalize_env_mutation(
        &state,
        &auth,
        &id,
        format!("Updated env {}", req.key),
        req.key.clone(),
    )
    .await;
    Ok(Json(EnvVar {
        value: (!req.is_secret).then_some(req.value),
        key: req.key,
        is_secret: req.is_secret,
        updated_at: at,
    })
    .into_response())
}

/// Atomically create or replace multiple variables in one transaction.
#[utoipa::path(put, path = "/api/v1/apps/{id}/env/bulk", tag = "env", params(("id" = String, Path)),
    request_body = BulkSetEnvRequest,
    responses((status = 200, body = Vec<EnvVar>), (status = 404, body = ErrorBody), (status = 422, body = ErrorBody)))]
async fn set_env_bulk(
    State(state): State<AppState>,
    auth: Auth<Developer>,
    Path(id): Path<String>,
    Json(req): Json<BulkSetEnvRequest>,
) -> ApiResult<Json<Vec<EnvVar>>> {
    Ok(Json(apply_bulk_env(&state, &auth, &id, req).await?))
}

#[utoipa::path(delete, path = "/api/v1/apps/{id}/env/{key}", tag = "env",
    params(("id" = String, Path), ("key" = String, Path)),
    responses((status = 204), (status = 404, body = ErrorBody)))]
async fn delete_env(
    State(state): State<AppState>,
    auth: Auth<Developer>,
    Path((id, key)): Path<(String, String)>,
) -> ApiResult<StatusCode> {
    let n = sqlx::query("DELETE FROM env_vars WHERE app_id = ? AND org_id = ? AND key = ?")
        .bind(&id)
        .bind(&auth.org_id)
        .bind(&key)
        .execute(&state.db)
        .await?
        .rows_affected();
    if n == 0 {
        return Err(ApiError::NotFound("variable"));
    }
    auth.audit(&state, "env.delete", Some(&id), Some(&key))
        .await?;
    finalize_env_mutation(&state, &auth, &id, format!("Deleted env {key}"), key).await;
    Ok(StatusCode::NO_CONTENT)
}

/// Read one app variable's value. Every reveal is written to the audit log.
///
/// App-level env reveal requires `Developer` + interactive session or paired device token
/// (blocking headless `kind = 'api'` tokens), while shared project vault reveals require `Admin` + interactive.
#[utoipa::path(post, path = "/api/v1/apps/{id}/env/{key}/reveal", tag = "env",
    params(("id" = String, Path), ("key" = String, Path)),
    responses((status = 200, body = RevealedEnvVar), (status = 403, body = ErrorBody), (status = 404, body = ErrorBody)))]
async fn reveal_env(
    State(state): State<AppState>,
    auth: Auth<Developer>,
    Path((id, key)): Path<(String, String)>,
) -> ApiResult<Json<RevealedEnvVar>> {
    auth.require_interactive(
        "reveal app environment secrets from the dashboard, Hoplet Desktop, or a paired CLI",
    )?;
    let enc: Option<String> = sqlx::query_scalar(
        "SELECT value_enc FROM env_vars WHERE app_id = ? AND org_id = ? AND key = ?",
    )
    .bind(&id)
    .bind(&auth.org_id)
    .bind(&key)
    .fetch_optional(&state.db)
    .await?;
    let enc = enc.ok_or(ApiError::NotFound("variable"))?;
    // Audit first: a reveal that cannot be recorded does not happen.
    auth.audit(&state, "env.reveal", Some(&id), Some(&key))
        .await?;
    Ok(Json(RevealedEnvVar {
        value: state.vault.decrypt(&enc)?,
        key,
    }))
}

// ------------------------------------------------------------------- domains

#[utoipa::path(get, path = "/api/v1/apps/{id}/domains", tag = "domains", params(("id" = String, Path)),
    responses((status = 200, body = Vec<Domain>), (status = 404, body = ErrorBody)))]
async fn list_domains(
    State(state): State<AppState>,
    auth: Auth<Viewer>,
    Path(id): Path<String>,
) -> ApiResult<Json<Vec<Domain>>> {
    require_app(&state, &auth.org_id, &id).await?;
    let rows = sqlx::query(
        "SELECT id, host, tls_mode, access, port, path, strip_path, internal_path,
                container_port, service_name, created_at
           FROM domains
          WHERE app_id = ?
          ORDER BY host, port, path",
    )
    .bind(&id)
    .fetch_all(&state.db)
    .await?;
    let domains = rows
        .iter()
        .map(|r| {
            let raw_tls: &str = r.get("tls_mode");
            let raw_access: &str = r.get("access");
            Ok(Domain {
                id: r.get("id"),
                host: r.get("host"),
                tls_mode: stored_enum(TlsMode::parse(raw_tls), "tls_mode", raw_tls)?,
                access: stored_enum(Access::parse(raw_access), "access", raw_access)?,
                port: r
                    .get::<Option<i64>, _>("port")
                    .and_then(|p| u16::try_from(p).ok()),
                path: r.try_get("path").unwrap_or_else(|_| "/".into()),
                strip_path: r.try_get::<i64, _>("strip_path").unwrap_or(0) != 0,
                internal_path: r.try_get("internal_path").ok().flatten(),
                container_port: r
                    .try_get::<Option<i64>, _>("container_port")
                    .ok()
                    .flatten()
                    .and_then(|p| u16::try_from(p).ok()),
                service_name: r.try_get("service_name").ok().flatten(),
                proxy_warning: None,
                created_at: r.get("created_at"),
            })
        })
        .collect::<ApiResult<Vec<_>>>()?;
    Ok(Json(domains))
}

/// Route a hostname (and optional path / compose service / container port) to the app.
/// Applied to the proxy at once if the app is running.
#[utoipa::path(post, path = "/api/v1/apps/{id}/domains", tag = "domains", params(("id" = String, Path)),
    request_body = AddDomainRequest,
    responses((status = 201, body = Domain), (status = 404, body = ErrorBody),
        (status = 409, body = ErrorBody), (status = 422, body = ErrorBody)))]
async fn add_domain(
    State(state): State<AppState>,
    auth: Auth<Developer>,
    Path(id): Path<String>,
    Json(req): Json<AddDomainRequest>,
) -> ApiResult<(StatusCode, Json<Domain>)> {
    let app = load_app(&state, &auth.org_id, &id).await?;
    let path = validate_domain_path(req.path.as_deref().unwrap_or("/"))?;
    let internal_path = match req
        .internal_path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "/")
    {
        Some(p) => Some(validate_domain_path(p)?),
        None => None,
    };
    let container_port = match req.container_port {
        Some(p) => Some(validate_port(p)?),
        None => None,
    };
    let service_name = match req
        .service_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(_) if app.build_type != hoplet_api::BuildType::Compose => {
            return Err(ApiError::validation(
                "service_name is only valid for Docker Compose apps",
            ));
        }
        Some(svc) => {
            crate::compose::validate_compose_service(svc).map_err(ApiError::validation)?;
            if let Some(known) = crate::compose::known_services(&state, &id).await
                && !known.iter().any(|k| k == svc)
            {
                return Err(ApiError::validation(format!(
                    "compose service `{svc}` was not found in this stack (available: {})",
                    known.join(", ")
                )));
            }
            Some(svc.to_string())
        }
        None if app.build_type == hoplet_api::BuildType::Compose => app.compose_service.clone(),
        None => None,
    };
    let mut domain = Domain {
        id: new_id(),
        host: validate_host(&req.host)?,
        tls_mode: req.tls_mode,
        access: req.access,
        port: req.port,
        path,
        strip_path: req.strip_path,
        internal_path,
        container_port,
        service_name,
        proxy_warning: None,
        created_at: now(),
    };
    check_domain(&state, &domain).await?;
    let inserted = sqlx::query(
        "INSERT INTO domains (id, org_id, app_id, host, tls_mode, access, port,
                              path, strip_path, internal_path, container_port, service_name, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&domain.id)
    .bind(&auth.org_id)
    .bind(&id)
    .bind(&domain.host)
    .bind(domain.tls_mode.as_str())
    .bind(domain.access.as_str())
    .bind(domain.port.map(i64::from))
    .bind(&domain.path)
    .bind(i64::from(domain.strip_path))
    .bind(&domain.internal_path)
    .bind(domain.container_port.map(i64::from))
    .bind(&domain.service_name)
    .bind(&domain.created_at)
    .execute(&state.db)
    .await;
    match inserted.map_err(ApiError::from) {
        Ok(_) => {}
        Err(ApiError::Conflict(_)) => {
            let at = domain.port.map(|p| format!(":{p}")).unwrap_or_default();
            let pfx = if domain.path == "/" {
                String::new()
            } else {
                domain.path.clone()
            };
            return Err(ApiError::Conflict(format!(
                "{}{at}{pfx} is already routed to an app",
                domain.host
            )));
        }
        Err(e) => return Err(e),
    }
    if let Err(e) = proxy::sync(&state).await {
        if let Some(rej) = e.downcast_ref::<proxy::ProxyRejected>()
            && (400..500).contains(&rej.status)
        {
            let _ = sqlx::query("DELETE FROM domains WHERE id = ?")
                .bind(&domain.id)
                .execute(&state.db)
                .await;
            let _ = proxy::sync(&state).await;
            return Err(ApiError::validation(format!(
                "Caddy rejected this domain configuration: {}",
                rej.message
            )));
        }
        tracing::warn!(error = %format!("{e:#}"), "proxy not updated after adding a domain");
        domain.proxy_warning = Some(format!(
            "Domain saved, but Caddy could not be updated: {e:#}"
        ));
    } else if app.build_type == hoplet_api::BuildType::Compose && app.status == AppStatus::Running {
        let target_port = domain.container_port.unwrap_or(app.port);
        let is_non_primary_target = domain
            .service_name
            .as_deref()
            .is_some_and(|svc| app.compose_service.as_deref() != Some(svc))
            || target_port != app.port;
        if is_non_primary_target {
            let cid = if let Some(svc) = domain.service_name.as_deref() {
                crate::compose::resolve_service_container(&state, &id, svc)
                    .await
                    .ok()
                    .flatten()
            } else {
                None
            };
            let has_loopback = match cid.as_deref() {
                Some(cid) => state
                    .runtime
                    .published_port_once(cid, target_port)
                    .await
                    .ok()
                    .flatten()
                    .is_some(),
                None => false,
            };
            if !has_loopback {
                domain.proxy_warning = Some(
                    "Redeploy stack to bind a loopback port for this service route (required on rootless Podman)."
                        .to_string(),
                );
            }
        }
    }
    let _ = crate::spec_service::record_mutation(
        &state,
        &app.project_id,
        "api",
        Some(&auth.user_id),
        &format!("+domain {}", domain.host),
    )
    .await;
    auth.audit(&state, "domain.add", Some(&id), Some(&domain.host))
        .await?;
    Ok((StatusCode::CREATED, Json(domain)))
}

/// Rules a domain must meet beyond a valid host name.
pub(crate) async fn check_domain(state: &AppState, d: &Domain) -> ApiResult<()> {
    let bad = |m: &str| Err(ApiError::Validation(m.to_owned()));
    let dash = proxy::dashboard_domain(&state.db).await?;
    if d.port.is_none()
        && dash
            .as_ref()
            .is_some_and(|dash| dash.host.eq_ignore_ascii_case(&d.host))
    {
        return bad("this name serves the Hoplet dashboard; pick another");
    }
    if d.tls_mode == TlsMode::Auto && d.host.parse::<std::net::IpAddr>().is_ok() {
        return bad(
            "Automatic HTTPS requires a domain name, not an IP address; choose Private CA or Off for an IP",
        );
    }
    if d.tls_mode == TlsMode::Tailscale && !d.host.ends_with(".ts.net") {
        return bad("Tailscale certificates only cover this machine's .ts.net name");
    }
    // Conflicting non-`off` TLS automation policies on the same hostname collide in Caddy.
    // Mixed `auto` + `off` on different paths/ports is allowed because `off` adds no TLS policy.
    if d.tls_mode != TlsMode::Off {
        if let Some(dash) = dash.as_ref()
            && dash.host.eq_ignore_ascii_case(&d.host)
            && dash.tls_mode != TlsMode::Off
            && dash.tls_mode != d.tls_mode
        {
            return bad(&format!(
                "{} already uses TLS mode `{}` on the dashboard; all HTTPS routes on the same hostname must share one TLS mode",
                d.host,
                dash.tls_mode.as_str()
            ));
        }
        let existing_tls: Vec<String> = sqlx::query_scalar(
            "SELECT DISTINCT tls_mode FROM domains WHERE lower(host) = lower(?) AND tls_mode != 'off'",
        )
        .bind(&d.host)
        .fetch_all(&state.db)
        .await?;
        if let Some(conflict) = existing_tls
            .iter()
            .find(|m| m.as_str() != d.tls_mode.as_str())
        {
            return bad(&format!(
                "{} already uses TLS mode `{conflict}`; all HTTPS routes on the same hostname must share one TLS mode",
                d.host
            ));
        }
    }
    let Some(port) = d.port else {
        return Ok(());
    };
    if port < 1024 {
        return bad("Pick a port from 1024 to 65535");
    }
    let (http, https) = state.proxy.ports();
    if port == http || port == https {
        return bad("That port is the proxy's own; leave the port empty to use it");
    }
    if port == state.config.listen_port {
        return bad("That port is used by the Hoplet server; pick another");
    }
    if state.proxy.admin_port() == Some(port) {
        return bad("That port is used by Caddy's admin endpoint; pick another");
    }
    if d.tls_mode == TlsMode::Auto {
        return bad("Public certificates need the standard HTTPS port; leave the port empty");
    }
    // One port is either all HTTPS or all plain HTTP.
    let modes: Vec<String> = sqlx::query_scalar("SELECT tls_mode FROM domains WHERE port = ?")
        .bind(i64::from(port))
        .fetch_all(&state.db)
        .await?;
    let plain = d.tls_mode == TlsMode::Off;
    if modes.iter().any(|m| (m == "off") != plain) {
        return bad("That port already serves the other kind of traffic (HTTP vs HTTPS)");
    }
    Ok(())
}

#[utoipa::path(delete, path = "/api/v1/apps/{id}/domains/{domain_id}", tag = "domains",
    params(("id" = String, Path), ("domain_id" = String, Path)),
    responses((status = 204), (status = 404, body = ErrorBody)))]
async fn delete_domain(
    State(state): State<AppState>,
    auth: Auth<Developer>,
    Path((id, domain_id)): Path<(String, String)>,
) -> ApiResult<StatusCode> {
    let project_id: Option<String> =
        sqlx::query_scalar("SELECT project_id FROM apps WHERE id = ? AND org_id = ?")
            .bind(&id)
            .bind(&auth.org_id)
            .fetch_optional(&state.db)
            .await?;
    let host: Option<String> = sqlx::query_scalar(
        "DELETE FROM domains WHERE id = ? AND app_id = ? AND org_id = ? RETURNING host",
    )
    .bind(&domain_id)
    .bind(&id)
    .bind(&auth.org_id)
    .fetch_optional(&state.db)
    .await?;
    let host = host.ok_or(ApiError::NotFound("domain"))?;
    sync_proxy(&state, "removing a domain").await;
    if let Some(pid) = project_id {
        let _ = crate::spec_service::record_mutation(
            &state,
            &pid,
            "api",
            Some(&auth.user_id),
            &format!("-domain {host}"),
        )
        .await;
    }
    auth.audit(&state, "domain.remove", Some(&id), Some(&host))
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

// ------------------------------------------------------------- compose stack

/// List all services in a Docker Compose app with live container state, ports, and usage.
#[utoipa::path(get, path = "/api/v1/apps/{id}/compose/services", tag = "apps",
    params(("id" = String, Path)),
    responses((status = 200, body = Vec<ComposeServiceStatus>), (status = 404, body = ErrorBody)))]
async fn list_compose_services(
    State(state): State<AppState>,
    auth: Auth<Viewer>,
    Path(id): Path<String>,
) -> ApiResult<Json<Vec<ComposeServiceStatus>>> {
    let app = load_app(&state, &auth.org_id, &id).await?;
    let services = crate::compose::list_services(&state, &id, app.compose_service.as_deref())
        .await
        .map_err(ApiError::Internal)?;
    Ok(Json(services))
}

/// Start, stop, or restart an individual service inside a Docker Compose stack.
#[utoipa::path(post, path = "/api/v1/apps/{id}/compose/services/{service}/{action}", tag = "apps",
    params(("id" = String, Path), ("service" = String, Path), ("action" = String, Path)),
    responses((status = 200, body = Vec<ComposeServiceStatus>), (status = 404, body = ErrorBody), (status = 422, body = ErrorBody)))]
async fn compose_service_action(
    State(state): State<AppState>,
    auth: Auth<Developer>,
    Path((id, service, action)): Path<(String, String, String)>,
) -> ApiResult<Json<Vec<ComposeServiceStatus>>> {
    let app = load_app(&state, &auth.org_id, &id).await?;
    if app.build_type != hoplet_api::BuildType::Compose {
        return Err(ApiError::validation(
            "service controls are only available for Docker Compose apps",
        ));
    }
    if !matches!(action.as_str(), "start" | "stop" | "restart") {
        return Err(ApiError::validation(
            "action must be `start`, `stop`, or `restart`",
        ));
    }
    crate::compose::validate_compose_service(&service).map_err(ApiError::validation)?;
    crate::compose::service_action(&state, &id, &app.compose_path, &service, &action)
        .await
        .map_err(|e| ApiError::Unavailable(format!("{e:#}")))?;
    sync_proxy(&state, "compose service action").await;
    auth.audit(
        &state,
        &format!("compose.service.{action}"),
        Some(&id),
        Some(&service),
    )
    .await?;
    let services = crate::compose::list_services(&state, &id, app.compose_service.as_deref())
        .await
        .map_err(ApiError::Internal)?;
    Ok(Json(services))
}

/// Read the staged Docker Compose YAML file for an app.
#[utoipa::path(get, path = "/api/v1/apps/{id}/compose/file", tag = "apps",
    params(("id" = String, Path)),
    responses((status = 200, body = ComposeFileView), (status = 404, body = ErrorBody)))]
async fn get_compose_file(
    State(state): State<AppState>,
    auth: Auth<Viewer>,
    Path(id): Path<String>,
) -> ApiResult<Json<ComposeFileView>> {
    let app = load_app(&state, &auth.org_id, &id).await?;
    let view = crate::compose::read_compose_file(&state, &id, &app.compose_path)
        .await
        .map_err(|_| ApiError::NotFound("compose file"))?;
    Ok(Json(view))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn volume_paths() {
        let v =
            |p: &[&str]| validate_volumes(&p.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>());
        assert_eq!(
            v(&["/data/", " /app/uploads"]).unwrap(),
            ["/data", "/app/uploads"]
        );
        for bad in [
            &["data"][..],
            &["/"],
            &["/etc"],
            &["/var/run/docker.sock"],
            &["/proc/1"],
            &["/a/../etc"],
            &["/data:/etc"],
            &["/data", "/data/sub"],
            &["/a", "/a"],
        ] {
            assert!(v(bad).is_err(), "{bad:?}");
        }
        assert!(v(&["/d"; MAX_VOLUMES + 1]).is_err());
    }

    #[tokio::test]
    async fn app_creation_persists_auto_deploy_only_for_git_sources() {
        use crate::state::test_support::{TOKEN, serve, test_state};
        use serde_json::json;

        let (_dir, state, _) = test_state().await;
        let (url, server) = serve(crate::routes::app(state.clone())).await;
        let http = reqwest::Client::new();
        let request = |body| {
            http.post(format!("{url}/api/v1/apps"))
                .bearer_auth(TOKEN)
                .json(&body)
        };

        let git = request(json!({
            "project_id": "project", "name": "Git", "source_kind": "git", "port": 80,
            "git_url": "https://github.com/acme/site.git", "auto_deploy": true
        }))
        .send()
        .await
        .unwrap();
        assert_eq!(git.status(), StatusCode::CREATED);
        assert!(git.json::<App>().await.unwrap().auto_deploy);

        let image = json!({
            "project_id": "project", "name": "Image", "source_kind": "image", "port": 80,
            "image": "nginx:alpine", "auto_deploy": true
        });
        assert_eq!(
            request(image.clone()).send().await.unwrap().status(),
            StatusCode::UNPROCESSABLE_ENTITY
        );
        assert_eq!(
            sqlx::query_scalar::<_, i64>("SELECT count(*) FROM apps WHERE name = 'Image'")
                .fetch_one(&state.db)
                .await
                .unwrap(),
            0
        );
        let mut image = image;
        image["auto_deploy"] = json!(false);
        let image = request(image).send().await.unwrap();
        assert_eq!(image.status(), StatusCode::CREATED);
        assert!(!image.json::<App>().await.unwrap().auto_deploy);
        server.abort();
    }

    #[test]
    fn hosts() {
        assert_eq!(
            validate_host(" App.Example.com. ").unwrap(),
            "app.example.com"
        );
        assert!(validate_host("localhost").is_ok());
        for bad in [
            "",
            "*.example.com",
            "a..b",
            "-a.com",
            "a.com/x",
            "a.com:80",
            "http://a.com",
            "a b.com",
        ] {
            assert!(validate_host(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn images_and_env_keys() {
        for ok in [
            "nginx",
            "nginx:1.27",
            "ghcr.io/acme/api:latest",
            "redis@sha256:abc",
        ] {
            assert!(validate_image(ok).is_ok(), "{ok}");
        }
        for bad in ["", "-v /:/host", "nginx; rm -rf", "a b"] {
            assert!(validate_image(bad).is_err(), "{bad}");
        }
        assert!(validate_env_key("DATABASE_URL").is_ok());
        assert!(validate_env_key("_x1").is_ok());
        for bad in ["", "1A", "A-B", "A=B", "A B"] {
            assert!(validate_env_key(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn source_rules() {
        assert!(validate_source(SourceKind::Image, None, None, None, None).is_err());
        let s = validate_source(
            SourceKind::Git,
            None,
            Some("https://github.com/a/b"),
            Some(""),
            None,
        )
        .unwrap();
        assert_eq!(s.dockerfile_path, "Dockerfile");
        assert_eq!(s.git_branch, None);
        assert!(validate_source(SourceKind::Git, None, Some("file:///etc"), None, None).is_err());
        assert!(
            validate_source(
                SourceKind::Git,
                None,
                Some("https://github.com/a/b"),
                Some("--upload-pack=x"),
                None
            )
            .is_err()
        );
    }

    #[test]
    fn parses_since_values() {
        assert_eq!(parse_since("1700000000").unwrap(), 1_700_000_000);
        assert!(parse_since("2026-11-22T10:00:00Z").unwrap() > 1_700_000_000);
        assert!(parse_since("10m").unwrap() > 0);
        assert!(parse_since("2h").unwrap() > 0);
        assert!(parse_since("1d").unwrap() > 0);
        assert!(parse_since("0m").is_err());
        assert!(parse_since("bogus").is_err());
    }

    #[tokio::test]
    async fn phase2_enablers_end_to_end() {
        use std::sync::Arc;

        struct StubRuntime;

        #[async_trait::async_trait]
        impl crate::runtime::Runtime for StubRuntime {
            async fn info(&self) -> anyhow::Result<crate::runtime::EngineInfo> {
                Ok(crate::runtime::EngineInfo {
                    name: "stub".into(),
                    version: "1.0".into(),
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
            async fn state(&self, _: &str) -> anyhow::Result<crate::runtime::ContainerState> {
                Ok(crate::runtime::ContainerState::Running)
            }
            async fn health(&self, _: &str) -> anyhow::Result<Option<crate::runtime::Health>> {
                Ok(None)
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
            fn logs_with(
                &self,
                _: &str,
                opts: crate::runtime::LogOptions,
            ) -> crate::runtime::LogStream {
                let items = vec![
                    Ok(crate::runtime::LogMsg {
                        stream: "stdout",
                        line: "boot ok".into(),
                        ts: opts.timestamps.then(|| "2026-11-22T10:00:00Z".into()),
                    }),
                    Ok(crate::runtime::LogMsg {
                        stream: "stderr",
                        line: "ERROR: disk slow".into(),
                        ts: opts.timestamps.then(|| "2026-11-22T10:00:01Z".into()),
                    }),
                ];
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
            async fn shell(
                &self,
                _: &str,
                _: u16,
                _: u16,
            ) -> anyhow::Result<crate::runtime::Shell> {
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

        struct StubProxy;

        #[async_trait::async_trait]
        impl crate::proxy::Proxy for StubProxy {
            async fn ready(&self) -> bool {
                true
            }
            async fn apply(
                &self,
                _: &[crate::proxy::Route],
                _: Option<&hoplet_api::DashboardDomain>,
                _: &[String],
            ) -> anyhow::Result<()> {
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
            runtime: Arc::new(StubRuntime),
            proxy: Arc::new(StubProxy),
            deploys: Arc::new(crate::deploy::Deployer::new().unwrap()),
            access: crate::access::DashboardAccess::default(),
            caches: Arc::new(crate::state::RuntimeCaches::default()),
            events: Arc::new(crate::events::EventBus::new()),
            idle: Arc::new(crate::activator::IdleTracker::default()),
        };

        // Seed org, user, token, two projects, and apps.
        let token = "hoplet_test_enablers_secret";
        sqlx::query("INSERT INTO organizations (id, name, slug) VALUES ('org1', 'Acme', 'acme')")
            .execute(&db)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO users (id, email, name, password_hash) VALUES ('u1', 'a@b.c', 'A', 'h')",
        )
        .execute(&db)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO memberships (org_id, user_id, role) VALUES ('org1', 'u1', 'owner')",
        )
        .execute(&db)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO api_tokens (id, org_id, user_id, name, token_hash, prefix, role, created_at)
             VALUES ('t1', 'org1', 'u1', 'ci', ?, 'hoplet_te', 'owner', '2026-11-22T00:00:00Z')",
        )
        .bind(crate::crypto::hash_token(token))
        .execute(&db)
        .await
        .unwrap();
        sqlx::query("INSERT INTO projects (id, org_id, name, slug, description, created_at) VALUES ('p1', 'org1', 'Alpha', 'alpha', '', '2026-11-22T00:00:00Z')")
            .execute(&db)
            .await
            .unwrap();
        sqlx::query("INSERT INTO projects (id, org_id, name, slug, description, created_at) VALUES ('p2', 'org1', 'Beta', 'beta', '', '2026-11-22T00:00:00Z')")
            .execute(&db)
            .await
            .unwrap();
        for (id, pid, name, status) in [
            ("a1", "p1", "web", "stopped"),
            ("a2", "p2", "web", "running"),
            ("a3", "p1", "api", "running"),
        ] {
            sqlx::query(
                "INSERT INTO apps (id, org_id, project_id, name, slug, source_kind, image, dockerfile_path, port, status, webhook_secret, created_at, updated_at)
                 VALUES (?, 'org1', ?, ?, ?, 'image', 'nginx:alpine', 'Dockerfile', 80, ?, 'sec', '2026-11-22T00:00:00Z', '2026-11-22T00:00:00Z')",
            )
            .bind(id)
            .bind(pid)
            .bind(name)
            .bind(name)
            .bind(status)
            .execute(&db)
            .await
            .unwrap();
        }
        sqlx::query(
            "INSERT INTO domains (id, org_id, app_id, host, tls_mode, access, created_at)
             VALUES ('dom1', 'org1', 'a3', 'api.example.com', 'auto', 'public', '2026-11-22T00:00:00Z')",
        )
        .execute(&db)
        .await
        .unwrap();
        // Seed deployments for pagination & SSE end & start/restart/cancel tests.
        for (did, app_id, status, img, cid, ts) in [
            (
                "d1",
                "a3",
                "superseded",
                Some("nginx:1"),
                None,
                "2026-11-22T00:01:00.000Z",
            ),
            (
                "d2",
                "a3",
                "superseded",
                Some("nginx:2"),
                None,
                "2026-11-22T00:02:00.000Z",
            ),
            (
                "d3",
                "a3",
                "running",
                Some("nginx:3"),
                Some("cid-3"),
                "2026-11-22T00:03:00.000Z",
            ),
            (
                "d4",
                "a1",
                "superseded",
                Some("nginx:old"),
                None,
                "2026-11-22T00:01:00.000Z",
            ),
        ] {
            sqlx::query(
                "INSERT INTO deployments (id, org_id, app_id, status, trigger, image_ref, container_id, created_at)
                 VALUES (?, 'org1', ?, ?, 'manual', ?, ?, ?)",
            )
            .bind(did)
            .bind(app_id)
            .bind(status)
            .bind(img)
            .bind(cid)
            .bind(ts)
            .execute(&db)
            .await
            .unwrap();
        }
        sqlx::query("UPDATE apps SET current_deployment_id = 'd3' WHERE id = 'a3'")
            .execute(&db)
            .await
            .unwrap();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_handle = tokio::spawn(async move {
            axum::serve(listener, crate::routes::app(state))
                .await
                .unwrap();
        });
        let base = format!("http://{addr}");
        let http = reqwest::Client::new();

        // 1. GET /api/v1/apps/resolve?ref= + x-hoplet-version header
        let res = http
            .get(format!("{base}/api/v1/apps/resolve?ref=api"))
            .bearer_auth(token)
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        assert_eq!(
            res.headers()
                .get("x-hoplet-version")
                .and_then(|v| v.to_str().ok()),
            Some(env!("CARGO_PKG_VERSION"))
        );
        let resolved: App = res.json().await.unwrap();
        assert_eq!(resolved.id, "a3");

        // Ambiguous ref returns 409.
        let res = http
            .get(format!("{base}/api/v1/apps/resolve?ref=web"))
            .bearer_auth(token)
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::CONFLICT);

        // Qualified project/app disambiguates cleanly.
        let res = http
            .get(format!("{base}/api/v1/apps/resolve?ref=beta%2Fweb"))
            .bearer_auth(token)
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let resolved: App = res.json().await.unwrap();
        assert_eq!(resolved.id, "a2");

        // 2. Deployment pagination (?limit=&before=)
        let page1: Vec<Deployment> = http
            .get(format!("{base}/api/v1/apps/a3/deployments?limit=2"))
            .bearer_auth(token)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(page1.len(), 2);
        assert_eq!(page1[0].id, "d3");
        assert_eq!(page1[1].id, "d2");

        let page2: Vec<Deployment> = http
            .get(format!(
                "{base}/api/v1/apps/a3/deployments?limit=2&before=d2"
            ))
            .bearer_auth(token)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(page2.len(), 1);
        assert_eq!(page2[0].id, "d1");

        // 3. Deployment logs SSE `end` event includes domains
        let body_text = http
            .get(format!("{base}/api/v1/deployments/d3/logs"))
            .bearer_auth(token)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(body_text.contains("event: end"), "{body_text}");
        assert!(body_text.contains("api.example.com"), "{body_text}");

        // 4. App logs query params (follow=false, timestamps=true, grep=error)
        let log_body = http
            .get(format!(
                "{base}/api/v1/apps/a3/logs?tail=50&follow=false&timestamps=true&grep=error"
            ))
            .bearer_auth(token)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(log_body.contains("ERROR: disk slow"), "{log_body}");
        assert!(!log_body.contains("boot ok"), "{log_body}");
        assert!(log_body.contains("2026-11-22T10:00:01Z"), "{log_body}");

        // 5. Atomic bulk env PUT /api/v1/apps/{id}/env (and rollback on invalid key)
        let bad_bulk = serde_json::json!({
            "vars": [
                { "key": "GOOD_KEY", "value": "1", "is_secret": false },
                { "key": "1BAD", "value": "2", "is_secret": false }
            ]
        });
        let res = http
            .put(format!("{base}/api/v1/apps/a3/env"))
            .bearer_auth(token)
            .json(&bad_bulk)
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY);

        // Verify atomicity: GOOD_KEY was NOT persisted.
        let vars: Vec<EnvVar> = http
            .get(format!("{base}/api/v1/apps/a3/env"))
            .bearer_auth(token)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(vars.is_empty());

        // Valid bulk set
        let good_bulk = serde_json::json!({
            "vars": [
                { "key": "A", "value": "1", "is_secret": false },
                { "key": "B", "value": "secret", "is_secret": true }
            ]
        });
        let res = http
            .put(format!("{base}/api/v1/apps/a3/env"))
            .bearer_auth(token)
            .json(&good_bulk)
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let saved: Vec<EnvVar> = res.json().await.unwrap();
        assert_eq!(saved.len(), 2);

        // Replace mode drops A and B when only C is provided.
        let replace_bulk = serde_json::json!({
            "vars": [{ "key": "C", "value": "3", "is_secret": false }],
            "replace": true
        });
        let res = http
            .put(format!("{base}/api/v1/apps/a3/env/bulk"))
            .bearer_auth(token)
            .json(&replace_bulk)
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let vars: Vec<EnvVar> = http
            .get(format!("{base}/api/v1/apps/a3/env"))
            .bearer_auth(token)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(vars.len(), 1);
        assert_eq!(vars[0].key, "C");

        // 6. Start stopped app a1 -> 202 queued with previous image, then cancel it -> 200 cancelled
        let res = http
            .post(format!("{base}/api/v1/apps/a1/start"))
            .bearer_auth(token)
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::ACCEPTED);
        let started_dep: Deployment = res.json().await.unwrap();
        assert_eq!(started_dep.trigger, "api");
        assert_eq!(started_dep.image_ref.as_deref(), Some("nginx:old"));

        let res = http
            .post(format!(
                "{base}/api/v1/deployments/{}/cancel",
                started_dep.id
            ))
            .bearer_auth(token)
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let cancelled_dep: Deployment = res.json().await.unwrap();
        assert_eq!(
            cancelled_dep.status,
            hoplet_api::DeploymentStatus::Cancelled
        );

        // 7. Restart running app a3 -> 202 queued reusing current image
        let res = http
            .post(format!("{base}/api/v1/apps/a3/restart"))
            .bearer_auth(token)
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::ACCEPTED);
        let restarted_dep: Deployment = res.json().await.unwrap();
        assert_eq!(restarted_dep.trigger, "api");
        assert_eq!(restarted_dep.image_ref.as_deref(), Some("nginx:3"));

        server_handle.abort();
    }

    #[tokio::test]
    async fn security_audit_regressions_end_to_end() {
        use std::net::SocketAddr;
        use std::sync::Arc;

        struct StubRuntime;

        #[async_trait::async_trait]
        impl crate::runtime::Runtime for StubRuntime {
            async fn info(&self) -> anyhow::Result<crate::runtime::EngineInfo> {
                Ok(crate::runtime::EngineInfo {
                    name: "stub".into(),
                    version: "1.0".into(),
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
            async fn state(&self, _: &str) -> anyhow::Result<crate::runtime::ContainerState> {
                Ok(crate::runtime::ContainerState::Running)
            }
            async fn health(&self, _: &str) -> anyhow::Result<Option<crate::runtime::Health>> {
                Ok(None)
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
            fn logs_with(
                &self,
                _: &str,
                _: crate::runtime::LogOptions,
            ) -> crate::runtime::LogStream {
                Box::pin(futures_util::stream::empty())
            }
            async fn list_by_label(&self, _: &str, _: &str) -> anyhow::Result<Vec<String>> {
                Ok(vec![])
            }
            async fn remove_volume(&self, _: &str) -> anyhow::Result<()> {
                panic!("delete_project must NOT remove volumes before checking creating databases");
            }
            async fn remove_network(&self, _: &str) -> anyhow::Result<()> {
                Ok(())
            }
            async fn shell(
                &self,
                _: &str,
                _: u16,
                _: u16,
            ) -> anyhow::Result<crate::runtime::Shell> {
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

        struct StubProxy;

        #[async_trait::async_trait]
        impl crate::proxy::Proxy for StubProxy {
            async fn ready(&self) -> bool {
                true
            }
            async fn apply(
                &self,
                _: &[crate::proxy::Route],
                _: Option<&hoplet_api::DashboardDomain>,
                _: &[String],
            ) -> anyhow::Result<()> {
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
            db: db.clone(),
            vault: vault.clone(),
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
            runtime: Arc::new(StubRuntime),
            proxy: Arc::new(StubProxy),
            deploys: Arc::new(crate::deploy::Deployer::new().unwrap()),
            access: crate::access::DashboardAccess::default(),
            caches: Arc::new(crate::state::RuntimeCaches::default()),
            events: Arc::new(crate::events::EventBus::new()),
            idle: Arc::new(crate::activator::IdleTracker::default()),
        };

        let owner_pw = "owner-super-secret-pw";
        let owner_hash = crate::crypto::hash_password(owner_pw).unwrap();
        let api_token = "hoplet_sec_test_owner_token";
        let other_token = "hoplet_sec_test_other_token";

        sqlx::query("INSERT INTO organizations (id, name, slug) VALUES ('org1', 'Acme', 'acme')")
            .execute(&db)
            .await
            .unwrap();
        sqlx::query("INSERT INTO settings (key, value) VALUES ('setup_complete', '1')")
            .execute(&db)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO users (id, email, name, password_hash) VALUES ('u1', 'owner@example.com', 'Owner', ?)",
        )
        .bind(&owner_hash)
        .execute(&db)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO memberships (org_id, user_id, role) VALUES ('org1', 'u1', 'owner')",
        )
        .execute(&db)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO api_tokens (id, org_id, user_id, name, token_hash, prefix, role, created_at)
             VALUES ('tok1', 'org1', 'u1', 'cli', ?, 'hoplet_se', 'owner', '2026-11-22T00:00:00Z'),
                    ('tok2', 'org1', 'u1', 'other', ?, 'hoplet_ot', 'owner', '2026-11-22T00:00:00Z')",
        )
        .bind(crate::crypto::hash_token(api_token))
        .bind(crate::crypto::hash_token(other_token))
        .execute(&db)
        .await
        .unwrap();
        // Private media item (is_public = 0)
        sqlx::query(
            "INSERT INTO media (id, org_id, content_type, data, is_public)
             VALUES ('priv1', 'org1', 'image/png', X'89504E470D0A1A0A', 0)",
        )
        .execute(&db)
        .await
        .unwrap();
        // Project with an app + a creating database (for HOPLET-SEC-09d test)
        sqlx::query("INSERT INTO projects (id, org_id, name, slug, description, created_at) VALUES ('p1', 'org1', 'P1', 'p1', '', '2026-11-22T00:00:00Z')")
            .execute(&db)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO apps (id, org_id, project_id, name, slug, source_kind, image, dockerfile_path, port, status, webhook_secret, created_at, updated_at)
             VALUES ('a1', 'org1', 'p1', 'app1', 'app1', 'image', 'nginx:alpine', 'Dockerfile', 80, 'stopped', ?, '2026-11-22T00:00:00Z', '2026-11-22T00:00:00Z')",
        )
        .bind(vault.encrypt("whsec").unwrap())
        .execute(&db)
        .await
        .unwrap();
        sqlx::query("INSERT INTO app_volumes (id, app_id, name, mount_path, created_at) VALUES ('v1', 'a1', 'hoplet-app-v1', '/data', '2026-11-22T00:00:00Z')")
            .execute(&db)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO databases (id, org_id, project_id, name, slug, engine, version, volume, db_name, username, password_enc, status, created_at)
             VALUES ('db1', 'org1', 'p1', 'pg', 'pg', 'postgres', '17', 'hoplet-db-1', 'pg', 'pg', ?, 'creating', '2026-11-22T00:00:00Z')",
        )
        .bind(vault.encrypt("dbpw").unwrap())
        .execute(&db)
        .await
        .unwrap();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_handle = tokio::spawn(async move {
            axum::serve(
                listener,
                crate::routes::app(state).into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .unwrap();
        });
        let base = format!("http://{addr}");
        let http = reqwest::Client::new();

        // HOPLET-SEC-06: /api/openapi.json requires auth; /api/docs disabled by default.
        assert_eq!(
            http.get(format!("{base}/api/openapi.json"))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            http.get(format!("{base}/api/openapi.json"))
                .bearer_auth(api_token)
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
        assert_eq!(
            http.get(format!("{base}/api/docs"))
                .bearer_auth(api_token)
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::NOT_FOUND
        );

        // HOPLET-SEC-17.4 & HOPLET-SEC-15: /api/v1/setup omits version; HSTS sent when X-Forwarded-Proto: https from loopback.
        let setup_res = http
            .get(format!("{base}/api/v1/setup"))
            .header("x-forwarded-proto", "https")
            .send()
            .await
            .unwrap();
        assert_eq!(setup_res.status(), StatusCode::OK);
        assert!(
            setup_res
                .headers()
                .contains_key("strict-transport-security")
        );
        let setup_body: hoplet_api::SetupStatus = setup_res.json().await.unwrap();
        assert!(setup_body.version.is_none());

        // HOPLET-SEC-15: Private media returns 404 (not 401) unauthenticated, and Cache-Control: private authenticated.
        assert_eq!(
            http.get(format!("{base}/api/v1/media/priv1"))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::NOT_FOUND
        );
        let priv_res = http
            .get(format!("{base}/api/v1/media/priv1"))
            .bearer_auth(api_token)
            .send()
            .await
            .unwrap();
        assert_eq!(priv_res.status(), StatusCode::OK);
        let cc = priv_res
            .headers()
            .get("cache-control")
            .unwrap()
            .to_str()
            .unwrap();
        assert!(
            cc.starts_with("private,"),
            "expected private cache-control, got {cc}"
        );

        // HOPLET-SEC-01 & 05: Alert SSRF blocked; valid channel encrypts signing_secret at rest.
        assert_eq!(
            http.post(format!("{base}/api/v1/alerts/channels"))
                .bearer_auth(api_token)
                .json(&serde_json::json!({
                    "name": "ssrf",
                    "url": "http://127.0.0.1:2019/stop",
                    "events": ["deploy_failed"]
                }))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::UNPROCESSABLE_ENTITY
        );
        let ch_res = http
            .post(format!("{base}/api/v1/alerts/channels"))
            .bearer_auth(api_token)
            .json(&serde_json::json!({
                "name": "ok-hook",
                "url": "https://hooks.slack.com/services/T/B/X",
                "events": ["deploy_failed"]
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(ch_res.status(), StatusCode::CREATED);
        let created_ch: hoplet_api::CreatedAlertChannel = ch_res.json().await.unwrap();
        let stored_sig: String =
            sqlx::query_scalar("SELECT signing_secret FROM alert_channels WHERE id = ?")
                .bind(&created_ch.channel.id)
                .fetch_one(&db)
                .await
                .unwrap();
        assert_ne!(stored_sig, created_ch.signing_secret);
        assert_eq!(
            vault.decrypt(&stored_sig).unwrap(),
            created_ch.signing_secret
        );

        // HOPLET-SEC-03: API token cannot mint new tokens, revoke OTHER tokens, manage members, or change dashboard access/domain.
        assert_eq!(
            http.post(format!("{base}/api/v1/tokens"))
                .bearer_auth(api_token)
                .json(&serde_json::json!({ "name": "backdoor", "role": "owner", "expires_in_days": null }))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            http.delete(format!("{base}/api/v1/tokens/tok2"))
                .bearer_auth(api_token)
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            http.post(format!("{base}/api/v1/members"))
                .bearer_auth(api_token)
                .json(&serde_json::json!({ "name": "Evil", "email": "evil@example.com", "role": "owner" }))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            http.put(format!("{base}/api/v1/system/dashboard-access"))
                .bearer_auth(api_token)
                .json(&serde_json::json!({ "access": "public" }))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            http.put(format!("{base}/api/v1/system/dashboard-domain"))
                .bearer_auth(api_token)
                .json(&serde_json::json!({ "host": null }))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::FORBIDDEN
        );

        // HOPLET-SEC-09d: delete_project rejects creating DB BEFORE touching app volumes (StubRuntime::remove_volume would panic!).
        assert_eq!(
            http.delete(format!("{base}/api/v1/projects/p1?databases=delete"))
                .bearer_auth(api_token)
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::CONFLICT
        );

        // HOPLET-SEC-13: 8 bad logins from IP A lock (email, IP A) with 429, while IP B can still log in!
        for _ in 0..8 {
            let r = http
                .post(format!("{base}/api/v1/auth/login"))
                .header("x-forwarded-for", "198.51.100.10")
                .json(&serde_json::json!({ "email": "owner@example.com", "password": "wrong-password-1" }))
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
        }
        assert_eq!(
            http.post(format!("{base}/api/v1/auth/login"))
                .header("x-forwarded-for", "198.51.100.10")
                .json(&serde_json::json!({ "email": "owner@example.com", "password": owner_pw }))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::TOO_MANY_REQUESTS
        );
        let login_res = http
            .post(format!("{base}/api/v1/auth/login"))
            .header("x-forwarded-for", "203.0.113.55")
            .json(&serde_json::json!({ "email": "owner@example.com", "password": owner_pw }))
            .send()
            .await
            .unwrap();
        assert_eq!(login_res.status(), StatusCode::OK);
        let session_cookie = login_res
            .headers()
            .get("set-cookie")
            .unwrap()
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_string();
        let me: hoplet_api::Me = login_res.json().await.unwrap();
        assert!(!me.must_change_password);

        // HOPLET-SEC-04: verify_password on /api/v1/account/totp/setup rate-limits after 8 failures.
        for _ in 0..8 {
            let r = http
                .post(format!("{base}/api/v1/account/totp/setup"))
                .header("cookie", &session_cookie)
                .header("x-hoplet-csrf", &me.csrf_token)
                .json(&serde_json::json!({ "password": "wrong-password" }))
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::UNPROCESSABLE_ENTITY);
        }
        assert_eq!(
            http.post(format!("{base}/api/v1/account/totp/setup"))
                .header("cookie", &session_cookie)
                .header("x-hoplet-csrf", &me.csrf_token)
                .json(&serde_json::json!({ "password": owner_pw }))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::TOO_MANY_REQUESTS
        );

        // HOPLET-SEC-09b & 09c: add_member issues a temporary password that forces password change & rotates session/CSRF.
        let add_res = http
            .post(format!("{base}/api/v1/members"))
            .header("cookie", &session_cookie)
            .header("x-hoplet-csrf", &me.csrf_token)
            .json(&serde_json::json!({
                "name": "Dev",
                "email": "dev@example.com",
                "role": "developer"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(add_res.status(), StatusCode::OK);
        let added: hoplet_api::MemberWithPassword = add_res.json().await.unwrap();

        let dev_login = http
            .post(format!("{base}/api/v1/auth/login"))
            .header("x-forwarded-for", "203.0.113.56")
            .json(&serde_json::json!({
                "email": "dev@example.com",
                "password": added.temporary_password
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(dev_login.status(), StatusCode::OK);
        let dev_cookie = dev_login
            .headers()
            .get("set-cookie")
            .unwrap()
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_string();
        let dev_me: hoplet_api::Me = dev_login.json().await.unwrap();
        assert!(dev_me.must_change_password);
        // Blocked from regular APIs until password is changed.
        assert_eq!(
            http.get(format!("{base}/api/v1/projects"))
                .header("cookie", &dev_cookie)
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::FORBIDDEN
        );
        // Changing password succeeds, rotates cookie & returns rotated x-hoplet-csrf header!
        let pw_change = http
            .post(format!("{base}/api/v1/auth/password"))
            .header("cookie", &dev_cookie)
            .header("x-hoplet-csrf", &dev_me.csrf_token)
            .json(&serde_json::json!({
                "current_password": added.temporary_password,
                "new_password": "new-permanent-password-123"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(pw_change.status(), StatusCode::NO_CONTENT);
        let new_dev_cookie = pw_change
            .headers()
            .get("set-cookie")
            .unwrap()
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_string();
        let new_csrf = pw_change
            .headers()
            .get("x-hoplet-csrf")
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        assert_ne!(new_dev_cookie, dev_cookie);
        assert_ne!(new_csrf, dev_me.csrf_token);
        // Old session cookie is now invalidated.
        assert_eq!(
            http.get(format!("{base}/api/v1/projects"))
                .header("cookie", &dev_cookie)
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::UNAUTHORIZED
        );
        // New rotated session works immediately.
        assert_eq!(
            http.get(format!("{base}/api/v1/projects"))
                .header("cookie", &new_dev_cookie)
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );

        // HOPLET-SEC-09a & 05: 2FA challenge token login + Vault-keyed v2 recovery code.
        let secret = crate::totp::new_secret();
        sqlx::query("UPDATE users SET totp_secret = ?, totp_enabled_at = '2026-11-22T00:00:00Z' WHERE id = ?")
            .bind(vault.encrypt(&secret).unwrap())
            .bind(&added.member.user_id)
            .execute(&db)
            .await
            .unwrap();
        let step1 = http
            .post(format!("{base}/api/v1/auth/login"))
            .header("x-forwarded-for", "203.0.113.57")
            .json(&serde_json::json!({
                "email": "dev@example.com",
                "password": "new-permanent-password-123"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(step1.status(), StatusCode::UNAUTHORIZED);
        let step1_err: ErrorBody = step1.json().await.unwrap();
        assert_eq!(step1_err.error.code, "second_factor_required");
        let ch_tok = step1_err
            .error
            .challenge_token
            .expect("step 1 must return a server-side challenge_token");
        // Audit log recorded step-1 password verification.
        let chal_audit: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM audit_log WHERE user_id = ? AND action = 'auth.login_challenge'",
        )
        .bind(&added.member.user_id)
        .fetch_one(&db)
        .await
        .unwrap();
        assert_eq!(chal_audit, 1);

        // Step 2 completes without re-sending password.
        let raw_key = crate::totp::base32_decode(&secret).unwrap();
        let totp_code = format!(
            "{:06}",
            crate::totp::code_at(
                &raw_key,
                crate::totp::step_of(time::OffsetDateTime::now_utc().unix_timestamp())
            )
        );
        let step2 = http
            .post(format!("{base}/api/v1/auth/login"))
            .header("x-forwarded-for", "203.0.113.57")
            .json(&serde_json::json!({
                "challenge_token": ch_tok,
                "code": totp_code
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(step2.status(), StatusCode::OK);
        // Replaying the single-use challenge token fails.
        assert_eq!(
            http.post(format!("{base}/api/v1/auth/login"))
                .header("x-forwarded-for", "203.0.113.57")
                .json(&serde_json::json!({
                    "challenge_token": ch_tok,
                    "code": totp_code
                }))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::UNAUTHORIZED
        );

        // Performance fixes verification: deployment_logs ?tail=N and media ETag/304.
        sqlx::query(
            "INSERT INTO projects (id, org_id, name, slug, description, created_at)
             VALUES ('perf-p1', 'org1', 'Perf', 'perf', '', '2026-11-22T00:00:00Z')",
        )
        .execute(&db)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO apps (id, org_id, project_id, name, slug, source_kind, image, dockerfile_path, port, status, webhook_secret, created_at, updated_at)
             VALUES ('perf-a1', 'org1', 'perf-p1', 'PerfApp', 'perfapp', 'image', 'nginx:alpine', 'Dockerfile', 80, 'running', 'sec', '2026-11-22T00:00:00Z', '2026-11-22T00:00:00Z')",
        )
        .execute(&db)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO deployments (id, org_id, app_id, status, trigger, created_at)
             VALUES ('perf-d1', 'org1', 'perf-a1', 'running', 'manual', '2026-11-22T00:00:00Z')",
        )
        .execute(&db)
        .await
        .unwrap();
        for seq in 1..=20i64 {
            sqlx::query(
                "INSERT INTO deployment_logs (deployment_id, seq, ts, stream, line)
                 VALUES ('perf-d1', ?, '2026-11-22T00:00:00Z', 'build', ?)",
            )
            .bind(seq)
            .bind(format!("line-{seq}"))
            .execute(&db)
            .await
            .unwrap();
        }
        let tail_sse = http
            .get(format!("{base}/api/v1/deployments/perf-d1/logs?tail=3"))
            .bearer_auth(api_token)
            .send()
            .await
            .unwrap();
        assert_eq!(tail_sse.status(), StatusCode::OK);
        let tail_body = tail_sse.text().await.unwrap();
        assert!(!tail_body.contains("\"line-17\""));
        assert!(tail_body.contains("\"line-18\""));
        assert!(tail_body.contains("\"line-19\""));
        assert!(tail_body.contains("\"line-20\""));

        sqlx::query(
            "INSERT INTO media (id, org_id, content_type, data, is_public)
             VALUES ('med-etag-1', 'org1', 'image/png', X'89504E470D0A1A0A', 1)",
        )
        .execute(&db)
        .await
        .unwrap();
        let med_res = http
            .get(format!("{base}/api/v1/media/med-etag-1"))
            .send()
            .await
            .unwrap();
        assert_eq!(med_res.status(), StatusCode::OK);
        let med_etag = med_res
            .headers()
            .get("etag")
            .unwrap()
            .to_str()
            .unwrap()
            .to_owned();
        assert_eq!(med_etag, "\"med-etag-1\"");
        let med_304 = http
            .get(format!("{base}/api/v1/media/med-etag-1"))
            .header("if-none-match", &med_etag)
            .send()
            .await
            .unwrap();
        assert_eq!(med_304.status(), StatusCode::NOT_MODIFIED);

        // BuildType (compose, spa, railpack, dockerfile) create & update validation.
        let compose_create = http
            .post(format!("{base}/api/v1/apps"))
            .bearer_auth(api_token)
            .json(&serde_json::json!({
                "project_id": "perf-p1",
                "name": "ComposeStack",
                "source_kind": "git",
                "build_type": "compose",
                "git_url": "https://github.com/acme/stack.git",
                "compose_path": "deploy/compose.prod.yml",
                "compose_service": "web",
                "port": 8080
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(compose_create.status(), StatusCode::CREATED);
        let compose_app: App = compose_create.json().await.unwrap();
        assert_eq!(compose_app.build_type, hoplet_api::BuildType::Compose);
        assert_eq!(compose_app.compose_path, "deploy/compose.prod.yml");
        assert_eq!(compose_app.compose_service.as_deref(), Some("web"));
        assert_eq!(compose_app.service_kind, hoplet_api::ServiceKind::Server);

        // Switching to SPA syncs service_kind = static & stores static_site config.
        let spa_patch = http
            .patch(format!("{base}/api/v1/apps/{}", compose_app.id))
            .bearer_auth(api_token)
            .json(&serde_json::json!({
                "build_type": "spa",
                "compose_service": "",
                "build_cmd": "pnpm build",
                "static_site": { "output": "build", "spa": true }
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(spa_patch.status(), StatusCode::OK);
        let spa_app: App = spa_patch.json().await.unwrap();
        assert_eq!(spa_app.build_type, hoplet_api::BuildType::Spa);
        assert_eq!(spa_app.service_kind, hoplet_api::ServiceKind::Static);
        assert_eq!(spa_app.compose_service, None);
        assert_eq!(spa_app.build_cmd.as_deref(), Some("pnpm build"));
        assert_eq!(
            spa_app
                .static_site
                .as_ref()
                .map(|s| (s.output.as_str(), s.spa)),
            Some(("build", true))
        );

        // Invalid compose_path (traversal) is rejected with 422.
        let bad_compose = http
            .patch(format!("{base}/api/v1/apps/{}", compose_app.id))
            .bearer_auth(api_token)
            .json(&serde_json::json!({
                "build_type": "compose",
                "compose_path": "../etc/passwd"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(bad_compose.status(), StatusCode::UNPROCESSABLE_ENTITY);

        // The rejected patch left the app in SPA mode. Restore Compose before
        // exercising service-specific routes.
        let restored = http
            .patch(format!("{base}/api/v1/apps/{}", compose_app.id))
            .bearer_auth(api_token)
            .json(&serde_json::json!({
                "build_type": "compose",
                "compose_path": "deploy/compose.prod.yml",
                "compose_service": "web"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(restored.status(), StatusCode::OK);

        // Multi-service Compose domain routing: same host with different paths, container ports & strip_path.
        let root_dom_res = http
            .post(format!("{base}/api/v1/apps/{}/domains", compose_app.id))
            .bearer_auth(api_token)
            .json(&serde_json::json!({
                "host": "stack.example.com",
                "tls_mode": "auto",
                "access": "public",
                "path": "/",
                "container_port": 3000,
                "service_name": "web"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(root_dom_res.status(), StatusCode::CREATED);
        let root_dom: Domain = root_dom_res.json().await.unwrap();
        assert_eq!(root_dom.path, "/");
        assert!(!root_dom.strip_path);
        assert_eq!(root_dom.container_port, Some(3000));
        assert_eq!(root_dom.service_name.as_deref(), Some("web"));

        let api_dom_res = http
            .post(format!("{base}/api/v1/apps/{}/domains", compose_app.id))
            .bearer_auth(api_token)
            .json(&serde_json::json!({
                "host": "stack.example.com",
                "tls_mode": "auto",
                "access": "public",
                "path": "/api/",
                "strip_path": true,
                "container_port": 8080,
                "service_name": "api"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(api_dom_res.status(), StatusCode::CREATED);
        let api_dom: Domain = api_dom_res.json().await.unwrap();
        assert_eq!(api_dom.path, "/api");
        assert!(api_dom.strip_path);
        assert_eq!(api_dom.container_port, Some(8080));
        assert_eq!(api_dom.service_name.as_deref(), Some("api"));

        // Duplicate host + path is rejected with 409.
        let dup_dom_res = http
            .post(format!("{base}/api/v1/apps/{}/domains", compose_app.id))
            .bearer_auth(api_token)
            .json(&serde_json::json!({
                "host": "stack.example.com",
                "tls_mode": "auto",
                "access": "public",
                "path": "/api",
                "container_port": 9000,
                "service_name": "other"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(dup_dom_res.status(), StatusCode::CONFLICT);

        // Compose services listing returns 200 (empty before deploy).
        let svc_res = http
            .get(format!(
                "{base}/api/v1/apps/{}/compose/services",
                compose_app.id
            ))
            .bearer_auth(api_token)
            .send()
            .await
            .unwrap();
        assert_eq!(svc_res.status(), StatusCode::OK);

        // Restore the SPA fixture for the remaining lifecycle checks.
        let spa_patch = http
            .patch(format!("{base}/api/v1/apps/{}", compose_app.id))
            .bearer_auth(api_token)
            .json(&serde_json::json!({
                "build_type": "spa",
                "compose_service": "",
                "build_cmd": "pnpm build",
                "static_site": { "output": "build", "spa": true }
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(spa_patch.status(), StatusCode::OK);
        let spa_app: App = spa_patch.json().await.unwrap();
        assert_eq!(spa_app.build_type, hoplet_api::BuildType::Spa);
        assert_eq!(spa_app.service_kind, hoplet_api::ServiceKind::Static);
        assert_eq!(spa_app.compose_service, None);
        assert_eq!(spa_app.build_cmd.as_deref(), Some("pnpm build"));
        assert_eq!(
            spa_app
                .static_site
                .as_ref()
                .map(|s| (s.output.as_str(), s.spa)),
            Some(("build", true))
        );

        // M04 P0-3: Renaming an app to an existing name in the same project (case-insensitive) returns 409.
        let dup_rename = http
            .patch(format!("{base}/api/v1/apps/{}", compose_app.id))
            .bearer_auth(api_token)
            .json(&serde_json::json!({ "name": "perfapp" }))
            .send()
            .await
            .unwrap();
        assert_eq!(dup_rename.status(), StatusCode::CONFLICT);

        // M04 P1-6: PATCH persists build_env, runtime, and health_grace_secs.
        let patch_meta = http
            .patch(format!("{base}/api/v1/apps/{}", compose_app.id))
            .bearer_auth(api_token)
            .json(&serde_json::json!({
                "build_env": { "NODE_ENV": "production", "API_URL": "https://api.example.com" },
                "runtime": { "read_only": true, "shm_size_mb": 128 },
                "health_grace_secs": 45
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(patch_meta.status(), StatusCode::OK);
        let (be_json, rt_json, grace): (Option<String>, Option<String>, Option<i64>) =
            sqlx::query_as(
                "SELECT build_env_json, runtime_opts_json, health_grace_secs FROM apps WHERE id = ?",
            )
            .bind(&compose_app.id)
            .fetch_one(&db)
            .await
            .unwrap();
        assert!(be_json.as_deref().unwrap_or("").contains("NODE_ENV"));
        assert!(
            rt_json
                .as_deref()
                .unwrap_or("")
                .contains("\"read_only\":true")
        );
        assert_eq!(grace, Some(45));

        // M04 P2-8: Invalid build_env keys and multi-line build_cmd are rejected with 422.
        let bad_env_key = http
            .patch(format!("{base}/api/v1/apps/{}", compose_app.id))
            .bearer_auth(api_token)
            .json(&serde_json::json!({
                "build_env": { "1INVALID\nRUN evil": "x" }
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(bad_env_key.status(), StatusCode::UNPROCESSABLE_ENTITY);
        let bad_build_cmd = http
            .patch(format!("{base}/api/v1/apps/{}", compose_app.id))
            .bearer_auth(api_token)
            .json(&serde_json::json!({
                "build_cmd": "npm run build\nRUN cat /etc/passwd"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(bad_build_cmd.status(), StatusCode::UNPROCESSABLE_ENTITY);

        // M04 P0-1: Static/SPA restart returns 422, rollback swaps symlink atomically, start reactivates static release.
        let spa_rel1_id = "01940000-0000-7000-8000-0000spa11111";
        let spa_rel2_id = "01940000-0000-7000-8000-0000spa22222";
        let rel1_dir = crate::static_site::release_dir(dir.path(), &compose_app.id, spa_rel1_id);
        let rel2_dir = crate::static_site::release_dir(dir.path(), &compose_app.id, spa_rel2_id);
        std::fs::create_dir_all(&rel1_dir).unwrap();
        std::fs::create_dir_all(&rel2_dir).unwrap();
        std::fs::write(rel1_dir.join("index.html"), "<h1>v1</h1>").unwrap();
        std::fs::write(rel2_dir.join("index.html"), "<h1>v2</h1>").unwrap();
        crate::static_site::atomic_swap_symlink(
            &crate::static_site::app_static_base(dir.path(), &compose_app.id),
            spa_rel2_id,
        )
        .unwrap();
        sqlx::query(
            "INSERT INTO deployments (id, org_id, app_id, status, trigger, static_dir, created_at)
             VALUES (?, 'org1', ?, 'superseded', 'manual', ?, '2026-11-22T00:00:00Z'),
                    (?, 'org1', ?, 'running', 'manual', ?, '2026-11-22T00:01:00Z')",
        )
        .bind(spa_rel1_id)
        .bind(&compose_app.id)
        .bind(rel1_dir.display().to_string())
        .bind(spa_rel2_id)
        .bind(&compose_app.id)
        .bind(rel2_dir.display().to_string())
        .execute(&db)
        .await
        .unwrap();
        sqlx::query("UPDATE apps SET status = 'running', current_deployment_id = ? WHERE id = ?")
            .bind(spa_rel2_id)
            .bind(&compose_app.id)
            .execute(&db)
            .await
            .unwrap();

        // SPA restart returns 422 explaining Caddy serves static sites directly.
        let spa_restart = http
            .post(format!("{base}/api/v1/apps/{}/restart", compose_app.id))
            .bearer_auth(api_token)
            .send()
            .await
            .unwrap();
        assert_eq!(spa_restart.status(), StatusCode::UNPROCESSABLE_ENTITY);

        // SPA rollback works with short ID (also exercises P1-3!) and swaps symlink to v1.
        let spa_rb = http
            .post(format!("{base}/api/v1/deployments/spa11111/rollback"))
            .bearer_auth(api_token)
            .send()
            .await
            .unwrap();
        assert_eq!(spa_rb.status(), StatusCode::ACCEPTED);
        let spa_rb_dep: Deployment = spa_rb.json().await.unwrap();
        assert_eq!(spa_rb_dep.status, DeploymentStatus::Running);
        assert_eq!(spa_rb_dep.trigger, "rollback");
        let current_target = std::fs::read_link(crate::static_site::app_current_link(
            dir.path(),
            &compose_app.id,
        ))
        .unwrap();
        assert_eq!(current_target.to_string_lossy(), spa_rel1_id);

        // Stopped SPA POST /start reactivates its latest static release cleanly.
        sqlx::query("UPDATE apps SET status = 'stopped' WHERE id = ?")
            .bind(&compose_app.id)
            .execute(&db)
            .await
            .unwrap();
        let spa_start = http
            .post(format!("{base}/api/v1/apps/{}/start", compose_app.id))
            .bearer_auth(api_token)
            .send()
            .await
            .unwrap();
        assert_eq!(spa_start.status(), StatusCode::ACCEPTED);
        let spa_start_dep: Deployment = spa_start.json().await.unwrap();
        assert_eq!(spa_start_dep.status, DeploymentStatus::Running);

        // M04 P1-3: Short 8-char deployment ID works for GET /deployments/{short} and POST /cancel,
        // while an ambiguous short prefix returns 409 Conflict.
        let short_get = http
            .get(format!("{base}/api/v1/deployments/spa22222"))
            .bearer_auth(api_token)
            .send()
            .await
            .unwrap();
        assert_eq!(short_get.status(), StatusCode::OK);
        let short_dep: Deployment = short_get.json().await.unwrap();
        assert_eq!(short_dep.id, spa_rel2_id);

        let ambig_get = http
            .get(format!("{base}/api/v1/deployments/01940000"))
            .bearer_auth(api_token)
            .send()
            .await
            .unwrap();
        assert_eq!(ambig_get.status(), StatusCode::CONFLICT);

        let queued_id = "01940000-0000-7000-8000-0000abcd9999";
        sqlx::query(
            "INSERT INTO deployments (id, org_id, app_id, status, trigger, created_at)
             VALUES (?, 'org1', 'perf-a1', 'queued', 'manual', '2026-11-22T00:02:00Z')",
        )
        .bind(queued_id)
        .execute(&db)
        .await
        .unwrap();
        let short_cancel = http
            .post(format!("{base}/api/v1/deployments/abcd9999/cancel"))
            .bearer_auth(api_token)
            .send()
            .await
            .unwrap();
        assert_eq!(short_cancel.status(), StatusCode::OK);
        let cancelled: Deployment = short_cancel.json().await.unwrap();
        assert_eq!(cancelled.id, queued_id);
        assert_eq!(cancelled.status, DeploymentStatus::Cancelled);

        // M04 P0-2: Compose rollback is explicitly rejected with 422.
        let compose_only = http
            .post(format!("{base}/api/v1/apps"))
            .bearer_auth(api_token)
            .json(&serde_json::json!({
                "project_id": "perf-p1",
                "name": "ComposeRollbackTest",
                "source_kind": "git",
                "build_type": "compose",
                "git_url": "https://github.com/acme/stack2.git",
                "port": 8080
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(compose_only.status(), StatusCode::CREATED);
        let compose_only_app: App = compose_only.json().await.unwrap();
        let comp_dep_id = "01940000-0000-7000-8000-0000comp1111";
        sqlx::query(
            "INSERT INTO deployments (id, org_id, app_id, status, trigger, created_at)
             VALUES (?, 'org1', ?, 'superseded', 'manual', '2026-11-22T00:00:00Z')",
        )
        .bind(comp_dep_id)
        .bind(&compose_only_app.id)
        .execute(&db)
        .await
        .unwrap();
        let comp_rb = http
            .post(format!("{base}/api/v1/deployments/{comp_dep_id}/rollback"))
            .bearer_auth(api_token)
            .send()
            .await
            .unwrap();
        assert_eq!(comp_rb.status(), StatusCode::UNPROCESSABLE_ENTITY);

        // HOPLET-SEC-03 self-revoke: API token CAN revoke itself (hoplet logout --revoke).
        assert_eq!(
            http.delete(format!("{base}/api/v1/tokens/tok1"))
                .bearer_auth(api_token)
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::NO_CONTENT
        );

        server_handle.abort();
    }

    #[tokio::test]
    async fn m08_domains_validation_local_access_spec_and_stop_resets_sleep() {
        use std::sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        };

        struct ControllableProxy {
            reject_400: Arc<AtomicBool>,
        }
        #[async_trait::async_trait]
        impl crate::proxy::Proxy for ControllableProxy {
            async fn ready(&self) -> bool {
                true
            }
            async fn apply(
                &self,
                _: &[crate::proxy::Route],
                _: Option<&hoplet_api::DashboardDomain>,
                _: &[String],
            ) -> anyhow::Result<()> {
                if self.reject_400.load(Ordering::Relaxed) {
                    return Err(crate::proxy::ProxyRejected {
                        status: 400,
                        message: "rejected by mock caddy".into(),
                    }
                    .into());
                }
                Ok(())
            }
            fn ports(&self) -> (u16, u16) {
                (80, 443)
            }
            fn admin_port(&self) -> Option<u16> {
                Some(2019)
            }
        }

        struct NoopRuntime;
        #[async_trait::async_trait]
        impl crate::runtime::Runtime for NoopRuntime {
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
            async fn state(&self, _: &str) -> anyhow::Result<crate::runtime::ContainerState> {
                Ok(crate::runtime::ContainerState::Running)
            }
            async fn health(&self, _: &str) -> anyhow::Result<Option<crate::runtime::Health>> {
                Ok(None)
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
            fn logs_with(
                &self,
                _: &str,
                _: crate::runtime::LogOptions,
            ) -> crate::runtime::LogStream {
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
            async fn shell(
                &self,
                _: &str,
                _: u16,
                _: u16,
            ) -> anyhow::Result<crate::runtime::Shell> {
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

        let (_dir, mut state, _proxy) = crate::state::test_support::test_state().await;
        let reject_flag = Arc::new(AtomicBool::new(false));
        state.runtime = Arc::new(NoopRuntime);
        state.proxy = Arc::new(ControllableProxy {
            reject_400: reject_flag.clone(),
        });
        let db = state.db.clone();
        let (base, server_task) =
            crate::state::test_support::serve(crate::routes::app(state)).await;
        let http = reqwest::Client::new();
        let tok = crate::state::test_support::TOKEN;

        // Create a standard app and a compose app.
        let std_app: App = http
            .post(format!("{base}/api/v1/apps"))
            .bearer_auth(tok)
            .json(&serde_json::json!({
                "project_id": "project",
                "name": "web",
                "source_kind": "image",
                "image": "nginx:alpine",
                "port": 80
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let comp_res = http
            .post(format!("{base}/api/v1/apps"))
            .bearer_auth(tok)
            .json(&serde_json::json!({
                "project_id": "project",
                "name": "stack",
                "source_kind": "git",
                "build_type": "compose",
                "git_url": "https://github.com/acme/stack.git",
                "port": 8080,
                "sleep_after_secs": 300
            }))
            .send()
            .await
            .unwrap();
        // P1-9: Compose apps reject sleep_after_secs > 0.
        assert_eq!(comp_res.status(), StatusCode::UNPROCESSABLE_ENTITY);

        // P1-1: access = "local" (Loopback only) succeeds via migration 0021.
        let local_dom_res = http
            .post(format!("{base}/api/v1/apps/{}/domains", std_app.id))
            .bearer_auth(tok)
            .json(&serde_json::json!({
                "host": "local-only.example.test",
                "tls_mode": "off",
                "access": "local",
                "port": 8080,
                "path": "/api"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(local_dom_res.status(), StatusCode::CREATED);
        let local_dom: Domain = local_dom_res.json().await.unwrap();
        assert_eq!(local_dom.access, hoplet_api::Access::Local);

        // P1-12: App primary_url preserves http scheme, custom port, and path.
        let fetched_app: App = http
            .get(format!("{base}/api/v1/apps/{}", std_app.id))
            .bearer_auth(tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(
            fetched_app.primary_url.as_deref(),
            Some("http://local-only.example.test:8080/api")
        );

        // P1-7: Reject IPv4 + tls_mode=auto, listen_port (7460), Caddy admin port (2019), and service_name on non-Compose.
        for bad_body in [
            serde_json::json!({ "host": "192.168.1.50", "tls_mode": "auto", "access": "public" }),
            serde_json::json!({ "host": "p1.example.test", "tls_mode": "off", "access": "public", "port": 7460 }),
            serde_json::json!({ "host": "p2.example.test", "tls_mode": "off", "access": "public", "port": 2019 }),
            serde_json::json!({ "host": "svc.example.test", "tls_mode": "off", "access": "public", "service_name": "api" }),
        ] {
            let res = http
                .post(format!("{base}/api/v1/apps/{}/domains", std_app.id))
                .bearer_auth(tok)
                .json(&bad_body)
                .send()
                .await
                .unwrap();
            assert_eq!(
                res.status(),
                StatusCode::UNPROCESSABLE_ENTITY,
                "body={bad_body}"
            );
        }

        // P1-8: Mixed auto + off on same host (different path) is allowed, while conflicting non-off (auto vs internal) is rejected.
        let rev_before: i64 =
            sqlx::query_scalar("SELECT spec_revision FROM projects WHERE id = 'project'")
                .fetch_one(&db)
                .await
                .unwrap();
        let auto_dom_res = http
            .post(format!("{base}/api/v1/apps/{}/domains", std_app.id))
            .bearer_auth(tok)
            .json(&serde_json::json!({
                "host": "mixed.example.test",
                "tls_mode": "auto",
                "access": "public",
                "path": "/"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(auto_dom_res.status(), StatusCode::CREATED);
        let auto_dom: Domain = auto_dom_res.json().await.unwrap();
        // Domain mutation recorded a new spec revision!
        let rev_after_add: i64 =
            sqlx::query_scalar("SELECT spec_revision FROM projects WHERE id = 'project'")
                .fetch_one(&db)
                .await
                .unwrap();
        assert!(rev_after_add > rev_before);

        let off_dom_res = http
            .post(format!("{base}/api/v1/apps/{}/domains", std_app.id))
            .bearer_auth(tok)
            .json(&serde_json::json!({
                "host": "mixed.example.test",
                "tls_mode": "off",
                "access": "public",
                "path": "/plain"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(off_dom_res.status(), StatusCode::CREATED);

        let internal_conflict = http
            .post(format!("{base}/api/v1/apps/{}/domains", std_app.id))
            .bearer_auth(tok)
            .json(&serde_json::json!({
                "host": "mixed.example.test",
                "tls_mode": "internal",
                "access": "public",
                "path": "/internal"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(internal_conflict.status(), StatusCode::UNPROCESSABLE_ENTITY);

        // P0-3: Caddy 400 config rejection rolls back the inserted domain and returns 422.
        reject_flag.store(true, Ordering::Relaxed);
        let rejected_res = http
            .post(format!("{base}/api/v1/apps/{}/domains", std_app.id))
            .bearer_auth(tok)
            .json(&serde_json::json!({
                "host": "rollback.example.test",
                "tls_mode": "auto",
                "access": "public"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(rejected_res.status(), StatusCode::UNPROCESSABLE_ENTITY);
        let count_rolled_back: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM domains WHERE host = 'rollback.example.test'")
                .fetch_one(&db)
                .await
                .unwrap();
        assert_eq!(count_rolled_back, 0);
        reject_flag.store(false, Ordering::Relaxed);

        // P0-4: hoplet.toml plan rejects dashboard_domain hijack.
        crate::proxy::store_dashboard_domain(
            &db,
            Some("dash.example.test"),
            hoplet_api::TlsMode::Auto,
        )
        .await
        .unwrap();
        let hijack_plan_res = http
            .post(format!("{base}/api/v1/projects/project/spec/plan"))
            .bearer_auth(tok)
            .json(&serde_json::json!({
                "toml": "version = 2\n[project]\nname = \"Demo\"\n[services.web]\nimage = \"nginx:alpine\"\nport = 80\ndomains = [\"dash.example.test\"]\n"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(hijack_plan_res.status(), StatusCode::OK);
        let hijack_plan: hoplet_api::SpecPlan = hijack_plan_res.json().await.unwrap();
        assert!(
            hijack_plan
                .errors
                .iter()
                .any(|e| e.contains("dash.example.test")),
            "expected dashboard_domain hijack error, got {:?}",
            hijack_plan.errors
        );

        // Removing root domain records a spec revision.
        let del_res = http
            .delete(format!(
                "{base}/api/v1/apps/{}/domains/{}",
                std_app.id, auto_dom.id
            ))
            .bearer_auth(tok)
            .send()
            .await
            .unwrap();
        assert_eq!(del_res.status(), StatusCode::NO_CONTENT);
        let rev_after_del: i64 =
            sqlx::query_scalar("SELECT spec_revision FROM projects WHERE id = 'project'")
                .fetch_one(&db)
                .await
                .unwrap();
        assert!(rev_after_del > rev_after_add);

        // P1-6: stop_app clears sleeping = 0.
        sqlx::query("UPDATE apps SET status = 'running', sleeping = 1 WHERE id = ?")
            .bind(&std_app.id)
            .execute(&db)
            .await
            .unwrap();
        let stopped_app: App = http
            .post(format!("{base}/api/v1/apps/{}/stop", std_app.id))
            .bearer_auth(tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(stopped_app.status, AppStatus::Stopped);
        assert!(!stopped_app.sleeping);

        server_task.abort();
    }

    #[test]
    fn ansi_search_preserves_unicode_after_a_stray_escape() {
        assert_eq!(strip_ansi("log\x1b日本語\x1b[31m赤\x1b[0m"), "log日本語赤");
    }

    #[tokio::test]
    async fn observability_logs_history_stream_errors_and_alert_attempts() {
        use std::sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        };

        struct ControllableLogRuntime {
            fail_stream: Arc<AtomicBool>,
        }

        #[async_trait::async_trait]
        impl crate::runtime::Runtime for ControllableLogRuntime {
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
            async fn state(&self, _: &str) -> anyhow::Result<crate::runtime::ContainerState> {
                Ok(crate::runtime::ContainerState::Running)
            }
            async fn health(&self, _: &str) -> anyhow::Result<Option<crate::runtime::Health>> {
                Ok(None)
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
            fn logs_with(
                &self,
                _: &str,
                _: crate::runtime::LogOptions,
            ) -> crate::runtime::LogStream {
                if self.fail_stream.load(Ordering::Relaxed) {
                    Box::pin(futures_util::stream::iter(vec![
                        Ok(crate::runtime::LogMsg {
                            stream: "stdout",
                            line: "before crash".into(),
                            ts: Some("2026-12-13T00:00:00Z".into()),
                        }),
                        Err(anyhow::anyhow!("docker daemon socket closed")),
                        Err(anyhow::anyhow!("docker daemon socket closed again")),
                    ]))
                } else {
                    Box::pin(futures_util::stream::iter(vec![Ok(
                        crate::runtime::LogMsg {
                            stream: "stdout",
                            line: "graceful shutdown".into(),
                            ts: Some("2026-12-13T00:00:01Z".into()),
                        },
                    )]))
                }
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
            async fn shell(
                &self,
                _: &str,
                _: u16,
                _: u16,
            ) -> anyhow::Result<crate::runtime::Shell> {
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

        let (_dir, mut state, _proxy) = crate::state::test_support::test_state().await;
        let fail_stream = Arc::new(AtomicBool::new(true));
        state.runtime = Arc::new(ControllableLogRuntime {
            fail_stream: fail_stream.clone(),
        });
        let state_for_alerts = state.clone();
        let db = state.db.clone();
        let (base, server_task) =
            crate::state::test_support::serve(crate::routes::app(state)).await;
        let http = reqwest::Client::new();
        let tok = crate::state::test_support::TOKEN;

        // Seed app + deployment + 25 ANSI/plain deployment log lines for P1-1 & P1-2.
        sqlx::query(
            "INSERT INTO apps (id, org_id, project_id, name, slug, source_kind, image, dockerfile_path, port, status, current_deployment_id, webhook_secret, created_at, updated_at)
             VALUES ('m11-app', 'org', 'project', 'M11App', 'm11app', 'image', 'nginx:alpine', 'Dockerfile', 80, 'running', 'm11-dep', 'sec', '2026-12-13T00:00:00Z', '2026-12-13T00:00:00Z')",
        )
        .execute(&db)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO deployments (id, org_id, app_id, status, trigger, container_id, created_at)
             VALUES ('m11-dep', 'org', 'm11-app', 'failed', 'manual', 'cid-m11', '2026-12-13T00:00:00Z')",
        )
        .execute(&db)
        .await
        .unwrap();
        for seq in 1..=25i64 {
            let text = if seq == 3 {
                "\x1b[31;1mERROR\x1b[0m early build failure at step 3".to_owned()
            } else {
                format!("step line {seq}")
            };
            sqlx::query(
                "INSERT INTO deployment_logs (deployment_id, seq, ts, stream, line)
                 VALUES ('m11-dep', ?, '2026-12-13T00:00:00Z', 'build', ?)",
            )
            .bind(seq)
            .bind(text)
            .execute(&db)
            .await
            .unwrap();
        }

        // P1-1: Paginated deployment log history + full-log ANSI-stripped search.
        let latest_page: DeploymentLogPage = http
            .get(format!(
                "{base}/api/v1/deployments/m11-dep/logs/history?limit=10"
            ))
            .bearer_auth(tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(latest_page.total_lines, 25);
        assert_eq!(latest_page.first_seq, Some(1));
        assert_eq!(latest_page.last_seq, Some(25));
        assert!(latest_page.has_more_before);
        assert_eq!(latest_page.lines.len(), 10);
        assert_eq!(latest_page.lines[0].seq, 16);
        assert_eq!(latest_page.lines[9].seq, 25);

        let earlier_page: DeploymentLogPage = http
            .get(format!(
                "{base}/api/v1/deployments/m11-dep/logs/history?before=16&limit=10"
            ))
            .bearer_auth(tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(earlier_page.has_more_before);
        assert_eq!(earlier_page.lines.first().unwrap().seq, 6);
        assert_eq!(earlier_page.lines.last().unwrap().seq, 15);

        let earliest_page: DeploymentLogPage = http
            .get(format!(
                "{base}/api/v1/deployments/m11-dep/logs/history?before=6&limit=10"
            ))
            .bearer_auth(tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(!earliest_page.has_more_before);
        assert_eq!(earliest_page.lines.len(), 5);
        assert_eq!(earliest_page.lines.first().unwrap().seq, 1);

        let search_page: DeploymentLogPage = http
            .get(format!(
                "{base}/api/v1/deployments/m11-dep/logs/history?q=error+early+build"
            ))
            .bearer_auth(tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(search_page.matched_total, 1);
        assert!(!search_page.truncated);
        assert_eq!(search_page.lines.len(), 1);
        assert_eq!(search_page.lines[0].seq, 3);

        // P1-2: Runtime app_logs emits one structured stream_error per failing source + terminal end.
        let err_sse = http
            .get(format!("{base}/api/v1/apps/m11-app/logs?follow=true"))
            .bearer_auth(tok)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(err_sse.contains("before crash"));
        assert_eq!(
            err_sse.matches("event: stream_error").count(),
            1,
            "should emit one structured stream_error per failing source: {err_sse}"
        );
        assert!(err_sse.contains("\"reason\":\"source_error\""));
        assert!(err_sse.contains("docker daemon socket closed"));
        assert!(err_sse.contains("event: end"));
        assert!(err_sse.contains("\"terminal\":true"));

        // Clean follow exit emits terminal `end` with reason `ended` (no stream_error).
        fail_stream.store(false, Ordering::Relaxed);
        let clean_sse = http
            .get(format!("{base}/api/v1/apps/m11-app/logs?follow=true"))
            .bearer_auth(tok)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(clean_sse.contains("graceful shutdown"));
        assert!(!clean_sse.contains("event: stream_error"));
        assert!(clean_sse.contains("event: end"));
        assert!(clean_sse.contains("\"reason\":\"ended\""));

        // P2-1 & P2-2: Alert last_attempt_at vs last_sent_at + PATCH rename/events.
        let created: hoplet_api::CreatedAlertChannel = http
            .post(format!("{base}/api/v1/alerts/channels"))
            .bearer_auth(tok)
            .json(&serde_json::json!({
                "name": "ops-hook",
                "url": "https://hooks.example.com/hoplet",
                "events": ["deploy_failed"]
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let ch_id = created.channel.id;
        assert!(created.channel.last_sent_at.is_none());
        assert!(created.channel.last_attempt_at.is_none());

        // First attempt fails -> last_attempt_at set, last_sent_at stays None.
        let err = anyhow::anyhow!("endpoint returned HTTP 503");
        crate::alerts::record(&state_for_alerts, &ch_id, Some(&err)).await;
        let channels: Vec<hoplet_api::AlertChannel> = http
            .get(format!("{base}/api/v1/alerts/channels"))
            .bearer_auth(tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let ch = channels.iter().find(|c| c.id == ch_id).unwrap();
        assert!(ch.last_attempt_at.is_some());
        assert!(
            ch.last_sent_at.is_none(),
            "failed attempt must not set last_sent_at"
        );
        assert_eq!(ch.last_error.as_deref(), Some("endpoint returned HTTP 503"));

        // Second attempt succeeds -> both last_attempt_at and last_sent_at set, last_error cleared.
        crate::alerts::record(&state_for_alerts, &ch_id, None).await;
        let channels: Vec<hoplet_api::AlertChannel> = http
            .get(format!("{base}/api/v1/alerts/channels"))
            .bearer_auth(tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let ch = channels.iter().find(|c| c.id == ch_id).unwrap();
        let first_ok_ts = ch
            .last_sent_at
            .clone()
            .expect("success must set last_sent_at");
        assert!(ch.last_attempt_at.is_some());
        assert!(ch.last_error.is_none());

        // Third attempt fails -> last_error updated, last_sent_at preserved from previous success.
        let err2 = anyhow::anyhow!("connection timed out");
        crate::alerts::record(&state_for_alerts, &ch_id, Some(&err2)).await;
        let channels: Vec<hoplet_api::AlertChannel> = http
            .get(format!("{base}/api/v1/alerts/channels"))
            .bearer_auth(tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let ch = channels.iter().find(|c| c.id == ch_id).unwrap();
        assert_eq!(ch.last_sent_at.as_deref(), Some(first_ok_ts.as_str()));
        assert_eq!(ch.last_error.as_deref(), Some("connection timed out"));

        // P2-2: PATCH updates name & events while preserving destination host.
        let updated: hoplet_api::AlertChannel = http
            .patch(format!("{base}/api/v1/alerts/channels/{ch_id}"))
            .bearer_auth(tok)
            .json(&serde_json::json!({
                "name": "ops-critical",
                "events": ["deploy_failed", "app_down", "disk_low"]
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(updated.name, "ops-critical");
        assert_eq!(updated.url_host, "hooks.example.com");
        assert_eq!(updated.events.len(), 3);

        server_task.abort();
    }
}
