//! SQLite-backed MCP task ledger with credential isolation, allowlisted results,
//! `spec_plans` approval projection, stale-worker failure, safe-wait cancellation,
//! and 24-hour pruning.

use hoplet_api::{CreateMcpTaskRequest, McpTask, McpTaskStatus, Role, UpdateMcpTaskRequest};
use serde_json::{Map, Value};
use sqlx::{Row, Sqlite, SqlitePool};

use crate::{
    auth::{Auth, MinRole, Via},
    error::{ApiError, ApiResult},
    state::{AppState, new_id, ts},
};

pub const DEFAULT_TTL_MS: u64 = MAX_TTL_MS;
pub const MIN_TTL_MS: u64 = 1;
pub const MAX_TTL_MS: u64 = 24 * 60 * 60 * 1000;
/// Working tasks without an update for this long are marked failed even if `ttl` is longer.
pub const STALE_WORKER_MS: i64 = 5 * 60 * 1000;
/// All task rows older than 24 hours are pruned.
pub const PRUNE_AFTER_HOURS: i64 = 24;
const LIST_LIMIT: i64 = 100;
const MAX_STAGE_CHARS: usize = 512;
const MAX_STR_CHARS: usize = 512;
const MAX_MSG_CHARS: usize = 1024;
const MAX_ARRAY_ITEMS: usize = 64;
const MAX_ARRAY_ITEM_CHARS: usize = 256;
const MAX_RAW_RESULT_BYTES: usize = 64 * 1024;
const MAX_STORED_RESULT_BYTES: usize = 16 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaskTool {
    DeployApp,
    ApplyConfig,
    RestoreBackup,
    ExportServerSnapshot,
    RestoreServerSnapshot,
}

impl TaskTool {
    pub fn parse(name: &str) -> Option<Self> {
        Some(match name {
            "deploy_app" => Self::DeployApp,
            "hoplet_apply_config" => Self::ApplyConfig,
            "restore_backup" => Self::RestoreBackup,
            "export_server_snapshot" => Self::ExportServerSnapshot,
            "restore_server_snapshot" => Self::RestoreServerSnapshot,
            _ => return None,
        })
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::DeployApp => "deploy_app",
            Self::ApplyConfig => "hoplet_apply_config",
            Self::RestoreBackup => "restore_backup",
            Self::ExportServerSnapshot => "export_server_snapshot",
            Self::RestoreServerSnapshot => "restore_server_snapshot",
        }
    }

    pub fn min_role(self) -> Role {
        match self {
            Self::DeployApp | Self::ApplyConfig => Role::Developer,
            Self::RestoreBackup => Role::Admin,
            Self::ExportServerSnapshot | Self::RestoreServerSnapshot => Role::Owner,
        }
    }

    fn initial_progress(self) -> &'static str {
        match self {
            Self::DeployApp => "queued",
            _ => "starting",
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum FieldKind {
    Str,
    Msg,
    Num,
    Bool,
    StrArray,
}

fn allowed_field(tool: TaskTool, key: &str) -> Option<FieldKind> {
    match (tool, key) {
        (_, "code" | "stage" | "hint") => Some(FieldKind::Str),
        (TaskTool::DeployApp, "deployment_id" | "app" | "status") => Some(FieldKind::Str),
        (TaskTool::DeployApp, "domains") => Some(FieldKind::StrArray),
        (TaskTool::DeployApp, "note") => Some(FieldKind::Msg),

        (TaskTool::ApplyConfig, "status" | "plan_id" | "spec_hash" | "failed_phase") => {
            Some(FieldKind::Str)
        }
        (TaskTool::ApplyConfig, "revision") => Some(FieldKind::Num),
        (TaskTool::ApplyConfig, "deployment_ids") => Some(FieldKind::StrArray),
        (TaskTool::ApplyConfig, "message") => Some(FieldKind::Msg),

        (
            TaskTool::RestoreBackup,
            "restored" | "backup_id" | "database" | "database_id" | "status",
        ) => Some(FieldKind::Str),
        (TaskTool::RestoreBackup, "message") => Some(FieldKind::Msg),

        (TaskTool::ExportServerSnapshot, "server" | "path" | "status") => Some(FieldKind::Str),
        (TaskTool::ExportServerSnapshot, "bytes") => Some(FieldKind::Num),
        (TaskTool::ExportServerSnapshot, "encrypted") => Some(FieldKind::Bool),
        (TaskTool::ExportServerSnapshot, "message") => Some(FieldKind::Msg),

        (TaskTool::RestoreServerSnapshot, "restore_id" | "mode" | "status") => Some(FieldKind::Str),
        (TaskTool::RestoreServerSnapshot, "branding_restored" | "github_restored") => {
            Some(FieldKind::Bool)
        }
        (
            TaskTool::RestoreServerSnapshot,
            "media_restored"
            | "projects_created"
            | "projects_skipped"
            | "apps_created"
            | "apps_skipped"
            | "apps_deployments_queued"
            | "env_vars_restored"
            | "project_secrets_restored"
            | "project_secrets_skipped"
            | "domains_restored"
            | "volumes_restored"
            | "databases_created"
            | "databases_skipped"
            | "databases_provisioning"
            | "database_dumps_scheduled"
            | "database_dumps_unscheduled"
            | "database_dumps_succeeded"
            | "database_dumps_failed"
            | "alerts_created"
            | "alerts_skipped",
        ) => Some(FieldKind::Num),
        (TaskTool::RestoreServerSnapshot, "completed_steps" | "warnings") => {
            Some(FieldKind::StrArray)
        }
        (TaskTool::RestoreServerSnapshot, "message") => Some(FieldKind::Msg),

        _ => None,
    }
}

fn truncate_chars(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_owned()
    } else {
        s.chars().take(max).collect()
    }
}

fn sanitize_result(tool: TaskTool, raw: &Value) -> ApiResult<Value> {
    let Some(obj) = raw.as_object() else {
        return Err(ApiError::validation("result must be a JSON object"));
    };
    let raw_bytes = serde_json::to_vec(raw)
        .map_err(|_| ApiError::validation("result could not be serialized"))?
        .len();
    if raw_bytes > MAX_RAW_RESULT_BYTES {
        return Err(ApiError::validation("result exceeds maximum size"));
    }
    let mut clean = Map::new();
    for (k, v) in obj {
        let Some(kind) = allowed_field(tool, k) else {
            continue;
        };
        let sanitized = match (kind, v) {
            (FieldKind::Str, Value::String(s)) => Value::String(truncate_chars(s, MAX_STR_CHARS)),
            (FieldKind::Msg, Value::String(s)) => Value::String(truncate_chars(s, MAX_MSG_CHARS)),
            (FieldKind::Num, Value::Number(n)) => Value::Number(n.clone()),
            (FieldKind::Bool, Value::Bool(b)) => Value::Bool(*b),
            (FieldKind::StrArray, Value::Array(items)) => Value::Array(
                items
                    .iter()
                    .filter_map(Value::as_str)
                    .take(MAX_ARRAY_ITEMS)
                    .map(|s| Value::String(truncate_chars(s, MAX_ARRAY_ITEM_CHARS)))
                    .collect(),
            ),
            _ => continue,
        };
        clean.insert(k.clone(), sanitized);
    }
    let out = Value::Object(clean);
    let stored_bytes = serde_json::to_vec(&out)
        .map_err(|_| ApiError::validation("result could not be serialized"))?
        .len();
    if stored_bytes > MAX_STORED_RESULT_BYTES {
        return Err(ApiError::validation(
            "sanitized result exceeds maximum size",
        ));
    }
    Ok(out)
}

/// Stable credential boundary key so one user's API tokens, paired devices,
/// browser sessions, and OAuth connections cannot see or mutate each other's tasks.
/// OAuth connections use `token_id` so access-token rotation keeps task ownership.
pub fn credential_key<R: MinRole>(auth: &Auth<R>) -> String {
    match (auth.via, auth.token_id.as_deref()) {
        (Via::ApiToken, Some(token_id)) => format!("token:{token_id}"),
        (Via::Session, _) => format!("session:{}", auth.credential_hash),
        (Via::ApiToken, None) => format!("hash:{}", auth.credential_hash),
    }
}

fn ensure_tool_role<R: MinRole>(auth: &Auth<R>, tool: TaskTool) -> ApiResult<()> {
    if auth.role < tool.min_role() {
        return Err(ApiError::Forbidden("your role does not allow this task"));
    }
    Ok(())
}

fn validate_ttl(ttl: Option<u64>) -> ApiResult<u64> {
    let ms = ttl.unwrap_or(DEFAULT_TTL_MS).min(MAX_TTL_MS);
    if !(MIN_TTL_MS..=MAX_TTL_MS).contains(&ms) {
        return Err(ApiError::validation(format!(
            "ttl must be between {MIN_TTL_MS} and {MAX_TTL_MS} milliseconds"
        )));
    }
    Ok(ms)
}

fn validate_stage(stage: &str) -> ApiResult<String> {
    let trimmed = stage.trim();
    if trimmed.is_empty() {
        return Err(ApiError::validation("stage must not be empty"));
    }
    Ok(truncate_chars(trimmed, MAX_STAGE_CHARS))
}

fn is_deploy_monitoring_stage(stage: &str) -> bool {
    let s = stage.trim().to_ascii_lowercase();
    matches!(s.as_str(), "queued" | "monitoring" | "waiting" | "polling")
        || s.starts_with("monitoring ")
        || s.starts_with("monitoring:")
        || s.starts_with("monitoring-")
        || s.starts_with("waiting ")
        || s.starts_with("waiting:")
        || s.starts_with("waiting-")
        || s.starts_with("polling ")
        || s.starts_with("polling:")
        || s.starts_with("polling-")
}

#[derive(Debug, Clone)]
struct TaskRow {
    id: String,
    tool: TaskTool,
    status: McpTaskStatus,
    progress: String,
    result_json: Option<String>,
    plan_id: Option<String>,
    ttl_ms: u64,
    created_at: String,
    last_updated_at: String,
    expires_at: String,
}

impl TaskRow {
    fn from_sqlite(row: &sqlx::sqlite::SqliteRow) -> ApiResult<Self> {
        let tool_str: String = row.get("tool");
        let tool = TaskTool::parse(&tool_str).ok_or_else(|| {
            ApiError::Internal(anyhow::anyhow!("unknown mcp task tool {tool_str:?}"))
        })?;
        let status_str: String = row.get("status");
        let status = McpTaskStatus::parse(&status_str).ok_or_else(|| {
            ApiError::Internal(anyhow::anyhow!("unknown mcp task status {status_str:?}"))
        })?;
        let ttl_raw: i64 = row.get("ttl_ms");
        Ok(Self {
            id: row.get("id"),
            tool,
            status,
            progress: row.get("progress"),
            result_json: row.get("result_json"),
            plan_id: row.get("plan_id"),
            ttl_ms: u64::try_from(ttl_raw).unwrap_or(DEFAULT_TTL_MS),
            created_at: row.get("created_at"),
            last_updated_at: row.get("last_updated_at"),
            expires_at: row.get("expires_at"),
        })
    }

    fn into_api(self) -> McpTask {
        let result = self
            .result_json
            .as_deref()
            .and_then(|s| serde_json::from_str::<Value>(s).ok());
        McpTask {
            task_id: self.id,
            status: self.status,
            created_at: self.created_at,
            last_updated_at: self.last_updated_at,
            ttl: self.ttl_ms,
            progress: self.progress,
            result,
            plan_id: self.plan_id,
        }
    }
}

enum PlanState {
    Missing,
    Applied,
    Rejected,
    Expired,
    PendingApproval,
    ApprovedNotApplied,
    Other,
}

async fn load_plan_state<'e, E>(
    executor: E,
    org_id: &str,
    plan_id: &str,
    now_ts: &str,
) -> ApiResult<PlanState>
where
    E: sqlx::Executor<'e, Database = Sqlite>,
{
    let row = sqlx::query(
        "SELECT sp.requires_approval, sp.approval_status, sp.expires_at, sp.applied_at
         FROM spec_plans sp
         JOIN projects p ON p.id = sp.project_id
         WHERE sp.id = ? AND p.org_id = ?",
    )
    .bind(plan_id)
    .bind(org_id)
    .fetch_optional(executor)
    .await?;
    let Some(row) = row else {
        return Ok(PlanState::Missing);
    };
    let applied_at: Option<String> = row.get("applied_at");
    if applied_at.is_some() {
        return Ok(PlanState::Applied);
    }
    let approval_status: String = row.get("approval_status");
    if approval_status == "rejected" {
        return Ok(PlanState::Rejected);
    }
    let expires_at: String = row.get("expires_at");
    if expires_at.as_str() <= now_ts {
        return Ok(PlanState::Expired);
    }
    let requires_approval = row.get::<i64, _>("requires_approval") != 0;
    if requires_approval && approval_status == "pending" {
        return Ok(PlanState::PendingApproval);
    }
    if requires_approval && approval_status == "approved" {
        return Ok(PlanState::ApprovedNotApplied);
    }
    Ok(PlanState::Other)
}

/// Reads project the current job state. The periodic sweeper persists
/// terminal transitions. Writers use this same check under BEGIN IMMEDIATE.
async fn project_row<'e, E: sqlx::Executor<'e, Database = Sqlite>>(
    executor: E,
    org_id: &str,
    mut row: TaskRow,
    now: time::OffsetDateTime,
) -> ApiResult<TaskRow> {
    if row.status.is_terminal() {
        return Ok(row);
    }
    let now_ts = ts(now);
    if row.expires_at <= now_ts {
        row.status = McpTaskStatus::Failed;
        row.progress = "task expired before completion".into();
        row.result_json = None;
        return Ok(row);
    }
    // Read the engine-backed deployment phase instead of guessing progress
    // from elapsed time. Never follow an ID outside this organization.
    if row.tool == TaskTool::DeployApp
        && let Some(id) = row
            .result_json
            .as_ref()
            .and_then(|s| serde_json::from_str::<Value>(s).ok())
            .and_then(|v| v["deployment_id"].as_str().map(str::to_owned))
    {
        let phase: Option<String> =
            sqlx::query_scalar("SELECT status FROM deployments WHERE id=? AND org_id=?")
                .bind(&id)
                .bind(org_id)
                .fetch_optional(executor)
                .await?;
        if let Some(phase) = phase {
            row.progress = format!("monitoring {phase}");
            if row.last_updated_at <= ts(now - time::Duration::milliseconds(STALE_WORKER_MS)) {
                match phase.as_str() {
                    "running" | "superseded" => row.status = McpTaskStatus::Completed,
                    "failed" | "cancelled" => row.status = McpTaskStatus::Failed,
                    _ => return Ok(row),
                }
                row.result_json =
                    Some(serde_json::json!({"deployment_id":id,"status":phase}).to_string());
            }
            return Ok(row);
        }
        if row.last_updated_at <= ts(now - time::Duration::milliseconds(STALE_WORKER_MS)) {
            row.status = McpTaskStatus::Failed;
            row.progress = "deployment unavailable".into();
        }
        return Ok(row);
    }
    let plan = match row.plan_id.as_deref() {
        Some(id) => load_plan_state(executor, org_id, id, &now_ts).await?,
        None => PlanState::Other,
    };
    // Only a worker that has actually paused for input can be completed
    // by an external approval. applied_at precedes post-commit deployment work.
    let plan = match plan {
        PlanState::Applied | PlanState::ApprovedNotApplied | PlanState::PendingApproval
            if row.status == McpTaskStatus::Working =>
        {
            PlanState::Other
        }
        state => state,
    };
    let approved = matches!(plan, PlanState::ApprovedNotApplied);
    let (status, message) = match plan {
        PlanState::Missing => (McpTaskStatus::Failed, "plan not found"),
        PlanState::Applied => (McpTaskStatus::Completed, "plan applied"),
        PlanState::Rejected => (McpTaskStatus::Failed, "plan rejected"),
        PlanState::Expired => (
            McpTaskStatus::Failed,
            "plan expired, re-plan before applying",
        ),
        PlanState::PendingApproval => (
            McpTaskStatus::InputRequired,
            "awaiting human approval in Hoplet Desktop or the web dashboard",
        ),
        PlanState::ApprovedNotApplied => (
            McpTaskStatus::Completed,
            "plan approved, reapply the approved plan with hoplet_apply_config",
        ),
        PlanState::Other
            if row.last_updated_at <= ts(now - time::Duration::milliseconds(STALE_WORKER_MS)) =>
        {
            (McpTaskStatus::Failed, "worker stopped updating")
        }
        PlanState::Other => return Ok(row),
    };
    row.status = status;
    row.progress = message.into();
    if status.is_terminal() {
        row.result_json = if approved {
            Some(serde_json::json!({"status":"approved","applied":false,"plan_id":row.plan_id,"message":message}).to_string())
        } else {
            None
        };
    }
    Ok(row)
}

pub async fn create_task<R: MinRole>(
    state: &AppState,
    auth: &Auth<R>,
    req: &CreateMcpTaskRequest,
) -> ApiResult<McpTask> {
    let tool = TaskTool::parse(req.tool.trim())
        .ok_or_else(|| ApiError::validation("unsupported MCP task tool"))?;
    ensure_tool_role(auth, tool)?;
    let ttl_ms = validate_ttl(req.ttl)?;

    let plan_id = match req
        .plan_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(pid) => {
            if tool != TaskTool::ApplyConfig {
                return Err(ApiError::validation(
                    "plan_id is only supported for hoplet_apply_config",
                ));
            }
            let exists: Option<i64> = sqlx::query_scalar(
                "SELECT 1 FROM spec_plans sp
                 JOIN projects p ON p.id = sp.project_id
                 WHERE sp.id = ? AND p.org_id = ?",
            )
            .bind(pid)
            .bind(&auth.org_id)
            .fetch_optional(&state.db)
            .await?;
            if exists.is_none() {
                return Err(ApiError::NotFound("spec plan"));
            }
            Some(pid.to_owned())
        }
        None => None,
    };

    let now_dt = time::OffsetDateTime::now_utc();
    let created_at = ts(now_dt);
    let expires_at = ts(now_dt + time::Duration::milliseconds(ttl_ms as i64));
    let id = new_id();
    let cred_key = credential_key(auth);
    let progress = tool.initial_progress().to_owned();

    let mut tx = state.db.begin_with("BEGIN IMMEDIATE").await?;
    let count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM mcp_tasks WHERE org_id=? AND user_id=? AND credential_key=?",
    )
    .bind(&auth.org_id)
    .bind(&auth.user_id)
    .bind(&cred_key)
    .fetch_one(&mut *tx)
    .await?;
    if count >= 1024 {
        return Err(ApiError::Conflict(
            "Task limit reached. Wait for older tasks to expire.".into(),
        ));
    }
    sqlx::query(
        "INSERT INTO mcp_tasks
         (id, org_id, user_id, token_id, credential_key, tool, status, progress, result_json, plan_id, ttl_ms, created_at, last_updated_at, expires_at)
         VALUES (?, ?, ?, ?, ?, ?, 'working', ?, NULL, ?, ?, ?, ?, ?)",
    )
    .bind(&id)
    .bind(&auth.org_id)
    .bind(&auth.user_id)
    .bind(&auth.token_id)
    .bind(&cred_key)
    .bind(tool.as_str())
    .bind(&progress)
    .bind(&plan_id)
    .bind(ttl_ms as i64)
    .bind(&created_at)
    .bind(&created_at)
    .bind(&expires_at)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;

    Ok(McpTask {
        task_id: id,
        status: McpTaskStatus::Working,
        created_at: created_at.clone(),
        last_updated_at: created_at,
        ttl: ttl_ms,
        progress,
        result: None,
        plan_id,
    })
}

pub async fn list_tasks<R: MinRole>(
    state: &AppState,
    auth: &Auth<R>,
    cursor: Option<&str>,
) -> ApiResult<hoplet_api::McpTaskList> {
    let cred_key = credential_key(auth);
    let rows = sqlx::query(
        "SELECT id, tool, status, progress, result_json, plan_id, ttl_ms, created_at, last_updated_at, expires_at
         FROM mcp_tasks
         WHERE org_id = ? AND user_id = ? AND credential_key = ?
           AND (? IS NULL OR id < ?)
           AND (tool IN ('deploy_app','hoplet_apply_config') OR (? AND tool='restore_backup') OR ?)
         ORDER BY id DESC
         LIMIT ?",
    )
    .bind(&auth.org_id)
    .bind(&auth.user_id)
    .bind(&cred_key)
    .bind(cursor).bind(cursor)
    .bind(auth.role>=Role::Admin).bind(auth.role>=Role::Owner)
    .bind(LIST_LIMIT+1)
    .fetch_all(&state.db)
    .await?;

    let now_dt = time::OffsetDateTime::now_utc();
    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        let task = TaskRow::from_sqlite(&r)?;
        if task.tool.min_role() > auth.role {
            continue;
        }
        let projected = project_row(&state.db, &auth.org_id, task, now_dt).await?;
        out.push(projected.into_api());
    }
    let next_cursor = if out.len() > LIST_LIMIT as usize {
        out.pop();
        out.last().map(|t| t.task_id.clone())
    } else {
        None
    };
    Ok(hoplet_api::McpTaskList {
        tasks: out,
        next_cursor,
    })
}

pub async fn get_task<R: MinRole>(
    state: &AppState,
    auth: &Auth<R>,
    id: &str,
) -> ApiResult<McpTask> {
    let cred_key = credential_key(auth);
    let row = sqlx::query(
        "SELECT id, tool, status, progress, result_json, plan_id, ttl_ms, created_at, last_updated_at, expires_at
         FROM mcp_tasks
         WHERE id = ? AND org_id = ? AND user_id = ? AND credential_key = ?",
    )
    .bind(id)
    .bind(&auth.org_id)
    .bind(&auth.user_id)
    .bind(&cred_key)
    .fetch_optional(&state.db)
    .await?
    .ok_or(ApiError::NotFound("task"))?;

    let task = TaskRow::from_sqlite(&row)?;
    ensure_tool_role(auth, task.tool)?;
    let projected = project_row(
        &state.db,
        &auth.org_id,
        task,
        time::OffsetDateTime::now_utc(),
    )
    .await?;
    Ok(projected.into_api())
}

pub async fn update_task<R: MinRole>(
    state: &AppState,
    auth: &Auth<R>,
    id: &str,
    req: &UpdateMcpTaskRequest,
) -> ApiResult<McpTask> {
    if req.status == McpTaskStatus::Cancelled {
        return Err(ApiError::validation(
            "use POST /api/v1/mcp/tasks/{id}/cancel to cancel a task",
        ));
    }
    let stage = validate_stage(&req.stage)?;
    let cred_key = credential_key(auth);

    let mut tx = state.db.begin_with("BEGIN IMMEDIATE").await?;
    let row = sqlx::query(
        "SELECT id, tool, status, progress, result_json, plan_id, ttl_ms, created_at, last_updated_at, expires_at
         FROM mcp_tasks
         WHERE id = ? AND org_id = ? AND user_id = ? AND credential_key = ?",
    )
    .bind(id)
    .bind(&auth.org_id)
    .bind(&auth.user_id)
    .bind(&cred_key)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(ApiError::NotFound("task"))?;

    let raw_task = TaskRow::from_sqlite(&row)?;
    ensure_tool_role(auth, raw_task.tool)?;
    if req.status == McpTaskStatus::InputRequired && raw_task.plan_id.is_none() {
        return Err(ApiError::validation("Only plans can require approval"));
    }
    let raw_status = raw_task.status;
    let now_dt = time::OffsetDateTime::now_utc();
    let now_ts = ts(now_dt);

    // Check plan rejection/expiry/apply and stale worker timeout before applying update.
    let projected = project_row(&mut *tx, &auth.org_id, raw_task, now_dt).await?;
    if projected.status.is_terminal() {
        tx.commit().await?;
        return Err(ApiError::Conflict(format!(
            "cannot update task in status `{}`",
            projected.status.as_str()
        )));
    }
    if raw_status != McpTaskStatus::Working {
        tx.commit().await?;
        return Err(ApiError::Conflict(format!(
            "cannot update task in status `{}`",
            raw_status.as_str()
        )));
    }

    let next_result_json = match req.result.as_ref() {
        Some(val) => {
            let clean = sanitize_result(projected.tool, val)?;
            Some(serde_json::to_string(&clean).map_err(|e| ApiError::Internal(e.into()))?)
        }
        None => projected.result_json.clone(),
    };
    let next_expires_at = projected.expires_at;

    let updated = sqlx::query(
        "UPDATE mcp_tasks
         SET status = ?, progress = ?, result_json = ?, last_updated_at = ?, expires_at = ?
         WHERE id = ? AND org_id = ? AND user_id = ? AND credential_key = ? AND status = 'working'",
    )
    .bind(req.status.as_str())
    .bind(&stage)
    .bind(&next_result_json)
    .bind(&now_ts)
    .bind(&next_expires_at)
    .bind(id)
    .bind(&auth.org_id)
    .bind(&auth.user_id)
    .bind(&cred_key)
    .execute(&mut *tx)
    .await?
    .rows_affected();

    if updated != 1 {
        tx.rollback().await?;
        return Err(ApiError::Conflict("task is no longer working".into()));
    }

    let fresh = sqlx::query(
        "SELECT id, tool, status, progress, result_json, plan_id, ttl_ms, created_at, last_updated_at, expires_at
         FROM mcp_tasks
         WHERE id = ?",
    )
    .bind(id)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;

    let task = TaskRow::from_sqlite(&fresh)?;
    Ok(task.into_api())
}

pub async fn cancel_task<R: MinRole>(
    state: &AppState,
    auth: &Auth<R>,
    id: &str,
) -> ApiResult<McpTask> {
    let cred_key = credential_key(auth);
    let mut tx = state.db.begin_with("BEGIN IMMEDIATE").await?;
    let row = sqlx::query(
        "SELECT id, tool, status, progress, result_json, plan_id, ttl_ms, created_at, last_updated_at, expires_at
         FROM mcp_tasks
         WHERE id = ? AND org_id = ? AND user_id = ? AND credential_key = ?",
    )
    .bind(id)
    .bind(&auth.org_id)
    .bind(&auth.user_id)
    .bind(&cred_key)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(ApiError::NotFound("task"))?;

    let raw_task = TaskRow::from_sqlite(&row)?;
    ensure_tool_role(auth, raw_task.tool)?;
    let now_dt = time::OffsetDateTime::now_utc();
    let now_ts = ts(now_dt);
    let projected = project_row(&mut *tx, &auth.org_id, raw_task, now_dt).await?;

    if projected.status.is_terminal() {
        tx.commit().await?;
        return Err(ApiError::Conflict(format!(
            "cannot cancel task in status `{}`",
            projected.status.as_str()
        )));
    }

    let cancellable = projected.status == McpTaskStatus::InputRequired
        || (projected.status == McpTaskStatus::Working
            && projected.tool == TaskTool::DeployApp
            && is_deploy_monitoring_stage(&projected.progress));

    if !cancellable {
        tx.rollback().await?;
        return Err(ApiError::Conflict(format!(
            "cannot cancel `{}` during `{}`; only deploy_app monitoring and input_required waits can be cancelled",
            projected.tool.as_str(),
            projected.progress
        )));
    }

    let updated = sqlx::query(
        "UPDATE mcp_tasks
         SET status = 'cancelled', progress = 'cancelled', last_updated_at = ?
         WHERE id = ? AND org_id = ? AND user_id = ? AND credential_key = ?
           AND status IN ('working', 'input_required')",
    )
    .bind(&now_ts)
    .bind(id)
    .bind(&auth.org_id)
    .bind(&auth.user_id)
    .bind(&cred_key)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if updated != 1 {
        tx.rollback().await?;
        return Err(ApiError::Conflict("task can no longer be cancelled".into()));
    }

    let fresh = sqlx::query(
        "SELECT id, tool, status, progress, result_json, plan_id, ttl_ms, created_at, last_updated_at, expires_at
         FROM mcp_tasks
         WHERE id = ?",
    )
    .bind(id)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;

    let task = TaskRow::from_sqlite(&fresh)?;
    Ok(task.into_api())
}

/// Fails stale working tasks (excluding tasks awaiting an active spec plan decision)
/// and deletes rows older than 24 hours.
pub async fn prune_expired(db: &SqlitePool) {
    let now_dt = time::OffsetDateTime::now_utc();
    let now_ts = ts(now_dt);
    let stale_cutoff = ts(now_dt - time::Duration::milliseconds(STALE_WORKER_MS));
    let day_ago = ts(now_dt - time::Duration::hours(PRUNE_AFTER_HOURS));

    // Prune terminal records after retention, including abandoned waits.
    if let Err(e) =
        sqlx::query("DELETE FROM mcp_tasks WHERE last_updated_at <= ? OR (status IN ('completed','failed','cancelled') AND expires_at <= ?)")
            .bind(&day_ago)
            .bind(&now_ts)
            .execute(db)
            .await
    {
        tracing::warn!("pruning old mcp tasks: {e}");
    }

    if let Err(e)=sqlx::query("UPDATE mcp_tasks SET status='failed',progress='task expired before completion',result_json=NULL,last_updated_at=? WHERE status IN ('working','input_required') AND expires_at<=?")
        .bind(&now_ts).bind(&now_ts).execute(db).await{tracing::warn!("expiring MCP tasks: {e}");}
    // Reconcile non-terminal tasks linked to plans that have been applied, rejected, or expired.
    if let Err(e) = sqlx::query(
        "UPDATE mcp_tasks
         SET status = 'completed', result_json=NULL, progress = 'plan applied', last_updated_at = ?
         WHERE status='input_required' AND plan_id IS NOT NULL
           AND EXISTS (
             SELECT 1 FROM spec_plans sp
             WHERE sp.id = mcp_tasks.plan_id AND sp.applied_at IS NOT NULL
           )",
    )
    .bind(&now_ts)
    .execute(db)
    .await
    {
        tracing::warn!("reconciling applied mcp tasks: {e}");
    }
    if let Err(e) = sqlx::query(
        "UPDATE mcp_tasks
         SET status = 'failed', result_json=NULL, progress = 'plan rejected', last_updated_at = ?
         WHERE status IN ('working', 'input_required') AND plan_id IS NOT NULL
           AND EXISTS (
             SELECT 1 FROM spec_plans sp
             WHERE sp.id = mcp_tasks.plan_id AND sp.applied_at IS NULL AND sp.approval_status = 'rejected'
           )",
    )
    .bind(&now_ts)
    .execute(db)
    .await
    {
        tracing::warn!("reconciling rejected mcp tasks: {e}");
    }
    if let Err(e) = sqlx::query(
        "UPDATE mcp_tasks
         SET status = 'failed', result_json=NULL, progress = 'plan expired; re-plan before applying', last_updated_at = ?
         WHERE status IN ('working', 'input_required') AND plan_id IS NOT NULL
           AND EXISTS (
             SELECT 1 FROM spec_plans sp
             WHERE sp.id = mcp_tasks.plan_id AND sp.applied_at IS NULL AND sp.expires_at <= ?
           )",
    )
    .bind(&now_ts)
    .bind(&now_ts)
    .execute(db)
    .await
    {
        tracing::warn!("reconciling expired plan mcp tasks: {e}");
    }

    // A server restart can disconnect the monitor while its deployment
    // continues. Reconcile from the job before failing abandoned workers.
    if let Err(e)=sqlx::query(
        "UPDATE mcp_tasks AS t SET status=CASE WHEN d.status IN ('running','superseded') THEN 'completed' ELSE 'failed' END,
          result_json=json_object('deployment_id',d.id,'status',d.status), progress=d.status,last_updated_at=?
          FROM deployments AS d WHERE t.status='working' AND t.tool='deploy_app' AND t.last_updated_at<=?
          AND d.org_id=t.org_id AND d.id=json_extract(t.result_json,'$.deployment_id')
          AND d.status IN ('running','superseded','cancelled','failed')"
    ).bind(&now_ts).bind(&stale_cutoff).execute(db).await{tracing::warn!("reconciling task deployments: {e}");}
    // Only an explicit input_required transition suspends the worker heartbeat.
    if let Err(e) = sqlx::query(
        "UPDATE mcp_tasks
         SET status = 'failed',
             progress = CASE
               WHEN expires_at <= ? THEN 'task expired before worker completed'
               ELSE 'worker stopped updating'
             END,
             last_updated_at = ?
         WHERE status = 'working'
           AND (expires_at <= ? OR last_updated_at <= ?)
           AND NOT EXISTS(SELECT 1 FROM deployments d WHERE mcp_tasks.tool='deploy_app'
               AND d.id=json_extract(mcp_tasks.result_json,'$.deployment_id') AND d.org_id=mcp_tasks.org_id)",
    )
    .bind(&now_ts)
    .bind(&now_ts)
    .bind(&now_ts)
    .bind(&stale_cutoff)
    .execute(db)
    .await
    {
        tracing::warn!("failing stale mcp tasks: {e}");
    }
}
