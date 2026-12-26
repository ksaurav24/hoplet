//! Project-scoped `vault:<scope>/<name>` secrets endpoints.

use std::collections::BTreeMap;

use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
};
use hoplet_api::{ErrorBody, ProjectSecretMeta, PutSecretRequest, RevealedSecret};
use sqlx::Row;
use utoipa_axum::{router::OpenApiRouter, routes};

use crate::{
    auth::{Admin, Auth, Developer, Viewer},
    error::{ApiError, ApiResult},
    spec_service,
    state::{AppState, now},
};

pub fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(list_secrets))
        .routes(routes!(put_secret, delete_secret))
        .routes(routes!(reveal_secret))
}

fn validate_secret_path(raw: &str) -> ApiResult<String> {
    let clean = raw.trim().trim_start_matches('/').trim_end_matches('/');
    let ok = !clean.is_empty()
        && clean.len() <= 160
        && !clean.contains("..")
        && clean.split('/').all(|seg| {
            !seg.is_empty()
                && seg
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        });
    if ok {
        Ok(clean.to_string())
    } else {
        Err(ApiError::validation(
            "secret path must look like `prod/stripe_key` (letters, digits, _, -, ., /)",
        ))
    }
}

async fn require_project(state: &AppState, org_id: &str, project_id: &str) -> ApiResult<()> {
    let ok: Option<i64> = sqlx::query_scalar("SELECT 1 FROM projects WHERE id = ? AND org_id = ?")
        .bind(project_id)
        .bind(org_id)
        .fetch_optional(&state.db)
        .await?;
    ok.map(|_| ()).ok_or(ApiError::NotFound("project"))
}

async fn collect_project_vault_refs(
    state: &AppState,
    project_id: &str,
) -> BTreeMap<String, Vec<String>> {
    let mut refs: BTreeMap<String, Vec<String>> =
        spec_service::load_head_spec_optional(state, project_id)
            .await
            .ok()
            .flatten()
            .map(|s| hoplet_config::canonical::extract_vault_refs(&s))
            .unwrap_or_default();

    if let Ok(rows) = sqlx::query_as::<_, (String, String)>(
        "SELECT a.name, e.value_enc
           FROM env_vars e
           JOIN apps a ON a.id = e.app_id
          WHERE a.project_id = ? AND a.parent_app_id IS NULL",
    )
    .bind(project_id)
    .fetch_all(&state.db)
    .await
    {
        for (app_name, enc) in rows {
            if let Ok(plain) = state.vault.decrypt(&enc)
                && let Some(raw_path) = plain.trim().strip_prefix("vault:")
            {
                let clean = raw_path
                    .trim()
                    .trim_start_matches('/')
                    .trim_end_matches('/');
                if !clean.is_empty() {
                    let entry = refs.entry(clean.to_string()).or_default();
                    if !entry.contains(&app_name) {
                        entry.push(app_name);
                    }
                }
            }
        }
    }

    for svcs in refs.values_mut() {
        svcs.sort();
        svcs.dedup();
    }
    refs
}

async fn user_display_label(state: &AppState, user_id: &str) -> String {
    sqlx::query_scalar::<_, String>(
        "SELECT COALESCE(NULLIF(TRIM(name), ''), email, id) FROM users WHERE id = ?",
    )
    .bind(user_id)
    .fetch_optional(&state.db)
    .await
    .ok()
    .flatten()
    .unwrap_or_else(|| user_id.to_string())
}

/// List all vault secret paths and versions in a project (values are never returned here).
#[utoipa::path(get, path = "/api/v1/projects/{id}/secrets", tag = "secrets",
    params(("id" = String, Path)),
    responses((status = 200, body = Vec<ProjectSecretMeta>), (status = 404, body = ErrorBody)))]
async fn list_secrets(
    State(state): State<AppState>,
    auth: Auth<Viewer>,
    Path(id): Path<String>,
) -> ApiResult<Json<Vec<ProjectSecretMeta>>> {
    require_project(&state, &auth.org_id, &id).await?;
    let refs = collect_project_vault_refs(&state, &id).await;

    let dirty_apps: Vec<String> = sqlx::query_scalar(
        "SELECT name FROM apps WHERE project_id = ? AND secrets_restart_needed = 1",
    )
    .bind(&id)
    .fetch_all(&state.db)
    .await?;

    let rows = sqlx::query(
        "SELECT ps.path, ps.version,
                COALESCE(NULLIF(TRIM(u.name), ''), u.email, ps.created_by) AS created_by_label,
                ps.updated_at
           FROM project_secrets ps
           LEFT JOIN users u ON u.id = ps.created_by
          WHERE ps.project_id = ?
          ORDER BY ps.path",
    )
    .bind(&id)
    .fetch_all(&state.db)
    .await?;

    let out = rows
        .into_iter()
        .map(|r| {
            let path: String = r.get("path");
            let referenced_by = refs.get(&path).cloned().unwrap_or_default();
            let needs_restart = referenced_by.iter().any(|svc| dirty_apps.contains(svc));
            ProjectSecretMeta {
                path,
                version: r.get("version"),
                created_by: r.get("created_by_label"),
                updated_at: r.get("updated_at"),
                referenced_by,
                needs_restart,
            }
        })
        .collect();
    Ok(Json(out))
}

/// Set or rotate a vault secret. Accepts either an X25519 `sealed_box` or plaintext `value`.
/// Rotating an existing secret marks referencing services as needing a restart.
#[utoipa::path(put, path = "/api/v1/projects/{id}/secrets/{*path}", tag = "secrets",
    params(("id" = String, Path), ("path" = String, Path)),
    request_body = PutSecretRequest,
    responses((status = 200, body = ProjectSecretMeta), (status = 422, body = ErrorBody)))]
async fn put_secret(
    State(state): State<AppState>,
    auth: Auth<Developer>,
    Path((id, raw_path)): Path<(String, String)>,
    Json(req): Json<PutSecretRequest>,
) -> ApiResult<Json<ProjectSecretMeta>> {
    require_project(&state, &auth.org_id, &id).await?;
    let path = validate_secret_path(&raw_path)?;

    let plaintext = if let Some(sealed) = req.sealed_box.as_deref() {
        state
            .vault
            .unseal_box(sealed)
            .map_err(|e| ApiError::validation(format!("invalid sealed_box payload: {e}")))?
    } else if let Some(v) = req.value {
        v
    } else {
        return Err(ApiError::validation(
            "provide either `sealed_box` or `value`",
        ));
    };

    if plaintext.len() > 64 * 1024 || plaintext.contains('\0') {
        return Err(ApiError::validation(
            "secret must be 64 KB or smaller and contain no NUL bytes",
        ));
    }

    let enc = state
        .vault
        .encrypt(&plaintext)
        .map_err(ApiError::Internal)?;
    let ts = now();
    let version: i64 = sqlx::query_scalar(
        "INSERT INTO project_secrets (project_id, path, value_enc, version, created_by, updated_at)
         VALUES (?, ?, ?, 1, ?, ?)
         ON CONFLICT(project_id, path) DO UPDATE SET
            value_enc = excluded.value_enc,
            version = project_secrets.version + 1,
            created_by = excluded.created_by,
            updated_at = excluded.updated_at
         RETURNING version",
    )
    .bind(&id)
    .bind(&path)
    .bind(&enc)
    .bind(&auth.user_id)
    .bind(&ts)
    .fetch_one(&state.db)
    .await?;
    let rotated = version > 1;

    // If rotated (version > 1), mark running services referencing `vault:<path>` (via spec or live env_vars)
    // as needing a restart.
    let refs = collect_project_vault_refs(&state, &id).await;
    let referenced_by = refs.get(&path).cloned().unwrap_or_default();
    let mut marked_running_apps = 0u64;
    if rotated {
        for svc_name in &referenced_by {
            if let Ok(res) = sqlx::query(
                "UPDATE apps SET secrets_restart_needed = 1
                  WHERE project_id = ? AND name = ? AND status = 'running'",
            )
            .bind(&id)
            .bind(svc_name)
            .execute(&state.db)
            .await
            {
                marked_running_apps += res.rows_affected();
            }
        }
    }

    auth.audit(
        &state,
        if rotated {
            "secret.rotate"
        } else {
            "secret.set"
        },
        Some(&id),
        Some(&format!("vault:{path} (v{version})")),
    )
    .await?;

    state.events.publish(
        &auth.org_id,
        "secret.updated",
        format!("Updated vault:{path}"),
        Some(format!("project:{id} v{version}")),
        None,
        None,
        None,
    );

    let actor_label = user_display_label(&state, &auth.user_id).await;

    Ok(Json(ProjectSecretMeta {
        path,
        version,
        created_by: Some(actor_label),
        updated_at: ts,
        referenced_by,
        needs_restart: marked_running_apps > 0,
    }))
}

/// Delete a vault secret.
#[utoipa::path(delete, path = "/api/v1/projects/{id}/secrets/{*path}", tag = "secrets",
    params(("id" = String, Path), ("path" = String, Path)),
    responses((status = 204), (status = 404, body = ErrorBody)))]
async fn delete_secret(
    State(state): State<AppState>,
    auth: Auth<Developer>,
    Path((id, raw_path)): Path<(String, String)>,
) -> ApiResult<StatusCode> {
    require_project(&state, &auth.org_id, &id).await?;
    let path = validate_secret_path(&raw_path)?;
    let n = sqlx::query("DELETE FROM project_secrets WHERE project_id = ? AND path = ?")
        .bind(&id)
        .bind(&path)
        .execute(&state.db)
        .await?
        .rows_affected();
    if n == 0 {
        return Err(ApiError::NotFound("secret"));
    }
    auth.audit(
        &state,
        "secret.delete",
        Some(&id),
        Some(&format!("vault:{path}")),
    )
    .await?;
    state.events.publish(
        &auth.org_id,
        "secret.updated",
        format!("Deleted vault:{path}"),
        Some(format!("project:{id}")),
        None,
        None,
        None,
    );
    Ok(StatusCode::NO_CONTENT)
}

/// Audited, interactive, admin-only secret reveal.
#[utoipa::path(post, path = "/api/v1/projects/{id}/secrets/reveal/{*path}", tag = "secrets",
    params(("id" = String, Path), ("path" = String, Path)),
    responses((status = 200, body = RevealedSecret), (status = 403, body = ErrorBody), (status = 404, body = ErrorBody)))]
async fn reveal_secret(
    State(state): State<AppState>,
    auth: Auth<Admin>,
    Path((id, raw_path)): Path<(String, String)>,
) -> ApiResult<Json<RevealedSecret>> {
    auth.require_interactive("reveal vault secrets from the dashboard or Hoplet Desktop")?;
    require_project(&state, &auth.org_id, &id).await?;
    let path = validate_secret_path(&raw_path)?;
    let row = sqlx::query(
        "SELECT value_enc, version FROM project_secrets WHERE project_id = ? AND path = ?",
    )
    .bind(&id)
    .bind(&path)
    .fetch_optional(&state.db)
    .await?
    .ok_or(ApiError::NotFound("secret"))?;

    let enc: String = row.get("value_enc");
    let version: i64 = row.get("version");
    let value = state.vault.decrypt(&enc).map_err(ApiError::Internal)?;
    auth.audit(
        &state,
        "secret.reveal",
        Some(&id),
        Some(&format!("vault:{path}")),
    )
    .await?;
    Ok(Json(RevealedSecret {
        path,
        value,
        version,
    }))
}

#[cfg(test)]
mod m09_regression_tests {
    use std::sync::Arc;

    use axum::http::{Method, StatusCode};
    use serde_json::{Value, json};
    use tokio::net::TcpListener;

    use crate::{
        proxy::Proxy,
        runtime::{
            BuildSpec, ContainerSpec, ContainerState, EngineInfo, ExecOutcome, Health, LogOptions,
            LogSink, LogStream, PlanSpec, Runtime, Shell, Started, Usage,
        },
        state::{AppState, Config, RuntimeCaches},
    };

    struct TestRuntime;
    #[async_trait::async_trait]
    impl Runtime for TestRuntime {
        async fn info(&self) -> anyhow::Result<EngineInfo> {
            Ok(EngineInfo {
                name: "docker".into(),
                version: "27.0".into(),
            })
        }
        async fn pull(&self, _: &str, _: &LogSink) -> anyhow::Result<()> {
            Ok(())
        }
        async fn build(&self, _: BuildSpec, _: &LogSink) -> anyhow::Result<()> {
            Ok(())
        }
        async fn build_plan(&self, _: PlanSpec, _: &LogSink) -> anyhow::Result<()> {
            Ok(())
        }
        async fn run(&self, _: &ContainerSpec) -> anyhow::Result<Started> {
            Ok(Started {
                id: "c1".into(),
                host_port: 9001,
            })
        }
        async fn state(&self, _: &str) -> anyhow::Result<ContainerState> {
            Ok(ContainerState::Running)
        }
        async fn health(&self, _: &str) -> anyhow::Result<Option<Health>> {
            Ok(Some(Health {
                previous_uptime_secs: None,
                state: ContainerState::Running,
                restart_count: 0,
                oom_killed: false,
                exit_code: None,
                host_port: Some(9001),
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
        fn logs_with(&self, _: &str, _: LogOptions) -> LogStream {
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
        async fn shell(&self, _: &str, _: u16, _: u16) -> anyhow::Result<Shell> {
            anyhow::bail!("no")
        }
        async fn image_id(&self, _: &str) -> anyhow::Result<Option<String>> {
            Ok(Some("sha256:abc".into()))
        }
        async fn usage(&self, _: &str) -> anyhow::Result<Option<Usage>> {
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
        ) -> anyhow::Result<ExecOutcome> {
            Ok(ExecOutcome {
                exit_code: Some(0),
                stderr: String::new(),
            })
        }
    }

    struct TestProxy;
    #[async_trait::async_trait]
    impl Proxy for TestProxy {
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

    async fn call(
        base: &str,
        method: Method,
        uri: &str,
        token: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let client = reqwest::Client::new();
        let mut req = client
            .request(method, format!("{base}{uri}"))
            .bearer_auth(token);
        if let Some(b) = body {
            req = req.json(&b);
        }
        let resp = req.send().await.unwrap();
        let status = resp.status();
        let val = resp.json().await.unwrap_or(Value::Null);
        (status, val)
    }

    #[tokio::test]
    async fn m09_env_vault_spec_concurrency_rbac_and_sse_regressions() {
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
            config: Arc::new(Config {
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
            runtime: Arc::new(TestRuntime),
            proxy: Arc::new(TestProxy),
            deploys: Arc::new(crate::deploy::Deployer::new().unwrap()),
            access: crate::access::DashboardAccess::default(),
            caches: Arc::new(RuntimeCaches::default()),
            events: Arc::new(crate::events::EventBus::new()),
            idle: Arc::new(crate::activator::IdleTracker::default()),
        };

        let owner_dev_tok = "hoplet_m09_owner_device_token_111111";
        let dev_api_tok = "hoplet_m09_dev_api_token_222222";
        let dev_device_tok = "hoplet_m09_dev_device_token_333333";
        let viewer_tok = "hoplet_m09_viewer_token_444444";

        sqlx::query("INSERT INTO organizations (id, name, slug) VALUES ('org1', 'Acme', 'acme')")
            .execute(&db)
            .await
            .unwrap();
        sqlx::query("INSERT INTO users (id, email, name, password_hash) VALUES ('u_owner', 'owner@example.test', 'Alice Owner', 'x')")
            .execute(&db).await.unwrap();
        sqlx::query("INSERT INTO users (id, email, name, password_hash) VALUES ('u_dev', 'dev@example.test', 'Bob Dev', 'x')")
            .execute(&db).await.unwrap();
        sqlx::query("INSERT INTO users (id, email, name, password_hash) VALUES ('u_view', 'viewer@example.test', 'Cara Viewer', 'x')")
            .execute(&db).await.unwrap();
        sqlx::query(
            "INSERT INTO memberships (org_id, user_id, role) VALUES ('org1', 'u_owner', 'owner')",
        )
        .execute(&db)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO memberships (org_id, user_id, role) VALUES ('org1', 'u_dev', 'developer')",
        )
        .execute(&db)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO memberships (org_id, user_id, role) VALUES ('org1', 'u_view', 'viewer')",
        )
        .execute(&db)
        .await
        .unwrap();

        for (id, uid, tok, role, kind) in [
            ("t_owner", "u_owner", owner_dev_tok, "owner", "device"),
            ("t_dev_api", "u_dev", dev_api_tok, "developer", "api"),
            ("t_dev_dev", "u_dev", dev_device_tok, "developer", "device"),
            ("t_view", "u_view", viewer_tok, "viewer", "device"),
        ] {
            sqlx::query(
                "INSERT INTO api_tokens (id, org_id, user_id, name, token_hash, prefix, role, kind, created_at)
                 VALUES (?, 'org1', ?, ?, ?, 'hoplet_m0', ?, ?, '2026-12-12T00:00:00Z')",
            )
            .bind(id)
            .bind(uid)
            .bind(id)
            .bind(crate::crypto::hash_token(tok))
            .bind(role)
            .bind(kind)
            .execute(&db)
            .await
            .unwrap();
        }

        sqlx::query(
            "INSERT INTO projects (id, org_id, name, slug, description, created_at)
             VALUES ('p1', 'org1', 'Acme', 'acme', '', '2026-12-12T00:00:00Z')",
        )
        .execute(&db)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO apps (id, org_id, project_id, name, slug, source_kind, image, port, status, webhook_secret, created_at, updated_at)
             VALUES ('a1', 'org1', 'p1', 'api', 'api', 'image', 'nginx:alpine', 8080, 'running', 'wh', '2026-12-12T00:00:00Z', '2026-12-12T00:00:00Z')",
        )
        .execute(&db)
        .await
        .unwrap();

        let router = crate::routes::app(state.clone());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base = format!("http://{addr}");
        let srv = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .await;
        });

        // P0-2 + P0-4 + P1-11: Set secret containing `${`, app-local secret, and plain CONSOLE_ONLY var.
        let (st, _) = call(
            &base,
            Method::PUT,
            "/api/v1/apps/a1/env",
            dev_device_tok,
            Some(json!({ "key": "WEBHOOK_SECRET", "value": "whsec_${synthetic_leak_123}", "is_secret": true })),
        )
        .await;
        assert_eq!(st, StatusCode::OK);

        let (st, _) = call(
            &base,
            Method::PUT,
            "/api/v1/apps/a1/env",
            dev_device_tok,
            Some(json!({ "key": "PLAIN_SECRET", "value": "synthetic_app_local_secret", "is_secret": true })),
        )
        .await;
        assert_eq!(st, StatusCode::OK);

        let (st, _) = call(
            &base,
            Method::PUT,
            "/api/v1/apps/a1/env",
            dev_device_tok,
            Some(json!({ "key": "CONSOLE_ONLY", "value": "visible_val", "is_secret": false })),
        )
        .await;
        assert_eq!(st, StatusCode::OK);

        // P1-11: Running app must be marked secrets_restart_needed = 1 after env edit.
        let dirty: i64 =
            sqlx::query_scalar("SELECT secrets_restart_needed FROM apps WHERE id = 'a1'")
                .fetch_one(&db)
                .await
                .unwrap();
        assert_eq!(dirty, 1);

        // P0-2: Viewer reading spec must NEVER see `${`-containing secret or unbacked vault:prod/* ref!
        let (st, spec_head) = call(
            &base,
            Method::GET,
            "/api/v1/projects/p1/spec",
            viewer_tok,
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let source_text = spec_head["source_text"].as_str().unwrap_or("");
        assert!(
            !source_text.contains("synthetic_leak_123"),
            "P0-2 leak in source_text: {source_text}"
        );
        assert!(
            !source_text.contains("vault:prod/plain_secret"),
            "P0-4 phantom vault ref: {source_text}"
        );
        assert!(
            !source_text.contains("vault:prod/webhook_secret"),
            "P0-4 phantom vault ref: {source_text}"
        );
        assert!(
            source_text.contains("CONSOLE_ONLY"),
            "P0-4 CONSOLE_ONLY must be recorded in spec head: {source_text}"
        );

        // P0-4: Planning the synthesized spec + adding a new var succeeds with 0 errors and preserves app-local secrets on apply!
        let mut proposed = spec_head["spec"].clone();
        proposed["services"]["api"]["env"]["DECLARED_NEW"] = json!("from_spec");
        proposed["services"]["api"]["env"]["VAULT_SPACED"] = json!(" vault:prod/stripe_key ");
        // Create backing vault secret first + check P2-4 display name & P1-5 needs_restart=false when unused!
        let (st, created_sec) = call(
            &base,
            Method::PUT,
            "/api/v1/projects/p1/secrets/prod/stripe_key",
            owner_dev_tok,
            Some(json!({ "value": "synthetic_v1" })),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(created_sec["version"], 1);
        assert_eq!(created_sec["created_by"], "Alice Owner");
        assert_eq!(created_sec["needs_restart"], false);

        // P2-5: Case-sensitive contract preserved (`PROD/STRIPE_KEY` is distinct from `prod/stripe_key`).
        let (st, upper_sec) = call(
            &base,
            Method::PUT,
            "/api/v1/projects/p1/secrets/PROD/STRIPE_KEY",
            owner_dev_tok,
            Some(json!({ "value": "synthetic_upper" })),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(upper_sec["path"], "PROD/STRIPE_KEY");
        assert_eq!(upper_sec["version"], 1);

        let (st, plan) = call(
            &base,
            Method::POST,
            "/api/v1/projects/p1/spec/plan",
            owner_dev_tok,
            Some(json!({ "spec": proposed })),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "plan failed: {plan}");
        assert_eq!(
            plan["errors"].as_array().unwrap().len(),
            0,
            "unexpected plan errors: {plan}"
        );

        let plan_id = plan["id"].as_str().unwrap();
        let expected_head = spec_head["revision"].as_i64().unwrap();
        let (st, applied) = call(
            &base,
            Method::POST,
            "/api/v1/projects/p1/spec/apply",
            owner_dev_tok,
            Some(json!({ "plan_id": plan_id, "expected_head": expected_head })),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "apply failed: {applied}");

        // Verify app-local secrets survived spec/apply AND trimmed vault ref stored with is_secret = 1!
        let (st, env_list) = call(
            &base,
            Method::GET,
            "/api/v1/apps/a1/env",
            dev_device_tok,
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let vars = env_list.as_array().unwrap();
        assert!(
            vars.iter()
                .any(|v| v["key"] == "WEBHOOK_SECRET" && v["is_secret"] == true)
        );
        assert!(
            vars.iter()
                .any(|v| v["key"] == "PLAIN_SECRET" && v["is_secret"] == true)
        );
        assert!(
            vars.iter()
                .any(|v| v["key"] == "CONSOLE_ONLY" && v["value"] == "visible_val")
        );
        assert!(
            vars.iter()
                .any(|v| v["key"] == "VAULT_SPACED" && v["is_secret"] == true)
        );

        // P1-6: reveal_env rejects non-interactive `api` developer token with 403, accepts `device` developer token with 200!
        let (st, _) = call(
            &base,
            Method::POST,
            "/api/v1/apps/a1/env/PLAIN_SECRET/reveal",
            dev_api_tok,
            None,
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);
        let (st, rev) = call(
            &base,
            Method::POST,
            "/api/v1/apps/a1/env/PLAIN_SECRET/reveal",
            dev_device_tok,
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(rev["value"], "synthetic_app_local_secret");

        // P1-5: 8 concurrent rotations produce strictly monotonic versions 2..=9 (final version 9),
        // referenced_by includes `api`, and needs_restart is true for referenced running app.
        let mut futs = Vec::new();
        for i in 0..8 {
            let b = base.clone();
            futs.push(tokio::spawn(async move {
                call(
                    &b,
                    Method::PUT,
                    "/api/v1/projects/p1/secrets/prod/stripe_key",
                    owner_dev_tok,
                    Some(json!({ "value": format!("synthetic_rot_{i}") })),
                )
                .await
            }));
        }
        let mut versions = Vec::new();
        for f in futs {
            let (st, body) = f.await.unwrap();
            assert_eq!(st, StatusCode::OK);
            assert_eq!(body["needs_restart"], true);
            assert!(
                body["referenced_by"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|s| s == "api")
            );
            versions.push(body["version"].as_i64().unwrap());
        }
        versions.sort();
        assert_eq!(versions, vec![2, 3, 4, 5, 6, 7, 8, 9]);

        // P1-5: Rotating unreferenced secret `PROD/STRIPE_KEY` reports needs_restart == false!
        let (st, unref_rot) = call(
            &base,
            Method::PUT,
            "/api/v1/projects/p1/secrets/PROD/STRIPE_KEY",
            owner_dev_tok,
            Some(json!({ "value": "synthetic_upper_v2" })),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(unref_rot["version"], 2);
        assert_eq!(unref_rot["needs_restart"], false);

        // P1-7: EventBus recorded env.updated and secret.updated events with zero secret values!
        let events = state.events.since("org1", 0);
        assert!(
            events
                .iter()
                .any(|e| e.kind == "env.updated" && e.app_id.as_deref() == Some("a1"))
        );
        assert!(events.iter().any(|e| e.kind == "secret.updated"));
        for ev in &events {
            let blob = serde_json::to_string(ev).unwrap();
            assert!(!blob.contains("synthetic_leak_123"));
            assert!(!blob.contains("synthetic_app_local_secret"));
            assert!(!blob.contains("synthetic_rot_"));
        }

        srv.abort();
    }
}
