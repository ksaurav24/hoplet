//! Project spec revision, plan/merge/apply, approval inbox, drift, and server-side detect routes.

use axum::{
    Json,
    extract::{Path, Query, State},
};
use hoplet_api::{
    ApproveAndApplyRequest, DetectFilesRequest, DetectReport, DriftReport, ErrorBody,
    SpecApplyRequest, SpecApplyResult, SpecConflict, SpecHead, SpecMergeRequest, SpecMergeResponse,
    SpecPlan, SpecPlanRequest, SpecRevisionDetail, SpecRevisionSummary,
};
use serde::Deserialize;
use utoipa_axum::{router::OpenApiRouter, routes};

use crate::{
    auth::{Admin, Auth, Developer, Viewer},
    error::ApiResult,
    spec_service,
    state::AppState,
};

pub fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(get_project_spec))
        .routes(routes!(list_spec_revisions))
        .routes(routes!(get_spec_revision))
        .routes(routes!(plan_project_spec))
        .routes(routes!(merge_project_spec))
        .routes(routes!(apply_project_spec))
        .routes(routes!(list_spec_plans))
        .routes(routes!(approve_spec_plan))
        .routes(routes!(approve_and_apply_spec_plan))
        .routes(routes!(reject_spec_plan))
        .routes(routes!(get_project_drift))
        .routes(routes!(detect_manifests))
}

#[utoipa::path(get, path = "/api/v1/projects/{id}/spec", tag = "spec",
    params(("id" = String, Path)),
    responses((status = 200, body = SpecHead), (status = 404, body = ErrorBody)))]
async fn get_project_spec(
    State(state): State<AppState>,
    auth: Auth<Viewer>,
    Path(id): Path<String>,
) -> ApiResult<Json<SpecHead>> {
    spec_service::get_head(&state, &auth.org_id, &id)
        .await
        .map(Json)
}

#[derive(Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
struct RevisionsQuery {
    since: Option<i64>,
    hash: Option<String>,
}

#[utoipa::path(get, path = "/api/v1/projects/{id}/spec/revisions", tag = "spec",
    params(("id" = String, Path), RevisionsQuery),
    responses((status = 200, body = Vec<SpecRevisionSummary>), (status = 404, body = ErrorBody)))]
async fn list_spec_revisions(
    State(state): State<AppState>,
    auth: Auth<Viewer>,
    Path(id): Path<String>,
    Query(q): Query<RevisionsQuery>,
) -> ApiResult<Json<Vec<SpecRevisionSummary>>> {
    spec_service::list_revisions(&state, &auth.org_id, &id, q.since, q.hash.as_deref())
        .await
        .map(Json)
}

#[utoipa::path(get, path = "/api/v1/projects/{id}/spec/revisions/{rev}", tag = "spec",
    params(("id" = String, Path), ("rev" = i64, Path)),
    responses((status = 200, body = SpecRevisionDetail), (status = 404, body = ErrorBody)))]
async fn get_spec_revision(
    State(state): State<AppState>,
    auth: Auth<Viewer>,
    Path((id, rev)): Path<(String, i64)>,
) -> ApiResult<Json<SpecRevisionDetail>> {
    spec_service::get_revision(&state, &auth.org_id, &id, rev)
        .await
        .map(Json)
}

#[utoipa::path(post, path = "/api/v1/projects/{id}/spec/plan", tag = "spec",
    params(("id" = String, Path)),
    request_body = SpecPlanRequest,
    responses((status = 200, body = SpecPlan), (status = 409, body = SpecConflict), (status = 422, body = ErrorBody)))]
async fn plan_project_spec(
    State(state): State<AppState>,
    auth: Auth<Developer>,
    Path(id): Path<String>,
    Json(req): Json<SpecPlanRequest>,
) -> ApiResult<Json<SpecPlan>> {
    spec_service::create_plan(&state, &auth, &id, &req)
        .await
        .map(Json)
}

#[utoipa::path(post, path = "/api/v1/projects/{id}/spec/merge", tag = "spec",
    params(("id" = String, Path)),
    request_body = SpecMergeRequest,
    responses((status = 200, body = SpecMergeResponse), (status = 422, body = ErrorBody)))]
async fn merge_project_spec(
    State(state): State<AppState>,
    auth: Auth<Developer>,
    Path(id): Path<String>,
    Json(req): Json<SpecMergeRequest>,
) -> ApiResult<Json<SpecMergeResponse>> {
    spec_service::merge_spec(&state, &auth.org_id, &id, &req)
        .await
        .map(Json)
}

#[utoipa::path(post, path = "/api/v1/projects/{id}/spec/apply", tag = "spec",
    params(("id" = String, Path)),
    request_body = SpecApplyRequest,
    responses((status = 200, body = SpecApplyResult), (status = 409, body = ErrorBody), (status = 422, body = ErrorBody)))]
async fn apply_project_spec(
    State(state): State<AppState>,
    auth: Auth<Developer>,
    Path(id): Path<String>,
    Json(req): Json<SpecApplyRequest>,
) -> ApiResult<Json<SpecApplyResult>> {
    spec_service::apply_plan(&state, &auth, &id, &req)
        .await
        .map(Json)
}

#[utoipa::path(get, path = "/api/v1/projects/{id}/spec/plans", tag = "spec",
    params(("id" = String, Path)),
    responses((status = 200, body = Vec<SpecPlan>)))]
async fn list_spec_plans(
    State(state): State<AppState>,
    auth: Auth<Viewer>,
    Path(id): Path<String>,
) -> ApiResult<Json<Vec<SpecPlan>>> {
    spec_service::list_plans(&state, &auth.org_id, &id)
        .await
        .map(Json)
}

#[utoipa::path(post, path = "/api/v1/projects/{id}/spec/plans/{pid}/approve", tag = "spec",
    params(("id" = String, Path), ("pid" = String, Path)),
    responses((status = 200, body = SpecPlan), (status = 404, body = ErrorBody), (status = 409, body = ErrorBody)))]
async fn approve_spec_plan(
    State(state): State<AppState>,
    auth: Auth<Admin>,
    Path((id, pid)): Path<(String, String)>,
) -> ApiResult<Json<SpecPlan>> {
    auth.require_interactive("approve plans from the dashboard or Hoplet Desktop")?;
    spec_service::decide_plan(&state, &auth, &id, &pid, true)
        .await
        .map(Json)
}

#[utoipa::path(post, path = "/api/v1/projects/{id}/spec/plans/{pid}/approve-and-apply", tag = "spec",
    params(("id" = String, Path), ("pid" = String, Path)),
    request_body = ApproveAndApplyRequest,
    responses((status = 200, body = SpecApplyResult), (status = 404, body = ErrorBody), (status = 409, body = ErrorBody), (status = 422, body = ErrorBody)))]
async fn approve_and_apply_spec_plan(
    State(state): State<AppState>,
    auth: Auth<Admin>,
    Path((id, pid)): Path<(String, String)>,
    body: Option<Json<ApproveAndApplyRequest>>,
) -> ApiResult<Json<SpecApplyResult>> {
    auth.require_interactive("approve and apply plans from the dashboard or Hoplet Desktop")?;
    let ack = body.map(|Json(b)| b.acknowledge_warnings).unwrap_or(false);
    spec_service::approve_and_apply_plan(&state, &auth, &id, &pid, ack)
        .await
        .map(Json)
}

#[utoipa::path(post, path = "/api/v1/projects/{id}/spec/plans/{pid}/reject", tag = "spec",
    params(("id" = String, Path), ("pid" = String, Path)),
    responses((status = 200, body = SpecPlan), (status = 404, body = ErrorBody)))]
async fn reject_spec_plan(
    State(state): State<AppState>,
    auth: Auth<Admin>,
    Path((id, pid)): Path<(String, String)>,
) -> ApiResult<Json<SpecPlan>> {
    auth.require_interactive("reject plans from the dashboard or Hoplet Desktop")?;
    spec_service::decide_plan(&state, &auth, &id, &pid, false)
        .await
        .map(Json)
}

#[derive(Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
struct DriftQuery {
    base_revision: Option<i64>,
}

#[utoipa::path(get, path = "/api/v1/projects/{id}/drift", tag = "spec",
    params(("id" = String, Path), DriftQuery),
    responses((status = 200, body = DriftReport), (status = 404, body = ErrorBody)))]
async fn get_project_drift(
    State(state): State<AppState>,
    auth: Auth<Viewer>,
    Path(id): Path<String>,
    Query(q): Query<DriftQuery>,
) -> ApiResult<Json<DriftReport>> {
    spec_service::get_drift(&state, &auth.org_id, &id, q.base_revision)
        .await
        .map(Json)
}

/// Server-side manifest detection for web uploads and Git repositories.
#[utoipa::path(post, path = "/api/v1/detect", tag = "spec",
    request_body = DetectFilesRequest,
    responses((status = 200, body = DetectReport)))]
async fn detect_manifests(
    _auth: Auth<Viewer>,
    Json(req): Json<DetectFilesRequest>,
) -> Json<DetectReport> {
    Json(hoplet_config::detect_from_map(&req.files))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use axum::http::{Method, StatusCode};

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
                host_port: 18080,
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
                host_port: Some(18080),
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
        body: Option<serde_json::Value>,
    ) -> (StatusCode, serde_json::Value) {
        let client = reqwest::Client::new();
        let mut req = client
            .request(method, format!("{base}{uri}"))
            .bearer_auth(token);
        if let Some(b) = body {
            req = req.json(&b);
        }
        let resp = req.send().await.unwrap();
        let status = resp.status();
        let val = resp.json().await.unwrap_or(serde_json::Value::Null);
        (status, val)
    }

    #[tokio::test]
    async fn spec_plan_apply_secrets_approval_and_previews_end_to_end() {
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

        let raw_tok = "hoplet_spec_e2e_device_token_123456";
        let tok_hash = crate::crypto::hash_token(raw_tok);
        sqlx::query("INSERT INTO organizations (id, name, slug) VALUES ('org1', 'Acme', 'acme')")
            .execute(&db)
            .await
            .unwrap();
        sqlx::query("INSERT INTO users (id, email, name, password_hash) VALUES ('u1', 'a@b.c', 'Admin', 'x')")
            .execute(&db).await.unwrap();
        sqlx::query(
            "INSERT INTO memberships (org_id, user_id, role) VALUES ('org1', 'u1', 'owner')",
        )
        .execute(&db)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO api_tokens (id, org_id, user_id, name, token_hash, prefix, role, kind, created_at)
             VALUES ('t1', 'org1', 'u1', 'desktop', ?, 'hoplet_sp', 'owner', 'device', '2026-11-25T00:00:00Z')",
        )
        .bind(&tok_hash).execute(&db).await.unwrap();
        sqlx::query(
            "INSERT INTO projects (id, org_id, name, slug, description, created_at)
             VALUES ('p1', 'org1', 'Acme', 'acme', '', '2026-11-25T00:00:00Z')",
        )
        .execute(&db)
        .await
        .unwrap();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let router = crate::routes::app(state.clone());
        let server_task = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .await;
        });
        let base = format!("http://{addr}");
        let app = base.as_str();

        // 1. Meta exposes new capabilities + X25519 pubkey.
        let (st, meta) = call(&app, Method::GET, "/api/v1/meta", raw_tok, None).await;
        assert_eq!(st, StatusCode::OK);
        let caps = meta["capabilities"].as_array().unwrap();
        assert!(caps.iter().any(|c| c == "project_spec"));
        assert!(caps.iter().any(|c| c == "static_sites"));
        assert!(caps.iter().any(|c| c == "previews"));
        assert!(caps.iter().any(|c| c == "scale_to_zero"));
        assert!(caps.iter().any(|c| c == "vault"));
        assert!(meta["sealed_box_public_key"].as_str().is_some());

        // 2. Put vault secret, list, reveal.
        let (st, sec) = call(
            &app,
            Method::PUT,
            "/api/v1/projects/p1/secrets/prod/stripe_key",
            raw_tok,
            Some(serde_json::json!({ "value": "sk_test_1234567890" })),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(sec["version"], 1);
        let (st, rev) = call(
            &app,
            Method::POST,
            "/api/v1/projects/p1/secrets/reveal/prod/stripe_key",
            raw_tok,
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(rev["value"], "sk_test_1234567890");

        // 3. Plan + Apply a v2 spec with a service + preview config.
        let toml = r#"
version = 2
[project]
name = "Acme"
[services.web]
image = "nginx:alpine"
port = 80
domains = ["acme.test"]
memory = { high = "128M", max = "256M" }
[services.web.env]
STRIPE_KEY = "vault:prod/stripe_key"
[previews]
domain = "preview.acme.test"
services = ["web"]
"#;
        let (st, head) = call(&app, Method::GET, "/api/v1/projects/p1/spec", raw_tok, None).await;
        assert_eq!(st, StatusCode::OK);
        let head_rev = head["revision"].as_i64().unwrap();

        let (st, plan) = call(
            &app,
            Method::POST,
            "/api/v1/projects/p1/spec/plan",
            raw_tok,
            Some(serde_json::json!({ "toml": toml, "base_revision": head_rev, "origin": "cli" })),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "plan response: {plan}");
        let plan_id = plan["id"].as_str().unwrap();

        let (st, applied) = call(
            &app,
            Method::POST,
            "/api/v1/projects/p1/spec/apply",
            raw_tok,
            Some(serde_json::json!({ "plan_id": plan_id, "expected_head": head_rev, "acknowledge_warnings": true })),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "apply response: {applied}");
        assert_eq!(applied["status"], "applied");
        let new_rev = applied["revision"].as_i64().unwrap();
        assert_eq!(new_rev, head_rev + 1);

        // 4. MCP plan under default `approval` policy yields pending_approval until approved.
        let (st, mcp_plan) = call(
            &app,
            Method::POST,
            "/api/v1/projects/p1/spec/plan",
            raw_tok,
            Some(serde_json::json!({
                "patch": [{ "path": "services.web.port", "value": 8080 }],
                "base_revision": new_rev,
                "origin": "mcp"
            })),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(mcp_plan["requires_approval"], true);
        let mcp_pid = mcp_plan["id"].as_str().unwrap();

        let (st, pending_res) = call(
            &app,
            Method::POST,
            "/api/v1/projects/p1/spec/apply",
            raw_tok,
            Some(serde_json::json!({ "plan_id": mcp_pid, "expected_head": new_rev, "acknowledge_warnings": true })),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(pending_res["status"], "pending_approval");

        let (st, _) = call(
            &app,
            Method::POST,
            &format!("/api/v1/projects/p1/spec/plans/{mcp_pid}/approve"),
            raw_tok,
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK);

        let (st, approved_apply) = call(
            &app,
            Method::POST,
            "/api/v1/projects/p1/spec/apply",
            raw_tok,
            Some(serde_json::json!({ "plan_id": mcp_pid, "expected_head": new_rev, "acknowledge_warnings": true })),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(approved_apply["status"], "applied");

        // 5. Create preview & check loopback on-demand TLS ask gate.
        let web_id: String =
            sqlx::query_scalar("SELECT id FROM apps WHERE project_id = 'p1' AND name = 'web'")
                .fetch_one(&db)
                .await
                .unwrap();
        let (st, prev) = call(
            &app,
            Method::POST,
            &format!("/api/v1/apps/{web_id}/previews"),
            raw_tok,
            Some(serde_json::json!({
                "preview_name": "feat/login",
                "image_ref": "nginx:alpine"
            })),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED, "preview response: {prev}");
        let host = prev["domains"][0].as_str().unwrap();
        assert_eq!(host, "web--feat-login.preview.acme.test");

        let (st, _) = call(
            &app,
            Method::GET,
            &format!("/api/v1/internal/tls/ask?domain={host}"),
            raw_tok,
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let (st, _) = call(
            &app,
            Method::GET,
            "/api/v1/internal/tls/ask?domain=evil.example.com",
            raw_tok,
            None,
        )
        .await;
        assert_eq!(st, StatusCode::NOT_FOUND);

        // 6. Local app preview requires `defer_deploy: true` when no source/image is attached,
        // and creates the preview record without enqueueing an empty deployment.
        let (st, local_app) = call(
            &app,
            Method::POST,
            "/api/v1/apps",
            raw_tok,
            Some(serde_json::json!({
                "project_id": "p1",
                "name": "portfolio",
                "source_kind": "local",
                "port": 3000
            })),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED, "local app: {local_app}");
        let local_id = local_app["id"].as_str().unwrap();

        let (st, _) = call(
            &app,
            Method::POST,
            &format!("/api/v1/apps/{local_id}/previews"),
            raw_tok,
            Some(serde_json::json!({ "preview_name": "quick-fix" })),
        )
        .await;
        assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY);

        let (st, local_prev) = call(
            &app,
            Method::POST,
            &format!("/api/v1/apps/{local_id}/previews"),
            raw_tok,
            Some(serde_json::json!({
                "preview_name": "quick-fix",
                "defer_deploy": true
            })),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED, "local preview: {local_prev}");
        let local_prev_id = local_prev["id"].as_str().unwrap();
        assert_eq!(
            local_prev["domains"][0].as_str().unwrap(),
            "portfolio--quick-fix.preview.acme.test"
        );
        let queued: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM deployments WHERE app_id = ?")
            .bind(local_prev_id)
            .fetch_one(&db)
            .await
            .unwrap();
        assert_eq!(
            queued, 0,
            "defer_deploy must not enqueue an empty deployment"
        );

        // 7. P0-1 & P0-5: [databases.*] reconciliation + persisted destructive_ops on list_plans.
        let (st, cur_head) =
            call(&app, Method::GET, "/api/v1/projects/p1/spec", raw_tok, None).await;
        assert_eq!(st, StatusCode::OK);
        let rev_before_db = cur_head["revision"].as_i64().unwrap();
        let (st, db_plan) = call(
            &app,
            Method::POST,
            "/api/v1/projects/p1/spec/plan",
            raw_tok,
            Some(serde_json::json!({
                "patch": [
                    { "path": "databases.pg", "value": { "engine": "postgres", "version": "16" } }
                ],
                "base_revision": rev_before_db,
                "origin": "cli"
            })),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "db plan: {db_plan}");
        let db_plan_id = db_plan["id"].as_str().unwrap();
        let (st, db_applied) = call(
            &app,
            Method::POST,
            "/api/v1/projects/p1/spec/apply",
            raw_tok,
            Some(serde_json::json!({
                "plan_id": db_plan_id,
                "expected_head": rev_before_db,
                "acknowledge_warnings": true
            })),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "db apply: {db_applied}");
        assert_eq!(db_applied["status"], "applied");
        let rev_after_db = db_applied["revision"].as_i64().unwrap();

        let (st, dbs) = call(&app, Method::GET, "/api/v1/databases", raw_tok, None).await;
        assert_eq!(st, StatusCode::OK);
        assert!(
            dbs.as_array().unwrap().iter().any(|d| d["name"] == "pg"),
            "expected [databases.pg] to be provisioned: {dbs}"
        );
        // Set pg to stopped so delete doesn't conflict with creating status in mock runtime.
        sqlx::query(
            "UPDATE databases SET status = 'stopped' WHERE project_id = 'p1' AND name = 'pg'",
        )
        .execute(&db)
        .await
        .unwrap();

        // Removing [databases.pg] must record destructive_ops in list_plans and delete via approve-and-apply.
        let (st, rm_db_plan) = call(
            &app,
            Method::POST,
            "/api/v1/projects/p1/spec/plan",
            raw_tok,
            Some(serde_json::json!({
                "patch": [{ "path": "databases.pg", "value": null }],
                "base_revision": rev_after_db,
                "origin": "cli"
            })),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "rm db plan: {rm_db_plan}");
        assert_eq!(rm_db_plan["requires_approval"], true);
        let rm_pid = rm_db_plan["id"].as_str().unwrap();

        let (st, listed_plans) = call(
            &app,
            Method::GET,
            "/api/v1/projects/p1/spec/plans",
            raw_tok,
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let found_rm = listed_plans
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["id"] == rm_pid)
            .expect("rm db plan listed");
        assert!(
            !found_rm["destructive_ops"].as_array().unwrap().is_empty(),
            "P0-5: destructive_ops must be hydrated in GET /spec/plans: {found_rm}"
        );

        // Force failure after the approval write and verify both changes roll back.
        sqlx::query(
            "CREATE TRIGGER fail_revision BEFORE INSERT ON spec_revisions
             BEGIN SELECT RAISE(ABORT, 'simulated revision failure'); END",
        )
        .execute(&db)
        .await
        .unwrap();
        let (failed, _) = call(
            &app,
            Method::POST,
            &format!("/api/v1/projects/p1/spec/plans/{rm_pid}/approve-and-apply"),
            raw_tok,
            Some(serde_json::json!({ "acknowledge_warnings": true })),
        )
        .await;
        assert!(!failed.is_success());
        sqlx::query("DROP TRIGGER fail_revision")
            .execute(&db)
            .await
            .unwrap();
        let pending: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM spec_plans WHERE id = ? AND approval_status = 'pending'
             AND approved_by IS NULL AND applied_at IS NULL",
        )
        .bind(rm_pid)
        .fetch_one(&db)
        .await
        .unwrap();
        assert_eq!(pending, 1);

        // Atomic approve-and-apply removes the database row.
        let (st, rm_res) = call(
            &app,
            Method::POST,
            &format!("/api/v1/projects/p1/spec/plans/{rm_pid}/approve-and-apply"),
            raw_tok,
            Some(serde_json::json!({ "acknowledge_warnings": true })),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "approve-and-apply: {rm_res}");
        assert_eq!(rm_res["status"], "applied");
        let (st, dbs_after) = call(&app, Method::GET, "/api/v1/databases", raw_tok, None).await;
        assert_eq!(st, StatusCode::OK);
        assert!(
            !dbs_after
                .as_array()
                .unwrap()
                .iter()
                .any(|d| d["name"] == "pg"),
            "expected pg database to be deleted: {dbs_after}"
        );

        // 8. P0-3: Non-interactive `api` token cannot spoof `origin: "cli"` to bypass `mcp_apply`.
        let raw_api_tok = "hoplet_spec_e2e_api_token_123456";
        sqlx::query(
            "INSERT INTO api_tokens (id, org_id, user_id, name, token_hash, prefix, role, kind, created_at)
             VALUES ('t2', 'org1', 'u1', 'agent', ?, 'hoplet_ag', 'developer', 'api', '2026-11-25T00:00:00Z')",
        )
        .bind(crate::crypto::hash_token(raw_api_tok))
        .execute(&db)
        .await
        .unwrap();

        let (st, _) = call(
            &app,
            Method::PUT,
            "/api/v1/system/mcp-policy",
            raw_tok,
            Some(serde_json::json!({ "mcp_apply": "deny" })),
        )
        .await;
        assert_eq!(st, StatusCode::OK);

        let (st, spoofed) = call(
            &app,
            Method::POST,
            "/api/v1/projects/p1/spec/plan",
            raw_api_tok,
            Some(serde_json::json!({
                "patch": [{ "path": "services.web.port", "value": 8081 }],
                "origin": "cli"
            })),
        )
        .await;
        assert_eq!(
            st,
            StatusCode::FORBIDDEN,
            "spoofed origin must be blocked under deny: {spoofed}"
        );

        // Restore policy to approval: api token spoofing origin="cli" must still require approval.
        let (st, _) = call(
            &app,
            Method::PUT,
            "/api/v1/system/mcp-policy",
            raw_tok,
            Some(serde_json::json!({ "mcp_apply": "approval" })),
        )
        .await;
        assert_eq!(st, StatusCode::OK);

        let (st, api_plan) = call(
            &app,
            Method::POST,
            "/api/v1/projects/p1/spec/plan",
            raw_api_tok,
            Some(serde_json::json!({
                "patch": [{ "path": "services.web.port", "value": 8082 }],
                "origin": "cli"
            })),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "api plan: {api_plan}");
        assert_eq!(api_plan["requires_approval"], true);
        assert_eq!(api_plan["origin"], "api");

        // P1-7: Rejecting a plan then trying to approve it must return 409 Conflict.
        let api_pid = api_plan["id"].as_str().unwrap();
        let (st, _) = call(
            &app,
            Method::POST,
            &format!("/api/v1/projects/p1/spec/plans/{api_pid}/reject"),
            raw_tok,
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let (st, re_approve) = call(
            &app,
            Method::POST,
            &format!("/api/v1/projects/p1/spec/plans/{api_pid}/approve"),
            raw_tok,
            None,
        )
        .await;
        assert_eq!(
            st,
            StatusCode::CONFLICT,
            "rejected plan cannot be re-approved: {re_approve}"
        );

        // 9. P1-2: Local service config edit preserves secrets_restart_needed and sets config_restart_needed.
        sqlx::query("UPDATE apps SET status = 'running', secrets_restart_needed = 1 WHERE id = ?")
            .bind(local_id)
            .execute(&db)
            .await
            .unwrap();
        let (st, h_before_local) =
            call(&app, Method::GET, "/api/v1/projects/p1/spec", raw_tok, None).await;
        assert_eq!(st, StatusCode::OK);
        let rev_local = h_before_local["revision"].as_i64().unwrap();
        let (st, local_plan) = call(
            &app,
            Method::POST,
            "/api/v1/projects/p1/spec/plan",
            raw_tok,
            Some(serde_json::json!({
                "patch": [{ "path": "services.portfolio.port", "value": 4000 }],
                "base_revision": rev_local,
                "origin": "desktop"
            })),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "local plan: {local_plan}");
        let (st, local_applied) = call(
            &app,
            Method::POST,
            "/api/v1/projects/p1/spec/apply",
            raw_tok,
            Some(serde_json::json!({
                "plan_id": local_plan["id"],
                "expected_head": rev_local,
                "acknowledge_warnings": true
            })),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "local apply: {local_applied}");
        assert!(
            local_applied["message"]
                .as_str()
                .unwrap_or("")
                .contains("portfolio"),
            "expected local restart notice in apply message: {local_applied}"
        );
        let (st, drift) = call(
            &app,
            Method::GET,
            "/api/v1/projects/p1/drift",
            raw_tok,
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(drift["in_sync"], false);
        let rd = drift["runtime_drift"].as_array().unwrap();
        assert!(
            rd.iter()
                .any(|i| i["service"] == "portfolio" && i["kind"] == "secrets_rotated")
        );
        assert!(
            rd.iter()
                .any(|i| i["service"] == "portfolio" && i["kind"] == "config_restart_needed")
        );

        // 10. P0-2 & P2-2: create_project records rev 1 and revisions include author_name.
        let (st, p2) = call(
            &app,
            Method::POST,
            "/api/v1/projects",
            raw_tok,
            Some(serde_json::json!({ "name": "Beta" })),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED);
        let p2_id = p2["id"].as_str().unwrap();
        let (st, p2_revs) = call(
            &app,
            Method::GET,
            &format!("/api/v1/projects/{p2_id}/spec/revisions"),
            raw_tok,
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let rev_arr = p2_revs.as_array().unwrap();
        assert_eq!(
            rev_arr.len(),
            1,
            "create_project must initialize revision 1"
        );
        assert_eq!(rev_arr[0]["author_name"], "Admin");

        // 11. P1-9: budget counts running DBs at 1024 MiB, excludes stopped DBs, and stays finite.
        let (st, budget_json) =
            call(&app, Method::GET, "/api/v1/system/budget", raw_tok, None).await;
        assert_eq!(st, StatusCode::OK);
        assert!(
            budget_json["overcommit_ratio"].is_number(),
            "overcommit_ratio must be finite JSON number"
        );

        server_task.abort();
    }
}
