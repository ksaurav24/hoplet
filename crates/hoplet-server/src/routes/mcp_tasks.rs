//! REST endpoints for the SQLite-backed MCP task ledger (`/api/v1/mcp/tasks`).

use axum::{
    Json,
    extract::{Path, Query, State},
    http::StatusCode,
};
use hoplet_api::{CreateMcpTaskRequest, ErrorBody, McpTask, McpTaskList, UpdateMcpTaskRequest};
use utoipa_axum::{router::OpenApiRouter, routes};

use crate::{
    auth::{Auth, Developer, Viewer},
    error::ApiResult,
    mcp_tasks,
    state::AppState,
};

pub fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(list_tasks, create_task))
        .routes(routes!(get_task, update_task))
        .routes(routes!(cancel_task))
}

/// Create a tracked working MCP task scoped to the caller's credential.
#[utoipa::path(post, path = "/api/v1/mcp/tasks", tag = "mcp",
    request_body = CreateMcpTaskRequest,
    responses(
        (status = 201, body = McpTask),
        (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody),
        (status = 422, body = ErrorBody)
    ))]
async fn create_task(
    State(state): State<AppState>,
    auth: Auth<Developer>,
    Json(req): Json<CreateMcpTaskRequest>,
) -> ApiResult<(StatusCode, Json<McpTask>)> {
    let task = mcp_tasks::create_task(&state, &auth, &req).await?;
    Ok((StatusCode::CREATED, Json(task)))
}

/// List MCP tasks owned by the caller's credential, newest first.
#[utoipa::path(get, path = "/api/v1/mcp/tasks", tag = "mcp",
    params(("cursor"=Option<String>,Query)),responses((status = 200, body = McpTaskList)))]
async fn list_tasks(
    State(state): State<AppState>,
    auth: Auth<Viewer>,
    Query(query): Query<std::collections::HashMap<String, String>>,
) -> ApiResult<Json<McpTaskList>> {
    Ok(Json(
        mcp_tasks::list_tasks(&state, &auth, query.get("cursor").map(String::as_str)).await?,
    ))
}

/// Fetch one MCP task owned by the caller's credential.
#[utoipa::path(get, path = "/api/v1/mcp/tasks/{id}", tag = "mcp",
    params(("id" = String, Path)),
    responses((status = 200, body = McpTask), (status = 404, body = ErrorBody)))]
async fn get_task(
    State(state): State<AppState>,
    auth: Auth<Viewer>,
    Path(id): Path<String>,
) -> ApiResult<Json<McpTask>> {
    let task = mcp_tasks::get_task(&state, &auth, &id).await?;
    Ok(Json(task))
}

/// Update the caller's own working MCP task with allowlisted result fields.
#[utoipa::path(post, path = "/api/v1/mcp/tasks/{id}", tag = "mcp",
    params(("id" = String, Path)),
    request_body = UpdateMcpTaskRequest,
    responses(
        (status = 200, body = McpTask),
        (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody),
        (status = 409, body = ErrorBody),
        (status = 422, body = ErrorBody)
    ))]
async fn update_task(
    State(state): State<AppState>,
    auth: Auth<Developer>,
    Path(id): Path<String>,
    Json(req): Json<UpdateMcpTaskRequest>,
) -> ApiResult<Json<McpTask>> {
    let task = mcp_tasks::update_task(&state, &auth, &id, &req).await?;
    Ok(Json(task))
}

/// Cancel a safe-wait MCP task (`deploy_app` monitoring or `input_required`).
#[utoipa::path(post, path = "/api/v1/mcp/tasks/{id}/cancel", tag = "mcp",
    params(("id" = String, Path)),
    responses(
        (status = 200, body = McpTask),
        (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody),
        (status = 409, body = ErrorBody)
    ))]
async fn cancel_task(
    State(state): State<AppState>,
    auth: Auth<Developer>,
    Path(id): Path<String>,
) -> ApiResult<Json<McpTask>> {
    let task = mcp_tasks::cancel_task(&state, &auth, &id).await?;
    Ok(Json(task))
}

#[cfg(test)]
mod tests {
    use axum::http::{Method, StatusCode};
    use serde_json::{Value, json};

    use crate::{
        crypto, remote_mcp,
        state::{
            test_support::{TOKEN as OWNER_DEVICE_TOKEN, serve, test_state},
            ts,
        },
    };

    async fn insert_user(
        db: &sqlx::SqlitePool,
        org_id: &str,
        user_id: &str,
        email: &str,
        role: &str,
    ) {
        sqlx::query(
            "INSERT INTO users (id, email, name, password_hash) VALUES (?, ?, ?, 'unused')",
        )
        .bind(user_id)
        .bind(email)
        .bind(user_id)
        .execute(db)
        .await
        .unwrap();
        sqlx::query("INSERT INTO memberships (org_id, user_id, role) VALUES (?, ?, ?)")
            .bind(org_id)
            .bind(user_id)
            .bind(role)
            .execute(db)
            .await
            .unwrap();
    }

    async fn insert_token(
        db: &sqlx::SqlitePool,
        id: &str,
        org_id: &str,
        user_id: &str,
        raw: &str,
        role: &str,
        kind: &str,
    ) {
        sqlx::query(
            "INSERT INTO api_tokens (id, org_id, user_id, name, token_hash, prefix, role, kind)
             VALUES (?, ?, ?, ?, ?, 'hoplet_xx', ?, ?)",
        )
        .bind(id)
        .bind(org_id)
        .bind(user_id)
        .bind(id)
        .bind(crypto::hash_token(raw))
        .bind(role)
        .bind(kind)
        .execute(db)
        .await
        .unwrap();
    }

    async fn insert_session(
        db: &sqlx::SqlitePool,
        org_id: &str,
        user_id: &str,
        cookie: &str,
        csrf: &str,
    ) {
        let now_dt = time::OffsetDateTime::now_utc();
        sqlx::query(
            "INSERT INTO sessions (token_hash, user_id, org_id, csrf_token, last_active_at, expires_at)
             VALUES (?, ?, ?, ?, ?, ?)",
        )
        .bind(crypto::hash_token(cookie))
        .bind(user_id)
        .bind(org_id)
        .bind(csrf)
        .bind(ts(now_dt))
        .bind(ts(now_dt + time::Duration::days(1)))
        .execute(db)
        .await
        .unwrap();
    }

    async fn insert_plan(
        db: &sqlx::SqlitePool,
        id: &str,
        project_id: &str,
        requires_approval: i64,
        approval_status: &str,
        expires_at: &str,
        applied_at: Option<&str>,
    ) {
        sqlx::query(
            "INSERT INTO spec_plans (
                id, project_id, base_revision, head_revision, spec_json, ops_json,
                budget_json, validation_json, rendered_diff, requires_approval,
                approval_status, origin, created_at, expires_at, applied_at
             ) VALUES (?, ?, 0, 0, '{}', '[]', '{}', '[]', '', ?, ?, 'mcp', ?, ?, ?)",
        )
        .bind(id)
        .bind(project_id)
        .bind(requires_approval)
        .bind(approval_status)
        .bind(ts(time::OffsetDateTime::now_utc()))
        .bind(expires_at)
        .bind(applied_at)
        .execute(db)
        .await
        .unwrap();
    }

    async fn req_bearer(
        client: &reqwest::Client,
        base: &str,
        method: Method,
        path: &str,
        token: &str,
        body: Option<Value>,
        internal: bool,
    ) -> (StatusCode, Value) {
        let mut req = client
            .request(method, format!("{base}{path}"))
            .bearer_auth(token);
        if internal {
            req = req.header(remote_mcp::INTERNAL_HEADER, remote_mcp::internal_secret());
        }
        if let Some(b) = body {
            req = req.json(&b);
        }
        let resp = req.send().await.unwrap();
        let status = resp.status();
        let val = resp.json().await.unwrap_or(Value::Null);
        (status, val)
    }

    #[tokio::test]
    async fn rbac_credential_isolation_and_contract_shape() {
        let (_dir, state, _proxy) = test_state().await;
        sqlx::raw_sql(
            "INSERT INTO organizations (id, name, slug) VALUES ('org2', 'Other', 'other');
             INSERT INTO projects (id, org_id, name, slug) VALUES ('project2', 'org2', 'OtherProj', 'other-proj');",
        )
        .execute(&state.db)
        .await
        .unwrap();

        insert_user(&state.db, "org", "viewer", "viewer@example.test", "viewer").await;
        insert_user(&state.db, "org", "dev", "dev@example.test", "developer").await;
        insert_user(&state.db, "org", "admin", "admin@example.test", "admin").await;
        insert_user(
            &state.db,
            "org2",
            "other_owner",
            "other@example.test",
            "owner",
        )
        .await;

        let viewer_tok = "hoplet_tok_viewer";
        let dev_tok = "hoplet_tok_dev";
        let admin_tok = "hoplet_tok_admin";
        let owner_api_1 = "hoplet_tok_owner_api_1";
        let owner_api_2 = "hoplet_tok_owner_api_2";
        let other_owner_tok = "hoplet_tok_other_owner";

        insert_token(
            &state.db, "t_view", "org", "viewer", viewer_tok, "viewer", "api",
        )
        .await;
        insert_token(
            &state.db,
            "t_dev",
            "org",
            "dev",
            dev_tok,
            "developer",
            "api",
        )
        .await;
        insert_token(
            &state.db, "t_admin", "org", "admin", admin_tok, "admin", "api",
        )
        .await;
        insert_token(
            &state.db,
            "t_oa1",
            "org",
            "owner",
            owner_api_1,
            "owner",
            "api",
        )
        .await;
        insert_token(
            &state.db,
            "t_oa2",
            "org",
            "owner",
            owner_api_2,
            "owner",
            "api",
        )
        .await;
        insert_token(
            &state.db,
            "t_other",
            "org2",
            "other_owner",
            other_owner_tok,
            "owner",
            "api",
        )
        .await;
        insert_session(&state.db, "org", "owner", "owner_sess_cookie", "owner_csrf").await;

        let (base, server) = serve(crate::routes::app(state.clone())).await;
        let client = reqwest::Client::new();

        // Viewer cannot create tasks.
        let (st, _) = req_bearer(
            &client,
            &base,
            Method::POST,
            "/api/v1/mcp/tasks",
            viewer_tok,
            Some(json!({ "tool": "deploy_app" })),
            false,
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);

        // Unsupported tool is rejected.
        let (st, _) = req_bearer(
            &client,
            &base,
            Method::POST,
            "/api/v1/mcp/tasks",
            dev_tok,
            Some(json!({ "tool": "delete_app" })),
            false,
        )
        .await;
        assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY);

        // Role checks per tool.
        for (tok, tool, expected) in [
            (dev_tok, "deploy_app", StatusCode::CREATED),
            (dev_tok, "hoplet_apply_config", StatusCode::CREATED),
            (dev_tok, "restore_backup", StatusCode::FORBIDDEN),
            (dev_tok, "export_server_snapshot", StatusCode::FORBIDDEN),
            (dev_tok, "restore_server_snapshot", StatusCode::FORBIDDEN),
            (admin_tok, "restore_backup", StatusCode::CREATED),
            (admin_tok, "export_server_snapshot", StatusCode::FORBIDDEN),
            (admin_tok, "restore_server_snapshot", StatusCode::FORBIDDEN),
            (owner_api_1, "export_server_snapshot", StatusCode::CREATED),
            (owner_api_1, "restore_server_snapshot", StatusCode::CREATED),
        ] {
            let (st, body) = req_bearer(
                &client,
                &base,
                Method::POST,
                "/api/v1/mcp/tasks",
                tok,
                Some(json!({ "tool": tool })),
                false,
            )
            .await;
            assert_eq!(st, expected, "tool={tool} body={body}");
            if st == StatusCode::CREATED {
                let obj = body.as_object().unwrap();
                assert!(obj.get("taskId").is_some());
                assert_eq!(obj.get("status").and_then(Value::as_str), Some("working"));
                assert!(obj.get("createdAt").is_some());
                assert!(obj.get("lastUpdatedAt").is_some());
                assert!(obj.get("ttl").and_then(Value::as_u64).is_some());
                assert!(obj.get("progress").and_then(Value::as_str).is_some());
                assert!(obj.get("task_id").is_none());
                assert!(obj.get("created_at").is_none());
                assert!(obj.get("last_updated_at").is_none());
                assert!(obj.get("result").is_none());
                assert!(obj.get("plan_id").is_none());
            }
        }

        // Credential isolation: owner_api_1 created 2 tasks; owner_api_2, owner device token,
        // owner browser session, and other_owner must NOT see them.
        let (st, list1) = req_bearer(
            &client,
            &base,
            Method::GET,
            "/api/v1/mcp/tasks",
            owner_api_1,
            None,
            false,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let tasks1 = list1["tasks"].as_array().unwrap();
        assert_eq!(tasks1.len(), 2);
        let tid = tasks1[0]["taskId"].as_str().unwrap().to_owned();

        for other in [owner_api_2, OWNER_DEVICE_TOKEN, other_owner_tok] {
            let (st, list) = req_bearer(
                &client,
                &base,
                Method::GET,
                "/api/v1/mcp/tasks",
                other,
                None,
                false,
            )
            .await;
            assert_eq!(st, StatusCode::OK);
            assert!(list["tasks"].as_array().unwrap().is_empty());

            let (st, _) = req_bearer(
                &client,
                &base,
                Method::GET,
                &format!("/api/v1/mcp/tasks/{tid}"),
                other,
                None,
                false,
            )
            .await;
            assert_eq!(st, StatusCode::NOT_FOUND);

            let (st, _) = req_bearer(
                &client,
                &base,
                Method::POST,
                &format!("/api/v1/mcp/tasks/{tid}"),
                other,
                Some(json!({ "status": "completed", "stage": "hijack" })),
                false,
            )
            .await;
            assert_eq!(st, StatusCode::NOT_FOUND);

            let (st, _) = req_bearer(
                &client,
                &base,
                Method::POST,
                &format!("/api/v1/mcp/tasks/{tid}/cancel"),
                other,
                None,
                false,
            )
            .await;
            assert_eq!(st, StatusCode::NOT_FOUND);
        }

        // Owner browser session is also isolated from owner API tokens.
        let sess_resp = client
            .get(format!("{base}/api/v1/mcp/tasks"))
            .header("cookie", "hoplet_session=owner_sess_cookie")
            .send()
            .await
            .unwrap();
        assert_eq!(sess_resp.status(), StatusCode::OK);
        let sess_list: Value = sess_resp.json().await.unwrap();
        assert!(sess_list["tasks"].as_array().unwrap().is_empty());

        // Downgraded token role cannot mutate its previously created task.
        sqlx::query("UPDATE api_tokens SET role = 'developer' WHERE id = 't_oa1'")
            .execute(&state.db)
            .await
            .unwrap();
        let (st, _) = req_bearer(
            &client,
            &base,
            Method::POST,
            &format!("/api/v1/mcp/tasks/{tid}"),
            owner_api_1,
            Some(json!({ "status": "completed", "stage": "done" })),
            false,
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);

        // OAuth connection keeps task ownership across access-token rotation (same token_id)
        // and still rejects external calls without the internal header.
        let now_dt = time::OffsetDateTime::now_utc();
        insert_token(
            &state.db,
            "t_oauth",
            "org",
            "dev",
            "unused_placeholder",
            "developer",
            "oauth",
        )
        .await;
        for (tok_raw, h) in [
            (
                "hoplet_oauth_access_1",
                crypto::hash_token("hoplet_oauth_access_1"),
            ),
            (
                "hoplet_oauth_access_2",
                crypto::hash_token("hoplet_oauth_access_2"),
            ),
        ] {
            let _ = tok_raw;
            sqlx::query(
                "INSERT INTO oauth_tokens (token_hash, token_id, kind, expires_at, created_at)
                 VALUES (?, 't_oauth', 'access', ?, ?)",
            )
            .bind(h)
            .bind(ts(now_dt + time::Duration::hours(1)))
            .bind(ts(now_dt))
            .execute(&state.db)
            .await
            .unwrap();
        }
        let (st, _) = req_bearer(
            &client,
            &base,
            Method::POST,
            "/api/v1/mcp/tasks",
            "hoplet_oauth_access_1",
            Some(json!({ "tool": "deploy_app" })),
            false,
        )
        .await;
        assert_eq!(st, StatusCode::UNAUTHORIZED);

        let (st, oauth_task) = req_bearer(
            &client,
            &base,
            Method::POST,
            "/api/v1/mcp/tasks",
            "hoplet_oauth_access_1",
            Some(json!({ "tool": "deploy_app" })),
            true,
        )
        .await;
        assert_eq!(st, StatusCode::CREATED);
        let oauth_tid = oauth_task["taskId"].as_str().unwrap();

        let (st, oauth_get) = req_bearer(
            &client,
            &base,
            Method::GET,
            &format!("/api/v1/mcp/tasks/{oauth_tid}"),
            "hoplet_oauth_access_2",
            None,
            true,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(oauth_get["taskId"], oauth_tid);

        server.abort();
    }

    #[tokio::test]
    async fn result_allowlist_strips_secrets_and_logs() {
        let (_dir, state, _proxy) = test_state().await;
        let (base, server) = serve(crate::routes::app(state.clone())).await;
        let client = reqwest::Client::new();

        // deploy_app allows deployment_id/app/status/domains/note, strips logs/env/secret/wrong types.
        let (st, created) = req_bearer(
            &client,
            &base,
            Method::POST,
            "/api/v1/mcp/tasks",
            OWNER_DEVICE_TOKEN,
            Some(json!({ "tool": "deploy_app" })),
            false,
        )
        .await;
        assert_eq!(st, StatusCode::CREATED);
        let tid = created["taskId"].as_str().unwrap();

        // Non-object result is rejected.
        let (st, _) = req_bearer(
            &client,
            &base,
            Method::POST,
            &format!("/api/v1/mcp/tasks/{tid}"),
            OWNER_DEVICE_TOKEN,
            Some(json!({ "status": "working", "stage": "monitoring", "result": "secret" })),
            false,
        )
        .await;
        assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY);

        // status=cancelled via update is rejected (must use /cancel).
        let (st, _) = req_bearer(
            &client,
            &base,
            Method::POST,
            &format!("/api/v1/mcp/tasks/{tid}"),
            OWNER_DEVICE_TOKEN,
            Some(json!({ "status": "cancelled", "stage": "nope" })),
            false,
        )
        .await;
        assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY);

        let (st, updated) = req_bearer(
            &client,
            &base,
            Method::POST,
            &format!("/api/v1/mcp/tasks/{tid}"),
            OWNER_DEVICE_TOKEN,
            Some(json!({
                "status": "completed",
                "stage": "deployed",
                "result": {
                    "deployment_id": "dep_1",
                    "app": "web",
                    "status": "running",
                    "domains": ["web.example.test", 42],
                    "logs": ["API_KEY=super_secret"],
                    "secret": "top_secret",
                    "note": "ok"
                }
            })),
            false,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(
            updated["result"],
            json!({
                "deployment_id": "dep_1",
                "app": "web",
                "status": "running",
                "domains": ["web.example.test"],
                "note": "ok"
            })
        );
        let stored_json: String =
            sqlx::query_scalar("SELECT result_json FROM mcp_tasks WHERE id = ?")
                .bind(tid)
                .fetch_one(&state.db)
                .await
                .unwrap();
        assert!(!stored_json.contains("super_secret"));
        assert!(!stored_json.contains("top_secret"));

        // export_server_snapshot strips passphrase/key/token.
        let (st, exp) = req_bearer(
            &client,
            &base,
            Method::POST,
            "/api/v1/mcp/tasks",
            OWNER_DEVICE_TOKEN,
            Some(json!({ "tool": "export_server_snapshot" })),
            false,
        )
        .await;
        assert_eq!(st, StatusCode::CREATED);
        let exp_id = exp["taskId"].as_str().unwrap();
        let (st, exp_done) = req_bearer(
            &client,
            &base,
            Method::POST,
            &format!("/api/v1/mcp/tasks/{exp_id}"),
            OWNER_DEVICE_TOKEN,
            Some(json!({
                "status": "completed",
                "stage": "exported",
                "result": {
                    "path": "/tmp/snap.hoplet",
                    "bytes": 1024,
                    "encrypted": true,
                    "passphrase": "hunter2",
                    "master_key": "deadbeef"
                }
            })),
            false,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(
            exp_done["result"],
            json!({
                "path": "/tmp/snap.hoplet",
                "bytes": 1024,
                "encrypted": true
            })
        );

        server.abort();
    }

    #[tokio::test]
    async fn spec_plan_projection_approval_rejection_expiry_and_apply() {
        let (_dir, state, _proxy) = test_state().await;
        sqlx::raw_sql(
            "INSERT INTO organizations (id, name, slug) VALUES ('org2', 'Other', 'other');
             INSERT INTO projects (id, org_id, name, slug) VALUES ('project2', 'org2', 'OtherProj', 'other-proj');",
        )
        .execute(&state.db)
        .await
        .unwrap();

        let future = ts(time::OffsetDateTime::now_utc() + time::Duration::minutes(15));
        let past = ts(time::OffsetDateTime::now_utc() - time::Duration::minutes(1));
        insert_plan(
            &state.db,
            "plan_pend",
            "project",
            1,
            "pending",
            &future,
            None,
        )
        .await;
        insert_plan(
            &state.db, "plan_rej", "project", 1, "pending", &future, None,
        )
        .await;
        insert_plan(&state.db, "plan_exp", "project", 1, "pending", &past, None).await;
        insert_plan(
            &state.db, "plan_app", "project", 1, "pending", &future, None,
        )
        .await;
        insert_plan(
            &state.db,
            "plan_other",
            "project2",
            1,
            "pending",
            &future,
            None,
        )
        .await;

        let (base, server) = serve(crate::routes::app(state.clone())).await;
        let client = reqwest::Client::new();

        // plan_id only valid for hoplet_apply_config.
        let (st, _) = req_bearer(
            &client,
            &base,
            Method::POST,
            "/api/v1/mcp/tasks",
            OWNER_DEVICE_TOKEN,
            Some(json!({ "tool": "deploy_app", "plan_id": "plan_pend" })),
            false,
        )
        .await;
        assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY);

        // Cross-org plan_id returns 404.
        let (st, _) = req_bearer(
            &client,
            &base,
            Method::POST,
            "/api/v1/mcp/tasks",
            OWNER_DEVICE_TOKEN,
            Some(json!({ "tool": "hoplet_apply_config", "plan_id": "plan_other" })),
            false,
        )
        .await;
        assert_eq!(st, StatusCode::NOT_FOUND);

        // Pending plan creates working task, GET projects input_required.
        let (st, created) = req_bearer(
            &client,
            &base,
            Method::POST,
            "/api/v1/mcp/tasks",
            OWNER_DEVICE_TOKEN,
            Some(json!({ "tool": "hoplet_apply_config", "plan_id": "plan_pend" })),
            false,
        )
        .await;
        assert_eq!(st, StatusCode::CREATED);
        assert_eq!(created["status"], "working");
        assert_eq!(created["plan_id"], "plan_pend");
        let tid = created["taskId"].as_str().unwrap();

        let (status, _) = req_bearer(
            &client,
            &base,
            Method::POST,
            &format!("/api/v1/mcp/tasks/{tid}"),
            OWNER_DEVICE_TOKEN,
            Some(json!({"status":"input_required","stage":"approval"})),
            false,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let (st, projected) = req_bearer(
            &client,
            &base,
            Method::GET,
            &format!("/api/v1/mcp/tasks/{tid}"),
            OWNER_DEVICE_TOKEN,
            None,
            false,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(projected["status"], "input_required");
        assert!(projected["progress"].as_str().unwrap().contains("approval"));

        // Approving the plan ends the wait and tells caller to reapply.
        sqlx::query("UPDATE spec_plans SET approval_status = 'approved' WHERE id = 'plan_pend'")
            .execute(&state.db)
            .await
            .unwrap();
        let (st, approved) = req_bearer(
            &client,
            &base,
            Method::GET,
            &format!("/api/v1/mcp/tasks/{tid}"),
            OWNER_DEVICE_TOKEN,
            None,
            false,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(approved["status"], "completed");
        assert_eq!(approved["result"]["applied"], false);
        let prog = approved["progress"].as_str().unwrap().to_ascii_lowercase();
        assert!(
            prog.contains("approved") && prog.contains("reapply"),
            "progress={prog}"
        );

        // Rejecting transitions to failed.
        let (_, rej_task) = req_bearer(
            &client,
            &base,
            Method::POST,
            "/api/v1/mcp/tasks",
            OWNER_DEVICE_TOKEN,
            Some(json!({ "tool": "hoplet_apply_config", "plan_id": "plan_rej" })),
            false,
        )
        .await;
        let rej_id = rej_task["taskId"].as_str().unwrap();
        sqlx::query("UPDATE spec_plans SET approval_status = 'rejected' WHERE id = 'plan_rej'")
            .execute(&state.db)
            .await
            .unwrap();
        let (st, rej_get) = req_bearer(
            &client,
            &base,
            Method::GET,
            &format!("/api/v1/mcp/tasks/{rej_id}"),
            OWNER_DEVICE_TOKEN,
            None,
            false,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(rej_get["status"], "failed");
        assert!(rej_get["progress"].as_str().unwrap().contains("rejected"));

        // Rejected task cannot be updated.
        let (st, _) = req_bearer(
            &client,
            &base,
            Method::POST,
            &format!("/api/v1/mcp/tasks/{rej_id}"),
            OWNER_DEVICE_TOKEN,
            Some(json!({ "status": "completed", "stage": "done" })),
            false,
        )
        .await;
        assert_eq!(st, StatusCode::CONFLICT);

        // Expired plan transitions to failed.
        let (_, exp_task) = req_bearer(
            &client,
            &base,
            Method::POST,
            "/api/v1/mcp/tasks",
            OWNER_DEVICE_TOKEN,
            Some(json!({ "tool": "hoplet_apply_config", "plan_id": "plan_exp" })),
            false,
        )
        .await;
        let exp_id = exp_task["taskId"].as_str().unwrap();
        let (_, exp_get) = req_bearer(
            &client,
            &base,
            Method::GET,
            &format!("/api/v1/mcp/tasks/{exp_id}"),
            OWNER_DEVICE_TOKEN,
            None,
            false,
        )
        .await;
        assert_eq!(exp_get["status"], "failed");
        assert!(exp_get["progress"].as_str().unwrap().contains("expired"));

        // Applied plan transitions to completed.
        let (_, app_task) = req_bearer(
            &client,
            &base,
            Method::POST,
            "/api/v1/mcp/tasks",
            OWNER_DEVICE_TOKEN,
            Some(json!({ "tool": "hoplet_apply_config", "plan_id": "plan_app" })),
            false,
        )
        .await;
        let app_id = app_task["taskId"].as_str().unwrap();
        sqlx::query("UPDATE spec_plans SET approval_status='approved' WHERE id='plan_app'")
            .execute(&state.db)
            .await
            .unwrap();
        let (cancel, _) = req_bearer(
            &client,
            &base,
            Method::POST,
            &format!("/api/v1/mcp/tasks/{app_id}/cancel"),
            OWNER_DEVICE_TOKEN,
            None,
            false,
        )
        .await;
        assert_eq!(cancel, StatusCode::CONFLICT);
        sqlx::query("UPDATE spec_plans SET applied_at = ? WHERE id = 'plan_app'")
            .bind(ts(time::OffsetDateTime::now_utc()))
            .execute(&state.db)
            .await
            .unwrap();
        let (_, busy) = req_bearer(
            &client,
            &base,
            Method::GET,
            &format!("/api/v1/mcp/tasks/{app_id}"),
            OWNER_DEVICE_TOKEN,
            None,
            false,
        )
        .await;
        assert_eq!(busy["status"], "working");
        let (status,_)=req_bearer(&client,&base,Method::POST,&format!("/api/v1/mcp/tasks/{app_id}"),OWNER_DEVICE_TOKEN,Some(json!({"status":"completed","stage":"applied","result":{"revision":14,"deployment_ids":["dep"]}})),false).await;
        assert_eq!(status, StatusCode::OK);
        let (_, app_get) = req_bearer(
            &client,
            &base,
            Method::GET,
            &format!("/api/v1/mcp/tasks/{app_id}"),
            OWNER_DEVICE_TOKEN,
            None,
            false,
        )
        .await;
        assert_eq!(app_get["status"], "completed");
        assert_eq!(app_get["result"]["revision"], 14);

        server.abort();
    }

    #[tokio::test]
    async fn cancel_safe_waits_only_and_protects_atomic_writes() {
        let (_dir, state, _proxy) = test_state().await;
        let future = ts(time::OffsetDateTime::now_utc() + time::Duration::minutes(15));
        insert_plan(
            &state.db,
            "plan_cancel",
            "project",
            1,
            "pending",
            &future,
            None,
        )
        .await;

        let (base, server) = serve(crate::routes::app(state.clone())).await;
        let client = reqwest::Client::new();

        // Atomic write tools cannot be cancelled while working.
        for tool in [
            "hoplet_apply_config",
            "restore_backup",
            "export_server_snapshot",
            "restore_server_snapshot",
        ] {
            let (_, created) = req_bearer(
                &client,
                &base,
                Method::POST,
                "/api/v1/mcp/tasks",
                OWNER_DEVICE_TOKEN,
                Some(json!({ "tool": tool })),
                false,
            )
            .await;
            let tid = created["taskId"].as_str().unwrap();
            let (st, _) = req_bearer(
                &client,
                &base,
                Method::POST,
                &format!("/api/v1/mcp/tasks/{tid}/cancel"),
                OWNER_DEVICE_TOKEN,
                None,
                false,
            )
            .await;
            assert_eq!(
                st,
                StatusCode::CONFLICT,
                "{tool} must not cancel while working"
            );
        }

        // deploy_app monitoring can be cancelled, and later worker updates conflict.
        let (_, dep) = req_bearer(
            &client,
            &base,
            Method::POST,
            "/api/v1/mcp/tasks",
            OWNER_DEVICE_TOKEN,
            Some(json!({ "tool": "deploy_app" })),
            false,
        )
        .await;
        let dep_id = dep["taskId"].as_str().unwrap();
        let (st, _) = req_bearer(
            &client,
            &base,
            Method::POST,
            &format!("/api/v1/mcp/tasks/{dep_id}"),
            OWNER_DEVICE_TOKEN,
            Some(json!({ "status": "working", "stage": "monitoring deployment" })),
            false,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let (st, cancelled) = req_bearer(
            &client,
            &base,
            Method::POST,
            &format!("/api/v1/mcp/tasks/{dep_id}/cancel"),
            OWNER_DEVICE_TOKEN,
            None,
            false,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(cancelled["status"], "cancelled");

        let (st, _) = req_bearer(
            &client,
            &base,
            Method::POST,
            &format!("/api/v1/mcp/tasks/{dep_id}"),
            OWNER_DEVICE_TOKEN,
            Some(json!({ "status": "completed", "stage": "done" })),
            false,
        )
        .await;
        assert_eq!(st, StatusCode::CONFLICT);

        // deploy_app in non-monitoring stage cannot be cancelled.
        let (_, dep2) = req_bearer(
            &client,
            &base,
            Method::POST,
            "/api/v1/mcp/tasks",
            OWNER_DEVICE_TOKEN,
            Some(json!({ "tool": "deploy_app" })),
            false,
        )
        .await;
        let dep2_id = dep2["taskId"].as_str().unwrap();
        let (st, _) = req_bearer(
            &client,
            &base,
            Method::POST,
            &format!("/api/v1/mcp/tasks/{dep2_id}"),
            OWNER_DEVICE_TOKEN,
            Some(json!({ "status": "working", "stage": "switching traffic" })),
            false,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let (st, _) = req_bearer(
            &client,
            &base,
            Method::POST,
            &format!("/api/v1/mcp/tasks/{dep2_id}/cancel"),
            OWNER_DEVICE_TOKEN,
            None,
            false,
        )
        .await;
        assert_eq!(st, StatusCode::CONFLICT);

        // input_required projected from spec_plans can be cancelled.
        let (_, plan_task) = req_bearer(
            &client,
            &base,
            Method::POST,
            "/api/v1/mcp/tasks",
            OWNER_DEVICE_TOKEN,
            Some(json!({ "tool": "hoplet_apply_config", "plan_id": "plan_cancel" })),
            false,
        )
        .await;
        let pt_id = plan_task["taskId"].as_str().unwrap();
        let (status, _) = req_bearer(
            &client,
            &base,
            Method::POST,
            &format!("/api/v1/mcp/tasks/{pt_id}"),
            OWNER_DEVICE_TOKEN,
            Some(json!({"status":"input_required","stage":"approval"})),
            false,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let (st, pt_cancelled) = req_bearer(
            &client,
            &base,
            Method::POST,
            &format!("/api/v1/mcp/tasks/{pt_id}/cancel"),
            OWNER_DEVICE_TOKEN,
            None,
            false,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(pt_cancelled["status"], "cancelled");

        server.abort();
    }

    #[tokio::test]
    async fn stale_workers_fail_and_prune_removes_24h_rows() {
        let (_dir, state, _proxy) = test_state().await;
        let future = ts(time::OffsetDateTime::now_utc() + time::Duration::minutes(15));
        insert_plan(
            &state.db,
            "plan_wait",
            "project",
            1,
            "pending",
            &future,
            None,
        )
        .await;

        let (base, server) = serve(crate::routes::app(state.clone())).await;
        let client = reqwest::Client::new();

        // Invalid TTL rejected.
        let (st, _) = req_bearer(
            &client,
            &base,
            Method::POST,
            "/api/v1/mcp/tasks",
            OWNER_DEVICE_TOKEN,
            Some(json!({ "tool": "deploy_app", "ttl": 0 })),
            false,
        )
        .await;
        assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY);

        // 1. Short TTL expires a working task lazily.
        let (st, short) = req_bearer(
            &client,
            &base,
            Method::POST,
            "/api/v1/mcp/tasks",
            OWNER_DEVICE_TOKEN,
            Some(json!({ "tool": "deploy_app", "ttl": 40 })),
            false,
        )
        .await;
        assert_eq!(st, StatusCode::CREATED);
        let short_id = short["taskId"].as_str().unwrap();
        sqlx::query(
            "UPDATE mcp_tasks SET result_json=json_object('deployment_id','queued-dep') WHERE id=?",
        )
        .bind(short_id)
        .execute(&state.db)
        .await
        .unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(70)).await;
        let (_, short_get) = req_bearer(
            &client,
            &base,
            Method::GET,
            &format!("/api/v1/mcp/tasks/{short_id}"),
            OWNER_DEVICE_TOKEN,
            None,
            false,
        )
        .await;
        assert_eq!(short_get["status"], "failed");
        crate::mcp_tasks::prune_expired(&state.db).await;
        let status: String = sqlx::query_scalar("SELECT status FROM mcp_tasks WHERE id=?")
            .bind(short_id)
            .fetch_one(&state.db)
            .await
            .unwrap();
        assert_eq!(status, "failed");

        // 2. Idle worker with long TTL is marked failed by prune_expired, while
        //    a task waiting on a pending spec_plan is NOT failed.
        let (_, stale) = req_bearer(
            &client,
            &base,
            Method::POST,
            "/api/v1/mcp/tasks",
            OWNER_DEVICE_TOKEN,
            Some(json!({ "tool": "restore_backup", "ttl": 86_400_000 })),
            false,
        )
        .await;
        let stale_id = stale["taskId"].as_str().unwrap();
        let (_, waiting) = req_bearer(
            &client,
            &base,
            Method::POST,
            "/api/v1/mcp/tasks",
            OWNER_DEVICE_TOKEN,
            Some(
                json!({ "tool": "hoplet_apply_config", "plan_id": "plan_wait", "ttl": 86_400_000 }),
            ),
            false,
        )
        .await;
        let waiting_id = waiting["taskId"].as_str().unwrap();
        let (status, _) = req_bearer(
            &client,
            &base,
            Method::POST,
            &format!("/api/v1/mcp/tasks/{waiting_id}"),
            OWNER_DEVICE_TOKEN,
            Some(json!({"status":"input_required","stage":"approval"})),
            false,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let (_, old_row) = req_bearer(
            &client,
            &base,
            Method::POST,
            "/api/v1/mcp/tasks",
            OWNER_DEVICE_TOKEN,
            Some(json!({ "tool": "deploy_app" })),
            false,
        )
        .await;
        let old_id = old_row["taskId"].as_str().unwrap();

        let ten_min_ago = ts(time::OffsetDateTime::now_utc() - time::Duration::minutes(10));
        let twenty_five_hours_ago = ts(time::OffsetDateTime::now_utc() - time::Duration::hours(25));
        sqlx::query("UPDATE mcp_tasks SET last_updated_at = ? WHERE id IN (?, ?)")
            .bind(&ten_min_ago)
            .bind(stale_id)
            .bind(waiting_id)
            .execute(&state.db)
            .await
            .unwrap();
        sqlx::query("UPDATE mcp_tasks SET created_at = ?, last_updated_at = ? WHERE id = ?")
            .bind(&twenty_five_hours_ago)
            .bind(&twenty_five_hours_ago)
            .bind(old_id)
            .execute(&state.db)
            .await
            .unwrap();

        crate::auth::prune_expired(&state.db).await;

        let stale_status: String = sqlx::query_scalar("SELECT status FROM mcp_tasks WHERE id = ?")
            .bind(stale_id)
            .fetch_one(&state.db)
            .await
            .unwrap();
        assert_eq!(stale_status, "failed");

        let waiting_status: String =
            sqlx::query_scalar("SELECT status FROM mcp_tasks WHERE id = ?")
                .bind(waiting_id)
                .fetch_one(&state.db)
                .await
                .unwrap();
        assert_eq!(waiting_status, "input_required");

        let old_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM mcp_tasks WHERE id = ?")
            .bind(old_id)
            .fetch_one(&state.db)
            .await
            .unwrap();
        assert_eq!(old_count, 0);

        server.abort();
    }

    #[test]
    fn openapi_exposes_mcp_task_endpoints() {
        let doc = serde_json::to_value(crate::routes::openapi()).unwrap();
        let paths = doc["paths"].as_object().unwrap();
        assert!(paths.contains_key("/api/v1/mcp/tasks"));
        assert!(paths["/api/v1/mcp/tasks"].get("get").is_some());
        assert!(paths["/api/v1/mcp/tasks"].get("post").is_some());
        assert!(paths.contains_key("/api/v1/mcp/tasks/{id}"));
        assert!(paths["/api/v1/mcp/tasks/{id}"].get("get").is_some());
        assert!(paths["/api/v1/mcp/tasks/{id}"].get("post").is_some());
        assert!(paths.contains_key("/api/v1/mcp/tasks/{id}/cancel"));
        assert!(paths["/api/v1/mcp/tasks/{id}/cancel"].get("post").is_some());

        let schemas = doc["components"]["schemas"].as_object().unwrap();
        for name in [
            "McpTask",
            "McpTaskStatus",
            "McpTaskList",
            "CreateMcpTaskRequest",
            "UpdateMcpTaskRequest",
        ] {
            assert!(schemas.contains_key(name), "missing schema {name}");
        }
    }
}
