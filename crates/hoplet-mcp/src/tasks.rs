//! Task execution is detached from the RPC. Only a small, typed projection
//! crosses the ledger boundary, never tool arguments, logs or error strings.
use crate::{
    api::Client,
    error::CliResult,
    protocol::{self, Era},
    tools::{Outcome, ProgressSink},
};
use serde_json::{Value, json};
use std::{future::Future, time::Duration};
const ROOT: &str = "/api/v1/mcp/tasks";
pub const WAIT: Duration = Duration::from_secs(3600);
pub fn supported(name: &str) -> bool {
    matches!(
        name,
        "deploy_app"
            | "restore_backup"
            | "hoplet_apply_config"
            | "export_server_snapshot"
            | "restore_server_snapshot"
    )
}

#[derive(Debug, PartialEq)]
pub struct Request {
    pub method: String,
    pub task_id: String,
    pub node: Option<String>,
    pub cursor: Option<String>,
}
fn describe(task: &mut Value, era: Era) {
    let message = task["progress"].clone();
    if let Some(id) = task.pointer("/result/deployment_id").cloned() {
        task["deployment_id"] = id;
    }
    let stage = message
        .as_str()
        .and_then(|s| {
            s.strip_prefix("monitoring ")
                .unwrap_or(s)
                .split_whitespace()
                .next()
        })
        .unwrap_or("working")
        .to_owned();
    task["statusMessage"] = message.clone();
    task["progress"] = json!({"stage":stage,"message":message,"updated_at":task["lastUpdatedAt"]});
    if era == Era::Modern {
        task["ttlMs"] = task["ttl"].take();
        task.as_object_mut().unwrap().remove("ttl");
        task["pollIntervalMs"] = json!(2000);
    } else {
        task["pollInterval"] = json!(2000);
    }
}

pub fn unavailable(id: Value) -> Value {
    protocol::error(
        id,
        -32602,
        "Task unavailable for this credential or operation",
    )
}

fn task_error(id: Value, err: hoplet_client::ClientError) -> Value {
    use hoplet_client::ClientError::*;
    match err {
        Conflict(reason) => protocol::error(id, -32009, &reason),
        Auth(_) => protocol::error(
            id,
            -32001,
            "Authentication expired or invalid. Reconnect before checking this task.",
        ),
        Api { status: 403, .. } => {
            protocol::error(id, -32003, "Your role does not permit this task operation")
        }
        NotFound(_) => protocol::error(id, -32602, "Task not found for this credential"),
        Network(_) | RateLimited(_) => protocol::error_with_data(
            id,
            -32000,
            "Task service temporarily unavailable",
            Some(json!({"retryable":true})),
        ),
        _ => protocol::error(id, -32603, "Task service request failed"),
    }
}

pub async fn query(
    api: &Client,
    id: Value,
    era: Era,
    req: Request,
    mut progress: Option<ProgressSink>,
) -> Value {
    let path = format!("{ROOT}/{}", req.task_id);
    let mut count = 0;
    loop {
        let api = api.inner();
        let res: Result<Value, _> = match req.method.as_str() {
            "tasks/list" => {
                api.get(
                    &req.cursor
                        .as_ref()
                        .map(|c| format!("{ROOT}?cursor={}", crate::api::segment(c)))
                        .unwrap_or_else(|| ROOT.into()),
                )
                .await
            }
            "tasks/cancel" => api.post(&format!("{path}/cancel"), Some(&json!({}))).await,
            _ => api.get(&path).await,
        };
        let mut task = match res {
            Ok(t) => t,
            Err(e) => return task_error(id, e),
        };
        if let Some(dep) = task.pointer("/result/deployment_id").cloned() {
            task["deployment_id"] = dep;
        }
        let payload = task.as_object_mut().and_then(|o| o.remove("result"));
        // Human approval is external. An MCP input response never grants it.
        if era == Era::Modern && matches!(req.method.as_str(), "tasks/update" | "tasks/cancel") {
            return protocol::response(id, era, json!({}));
        }
        if era == Era::Modern && req.method == "tasks/get" {
            describe(&mut task, era);
            match task["status"].as_str() {
                Some("completed") => {
                    let out = payload
                        .unwrap_or_else(|| json!({"status":"applied","plan_id":task["plan_id"]}));
                    task["result"] =
                        protocol::tool_result(Value::Null, era, out, false)["result"].take();
                }
                Some("failed") if payload.is_some() => {
                    task["status"] = json!("completed");
                    task["result"] =
                        protocol::tool_result(Value::Null, era, payload.unwrap(), true)["result"]
                            .take();
                }
                Some("failed") => {
                    task["error"] =
                        json!({"code":-32000,"message":"Operation failed","data":payload})
                }
                Some("input_required") => task["status"] = json!("working"),
                _ => {}
            }
            return protocol::response(id, era, task);
        }
        if req.method != "tasks/result" {
            if let Some(tasks) = task.get_mut("tasks").and_then(Value::as_array_mut) {
                for t in tasks {
                    describe(t, era);
                    if let Some(o) = t.as_object_mut() {
                        o.remove("result");
                    }
                }
            } else {
                describe(&mut task, era);
            }
            return protocol::response(id, era, task);
        }
        match task["status"].as_str() {
            Some("input_required") => {
                return protocol::error_with_data(
                    id,
                    -32004,
                    task["progress"]
                        .as_str()
                        .unwrap_or("Human approval required"),
                    Some(
                        json!({"taskId":req.task_id,"plan_id":task["plan_id"],"status":"input_required"}),
                    ),
                );
            }
            Some("working") => {
                count += 1;
                if let Some(sink) = &mut progress {
                    sink.notify(
                        count,
                        task["progress"].as_str().unwrap_or("Waiting for task"),
                    );
                }
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
            Some("cancelled") => {
                return protocol::error_with_data(
                    id,
                    -32000,
                    "Task cancelled",
                    Some(json!({"taskId":req.task_id,"deployment_id":task["deployment_id"]})),
                );
            }
            Some("completed" | "failed") => {
                let mut resp = protocol::tool_result(
                    id,
                    era,
                    payload.unwrap_or_else(|| if task["status"]=="failed"{
                        json!({"code":"task_failed","stage":task["progress"],"hint":"Inspect server activity before retrying"})
                    }else{json!({"status":task["status"],"plan_id":task["plan_id"]})}),
                    task["status"] == "failed",
                );
                resp["result"]["_meta"]["io.modelcontextprotocol/related-task"] =
                    json!({"taskId":req.task_id});
                return resp;
            }
            _ => return unavailable(id),
        }
    }
}

fn projection(name: &str, out: CliResult<Outcome>) -> (&'static str, Value) {
    let failure = || json!({"code":"operation_failed","stage":name,"hint":if name=="deploy_app"{"Call diagnose_app before retrying"}else{"Check server activity before retrying"}});
    let Ok(Outcome { value, failed }) = out else {
        return ("failed", failure());
    };
    let mut result = json!({});
    for field in [
        "app",
        "domains",
        "deployment_ids",
        "spec_hash",
        "plan_id",
        "failed_phase",
        "path",
        "mode",
        "completed_steps",
        "branding_restored",
        "github_restored",
        "media_restored",
        "projects_created",
        "projects_skipped",
        "apps_created",
        "apps_skipped",
        "apps_deployments_queued",
        "env_vars_restored",
        "project_secrets_restored",
        "project_secrets_skipped",
        "domains_restored",
        "volumes_restored",
        "databases_created",
        "databases_skipped",
        "databases_provisioning",
        "database_dumps_scheduled",
        "database_dumps_unscheduled",
        "database_dumps_succeeded",
        "database_dumps_failed",
        "alerts_created",
        "alerts_skipped",
        "deployment_id",
        "status",
        "restored",
        "revision",
        "restore_id",
        "bytes",
        "encrypted",
    ] {
        if let Some(v) = value.get(field) {
            result[field] = v.clone();
        }
    }
    if name == "restore_server_snapshot"
        && let Some(warnings) = value["warnings"].as_array()
    {
        result["warnings"] = json!(
            warnings
                .iter()
                .take(32)
                .map(|_| "Review restore warnings in Hoplet")
                .collect::<Vec<_>>()
        );
    }
    if value["status"] == "pending_approval" {
        result["message"] = json!("Review the plan in Hoplet before applying");
    }
    if failed || matches!(value["status"].as_str(), Some("failed" | "in progress")) {
        result
            .as_object_mut()
            .unwrap()
            .extend(failure().as_object().unwrap().clone());
        return ("failed", result);
    }
    let status = match value["status"].as_str() {
        Some("pending_approval") => "input_required",

        _ => "completed",
    };
    (status, result)
}

use hoplet_api::{McpTaskStatus, UpdateMcpTaskRequest};
use tokio::sync::oneshot;

/// Only store bookkeeping for an already authenticated operation. The caller's
/// bearer still authorizes every Hoplet operation via the shared REST client.
pub trait Ledger: Send + Sync + 'static {
    fn record(
        &self,
        id: &str,
        update: UpdateMcpTaskRequest,
    ) -> impl Future<Output = Option<McpTaskStatus>> + Send;
}

pub struct LocalLedger {
    pub api: Client,
    // Keep the stdio writer alive through the last ledger write, even on EOF.
    pub writer: tokio::sync::mpsc::Sender<Value>,
}
impl Ledger for LocalLedger {
    async fn record(&self, id: &str, update: UpdateMcpTaskRequest) -> Option<McpTaskStatus> {
        let path = format!("{ROOT}/{}", crate::api::segment(id));
        let task: hoplet_api::McpTask = match self.api.post(&path, Some(&update)).await {
            Ok(task) => task,
            Err(_) => self.api.get(&path).await.ok()?,
        };
        Some(task.status)
    }
}

pub async fn start<F: Future<Output = CliResult<Outcome>> + Send + 'static>(
    api: Client,
    id: Value,
    era: Era,
    body: Value,
    mut progress: Option<ProgressSink>,
    ledger: impl Ledger,
    make_work: impl FnOnce(oneshot::Sender<String>) -> F,
) -> Value {
    let mut task = match api.inner().post::<_, Value>(ROOT, Some(&body)).await {
        Ok(t) => t,
        Err(e) => return task_error(id, e),
    };
    let Some(key) = task["taskId"].as_str().map(str::to_owned) else {
        return unavailable(id);
    };
    if let Some(sink) = &mut progress {
        sink.notify(1, "Task accepted");
    }
    let (tx, mut rx) = oneshot::channel();
    let work = make_work(tx);
    tokio::spawn(async move {
        let name = body["tool"].as_str().unwrap();
        let stage = match name {
            "deploy_app" => "monitoring deployment",
            "restore_backup" => "restoring database",
            "export_server_snapshot" => "exporting snapshot",
            "restore_server_snapshot" => "restoring snapshot",
            _ => "applying plan",
        };
        let mut deployment_id = None;
        let mut listening = name == "deploy_app";
        tokio::pin!(work);
        let (status, mut result) = loop {
            tokio::select! {
                out=&mut work=>break projection(name,out),
                dep=&mut rx, if listening=>{listening=false;deployment_id=dep.ok();}
                _=tokio::time::sleep(Duration::from_secs(10))=>{}
            }
            let update = UpdateMcpTaskRequest {
                status: McpTaskStatus::Working,
                stage: stage.into(),
                result: deployment_id.as_ref().map(|d| json!({"deployment_id":d})),
            };
            if ledger.record(&key, update).await == Some(McpTaskStatus::Cancelled)
                && name == "deploy_app"
            {
                return;
            }
        };
        if let Some(dep) = deployment_id {
            result["deployment_id"] = json!(dep);
        }
        let update = UpdateMcpTaskRequest {
            status: McpTaskStatus::parse(status).unwrap(),
            stage: name.into(),
            result: Some(result),
        };
        for attempt in 1..=3 {
            if let Some(recorded) = ledger.record(&key, update.clone()).await
                && (recorded == update.status || recorded.is_terminal())
            {
                break;
            }
            tokio::time::sleep(Duration::from_secs(attempt)).await;
        }
    });
    describe(&mut task, era);
    if era == Era::Modern {
        let mut result = protocol::finish_modern(task, false);
        result["resultType"] = json!("task");
        protocol::ok(id, result)
    } else {
        protocol::ok(id, json!({"task":task}))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        protocol::{Step, dispatch},
        tools::Profile,
    };
    use hoplet_api::Role;

    #[tokio::test]
    async fn result_returns_control_when_waiting_for_a_person() {
        use axum::{Json, Router, routing::get};
        let router=Router::new().route("/api/v1/mcp/tasks/abc",get(||async{Json(json!({"taskId":"abc","status":"input_required","plan_id":"plan","progress":"Review in Hoplet"}))}));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut opts =
            hoplet_client::ClientOptions::new(format!("http://{}", listener.local_addr().unwrap()));
        opts.token = Some("test".into());
        let api = Client::new(opts).unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        let req = Request {
            method: "tasks/result".into(),
            task_id: "abc".into(),
            cursor: None,
            node: None,
        };
        let response = tokio::time::timeout(
            Duration::from_secs(1),
            query(&api, json!(1), Era::Legacy, req, None),
        )
        .await
        .unwrap();
        assert_eq!(response["error"]["data"]["plan_id"], "plan");
        assert_eq!(response["error"]["message"], "Review in Hoplet");
        server.abort();
    }

    #[test]
    fn task_errors_keep_distinct_remedies() {
        use hoplet_client::ClientError::*;
        for (err, code) in [
            (Conflict("restore in progress".into()), -32009),
            (Auth("expired".into()), -32001),
            (
                Api {
                    status: 403,
                    code: "forbidden".into(),
                    message: "no".into(),
                },
                -32003,
            ),
            (NotFound("missing".into()), -32602),
        ] {
            let reply = task_error(json!(1), err);
            assert_eq!(reply["error"]["code"], code);
            if code == -32009 {
                assert_eq!(reply["error"]["message"], "restore in progress");
            }
        }
    }
    #[tokio::test]
    async fn stdio_writer_survives_eof_until_final_update() {
        use axum::{Json, Router, routing::post};
        let (saved, mut received) = tokio::sync::mpsc::channel(1);
        let router=Router::new().route(ROOT,post(||async{Json(json!({"taskId":"abc","status":"working","ttl":60000}))}))
        .route("/api/v1/mcp/tasks/abc",post(move |Json(update):Json<Value>|async move {
            tokio::time::sleep(Duration::from_millis(30)).await;
            saved.send(update).await.unwrap();
            Json(json!({"taskId":"abc","status":"completed","ttl":60000,"createdAt":"t","lastUpdatedAt":"t","progress":"done"}))
        }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut opts =
            hoplet_client::ClientOptions::new(format!("http://{}", listener.local_addr().unwrap()));
        opts.token = Some("test".into());
        let api = Client::new(opts).unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        let (writer, mut output) = tokio::sync::mpsc::channel(1);
        let ledger = LocalLedger {
            api: api.clone(),
            writer,
        };
        let created=start(api,json!(1),Era::Legacy,json!({"tool":"export_server_snapshot"}),None,ledger,|_|async {
            Ok(Outcome::from(json!({"path":"snapshot.enc","bytes":20,"encrypted":true,"passphrase":"hidden"})))
        }).await;
        assert_eq!(created["result"]["task"]["taskId"], "abc");
        assert!(
            tokio::time::timeout(Duration::from_secs(3), output.recv())
                .await
                .unwrap()
                .is_none()
        );
        let update = received.try_recv().unwrap();
        assert_eq!(update["result"]["path"], "snapshot.enc");
        assert!(!update.to_string().contains("hidden"));
        server.abort();
    }

    #[test]
    fn modern_client_declares_extension_per_request() {
        let mut message = json!({"id":1,"method":"tools/call","params":{"name":"deploy_app","arguments":{"app":"web"},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}});
        assert!(matches!(
            dispatch(&message.to_string(), Profile::Local),
            Step::Call { task: None, .. }
        ));
        message["params"]["_meta"]["io.modelcontextprotocol/clientCapabilities"] =
            json!({"extensions":{"io.modelcontextprotocol/tasks":{}}});
        assert!(matches!(
            dispatch(&message.to_string(), Profile::Local),
            Step::Call { task: Some(_), .. }
        ));
        let mut task = json!({"ttl":1000,"status":"working","progress":"deploying"});
        describe(&mut task, Era::Modern);
        assert_eq!(task["ttlMs"], 1000);
        assert!(task.get("ttl").is_none());
    }

    #[test]
    fn task_calls_still_validate_permissions_and_arguments() {
        let call = |role, name: &str, args: Value, task: Value| {
            dispatch(&json!({"id":1,"method":"tools/call","params":{"name":name,"arguments":args,"task":task}}).to_string(),Profile::Remote{role})
        };
        let args = json!({"app":"web"});
        assert!(matches!(
            call(Role::Viewer, "deploy_app", args.clone(), json!({})),
            Step::Forbidden { .. }
        ));
        assert!(matches!(
            call(Role::Developer, "deploy_app", args.clone(), json!({})),
            Step::Call { task: Some(_), .. }
        ));
        for step in [
            call(Role::Developer, "deploy_app", args, json!({"ttl":-1})),
            call(Role::Developer, "deploy_app", json!({}), json!({})),
            call(Role::Owner, "export_server_snapshot", json!({}), json!({})),
            call(Role::Viewer, "system_status", json!({}), json!({})),
            dispatch(
                r#"{"id":1,"method":"tasks/get","params":{"taskId":"../users"}}"#,
                Profile::Local,
            ),
        ] {
            assert!(matches!(step,Step::Reply(ref r) if r["error"]["code"]==-32602));
        }
    }

    #[test]
    fn projections_drop_untrusted_data_and_distinguish_approval_from_failure() {
        for (state, expected) in [
            ("pending_approval", "input_required"),
            ("failed", "failed"),
            ("applied", "completed"),
        ] {
            let (status, result) = projection(
                "hoplet_apply_config",
                Ok(Outcome::from(
                    json!({"status":state,"message":"secret","logs":["secret"]}),
                )),
            );
            assert_eq!(status, expected);
            assert!(!result.to_string().contains("secret"));
        }
    }
}
