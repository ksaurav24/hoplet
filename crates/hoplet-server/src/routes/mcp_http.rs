//! Remote MCP Streamable HTTP endpoint (`POST /mcp`).
//!
//! Serves protocol `2026-07-28` (stateless) and legacy versions from a single URL
//! without sessions. This route is excluded from the OpenAPI document and merged
//! directly in `routes::app` under `access::guard` and a 1 MiB body limit.

use std::{
    collections::HashMap,
    convert::Infallible,
    future::Future,
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, Mutex},
    task::Poll,
    time::{Duration, Instant},
};

use axum::{
    Json, Router,
    extract::{ConnectInfo, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{
        IntoResponse, Response,
        sse::{Event, KeepAlive, Sse},
    },
    routing::post,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use bytes::Bytes;
use futures_util::stream;
use hoplet_api::{Role, ServerMode, TokenKind};
use hoplet_mcp::{
    protocol::{
        self, Era, INVALID_REQUEST, LEGACY_VERSIONS, METHOD_NOT_FOUND, MODERN_VERSIONS,
        PARSE_ERROR, PROTOCOL_VERSION_META_KEY, Step, UNSUPPORTED_PROTOCOL_VERSION,
    },
    tools::{self, Profile, ProgressSink, REMOTE_WAIT_LIMIT, Tool, ToolContext},
};
use serde_json::{Map, Value, json};
use tokio::sync::mpsc;
use tower_http::limit::RequestBodyLimitLayer;

use crate::{
    auth::{self, Auth, Viewer},
    error::ApiError,
    oauth, remote_mcp,
    state::{AppState, RuntimeCaches},
};

const MAX_BODY_BYTES: usize = 1024 * 1024;
const AUTH_RATE_MAX: i64 = 60;
const AUTH_RATE_PREFIX: &str = "mcp:ip:";
const HEADER_MISMATCH: i64 = -32020;
const INSUFFICIENT_SCOPE_CODE: i64 = -32001;
const ORIGIN_ERROR_CODE: i64 = -32000;
const CALL_TIMEOUT: Duration = Duration::from_secs(55);
const SSE_KEEP_ALIVE: Duration = Duration::from_secs(15);
const PROGRESS_CHANNEL_CAP: usize = 32;

pub const MAX_CONCURRENT_CALLS: usize = 32;
pub const MAX_CONCURRENT_CALLS_PER_TOKEN: usize = 6;

const HDR_PROTOCOL_VERSION: &str = "mcp-protocol-version";
const HDR_METHOD: &str = "mcp-method";
const HDR_NAME: &str = "mcp-name";

/// Non-queueing concurrency limiter for in-flight `/mcp` tool calls.
#[derive(Default)]
pub struct McpLimiter {
    inner: Arc<Mutex<LimiterState>>,
    workers: Arc<Mutex<LimiterState>>,
    waits: Arc<Mutex<LimiterState>>,
}

#[derive(Default)]
struct LimiterState {
    total: usize,
    by_token: HashMap<String, usize>,
}

/// RAII guard that frees the global and per-token call slots on drop,
/// including on timeout or client disconnect.
struct McpSlot {
    limiter: Arc<Mutex<LimiterState>>,
    token_key: String,
}

impl Drop for McpSlot {
    fn drop(&mut self) {
        let mut st = self.limiter.lock().unwrap_or_else(|p| p.into_inner());
        st.total = st.total.saturating_sub(1);
        if let Some(count) = st.by_token.get_mut(&self.token_key) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                st.by_token.remove(&self.token_key);
            }
        }
    }
}

fn try_acquire_slot(caches: Arc<RuntimeCaches>, token_key: String) -> Option<McpSlot> {
    acquire(&caches.mcp_limiter.inner, token_key)
}
fn acquire(limiter: &Arc<Mutex<LimiterState>>, token_key: String) -> Option<McpSlot> {
    let mut st = limiter.lock().unwrap_or_else(|p| p.into_inner());
    let per_tok = st.by_token.get(&token_key).copied().unwrap_or(0);
    if st.total >= MAX_CONCURRENT_CALLS || per_tok >= MAX_CONCURRENT_CALLS_PER_TOKEN {
        return None;
    }
    st.total += 1;
    *st.by_token.entry(token_key.clone()).or_insert(0) += 1;
    drop(st);
    Some(McpSlot {
        limiter: limiter.clone(),
        token_key,
    })
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route(
            remote_mcp::MCP_PATH,
            post(handle_post)
                .get(handle_method_not_allowed)
                .delete(handle_method_not_allowed),
        )
        .layer(RequestBodyLimitLayer::new(MAX_BODY_BYTES))
}

fn no_store(mut res: Response) -> Response {
    res.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    res
}

fn oauth_style_error(status: StatusCode, error: &str, description: &str) -> Response {
    no_store(
        (
            status,
            Json(json!({
                "error": error,
                "error_description": description,
            })),
        )
            .into_response(),
    )
}

fn json_rpc_response(status: StatusCode, body: Value) -> Response {
    no_store((status, Json(body)).into_response())
}

fn jsonrpc_error_no_id(code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "error": { "code": code, "message": message },
    })
}

fn extract_bearer(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(header::AUTHORIZATION)?
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")
        .map(str::trim)
        .filter(|t| !t.is_empty())
}

fn is_application_json(headers: &HeaderMap) -> bool {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| {
            ct.split(';')
                .next()
                .is_some_and(|mime| mime.trim().eq_ignore_ascii_case("application/json"))
        })
}

fn wants_sse(headers: &HeaderMap) -> bool {
    headers
        .get_all(header::ACCEPT)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|s| s.split(','))
        .any(|item| {
            let mut parts = item.split(';');
            let Some(mime) = parts.next() else {
                return false;
            };
            if !mime.trim().eq_ignore_ascii_case("text/event-stream") {
                return false;
            }
            !parts.any(|p| {
                p.trim()
                    .strip_prefix("q=")
                    .or_else(|| p.trim().strip_prefix("Q="))
                    .is_some_and(|q| q.trim() == "0" || q.trim() == "0.0")
            })
        })
}

fn single_header<'a>(headers: &'a HeaderMap, name: &str) -> Result<Option<&'a str>, &'static str> {
    let mut all = headers.get_all(name).iter();
    let Some(first) = all.next() else {
        return Ok(None);
    };
    if all.next().is_some() {
        return Err("duplicate header");
    }
    first
        .to_str()
        .map(Some)
        .map_err(|_| "header is not valid UTF-8")
}

fn decode_mcp_name(raw: &str) -> Result<String, &'static str> {
    if let Some(rest) = raw.strip_prefix("=?base64?") {
        let Some(encoded) = rest.strip_suffix("?=") else {
            return Err("invalid base64 encoding in Mcp-Name");
        };
        let bytes = STANDARD
            .decode(encoded)
            .map_err(|_| "invalid base64 encoding in Mcp-Name")?;
        String::from_utf8(bytes).map_err(|_| "Mcp-Name base64 payload is not valid UTF-8")
    } else {
        Ok(raw.to_string())
    }
}

fn unsupported_version_response(id: Value, requested: &Value) -> Response {
    json_rpc_response(
        StatusCode::BAD_REQUEST,
        protocol::error_with_data(
            id,
            UNSUPPORTED_PROTOCOL_VERSION,
            "Unsupported protocol version",
            Some(json!({
                "supported": protocol::supported_versions(),
                "requested": requested,
            })),
        ),
    )
}

fn header_mismatch_response(id: Value, detail: &str) -> Response {
    json_rpc_response(
        StatusCode::BAD_REQUEST,
        protocol::error(id, HEADER_MISMATCH, &format!("Header mismatch: {detail}")),
    )
}

fn www_authenticate_unauthorized(base: &str, headless: bool, invalid_token: bool) -> String {
    let mut parts = Vec::with_capacity(3);
    if invalid_token {
        parts.push("error=\"invalid_token\"".to_string());
    }
    if !headless {
        parts.push(format!(
            "resource_metadata=\"{base}/.well-known/oauth-protected-resource/mcp\""
        ));
    }
    parts.push(format!("scope=\"{}\"", oauth::SCOPE_READ));
    format!("Bearer {}", parts.join(", "))
}

fn www_authenticate_insufficient_scope(
    base: &str,
    headless: bool,
    scopes: &str,
    description: &str,
) -> String {
    let mut parts = vec![
        "error=\"insufficient_scope\"".to_string(),
        format!("scope=\"{scopes}\""),
    ];
    if !headless {
        parts.push(format!(
            "resource_metadata=\"{base}/.well-known/oauth-protected-resource/mcp\""
        ));
    }
    parts.push(format!("error_description=\"{description}\""));
    format!("Bearer {}", parts.join(", "))
}

struct VerifiedCaller {
    base: String,
    client_ip: String,
    bearer: String,
    auth: Auth<Viewer>,
    headless: bool,
}

/// Steps 1-3 shared by `POST`, `GET`, and `DELETE`.
async fn verify_request(
    state: &AppState,
    headers: &HeaderMap,
    addr: SocketAddr,
) -> Result<VerifiedCaller, Response> {
    let headless = state.config.mode == ServerMode::Headless;
    let enabled = remote_mcp::is_enabled(&state.db).await.unwrap_or(false);
    if !enabled {
        return Err(oauth_style_error(
            StatusCode::NOT_FOUND,
            "not_found",
            "Remote MCP is not enabled",
        ));
    }
    let Some(base) = remote_mcp::public_base(state, headers, Some(addr.ip())).await else {
        return Err(oauth_style_error(
            StatusCode::NOT_FOUND,
            "not_found",
            "Remote MCP requires a dashboard domain with HTTPS",
        ));
    };

    let mut origins = headers.get_all(header::ORIGIN).iter();
    if let Some(origin) = origins.next() {
        let valid = origins.next().is_none() && origin.to_str().ok() == Some(base.as_str());
        if !valid {
            return Err(json_rpc_response(
                StatusCode::FORBIDDEN,
                jsonrpc_error_no_id(ORIGIN_ERROR_CODE, "Invalid Origin header"),
            ));
        }
    }

    let client_ip = auth::real_ip(headers, addr.ip()).to_string();
    let bearer = extract_bearer(headers);
    let rate_key = format!("{AUTH_RATE_PREFIX}{client_ip}");
    let resource = format!("{base}/mcp");
    let auth = match auth::mcp_principal(state, headers, Some(&client_ip), &resource).await {
        Ok(a) => a,
        Err(ApiError::Unauthorized) => {
            // Only failures are limited: chat apps share egress addresses, so one broken
            // client must not lock out connections that still work.
            if bearer.is_some() {
                if auth::check_rate(state, &rate_key, AUTH_RATE_MAX)
                    .await
                    .is_err()
                {
                    return Err(oauth_style_error(
                        StatusCode::TOO_MANY_REQUESTS,
                        "rate_limited",
                        "Too many failed authentication attempts, try again later",
                    ));
                }
                let _ = auth::record_failure(state, &rate_key).await;
            }
            let mut res = oauth_style_error(
                StatusCode::UNAUTHORIZED,
                if bearer.is_some() {
                    "invalid_token"
                } else {
                    "unauthorized"
                },
                if bearer.is_some() {
                    "Invalid or expired bearer token"
                } else {
                    "Bearer token required"
                },
            );
            let www = www_authenticate_unauthorized(&base, headless, bearer.is_some());
            if let Ok(val) = HeaderValue::from_str(&www) {
                res.headers_mut().insert(header::WWW_AUTHENTICATE, val);
            }
            return Err(res);
        }
        Err(ApiError::Forbidden(msg)) => {
            return Err(oauth_style_error(StatusCode::FORBIDDEN, "forbidden", msg));
        }
        Err(ApiError::NotFound(_)) => {
            return Err(oauth_style_error(
                StatusCode::NOT_FOUND,
                "not_found",
                "Remote MCP is not enabled",
            ));
        }
        Err(err) => {
            tracing::error!(error = ?err, "remote mcp authentication failed");
            return Err(oauth_style_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                "Authentication check failed",
            ));
        }
    };

    Ok(VerifiedCaller {
        base,
        client_ip,
        bearer: bearer.unwrap_or_default().to_owned(),
        auth,
        headless,
    })
}

async fn handle_method_not_allowed(
    State(state): State<AppState>,
    headers: HeaderMap,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
) -> Response {
    if let Err(res) = verify_request(&state, &headers, addr).await {
        return res;
    }
    let mut res = StatusCode::METHOD_NOT_ALLOWED.into_response();
    res.headers_mut()
        .insert(header::ALLOW, HeaderValue::from_static("POST"));
    no_store(res)
}

/// Validates MCP protocol headers against the parsed JSON-RPC object and returns its era.
#[allow(clippy::result_large_err)]
fn validate_headers(headers: &HeaderMap, message: &Value) -> Result<Era, Response> {
    let id = message.get("id").cloned().unwrap_or(Value::Null);
    let method = message.get("method").and_then(Value::as_str);
    let params = message.get("params");
    let body_meta_ver = params
        .and_then(|p| p.get("_meta"))
        .and_then(|m| m.get(PROTOCOL_VERSION_META_KEY));

    if let Some(requested) = body_meta_ver {
        // Unsupported version (-32022) must be checked before comparing other headers.
        let Some(ver) = requested.as_str().filter(|v| MODERN_VERSIONS.contains(v)) else {
            return Err(unsupported_version_response(id, requested));
        };
        let hdr_ver = single_header(headers, HDR_PROTOCOL_VERSION)
            .map_err(|e| header_mismatch_response(id.clone(), e))?;
        if hdr_ver != Some(ver) {
            return Err(header_mismatch_response(
                id,
                "MCP-Protocol-Version header must match params._meta protocolVersion",
            ));
        }
        if let Some(method_name) = method {
            let hdr_method = single_header(headers, HDR_METHOD)
                .map_err(|e| header_mismatch_response(id.clone(), e))?;
            if hdr_method != Some(method_name) {
                return Err(header_mismatch_response(
                    id,
                    "Mcp-Method header must match method",
                ));
            }
            let field = match method_name {
                "tools/call" | "prompts/get" => Some("name"),
                "resources/read" => Some("uri"),
                "tasks/get" | "tasks/update" | "tasks/cancel" => Some("taskId"),
                _ => None,
            };
            if let Some(field) = field {
                let raw_name = single_header(headers, HDR_NAME)
                    .map_err(|e| header_mismatch_response(id.clone(), e))?
                    .ok_or_else(|| {
                        header_mismatch_response(id.clone(), "Mcp-Name header is required")
                    })?;
                let decoded_name = decode_mcp_name(raw_name)
                    .map_err(|e| header_mismatch_response(id.clone(), e))?;
                let body_name = params.and_then(|p| p.get(field)).and_then(Value::as_str);
                if body_name != Some(decoded_name.as_str()) {
                    return Err(header_mismatch_response(
                        id,
                        "Mcp-Name header must match the request target",
                    ));
                }
            }
        }
        return Ok(Era::Modern);
    }

    if method == Some("initialize") {
        return Ok(Era::Legacy);
    }

    if let Some(hdr_ver) = single_header(headers, HDR_PROTOCOL_VERSION)
        .map_err(|e| header_mismatch_response(id.clone(), e))?
    {
        if MODERN_VERSIONS.contains(&hdr_ver) {
            return Err(header_mismatch_response(
                id,
                "MCP-Protocol-Version specifies a modern version but params._meta protocolVersion is missing",
            ));
        }
        if !LEGACY_VERSIONS.contains(&hdr_ver) {
            return Err(unsupported_version_response(
                id,
                &Value::String(hdr_ver.to_owned()),
            ));
        }
    }

    Ok(Era::Legacy)
}

async fn handle_forbidden(
    state: &AppState,
    caller: &VerifiedCaller,
    id: Value,
    era: Era,
    tool: &'static Tool,
) -> Response {
    if caller.auth.token_kind == Some(TokenKind::Oauth) {
        let member_role_str: Option<String> =
            sqlx::query_scalar("SELECT role FROM memberships WHERE org_id = ? AND user_id = ?")
                .bind(&caller.auth.org_id)
                .bind(&caller.auth.user_id)
                .fetch_optional(&state.db)
                .await
                .ok()
                .flatten();
        let member_role = member_role_str
            .as_deref()
            .and_then(Role::parse)
            .unwrap_or(Role::Viewer);
        if tool.min_role > member_role {
            let body = protocol::tool_result(
                id,
                era,
                Value::String(format!(
                    "Your Hoplet role ({}) does not allow `{}` (requires `{}`). Raising this connection's access cannot grant it.",
                    member_role.as_str(),
                    tool.name,
                    tool.min_role.as_str()
                )),
                true,
            );
            return json_rpc_response(StatusCode::OK, body);
        }

        let scopes = oauth::role_to_scopes(tool.min_role);
        let desc = format!(
            "This connection needs the {} role to run {}",
            tool.min_role.as_str(),
            tool.name
        );
        let www = www_authenticate_insufficient_scope(&caller.base, caller.headless, scopes, &desc);
        let mut res = json_rpc_response(
            StatusCode::FORBIDDEN,
            protocol::error(
                id,
                INSUFFICIENT_SCOPE_CODE,
                &format!(
                    "Insufficient access for `{}` (requires `{}`). The user can raise this connection's access in Hoplet under Settings → Connections.",
                    tool.name,
                    tool.min_role.as_str()
                ),
            ),
        );
        if let Ok(val) = HeaderValue::from_str(&www) {
            res.headers_mut().insert(header::WWW_AUTHENTICATE, val);
        }
        return res;
    }

    let body = protocol::tool_result(
        id,
        era,
        Value::String(format!(
            "Your API token role ({}) does not allow `{}` (requires `{}`).",
            caller.auth.role.as_str(),
            tool.name,
            tool.min_role.as_str()
        )),
        true,
    );
    json_rpc_response(StatusCode::OK, body)
}

fn loopback_options(state: &AppState, caller: &VerifiedCaller) -> hoplet_client::ClientOptions {
    let mut opts =
        hoplet_client::ClientOptions::new(format!("http://127.0.0.1:{}", state.config.listen_port));
    opts.token = Some(caller.bearer.clone());
    opts.user_agent = concat!("hoplet-mcp/", env!("CARGO_PKG_VERSION")).into();
    opts.extra_headers = vec![
        (
            remote_mcp::INTERNAL_HEADER,
            remote_mcp::internal_secret().to_owned(),
        ),
        ("x-forwarded-for", caller.client_ip.clone()),
    ];

    opts
}
// The worker can only update the originating credential's task. It never
// uses this snapshot to call tools, read server data or grant authorization.
struct WorkerLedger {
    state: AppState,
    auth: Auth<Viewer>,
    _permit: McpSlot,
}
impl hoplet_mcp::tasks::Ledger for WorkerLedger {
    async fn record(
        &self,
        id: &str,
        update: hoplet_api::UpdateMcpTaskRequest,
    ) -> Option<hoplet_api::McpTaskStatus> {
        let task = match crate::mcp_tasks::update_task(&self.state, &self.auth, id, &update).await {
            Ok(task) => task,
            Err(_) => crate::mcp_tasks::get_task(&self.state, &self.auth, id)
                .await
                .ok()?,
        };
        Some(task.status)
    }
}

struct ToolCall {
    task: Option<Value>,
    id: Value,
    era: Era,
    tool: &'static Tool,
    args: Map<String, Value>,
}

async fn run_tool_call(
    state: AppState,
    caller: VerifiedCaller,
    slot: McpSlot,
    call: ToolCall,
    progress: Option<ProgressSink>,
) -> Value {
    let ToolCall {
        task,
        id,
        era,
        tool,
        args,
    } = call;
    let _slot = slot;
    let started = Instant::now();
    let conn_name = caller
        .auth
        .token_name
        .as_deref()
        .unwrap_or("unknown")
        .to_owned();

    let opts = loopback_options(&state, &caller);
    let api = match hoplet_mcp::api::Client::new(opts) {
        Ok(c) => c,
        Err(e) => {
            tracing::error!(error = ?e, tool = tool.name, "failed to build loopback mcp client");
            return protocol::tool_result(
                id,
                era,
                Value::String("internal error preparing tool call".into()),
                true,
            );
        }
    };

    if let Some(body) = task {
        let worker = api.clone();
        let ledger = WorkerLedger {
            state,
            auth: caller.auth,
            _permit: _slot,
        };
        return hoplet_mcp::tasks::start(api,id,era,body,progress,ledger,move |tx|async move {
            hoplet_telemetry::count("mcp.call",tool.name);
            let ctx = ToolContext {
                api: &worker,
                server_url: &caller.base,
                wait_limit: hoplet_mcp::tasks::WAIT,
                workspace: None,
            };
            let out=tools::run_tracked(&ctx,tool.name,&args,None,Some(tx)).await;
            let is_error=out.as_ref().map_or(true,|out|out.failed);
            if is_error{hoplet_telemetry::count("mcp.failed",tool.name);}
            tracing::info!(tool=tool.name,connection=%conn_name,duration_ms=started.elapsed().as_millis() as u64,is_error,"remote mcp tool call");
            out
        })
        .await;
    }
    let ctx = ToolContext {
        api: &api,
        server_url: &caller.base,
        wait_limit: REMOTE_WAIT_LIMIT,
        workspace: None,
    };

    let outcome =
        tokio::time::timeout(CALL_TIMEOUT, tools::run(&ctx, tool.name, &args, progress)).await;

    let (payload, is_error) = match outcome {
        Ok(Ok(out)) => (out.value, out.failed),
        Ok(Err(err)) => (Value::String(err.to_string()), true),
        Err(_) => (
            Value::String(format!(
                "Tool `{}` timed out after {}s. Check the resulting state before retrying.",
                tool.name,
                CALL_TIMEOUT.as_secs()
            )),
            true,
        ),
    };

    hoplet_telemetry::count("mcp.call", tool.name);
    if is_error {
        hoplet_telemetry::count("mcp.failed", tool.name);
    }
    tracing::info!(
        tool = tool.name,
        connection = %conn_name,
        duration_ms = started.elapsed().as_millis() as u64,
        is_error,
        "remote mcp tool call"
    );

    protocol::tool_result(id, era, payload, is_error)
}

enum SseState {
    Running {
        fut: Pin<Box<dyn Future<Output = Value> + Send>>,
        rx: mpsc::Receiver<Value>,
    },
    Draining {
        rx: mpsc::Receiver<Value>,
        final_msg: Option<Value>,
    },
    Done,
}

fn sse_response(
    fut: Pin<Box<dyn Future<Output = Value> + Send>>,
    rx: mpsc::Receiver<Value>,
) -> Response {
    let initial = SseState::Running { fut, rx };
    let body_stream = stream::unfold(initial, |mut st| async move {
        loop {
            match st {
                SseState::Running {
                    ref mut fut,
                    ref mut rx,
                } => {
                    let next_item = std::future::poll_fn(|cx| {
                        if let Poll::Ready(Some(notif)) = rx.poll_recv(cx) {
                            return Poll::Ready(Ok(notif));
                        }
                        match fut.as_mut().poll(cx) {
                            Poll::Ready(final_msg) => Poll::Ready(Err(final_msg)),
                            Poll::Pending => Poll::Pending,
                        }
                    })
                    .await;
                    match next_item {
                        Ok(notif) => {
                            let evt = Event::default().event("message").data(notif.to_string());
                            return Some((Ok::<Event, Infallible>(evt), st));
                        }
                        Err(final_msg) => {
                            let SseState::Running { rx, .. } = st else {
                                unreachable!()
                            };
                            st = SseState::Draining {
                                rx,
                                final_msg: Some(final_msg),
                            };
                        }
                    }
                }
                SseState::Draining {
                    ref mut rx,
                    ref mut final_msg,
                } => {
                    if let Ok(notif) = rx.try_recv() {
                        let evt = Event::default().event("message").data(notif.to_string());
                        return Some((Ok::<Event, Infallible>(evt), st));
                    }
                    let msg = final_msg.take();
                    st = SseState::Done;
                    if let Some(val) = msg {
                        let evt = Event::default().event("message").data(val.to_string());
                        return Some((Ok::<Event, Infallible>(evt), st));
                    }
                    return None;
                }
                SseState::Done => return None,
            }
        }
    });

    let mut res = Sse::new(body_stream)
        .keep_alive(KeepAlive::new().interval(SSE_KEEP_ALIVE).text("keep-alive"))
        .into_response();
    res.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    res.headers_mut().insert(
        header::HeaderName::from_static("x-accel-buffering"),
        HeaderValue::from_static("no"),
    );
    res
}

fn reply_status(era: Era, body: &Value) -> StatusCode {
    match body
        .get("error")
        .and_then(|e| e.get("code"))
        .and_then(Value::as_i64)
    {
        Some(UNSUPPORTED_PROTOCOL_VERSION | PARSE_ERROR | INVALID_REQUEST) => {
            StatusCode::BAD_REQUEST
        }
        Some(METHOD_NOT_FOUND) if era == Era::Modern => StatusCode::NOT_FOUND,
        _ => StatusCode::OK,
    }
}

async fn handle_post(
    State(state): State<AppState>,
    headers: HeaderMap,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    body: Bytes,
) -> Response {
    let caller = match verify_request(&state, &headers, addr).await {
        Ok(c) => c,
        Err(res) => return res,
    };

    if !is_application_json(&headers) {
        return json_rpc_response(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            jsonrpc_error_no_id(INVALID_REQUEST, "Content-Type must be application/json"),
        );
    }

    let Ok(text) = std::str::from_utf8(&body) else {
        return json_rpc_response(
            StatusCode::BAD_REQUEST,
            protocol::error(Value::Null, PARSE_ERROR, "request body is not valid UTF-8"),
        );
    };
    let Ok(parsed) = serde_json::from_str::<Value>(text) else {
        return json_rpc_response(
            StatusCode::BAD_REQUEST,
            protocol::error(Value::Null, PARSE_ERROR, "the body is not valid JSON"),
        );
    };
    if !parsed.is_object() {
        return json_rpc_response(
            StatusCode::BAD_REQUEST,
            protocol::error(
                Value::Null,
                INVALID_REQUEST,
                "expected a JSON-RPC request object",
            ),
        );
    }

    let era = match validate_headers(&headers, &parsed) {
        Ok(e) => e,
        Err(res) => return res,
    };

    let step = protocol::dispatch(
        text,
        Profile::Remote {
            role: caller.auth.role,
        },
    );
    match step {
        Step::Silent | Step::Cancel { .. } => no_store(StatusCode::ACCEPTED.into_response()),
        Step::Reply(resp) => json_rpc_response(reply_status(era, &resp), resp),
        Step::Forbidden { id, tool } => handle_forbidden(&state, &caller, id, era, tool).await,
        Step::Read { id, era, resource } => {
            let profile = Profile::Remote {
                role: caller.auth.role,
            };
            let key = caller
                .auth
                .token_id
                .clone()
                .unwrap_or_else(|| caller.auth.credential_hash.clone());
            let Some(_slot) = try_acquire_slot(state.caches.clone(), key) else {
                return json_rpc_response(
                    StatusCode::TOO_MANY_REQUESTS,
                    protocol::error(id, -32000, "Too many calls"),
                );
            };
            let Ok(api) = hoplet_mcp::api::Client::new(loopback_options(&state, &caller)) else {
                return json_rpc_response(
                    StatusCode::OK,
                    protocol::error(id, -32603, "Resource unavailable"),
                );
            };
            let result = tokio::time::timeout(
                CALL_TIMEOUT,
                hoplet_mcp::resources::response(&api, profile, id.clone(), era, resource),
            )
            .await
            .unwrap_or_else(|_| protocol::error(id, -32603, "Resource timed out"));
            json_rpc_response(reply_status(era, &result), result)
        }
        Step::Task {
            id,
            era,
            request,
            progress_token,
        } => {
            let Ok(api) = hoplet_mcp::api::Client::new(loopback_options(&state, &caller)) else {
                return json_rpc_response(StatusCode::OK, hoplet_mcp::tasks::unavailable(id));
            };
            let key = caller
                .auth
                .token_id
                .clone()
                .unwrap_or_else(|| caller.auth.credential_hash.clone());
            let slot = if request.method == "tasks/result" {
                let Some(slot) = acquire(&state.caches.mcp_limiter.waits, key) else {
                    return json_rpc_response(
                        StatusCode::TOO_MANY_REQUESTS,
                        protocol::error(id, -32000, "Too many task waits"),
                    );
                };
                Some(slot)
            } else {
                None
            };
            let run = move |progress| async move {
                let _permit = slot;
                let task_id = request.task_id.clone();
                let wait = request.method == "tasks/result";
                let query = hoplet_mcp::tasks::query(&api, id.clone(), era, request, progress);
                if !wait {
                    return query.await;
                }
                tokio::time::timeout(REMOTE_WAIT_LIMIT, query)
                    .await
                    .unwrap_or_else(|_| {
                        protocol::error_with_data(
                            id,
                            -32000,
                            "Task still running. Retry tasks/result with the same taskId.",
                            Some(json!({"taskId":task_id,"retryable":true,"retryAfterMs":2000})),
                        )
                    })
            };
            if let Some(token) = progress_token
                && wants_sse(&headers)
            {
                let (tx, rx) = mpsc::channel(PROGRESS_CHANNEL_CAP);
                sse_response(Box::pin(run(Some(ProgressSink::new(token, tx)))), rx)
            } else {
                json_rpc_response(StatusCode::OK, run(None).await)
            }
        }
        Step::Call {
            task,
            id,
            era,
            tool,
            args,
            progress_token,
        } => {
            let token_key = caller
                .auth
                .token_id
                .clone()
                .unwrap_or_else(|| caller.auth.credential_hash.clone());
            let permit = if task.is_some() {
                acquire(&state.caches.mcp_limiter.workers, token_key)
            } else {
                try_acquire_slot(state.caches.clone(), token_key)
            };
            let Some(slot) = permit else {
                return json_rpc_response(
                    StatusCode::OK,
                    protocol::tool_result(
                        id,
                        era,
                        Value::String("too many calls at once, try again shortly".into()),
                        true,
                    ),
                );
            };

            let call = ToolCall {
                task,
                id,
                era,
                tool,
                args,
            };
            let use_sse = progress_token.is_some() && wants_sse(&headers);
            if use_sse {
                let (tx, rx) = mpsc::channel(PROGRESS_CHANNEL_CAP);
                let progress = progress_token.map(|tok| ProgressSink::new(tok, tx));
                let fut = Box::pin(run_tool_call(state, caller, slot, call, progress));
                sse_response(fut, rx)
            } else {
                let resp = run_tool_call(state, caller, slot, call, None).await;
                json_rpc_response(StatusCode::OK, resp)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        crypto, proxy,
        runtime::{
            BuildSpec, ContainerSpec, ContainerState, EngineInfo, ExecOutcome, Health, LogOptions,
            LogSink, LogStream, PlanSpec, Runtime, Shell, Started, Usage,
        },
        state::{Config, now, test_support, ts},
    };
    use hoplet_api::{Access, TlsMode};
    use sqlx::Row;

    const MODERN_VER: &str = "2026-07-28";
    const LEGACY_VER: &str = "2025-11-25";

    struct FakeRuntime;
    #[async_trait::async_trait]
    impl Runtime for FakeRuntime {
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
            Box::pin(stream::empty())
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

    struct TestServer {
        _dir: tempfile::TempDir,
        state: AppState,
        base: String,
        task: tokio::task::JoinHandle<()>,
    }

    impl Drop for TestServer {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    async fn start_server(mode: ServerMode, enabled: bool) -> TestServer {
        let (dir, mut state, _, listener) = test_support::test_state_with_listener().await;
        state.runtime = Arc::new(FakeRuntime);
        state.config = Arc::new(Config {
            mode,
            ..(*state.config).clone()
        });
        remote_mcp::set_enabled(&state.db, enabled).await.unwrap();
        let (base, task) = test_support::serve_on(listener, crate::routes::app(state.clone()));
        TestServer {
            _dir: dir,
            state,
            base,
            task,
        }
    }

    async fn insert_user(state: &AppState, id: &str, email: &str, role: &str) {
        sqlx::query("INSERT INTO users (id, email, name, password_hash) VALUES (?, ?, ?, 'x')")
            .bind(id)
            .bind(email)
            .bind(id)
            .execute(&state.db)
            .await
            .unwrap();
        sqlx::query("INSERT INTO memberships (org_id, user_id, role) VALUES ('org', ?, ?)")
            .bind(id)
            .bind(role)
            .execute(&state.db)
            .await
            .unwrap();
    }

    async fn insert_api_token(
        state: &AppState,
        id: &str,
        user_id: &str,
        name: &str,
        role: &str,
    ) -> String {
        let raw = format!("hoplet_api_{}", crypto::random_token(16));
        sqlx::query(
            "INSERT INTO api_tokens (id, org_id, user_id, name, token_hash, prefix, role, kind)
             VALUES (?, 'org', ?, ?, ?, 'hoplet_api', ?, 'api')",
        )
        .bind(id)
        .bind(user_id)
        .bind(name)
        .bind(crypto::hash_token(&raw))
        .bind(role)
        .execute(&state.db)
        .await
        .unwrap();
        raw
    }

    async fn insert_oauth_connection(
        state: &AppState,
        conn_id: &str,
        user_id: &str,
        name: &str,
        role: &str,
        resource: &str,
    ) -> String {
        let client_id = format!("client_{conn_id}");
        let access_tok = format!("hoplet_oa_{}", crypto::random_token(16));
        let exp = ts(time::OffsetDateTime::now_utc() + time::Duration::hours(1));
        let created = now();
        sqlx::query(
            "INSERT OR IGNORE INTO oauth_clients (client_id, source, name, redirect_uris, auth_method, created_at)
             VALUES (?, 'dynamic', ?, '[\"https://client.example/cb\"]', 'none', ?)",
        )
        .bind(&client_id)
        .bind(name)
        .bind(&created)
        .execute(&state.db)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO api_tokens (id, org_id, user_id, name, token_hash, prefix, role, kind, created_at)
             VALUES (?, 'org', ?, ?, ?, 'hoplet_mcp', ?, 'oauth', ?)",
        )
        .bind(conn_id)
        .bind(user_id)
        .bind(name)
        .bind(format!("oauth:{conn_id}"))
        .bind(role)
        .bind(&created)
        .execute(&state.db)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO oauth_connections (token_id, client_id, client_host, resource)
             VALUES (?, ?, 'client.example', ?)",
        )
        .bind(conn_id)
        .bind(&client_id)
        .bind(resource)
        .execute(&state.db)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO oauth_tokens (token_hash, token_id, kind, expires_at, created_at)
             VALUES (?, ?, 'access', ?, ?)",
        )
        .bind(crypto::hash_token(&access_tok))
        .bind(conn_id)
        .bind(&exp)
        .bind(&created)
        .execute(&state.db)
        .await
        .unwrap();
        access_tok
    }

    async fn insert_app(state: &AppState, id: &str, name: &str) {
        sqlx::query(
            "INSERT INTO apps (id, org_id, project_id, name, slug, source_kind, image, port, status, webhook_secret)
             VALUES (?, 'org', 'project', ?, ?, 'image', 'nginx:alpine', 80, 'stopped', 'unused')",
        )
        .bind(id)
        .bind(name)
        .bind(name)
        .execute(&state.db)
        .await
        .unwrap();
    }

    fn http() -> reqwest::Client {
        reqwest::Client::builder().build().unwrap()
    }

    async fn post_mcp(
        client: &reqwest::Client,
        base: &str,
        token: Option<&str>,
        body: Value,
        extra: &[(&str, &str)],
    ) -> reqwest::Response {
        let mut req = client
            .post(format!("{base}/mcp"))
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(t) = token {
            req = req.bearer_auth(t);
        }
        for (k, v) in extra {
            req = req.header(*k, *v);
        }
        req.body(serde_json::to_string(&body).unwrap())
            .send()
            .await
            .unwrap()
    }

    fn modern_body(id: i64, method: &str, mut params: Value) -> Value {
        if !params.is_object() {
            params = json!({});
        }
        let meta = params
            .as_object_mut()
            .unwrap()
            .entry("_meta")
            .or_insert_with(|| json!({}));
        meta.as_object_mut()
            .unwrap()
            .insert(PROTOCOL_VERSION_META_KEY.into(), json!(MODERN_VER));
        json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        })
    }

    #[tokio::test]
    async fn task_and_context_round_trip_through_oauth_loopback() {
        let srv = start_server(ServerMode::Full, true).await;
        let client = http();
        let token = insert_oauth_connection(
            &srv.state,
            "task-conn",
            "owner",
            "Test",
            "developer",
            &format!("{}/mcp", srv.base),
        )
        .await;
        let rpc = async |method: &str, params: Value| {
            post_mcp(
                &client,
                &srv.base,
                Some(&token),
                json!({"jsonrpc":"2.0","id":1,"method":method,"params":params}),
                &[],
            )
            .await
            .json::<Value>()
            .await
            .unwrap()
        };
        for (method, field, count) in [
            ("resources/list", "resources", 2),
            ("resources/templates/list", "resourceTemplates", 5),
            ("prompts/list", "prompts", 5),
        ] {
            let response = rpc(method, json!({})).await;
            assert_eq!(response["result"][field].as_array().unwrap().len(), count);
        }
        let prompt = rpc(
            "prompts/get",
            json!({"name":"diagnose-crash","arguments":{"app_id":"web"}}),
        )
        .await;
        assert!(
            prompt["result"]["messages"][0]["content"]["text"]
                .as_str()
                .unwrap()
                .contains("diagnose_app")
        );
        let health = rpc("resources/read", json!({"uri":"hoplet://server/health"})).await;
        assert_eq!(
            health["result"]["contents"][0]["uri"], "hoplet://server/health",
            "{health}"
        );
        // A nonexistent app exercises detached failure without starting a real build.
        let response = rpc(
            "tools/call",
            json!({"name":"deploy_app","arguments":{"app":"nonexistent"},"task":{}}),
        )
        .await;
        let task = &response["result"]["task"];
        assert_eq!(task["status"], "working", "{response}");
        let params = json!({"taskId":task["taskId"]});
        let result =
            tokio::time::timeout(Duration::from_secs(10), rpc("tasks/result", params.clone()))
                .await
                .unwrap();
        assert_eq!(result["result"]["isError"], true, "{result}");
        assert_eq!(
            result["result"]["structuredContent"]["code"], "operation_failed",
            "{result}"
        );
        let get = rpc("tasks/get", params).await;
        assert_eq!(get["result"]["status"], "failed");
        assert!(get["result"].get("result").is_none());
        let list = rpc("tasks/list", json!({})).await;
        assert_eq!(list["result"]["tasks"][0]["taskId"], task["taskId"]);
    }

    #[tokio::test]
    async fn modern_tasks_require_opt_in_and_preserve_tool_errors() {
        let srv = start_server(ServerMode::Full, true).await;
        let client = http();
        let token = insert_oauth_connection(
            &srv.state,
            "modern-tasks",
            "owner",
            "Test",
            "developer",
            &format!("{}/mcp", srv.base),
        )
        .await;
        let rpc = async |method: &str, target: &str, mut params: Value, opt_in: bool| {
            if opt_in {
                params["_meta"] = json!({"io.modelcontextprotocol/clientCapabilities":{"extensions":{"io.modelcontextprotocol/tasks":{}}}});
            }
            post_mcp(
                &client,
                &srv.base,
                Some(&token),
                modern_body(1, method, params),
                &[
                    (HDR_PROTOCOL_VERSION, MODERN_VER),
                    (HDR_METHOD, method),
                    (HDR_NAME, target),
                ],
            )
            .await
            .json::<Value>()
            .await
            .unwrap()
        };
        let missing = rpc("tasks/get", "unknown", json!({"taskId":"unknown"}), false).await;
        assert_eq!(missing["error"]["code"], -32021, "{missing}");
        let invalid = rpc(
            "resources/read",
            "hoplet://bad",
            json!({"uri":"hoplet://bad"}),
            false,
        )
        .await;
        assert_eq!(invalid["error"]["code"], -32602, "{invalid}");
        let health = rpc(
            "resources/read",
            "hoplet://server/health",
            json!({"uri":"hoplet://server/health"}),
            false,
        )
        .await;
        assert_eq!(health["result"]["ttlMs"], 0);
        let created = rpc(
            "tools/call",
            "deploy_app",
            json!({"name":"deploy_app","arguments":{"app":"no-such-app"}}),
            true,
        )
        .await;
        assert_eq!(created["result"]["resultType"], "task", "{created}");
        let id = created["result"]["taskId"].as_str().unwrap();
        let held: Vec<_> = (0..MAX_CONCURRENT_CALLS_PER_TOKEN)
            .filter_map(|_| acquire(&srv.state.caches.mcp_limiter.workers, "modern-tasks".into()))
            .collect();
        assert!(!held.is_empty());
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let reply = rpc("tasks/get", id, json!({"taskId":id}), true).await;
                if reply["result"]["status"] != "working" {
                    assert_eq!(reply["result"]["status"], "completed", "{reply}");
                    assert_eq!(reply["result"]["result"]["isError"], true);
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn detached_ledger_survives_oauth_expiry_without_extending_access() {
        use hoplet_api::{CreateMcpTaskRequest, McpTaskStatus, UpdateMcpTaskRequest};
        use hoplet_mcp::tasks::Ledger;
        let srv = start_server(ServerMode::Full, true).await;
        let resource = format!("{}/mcp", srv.base);
        let token = insert_oauth_connection(
            &srv.state,
            "expiring",
            "owner",
            "Test",
            "developer",
            &resource,
        )
        .await;
        let mut headers = HeaderMap::new();
        headers.insert(
            header::AUTHORIZATION,
            format!("Bearer {token}").parse().unwrap(),
        );
        let auth = auth::mcp_principal(&srv.state, &headers, None, &resource)
            .await
            .unwrap();
        let task = crate::mcp_tasks::create_task(
            &srv.state,
            &auth,
            &CreateMcpTaskRequest {
                tool: "deploy_app".into(),
                ttl: Some(u64::MAX),
                plan_id: None,
            },
        )
        .await
        .unwrap();
        assert_eq!(task.ttl, 86_400_000);
        for _ in 0..100 {
            crate::mcp_tasks::create_task(
                &srv.state,
                &auth,
                &CreateMcpTaskRequest {
                    tool: "deploy_app".into(),
                    ttl: None,
                    plan_id: None,
                },
            )
            .await
            .unwrap();
        }
        let page = crate::mcp_tasks::list_tasks(&srv.state, &auth, None)
            .await
            .unwrap();
        assert_eq!(page.tasks.len(), 100);
        assert!(page.next_cursor.is_some());
        let next = crate::mcp_tasks::list_tasks(&srv.state, &auth, page.next_cursor.as_deref())
            .await
            .unwrap();
        assert_eq!(next.tasks.len(), 1);
        assert!(next.next_cursor.is_none());
        assert!(
            !page
                .tasks
                .iter()
                .any(|t| t.task_id == next.tasks[0].task_id)
        );
        let ledger = WorkerLedger {
            auth,
            _permit: acquire(&srv.state.caches.mcp_limiter.workers, "expiring".into()).unwrap(),
            state: srv.state.clone(),
        };
        sqlx::query("UPDATE oauth_tokens SET expires_at='2000-01-01T00:00:00.000Z' WHERE token_id='expiring'").execute(&srv.state.db).await.unwrap();
        assert!(
            auth::mcp_principal(&srv.state, &headers, None, &resource)
                .await
                .is_err()
        );
        let status = ledger
            .record(
                &task.task_id,
                UpdateMcpTaskRequest {
                    status: McpTaskStatus::Completed,
                    stage: "done".into(),
                    result: Some(json!({"deployment_id":"dep-1"})),
                },
            )
            .await;
        assert_eq!(status, Some(McpTaskStatus::Completed));
    }

    #[tokio::test]
    async fn legacy_and_modern_end_to_end() {
        let srv = start_server(ServerMode::Full, true).await;
        let client = http();
        let tok = insert_oauth_connection(
            &srv.state,
            "conn1",
            "owner",
            "Claude Desktop",
            "developer",
            &format!("{}/mcp", srv.base),
        )
        .await;

        // Legacy: initialize -> notifications/initialized (202) -> tools/list -> tools/call list_projects
        let init = post_mcp(
            &client,
            &srv.base,
            Some(&tok),
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": { "protocolVersion": LEGACY_VER }
            }),
            &[(HDR_PROTOCOL_VERSION, "anything-ignored")],
        )
        .await;
        assert_eq!(init.status(), StatusCode::OK);
        assert!(init.headers().get("mcp-session-id").is_none());
        assert_eq!(
            init.headers().get(header::CACHE_CONTROL).unwrap(),
            "no-store"
        );
        let init_json: Value = init.json().await.unwrap();
        assert_eq!(init_json["result"]["protocolVersion"], LEGACY_VER);

        let notif = post_mcp(
            &client,
            &srv.base,
            Some(&tok),
            json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
            &[],
        )
        .await;
        assert_eq!(notif.status(), StatusCode::ACCEPTED);
        assert!(notif.text().await.unwrap().is_empty());

        let list = post_mcp(
            &client,
            &srv.base,
            Some(&tok),
            json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" }),
            &[],
        )
        .await;
        assert_eq!(list.status(), StatusCode::OK);
        let list_json: Value = list.json().await.unwrap();
        let tools = list_json["result"]["tools"].as_array().unwrap();
        assert!(tools.iter().any(|t| t["name"] == "list_projects"));
        assert!(tools.iter().any(|t| t["name"] == "deploy_app"));
        assert!(!tools.iter().any(|t| t["name"] == "delete_database"));
        assert!(!tools.iter().any(|t| t["name"] == "deploy_local"));

        let call = post_mcp(
            &client,
            &srv.base,
            Some(&tok),
            json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": { "name": "list_projects", "arguments": {} }
            }),
            &[],
        )
        .await;
        assert_eq!(call.status(), StatusCode::OK);
        let call_json: Value = call.json().await.unwrap();
        assert_eq!(call_json["result"]["isError"], false);
        assert_eq!(
            call_json["result"]["structuredContent"]["items"][0]["name"],
            "Demo"
        );

        // Modern: server/discover -> tools/list -> tools/call list_projects (with base64 Mcp-Name)
        let disc = post_mcp(
            &client,
            &srv.base,
            Some(&tok),
            modern_body(10, "server/discover", json!({})),
            &[
                (HDR_PROTOCOL_VERSION, MODERN_VER),
                (HDR_METHOD, "server/discover"),
                ("mcp-session-id", "ignored"),
                ("last-event-id", "ignored"),
            ],
        )
        .await;
        assert_eq!(disc.status(), StatusCode::OK);
        assert!(disc.headers().get("mcp-session-id").is_none());
        let disc_json: Value = disc.json().await.unwrap();
        assert_eq!(disc_json["result"]["resultType"], "complete");

        let m_list = post_mcp(
            &client,
            &srv.base,
            Some(&tok),
            modern_body(11, "tools/list", json!({})),
            &[
                (HDR_PROTOCOL_VERSION, MODERN_VER),
                (HDR_METHOD, "tools/list"),
            ],
        )
        .await;
        assert_eq!(m_list.status(), StatusCode::OK);
        let m_list_json: Value = m_list.json().await.unwrap();
        assert_eq!(m_list_json["result"]["cacheScope"], "private");

        let b64_name = format!("=?base64?{}?=", STANDARD.encode("list_projects"));
        let m_call = post_mcp(
            &client,
            &srv.base,
            Some(&tok),
            modern_body(12, "tools/call", json!({ "name": "list_projects" })),
            &[
                (HDR_PROTOCOL_VERSION, MODERN_VER),
                (HDR_METHOD, "tools/call"),
                (HDR_NAME, &b64_name),
            ],
        )
        .await;
        assert_eq!(m_call.status(), StatusCode::OK);
        let m_call_json: Value = m_call.json().await.unwrap();
        assert_eq!(m_call_json["result"]["resultType"], "complete");
        assert_eq!(
            m_call_json["result"]["structuredContent"]["items"][0]["slug"],
            "demo"
        );

        // Modern method not found -> 404.
        let m_nf = post_mcp(
            &client,
            &srv.base,
            Some(&tok),
            modern_body(13, "initialize", json!({})),
            &[
                (HDR_PROTOCOL_VERSION, MODERN_VER),
                (HDR_METHOD, "initialize"),
            ],
        )
        .await;
        assert_eq!(m_nf.status(), StatusCode::NOT_FOUND);
        let nf_json: Value = m_nf.json().await.unwrap();
        assert_eq!(nf_json["error"]["code"], METHOD_NOT_FOUND);
    }

    #[tokio::test]
    async fn auth_errors_disabled_headless_and_methods() {
        let client = http();

        // Disabled -> 404 JSON.
        let off = start_server(ServerMode::Full, false).await;
        let res = post_mcp(
            &client,
            &off.base,
            None,
            json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" }),
            &[],
        )
        .await;
        assert_eq!(res.status(), StatusCode::NOT_FOUND);
        let err: Value = res.json().await.unwrap();
        assert_eq!(err["error"], "not_found");
        drop(off);

        // Full enabled: 401 with and without token, wrong audience, device token 403, GET/DELETE.
        let srv = start_server(ServerMode::Full, true).await;
        let no_tok = post_mcp(
            &client,
            &srv.base,
            None,
            json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" }),
            &[],
        )
        .await;
        assert_eq!(no_tok.status(), StatusCode::UNAUTHORIZED);
        let www_no = no_tok
            .headers()
            .get(header::WWW_AUTHENTICATE)
            .unwrap()
            .to_str()
            .unwrap();
        assert!(www_no.contains(&format!(
            "resource_metadata=\"{}/.well-known/oauth-protected-resource/mcp\"",
            srv.base
        )));
        assert!(www_no.contains("scope=\"mcp:read\""));
        assert!(!www_no.contains("invalid_token"));

        let bad_tok = post_mcp(
            &client,
            &srv.base,
            Some("hoplet_bad_token"),
            json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" }),
            &[],
        )
        .await;
        assert_eq!(bad_tok.status(), StatusCode::UNAUTHORIZED);
        let www_bad = bad_tok
            .headers()
            .get(header::WWW_AUTHENTICATE)
            .unwrap()
            .to_str()
            .unwrap();
        assert!(www_bad.contains("error=\"invalid_token\""));
        assert!(www_bad.contains("resource_metadata="));

        let wrong_aud = insert_oauth_connection(
            &srv.state,
            "wrong_aud",
            "owner",
            "Other",
            "viewer",
            "https://other.example/mcp",
        )
        .await;
        let res = post_mcp(
            &client,
            &srv.base,
            Some(&wrong_aud),
            json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" }),
            &[],
        )
        .await;
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

        // Device token -> 403.
        let dev = post_mcp(
            &client,
            &srv.base,
            Some(test_support::TOKEN),
            json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" }),
            &[],
        )
        .await;
        assert_eq!(dev.status(), StatusCode::FORBIDDEN);

        // GET without auth -> 401; GET/DELETE with auth -> 405 Allow: POST.
        let get_unauth = client
            .get(format!("{}/mcp", srv.base))
            .send()
            .await
            .unwrap();
        assert_eq!(get_unauth.status(), StatusCode::UNAUTHORIZED);

        let api_tok = insert_api_token(&srv.state, "api1", "owner", "CLI", "developer").await;
        for resp in [
            client
                .get(format!("{}/mcp", srv.base))
                .bearer_auth(&api_tok)
                .send()
                .await
                .unwrap(),
            client
                .delete(format!("{}/mcp", srv.base))
                .bearer_auth(&api_tok)
                .send()
                .await
                .unwrap(),
        ] {
            assert_eq!(resp.status(), StatusCode::METHOD_NOT_ALLOWED);
            assert_eq!(resp.headers().get(header::ALLOW).unwrap(), "POST");
        }

        // OAuth token cannot call REST API directly without internal secret header.
        let ok_oauth = insert_oauth_connection(
            &srv.state,
            "direct_oa",
            "owner",
            "Direct",
            "developer",
            &format!("{}/mcp", srv.base),
        )
        .await;
        let rest_direct = client
            .get(format!("{}/api/v1/projects", srv.base))
            .bearer_auth(&ok_oauth)
            .header(remote_mcp::INTERNAL_HEADER, "forged-secret")
            .send()
            .await
            .unwrap();
        assert_eq!(rest_direct.status(), StatusCode::UNAUTHORIZED);
        drop(srv);

        // Headless server: works with API tokens; 401 omits resource_metadata.
        let hl = start_server(ServerMode::Headless, true).await;
        let hl_unauth = post_mcp(
            &client,
            &hl.base,
            None,
            json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" }),
            &[],
        )
        .await;
        assert_eq!(hl_unauth.status(), StatusCode::UNAUTHORIZED);
        let hl_www = hl_unauth
            .headers()
            .get(header::WWW_AUTHENTICATE)
            .unwrap()
            .to_str()
            .unwrap();
        assert!(!hl_www.contains("resource_metadata"));
        assert!(hl_www.contains("scope=\"mcp:read\""));

        let hl_tok = insert_api_token(&hl.state, "hl_api", "owner", "Headless", "viewer").await;
        let hl_call = post_mcp(
            &client,
            &hl.base,
            Some(&hl_tok),
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": { "name": "list_projects" }
            }),
            &[],
        )
        .await;
        assert_eq!(hl_call.status(), StatusCode::OK);
        let body: Value = hl_call.json().await.unwrap();
        assert_eq!(body["result"]["isError"], false);

        // Headless with no HTTPS dashboard domain and forwarded headers -> 404.
        let no_base = post_mcp(
            &client,
            &hl.base,
            Some(&hl_tok),
            json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" }),
            &[("x-forwarded-for", "203.0.113.10")],
        )
        .await;
        assert_eq!(no_base.status(), StatusCode::NOT_FOUND);
        let nb_json: Value = no_base.json().await.unwrap();
        assert!(
            nb_json["error_description"]
                .as_str()
                .unwrap()
                .contains("HTTPS")
        );
    }

    #[tokio::test]
    async fn roles_step_up_demotion_and_api_token_forbidden() {
        let srv = start_server(ServerMode::Full, true).await;
        let client = http();
        let (cookie, csrf) = {
            let (c, csrf) = auth::create_session(&srv.state, "owner", "org", None, None, false)
                .await
                .unwrap();
            (format!("{}={}", c.name(), c.value()), csrf)
        };

        let conn_tok = insert_oauth_connection(
            &srv.state,
            "c_viewer",
            "owner",
            "ChatGPT",
            "viewer",
            &format!("{}/mcp", srv.base),
        )
        .await;

        // Viewer sees only read tools.
        let list: Value = post_mcp(
            &client,
            &srv.base,
            Some(&conn_tok),
            json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }),
            &[],
        )
        .await
        .json()
        .await
        .unwrap();
        let names: Vec<&str> = list["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap())
            .collect();
        assert!(names.contains(&"list_projects"));
        assert!(!names.contains(&"deploy_app"));

        // Calling deploy_app returns 403 insufficient_scope with Settings -> Connections hint.
        let denied = post_mcp(
            &client,
            &srv.base,
            Some(&conn_tok),
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": { "name": "deploy_app", "arguments": { "app": "web" } }
            }),
            &[],
        )
        .await;
        assert_eq!(denied.status(), StatusCode::FORBIDDEN);
        let www = denied
            .headers()
            .get(header::WWW_AUTHENTICATE)
            .unwrap()
            .to_str()
            .unwrap();
        assert!(www.contains("error=\"insufficient_scope\""));
        assert!(www.contains("scope=\"mcp:read mcp:write\""));
        let denied_json: Value = denied.json().await.unwrap();
        assert!(
            denied_json["error"]["message"]
                .as_str()
                .unwrap()
                .contains("Settings → Connections")
        );

        // Raising role via PATCH /api/v1/mcp/connections/{id} makes deploy_app visible immediately.
        let patch = client
            .patch(format!("{}/api/v1/mcp/connections/c_viewer", srv.base))
            .header(header::COOKIE, &cookie)
            .header(auth::CSRF_HEADER, &csrf)
            .json(&json!({ "role": "developer" }))
            .send()
            .await
            .unwrap();
        assert_eq!(patch.status(), StatusCode::OK);

        let list2: Value = post_mcp(
            &client,
            &srv.base,
            Some(&conn_tok),
            json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/list" }),
            &[],
        )
        .await
        .json()
        .await
        .unwrap();
        assert!(
            list2["result"]["tools"]
                .as_array()
                .unwrap()
                .iter()
                .any(|t| t["name"] == "deploy_app")
        );

        // Member demoted to viewer gets 200 tool error (not 403 step-up).
        insert_user(&srv.state, "u_dev", "dev@example.test", "developer").await;
        let demoted_tok = insert_oauth_connection(
            &srv.state,
            "c_demoted",
            "u_dev",
            "Gemini",
            "developer",
            &format!("{}/mcp", srv.base),
        )
        .await;
        sqlx::query(
            "UPDATE memberships SET role = 'viewer' WHERE org_id = 'org' AND user_id = 'u_dev'",
        )
        .execute(&srv.state.db)
        .await
        .unwrap();
        let demoted = post_mcp(
            &client,
            &srv.base,
            Some(&demoted_tok),
            json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": { "name": "deploy_app", "arguments": { "app": "web" } }
            }),
            &[],
        )
        .await;
        assert_eq!(demoted.status(), StatusCode::OK);
        let d_json: Value = demoted.json().await.unwrap();
        assert_eq!(d_json["result"]["isError"], true);
        assert!(
            d_json["result"]["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("Hoplet role")
        );

        // Viewer API token gets 200 tool error (not 403 step-up).
        let api_viewer = insert_api_token(&srv.state, "api_v", "owner", "RO", "viewer").await;
        let api_denied = post_mcp(
            &client,
            &srv.base,
            Some(&api_viewer),
            json!({
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": { "name": "deploy_app", "arguments": { "app": "web" } }
            }),
            &[],
        )
        .await;
        assert_eq!(api_denied.status(), StatusCode::OK);
        let a_json: Value = api_denied.json().await.unwrap();
        assert_eq!(a_json["result"]["isError"], true);
    }

    #[tokio::test]
    async fn header_validation_origin_content_type_and_arrays() {
        let srv = start_server(ServerMode::Full, true).await;
        let client = http();
        let tok = insert_oauth_connection(
            &srv.state,
            "c_hdr",
            "owner",
            "Client",
            "developer",
            &format!("{}/mcp", srv.base),
        )
        .await;

        // Wrong Origin -> 403 JSON-RPC error without id, no CORS headers.
        let bad_origin = post_mcp(
            &client,
            &srv.base,
            Some(&tok),
            json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" }),
            &[("origin", "https://evil.example")],
        )
        .await;
        assert_eq!(bad_origin.status(), StatusCode::FORBIDDEN);
        assert!(
            bad_origin
                .headers()
                .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
                .is_none()
        );
        let bo_json: Value = bad_origin.json().await.unwrap();
        assert!(bo_json.get("id").is_none());
        assert!(bo_json["error"]["code"].is_i64());

        // Matching Origin passes.
        let ok_origin = post_mcp(
            &client,
            &srv.base,
            Some(&tok),
            json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" }),
            &[("origin", &srv.base)],
        )
        .await;
        assert_eq!(ok_origin.status(), StatusCode::OK);

        // Wrong Content-Type -> 415.
        let ct = client
            .post(format!("{}/mcp", srv.base))
            .bearer_auth(&tok)
            .header(header::CONTENT_TYPE, "text/plain")
            .body("{}")
            .send()
            .await
            .unwrap();
        assert_eq!(ct.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);

        // Content-Type with parameters allowed.
        let ct_ok = client
            .post(format!("{}/mcp", srv.base))
            .bearer_auth(&tok)
            .header(header::CONTENT_TYPE, "application/json; charset=utf-8")
            .body(r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#)
            .send()
            .await
            .unwrap();
        assert_eq!(ct_ok.status(), StatusCode::OK);

        // Arrays -> 400 -32600.
        let arr = post_mcp(
            &client,
            &srv.base,
            Some(&tok),
            json!([{ "jsonrpc": "2.0", "id": 1, "method": "ping" }]),
            &[],
        )
        .await;
        assert_eq!(arr.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            arr.json::<Value>().await.unwrap()["error"]["code"],
            INVALID_REQUEST
        );

        // Modern: missing MCP-Protocol-Version -> 400 -32020.
        for (body, extra, expected_code) in [
            (
                modern_body(1, "tools/list", json!({})),
                vec![(HDR_METHOD, "tools/list")],
                HEADER_MISMATCH,
            ),
            (
                modern_body(2, "tools/list", json!({})),
                vec![
                    (HDR_PROTOCOL_VERSION, "2025-11-25"),
                    (HDR_METHOD, "tools/list"),
                ],
                HEADER_MISMATCH,
            ),
            (
                modern_body(3, "tools/list", json!({})),
                vec![(HDR_PROTOCOL_VERSION, MODERN_VER)],
                HEADER_MISMATCH,
            ),
            (
                modern_body(4, "tools/list", json!({})),
                vec![(HDR_PROTOCOL_VERSION, MODERN_VER), (HDR_METHOD, "ping")],
                HEADER_MISMATCH,
            ),
            (
                modern_body(5, "tools/call", json!({ "name": "list_projects" })),
                vec![
                    (HDR_PROTOCOL_VERSION, MODERN_VER),
                    (HDR_METHOD, "tools/call"),
                ],
                HEADER_MISMATCH,
            ),
            (
                modern_body(6, "tools/call", json!({ "name": "list_projects" })),
                vec![
                    (HDR_PROTOCOL_VERSION, MODERN_VER),
                    (HDR_METHOD, "tools/call"),
                    (HDR_NAME, "list_apps"),
                ],
                HEADER_MISMATCH,
            ),
            (
                modern_body(7, "tools/call", json!({ "name": "list_projects" })),
                vec![
                    (HDR_PROTOCOL_VERSION, MODERN_VER),
                    (HDR_METHOD, "tools/call"),
                    (HDR_NAME, "=?base64?!!!?="),
                ],
                HEADER_MISMATCH,
            ),
            // Unsupported version takes precedence over missing/mismatched headers -> -32022.
            (
                json!({
                    "jsonrpc": "2.0",
                    "id": 8,
                    "method": "tools/list",
                    "params": { "_meta": { PROTOCOL_VERSION_META_KEY: "2099-01-01" } }
                }),
                vec![(HDR_PROTOCOL_VERSION, "wrong"), (HDR_METHOD, "wrong")],
                UNSUPPORTED_PROTOCOL_VERSION,
            ),
            // Header says modern, body lacks _meta version -> -32020.
            (
                json!({ "jsonrpc": "2.0", "id": 9, "method": "tools/list" }),
                vec![(HDR_PROTOCOL_VERSION, MODERN_VER)],
                HEADER_MISMATCH,
            ),
            // Legacy header with unknown version -> -32022.
            (
                json!({ "jsonrpc": "2.0", "id": 10, "method": "tools/list" }),
                vec![(HDR_PROTOCOL_VERSION, "1999-01-01")],
                UNSUPPORTED_PROTOCOL_VERSION,
            ),
        ] {
            let resp = post_mcp(&client, &srv.base, Some(&tok), body, &extra).await;
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "headers={extra:?}");
            let j: Value = resp.json().await.unwrap();
            assert_eq!(j["error"]["code"], expected_code, "resp={j}");
        }
    }

    #[tokio::test]
    async fn sse_progress_token_and_concurrency_cap() {
        let srv = start_server(ServerMode::Full, true).await;
        let client = http();
        let tok = insert_oauth_connection(
            &srv.state,
            "c_sse",
            "owner",
            "SSE Client",
            "developer",
            &format!("{}/mcp", srv.base),
        )
        .await;

        let sse = post_mcp(
            &client,
            &srv.base,
            Some(&tok),
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "list_projects",
                    "arguments": {},
                    "_meta": { "progressToken": "p1" }
                }
            }),
            &[("accept", "application/json, text/event-stream")],
        )
        .await;
        assert_eq!(sse.status(), StatusCode::OK);
        assert!(
            sse.headers()
                .get(header::CONTENT_TYPE)
                .unwrap()
                .to_str()
                .unwrap()
                .starts_with("text/event-stream")
        );
        assert_eq!(sse.headers().get("x-accel-buffering").unwrap(), "no");
        assert_eq!(
            sse.headers().get(header::CACHE_CONTROL).unwrap(),
            "no-cache"
        );
        assert!(sse.headers().get(header::CONTENT_ENCODING).is_none());
        let text = sse.text().await.unwrap();
        assert!(text.contains("event: message"), "sse body: {text}");
        assert!(text.contains("\"structuredContent\""), "sse body: {text}");

        // Per-token cap: hold 6 slots, verify 7th returns tool error, then drop to release.
        let mut held = Vec::new();
        for _ in 0..MAX_CONCURRENT_CALLS_PER_TOKEN {
            held.push(try_acquire_slot(srv.state.caches.clone(), "c_sse".into()).unwrap());
        }
        let capped: Value = post_mcp(
            &client,
            &srv.base,
            Some(&tok),
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": { "name": "list_projects" }
            }),
            &[],
        )
        .await
        .json()
        .await
        .unwrap();
        assert_eq!(capped["result"]["isError"], true);
        assert!(
            capped["result"]["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("too many calls at once")
        );
        drop(held);

        let after_release: Value = post_mcp(
            &client,
            &srv.base,
            Some(&tok),
            json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": { "name": "list_projects" }
            }),
            &[],
        )
        .await
        .json()
        .await
        .unwrap();
        assert_eq!(after_release["result"]["isError"], false);
    }

    #[tokio::test]
    async fn audit_ip_mcp_policy_deny_and_no_plan_approval() {
        let srv = start_server(ServerMode::Full, true).await;
        proxy::store_dashboard_domain(&srv.state.db, Some("hoplet.example.com"), TlsMode::Auto)
            .await
            .unwrap();
        srv.state.access.set(Access::Public);
        insert_app(&srv.state, "app1", "web").await;

        let resource = "https://hoplet.example.com/mcp";
        let tok = insert_oauth_connection(
            &srv.state,
            "c_audit",
            "owner",
            "Audit App",
            "admin",
            resource,
        )
        .await;
        let client = http();

        // 1. Audit row from a mutating tool call records token_kind='oauth', connection name, and real client IP.
        crate::spec_service::set_mcp_policy(&srv.state, "allow")
            .await
            .unwrap();
        let set_env_ok: Value = post_mcp(
            &client,
            &srv.base,
            Some(&tok),
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "set_env",
                    "arguments": { "app": "web", "key": "FOO", "value": "bar", "secret": false }
                }
            }),
            &[("x-forwarded-for", "203.0.113.42")],
        )
        .await
        .json()
        .await
        .unwrap();
        assert_eq!(set_env_ok["result"]["isError"], false, "{set_env_ok}");

        let audit = sqlx::query(
            "SELECT token_kind, token_name, ip FROM audit_log
             WHERE token_id = 'c_audit' ORDER BY created_at DESC LIMIT 1",
        )
        .fetch_one(&srv.state.db)
        .await
        .unwrap();
        assert_eq!(
            audit.get::<Option<String>, _>("token_kind").as_deref(),
            Some("oauth")
        );
        assert_eq!(
            audit.get::<Option<String>, _>("token_name").as_deref(),
            Some("Audit App")
        );
        assert_eq!(
            audit.get::<Option<String>, _>("ip").as_deref(),
            Some("203.0.113.42")
        );

        // 2. mcp_apply = deny blocks set_env.
        crate::spec_service::set_mcp_policy(&srv.state, "deny")
            .await
            .unwrap();
        let denied: Value = post_mcp(
            &client,
            &srv.base,
            Some(&tok),
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "set_env",
                    "arguments": { "app": "web", "key": "BAZ", "value": "qux", "secret": false }
                }
            }),
            &[("x-forwarded-for", "203.0.113.42")],
        )
        .await
        .json()
        .await
        .unwrap();
        assert_eq!(denied["result"]["isError"], true);
        assert!(
            denied["result"]["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("mcp_apply = deny")
        );

        // 3. An oauth connection cannot approve a spec plan even with the internal header.
        let approve = client
            .post(format!(
                "{}/api/v1/projects/project/spec/plans/missing/approve",
                srv.base
            ))
            .bearer_auth(&tok)
            .header(remote_mcp::INTERNAL_HEADER, remote_mcp::internal_secret())
            .send()
            .await
            .unwrap();
        assert_eq!(approve.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn access_guard_allows_loopback_calls_in_lan_tailscale_and_local_modes() {
        let srv = start_server(ServerMode::Full, true).await;
        proxy::store_dashboard_domain(&srv.state.db, Some("hoplet.example.com"), TlsMode::Auto)
            .await
            .unwrap();
        let tok = insert_oauth_connection(
            &srv.state,
            "c_acc",
            "owner",
            "Access",
            "viewer",
            "https://hoplet.example.com/mcp",
        )
        .await;
        let client = http();
        let call_body = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": { "name": "list_projects" }
        });

        // LAN mode: private forwarded IP passes both /mcp and the loopback REST call; public IP fails.
        srv.state.access.set(Access::Lan);
        let ok: Value = post_mcp(
            &client,
            &srv.base,
            Some(&tok),
            call_body.clone(),
            &[("x-forwarded-for", "192.168.1.50")],
        )
        .await
        .json()
        .await
        .unwrap();
        assert_eq!(ok["result"]["isError"], false, "{ok}");
        let blocked = post_mcp(
            &client,
            &srv.base,
            Some(&tok),
            call_body.clone(),
            &[("x-forwarded-for", "203.0.113.50")],
        )
        .await;
        assert_eq!(blocked.status(), StatusCode::FORBIDDEN);

        // Tailscale mode: tailnet forwarded IP passes both /mcp and loopback REST call.
        srv.state.access.set(Access::Tailscale);
        let ok_ts: Value = post_mcp(
            &client,
            &srv.base,
            Some(&tok),
            call_body.clone(),
            &[("x-forwarded-for", "100.64.0.42")],
        )
        .await
        .json()
        .await
        .unwrap();
        assert_eq!(ok_ts["result"]["isError"], false, "{ok_ts}");

        // Local mode: direct loopback passes (using loopback resource).
        srv.state.access.set(Access::Local);
        let local_tok = insert_oauth_connection(
            &srv.state,
            "c_local",
            "owner",
            "Local",
            "viewer",
            &format!("{}/mcp", srv.base),
        )
        .await;
        let ok_local: Value = post_mcp(&client, &srv.base, Some(&local_tok), call_body, &[])
            .await
            .json()
            .await
            .unwrap();
        assert_eq!(ok_local["result"]["isError"], false, "{ok_local}");
    }

    #[tokio::test]
    async fn sse_emits_progress_before_final_and_releases_slot_on_drop() {
        use futures_util::StreamExt;

        let caches = Arc::new(RuntimeCaches::default());
        let slot = try_acquire_slot(caches.clone(), "tok1".into()).unwrap();
        let (tx, rx) = mpsc::channel(4);
        let fut = Box::pin(async move {
            let _slot = slot;
            let _ = tx
                .send(protocol::progress_notification(&json!("p1"), 1, "working"))
                .await;
            protocol::ok(json!(1), json!({ "done": true }))
        });
        let resp = sse_response(fut, rx);
        let mut body = resp.into_body().into_data_stream();
        let mut collected = String::new();
        while let Some(chunk) = body.next().await {
            collected.push_str(std::str::from_utf8(&chunk.unwrap()).unwrap());
        }
        let prog_idx = collected.find("notifications/progress").unwrap();
        let done_idx = collected.find("\"done\":true").unwrap();
        assert!(prog_idx < done_idx, "body={collected}");
        assert_eq!(caches.mcp_limiter.inner.lock().unwrap().total, 0);

        // Dropping the SSE response early cancels the future and releases the RAII slot.
        let slot2 = try_acquire_slot(caches.clone(), "tok2".into()).unwrap();
        let (_tx2, rx2) = mpsc::channel(4);
        let pending_fut = Box::pin(async move {
            let _slot = slot2;
            std::future::pending::<Value>().await
        });
        let resp2 = sse_response(pending_fut, rx2);
        assert_eq!(caches.mcp_limiter.inner.lock().unwrap().total, 1);
        drop(resp2);
        assert_eq!(caches.mcp_limiter.inner.lock().unwrap().total, 0);
    }

    #[tokio::test]
    async fn failed_bearer_attempts_rate_limited_without_counting_missing_tokens() {
        let srv = start_server(ServerMode::Full, true).await;
        let client = http();

        // Missing tokens never increment the counter.
        for _ in 0..5 {
            let r = post_mcp(
                &client,
                &srv.base,
                None,
                json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" }),
                &[],
            )
            .await;
            assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
        }
        let n: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM login_attempts WHERE key LIKE 'mcp:ip:%'")
                .fetch_one(&srv.state.db)
                .await
                .unwrap();
        assert_eq!(n, 0);

        // Pre-seed 59 failed bearer attempts for 127.0.0.1, then 60th is 401 and 61st is 429.
        for _ in 0..59 {
            auth::record_failure(&srv.state, "mcp:ip:127.0.0.1")
                .await
                .unwrap();
        }
        let r60 = post_mcp(
            &client,
            &srv.base,
            Some("hoplet_invalid"),
            json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" }),
            &[],
        )
        .await;
        assert_eq!(r60.status(), StatusCode::UNAUTHORIZED);
        let r61 = post_mcp(
            &client,
            &srv.base,
            Some("hoplet_invalid"),
            json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" }),
            &[],
        )
        .await;
        assert_eq!(r61.status(), StatusCode::TOO_MANY_REQUESTS);

        // Missing-token request still gets 401 even while bearer auth is rate-limited.
        let r_none = post_mcp(
            &client,
            &srv.base,
            None,
            json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" }),
            &[],
        )
        .await;
        assert_eq!(r_none.status(), StatusCode::UNAUTHORIZED);
    }
}
