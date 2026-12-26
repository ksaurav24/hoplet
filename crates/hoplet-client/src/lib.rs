//! Shared typed HTTP, SSE, and WebSocket client for the Hoplet API.
//!
//! Used by `hoplet` (CLI + MCP) and `Hoplet Desktop` (Tauri Rust core), keeping auth
//! headers, retries, SSE resume (`Last-Event-ID` / `?after=`), TLS certificate
//! pinning, and version negotiation in a single crate.

pub(crate) mod atomic_download;
pub mod error;
pub mod seal;
pub mod sse;
pub mod tls;

use std::path::Path;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::{Duration, Instant};

use anyhow::Context as _;
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use hoplet_api::{
    AddDomainRequest, AddMemberRequest, AdoptExecuteRequest, AdoptExecuteResult, AdoptPreview,
    AdoptPreviewRequest, AlertChannel, AlertTestResult, ApiToken, App, AppWebhook, AuditEntry,
    AuditPage, AuditQuery, Backup, BackupRecoveryKey, BackupStorageCheck, BackupStorageStatus,
    BinaryDeployRequest, BulkSetEnvRequest, CatalogTemplate, ChangePasswordRequest,
    CheckBlobsRequest, CheckBlobsResponse, ComposeFileView, ComposeServiceStatus,
    ConnectBackupStorageRequest, ConnectedBackupStorage, CreateAlertChannelRequest,
    CreateApiTokenRequest, CreateAppRequest, CreateDatabaseRequest, CreatePairingRequest,
    CreateProjectRequest, CreatedAlertChannel, CreatedApiToken, DashboardAccessRequest,
    DashboardDomainRequest, Database, DatabaseCredentials, DatabaseEngineInfo, Deployment,
    DeviceLoginRequest, DiscoveredContainer, Domain, EnvVar, ErrorBody, ExchangePairingRequest,
    GithubBranch, GithubCloneToken, GithubManifest, GithubManifestComplete, GithubManifestRequest,
    GithubRepo, GithubStatus, ImportBackupRequest, IncidentBundle, LocalImageDeployRequest,
    LocalSourceDeployRequest, Me, Member, MemberWithPassword, MetricRange, MetricSeries,
    NetworkInfo, OffsiteCopy, Organization, PairedDevice, PairingCode, PasswordConfirm, Project,
    RecoveryCodes, RevealedEnvVar, ServerEvent, ServerMeta, SessionInfo, SetEnvVarRequest,
    SetupRequest, SetupStatus, SnapshotExportRequest, SnapshotInspectResult,
    SnapshotRestoreOptions, SnapshotRestoreReport, StoredBlob, StoredBlobBatch, SystemInfo,
    TotpCode, TotpDisable, TotpEnrollment, TotpStatus, UpdateAlertChannelRequest, UpdateAppRequest,
    UpdateMemberRequest, UpdateOrganizationRequest, UpdateProfileRequest, UpdateProjectRequest,
    UploadImageRequest, User,
};
use reqwest::{Method, Response, StatusCode, header};
use serde::{Serialize, de::DeserializeOwned};
use tokio::sync::watch;
use tokio_tungstenite::{Connector, MaybeTlsStream, WebSocketStream, tungstenite};
use tokio_util::io::ReaderStream;

pub use error::{ClientError, ClientResult};
pub use seal::seal_secret_box;
pub use sse::{SseEvent, SseParser};
pub use tls::{TlsProbe, probe_tls};

const SSE_BACKOFF_MS: [u64; 5] = [200, 500, 1000, 2000, 4000];
pub const MIN_API_VERSION: u32 = 1;

/// Most calls answer at once. A restore answers when the data is back, which for a large
/// dump, or one fetched from backup storage first, takes a while.
fn request_timeout(path: &str) -> Duration {
    if path.starts_with("/api/v1/backups/") && path.ends_with("/restore") {
        Duration::from_secs(2 * 60 * 60)
    } else {
        Duration::from_secs(60)
    }
}

/// Query options for `GET /api/v1/apps/{id}/logs`.
#[derive(Debug, Clone, Default)]
pub struct AppLogQuery {
    pub tail: Option<u32>,
    pub follow: Option<bool>,
    pub since: Option<String>,
    pub timestamps: Option<bool>,
    pub grep: Option<String>,
    /// Optional Docker Compose service name (`"all"` for multiplexed stack logs).
    pub service: Option<String>,
}

/// Query options for `GET /api/v1/apps/{id}/deployments`.
#[derive(Debug, Clone, Default)]
pub struct DeploymentListQuery {
    pub limit: Option<u32>,
    pub before: Option<String>,
}

/// Lifecycle phase reported during [`Client::export_snapshot_with_progress`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "phase", rename_all = "snake_case")]
pub enum SnapshotExportProgress {
    /// Waiting for the server to dump databases, package, and optionally encrypt the archive.
    Preparing,
    /// Streaming the prepared archive from the server to a temporary file beside the destination.
    Downloading {
        bytes: u64,
        total_bytes: Option<u64>,
    },
    /// Atomically published the completed archive to its final path on disk.
    Complete { bytes: u64 },
}

/// Configuration for building a [`Client`].
#[derive(Debug, Clone)]
pub struct ClientOptions {
    pub base_url: String,
    pub token: Option<String>,
    /// Optional SHA-256 leaf certificate fingerprint for `lan` / `--tls internal` servers.
    pub pinned_tls_sha256: Option<String>,
    pub user_agent: String,
    pub verbose: bool,
    pub warn_skew: bool,
    /// Sent with every request. Used by the server's own `/mcp` loopback calls.
    pub extra_headers: Vec<(&'static str, String)>,
}

impl ClientOptions {
    pub fn new(base_url: impl Into<String>) -> Self {
        Self {
            base_url: base_url.into(),
            token: None,
            pinned_tls_sha256: None,
            user_agent: concat!("hoplet-client/", env!("CARGO_PKG_VERSION")).into(),
            verbose: false,
            warn_skew: false,
            extra_headers: Vec::new(),
        }
    }
}

#[derive(Clone)]
pub struct Client {
    http: reqwest::Client,
    base: String,
    token: Option<String>,
    pinned_tls_sha256: Option<String>,
    tls_mismatch: Option<tls::TlsMismatchTracker>,
    user_agent: String,
    verbose: bool,
    warn_skew: bool,
    skew_warned: Arc<AtomicBool>,
    sealed_box_key: Arc<tokio::sync::RwLock<Option<Option<String>>>>,
}

impl Client {
    pub fn build(opts: ClientOptions) -> ClientResult<Self> {
        let mut builder = reqwest::Client::builder()
            .user_agent(&opts.user_agent)
            .connect_timeout(Duration::from_secs(10))
            .pool_idle_timeout(Duration::from_secs(90))
            .tcp_nodelay(true)
            // Tokens must not follow a redirect to another host.
            .redirect(reqwest::redirect::Policy::none());

        if !opts.extra_headers.is_empty() {
            let mut headers = header::HeaderMap::new();
            for (name, value) in &opts.extra_headers {
                let mut value = header::HeaderValue::from_str(value)
                    .with_context(|| format!("invalid value for header {name}"))?;
                value.set_sensitive(true);
                headers.insert(header::HeaderName::from_static(name), value);
            }
            builder = builder.default_headers(headers);
        }

        let mut tls_mismatch = None;
        if let Some(fp) = opts
            .pinned_tls_sha256
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let (tls_cfg, tracker) = tls::pinned_tls_config_with_tracker(fp)?;
            builder = builder.use_preconfigured_tls(tls_cfg);
            tls_mismatch = Some(tracker);
        }

        let http = builder.build()?;
        Ok(Self {
            http,
            base: opts.base_url.trim_end_matches('/').to_string(),
            token: opts.token.filter(|t| !t.is_empty()),
            pinned_tls_sha256: opts.pinned_tls_sha256,
            tls_mismatch,
            user_agent: opts.user_agent,
            verbose: opts.verbose,
            warn_skew: opts.warn_skew,
            skew_warned: Arc::new(AtomicBool::new(false)),
            sealed_box_key: Arc::new(tokio::sync::RwLock::new(None)),
        })
    }

    fn take_tls_mismatch(&self) -> Option<ClientError> {
        self.tls_mismatch
            .as_ref()
            .and_then(|t| t.take())
            .map(|(expected, actual)| ClientError::TlsPinMismatch { expected, actual })
    }

    pub fn base(&self) -> &str {
        &self.base
    }

    pub fn token(&self) -> &str {
        self.token.as_deref().unwrap_or("")
    }

    pub fn pinned_tls_sha256(&self) -> Option<&str> {
        self.pinned_tls_sha256.as_deref()
    }

    pub fn check_version_skew(&self, server_version: &str) {
        if !self.warn_skew {
            return;
        }
        let server_version = server_version.trim();
        let cli_version = env!("CARGO_PKG_VERSION");
        if server_version.is_empty() || server_version == cli_version {
            return;
        }
        if !self.skew_warned.swap(true, Ordering::Relaxed) {
            eprintln!(
                "hoplet: warning: client version {cli_version} differs from server version {server_version}"
            );
        }
    }

    async fn send<B: Serialize>(
        &self,
        method: Method,
        path: &str,
        body: Option<&B>,
        stream: bool,
        last_event_id: Option<&str>,
    ) -> ClientResult<Response> {
        let started = Instant::now();
        let url = format!("{}{path}", self.base);
        let mut req = self.http.request(method.clone(), &url);
        if let Some(tok) = &self.token {
            req = req.bearer_auth(tok);
        }
        if stream {
            // Avoid compressed SSE buffering on proxies and reqwest.
            req = req.header(header::ACCEPT_ENCODING, "identity");
            if let Some(id) = last_event_id {
                req = req.header("Last-Event-ID", id);
            }
        } else {
            req = req.timeout(request_timeout(path));
        }
        if let Some(body) = body {
            req = req.json(body);
        }
        let res = req.send().await.map_err(|e| {
            if let Some(tls_err) = self.take_tls_mismatch() {
                return tls_err;
            }
            let is_net = e.is_connect() || e.is_timeout();
            let clean = e.without_url();
            if self.verbose {
                eprintln!(
                    "hoplet: debug: {} {} -> error ({}ms): {clean}",
                    method,
                    path,
                    started.elapsed().as_millis(),
                );
            }
            if is_net {
                ClientError::network(format!(
                    "could not reach {}. Is the server running and the address right?",
                    self.base
                ))
            } else {
                ClientError::from(clean)
            }
        })?;
        if self.verbose {
            eprintln!(
                "hoplet: debug: {} {} -> {} ({}ms)",
                method,
                path,
                res.status().as_u16(),
                started.elapsed().as_millis()
            );
        }
        if let Some(ver) = res
            .headers()
            .get("x-hoplet-version")
            .and_then(|v| v.to_str().ok())
        {
            self.check_version_skew(ver);
        }
        if res.status().is_success() {
            return Ok(res);
        }
        Err(map_error_response(res, &self.base, self.token.is_some()).await)
    }

    pub async fn get<T: DeserializeOwned>(&self, path: &str) -> ClientResult<T> {
        decode(
            self.send(Method::GET, path, None::<&()>, false, None)
                .await?,
        )
        .await
    }

    pub async fn post<B: Serialize, T: DeserializeOwned>(
        &self,
        path: &str,
        body: Option<&B>,
    ) -> ClientResult<T> {
        decode(self.send(Method::POST, path, body, false, None).await?).await
    }

    pub async fn post_empty(&self, path: &str) -> ClientResult<()> {
        self.send(Method::POST, path, None::<&()>, false, None)
            .await
            .map(drop)
    }

    pub async fn post_no_content<B: Serialize>(&self, path: &str, body: &B) -> ClientResult<()> {
        self.send(Method::POST, path, Some(body), false, None)
            .await
            .map(drop)
    }

    pub async fn patch<B: Serialize, T: DeserializeOwned>(
        &self,
        path: &str,
        body: &B,
    ) -> ClientResult<T> {
        decode(
            self.send(Method::PATCH, path, Some(body), false, None)
                .await?,
        )
        .await
    }

    pub async fn put<B: Serialize, T: DeserializeOwned>(
        &self,
        path: &str,
        body: &B,
    ) -> ClientResult<T> {
        decode(
            self.send(Method::PUT, path, Some(body), false, None)
                .await?,
        )
        .await
    }

    pub async fn delete(&self, path: &str) -> ClientResult<()> {
        self.send(Method::DELETE, path, None::<&()>, false, None)
            .await
            .map(drop)
    }

    pub async fn delete_json<T: DeserializeOwned>(&self, path: &str) -> ClientResult<T> {
        decode(
            self.send(Method::DELETE, path, None::<&()>, false, None)
                .await?,
        )
        .await
    }

    async fn send_bytes<T: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        content_type: &str,
        bytes: Vec<u8>,
        timeout: Duration,
    ) -> ClientResult<T> {
        let started = Instant::now();
        let url = format!("{}{path}", self.base);
        let mut req = self
            .http
            .request(method.clone(), &url)
            .header(header::CONTENT_TYPE, content_type)
            .timeout(timeout)
            .body(bytes);
        if let Some(tok) = &self.token {
            req = req.bearer_auth(tok);
        }
        let res = req.send().await.map_err(|e| {
            if let Some(tls_err) = self.take_tls_mismatch() {
                return tls_err;
            }
            let is_net = e.is_connect() || e.is_timeout();
            let clean = e.without_url();
            if is_net {
                ClientError::network(format!(
                    "could not reach {} while uploading: {clean}",
                    self.base
                ))
            } else {
                ClientError::from(clean)
            }
        })?;
        if self.verbose {
            eprintln!(
                "hoplet: debug: {} {} -> {} ({}ms)",
                method,
                path,
                res.status().as_u16(),
                started.elapsed().as_millis()
            );
        }
        if let Some(ver) = res
            .headers()
            .get("x-hoplet-version")
            .and_then(|v| v.to_str().ok())
        {
            self.check_version_skew(ver);
        }
        if res.status().is_success() {
            return decode(res).await;
        }
        Err(map_error_response(res, &self.base, self.token.is_some()).await)
    }

    // --------------------------------------------------- meta, setup & pairing

    pub async fn meta(&self) -> ClientResult<ServerMeta> {
        self.get("/api/v1/meta").await
    }

    pub async fn setup_status(&self) -> ClientResult<SetupStatus> {
        self.get("/api/v1/setup").await
    }

    pub async fn complete_setup(&self, req: &SetupRequest) -> ClientResult<Me> {
        self.post("/api/v1/setup", Some(req)).await
    }

    pub async fn create_pairing(&self, req: &CreatePairingRequest) -> ClientResult<PairingCode> {
        self.post("/api/v1/devices/pair", Some(req)).await
    }

    pub async fn exchange_pairing(
        &self,
        req: &ExchangePairingRequest,
    ) -> ClientResult<PairedDevice> {
        self.post("/api/v1/devices/exchange", Some(req)).await
    }

    pub async fn device_login(&self, req: &DeviceLoginRequest) -> ClientResult<PairedDevice> {
        self.post("/api/v1/devices/login", Some(req)).await
    }

    pub async fn list_devices(&self) -> ClientResult<Vec<ApiToken>> {
        self.get("/api/v1/devices").await
    }

    pub async fn revoke_device(&self, device_id: &str) -> ClientResult<()> {
        self.delete(&format!("/api/v1/devices/{}", segment(device_id)))
            .await
    }

    // --------------------------------------------------------- local uploads

    pub async fn check_blobs(&self, hashes: &[String]) -> ClientResult<CheckBlobsResponse> {
        self.post(
            "/api/v1/uploads/blobs/check",
            Some(&CheckBlobsRequest {
                hashes: hashes.to_vec(),
            }),
        )
        .await
    }

    pub async fn upload_blob_zstd(
        &self,
        sha256: &str,
        zstd_bytes: Vec<u8>,
    ) -> ClientResult<StoredBlob> {
        self.send_bytes(
            Method::PUT,
            &format!("/api/v1/uploads/blobs/{}", segment(sha256)),
            "application/zstd",
            zstd_bytes,
            Duration::from_secs(600),
        )
        .await
    }

    pub async fn upload_blob_raw(
        &self,
        sha256: &str,
        raw_bytes: Vec<u8>,
    ) -> ClientResult<StoredBlob> {
        self.send_bytes(
            Method::PUT,
            &format!("/api/v1/uploads/blobs/{}", segment(sha256)),
            "application/octet-stream",
            raw_bytes,
            Duration::from_secs(600),
        )
        .await
    }

    /// Streams a blob directly from `file_path` without buffering the whole payload in RAM.
    pub async fn upload_blob_file(
        &self,
        sha256: &str,
        file_path: &Path,
        content_type: &str,
    ) -> ClientResult<StoredBlob> {
        self.upload_blob_file_with_progress(sha256, file_path, content_type, |_, _| {})
            .await
    }

    /// Streams a blob directly from `file_path` without buffering the whole payload in RAM,
    /// calling `on_progress(sent_bytes, total_bytes)` as chunks are transmitted.
    pub async fn upload_blob_file_with_progress<F>(
        &self,
        sha256: &str,
        file_path: &Path,
        content_type: &str,
        on_progress: F,
    ) -> ClientResult<StoredBlob>
    where
        F: Fn(u64, u64) + Send + Sync + 'static,
    {
        let path = format!("/api/v1/uploads/blobs/{}", segment(sha256));
        self.stream_file_upload(Method::PUT, &path, file_path, content_type, on_progress)
            .await
    }

    pub async fn upload_blob_batch_zstd(
        &self,
        zstd_tar_bytes: Vec<u8>,
    ) -> ClientResult<StoredBlobBatch> {
        self.send_bytes(
            Method::POST,
            "/api/v1/uploads/blobs/batch",
            "application/zstd",
            zstd_tar_bytes,
            Duration::from_secs(600),
        )
        .await
    }

    /// Streams a zstd-compressed delta batch tarball directly from `file_path` without
    /// buffering the payload in RAM, reporting `(sent_bytes, total_bytes)` progress.
    pub async fn upload_blob_batch_file_with_progress<F>(
        &self,
        file_path: &Path,
        on_progress: F,
    ) -> ClientResult<StoredBlobBatch>
    where
        F: Fn(u64, u64) + Send + Sync + 'static,
    {
        self.stream_file_upload(
            Method::POST,
            "/api/v1/uploads/blobs/batch",
            file_path,
            "application/zstd",
            on_progress,
        )
        .await
    }

    async fn stream_file_upload<T, F>(
        &self,
        method: Method,
        path: &str,
        file_path: &Path,
        content_type: &str,
        on_progress: F,
    ) -> ClientResult<T>
    where
        T: serde::de::DeserializeOwned,
        F: Fn(u64, u64) + Send + Sync + 'static,
    {
        let started = Instant::now();
        let url = format!("{}{path}", self.base);
        let file = tokio::fs::File::open(file_path)
            .await
            .with_context(|| format!("opening upload file {}", file_path.display()))?;
        let total = file.metadata().await.ok().map(|m| m.len()).unwrap_or(0);
        struct ProgressReader<R> {
            inner: R,
            sent: u64,
            total: u64,
            on_progress: Box<dyn Fn(u64, u64) + Send + Sync>,
        }
        impl<R: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for ProgressReader<R> {
            fn poll_read(
                mut self: std::pin::Pin<&mut Self>,
                cx: &mut std::task::Context<'_>,
                buf: &mut tokio::io::ReadBuf<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                let before = buf.filled().len();
                let res = std::pin::Pin::new(&mut self.inner).poll_read(cx, buf);
                let delta = (buf.filled().len() - before) as u64;
                if delta > 0 {
                    self.sent = self.sent.saturating_add(delta);
                    let (sent, total) = (self.sent, self.total);
                    (self.on_progress)(sent, total);
                }
                res
            }
        }
        let progress_reader = ProgressReader {
            inner: file,
            sent: 0,
            total,
            on_progress: Box::new(on_progress),
        };
        let stream = ReaderStream::with_capacity(progress_reader, 256 * 1024);
        let mut req = self
            .http
            .request(method.clone(), &url)
            .header(header::CONTENT_TYPE, content_type)
            .timeout(Duration::from_secs(600))
            .body(reqwest::Body::wrap_stream(stream));
        if total > 0 {
            req = req.header(header::CONTENT_LENGTH, total);
        }
        if let Some(tok) = &self.token {
            req = req.bearer_auth(tok);
        }
        let res = req.send().await.map_err(|e| {
            if let Some(tls_err) = self.take_tls_mismatch() {
                return tls_err;
            }
            let is_net = e.is_connect() || e.is_timeout();
            let clean = e.without_url();
            if is_net {
                ClientError::network(format!(
                    "could not reach {} while uploading: {clean}",
                    self.base
                ))
            } else {
                ClientError::from(clean)
            }
        })?;
        if self.verbose {
            eprintln!(
                "hoplet: debug: {} {} -> {} ({}ms)",
                method,
                path,
                res.status().as_u16(),
                started.elapsed().as_millis()
            );
        }
        if let Some(ver) = res
            .headers()
            .get("x-hoplet-version")
            .and_then(|v| v.to_str().ok())
        {
            self.check_version_skew(ver);
        }
        if res.status().is_success() {
            return decode(res).await;
        }
        Err(map_error_response(res, &self.base, self.token.is_some()).await)
    }

    pub async fn deploy_local_image(
        &self,
        app_id: &str,
        req: &LocalImageDeployRequest,
    ) -> ClientResult<Deployment> {
        let body = serde_json::to_vec(req)?;
        self.send_bytes(
            Method::POST,
            &format!("/api/v1/apps/{}/deploy/local-image", segment(app_id)),
            "application/json",
            body,
            Duration::from_secs(600),
        )
        .await
    }

    pub async fn deploy_local_source(
        &self,
        app_id: &str,
        req: &LocalSourceDeployRequest,
    ) -> ClientResult<Deployment> {
        self.post(
            &format!("/api/v1/apps/{}/deploy/local-source", segment(app_id)),
            Some(req),
        )
        .await
    }

    pub async fn deploy_binary(
        &self,
        app_id: &str,
        req: &BinaryDeployRequest,
    ) -> ClientResult<Deployment> {
        let body = serde_json::to_vec(req)?;
        self.send_bytes(
            Method::POST,
            &format!("/api/v1/apps/{}/deploy/binary", segment(app_id)),
            "application/json",
            body,
            Duration::from_secs(600),
        )
        .await
    }

    // ----------------------------------------------------------------- adopt

    pub async fn list_adoptable_containers(&self) -> ClientResult<Vec<DiscoveredContainer>> {
        self.get("/api/v1/adopt/containers").await
    }

    pub async fn preview_adopt(&self, req: &AdoptPreviewRequest) -> ClientResult<AdoptPreview> {
        self.post("/api/v1/adopt/preview", Some(req)).await
    }

    pub async fn execute_adopt(
        &self,
        req: &AdoptExecuteRequest,
    ) -> ClientResult<AdoptExecuteResult> {
        let body = serde_json::to_vec(req)?;
        self.send_bytes(
            Method::POST,
            "/api/v1/adopt/execute",
            "application/json",
            body,
            Duration::from_secs(300),
        )
        .await
    }

    // --------------------------------------------------------------- catalog

    pub async fn list_catalog(&self) -> ClientResult<Vec<CatalogTemplate>> {
        self.get("/api/v1/catalog").await
    }

    /// Streams a binary response atomically into `dest` (or derives filename from `Content-Disposition`).
    pub async fn download(
        &self,
        path: &str,
        dest: Option<&Path>,
    ) -> ClientResult<(std::path::PathBuf, u64)> {
        let res = self
            .send(Method::GET, path, None::<&()>, true, None)
            .await?;
        let out_path = match dest {
            Some(p) => p.to_path_buf(),
            None => {
                let suggested = res
                    .headers()
                    .get(header::CONTENT_DISPOSITION)
                    .and_then(|v| v.to_str().ok())
                    .and_then(parse_content_disposition_filename)
                    .unwrap_or_else(|| "backup.bin".to_string());
                std::path::PathBuf::from(suggested)
            }
        };
        let total = crate::atomic_download::save(res, &out_path, |_, _| {}).await?;
        Ok((out_path, total))
    }

    /// Reads an SSE stream once until the server closes it or emits `end`.
    pub async fn events(&self, path: &str, mut on_event: impl FnMut(SseEvent)) -> ClientResult<()> {
        let mut res = self
            .send(Method::GET, path, None::<&()>, true, None)
            .await?;
        let mut parser = SseParser::default();
        while let Some(chunk) = res.chunk().await.map_err(|e| {
            ClientError::network(format!(
                "the log stream was interrupted: {}",
                e.without_url()
            ))
        })? {
            let mut ended = false;
            parser.push(&chunk, |ev| {
                ended |= ev.event == "end" || ev.event == "revoked";
                on_event(ev);
            });
            if ended {
                break;
            }
        }
        Ok(())
    }

    /// Reads an SSE stream once with cooperative cancellation via `stop_rx`.
    pub async fn events_cancellable(
        &self,
        path: &str,
        last_event_id: Option<&str>,
        mut stop_rx: watch::Receiver<bool>,
        mut on_event: impl FnMut(SseEvent),
    ) -> ClientResult<()> {
        let mut res = tokio::select! {
            _ = stop_rx.wait_for(|&s| s) => return Ok(()),
            r = self.send(Method::GET, path, None::<&()>, true, last_event_id) => r?,
        };
        let mut parser = SseParser::default();
        loop {
            let chunk = tokio::select! {
                _ = stop_rx.wait_for(|&s| s) => return Ok(()),
                c = res.chunk() => c.map_err(|e| {
                    ClientError::network(format!("stream interrupted: {}", e.without_url()))
                })?,
            };
            let Some(chunk) = chunk else {
                break;
            };
            let mut ended = false;
            parser.push(&chunk, |ev| {
                ended |= ev.event == "end" || ev.event == "revoked";
                on_event(ev);
            });
            if ended {
                break;
            }
        }
        Ok(())
    }

    /// Reads a deployment SSE stream, automatically resuming with `Last-Event-ID`
    /// and `?after=<seq>` if the connection drops before an `end` event arrives.
    pub async fn events_resumable(
        &self,
        base_path: &str,
        mut on_event: impl FnMut(SseEvent),
    ) -> ClientResult<()> {
        let mut last_id: Option<String> = None;
        let mut attempt: usize = 0;

        loop {
            let path = match &last_id {
                Some(id) => {
                    let sep = if base_path.contains('?') { '&' } else { '?' };
                    format!("{base_path}{sep}after={}", segment(id))
                }
                None => base_path.to_string(),
            };

            let mut res = match self
                .send(Method::GET, &path, None::<&()>, true, last_id.as_deref())
                .await
            {
                Ok(r) => r,
                Err(ClientError::Network(_)) if attempt < SSE_BACKOFF_MS.len() => {
                    let delay = Duration::from_millis(SSE_BACKOFF_MS[attempt]);
                    attempt += 1;
                    tokio::time::sleep(delay).await;
                    continue;
                }
                Err(e) => return Err(e),
            };

            let mut parser = SseParser::default();
            let mut ended = false;
            let mut stream_err: Option<String> = None;

            loop {
                match res.chunk().await {
                    Ok(Some(chunk)) => {
                        attempt = 0;
                        parser.push(&chunk, |ev| {
                            if let Some(id) = &ev.id {
                                last_id = Some(id.clone());
                            }
                            ended |= ev.event == "end";
                            on_event(ev);
                        });
                        if ended {
                            return Ok(());
                        }
                    }
                    Ok(None) => break,
                    Err(e) => {
                        stream_err = Some(e.without_url().to_string());
                        break;
                    }
                }
            }

            if attempt < SSE_BACKOFF_MS.len() {
                let delay = Duration::from_millis(SSE_BACKOFF_MS[attempt]);
                attempt += 1;
                tokio::time::sleep(delay).await;
                continue;
            }

            return match stream_err {
                Some(e) => Err(ClientError::network(format!(
                    "the log stream was interrupted and could not be resumed: {e}"
                ))),
                None => Ok(()),
            };
        }
    }

    /// Streams server-wide events (`GET /api/v1/events`) with `Last-Event-ID`
    /// resume until `stop_rx` signals shutdown or an auth error occurs.
    pub async fn server_events_stream(
        &self,
        after: Option<u64>,
        stop_rx: watch::Receiver<bool>,
        mut on_event: impl FnMut(ServerEvent),
    ) -> ClientResult<Option<u64>> {
        let mut last_id = after;
        let path = match last_id {
            Some(id) if id > 0 => format!("/api/v1/events?after={id}"),
            _ => "/api/v1/events".to_string(),
        };
        let last_hdr = last_id.filter(|&id| id > 0).map(|id| id.to_string());
        let mut revoked = false;
        self.events_cancellable(&path, last_hdr.as_deref(), stop_rx, |ev| {
            if ev.event == "revoked" {
                revoked = true;
                return;
            }
            if let Ok(parsed) = serde_json::from_str::<ServerEvent>(&ev.data) {
                last_id = Some(parsed.id);
                on_event(parsed);
            }
        })
        .await?;
        if revoked {
            return Err(ClientError::auth(
                "This device token was revoked. Re-authenticate to reconnect.",
            ));
        }
        Ok(last_id)
    }

    // --------------------------------------------------------- system & auth

    pub async fn me(&self) -> ClientResult<Me> {
        self.get("/api/v1/auth/me").await
    }

    pub async fn update_profile(&self, req: &UpdateProfileRequest) -> ClientResult<User> {
        self.patch("/api/v1/account/profile", req).await
    }

    pub async fn upload_avatar(&self, req: &UploadImageRequest) -> ClientResult<User> {
        self.post("/api/v1/account/avatar", Some(req)).await
    }

    pub async fn delete_avatar(&self) -> ClientResult<User> {
        self.delete_json("/api/v1/account/avatar").await
    }

    pub async fn change_password(&self, req: &ChangePasswordRequest) -> ClientResult<()> {
        self.post_no_content("/api/v1/auth/password", req).await
    }

    pub async fn totp_status(&self) -> ClientResult<TotpStatus> {
        self.get("/api/v1/account/totp").await
    }

    pub async fn totp_setup(&self, req: &PasswordConfirm) -> ClientResult<TotpEnrollment> {
        self.post("/api/v1/account/totp/setup", Some(req)).await
    }

    pub async fn totp_enable(&self, req: &TotpCode) -> ClientResult<RecoveryCodes> {
        self.post("/api/v1/account/totp/enable", Some(req)).await
    }

    pub async fn totp_disable(&self, req: &TotpDisable) -> ClientResult<()> {
        self.post_no_content("/api/v1/account/totp/disable", req)
            .await
    }

    pub async fn totp_regenerate_recovery_codes(
        &self,
        req: &TotpDisable,
    ) -> ClientResult<RecoveryCodes> {
        self.post("/api/v1/account/totp/recovery-codes", Some(req))
            .await
    }

    pub async fn list_sessions(&self) -> ClientResult<Vec<SessionInfo>> {
        self.get("/api/v1/account/sessions").await
    }

    pub async fn revoke_session(&self, session_id: &str) -> ClientResult<()> {
        self.delete(&format!("/api/v1/account/sessions/{}", segment(session_id)))
            .await
    }

    pub async fn revoke_current_token(&self) -> ClientResult<ApiToken> {
        let res = self
            .send(
                Method::DELETE,
                "/api/v1/tokens/current",
                None::<&()>,
                false,
                None,
            )
            .await?;
        if res.status() == StatusCode::NO_CONTENT {
            return Err(ClientError::not_found(
                "server does not support /api/v1/tokens/current",
            ));
        }
        decode(res).await
    }

    pub async fn update_organization(
        &self,
        req: &UpdateOrganizationRequest,
    ) -> ClientResult<Organization> {
        self.patch("/api/v1/org", req).await
    }

    pub async fn upload_org_logo(&self, req: &UploadImageRequest) -> ClientResult<Organization> {
        self.post("/api/v1/org/logo", Some(req)).await
    }

    pub async fn delete_org_logo(&self) -> ClientResult<Organization> {
        self.delete_json("/api/v1/org/logo").await
    }

    /// Fetches a server-hosted uploaded media object (`/api/v1/media/{id}`)
    /// with the client's bearer auth and pinned TLS config.
    pub async fn fetch_media(&self, path: &str) -> ClientResult<(String, Vec<u8>)> {
        let trimmed = path.trim();
        let Some(id) = trimmed.strip_prefix("/api/v1/media/") else {
            return Err(ClientError::message(
                "media path must start with /api/v1/media/",
            ));
        };
        if id.is_empty() || id.contains('/') || id.contains("..") {
            return Err(ClientError::message("invalid media path"));
        }
        let res = self
            .send(Method::GET, trimmed, None::<&()>, false, None)
            .await?;
        let content_type = res
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("application/octet-stream")
            .split(';')
            .next()
            .unwrap_or("application/octet-stream")
            .trim()
            .to_string();
        let bytes = res
            .bytes()
            .await
            .map_err(|e| ClientError::network(format!("reading media: {}", e.without_url())))?;
        Ok((content_type, bytes.to_vec()))
    }

    /// Fetches a public external `https://` raster image (PNG, JPEG, WebP, GIF)
    /// with strict SSRF protection (global IPs only, DNS-pinned per hop, max 3
    /// validated redirects, 768 KB size cap, and raster magic-byte verification).
    /// Used by Hoplet Desktop so external avatars/logos render under strict webview CSP.
    pub async fn fetch_external_image(raw_url: &str) -> ClientResult<(String, Vec<u8>)> {
        const MAX_IMAGE_BYTES: usize = 768 * 1024;
        const MAX_REDIRECTS: usize = 3;

        let mut current = parse_safe_https_url(raw_url)?;
        for hop in 0..=MAX_REDIRECTS {
            let host = current
                .host_str()
                .ok_or_else(|| ClientError::message("image URL must include a host"))?
                .to_string();
            let port = current.port_or_known_default().unwrap_or(443);
            let addrs = resolve_global_addrs(&host, port).await?;

            let http = reqwest::Client::builder()
                .user_agent(concat!("hoplet-client/", env!("CARGO_PKG_VERSION")))
                .connect_timeout(Duration::from_secs(8))
                .timeout(Duration::from_secs(15))
                .redirect(reqwest::redirect::Policy::none())
                .resolve_to_addrs(&host, &addrs)
                .build()?;

            let mut res = http.get(current.as_str()).send().await.map_err(|e| {
                ClientError::network(format!("fetching image: {}", e.without_url()))
            })?;

            if res.status().is_redirection() {
                if hop == MAX_REDIRECTS {
                    return Err(ClientError::message("too many redirects fetching image"));
                }
                let loc = res
                    .headers()
                    .get(header::LOCATION)
                    .and_then(|v| v.to_str().ok())
                    .ok_or_else(|| ClientError::message("redirect missing Location header"))?;
                let next = current
                    .join(loc)
                    .map_err(|_| ClientError::message("invalid redirect URL"))?;
                current = parse_safe_https_url(next.as_str())?;
                continue;
            }

            if !res.status().is_success() {
                return Err(ClientError::message(format!(
                    "image server returned HTTP {}",
                    res.status().as_u16()
                )));
            }

            if let Some(len) = res.content_length()
                && len as usize > MAX_IMAGE_BYTES
            {
                return Err(ClientError::message("image is larger than 768 KB"));
            }

            let mut buf = Vec::new();
            while let Some(chunk) = res
                .chunk()
                .await
                .map_err(|e| ClientError::network(format!("reading image: {}", e.without_url())))?
            {
                if buf.len() + chunk.len() > MAX_IMAGE_BYTES {
                    return Err(ClientError::message("image is larger than 768 KB"));
                }
                buf.extend_from_slice(&chunk);
            }

            let content_type = detect_raster_image_type(&buf).ok_or_else(|| {
                ClientError::message("URL did not return a PNG, JPEG, WebP, or GIF image")
            })?;
            return Ok((content_type.to_string(), buf));
        }

        Err(ClientError::message("could not fetch image"))
    }

    // --------------------------------------------------- portable snapshots

    /// Exports a full portable snapshot of the server and atomically saves it to `dest`.
    /// Returns `(path, bytes_written, encrypted)`.
    pub async fn export_snapshot(
        &self,
        req: &SnapshotExportRequest,
        dest: Option<&Path>,
    ) -> ClientResult<(std::path::PathBuf, u64, bool)> {
        self.export_snapshot_with_progress(req, dest, |_| {}).await
    }

    /// Exports a full portable snapshot of the server, reporting distinct preparation
    /// and transfer progress phases while staging the file beside `dest` before atomic publish.
    /// Returns `(path, bytes_written, encrypted)`.
    pub async fn export_snapshot_with_progress<F>(
        &self,
        req: &SnapshotExportRequest,
        dest: Option<&Path>,
        mut on_progress: F,
    ) -> ClientResult<(std::path::PathBuf, u64, bool)>
    where
        F: FnMut(SnapshotExportProgress),
    {
        let started = Instant::now();
        let path = "/api/v1/system/snapshot/export";
        let url = format!("{}{path}", self.base);
        on_progress(SnapshotExportProgress::Preparing);
        let mut builder = self
            .http
            .post(&url)
            .header(header::ACCEPT_ENCODING, "identity")
            .timeout(Duration::from_secs(900))
            .json(req);
        if let Some(tok) = &self.token {
            builder = builder.bearer_auth(tok);
        }
        let res = builder.send().await.map_err(|e| {
            if let Some(tls_err) = self.take_tls_mismatch() {
                return tls_err;
            }
            let is_net = e.is_connect() || e.is_timeout();
            let clean = e.without_url();
            if is_net {
                ClientError::network(format!(
                    "snapshot export failed to reach {}: {clean}",
                    self.base
                ))
            } else {
                ClientError::from(clean)
            }
        })?;
        if self.verbose {
            eprintln!(
                "hoplet: debug: POST {path} -> {} ({}ms)",
                res.status().as_u16(),
                started.elapsed().as_millis()
            );
        }
        if let Some(ver) = res
            .headers()
            .get("x-hoplet-version")
            .and_then(|v| v.to_str().ok())
        {
            self.check_version_skew(ver);
        }
        if !res.status().is_success() {
            return Err(map_error_response(res, &self.base, self.token.is_some()).await);
        }

        let encrypted = res
            .headers()
            .get("x-hoplet-snapshot-encrypted")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.eq_ignore_ascii_case("true"));

        let out_path = match dest {
            Some(p) => p.to_path_buf(),
            None => {
                let suggested = res
                    .headers()
                    .get(header::CONTENT_DISPOSITION)
                    .and_then(|v| v.to_str().ok())
                    .and_then(parse_content_disposition_filename)
                    .unwrap_or_else(|| {
                        if encrypted {
                            "hoplet-snapshot.tar.zst.enc".to_string()
                        } else {
                            "hoplet-snapshot.tar.zst".to_string()
                        }
                    });
                std::path::PathBuf::from(suggested)
            }
        };

        let expected_len = res.content_length();
        on_progress(SnapshotExportProgress::Downloading {
            bytes: 0,
            total_bytes: expected_len,
        });
        let total = crate::atomic_download::save(res, &out_path, |bytes, total_bytes| {
            on_progress(SnapshotExportProgress::Downloading { bytes, total_bytes });
        })
        .await?;
        on_progress(SnapshotExportProgress::Complete { bytes: total });
        Ok((out_path, total, encrypted))
    }

    /// Fetch the latest tracked status of a snapshot restore operation.
    pub async fn get_snapshot_restore_status(
        &self,
        restore_id: &str,
    ) -> ClientResult<SnapshotRestoreReport> {
        self.get(&format!(
            "/api/v1/system/snapshot/restores/{}",
            segment(restore_id)
        ))
        .await
    }

    /// Streams a snapshot archive to the target server for dry-run inspection.
    pub async fn inspect_snapshot(
        &self,
        archive_path: &Path,
        passphrase: Option<&str>,
    ) -> ClientResult<SnapshotInspectResult> {
        let file = tokio::fs::File::open(archive_path)
            .await
            .with_context(|| format!("opening {}", archive_path.display()))?;
        let meta = file.metadata().await.ok();
        let stream = ReaderStream::new(file);
        let url = format!("{}/api/v1/system/snapshot/inspect", self.base);
        let mut req = self
            .http
            .post(&url)
            .header(header::CONTENT_TYPE, "application/octet-stream")
            .timeout(Duration::from_secs(300))
            .body(reqwest::Body::wrap_stream(stream));
        if let Some(m) = meta {
            req = req.header(header::CONTENT_LENGTH, m.len());
        }
        if let Some(tok) = &self.token {
            req = req.bearer_auth(tok);
        }
        if let Some(pw) = passphrase.filter(|s| !s.is_empty()) {
            req = req.header("X-Hoplet-Snapshot-Passphrase", BASE64.encode(pw.as_bytes()));
        }
        let res = req.send().await.map_err(|e| {
            if let Some(tls_err) = self.take_tls_mismatch() {
                return tls_err;
            }
            let is_net = e.is_connect() || e.is_timeout();
            let clean = e.without_url();
            if is_net {
                ClientError::network(format!(
                    "could not reach {} while inspecting snapshot: {clean}",
                    self.base
                ))
            } else {
                ClientError::from(clean)
            }
        })?;
        if res.status().is_success() {
            return decode(res).await;
        }
        Err(map_error_response(res, &self.base, self.token.is_some()).await)
    }

    /// Streams a snapshot archive to the target server and restores it according to `opts`.
    pub async fn restore_snapshot(
        &self,
        archive_path: &Path,
        passphrase: Option<&str>,
        opts: &SnapshotRestoreOptions,
    ) -> ClientResult<SnapshotRestoreReport> {
        let file = tokio::fs::File::open(archive_path)
            .await
            .with_context(|| format!("opening {}", archive_path.display()))?;
        let meta = file.metadata().await.ok();
        let stream = ReaderStream::new(file);
        let opts_json = serde_json::to_vec(opts)?;
        let url = format!("{}/api/v1/system/snapshot/restore", self.base);
        let mut req = self
            .http
            .post(&url)
            .header(header::CONTENT_TYPE, "application/octet-stream")
            .header("X-Hoplet-Snapshot-Options", BASE64.encode(&opts_json))
            .timeout(Duration::from_secs(900))
            .body(reqwest::Body::wrap_stream(stream));
        if let Some(m) = meta {
            req = req.header(header::CONTENT_LENGTH, m.len());
        }
        if let Some(tok) = &self.token {
            req = req.bearer_auth(tok);
        }
        if let Some(pw) = passphrase.filter(|s| !s.is_empty()) {
            req = req.header("X-Hoplet-Snapshot-Passphrase", BASE64.encode(pw.as_bytes()));
        }
        let res = req.send().await.map_err(|e| {
            if let Some(tls_err) = self.take_tls_mismatch() {
                return tls_err;
            }
            let is_net = e.is_connect() || e.is_timeout();
            let clean = e.without_url();
            if is_net {
                ClientError::network(format!(
                    "could not reach {} while restoring snapshot: {clean}",
                    self.base
                ))
            } else {
                ClientError::from(clean)
            }
        })?;
        if res.status().is_success() {
            return decode(res).await;
        }
        Err(map_error_response(res, &self.base, self.token.is_some()).await)
    }

    pub async fn system(&self) -> ClientResult<SystemInfo> {
        let info: SystemInfo = self.get("/api/v1/system").await?;
        self.check_version_skew(&info.version);
        Ok(info)
    }

    pub async fn network(&self) -> ClientResult<NetworkInfo> {
        self.get("/api/v1/system/network").await
    }

    pub async fn set_dashboard_access(
        &self,
        req: &DashboardAccessRequest,
    ) -> ClientResult<NetworkInfo> {
        self.put("/api/v1/system/dashboard-access", req).await
    }

    pub async fn set_dashboard_domain(
        &self,
        req: &DashboardDomainRequest,
    ) -> ClientResult<NetworkInfo> {
        self.put("/api/v1/system/dashboard-domain", req).await
    }

    pub async fn list_tokens(&self) -> ClientResult<Vec<ApiToken>> {
        self.get("/api/v1/tokens").await
    }

    pub async fn create_token(&self, req: &CreateApiTokenRequest) -> ClientResult<CreatedApiToken> {
        self.post("/api/v1/tokens", Some(req)).await
    }

    pub async fn delete_token(&self, token_id: &str) -> ClientResult<()> {
        self.delete(&format!("/api/v1/tokens/{}", segment(token_id)))
            .await
    }

    pub async fn list_audit(&self) -> ClientResult<Vec<AuditEntry>> {
        self.get("/api/v1/audit").await
    }

    /// Fetch one bounded, filterable page of audit history with cursor metadata.
    pub async fn query_audit(&self, query: &AuditQuery) -> ClientResult<AuditPage> {
        let path = build_audit_path(query);
        let res = self
            .send(Method::GET, &path, None::<&()>, false, None)
            .await?;
        let next_cursor = res
            .headers()
            .get("x-hoplet-next-cursor")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let has_more = res
            .headers()
            .get("x-hoplet-has-more")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.eq_ignore_ascii_case("true"))
            || next_cursor.is_some();
        let legacy_window =
            !res.headers().contains_key("x-hoplet-has-more") && next_cursor.is_none();
        let mut entries: Vec<AuditEntry> = decode(res).await?;
        if legacy_window {
            if query.before.is_some() || query.since.is_some() || query.until.is_some() {
                return Err(ClientError::message(
                    "Update Hoplet Server to filter audit history by date or cursor.",
                ));
            }
            filter_legacy_audit(&mut entries, query);
        }
        Ok(AuditPage {
            legacy_window,
            entries,
            next_cursor,
            has_more,
        })
    }

    // -------------------------------------------------------------- projects

    pub async fn list_projects(&self) -> ClientResult<Vec<Project>> {
        self.get("/api/v1/projects").await
    }

    pub async fn create_project(&self, req: &CreateProjectRequest) -> ClientResult<Project> {
        self.post("/api/v1/projects", Some(req)).await
    }

    pub async fn update_project(
        &self,
        project_id: &str,
        req: &UpdateProjectRequest,
    ) -> ClientResult<Project> {
        self.patch(&format!("/api/v1/projects/{}", segment(project_id)), req)
            .await
    }

    pub async fn delete_project(
        &self,
        project_id: &str,
        databases_action: Option<&str>,
        target_project_id: Option<&str>,
    ) -> ClientResult<()> {
        let mut path = format!("/api/v1/projects/{}", segment(project_id));
        let mut params = Vec::new();
        if let Some(action) = databases_action {
            params.push(format!("databases={}", segment(action)));
        }
        if let Some(target) = target_project_id {
            params.push(format!("target={}", segment(target)));
        }
        if !params.is_empty() {
            path.push('?');
            path.push_str(&params.join("&"));
        }
        self.delete(&path).await
    }

    // ------------------------------------------------------------------ apps

    pub async fn list_apps(&self, project_id: Option<&str>) -> ClientResult<Vec<App>> {
        let path = match project_id {
            Some(id) => format!("/api/v1/apps?project_id={}", segment(id)),
            None => "/api/v1/apps".to_string(),
        };
        self.get(&path).await
    }

    pub async fn resolve_app_ref(&self, app_ref: &str) -> ClientResult<App> {
        self.get(&format!("/api/v1/apps/resolve?ref={}", segment(app_ref)))
            .await
    }

    pub async fn create_app(&self, req: &CreateAppRequest) -> ClientResult<App> {
        self.post("/api/v1/apps", Some(req)).await
    }

    pub async fn get_app(&self, app_id: &str) -> ClientResult<App> {
        self.get(&format!("/api/v1/apps/{}", segment(app_id))).await
    }

    /// The latest diagnostic snapshot of an app: crash, OOM, failed deploy or health check.
    pub async fn app_incident_bundle(&self, app_id: &str) -> ClientResult<IncidentBundle> {
        self.get(&format!("/api/v1/apps/{}/incident-bundle", segment(app_id)))
            .await
    }

    pub async fn update_app(&self, app_id: &str, req: &UpdateAppRequest) -> ClientResult<App> {
        self.patch(&format!("/api/v1/apps/{}", segment(app_id)), req)
            .await
    }

    pub async fn delete_app(&self, app_id: &str) -> ClientResult<()> {
        self.delete(&format!("/api/v1/apps/{}", segment(app_id)))
            .await
    }

    pub async fn deploy_app(&self, app_id: &str) -> ClientResult<Deployment> {
        self.post(
            &format!("/api/v1/apps/{}/deploy", segment(app_id)),
            None::<&()>,
        )
        .await
    }

    pub async fn start_app(&self, app_id: &str) -> ClientResult<Deployment> {
        self.post(
            &format!("/api/v1/apps/{}/start", segment(app_id)),
            None::<&()>,
        )
        .await
    }

    pub async fn restart_app(&self, app_id: &str) -> ClientResult<Deployment> {
        self.post(
            &format!("/api/v1/apps/{}/restart", segment(app_id)),
            None::<&()>,
        )
        .await
    }

    pub async fn stop_app(&self, app_id: &str) -> ClientResult<App> {
        self.post(
            &format!("/api/v1/apps/{}/stop", segment(app_id)),
            None::<&()>,
        )
        .await
    }

    pub async fn get_webhook(&self, app_id: &str) -> ClientResult<AppWebhook> {
        self.get(&format!("/api/v1/apps/{}/webhook", segment(app_id)))
            .await
    }

    pub async fn rotate_webhook(&self, app_id: &str) -> ClientResult<AppWebhook> {
        self.post(
            &format!("/api/v1/apps/{}/webhook/rotate", segment(app_id)),
            None::<&()>,
        )
        .await
    }

    // ----------------------------------------------------------- deployments

    pub async fn list_deployments(&self, app_id: &str) -> ClientResult<Vec<Deployment>> {
        self.list_deployments_page(app_id, &DeploymentListQuery::default())
            .await
    }

    pub async fn list_deployments_page(
        &self,
        app_id: &str,
        q: &DeploymentListQuery,
    ) -> ClientResult<Vec<Deployment>> {
        let mut path = format!("/api/v1/apps/{}/deployments", segment(app_id));
        let mut params = Vec::new();
        if let Some(limit) = q.limit {
            params.push(format!("limit={limit}"));
        }
        if let Some(before) = q.before.as_deref().filter(|s| !s.is_empty()) {
            params.push(format!("before={}", segment(before)));
        }
        if !params.is_empty() {
            path.push('?');
            path.push_str(&params.join("&"));
        }
        self.get(&path).await
    }

    pub async fn get_deployment(&self, deployment_id: &str) -> ClientResult<Deployment> {
        self.get(&format!("/api/v1/deployments/{}", segment(deployment_id)))
            .await
    }

    pub async fn rollback_deployment(&self, deployment_id: &str) -> ClientResult<Deployment> {
        self.post(
            &format!("/api/v1/deployments/{}/rollback", segment(deployment_id)),
            None::<&()>,
        )
        .await
    }

    pub async fn cancel_deployment(&self, deployment_id: &str) -> ClientResult<Deployment> {
        self.post(
            &format!("/api/v1/deployments/{}/cancel", segment(deployment_id)),
            None::<&()>,
        )
        .await
    }

    // -------------------------------------------------------------- env vars

    pub async fn list_env(&self, app_id: &str) -> ClientResult<Vec<EnvVar>> {
        self.get(&format!("/api/v1/apps/{}/env", segment(app_id)))
            .await
    }

    pub async fn set_env(&self, app_id: &str, req: &SetEnvVarRequest) -> ClientResult<EnvVar> {
        self.put(&format!("/api/v1/apps/{}/env", segment(app_id)), req)
            .await
    }

    pub async fn set_env_bulk(
        &self,
        app_id: &str,
        req: &BulkSetEnvRequest,
    ) -> ClientResult<Vec<EnvVar>> {
        self.put(&format!("/api/v1/apps/{}/env/bulk", segment(app_id)), req)
            .await
    }

    pub async fn reveal_env(&self, app_id: &str, key: &str) -> ClientResult<RevealedEnvVar> {
        self.post(
            &format!(
                "/api/v1/apps/{}/env/{}/reveal",
                segment(app_id),
                segment(key)
            ),
            None::<&()>,
        )
        .await
    }

    pub async fn delete_env(&self, app_id: &str, key: &str) -> ClientResult<()> {
        self.delete(&format!(
            "/api/v1/apps/{}/env/{}",
            segment(app_id),
            segment(key)
        ))
        .await
    }

    // --------------------------------------------------------------- domains

    pub async fn list_domains(&self, app_id: &str) -> ClientResult<Vec<Domain>> {
        self.get(&format!("/api/v1/apps/{}/domains", segment(app_id)))
            .await
    }

    pub async fn add_domain(&self, app_id: &str, req: &AddDomainRequest) -> ClientResult<Domain> {
        self.post(
            &format!("/api/v1/apps/{}/domains", segment(app_id)),
            Some(req),
        )
        .await
    }

    pub async fn delete_domain(&self, app_id: &str, domain_id: &str) -> ClientResult<()> {
        self.delete(&format!(
            "/api/v1/apps/{}/domains/{}",
            segment(app_id),
            segment(domain_id)
        ))
        .await
    }

    // --------------------------------------------------- compose stack ops

    pub async fn list_compose_services(
        &self,
        app_id: &str,
    ) -> ClientResult<Vec<ComposeServiceStatus>> {
        self.get(&format!(
            "/api/v1/apps/{}/compose/services",
            segment(app_id)
        ))
        .await
    }

    pub async fn compose_service_action(
        &self,
        app_id: &str,
        service: &str,
        action: &str,
    ) -> ClientResult<Vec<ComposeServiceStatus>> {
        self.post::<(), Vec<ComposeServiceStatus>>(
            &format!(
                "/api/v1/apps/{}/compose/services/{}/{}",
                segment(app_id),
                segment(service),
                segment(action)
            ),
            None,
        )
        .await
    }

    pub async fn get_compose_file(&self, app_id: &str) -> ClientResult<ComposeFileView> {
        self.get(&format!("/api/v1/apps/{}/compose/file", segment(app_id)))
            .await
    }

    // ---------------------------------------------------- databases & backups

    pub async fn list_databases(&self) -> ClientResult<Vec<Database>> {
        self.list_databases_in(None).await
    }

    pub async fn list_databases_in(&self, project_id: Option<&str>) -> ClientResult<Vec<Database>> {
        let path = match project_id {
            Some(id) => format!("/api/v1/databases?project_id={}", segment(id)),
            None => "/api/v1/databases".to_string(),
        };
        self.get(&path).await
    }

    pub async fn list_database_engines(&self) -> ClientResult<Vec<DatabaseEngineInfo>> {
        self.get("/api/v1/databases/engines").await
    }

    pub async fn create_database(&self, req: &CreateDatabaseRequest) -> ClientResult<Database> {
        self.post("/api/v1/databases", Some(req)).await
    }

    pub async fn get_database(&self, db_id: &str) -> ClientResult<Database> {
        self.get(&format!("/api/v1/databases/{}", segment(db_id)))
            .await
    }

    pub async fn start_database(&self, db_id: &str) -> ClientResult<Database> {
        self.post(
            &format!("/api/v1/databases/{}/start", segment(db_id)),
            None::<&()>,
        )
        .await
    }

    pub async fn stop_database(&self, db_id: &str) -> ClientResult<Database> {
        self.post(
            &format!("/api/v1/databases/{}/stop", segment(db_id)),
            None::<&()>,
        )
        .await
    }

    pub async fn delete_database(&self, db_id: &str) -> ClientResult<()> {
        self.delete(&format!("/api/v1/databases/{}", segment(db_id)))
            .await
    }

    pub async fn reveal_database(&self, db_id: &str) -> ClientResult<DatabaseCredentials> {
        self.post(
            &format!("/api/v1/databases/{}/reveal", segment(db_id)),
            None::<&()>,
        )
        .await
    }

    pub async fn list_backups(&self, db_id: &str) -> ClientResult<Vec<Backup>> {
        self.get(&format!("/api/v1/databases/{}/backups", segment(db_id)))
            .await
    }

    pub async fn create_backup(&self, db_id: &str) -> ClientResult<Backup> {
        self.post(
            &format!("/api/v1/databases/{}/backups", segment(db_id)),
            None::<&()>,
        )
        .await
    }

    pub async fn delete_backup(&self, backup_id: &str) -> ClientResult<()> {
        self.delete(&format!("/api/v1/backups/{}", segment(backup_id)))
            .await
    }

    pub async fn restore_backup(&self, backup_id: &str) -> ClientResult<()> {
        self.post_empty(&format!("/api/v1/backups/{}/restore", segment(backup_id)))
            .await
    }

    pub async fn download_backup(
        &self,
        backup_id: &str,
        dest: Option<&Path>,
    ) -> ClientResult<(std::path::PathBuf, u64)> {
        self.download(
            &format!("/api/v1/backups/{}/download", segment(backup_id)),
            dest,
        )
        .await
    }

    // -------------------------------------------------------- backup storage

    pub async fn backup_storage(&self) -> ClientResult<BackupStorageStatus> {
        self.get("/api/v1/backup-storage").await
    }

    pub async fn connect_backup_storage(
        &self,
        req: &ConnectBackupStorageRequest,
    ) -> ClientResult<ConnectedBackupStorage> {
        self.put("/api/v1/backup-storage", req).await
    }

    pub async fn disconnect_backup_storage(&self) -> ClientResult<()> {
        self.delete("/api/v1/backup-storage").await
    }

    pub async fn check_backup_storage(&self) -> ClientResult<BackupStorageCheck> {
        self.post("/api/v1/backup-storage/check", None::<&()>).await
    }

    pub async fn reveal_backup_recovery_key(&self) -> ClientResult<BackupRecoveryKey> {
        self.post("/api/v1/backup-storage/recovery-key", None::<&()>)
            .await
    }

    pub async fn list_offsite_copies(&self) -> ClientResult<Vec<OffsiteCopy>> {
        self.get("/api/v1/backup-storage/copies").await
    }

    pub async fn delete_offsite_copy(&self, key: &str) -> ClientResult<()> {
        self.delete(&format!(
            "/api/v1/backup-storage/copies?key={}",
            segment(key)
        ))
        .await
    }

    pub async fn import_backup(&self, db_id: &str, key: &str) -> ClientResult<Backup> {
        self.post(
            &format!("/api/v1/databases/{}/backups/import", segment(db_id)),
            Some(&ImportBackupRequest {
                key: key.to_owned(),
            }),
        )
        .await
    }

    // --------------------------------------------------------------- metrics

    pub async fn host_metrics(&self, range: MetricRange) -> ClientResult<MetricSeries> {
        self.get(&format!(
            "/api/v1/system/metrics?range={}",
            metric_range_str(range)
        ))
        .await
    }

    pub async fn app_metrics(
        &self,
        app_id: &str,
        range: MetricRange,
    ) -> ClientResult<MetricSeries> {
        self.get(&format!(
            "/api/v1/apps/{}/metrics?range={}",
            segment(app_id),
            metric_range_str(range)
        ))
        .await
    }

    pub async fn database_metrics(
        &self,
        db_id: &str,
        range: MetricRange,
    ) -> ClientResult<MetricSeries> {
        self.get(&format!(
            "/api/v1/databases/{}/metrics?range={}",
            segment(db_id),
            metric_range_str(range)
        ))
        .await
    }

    // --------------------------------------------------------------- members

    pub async fn list_members(&self) -> ClientResult<Vec<Member>> {
        self.get("/api/v1/members").await
    }

    pub async fn add_member(&self, req: &AddMemberRequest) -> ClientResult<MemberWithPassword> {
        self.post("/api/v1/members", Some(req)).await
    }

    pub async fn update_member(
        &self,
        user_id: &str,
        req: &UpdateMemberRequest,
    ) -> ClientResult<Member> {
        self.patch(&format!("/api/v1/members/{}", segment(user_id)), req)
            .await
    }

    pub async fn remove_member(&self, user_id: &str) -> ClientResult<()> {
        self.delete(&format!("/api/v1/members/{}", segment(user_id)))
            .await
    }

    pub async fn reset_member_password(&self, user_id: &str) -> ClientResult<MemberWithPassword> {
        self.post(
            &format!("/api/v1/members/{}/reset-password", segment(user_id)),
            None::<&()>,
        )
        .await
    }

    // ---------------------------------------------------------------- alerts

    pub async fn list_alert_channels(&self) -> ClientResult<Vec<AlertChannel>> {
        self.get("/api/v1/alerts/channels").await
    }

    pub async fn create_alert_channel(
        &self,
        req: &CreateAlertChannelRequest,
    ) -> ClientResult<CreatedAlertChannel> {
        self.post("/api/v1/alerts/channels", Some(req)).await
    }

    pub async fn update_alert_channel(
        &self,
        id: &str,
        req: &UpdateAlertChannelRequest,
    ) -> ClientResult<AlertChannel> {
        self.patch(&format!("/api/v1/alerts/channels/{}", segment(id)), req)
            .await
    }

    pub async fn delete_alert_channel(&self, id: &str) -> ClientResult<()> {
        self.delete(&format!("/api/v1/alerts/channels/{}", segment(id)))
            .await
    }

    pub async fn test_alert_channel(&self, id: &str) -> ClientResult<AlertTestResult> {
        self.post(
            &format!("/api/v1/alerts/channels/{}/test", segment(id)),
            None::<&()>,
        )
        .await
    }

    // ---------------------------------------------------------------- github

    pub async fn github_status(&self) -> ClientResult<GithubStatus> {
        self.get("/api/v1/github").await
    }

    pub async fn github_manifest(
        &self,
        req: &GithubManifestRequest,
    ) -> ClientResult<GithubManifest> {
        self.post("/api/v1/github/manifest", Some(req)).await
    }

    pub async fn github_manifest_complete(
        &self,
        req: &GithubManifestComplete,
    ) -> ClientResult<GithubStatus> {
        self.post("/api/v1/github/manifest/complete", Some(req))
            .await
    }

    pub async fn github_disconnect(&self) -> ClientResult<()> {
        self.delete("/api/v1/github").await
    }

    pub async fn github_repos(&self) -> ClientResult<Vec<GithubRepo>> {
        self.get("/api/v1/github/repos").await
    }

    pub async fn github_branches(
        &self,
        owner: &str,
        repo: &str,
    ) -> ClientResult<Vec<GithubBranch>> {
        self.get(&format!(
            "/api/v1/github/repos/{}/{}/branches",
            segment(owner),
            segment(repo)
        ))
        .await
    }

    pub async fn github_clone_token(
        &self,
        owner: &str,
        repo: &str,
    ) -> ClientResult<GithubCloneToken> {
        self.post::<(), GithubCloneToken>(
            &format!(
                "/api/v1/github/repos/{}/{}/clone-token",
                segment(owner),
                segment(repo)
            ),
            None,
        )
        .await
    }

    // --------------------------------------------------------------- streams

    pub fn app_logs_path(app_id: &str, q: &AppLogQuery) -> String {
        let mut path = format!("/api/v1/apps/{}/logs", segment(app_id));
        let mut params = Vec::new();
        if let Some(tail) = q.tail {
            params.push(format!("tail={tail}"));
        }
        if let Some(follow) = q.follow {
            params.push(format!("follow={follow}"));
        }
        if let Some(since) = q.since.as_deref().filter(|s| !s.is_empty()) {
            params.push(format!("since={}", segment(since)));
        }
        if let Some(ts) = q.timestamps {
            params.push(format!("timestamps={ts}"));
        }
        if let Some(grep) = q.grep.as_deref().filter(|s| !s.is_empty()) {
            params.push(format!("grep={}", segment(grep)));
        }
        if let Some(service) = q.service.as_deref().filter(|s| !s.is_empty()) {
            params.push(format!("service={}", segment(service)));
        }
        if !params.is_empty() {
            path.push('?');
            path.push_str(&params.join("&"));
        }
        path
    }

    pub async fn app_logs_stream(
        &self,
        app_id: &str,
        q: &AppLogQuery,
        on_event: impl FnMut(SseEvent),
    ) -> ClientResult<()> {
        let path = Self::app_logs_path(app_id, q);
        self.events(&path, on_event).await
    }

    pub async fn app_logs_stream_cancellable(
        &self,
        app_id: &str,
        q: &AppLogQuery,
        stop_rx: watch::Receiver<bool>,
        on_event: impl FnMut(SseEvent),
    ) -> ClientResult<()> {
        let path = Self::app_logs_path(app_id, q);
        self.events_cancellable(&path, None, stop_rx, on_event)
            .await
    }

    pub async fn deployment_logs_stream(
        &self,
        deployment_id: &str,
        on_event: impl FnMut(SseEvent),
    ) -> ClientResult<()> {
        self.deployment_logs_stream_with_tail(deployment_id, None, on_event)
            .await
    }

    pub async fn deployment_logs_stream_with_tail(
        &self,
        deployment_id: &str,
        tail: Option<usize>,
        on_event: impl FnMut(SseEvent),
    ) -> ClientResult<()> {
        let path = match tail {
            Some(n) if n > 0 => format!(
                "/api/v1/deployments/{}/logs?tail={}",
                segment(deployment_id),
                n.min(10_000)
            ),
            _ => format!("/api/v1/deployments/{}/logs", segment(deployment_id)),
        };
        self.events_resumable(&path, on_event).await
    }

    /// Builds the `ws://` or `wss://` URL for an app's terminal WebSocket.
    pub fn terminal_ws_url(&self, app_id: &str, cols: u16, rows: u16) -> ClientResult<String> {
        self.terminal_ws_url_with_service(app_id, cols, rows, None)
    }

    pub fn terminal_ws_url_with_service(
        &self,
        app_id: &str,
        cols: u16,
        rows: u16,
        service: Option<&str>,
    ) -> ClientResult<String> {
        let ws_base = if let Some(rest) = self.base.strip_prefix("https://") {
            format!("wss://{rest}")
        } else if let Some(rest) = self.base.strip_prefix("http://") {
            format!("ws://{rest}")
        } else {
            return Err(ClientError::message(format!(
                "unsupported server scheme in {}",
                self.base
            )));
        };
        let mut url = format!(
            "{ws_base}/api/v1/apps/{}/terminal?cols={cols}&rows={rows}",
            segment(app_id)
        );
        if let Some(svc) = service.map(str::trim).filter(|s| !s.is_empty()) {
            url.push_str(&format!("&service={}", segment(svc)));
        }
        Ok(url)
    }

    /// Connects an authenticated container terminal WebSocket, honoring any
    /// pinned TLS certificate fingerprint configured on this client.
    pub async fn connect_terminal_ws(
        &self,
        app_id: &str,
        cols: u16,
        rows: u16,
    ) -> ClientResult<WebSocketStream<MaybeTlsStream<tokio::net::TcpStream>>> {
        self.connect_terminal_ws_with_service(app_id, cols, rows, None)
            .await
    }

    pub async fn connect_terminal_ws_with_service(
        &self,
        app_id: &str,
        cols: u16,
        rows: u16,
        service: Option<&str>,
    ) -> ClientResult<WebSocketStream<MaybeTlsStream<tokio::net::TcpStream>>> {
        let url = self.terminal_ws_url_with_service(app_id, cols, rows, service)?;
        let mut req = tungstenite::client::IntoClientRequest::into_client_request(&url)
            .map_err(|e| ClientError::message(format!("building terminal WS request: {e}")))?;
        if let Some(tok) = &self.token {
            req.headers_mut().insert(
                header::AUTHORIZATION,
                header::HeaderValue::from_str(&format!("Bearer {tok}"))
                    .map_err(|e| ClientError::message(format!("invalid bearer token: {e}")))?,
            );
        }
        if let Ok(ua) = header::HeaderValue::from_str(&self.user_agent) {
            req.headers_mut().insert(header::USER_AGENT, ua);
        }

        let (connector, ws_mismatch) = if let Some(fp) = self
            .pinned_tls_sha256
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let (cfg, tracker) = tls::pinned_tls_config_with_tracker(fp)?;
            (Some(Connector::Rustls(Arc::new(cfg))), Some(tracker))
        } else {
            (None, None)
        };

        let (ws, _) = tokio_tungstenite::connect_async_tls_with_config(req, None, false, connector)
            .await
            .map_err(|e| {
                if let Some((expected, actual)) = ws_mismatch.as_ref().and_then(|t| t.take()) {
                    return ClientError::TlsPinMismatch { expected, actual };
                }
                ClientError::network(format!("connecting terminal websocket: {e}"))
            })?;
        Ok(ws)
    }

    // ---------------------------------------- Spec, Sync, Vault, Budget, Previews

    pub async fn get_project_spec(&self, project_id: &str) -> ClientResult<hoplet_api::SpecHead> {
        self.get(&format!("/api/v1/projects/{}/spec", segment(project_id)))
            .await
    }

    pub async fn list_spec_revisions(
        &self,
        project_id: &str,
        since: Option<i64>,
        hash: Option<&str>,
    ) -> ClientResult<Vec<hoplet_api::SpecRevisionSummary>> {
        let mut qs = Vec::new();
        if let Some(s) = since {
            qs.push(format!("since={s}"));
        }
        if let Some(h) = hash {
            qs.push(format!("hash={}", segment(h)));
        }
        let suffix = if qs.is_empty() {
            String::new()
        } else {
            format!("?{}", qs.join("&"))
        };
        self.get(&format!(
            "/api/v1/projects/{}/spec/revisions{suffix}",
            segment(project_id)
        ))
        .await
    }

    pub async fn get_spec_revision(
        &self,
        project_id: &str,
        revision: i64,
    ) -> ClientResult<hoplet_api::SpecRevisionDetail> {
        self.get(&format!(
            "/api/v1/projects/{}/spec/revisions/{revision}",
            segment(project_id)
        ))
        .await
    }

    pub async fn plan_project_spec(
        &self,
        project_id: &str,
        req: &hoplet_api::SpecPlanRequest,
    ) -> ClientResult<hoplet_api::SpecPlan> {
        self.post(
            &format!("/api/v1/projects/{}/spec/plan", segment(project_id)),
            Some(req),
        )
        .await
    }

    pub async fn merge_project_spec(
        &self,
        project_id: &str,
        req: &hoplet_api::SpecMergeRequest,
    ) -> ClientResult<hoplet_api::SpecMergeResponse> {
        self.post(
            &format!("/api/v1/projects/{}/spec/merge", segment(project_id)),
            Some(req),
        )
        .await
    }

    pub async fn apply_project_spec(
        &self,
        project_id: &str,
        req: &hoplet_api::SpecApplyRequest,
    ) -> ClientResult<hoplet_api::SpecApplyResult> {
        self.post(
            &format!("/api/v1/projects/{}/spec/apply", segment(project_id)),
            Some(req),
        )
        .await
    }

    pub async fn list_spec_plans(
        &self,
        project_id: &str,
    ) -> ClientResult<Vec<hoplet_api::SpecPlan>> {
        self.get(&format!(
            "/api/v1/projects/{}/spec/plans",
            segment(project_id)
        ))
        .await
    }

    pub async fn approve_spec_plan(
        &self,
        project_id: &str,
        plan_id: &str,
    ) -> ClientResult<hoplet_api::SpecPlan> {
        self.post(
            &format!(
                "/api/v1/projects/{}/spec/plans/{}/approve",
                segment(project_id),
                segment(plan_id)
            ),
            None::<&()>,
        )
        .await
    }

    pub async fn approve_and_apply_spec_plan(
        &self,
        project_id: &str,
        plan_id: &str,
        acknowledge_warnings: bool,
    ) -> ClientResult<hoplet_api::SpecApplyResult> {
        self.post(
            &format!(
                "/api/v1/projects/{}/spec/plans/{}/approve-and-apply",
                segment(project_id),
                segment(plan_id)
            ),
            Some(&hoplet_api::ApproveAndApplyRequest {
                acknowledge_warnings,
            }),
        )
        .await
    }

    pub async fn reject_spec_plan(
        &self,
        project_id: &str,
        plan_id: &str,
    ) -> ClientResult<hoplet_api::SpecPlan> {
        self.post(
            &format!(
                "/api/v1/projects/{}/spec/plans/{}/reject",
                segment(project_id),
                segment(plan_id)
            ),
            None::<&()>,
        )
        .await
    }

    pub async fn get_project_drift(
        &self,
        project_id: &str,
        base_revision: Option<i64>,
    ) -> ClientResult<hoplet_api::DriftReport> {
        let q = base_revision
            .map(|r| format!("?base_revision={r}"))
            .unwrap_or_default();
        self.get(&format!(
            "/api/v1/projects/{}/drift{q}",
            segment(project_id)
        ))
        .await
    }

    pub async fn get_system_budget(&self) -> ClientResult<hoplet_api::BudgetReport> {
        self.get("/api/v1/system/budget").await
    }

    pub async fn get_mcp_policy(&self) -> ClientResult<hoplet_api::McpPolicySetting> {
        self.get("/api/v1/system/mcp-policy").await
    }

    pub async fn telemetry(&self) -> ClientResult<hoplet_api::TelemetryInfo> {
        self.get("/api/v1/system/telemetry").await
    }

    pub async fn set_telemetry(&self, enabled: bool) -> ClientResult<hoplet_api::TelemetryInfo> {
        self.put(
            "/api/v1/system/telemetry",
            &hoplet_api::UpdateTelemetryRequest { enabled },
        )
        .await
    }

    /// Records that an admin has read the telemetry notice.
    pub async fn telemetry_notice_shown(&self) -> ClientResult<hoplet_api::TelemetryInfo> {
        self.post("/api/v1/system/telemetry/notice", None::<&()>)
            .await
    }

    pub async fn telemetry_preview(&self) -> ClientResult<hoplet_api::TelemetryPreview> {
        self.get("/api/v1/system/telemetry/preview").await
    }

    /// Whether remote MCP is on, its URL, and what blocks chat apps from connecting.
    pub async fn remote_mcp_status(&self) -> ClientResult<hoplet_api::RemoteMcpStatus> {
        self.get("/api/v1/mcp").await
    }

    pub async fn set_remote_mcp(&self, enabled: bool) -> ClientResult<hoplet_api::RemoteMcpStatus> {
        self.put(
            "/api/v1/mcp",
            &hoplet_api::UpdateRemoteMcpRequest { enabled },
        )
        .await
    }

    pub async fn list_mcp_connections(&self) -> ClientResult<Vec<hoplet_api::McpConnection>> {
        self.get("/api/v1/mcp/connections").await
    }

    pub async fn update_mcp_connection(
        &self,
        id: &str,
        role: hoplet_api::Role,
    ) -> ClientResult<hoplet_api::McpConnection> {
        self.patch(
            &format!("/api/v1/mcp/connections/{}", segment(id)),
            &hoplet_api::UpdateMcpConnectionRequest { role },
        )
        .await
    }

    pub async fn revoke_mcp_connection(&self, id: &str) -> ClientResult<()> {
        self.delete(&format!("/api/v1/mcp/connections/{}", segment(id)))
            .await
    }

    pub async fn set_mcp_policy(&self, policy: &str) -> ClientResult<hoplet_api::McpPolicySetting> {
        self.put(
            "/api/v1/system/mcp-policy",
            &hoplet_api::McpPolicySetting {
                mcp_apply: policy.to_string(),
            },
        )
        .await
    }

    pub async fn detect_files(
        &self,
        req: &hoplet_api::DetectFilesRequest,
    ) -> ClientResult<hoplet_api::DetectReport> {
        self.post("/api/v1/detect", Some(req)).await
    }

    pub async fn list_project_secrets(
        &self,
        project_id: &str,
    ) -> ClientResult<Vec<hoplet_api::ProjectSecretMeta>> {
        self.get(&format!("/api/v1/projects/{}/secrets", segment(project_id)))
            .await
    }

    async fn resolve_sealed_box_public_key(
        &self,
        force_refresh: bool,
    ) -> ClientResult<Option<String>> {
        if !force_refresh {
            let guard = self.sealed_box_key.read().await;
            if let Some(cached) = guard.as_ref() {
                return Ok(cached.clone());
            }
        }
        match self.meta().await {
            Ok(meta) => {
                let mut guard = self.sealed_box_key.write().await;
                *guard = Some(meta.sealed_box_public_key.clone());
                Ok(meta.sealed_box_public_key)
            }
            Err(ClientError::NotFound(_)) | Err(ClientError::Api { status: 404, .. }) => {
                // Older servers without `/api/v1/meta` cannot negotiate sealed-box keys.
                let mut guard = self.sealed_box_key.write().await;
                *guard = Some(None);
                Ok(None)
            }
            Err(e) => {
                // Fail closed on transient transport/TLS/auth/5xx errors rather than
                // silently downgrading secret transport to plaintext.
                Err(e)
            }
        }
    }

    /// Set or rotate a vault secret, returning `(meta, sealed)` where `sealed` is `true`
    /// iff the value was X25519-sealed in transit using `/api/v1/meta.sealed_box_public_key`.
    pub async fn put_project_secret_with_seal_info(
        &self,
        project_id: &str,
        path: &str,
        plaintext: &str,
    ) -> ClientResult<(hoplet_api::ProjectSecretMeta, bool)> {
        let clean_path = path.trim().trim_start_matches('/');
        let encoded_path = clean_path
            .split('/')
            .map(segment)
            .collect::<Vec<_>>()
            .join("/");
        let endpoint = format!(
            "/api/v1/projects/{}/secrets/{encoded_path}",
            segment(project_id)
        );

        let build_req =
            |pubkey: Option<&str>| -> ClientResult<(hoplet_api::PutSecretRequest, bool)> {
                match pubkey {
                    Some(pk) => {
                        let sealed = seal_secret_box(pk, plaintext)
                            .map_err(|e| ClientError::message(format!("sealing secret: {e}")))?;
                        Ok((
                            hoplet_api::PutSecretRequest {
                                value: None,
                                sealed_box: Some(sealed),
                            },
                            true,
                        ))
                    }
                    None => Ok((
                        hoplet_api::PutSecretRequest {
                            value: Some(plaintext.to_string()),
                            sealed_box: None,
                        },
                        false,
                    )),
                }
            };

        let pubkey = self.resolve_sealed_box_public_key(false).await?;
        let (req, sealed) = build_req(pubkey.as_deref())?;
        match self
            .put::<_, hoplet_api::ProjectSecretMeta>(&endpoint, &req)
            .await
        {
            Ok(meta) => Ok((meta, sealed)),
            Err(ClientError::Api {
                status: 422,
                ref message,
                ..
            }) if sealed && message.contains("sealed_box") => {
                // Server keypair may have rotated; refresh `/api/v1/meta` once and retry.
                let refreshed = self.resolve_sealed_box_public_key(true).await?;
                let (retry_req, retry_sealed) = build_req(refreshed.as_deref())?;
                let meta = self.put(&endpoint, &retry_req).await?;
                Ok((meta, retry_sealed))
            }
            Err(e) => Err(e),
        }
    }

    /// Set or rotate a vault secret. Automatically seals in transit using X25519
    /// when the server advertises `sealed_box_public_key` on `/api/v1/meta`.
    pub async fn put_project_secret(
        &self,
        project_id: &str,
        path: &str,
        plaintext: &str,
    ) -> ClientResult<hoplet_api::ProjectSecretMeta> {
        let (meta, _) = self
            .put_project_secret_with_seal_info(project_id, path, plaintext)
            .await?;
        Ok(meta)
    }

    pub async fn delete_project_secret(&self, project_id: &str, path: &str) -> ClientResult<()> {
        let clean_path = path.trim().trim_start_matches('/');
        let encoded_path = clean_path
            .split('/')
            .map(segment)
            .collect::<Vec<_>>()
            .join("/");
        self.delete(&format!(
            "/api/v1/projects/{}/secrets/{encoded_path}",
            segment(project_id)
        ))
        .await
    }

    pub async fn reveal_project_secret(
        &self,
        project_id: &str,
        path: &str,
    ) -> ClientResult<hoplet_api::RevealedSecret> {
        let clean_path = path.trim().trim_start_matches('/');
        let encoded_path = clean_path
            .split('/')
            .map(segment)
            .collect::<Vec<_>>()
            .join("/");
        self.post(
            &format!(
                "/api/v1/projects/{}/secrets/reveal/{encoded_path}",
                segment(project_id)
            ),
            None::<&()>,
        )
        .await
    }

    pub async fn list_app_previews(
        &self,
        app_id: &str,
    ) -> ClientResult<Vec<hoplet_api::PreviewInfo>> {
        self.get(&format!("/api/v1/apps/{}/previews", segment(app_id)))
            .await
    }

    pub async fn create_app_preview(
        &self,
        app_id: &str,
        req: &hoplet_api::CreatePreviewRequest,
    ) -> ClientResult<hoplet_api::PreviewInfo> {
        self.post(
            &format!("/api/v1/apps/{}/previews", segment(app_id)),
            Some(req),
        )
        .await
    }

    pub async fn delete_app_preview(&self, app_id: &str, name: &str) -> ClientResult<()> {
        self.delete(&format!(
            "/api/v1/apps/{}/previews/{}",
            segment(app_id),
            segment(name)
        ))
        .await
    }

    pub async fn wake_app(&self, app_id: &str) -> ClientResult<serde_json::Value> {
        self.post(
            &format!("/api/v1/apps/{}/wake", segment(app_id)),
            None::<&()>,
        )
        .await
    }
}

async fn map_error_response(res: Response, base: &str, has_token: bool) -> ClientError {
    let task_request = res.url().path().starts_with("/api/v1/mcp/tasks");
    let status = res.status();
    let text = res.text().await.unwrap_or_default();
    if status == StatusCode::CONFLICT
        && let Ok(conflict) = serde_json::from_str::<hoplet_api::SpecConflict>(&text)
        && conflict.kind == "spec_conflict"
    {
        return ClientError::SpecConflict(Box::new(conflict));
    }
    let parsed = serde_json::from_str::<ErrorBody>(&text).ok();
    let (code, message, challenge_token) = match parsed {
        Some(body) => (
            body.error.code,
            body.error.message,
            body.error.challenge_token,
        ),
        None => {
            let trimmed = text.trim();
            let plain = if !trimmed.is_empty() && !trimmed.starts_with('<') && trimmed.len() <= 240
            {
                trimmed.to_string()
            } else {
                format!("the server answered {status}")
            };
            ("error".to_string(), plain, None)
        }
    };
    if status == StatusCode::UNAUTHORIZED && code == "second_factor_required" {
        return ClientError::SecondFactorRequired {
            message,
            challenge_token,
        };
    }
    if status == StatusCode::UNAUTHORIZED && code == "challenge_expired" {
        return ClientError::ChallengeExpired(message);
    }
    if status == StatusCode::FORBIDDEN && code == "password_change_required" {
        return ClientError::PasswordChangeRequired(message);
    }
    match status {
        StatusCode::UNAUTHORIZED => {
            if has_token {
                ClientError::auth(format!(
                    "{message}. The token may be expired or revoked ({base})."
                ))
            } else {
                ClientError::auth(message)
            }
        }
        // Task clients distinguish insufficient role from credentials needing renewal.
        StatusCode::FORBIDDEN if task_request => ClientError::Api {
            status: 403,
            code,
            message,
        },
        StatusCode::FORBIDDEN => ClientError::auth(message),
        StatusCode::NOT_FOUND => ClientError::not_found(message),
        StatusCode::CONFLICT => ClientError::conflict(message),
        StatusCode::TOO_MANY_REQUESTS => ClientError::rate_limited(message),
        _ => ClientError::Api {
            status: status.as_u16(),
            code,
            message,
        },
    }
}

fn filter_legacy_audit(entries: &mut Vec<AuditEntry>, query: &AuditQuery) {
    let pattern = |s: &Option<String>| s.as_deref().unwrap_or("").trim().to_lowercase();
    let action = pattern(&query.action);
    let actor = pattern(&query.actor);
    let text = pattern(&query.q);
    entries.retain(|e| {
        e.action.to_lowercase().contains(&action)
            && (e.actor.to_lowercase().contains(&actor)
                || e.token_name
                    .as_ref()
                    .is_some_and(|name| name.to_lowercase().contains(&actor)))
            && (text.is_empty()
                || [
                    Some(&e.action),
                    Some(&e.actor),
                    e.token_name.as_ref(),
                    e.target.as_ref(),
                    e.detail.as_ref(),
                    e.ip.as_ref(),
                ]
                .into_iter()
                .flatten()
                .any(|field| field.to_lowercase().contains(&text)))
    });
}

fn build_audit_path(query: &AuditQuery) -> String {
    let mut ser = url::form_urlencoded::Serializer::new(String::new());
    if let Some(limit) = query.limit {
        ser.append_pair("limit", &limit.to_string());
    }
    if let Some(before) = query
        .before
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        ser.append_pair("before", before);
    }
    if let Some(q) = query.q.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        ser.append_pair("q", q);
    }
    if let Some(action) = query
        .action
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        ser.append_pair("action", action);
    }
    if let Some(actor) = query
        .actor
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        ser.append_pair("actor", actor);
    }
    if let Some(since) = query
        .since
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        ser.append_pair("since", since);
    }
    if let Some(until) = query
        .until
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        ser.append_pair("until", until);
    }
    let qs = ser.finish();
    if qs.is_empty() {
        "/api/v1/audit".to_string()
    } else {
        format!("/api/v1/audit?{qs}")
    }
}

pub fn metric_range_str(range: MetricRange) -> &'static str {
    match range {
        MetricRange::Hour => "1h",
        MetricRange::SixHours => "6h",
        MetricRange::Day => "24h",
    }
}

fn parse_content_disposition_filename(header_val: &str) -> Option<String> {
    for part in header_val.split(';') {
        let part = part.trim();
        if let Some(rest) = part.strip_prefix("filename=") {
            let name = rest.trim().trim_matches('"');
            let clean = std::path::Path::new(name)
                .file_name()
                .and_then(|s| s.to_str())
                .filter(|s| !s.is_empty());
            if let Some(clean) = clean {
                return Some(clean.to_string());
            }
        }
    }
    None
}

async fn decode<T: DeserializeOwned>(res: Response) -> ClientResult<T> {
    res.json()
        .await
        .context("the server sent a reply this version of hoplet does not understand")
        .map_err(ClientError::from)
}

fn parse_safe_https_url(raw: &str) -> ClientResult<url::Url> {
    let trimmed = raw.trim();
    if trimmed.len() > 2048 || trimmed.chars().any(char::is_control) {
        return Err(ClientError::message("image URL is too long or invalid"));
    }
    let parsed = url::Url::parse(trimmed)
        .map_err(|_| ClientError::message("enter a valid https:// image URL"))?;
    if parsed.scheme() != "https" {
        return Err(ClientError::message("image URL must start with https://"));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(ClientError::message(
            "image URL cannot include embedded credentials",
        ));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| ClientError::message("image URL must include a host"))?;
    if is_blocked_external_host(host) {
        return Err(ClientError::message(
            "image URL cannot point to a local or private host",
        ));
    }
    Ok(parsed)
}

fn is_global_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => is_global_v4(v4),
        std::net::IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_global_v4(v4);
            }
            let segs = v6.segments();
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (segs[0] & 0xfe00) == 0xfc00
                || (segs[0] & 0xffc0) == 0xfe80
                || (segs[0] & 0xffc0) == 0xfec0
                || (segs[0] == 0x2001 && segs[1] == 0x0db8)
                || (segs[0] == 0x0100 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0))
        }
    }
}

fn is_global_v4(ip: std::net::Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !(ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_unspecified()
        || ip.is_multicast()
        || a == 0
        || (a == 100 && (b & 0xc0) == 64)
        || (a == 192 && b == 0 && c == 0)
        || (a == 198 && (b == 18 || b == 19))
        || a >= 240)
}

fn is_blocked_external_host(host: &str) -> bool {
    let h = host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if h.is_empty() {
        return true;
    }
    if let Ok(ip) = h.parse::<std::net::IpAddr>() {
        return !is_global_ip(ip);
    }
    h == "localhost"
        || h.ends_with(".localhost")
        || h.ends_with(".local")
        || h.ends_with(".internal")
        || h == "metadata.google.internal"
}

async fn resolve_global_addrs(host: &str, port: u16) -> ClientResult<Vec<std::net::SocketAddr>> {
    let clean = host.trim().trim_start_matches('[').trim_end_matches(']');
    if is_blocked_external_host(clean) {
        return Err(ClientError::message(
            "image URL cannot point to a local or private host",
        ));
    }
    let addrs: Vec<std::net::SocketAddr> = tokio::net::lookup_host((clean, port))
        .await
        .map_err(|e| ClientError::network(format!("resolving image host: {e}")))?
        .collect();
    if addrs.is_empty() {
        return Err(ClientError::network("image host did not resolve"));
    }
    if addrs.iter().any(|a| !is_global_ip(a.ip())) {
        return Err(ClientError::message(
            "image URL resolved to a local or private address",
        ));
    }
    Ok(addrs)
}

fn detect_raster_image_type(bytes: &[u8]) -> Option<&'static str> {
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some("image/png")
    } else if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        Some("image/jpeg")
    } else if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        Some("image/webp")
    } else if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        Some("image/gif")
    } else {
        None
    }
}

/// Percent-encodes one path segment or query value.
pub fn segment(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for b in raw.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn external_image_validation_blocks_ssrf_and_checks_magic() {
        assert!(parse_safe_https_url("https://example.com/avatar.png").is_ok());
        assert!(parse_safe_https_url("http://example.com/avatar.png").is_err());
        assert!(parse_safe_https_url("https://127.0.0.1/avatar.png").is_err());
        assert!(parse_safe_https_url("https://localhost/avatar.png").is_err());
        assert!(parse_safe_https_url("https://169.254.169.254/latest").is_err());
        assert!(parse_safe_https_url("https://192.168.1.5/avatar.png").is_err());
        assert!(parse_safe_https_url("https://user:pass@example.com/a.png").is_err());

        assert_eq!(
            detect_raster_image_type(b"\x89PNG\r\n\x1a\nxxxx"),
            Some("image/png")
        );
        assert_eq!(
            detect_raster_image_type(&[0xFF, 0xD8, 0xFF, 0xE0]),
            Some("image/jpeg")
        );
        assert_eq!(
            detect_raster_image_type(b"RIFF\x00\x00\x00\x00WEBP"),
            Some("image/webp")
        );
        assert_eq!(detect_raster_image_type(b"GIF89a..."), Some("image/gif"));
        assert_eq!(detect_raster_image_type(b"<svg></svg>"), None);
        assert_eq!(detect_raster_image_type(b"<html></html>"), None);
    }

    #[tokio::test]
    async fn put_project_secret_caches_meta_key_and_fails_closed_on_meta_error() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // 1. Server advertising sealed_box_public_key: /api/v1/meta is hit ONCE across 2 puts.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let meta_hits = Arc::new(AtomicUsize::new(0));
        let meta_hits_srv = meta_hits.clone();
        let pubkey_b64 = BASE64.encode([7u8; 32]);
        let pk_clone = pubkey_b64.clone();

        let srv = tokio::spawn(async move {
            for _ in 0..3 {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = vec![0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap();
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("");
                if first_line.starts_with("GET /api/v1/meta") {
                    meta_hits_srv.fetch_add(1, Ordering::SeqCst);
                    let body = serde_json::json!({
                        "server_version": "0.0.1",
                        "api_version": 1,
                        "mode": "full",
                        "access": "local",
                        "capabilities": ["sealed_box"],
                        "sealed_box_public_key": pk_clone,
                    })
                    .to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    sock.write_all(resp.as_bytes()).await.unwrap();
                } else if first_line.starts_with("PUT /api/v1/projects/p1/secrets/") {
                    assert!(
                        req.contains("\"sealed_box\""),
                        "expected sealed payload: {req}"
                    );
                    assert!(
                        !req.contains("\"value\""),
                        "plaintext value must not be sent: {req}"
                    );
                    let body = serde_json::json!({
                        "path": "prod/stripe_key",
                        "version": 1,
                        "updated_at": "2026-12-12T00:00:00Z",
                        "referenced_by": [],
                        "needs_restart": false,
                    })
                    .to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    sock.write_all(resp.as_bytes()).await.unwrap();
                }
            }
        });

        let client = Client::build(ClientOptions::new(format!("http://{addr}"))).unwrap();
        let (m1, s1) = client
            .put_project_secret_with_seal_info("p1", "prod/stripe_key", "synthetic-secret-1")
            .await
            .unwrap();
        let (m2, s2) = client
            .put_project_secret_with_seal_info("p1", "prod/stripe_key", "synthetic-secret-2")
            .await
            .unwrap();
        assert!(s1 && s2);
        assert_eq!(m1.path, "prod/stripe_key");
        assert_eq!(m2.path, "prod/stripe_key");
        assert_eq!(meta_hits.load(Ordering::SeqCst), 1);
        srv.await.unwrap();

        // 2. Transient 500 on /api/v1/meta must fail closed without sending plaintext PUT.
        let listener2 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr2 = listener2.local_addr().unwrap();
        let put_hits = Arc::new(AtomicUsize::new(0));
        let put_hits_srv = put_hits.clone();
        let srv2 = tokio::spawn(async move {
            let (mut sock, _) = listener2.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let n = sock.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]);
            if req.starts_with("PUT ") {
                put_hits_srv.fetch_add(1, Ordering::SeqCst);
            }
            let body = r#"{"error":{"code":"internal","message":"transient"}}"#;
            let resp = format!(
                "HTTP/1.1 500 Internal Server Error\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
        });
        let client2 = Client::build(ClientOptions::new(format!("http://{addr2}"))).unwrap();
        let res = client2
            .put_project_secret_with_seal_info("p1", "prod/stripe_key", "synthetic-secret-3")
            .await;
        assert!(
            res.is_err(),
            "transient /api/v1/meta failure must fail closed"
        );
        assert_eq!(put_hits.load(Ordering::SeqCst), 0);
        srv2.await.unwrap();
    }

    #[test]
    fn segments_and_filenames() {
        assert_eq!(segment("API_KEY"), "API_KEY");
        assert_eq!(segment("a/b c"), "a%2Fb%20c");
        assert_eq!(
            parse_content_disposition_filename("attachment; filename=\"db-2026.sql.gz\""),
            Some("db-2026.sql.gz".into())
        );
        assert_eq!(
            parse_content_disposition_filename("attachment; filename=\"../../etc/passwd\""),
            Some("passwd".into())
        );
    }

    #[test]
    fn builds_audit_query_paths() {
        assert_eq!(build_audit_path(&AuditQuery::default()), "/api/v1/audit");
        let path = build_audit_path(&AuditQuery {
            limit: Some(50),
            before: Some("2026-11-22T12:00:00.000Z|aud-1".into()),
            q: Some("M14 History Marker".into()),
            action: Some("org.update".into()),
            actor: Some("owner@example.test".into()),
            since: Some("2026-11-01".into()),
            until: Some("2026-11-30".into()),
        });
        assert!(path.starts_with("/api/v1/audit?"));
        assert!(path.contains("limit=50"));
        assert!(path.contains("before=2026-11-22T12%3A00%3A00.000Z%7Caud-1"));
        assert!(path.contains("q=M14+History+Marker"));
        assert!(path.contains("action=org.update"));
        assert!(path.contains("actor=owner%40example.test"));
        assert!(path.contains("since=2026-11-01"));
        assert!(path.contains("until=2026-11-30"));
    }

    #[tokio::test]
    async fn query_audit_reads_pagination_headers() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let n = sock.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]);
            assert!(req.starts_with("GET /api/v1/audit?limit=1&q=marker "));
            let body = r#"[{"id":"aud-9","actor":"owner@test","action":"org.update","target":"Marker","detail":"accent: Emerald -> Rose","ip":"127.0.0.1","created_at":"2026-11-22T12:00:00.000Z"}]"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\nx-hoplet-has-more: true\r\nx-hoplet-next-cursor: 2026-11-22T12:00:00.000Z|aud-9\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
        });
        let client = Client::build(ClientOptions::new(format!("http://{addr}"))).unwrap();
        let page = client
            .query_audit(&AuditQuery {
                limit: Some(1),
                q: Some("marker".into()),
                ..Default::default()
            })
            .await
            .unwrap();
        assert!(page.has_more);
        assert_eq!(
            page.next_cursor.as_deref(),
            Some("2026-11-22T12:00:00.000Z|aud-9")
        );
        assert_eq!(page.entries.len(), 1);
        assert_eq!(page.entries[0].id, "aud-9");
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn export_snapshot_reports_phases_and_stages_atomically() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // 1. Complete export reports Preparing -> Downloading -> Complete and publishes file
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let payload = b"SYNTHETIC-SNAPSHOT-BYTES-12345";
        let srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let _ = sock.read(&mut buf).await.unwrap();
            let resp = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: application/octet-stream\r\nx-hoplet-snapshot-encrypted: true\r\ncontent-disposition: attachment; filename=\"acme.hoplet-snapshot.enc\"\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                payload.len()
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
            sock.write_all(payload).await.unwrap();
        });
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("out.enc");
        let client = Client::build(ClientOptions::new(format!("http://{addr}"))).unwrap();
        let mut phases = Vec::new();
        let (saved, bytes, enc) = client
            .export_snapshot_with_progress(&SnapshotExportRequest::default(), Some(&dest), |p| {
                phases.push(p)
            })
            .await
            .unwrap();
        srv.await.unwrap();
        assert_eq!(saved, dest);
        assert_eq!(bytes, payload.len() as u64);
        assert!(enc);
        assert_eq!(std::fs::read(&dest).unwrap(), payload);
        assert!(matches!(
            phases.first(),
            Some(SnapshotExportProgress::Preparing)
        ));
        assert!(
            phases
                .iter()
                .any(|p| matches!(p, SnapshotExportProgress::Downloading { .. }))
        );
        assert!(matches!(
            phases.last(),
            Some(SnapshotExportProgress::Complete { bytes }) if *bytes == payload.len() as u64
        ));

        // 2. Interrupted transfer fails and preserves previous destination file untouched
        let listener2 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr2 = listener2.local_addr().unwrap();
        let srv2 = tokio::spawn(async move {
            let (mut sock, _) = listener2.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let _ = sock.read(&mut buf).await.unwrap();
            let resp = "HTTP/1.1 200 OK\r\ncontent-type: application/octet-stream\r\ncontent-length: 1000\r\nconnection: close\r\n\r\npartial";
            sock.write_all(resp.as_bytes()).await.unwrap();
            drop(sock);
        });
        let client2 = Client::build(ClientOptions::new(format!("http://{addr2}"))).unwrap();
        let err = client2
            .export_snapshot_with_progress(&SnapshotExportRequest::default(), Some(&dest), |_| {})
            .await;
        srv2.await.unwrap();
        assert!(err.is_err());
        assert_eq!(std::fs::read(&dest).unwrap(), payload);
    }
}
