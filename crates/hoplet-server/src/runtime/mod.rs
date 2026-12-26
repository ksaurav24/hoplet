//! The container engine boundary.
//!
//! Everything Hoplet asks of Docker or Podman goes through [`Runtime`], so the
//! deploy pipeline never talks to an engine directly. Both engines are driven
//! over the Docker-compatible API by [`docker::DockerRuntime`].

pub mod docker;

use std::{
    collections::HashMap,
    path::PathBuf,
    pin::Pin,
    sync::{Arc, Mutex, PoisonError},
};

use anyhow::Result;
use async_trait::async_trait;
use futures_util::Stream;
use tokio::sync::mpsc;

/// One line of build, deploy or container output.
#[derive(Debug, Clone)]
pub struct LogMsg {
    pub stream: &'static str,
    pub line: String,
    /// Container timestamp when requested from the engine.
    pub ts: Option<String>,
}

/// Query options for reading container logs.
#[derive(Debug, Clone, Copy)]
pub struct LogOptions {
    pub tail: u32,
    pub follow: bool,
    /// Unix timestamp in seconds; return only logs since this instant.
    pub since: Option<i64>,
    pub until: Option<i64>,
    /// Ask the engine for per-line timestamps.
    pub timestamps: bool,
}

impl Default for LogOptions {
    fn default() -> Self {
        Self {
            tail: 200,
            follow: true,
            since: None,
            until: None,
            timestamps: false,
        }
    }
}

/// Where a long-running engine operation reports progress.
///
/// Sending never fails the operation: if the receiver is gone the output is
/// dropped, since nobody is left to read it.
#[derive(Clone)]
pub struct LogSink {
    tx: mpsc::Sender<LogMsg>,
    stage: Arc<Mutex<&'static str>>,
}

impl LogSink {
    pub fn new(tx: mpsc::Sender<LogMsg>) -> Self {
        Self {
            tx,
            stage: Arc::new(Mutex::new("prepare")),
        }
    }

    /// Notes which part of a deploy is running, so a failure can be put down to it. One of
    /// `hoplet_telemetry::schema::STAGES`.
    pub fn enter(&self, stage: &'static str) {
        *self.stage.lock().unwrap_or_else(PoisonError::into_inner) = stage;
    }

    pub fn stage(&self) -> &'static str {
        *self.stage.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub async fn line(&self, stream: &'static str, text: impl AsRef<str>) {
        for line in text.as_ref().lines() {
            let line = line.trim_end();
            if line.is_empty() {
                continue;
            }
            let _ = self
                .tx
                .send(LogMsg {
                    stream,
                    line: truncate(line, MAX_LINE),
                    ts: None,
                })
                .await;
        }
    }
}

const MAX_LINE: usize = 4096;

fn truncate(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &s[..end])
}

#[derive(Debug, Clone)]
pub struct EngineInfo {
    /// `docker` or `podman`.
    pub name: String,
    pub version: String,
}

pub struct BuildSpec {
    /// Directory sent to the engine as the build context.
    pub context: PathBuf,
    /// Dockerfile path relative to the context.
    pub dockerfile: String,
    pub tag: String,
    pub labels: HashMap<String, String>,
    /// Build-time arguments (`--build-arg KEY=VAL`).
    pub build_args: Vec<(String, String)>,
}

/// A build from a BuildKit frontend plan (Railpack) rather than a Dockerfile.
pub struct PlanSpec {
    /// Source directory, the build context.
    pub context: PathBuf,
    /// Directory holding `railpack-plan.json`.
    pub plan_dir: PathBuf,
    /// Scratch directory the build may write to.
    pub work_dir: PathBuf,
    /// BuildKit frontend image, pinned by digest.
    pub frontend: String,
    pub tag: String,
    /// Build-time env vars passed as `--build-arg`.
    pub build_args: Vec<(String, String)>,
    /// Optional per-app BuildKit cache key.
    pub cache_key: Option<String>,
}

/// A volume or host bind mount attached to a container.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VolumeMount {
    /// Engine volume name (e.g. `hoplet-app-...`) or absolute host path (e.g. `/var/lib/data`).
    pub source: String,
    /// Absolute path inside the container.
    pub target: String,
    pub read_only: bool,
}

impl VolumeMount {
    pub fn rw(source: impl Into<String>, target: impl Into<String>) -> Self {
        Self {
            source: source.into(),
            target: target.into(),
            read_only: false,
        }
    }

    pub fn bind_spec(&self) -> String {
        if self.read_only {
            format!("{}:{}:ro", self.source, self.target)
        } else {
            format!("{}:{}", self.source, self.target)
        }
    }
}

pub struct ContainerSpec {
    pub name: String,
    pub image: String,
    /// Port the process listens on inside the container. Published on a
    /// loopback port chosen by the engine.
    pub port: u16,
    pub env: Vec<(String, String)>,
    pub labels: HashMap<String, String>,
    pub memory_mb: Option<u32>,
    pub cpu_millis: Option<u32>,
    /// Replaces the image's default command.
    pub command: Option<Vec<String>>,
    /// Replaces the image's default entrypoint.
    pub entrypoint: Option<Vec<String>>,
    /// Private network to join, created on demand, and the extra DNS names
    /// the container answers to on it.
    pub network: Option<String>,
    pub aliases: Vec<String>,
    /// Additional existing networks to attach the container to after creation
    /// (used when adopting containers from Compose stacks so sibling DNS stays working).
    pub extra_networks: Vec<String>,
    /// Named volumes or host bind mounts.
    pub volumes: Vec<VolumeMount>,
    /// Optional portable runtime options (`[services.<x>.runtime]`).
    pub runtime_opts: Option<hoplet_api::RuntimeOptionsSpec>,
}

/// Full engine inspection snapshot of an unmanaged container for `hoplet adopt`.
#[derive(Debug, Clone)]
pub struct InspectedContainer {
    pub id: String,
    pub name: String,
    pub state: String,
    pub image: String,
    pub image_digest: Option<String>,
    pub image_id: Option<String>,
    pub labels: HashMap<String, String>,
    pub env: Vec<(String, String)>,
    pub ports: Vec<InspectedPort>,
    pub mounts: Vec<InspectedMount>,
    pub networks: Vec<String>,
    pub restart_policy: Option<String>,
    pub memory_mb: Option<u32>,
    pub cpu_millis: Option<u32>,
    pub command: Option<Vec<String>>,
    pub entrypoint: Option<Vec<String>>,
    pub created_at: Option<String>,
}

#[derive(Debug, Clone)]
pub struct InspectedPort {
    pub container_port: u16,
    pub protocol: String,
    pub host_ip: Option<String>,
    pub host_port: Option<u16>,
}

#[derive(Debug, Clone)]
pub struct InspectedMount {
    /// `"bind"` or `"volume"`.
    pub kind: String,
    pub source: String,
    pub destination: String,
    pub read_only: bool,
}

#[derive(Debug, Clone)]
pub struct Started {
    pub id: String,
    pub host_port: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContainerState {
    Running,
    /// Exited or dead, with the exit code when the engine reports one.
    Exited(Option<i64>),
    /// Created, restarting, paused: not serving, but not finished either.
    Other(String),
    Missing,
}

/// What the engine remembers about a container's past: enough to notice that
/// it died and came back between two looks, or that its loopback port changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Health {
    /// Runtime-reported duration of a finished run, when still available.
    pub previous_uptime_secs: Option<u64>,
    pub state: ContainerState,
    /// Times the restart policy has brought the container back.
    pub restart_count: i64,
    /// The kernel killed the last run for using more memory than its limit.
    pub oom_killed: bool,
    pub exit_code: Option<i64>,
    /// Currently published loopback host port, when the container is running.
    pub host_port: Option<u16>,
}

pub type LogStream = Pin<Box<dyn Stream<Item = Result<LogMsg>> + Send>>;

/// An interactive shell inside a container. Dropping it ends the session.
pub struct Shell {
    pub id: String,
    /// Raw terminal output, escape sequences included.
    pub output: Pin<Box<dyn Stream<Item = Result<bytes::Bytes>> + Send>>,
    pub input: Pin<Box<dyn tokio::io::AsyncWrite + Send>>,
}

/// A container's resource use at one moment.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Usage {
    /// Percent of one core, when already computed by the engine.
    pub cpu_percent: f64,
    /// Cumulative container CPU usage in nanoseconds (from cgroup `total_usage`).
    pub cpu_total_ns: Option<u64>,
    /// Cumulative host system CPU usage in nanoseconds (`system_cpu_usage`).
    pub cpu_system_ns: Option<u64>,
    /// Online CPU count reported by the engine.
    pub online_cpus: Option<u32>,
    pub memory_bytes: u64,
    /// Zero when the container has no limit of its own.
    pub memory_limit: u64,
    /// Bytes received and sent since the container started, over all its networks.
    pub net_rx: u64,
    pub net_tx: u64,
}

/// How a non-interactive command inside a container ended.
#[derive(Debug, Clone)]
pub struct ExecOutcome {
    pub exit_code: Option<i64>,
    /// The last few KB of stderr, for error messages.
    pub stderr: String,
}

impl ExecOutcome {
    pub fn success(&self) -> bool {
        self.exit_code == Some(0)
    }
}

pub type ByteReader = Pin<Box<dyn tokio::io::AsyncRead + Send>>;
pub type ByteWriter = Pin<Box<dyn tokio::io::AsyncWrite + Send>>;

#[async_trait]
pub trait Runtime: Send + Sync {
    async fn info(&self) -> Result<EngineInfo>;

    /// Pull `image`, reporting layer progress to `log`.
    async fn pull(&self, image: &str, log: &LogSink) -> Result<()>;

    /// Build an image from a local context directory.
    async fn build(&self, spec: BuildSpec, log: &LogSink) -> Result<()>;

    /// Build `spec.tag` from a BuildKit frontend plan.
    async fn build_plan(&self, spec: PlanSpec, log: &LogSink) -> Result<()>;

    /// Build a static site in BuildKit and export only the output directory into `dest_dir`.
    async fn build_static_export(
        &self,
        _context: &std::path::Path,
        _build_cmd: &str,
        _output_dir: &str,
        _build_env: &[(String, String)],
        _dest_dir: &std::path::Path,
        _log: &LogSink,
    ) -> Result<()> {
        anyhow::bail!("static site export is not supported by this runtime")
    }

    /// Run a one-off release/migration container from `spec`, streaming logs into `log`,
    /// waiting up to `timeout`, removing the container afterwards, and returning its exit code.
    async fn run_oneshot(
        &self,
        _spec: &ContainerSpec,
        _timeout: std::time::Duration,
        _log: &LogSink,
    ) -> Result<i64> {
        Ok(0)
    }

    /// Load an OCI or Docker image tar archive into the local engine.
    async fn load_image(&self, _archive_path: &std::path::Path, _log: &LogSink) -> Result<()> {
        anyhow::bail!("loading image archives is not supported by this runtime")
    }

    /// Stream an OCI or Docker image tar directly into the local engine without writing a temp file.
    /// Runtimes that only implement [`Runtime::load_image`] fall back to spooling to a temp file.
    async fn load_image_stream(&self, mut reader: ByteReader, log: &LogSink) -> Result<()> {
        let tmp = tempfile::Builder::new()
            .prefix("hoplet-load-")
            .suffix(".tar")
            .tempfile()?;
        let path = tmp.path().to_path_buf();
        let mut file = tokio::fs::File::create(&path).await?;
        tokio::io::copy(&mut reader, &mut file).await?;
        file.sync_all().await?;
        drop(file);
        self.load_image(&path, log).await
    }

    /// Inspect all external (non-Hoplet-managed) containers on the engine socket.
    async fn list_external_containers(&self) -> Result<Vec<InspectedContainer>> {
        Ok(Vec::new())
    }

    /// Inspect one container in detail by id or name. Returns `None` if not found.
    async fn inspect_container_full(&self, _id: &str) -> Result<Option<InspectedContainer>> {
        Ok(None)
    }

    /// Engine socket path, when backed by a local Unix socket (`docker` / `podman`).
    fn socket_path(&self) -> Option<&str> {
        None
    }

    /// Ensure a private bridge network exists on the engine.
    async fn ensure_network(&self, _name: &str) -> Result<()> {
        Ok(())
    }

    /// Look up the host port bound to `container_port/tcp` on `id` (preferring loopback `127.0.0.1`),
    /// retrying briefly while a freshly started container finishes binding ports.
    async fn published_port(&self, _id: &str, _container_port: u16) -> Result<Option<u16>> {
        Ok(None)
    }

    /// Single-attempt lookup of the host port bound to `container_port/tcp` on `id` without retry sleeps.
    async fn published_port_once(&self, id: &str, container_port: u16) -> Result<Option<u16>> {
        self.published_port(id, container_port).await
    }

    /// Return a container's reachable bridge IP address (if attached to a bridge network).
    async fn container_bridge_ip(&self, _id: &str) -> Result<Option<String>> {
        Ok(None)
    }

    /// Attach a container to an additional existing network.
    async fn connect_network(&self, _container_id: &str, _network: &str) -> Result<()> {
        Ok(())
    }

    /// Create and start a container, returning its id and loopback port.
    async fn run(&self, spec: &ContainerSpec) -> Result<Started>;

    async fn state(&self, id: &str) -> Result<ContainerState>;

    /// The state plus restart history. `None` when the container is gone.
    async fn health(&self, id: &str) -> Result<Option<Health>>;

    /// Start a stopped container again.
    async fn start(&self, id: &str) -> Result<()>;

    /// Stop with a grace period. Succeeds if the container is already gone.
    async fn stop(&self, id: &str, grace_secs: u32) -> Result<()>;

    /// Force-remove, keeping every volume, named or not. Succeeds if the
    /// container is already gone.
    async fn remove(&self, id: &str) -> Result<()>;

    /// Force-remove along with the container's unnamed volumes. Only for
    /// containers whose data all lives in volumes Hoplet named itself.
    async fn remove_with_unnamed_volumes(&self, id: &str) -> Result<()> {
        self.remove(id).await
    }

    /// Paths the image declares with `VOLUME`.
    async fn image_volumes(&self, _image: &str) -> Result<Vec<String>> {
        Ok(Vec::new())
    }

    /// Container output with full query options.
    fn logs_with(&self, id: &str, opts: LogOptions) -> LogStream;

    /// Container output: the last `tail` lines, then live output if `follow`.
    fn logs(&self, id: &str, tail: u32, follow: bool) -> LogStream {
        self.logs_with(
            id,
            LogOptions {
                tail,
                follow,
                since: None,
                until: None,
                timestamps: false,
            },
        )
    }

    /// Ids of every container carrying `label=value`, running or not.
    async fn list_by_label(&self, label: &str, value: &str) -> Result<Vec<String>>;

    /// Delete a named volume and the data in it. Succeeds if it is gone.
    async fn remove_volume(&self, name: &str) -> Result<()>;

    /// Delete a network. Succeeds if it is gone or still has containers.
    async fn remove_network(&self, name: &str) -> Result<()>;

    /// Start an interactive shell with a terminal of `cols` by `rows`.
    async fn shell(&self, id: &str, cols: u16, rows: u16) -> Result<Shell>;

    /// The content ID (`sha256:…`) of a local image, or `None` when the
    /// engine no longer has it.
    async fn image_id(&self, image: &str) -> Result<Option<String>>;

    /// Current resource use of a container. `None` when it is not running.
    async fn usage(&self, id: &str) -> Result<Option<Usage>>;

    /// Tell a running shell that its terminal changed size.
    async fn resize_shell(&self, shell_id: &str, cols: u16, rows: u16) -> Result<()>;

    /// Run `cmd` in a running container without a TTY, streaming its stdout
    /// into `stdout` and feeding it `stdin` when given. `env` holds
    /// `KEY=value` pairs, which keeps secrets off the command line.
    async fn exec(
        &self,
        id: &str,
        cmd: Vec<String>,
        env: Vec<String>,
        stdin: Option<ByteReader>,
        stdout: ByteWriter,
    ) -> Result<ExecOutcome>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truncate_respects_char_boundaries() {
        assert_eq!(truncate("abc", 10), "abc");
        assert_eq!(truncate("héllo", 2), "h…");
        assert_eq!(truncate("héllo", 3), "hé…");
    }

    #[tokio::test]
    async fn sink_splits_and_drops_blank_lines() {
        let (tx, mut rx) = mpsc::channel(8);
        LogSink::new(tx).line("build", "one\n\n  two  \r\n").await;
        assert_eq!(rx.recv().await.unwrap().line, "one");
        assert_eq!(rx.recv().await.unwrap().line, "  two");
        assert!(rx.try_recv().is_err());
    }
}
