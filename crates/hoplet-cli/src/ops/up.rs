//! Local folder and direct binary deploy engine (`hoplet up` & MCP `deploy_local`).
//!
//! Supports three modes:
//! 1. **Direct Binary Mode:** pass a pre-compiled Linux ELF binary; Hoplet hashes it,
//!    deduplicates against the server blob cache, streams it `zstd`-compressed, and
//!    wraps it in a minimal `scratch` (static) or `distroless` (dynamic) OCI image.
//! 2. **Source Mode (local build — default):** builds the OCI image locally using
//!    `podman` or `docker`, extracts layer blobs, checks the server's blob cache,
//!    and streams ONLY changed `zstd`-compressed layers.
//! 3. **Source Mode (remote build — `--remote-build` or fallback):** walks the
//!    working directory with the `ignore` crate (respecting `.gitignore` and
//!    `.dockerignore`), hashes files, packs ONLY changed files into a single
//!    `zstd`-compressed delta tarball, and builds remotely via Dockerfile,
//!    Containerfile, or Railpack.

use std::{
    collections::{HashMap, HashSet},
    fs::File,
    io::{IsTerminal, Read, Write},
    path::{Path, PathBuf},
    process::Stdio,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

use anyhow::Context as _;
use futures_util::stream::{self, StreamExt};
use hoplet_api::{
    App, ArchiveBlobEntry, BinaryDeployRequest, ContextFileEntry, CreateAppRequest, Deployment,
    LocalImageDeployRequest, LocalSourceDeployRequest, SourceKind, UpdateAppRequest,
};
use ignore::WalkBuilder;
use indicatif::{ProgressBar, ProgressDrawTarget, ProgressStyle};
use serde::Serialize;
use sha2::{Digest, Sha256};
use tokio::{
    io::{AsyncBufReadExt, BufReader},
    process::Command,
};

use crate::{
    api::Client,
    error::{CliError, CliResult},
    link, ops,
};

/// Options for executing `hoplet up` from either the CLI or MCP.
#[derive(Debug, Clone, Default)]
pub struct UpOptions {
    /// Directory or binary path (defaults to current working directory).
    pub path: Option<PathBuf>,
    /// Explicit pre-compiled Linux binary path (forces Direct Binary Mode).
    pub binary: Option<PathBuf>,
    /// Target app name, `project/app`, or id. Defaults to `hoplet.toml` or directory name.
    pub app: Option<String>,
    /// Pre-resolved existing target app (skips resolution & never creates a new app).
    pub target_app: Option<App>,
    /// Project name, slug, or id (used when creating a new local app on first `hoplet up`).
    pub project: Option<String>,
    /// Force remote build on the Hoplet server instead of building locally.
    pub remote_build: bool,
    /// Force local build on the developer workstation.
    pub local_build: bool,
    /// Skip `.hoplet/cache.json` no-op check and force a deploy.
    pub force: bool,
    /// Optional container port override.
    pub port: Option<u16>,
    /// Optional Dockerfile/Containerfile path relative to context root.
    pub dockerfile: Option<String>,
    /// Optional HTTP health check path.
    pub health_path: Option<String>,
    /// Optional base image override for direct binary deploys.
    pub base_image: Option<String>,
    /// Optional default command-line args for direct binary deploys.
    pub binary_args: Vec<String>,
}

/// Summary of what `execute_up` uploaded and triggered.
#[derive(Debug, Clone, Serialize)]
pub struct UpSummary {
    pub mode: String,
    pub app: App,
    pub deployment: Deployment,
    pub total_assets: usize,
    pub uploaded_assets: usize,
    pub cached_assets: usize,
    pub uploaded_bytes_compressed: u64,
}

/// A scanned file from a local project directory.
#[derive(Debug, Clone)]
pub struct ScannedFile {
    pub abs_path: PathBuf,
    pub rel_path: String,
    pub sha256: String,
    pub mode: u32,
    pub size: u64,
}

/// Scans `dir` using the `ignore` crate, respecting `.gitignore` and `.dockerignore`,
/// always skipping `.git/`, and computing SHA-256 content hashes for deduplication.
pub fn scan_context(dir: &Path, explicit_dockerfile: Option<&str>) -> CliResult<Vec<ScannedFile>> {
    Ok(scan_context_with_notes(dir, explicit_dockerfile)?.0)
}

/// Same as [`scan_context`], also returning the list of top-level build artifact
/// directories that were implicitly skipped (when no `.hopletignore` exists).
pub fn scan_context_with_notes(
    dir: &Path,
    explicit_dockerfile: Option<&str>,
) -> CliResult<(Vec<ScannedFile>, Vec<String>)> {
    if !dir.is_dir() {
        return Err(CliError::message(format!(
            "{} is not a directory",
            dir.display()
        )));
    }
    let root = dir
        .canonicalize()
        .with_context(|| format!("resolving directory {}", dir.display()))?;

    let has_hopletignore = hoplet_config::ignore_file_in(&root).is_file();
    let skipped_top_dirs = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let skipped_for_filter = Arc::clone(&skipped_top_dirs);

    let mut builder = WalkBuilder::new(&root);
    builder
        .hidden(false) // Keep dotfiles like .env.example, .dockerignore, etc.
        .git_ignore(true)
        .git_global(true)
        .git_exclude(true)
        .ignore(true)
        .parents(true)
        .follow_links(false)
        .add_custom_ignore_filename(".dockerignore")
        .add_custom_ignore_filename(hoplet_config::IGNORE_FILE)
        .filter_entry(move |entry| {
            let name = entry.file_name();
            if name == ".git" || name == ".hoplet" {
                return false;
            }
            // Scope implicit build-artifact exclusions to top-level directories only
            // so nested tracked paths like `src/target/helper.txt` are never silently dropped.
            if !has_hopletignore
                && entry.depth() == 1
                && entry.file_type().is_some_and(|ft| ft.is_dir())
                && let Some(dir_name) = name.to_str()
                && matches!(
                    dir_name,
                    "node_modules"
                        | ".next"
                        | "dist"
                        | ".venv"
                        | "__pycache__"
                        | ".turbo"
                        | "target"
                )
            {
                if let Ok(mut list) = skipped_for_filter.lock() {
                    list.push(dir_name.to_owned());
                }
                return false;
            }
            true
        });

    let mut candidates: Vec<(PathBuf, String)> = Vec::new();
    let mut seen_rel = HashSet::new();

    for result in builder.build() {
        let entry = match result {
            Ok(e) => e,
            Err(_) => continue,
        };
        let path = entry.path();
        if path == root {
            continue;
        }
        let Ok(meta) = std::fs::symlink_metadata(path) else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        let Ok(rel) = path.strip_prefix(&root) else {
            continue;
        };
        let rel_str = to_posix_rel(rel);
        if rel_str.is_empty() || rel_str == ".git" || rel_str.starts_with(".git/") {
            continue;
        }
        if !seen_rel.insert(rel_str.clone()) {
            continue;
        }
        candidates.push((path.to_path_buf(), rel_str));
    }

    // Always ensure Dockerfile, Containerfile, explicit dockerfile, and .dockerignore
    // are included even if matched by an ignore rule (matching Docker/Podman semantics).
    let mut must_keep: Vec<String> = vec![
        "Dockerfile".into(),
        "Containerfile".into(),
        ".dockerignore".into(),
    ];
    if let Some(df) = explicit_dockerfile {
        must_keep.push(df.trim_start_matches("./").to_string());
    }
    for rel_str in must_keep {
        if seen_rel.contains(&rel_str) {
            continue;
        }
        let candidate = root.join(&rel_str);
        if let Ok(meta) = std::fs::symlink_metadata(&candidate)
            && meta.is_file()
        {
            seen_rel.insert(rel_str.clone());
            candidates.push((candidate, rel_str));
        }
    }

    // Hash files in parallel across available CPU cores.
    let workers = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .min(8)
        .min(candidates.len().max(1));
    let next_idx = AtomicUsize::new(0);
    let results: std::sync::Mutex<Vec<ScannedFile>> =
        std::sync::Mutex::new(Vec::with_capacity(candidates.len()));
    let first_err: std::sync::Mutex<Option<CliError>> = std::sync::Mutex::new(None);

    std::thread::scope(|s| {
        for _ in 0..workers {
            let candidates = &candidates;
            let next_idx = &next_idx;
            let results = &results;
            let first_err = &first_err;
            s.spawn(move || {
                let mut local = Vec::new();
                loop {
                    let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                    let Some((abs_path, rel_str)) = candidates.get(idx) else {
                        break;
                    };
                    match hash_local_file(abs_path, rel_str.clone()) {
                        Ok(sf) => local.push(sf),
                        Err(e) => {
                            let mut err_guard = first_err.lock().unwrap_or_else(|p| p.into_inner());
                            if err_guard.is_none() {
                                *err_guard = Some(e);
                            }
                            break;
                        }
                    }
                }
                if !local.is_empty() {
                    results
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .extend(local);
                }
            });
        }
    });

    if let Some(err) = first_err.into_inner().unwrap_or_else(|p| p.into_inner()) {
        return Err(err);
    }
    let mut files = results.into_inner().unwrap_or_else(|p| p.into_inner());
    files.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    let mut skipped = skipped_top_dirs
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .clone();
    skipped.sort();
    skipped.dedup();
    Ok((files, skipped))
}

fn hash_local_file(abs_path: &Path, rel_path: String) -> CliResult<ScannedFile> {
    let mut file =
        File::open(abs_path).with_context(|| format!("reading {}", abs_path.display()))?;
    let meta = file.metadata()?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    #[cfg(unix)]
    let mode = {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o777
    };
    #[cfg(not(unix))]
    let mode = 0o644;

    Ok(ScannedFile {
        abs_path: abs_path.to_path_buf(),
        rel_path,
        sha256: hex::encode(hasher.finalize()),
        mode,
        size: meta.len(),
    })
}

fn to_posix_rel(rel: &Path) -> String {
    rel.components()
        .filter_map(|c| match c {
            std::path::Component::Normal(s) => s.to_str(),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("/")
}

/// Inspects a local file's ELF magic and CPU architecture (`amd64`, `arm64`, etc.).
pub fn inspect_local_elf_arch(path: &Path) -> CliResult<Option<&'static str>> {
    let mut f = File::open(path).with_context(|| format!("opening binary {}", path.display()))?;
    let mut head = [0u8; 64];
    let n = f.read(&mut head)?;
    if n < 4 || &head[0..4] != b"\x7fELF" {
        return Err(CliError::message(format!(
            "{} is not a Linux ELF binary. Cross-compile for Linux first (e.g. `cargo build --release --target x86_64-unknown-linux-musl` or `GOOS=linux GOARCH=amd64 go build`)",
            path.display()
        )));
    }
    if n < 20 || head[5] != 1 {
        return Ok(None);
    }
    let e_machine = u16::from_le_bytes([head[18], head[19]]);
    let arch = match e_machine {
        62 => Some("amd64"),
        183 => Some("arm64"),
        3 => Some("386"),
        40 => Some("arm"),
        243 => Some("riscv64"),
        _ => None,
    };
    Ok(arch)
}

/// Checks if a local file starts with the Linux ELF magic bytes (`\x7fELF`).
pub fn validate_local_elf(path: &Path) -> CliResult<()> {
    let _ = inspect_local_elf_arch(path)?;
    Ok(())
}

/// Detects an available local container CLI (`docker` preferred ahead of `podman`
/// for Buildx direct export and consistent tag handling).
pub async fn detect_local_engine() -> Option<&'static str> {
    for candidate in ["docker", "podman"] {
        let ok = Command::new(candidate)
            .arg("version")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .await
            .is_ok_and(|s| s.success());
        if ok {
            return Some(candidate);
        }
    }
    None
}

/// Finds the Dockerfile or Containerfile inside `dir`.
pub fn detect_dockerfile(dir: &Path, explicit: Option<&str>) -> Option<String> {
    if let Some(df) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        return dir.join(df).is_file().then(|| df.to_string());
    }
    for name in ["Dockerfile", "Containerfile"] {
        if dir.join(name).is_file() {
            return Some(name.to_string());
        }
    }
    None
}

/// Resolves or creates the target Hoplet app for `hoplet up`.
async fn resolve_or_create_app(
    api: &Client,
    opts: &UpOptions,
    link_cfg: Option<&link::HopletLink>,
    default_name: &str,
    on_status: &mut (dyn FnMut(&str) + Send),
) -> CliResult<App> {
    if let Some(existing) = &opts.target_app {
        return Ok(existing.clone());
    }

    let explicit_app = opts.app.as_deref().map(str::trim).filter(|s| !s.is_empty());

    // 1. Try resolving explicit `--app` or `hoplet.toml` app reference.
    let target_ref = match explicit_app {
        Some(a) => Some(a.to_owned()),
        None => match link_cfg {
            Some(l) => Some(l.require_single_app()?),
            None => None,
        },
    };

    if let Some(ref_str) = &target_ref {
        match ops::apps::resolve_app(api, ref_str).await {
            Ok(app) => return apply_existing_app_overrides(api, app, opts, on_status).await,
            Err(CliError::NotFound(_)) => {
                // Fall through to auto-create below.
            }
            Err(e) => return Err(e),
        }
    }

    // 1b. If no explicit `--app` or `hoplet.toml` was given, match an existing deployed app
    // by exact normalized Git `origin` remote URL before creating a duplicate app.
    if target_ref.is_none() {
        let dir_start = opts
            .path
            .clone()
            .unwrap_or_else(|| std::env::current_dir().unwrap_or_default());
        let search_dir = if dir_start.is_dir() {
            dir_start.as_path()
        } else {
            dir_start.parent().unwrap_or(dir_start.as_path())
        };
        if let Some(origin_url) = link::read_origin_url(search_dir) {
            let branch = link::read_current_branch(search_dir);
            if let Ok(apps) = api.list_apps(None).await
                && let Some(matched) =
                    ops::apps::match_app_by_git_origin(apps, &origin_url, branch.as_deref())?
            {
                on_status(&format!(
                    "Matched existing app {}/{} via git origin",
                    matched.project_name, matched.name
                ));
                return apply_existing_app_overrides(api, matched, opts, on_status).await;
            }
        }
    }

    // 2. Determine app name & project for auto-creation on first `hoplet up`.
    let raw_name = explicit_app
        .map(|s| s.rsplit_once('/').map_or(s, |(_, n)| n))
        .or_else(|| link_cfg.map(|l| l.app.as_str()))
        .unwrap_or(default_name);
    let app_name = sanitize_app_name(raw_name);

    // Try finding an existing app by the derived default name before creating a new one.
    if target_ref.is_none()
        && let Ok(existing) = ops::apps::resolve_app(api, &app_name).await
    {
        return apply_existing_app_overrides(api, existing, opts, on_status).await;
    }

    let project_ref = opts
        .project
        .as_deref()
        .or_else(|| explicit_app.and_then(|s| s.split_once('/').map(|(p, _)| p)))
        .or_else(|| link_cfg.and_then(|l| l.project.as_deref()));

    let project = match project_ref {
        Some(p) => ops::projects::resolve_project(api, p).await?,
        None => {
            let projects = api.list_projects().await?;
            match projects.len() {
                0 => {
                    return Err(CliError::message(
                        "no projects exist on this server yet. Create one with: hoplet projects create <name>",
                    ));
                }
                1 => projects.into_iter().next().unwrap(),
                _ => {
                    let names: Vec<String> = projects.iter().map(|p| p.name.clone()).collect();
                    return Err(CliError::message(format!(
                        "no app linked (`hoplet.toml`) and multiple projects exist ({}). Pass --project <name> or --app <project/app>",
                        names.join(", ")
                    )));
                }
            }
        }
    };

    let detected = opts
        .path
        .as_deref()
        .filter(|p| p.is_dir())
        .map(hoplet_config::detect_dir);
    let port = opts
        .port
        .or_else(|| link_cfg.and_then(|l| l.port))
        .or_else(|| detected.as_ref().map(|d| d.port).filter(|&p| p > 0))
        .unwrap_or(8080);
    let dockerfile = opts
        .dockerfile
        .clone()
        .or_else(|| link_cfg.and_then(|l| l.dockerfile.clone()));
    let health_path = opts
        .health_path
        .clone()
        .or_else(|| link_cfg.and_then(|l| l.health_path.clone()))
        .or_else(|| detected.as_ref().and_then(|d| d.health.path.clone()));

    if let Some(d) = &detected
        && d.framework_id != "unknown"
    {
        on_status(&format!(
            "Detected {} ({}) · {}",
            d.framework_label,
            d.runtime,
            d.kind.as_str()
        ));
        for h in &d.hints {
            on_status(&format!("Hint: {}", h.message));
        }
    }

    on_status(&format!(
        "Creating local app `{}` in project `{}` (port {port})",
        app_name, project.name
    ));
    let is_static = detected
        .as_ref()
        .is_some_and(|d| d.kind == hoplet_api::ServiceKind::Static);
    api.create_app(&CreateAppRequest {
        project_id: project.id,
        name: app_name,
        source_kind: SourceKind::Local,
        build_type: detected.as_ref().and_then(|d| d.recommended_build_type),
        image: None,
        git_url: None,
        git_branch: None,
        auto_deploy: None,
        dockerfile_path: dockerfile,
        compose_path: detected.as_ref().and_then(|d| d.compose_file.clone()),
        compose_service: None,
        port,
        memory_mb: link_cfg.and_then(|l| l.memory_mb),
        cpu_millis: link_cfg.and_then(|l| l.cpu_millis),
        health_path,
        volumes: Vec::new(),
        env: Vec::new(),
        framework: detected
            .as_ref()
            .filter(|d| d.framework_id != "unknown")
            .map(|d| d.framework_id.clone()),
        service_kind: detected.as_ref().map(|d| d.kind),
        build_cmd: detected.as_ref().and_then(|d| d.build_cmd.clone()),
        start_cmd: detected.as_ref().and_then(|d| d.start_cmd.clone()),
        release_cmd: detected.as_ref().and_then(|d| d.release_cmd.clone()),
        from_service: None,
        memory_high_mb: None,
        sleep_after_secs: None,
        static_site: is_static.then(|| hoplet_api::StaticSiteSpec {
            output: detected
                .as_ref()
                .and_then(|d| d.static_output.clone())
                .unwrap_or_else(|| "dist".into()),
            spa: detected.as_ref().is_some_and(|d| d.spa),
            headers: std::collections::BTreeMap::new(),
            redirects: Vec::new(),
        }),
        build_env: std::collections::BTreeMap::new(),
        runtime: None,
        health_grace_secs: detected
            .as_ref()
            .map(|d| d.health.grace_secs)
            .filter(|&g| g > 0),
    })
    .await
}

/// Applies explicit `--port` / `--health-path` flags passed to `hoplet up` onto an
/// existing resolved app so CLI flags are never silently ignored on subsequent deploys.
async fn apply_existing_app_overrides(
    api: &Client,
    app: App,
    opts: &UpOptions,
    on_status: &mut (dyn FnMut(&str) + Send),
) -> CliResult<App> {
    let want_port = opts.port.filter(|&p| p != app.port);
    let want_health = opts
        .health_path
        .as_deref()
        .map(str::trim)
        .filter(|hp| Some(*hp) != app.health_path.as_deref())
        .map(str::to_owned);
    if want_port.is_none() && want_health.is_none() {
        return Ok(app);
    }
    let mut notes = Vec::new();
    if let Some(p) = want_port {
        notes.push(format!("port={p}"));
    }
    if let Some(ref hp) = want_health {
        notes.push(format!(
            "health_path={}",
            if hp.is_empty() { "(tcp)" } else { hp }
        ));
    }
    on_status(&format!("Updating app config ({})", notes.join(", ")));
    let updated = api
        .update_app(
            &app.id,
            &UpdateAppRequest {
                port: want_port,
                health_path: want_health,
                ..Default::default()
            },
        )
        .await?;
    Ok(updated)
}

fn sanitize_app_name(raw: &str) -> String {
    let cleaned: String = raw
        .trim()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | ' ') {
                c
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches(['-', '_', ' ']);
    if trimmed.is_empty() {
        "local-app".into()
    } else {
        trimmed.chars().take(64).collect()
    }
}

/// Executes `hoplet up` (Direct Binary Mode, Local Build OCI Mode, or Remote Delta Build Mode).
pub async fn execute_up(
    api: &Client,
    opts: &UpOptions,
    mut on_status: impl FnMut(&str) + Send,
) -> CliResult<UpSummary> {
    let cwd = std::env::current_dir()?;
    let target_path = opts.path.clone().unwrap_or_else(|| cwd.clone());

    // Discover `hoplet.toml` relative to the target directory (or binary's parent).
    let link_start = if target_path.is_dir() {
        target_path.as_path()
    } else {
        target_path.parent().unwrap_or(&cwd)
    };
    let discovered_link = link::discover_from(link_start)?;
    let hoplet_toml_dir = discovered_link
        .as_ref()
        .and_then(|(p, _)| p.parent().map(Path::to_path_buf));
    let link_cfg = discovered_link.map(|(_, l)| l);

    // Determine if this is Direct Binary Mode:
    // 1. Explicit `--binary <path>`
    // 2. Positional `[PATH]` is a regular file (e.g. `hoplet up ./target/.../app`)
    // 3. `binary = "..."` in `hoplet.toml` (resolved relative to `hoplet.toml`'s directory!)
    let binary_path = if let Some(b) = &opts.binary {
        Some(b.clone())
    } else if target_path.is_file() {
        Some(target_path.clone())
    } else if opts.path.is_none()
        && let Some(b) = link_cfg.as_ref().and_then(|l| l.binary.as_deref())
    {
        let raw = PathBuf::from(b);
        if raw.is_relative()
            && let Some(base_dir) = &hoplet_toml_dir
        {
            Some(base_dir.join(raw))
        } else {
            Some(raw)
        }
    } else {
        None
    };

    if let Some(bin_path) = binary_path {
        return run_binary_mode(api, &bin_path, opts, link_cfg.as_ref(), &mut on_status).await;
    }

    if !target_path.is_dir() {
        return Err(CliError::message(format!(
            "path `{}` does not exist",
            target_path.display()
        )));
    }

    let default_name = target_path
        .canonicalize()
        .ok()
        .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
        .unwrap_or_else(|| "local-app".into());

    let app =
        resolve_or_create_app(api, opts, link_cfg.as_ref(), &default_name, &mut on_status).await?;

    let remote_build = opts.remote_build
        || link_cfg
            .as_ref()
            .and_then(|l| l.remote_build)
            .unwrap_or(false);
    let dockerfile_override = opts
        .dockerfile
        .as_deref()
        .or_else(|| link_cfg.as_ref().and_then(|l| l.dockerfile.as_deref()));
    let detected_df = detect_dockerfile(&target_path, dockerfile_override);

    if !remote_build
        && let Some(df) = detected_df.as_deref()
        && let Some(engine) = detect_local_engine().await
    {
        return run_local_image_mode(
            api,
            &app,
            engine,
            &target_path,
            df,
            &default_name,
            &mut on_status,
        )
        .await;
    }

    // Local Railpack build when no Dockerfile exists:
    // triggered explicitly via `--local-build`, or automatically (`build.where = "auto"`)
    // when the remote server has < 2 GiB RAM and local `docker buildx` + `railpack` are available.
    if !remote_build && detected_df.is_none() {
        let should_try_local_railpack = if opts.local_build {
            true
        } else {
            api.system()
                .await
                .ok()
                .is_some_and(|s| s.memory_total < 2 * 1024 * 1024 * 1024)
        };
        if should_try_local_railpack
            && let Some(railpack_bin) = find_local_railpack().await
            && has_docker_buildx().await
        {
            if !opts.local_build {
                on_status(
                    "Server has < 2 GiB RAM — auto-switching to local Railpack build (`--remote-build` to override)",
                );
            }
            return run_local_railpack_mode(
                api,
                &app,
                &railpack_bin,
                &target_path,
                &default_name,
                &mut on_status,
            )
            .await;
        } else if opts.local_build {
            on_status(
                "Local Railpack build requested, but `railpack` or `docker buildx` was not found locally — falling back to remote delta build",
            );
        }
    }

    if !remote_build && detected_df.is_some() {
        on_status("No local Docker/Podman CLI detected — falling back to remote delta build");
    }
    run_remote_source_mode(
        api,
        &app,
        &target_path,
        detected_df.as_deref(),
        &default_name,
        opts.force,
        &mut on_status,
    )
    .await
}

/// Creates a stderr-only upload progress bar when running on an interactive TTY
/// (never touches stdout, keeping MCP JSON-RPC and `--json` streams spotless).
fn make_upload_progress_bar(label: &str, total_bytes: u64) -> Option<ProgressBar> {
    if total_bytes < 512 * 1024 || !std::io::stderr().is_terminal() {
        return None;
    }
    let pb = ProgressBar::with_draw_target(Some(total_bytes), ProgressDrawTarget::stderr());
    if let Ok(style) = ProgressStyle::with_template(
        "  {msg} [{bar:28.cyan/dim}] {bytes}/{total_bytes} ({bytes_per_sec})",
    ) {
        pb.set_style(style.progress_chars("━╸─"));
    }
    pb.set_message(label.to_string());
    Some(pb)
}

/// Runs a local subprocess (`railpack`, `docker`, `podman`) without ever inheriting
/// stdout — piping stdout and stderr and forwarding lines through `on_status` so MCP
/// JSON-RPC stdio and CLI `--json` output are never corrupted.
async fn run_streaming_cmd(
    mut cmd: Command,
    label: &str,
    on_status: &mut (dyn FnMut(&str) + Send),
) -> CliResult<()> {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let mut child = cmd.spawn().with_context(|| format!("running `{label}`"))?;
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();

    let (tx, mut rx) = tokio::sync::mpsc::channel::<String>(256);
    if let Some(out) = stdout {
        let tx = tx.clone();
        tokio::spawn(async move {
            let mut lines = BufReader::new(out).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                if tx.send(line).await.is_err() {
                    break;
                }
            }
        });
    }
    if let Some(err) = stderr {
        let tx = tx.clone();
        tokio::spawn(async move {
            let mut lines = BufReader::new(err).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                if tx.send(line).await.is_err() {
                    break;
                }
            }
        });
    }
    drop(tx);

    let mut tail: Vec<String> = Vec::with_capacity(12);
    while let Some(line) = rx.recv().await {
        if !line.trim().is_empty() {
            if tail.len() >= 10 {
                tail.remove(0);
            }
            tail.push(line.clone());
            on_status(&line);
        }
    }

    let status = child
        .wait()
        .await
        .with_context(|| format!("waiting for `{label}`"))?;
    if !status.success() {
        let detail = if tail.is_empty() {
            String::new()
        } else {
            format!("\n{}", tail.join("\n"))
        };
        return Err(CliError::deploy_failed(format!(
            "`{label}` failed with {status}{detail}"
        )));
    }
    Ok(())
}

/// Gives a large, standalone zstd stream up to two worker threads, leaving one
/// core free. Do not use it for layer uploads, which already run in parallel.
fn enable_zstd_workers<W: Write>(
    encoder: &mut zstd::stream::write::Encoder<'_, W>,
    raw_size: u64,
) -> std::io::Result<()> {
    if raw_size > 4 * 1024 * 1024 {
        let cores = std::thread::available_parallelism().map_or(1, |n| n.get());
        encoder.multithread(cores.saturating_sub(1).min(2) as u32)?;
    }
    Ok(())
}

/// Direct Binary Mode: validate ELF & server arch, hash, dedup, stream zstd from temp file,
/// wrap in scratch/distroless.
async fn run_binary_mode(
    api: &Client,
    bin_path: &Path,
    opts: &UpOptions,
    link_cfg: Option<&link::HopletLink>,
    on_status: &mut (dyn FnMut(&str) + Send),
) -> CliResult<UpSummary> {
    if !bin_path.is_file() {
        return Err(CliError::message(format!(
            "binary `{}` does not exist or is not a file",
            bin_path.display()
        )));
    }
    let elf_arch = inspect_local_elf_arch(bin_path)?;

    // Fail fast BEFORE hashing or uploading megabytes if the binary architecture
    // does not match the target server's CPU architecture.
    if let Some(bin_arch) = elf_arch
        && let Ok(meta) = api.meta().await
        && let Some(server_arch) = meta.arch.as_deref()
        && bin_arch != server_arch
    {
        let hint = match server_arch {
            "amd64" => {
                "Recompile with `GOOS=linux GOARCH=amd64 go build` or `cargo build --release --target x86_64-unknown-linux-musl`"
            }
            "arm64" => {
                "Recompile with `GOOS=linux GOARCH=arm64 go build` or `cargo build --release --target aarch64-unknown-linux-musl`"
            }
            _ => "Recompile for the server's CPU architecture",
        };
        return Err(CliError::message(format!(
            "linux/{bin_arch} binary `{}` cannot run on this linux/{server_arch} server. {hint}",
            bin_path.display()
        )));
    }

    let filename = bin_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "app".into());
    let app = resolve_or_create_app(api, opts, link_cfg, &filename, on_status).await?;

    on_status(&format!("Hashing binary `{filename}`"));
    let scanned = hash_local_file(bin_path, filename.clone())?;
    let check = api
        .check_blobs(std::slice::from_ref(&scanned.sha256))
        .await?;

    let (uploaded, cached, compressed_bytes) = if check.missing.is_empty() {
        on_status("Binary already cached on server (0 B uploaded)");
        (0, 1, 0)
    } else {
        on_status(&format!(
            "Compressing and streaming `{filename}` with zstd ({} raw)",
            crate::output::bytes(scanned.size)
        ));
        let bin_owned = bin_path.to_path_buf();
        let (tmp_zst, comp_len) = tokio::task::spawn_blocking(
            move || -> anyhow::Result<(tempfile::NamedTempFile, u64)> {
                let tmp = tempfile::NamedTempFile::new().context("creating temp zstd file")?;
                let src = File::open(&bin_owned)?;
                let mut reader = std::io::BufReader::with_capacity(256 * 1024, src);
                let dst = tmp.reopen()?;
                let level = if scanned.size > 4 * 1024 * 1024 { 1 } else { 3 };
                let mut enc = zstd::stream::write::Encoder::new(dst, level)
                    .context("initializing zstd encoder for binary")?;
                enable_zstd_workers(&mut enc, scanned.size)
                    .context("starting zstd workers for binary")?;
                std::io::copy(&mut reader, &mut enc).context("compressing binary with zstd")?;
                enc.finish().context("finishing zstd binary stream")?;
                let len = std::fs::metadata(tmp.path())?.len();
                Ok((tmp, len))
            },
        )
        .await
        .context("compressing binary")??;

        let pb = make_upload_progress_bar(&format!("Uploading {filename}"), comp_len);
        let pb_cb = pb.clone();
        let res = api
            .upload_blob_file_with_progress(
                &scanned.sha256,
                tmp_zst.path(),
                "application/zstd",
                move |sent, _| {
                    if let Some(ref bar) = pb_cb {
                        bar.set_position(sent);
                    }
                },
            )
            .await;
        if let Some(bar) = pb {
            bar.finish_and_clear();
        }
        res?;
        on_status(&format!(
            "Uploaded {} compressed",
            crate::output::bytes(comp_len)
        ));
        (1, 0, comp_len)
    };

    on_status("Wrapping binary into minimal OCI image and starting zero-downtime swap");
    let deployment = api
        .deploy_binary(
            &app.id,
            &BinaryDeployRequest {
                sha256: scanned.sha256,
                filename,
                args: opts.binary_args.clone(),
                base_image: opts.base_image.clone(),
                port: opts.port.or_else(|| link_cfg.and_then(|l| l.port)),
            },
        )
        .await?;

    Ok(UpSummary {
        mode: "binary".into(),
        app,
        deployment,
        total_assets: 1,
        uploaded_assets: uploaded,
        cached_assets: cached,
        uploaded_bytes_compressed: compressed_bytes,
    })
}

const RAILPACK_FRONTEND: &str = "ghcr.io/railwayapp/railpack-frontend:v0.43.0@sha256:355ef61fae6f2551103cd8b10c710cb07167dd353d561f15c69b8d7ac1c676cc";

async fn find_local_railpack() -> Option<PathBuf> {
    if let Some(cache) = dirs::cache_dir() {
        let cached = cache.join("hoplet").join("bin").join("railpack");
        if cached.is_file() {
            return Some(cached);
        }
    }
    let path = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path) {
        let candidate = dir.join("railpack");
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

async fn has_docker_buildx() -> bool {
    Command::new("docker")
        .args(["buildx", "version"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await
        .is_ok_and(|s| s.success())
}

const DEFAULT_LOCAL_DOCKERIGNORE: &str = "\
.git
.hoplet
node_modules
.next
.turbo
.vercel
dist
target
.venv
__pycache__
";

/// Writes a sidecar `<dockerfile_path>.dockerignore` (honored automatically by BuildKit)
/// when the project has no `.dockerignore`, preventing `node_modules/`, `.next/`, and `.git/`
/// from being hashed and streamed into the BuildKit daemon on every local build.
fn write_sidecar_dockerignore(context_dir: &Path, dockerfile_path: &Path) {
    if context_dir.join(".dockerignore").is_file() {
        return;
    }
    let mut sidecar = dockerfile_path.as_os_str().to_os_string();
    sidecar.push(".dockerignore");
    let sidecar_path = PathBuf::from(sidecar);
    let hopletignore = hoplet_config::ignore_file_in(context_dir);
    let contents = if hopletignore.is_file() {
        std::fs::read_to_string(&hopletignore).unwrap_or_else(|_| DEFAULT_LOCAL_DOCKERIGNORE.into())
    } else {
        DEFAULT_LOCAL_DOCKERIGNORE.into()
    };
    let _ = std::fs::write(sidecar_path, contents);
}

/// Returns true if `path` starts with magic bytes of an already-compressed format
/// (gzip, zstd, xz, bzip2) so we skip redundant zstd compression.
fn is_already_compressed_file(path: &Path) -> bool {
    let Ok(mut f) = File::open(path) else {
        return false;
    };
    let mut magic = [0u8; 6];
    let Ok(n) = f.read(&mut magic) else {
        return false;
    };
    (n >= 2 && magic[0] == 0x1f && magic[1] == 0x8b) // gzip
        || (n >= 4 && magic[0..4] == [0x28, 0xb5, 0x2f, 0xfd]) // zstd
        || (n >= 6 && magic[0..6] == [0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00]) // xz
        || (n >= 3 && magic[0..3] == [b'B', b'Z', b'h']) // bzip2
}

/// Source Mode (Local Railpack Build): run `railpack prepare` locally, export directly
/// via `docker buildx --output type=docker,dest=...` (skipping `--load` & `docker save`),
/// and upload only changed layers concurrently.
async fn run_local_railpack_mode(
    api: &Client,
    app: &App,
    railpack_bin: &Path,
    dir: &Path,
    label: &str,
    on_status: &mut (dyn FnMut(&str) + Send),
) -> CliResult<UpSummary> {
    let ts = time::OffsetDateTime::now_utc().unix_timestamp();
    let tag = format!("hoplet/{}:up-{ts}", app.slug);
    let plan_dir = tempfile::tempdir().context("creating temp dir for railpack plan")?;
    let plan_out = plan_dir.path().join("railpack-plan.json");

    on_status("Preparing local Railpack build plan");
    let mut prep = Command::new(railpack_bin);
    prep.arg("prepare")
        .arg(dir)
        .arg("--plan-out")
        .arg(&plan_out)
        .stdin(Stdio::null());
    if let Some(bc) = app.build_cmd.as_deref().filter(|s| !s.trim().is_empty()) {
        prep.env("RAILPACK_BUILD_CMD", bc);
    }
    if let Some(sc) = app.start_cmd.as_deref().filter(|s| !s.trim().is_empty()) {
        prep.env("RAILPACK_START_CMD", sc);
    }
    run_streaming_cmd(prep, "railpack prepare", on_status).await?;
    write_sidecar_dockerignore(dir, &plan_out);

    let tmp_dir = tempfile::tempdir().context("creating temp dir for image export")?;
    let saved_tar = tmp_dir.path().join("image.tar");

    on_status(&format!(
        "Building OCI image locally with `docker buildx` + Railpack -> {tag}"
    ));
    let mut build_cmd = Command::new("docker");
    build_cmd
        .env("BUILDX_NO_DEFAULT_ATTESTATIONS", "1")
        .args([
            "buildx",
            "build",
            "--progress=plain",
            "--provenance=false",
            "-f",
        ])
        .arg(&plan_out)
        .arg("--build-arg")
        .arg(format!("BUILDKIT_SYNTAX={RAILPACK_FRONTEND}"))
        .arg("--build-arg")
        .arg(format!("RAILPACK_CACHE_KEY=hoplet-app-{}", app.id))
        .arg("--build-arg")
        .arg("NEXT_TELEMETRY_DISABLED=1")
        .arg("--output")
        .arg(format!(
            "type=docker,name={tag},dest={}",
            saved_tar.display()
        ))
        .arg(dir);
    run_streaming_cmd(build_cmd, "docker buildx build", on_status).await?;

    upload_saved_image_tar(
        api,
        app,
        &tmp_dir,
        &saved_tar,
        &tag,
        label,
        "local-railpack",
        on_status,
    )
    .await
}

/// Source Mode (Local Build): build OCI image locally, split saved tar into
/// content-addressed blobs, upload ONLY changed layers concurrently.
async fn run_local_image_mode(
    api: &Client,
    app: &App,
    engine: &str,
    dir: &Path,
    dockerfile: &str,
    label: &str,
    on_status: &mut (dyn FnMut(&str) + Send),
) -> CliResult<UpSummary> {
    let ts = time::OffsetDateTime::now_utc().unix_timestamp();
    let tag = format!("hoplet/{}:up-{ts}", app.slug);
    let tmp_dir = tempfile::tempdir().context("creating temp dir for image export")?;
    let saved_tar = tmp_dir.path().join("image.tar");

    // When Docker Buildx is available, export directly to `saved_tar` without
    // loading into the local daemon and re-exporting via `docker save`.
    let use_buildx_direct = engine == "docker" && has_docker_buildx().await;
    if use_buildx_direct {
        let df_src = dir.join(dockerfile);
        let df_path = if dir.join(".dockerignore").is_file() {
            df_src
        } else {
            let staged = tmp_dir.path().join("Dockerfile.staged");
            let _ = std::fs::copy(&df_src, &staged);
            write_sidecar_dockerignore(dir, &staged);
            staged
        };
        on_status(&format!(
            "Building OCI image locally with `docker buildx` ({dockerfile}) -> {tag}"
        ));
        let mut build_cmd = Command::new("docker");
        build_cmd
            .env("BUILDX_NO_DEFAULT_ATTESTATIONS", "1")
            .args([
                "buildx",
                "build",
                "--progress=plain",
                "--provenance=false",
                "-f",
            ])
            .arg(&df_path)
            .arg("--output")
            .arg(format!(
                "type=docker,name={tag},dest={}",
                saved_tar.display()
            ))
            .arg(dir);
        run_streaming_cmd(build_cmd, "docker buildx build", on_status).await?;
        return upload_saved_image_tar(
            api,
            app,
            &tmp_dir,
            &saved_tar,
            &tag,
            label,
            "local-image",
            on_status,
        )
        .await;
    }

    on_status(&format!(
        "Building OCI image locally with `{engine}` ({dockerfile}) -> {tag}"
    ));
    let mut build_cmd = Command::new(engine);
    if engine == "docker" {
        build_cmd.env("DOCKER_BUILDKIT", "1");
    }
    build_cmd
        .arg("build")
        .arg("-f")
        .arg(dir.join(dockerfile))
        .arg("-t")
        .arg(&tag)
        .arg(dir);
    run_streaming_cmd(build_cmd, &format!("{engine} build"), on_status).await?;

    on_status(&format!("Exporting OCI layers from `{engine}`"));
    let mut save_cmd = Command::new(engine);
    save_cmd.args(["save", "-o"]).arg(&saved_tar).arg(&tag);
    run_streaming_cmd(save_cmd, &format!("{engine} save"), on_status).await?;

    upload_saved_image_tar(
        api,
        app,
        &tmp_dir,
        &saved_tar,
        &tag,
        label,
        "local-image",
        on_status,
    )
    .await
}

fn stream_extract_tar_blobs(
    saved_tar: &Path,
    blobs_dir: &Path,
) -> anyhow::Result<(Vec<ArchiveBlobEntry>, HashMap<String, PathBuf>)> {
    std::fs::create_dir_all(blobs_dir)?;
    let mut entries: Vec<ArchiveBlobEntry> = Vec::new();
    let mut blobs_by_hash: HashMap<String, PathBuf> = HashMap::new();
    let mut archive = tar::Archive::new(File::open(saved_tar)?);
    let mut buf = vec![0u8; 256 * 1024];

    for item in archive.entries()? {
        let mut item = item?;
        if !item.header().entry_type().is_file() {
            continue;
        }
        let rel = item
            .path()?
            .to_string_lossy()
            .trim_start_matches("./")
            .to_string();
        let mode_bits = item.header().mode().unwrap_or(0o644);

        let mut tmp = tempfile::NamedTempFile::new_in(blobs_dir)?;
        let mut hasher = Sha256::new();
        loop {
            let n = item.read(&mut buf)?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
            tmp.write_all(&buf[..n])?;
        }
        tmp.flush()?;
        let sha = hex::encode(hasher.finalize());
        if !blobs_by_hash.contains_key(&sha) {
            let dest = blobs_dir.join(&sha);
            if !dest.exists() {
                tmp.persist(&dest)
                    .context("persisting extracted layer blob")?;
            }
            blobs_by_hash.insert(sha.clone(), dest);
        }
        entries.push(ArchiveBlobEntry {
            archive_path: rel,
            sha256: sha,
            mode: mode_bits,
        });
    }
    Ok((entries, blobs_by_hash))
}

#[allow(clippy::too_many_arguments)]
async fn upload_saved_image_tar(
    api: &Client,
    app: &App,
    tmp_dir: &tempfile::TempDir,
    saved_tar: &Path,
    tag: &str,
    label: &str,
    mode: &str,
    on_status: &mut (dyn FnMut(&str) + Send),
) -> CliResult<UpSummary> {
    on_status("Hashing image layers for deduplication");
    let blobs_dir = tmp_dir.path().join("blobs");
    let saved_tar_owned = saved_tar.to_path_buf();
    let blobs_dir_owned = blobs_dir.clone();
    let (entries, blobs_by_hash) = tokio::task::spawn_blocking(move || {
        stream_extract_tar_blobs(&saved_tar_owned, &blobs_dir_owned)
    })
    .await
    .context("extracting image tar layers")??;
    let _ = std::fs::remove_file(saved_tar);

    let unique_hashes: Vec<String> = blobs_by_hash.keys().cloned().collect();
    let check = api.check_blobs(&unique_hashes).await?;
    let total_assets = unique_hashes.len();
    let cached_assets = check.present.len();
    let uploaded_assets = check.missing.len();

    on_status(&format!(
        "Layer diff: {uploaded_assets} changed, {cached_assets} already cached on server"
    ));

    let upload_jobs: Vec<(usize, String, PathBuf)> = check
        .missing
        .iter()
        .enumerate()
        .filter_map(|(idx, sha)| {
            blobs_by_hash
                .get(sha)
                .map(|p| (idx, sha.clone(), p.clone()))
        })
        .collect();

    let zst_dir = tmp_dir.path().join("zst");
    let _ = std::fs::create_dir_all(&zst_dir);

    let mut upload_stream = stream::iter(upload_jobs)
        .map(|(idx, sha, blob_file)| {
            let api = api.clone();
            let zst_dir = zst_dir.clone();
            async move {
                let sha_for_file = sha.clone();
                let (upload_path, content_type, wire_bytes, cleanup_path) =
                    tokio::task::spawn_blocking(
                        move || -> anyhow::Result<(PathBuf, &'static str, u64, Option<PathBuf>)> {
                            let raw_size = std::fs::metadata(&blob_file)?.len();
                            if is_already_compressed_file(&blob_file) {
                                return Ok((blob_file, "application/octet-stream", raw_size, None));
                            }
                            let zst_path = zst_dir.join(format!("{sha_for_file}.zst"));
                            let src = File::open(&blob_file)?;
                            let dst = File::create(&zst_path)?;
                            let level = if raw_size > 1024 * 1024 { 1 } else { 3 };
                            let mut enc = zstd::stream::write::Encoder::new(dst, level)
                                .context("initializing zstd encoder")?;
                            let mut reader = std::io::BufReader::with_capacity(256 * 1024, src);
                            std::io::copy(&mut reader, &mut enc)
                                .context("compressing image layer with zstd")?;
                            enc.finish().context("finishing zstd stream")?;
                            let comp_len = std::fs::metadata(&zst_path)?.len();
                            Ok((
                                zst_path.clone(),
                                "application/zstd",
                                comp_len,
                                Some(zst_path),
                            ))
                        },
                    )
                    .await
                    .context("compressing image layer")??;

                let res = api.upload_blob_file(&sha, &upload_path, content_type).await;
                if let Some(p) = cleanup_path {
                    let _ = std::fs::remove_file(p);
                }
                res?;
                Ok::<(usize, u64), CliError>((idx, wire_bytes))
            }
        })
        .buffer_unordered(4);

    let mut total_compressed = 0u64;
    let mut completed = 0usize;
    while let Some(res) = upload_stream.next().await {
        let (_, wire_bytes) = res?;
        completed += 1;
        total_compressed += wire_bytes;
        on_status(&format!(
            "Uploaded layer {completed}/{uploaded_assets} ({})",
            crate::output::bytes(wire_bytes)
        ));
    }

    on_status("Reassembling image on server and starting zero-downtime swap");
    let deployment = api
        .deploy_local_image(
            &app.id,
            &LocalImageDeployRequest {
                image_ref: tag.to_string(),
                entries,
                label: Some(label.to_string()),
            },
        )
        .await?;

    Ok(UpSummary {
        mode: mode.into(),
        app: app.clone(),
        deployment,
        total_assets,
        uploaded_assets,
        cached_assets,
        uploaded_bytes_compressed: total_compressed,
    })
}

/// Source Mode (Remote Delta Build): scan directory respecting `.gitignore` +
/// `.dockerignore`, upload ONLY changed files as a single zstd delta tarball,
/// and build on the server.
async fn run_remote_source_mode(
    api: &Client,
    app: &App,
    dir: &Path,
    dockerfile: Option<&str>,
    label: &str,
    opts_force: bool,
    on_status: &mut (dyn FnMut(&str) + Send),
) -> CliResult<UpSummary> {
    on_status(&format!(
        "Scanning {} (respecting .gitignore & .dockerignore)",
        dir.display()
    ));
    let (scanned, skipped_dirs) = scan_context_with_notes(dir, dockerfile)?;
    if !skipped_dirs.is_empty() {
        on_status(&format!(
            "Skipped top-level build dirs: {} (add .hopletignore to customize)",
            skipped_dirs.join(", ")
        ));
    }
    if scanned.is_empty() {
        return Err(CliError::message(
            "no deployable files found in this directory",
        ));
    }

    let tree_hash = {
        let mut h = Sha256::new();
        for f in &scanned {
            h.update(f.rel_path.as_bytes());
            h.update(b"\0");
            h.update(f.sha256.as_bytes());
            h.update(b"\n");
        }
        hex::encode(h.finalize())
    };
    let spec_hash_now = std::fs::read_to_string(hoplet_config::spec_file_in(dir))
        .ok()
        .and_then(|t| hoplet_config::parse_toml(&t).ok())
        .map(|p| hoplet_config::spec_hash(&p.spec))
        .unwrap_or_default();
    // Only short-circuit as `noop` when the scoped (server, app_id) cache matches the current
    // tree & spec AND its recorded deployment_id is the app's currently active succeeded deployment
    // (so failed builds, rollbacks, previews, and cross-server deploys are never skipped).
    if !opts_force
        && let Some(cur_dep_id) = app.current_deployment_id.as_deref()
        && let Some(cache) = link::load_build_cache(dir, api.base(), &app.id)
        && cache.tree_sha == tree_hash
        && cache.spec_hash == spec_hash_now
        && cache.deployment_id.as_deref() == Some(cur_dep_id)
        && let Ok(deps) = api.list_deployments(&app.id).await
        && let Some(cur) = deps.into_iter().find(|d| d.id == cur_dep_id)
    {
        return Ok(UpSummary {
            mode: "noop".into(),
            app: app.clone(),
            deployment: cur,
            total_assets: scanned.len(),
            uploaded_assets: 0,
            cached_assets: scanned.len(),
            uploaded_bytes_compressed: 0,
        });
    }

    let mut by_hash: HashMap<String, &ScannedFile> = HashMap::new();
    for f in &scanned {
        by_hash.entry(f.sha256.clone()).or_insert(f);
    }
    let unique_hashes: Vec<String> = by_hash.keys().cloned().collect();
    let check = api.check_blobs(&unique_hashes).await?;
    let total_assets = unique_hashes.len();
    let cached_assets = check.present.len();
    let uploaded_assets = check.missing.len();

    let mut compressed_bytes = 0u64;
    if check.missing.is_empty() {
        on_status(&format!(
            "All {total_assets} file(s) already cached on server (0 B delta)"
        ));
    } else {
        on_status(&format!(
            "Packing {uploaded_assets} changed file(s) ({cached_assets} cached) into zstd delta tarball"
        ));
        let missing_files: Vec<(String, PathBuf)> = check
            .missing
            .iter()
            .filter_map(|sha| {
                by_hash
                    .get(sha)
                    .map(|sf| (sha.clone(), sf.abs_path.clone()))
            })
            .collect();
        let raw_size: u64 = check
            .missing
            .iter()
            .filter_map(|sha| by_hash.get(sha))
            .map(|sf| sf.size)
            .sum();
        let (tmp_delta, comp_len) = tokio::task::spawn_blocking(
            move || -> anyhow::Result<(tempfile::NamedTempFile, u64)> {
                let tmp = tempfile::NamedTempFile::new().context("creating temp delta archive")?;
                let dst = tmp.reopen()?;
                let mut enc = zstd::stream::write::Encoder::new(dst, 3)
                    .context("initializing zstd encoder for delta tarball")?;
                enable_zstd_workers(&mut enc, raw_size)
                    .context("starting zstd workers for delta tarball")?;
                {
                    let mut builder = tar::Builder::new(&mut enc);
                    for (sha, abs_path) in &missing_files {
                        let mut f = File::open(abs_path)
                            .with_context(|| format!("opening {}", abs_path.display()))?;
                        let meta = f.metadata()?;
                        let mut hdr = tar::Header::new_gnu();
                        hdr.set_size(meta.len());
                        hdr.set_mode(0o644);
                        hdr.set_cksum();
                        builder.append_data(&mut hdr, sha, &mut f)?;
                    }
                    builder.finish()?;
                }
                enc.finish().context("finishing delta zstd stream")?;
                let len = std::fs::metadata(tmp.path())?.len();
                Ok((tmp, len))
            },
        )
        .await
        .context("packing delta tarball")??;

        compressed_bytes = comp_len;
        on_status(&format!(
            "Uploading delta ({} zstd)",
            crate::output::bytes(compressed_bytes)
        ));
        let pb = make_upload_progress_bar("Uploading delta", compressed_bytes);
        let pb_cb = pb.clone();
        let res = api
            .upload_blob_batch_file_with_progress(tmp_delta.path(), move |sent, _| {
                if let Some(ref bar) = pb_cb {
                    bar.set_position(sent);
                }
            })
            .await;
        if let Some(bar) = pb {
            bar.finish_and_clear();
        }
        res?;
    }

    let manifest: Vec<ContextFileEntry> = scanned
        .into_iter()
        .map(|f| ContextFileEntry {
            path: f.rel_path,
            sha256: f.sha256,
            mode: f.mode,
            size: f.size,
        })
        .collect();

    on_status("Triggering remote build and zero-downtime swap");
    let deployment = api
        .deploy_local_source(
            &app.id,
            &LocalSourceDeployRequest {
                files: manifest,
                dockerfile: dockerfile.map(str::to_owned),
                label: Some(label.to_string()),
            },
        )
        .await?;

    let _ = link::save_build_cache(
        dir,
        api.base(),
        &app.id,
        &link::LocalBuildCache {
            tree_sha: tree_hash,
            spec_hash: spec_hash_now,
            deployment_id: Some(deployment.id.clone()),
            updated_at: hoplet_api::timestamp(time::OffsetDateTime::now_utc()),
        },
    );

    Ok(UpSummary {
        mode: "remote-source".into(),
        app: app.clone(),
        deployment,
        total_assets,
        uploaded_assets,
        cached_assets,
        uploaded_bytes_compressed: compressed_bytes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scan_context_respects_gitignore_and_dockerignore_and_skips_git() {
        let dir = tempfile::tempdir().unwrap();
        // Initialize a `.git` folder so `ignore` crate activates `.gitignore` rules.
        std::fs::create_dir(dir.path().join(".git")).unwrap();
        std::fs::write(dir.path().join(".git/config"), "secret").unwrap();
        std::fs::write(dir.path().join(".gitignore"), "target/\n*.log\n").unwrap();
        std::fs::write(dir.path().join(".dockerignore"), "docs/\n").unwrap();
        std::fs::write(dir.path().join("Dockerfile"), "FROM scratch\n").unwrap();
        std::fs::create_dir_all(dir.path().join("target/debug")).unwrap();
        std::fs::write(dir.path().join("target/debug/bin"), "ignored").unwrap();
        std::fs::write(dir.path().join("app.log"), "ignored").unwrap();
        std::fs::create_dir_all(dir.path().join("docs")).unwrap();
        std::fs::write(dir.path().join("docs/guide.md"), "ignored").unwrap();
        std::fs::create_dir_all(dir.path().join("src")).unwrap();
        std::fs::write(dir.path().join("src/main.rs"), "fn main() {}").unwrap();

        let files = scan_context(dir.path(), None).unwrap();
        let names: Vec<&str> = files.iter().map(|f| f.rel_path.as_str()).collect();
        assert!(names.contains(&"Dockerfile"));
        assert!(names.contains(&"src/main.rs"));
        assert!(!names.iter().any(|n| n.starts_with(".git/")));
        assert!(!names.iter().any(|n| n.starts_with("target/")));
        assert!(!names.iter().any(|n| n.ends_with(".log")));
        assert!(!names.iter().any(|n| n.starts_with("docs/")));
    }

    #[test]
    fn elf_validation_accepts_elf_and_rejects_text() {
        let dir = tempfile::tempdir().unwrap();
        let elf = dir.path().join("app");
        let mut bytes = vec![0u8; 64];
        bytes[0..4].copy_from_slice(b"\x7fELF");
        std::fs::write(&elf, &bytes).unwrap();
        assert!(validate_local_elf(&elf).is_ok());

        let txt = dir.path().join("script.sh");
        std::fs::write(&txt, "#!/bin/sh\n").unwrap();
        assert!(validate_local_elf(&txt).is_err());
    }

    #[test]
    fn scan_context_keeps_nested_target_and_skips_top_level_target() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("target/debug")).unwrap();
        std::fs::write(dir.path().join("target/debug/bin"), "ignored").unwrap();
        std::fs::create_dir_all(dir.path().join("src/target")).unwrap();
        std::fs::write(dir.path().join("src/target/helper.txt"), "tracked source").unwrap();
        std::fs::write(dir.path().join("Dockerfile"), "FROM scratch\n").unwrap();

        let (files, skipped) = scan_context_with_notes(dir.path(), None).unwrap();
        let names: Vec<&str> = files.iter().map(|f| f.rel_path.as_str()).collect();
        assert!(
            names.contains(&"src/target/helper.txt"),
            "nested src/target must be kept: {names:?}"
        );
        assert!(
            !names.iter().any(|n| n.starts_with("target/")),
            "top-level target must be skipped"
        );
        assert_eq!(skipped, vec!["target".to_string()]);
    }

    #[test]
    fn inspect_local_elf_arch_decodes_amd64_and_arm64() {
        let dir = tempfile::tempdir().unwrap();
        for (name, machine, expected) in [
            ("amd64", 62u16, Some("amd64")),
            ("arm64", 183u16, Some("arm64")),
        ] {
            let p = dir.path().join(name);
            let mut bytes = vec![0u8; 64];
            bytes[0..4].copy_from_slice(b"\x7fELF");
            bytes[4] = 2;
            bytes[5] = 1;
            bytes[18..20].copy_from_slice(&machine.to_le_bytes());
            std::fs::write(&p, &bytes).unwrap();
            assert_eq!(inspect_local_elf_arch(&p).unwrap(), expected);
        }
    }
}
