//! Portable full-server snapshot export, inspection, and cross-server restore.
//!
//! Snapshots are self-contained zstd-compressed tar archives (`manifest.json`,
//! `media/*`, `databases/*`), optionally wrapped in a passphrase-encrypted
//! `HOPSNAP1` AEAD envelope (Argon2id + XChaCha20-Poly1305).
//!
//! Because every Hoplet server has its own `master.key`, secrets (app env vars,
//! webhook secrets, database passwords, alert URLs/secrets, GitHub App keys)
//! are decrypted under the source server's `Vault` during export and freshly
//! re-encrypted under the target server's `Vault` during restore.

use std::{
    collections::{HashMap, HashSet},
    fs,
    io::{BufReader, BufWriter, Read, Write},
    path::{Path, PathBuf},
    time::Duration,
};

use anyhow::{Context, Result, anyhow, bail};
use argon2::Argon2;
use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};
use hoplet_api::{
    Access, DatabaseEngine, SnapshotAlertChannelPreview, SnapshotAppDeployOutcome,
    SnapshotAppPreview, SnapshotDatabaseDumpState, SnapshotDatabasePreview,
    SnapshotDatabaseRestoreOutcome, SnapshotExportRequest, SnapshotInspectResult,
    SnapshotProjectPreview, SnapshotRestoreMode, SnapshotRestoreOptions, SnapshotRestoreReport,
    SnapshotTargetResource, SourceKind, TlsMode,
};
use serde::{Deserialize, Serialize};
use sqlx::Row;

use crate::{
    backups,
    crypto::{BACKUP_CHUNK_SIZE, BACKUP_MAGIC, Vault, random_token},
    databases, deploy, proxy,
    routes::org::{MEDIA_PREFIX, media_id_from_url},
    state::{AppState, new_id, now},
};

pub const SNAPSHOT_FORMAT_VERSION: u32 = 1;
pub const SNAPSHOT_ENC_MAGIC: &[u8; 8] = b"HOPSNAP1";
const ENC_FLAG_PASSPHRASE: u8 = 0x01;
const ENC_FLAG_PASSPHRASE_CHUNKED: u8 = 0x02;
const ENC_SALT_LEN: usize = 16;
const ENC_NONCE_LEN: usize = 24;
const ENC_STREAM_NONCE_BASE_LEN: usize = 16;
const ENC_CHUNK_SIZE: usize = 64 * 1024;
#[cfg(test)]
const ENC_HEADER_LEN: usize = 8 + 1 + ENC_SALT_LEN + ENC_NONCE_LEN;
const MAX_MANIFEST_BYTES: u64 = 16 * 1024 * 1024;
const MAX_TRACKED_RESTORES: usize = 32;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotManifest {
    pub format_version: u32,
    pub created_at: String,
    pub hoplet_version: String,
    #[serde(default)]
    pub source_url: Option<String>,
    pub org: SnapshotOrg,
    #[serde(default)]
    pub media: Vec<SnapshotMedia>,
    #[serde(default)]
    pub projects: Vec<SnapshotProject>,
    #[serde(default)]
    pub project_secrets: Vec<SnapshotProjectSecret>,
    #[serde(default)]
    pub apps: Vec<SnapshotApp>,
    #[serde(default)]
    pub databases: Vec<SnapshotDatabase>,
    #[serde(default)]
    pub alert_channels: Vec<SnapshotAlertChannel>,
    #[serde(default)]
    pub github_app: Option<SnapshotGithubApp>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotOrg {
    pub name: String,
    pub slug: String,
    pub logo_media_id: Option<String>,
    pub logo_external_url: Option<String>,
    pub accent_color: String,
    pub env_label: Option<String>,
    pub env_color: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotMedia {
    pub id: String,
    pub content_type: String,
    pub is_public: bool,
    pub archive_path: String,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotProject {
    pub name: String,
    pub slug: String,
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotProjectSecret {
    pub project_slug: String,
    pub path: String,
    pub value: String,
    pub version: i64,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotApp {
    pub project_slug: String,
    pub name: String,
    pub slug: String,
    pub source_kind: SourceKind,
    #[serde(default)]
    pub build_type: hoplet_api::BuildType,
    pub image: Option<String>,
    pub git_url: Option<String>,
    pub git_branch: Option<String>,
    pub dockerfile_path: String,
    #[serde(default = "default_snapshot_compose_path")]
    pub compose_path: String,
    #[serde(default)]
    pub compose_service: Option<String>,
    pub port: u16,
    pub memory_mb: Option<u32>,
    pub cpu_millis: Option<u32>,
    pub health_path: Option<String>,
    pub auto_deploy: bool,
    pub was_running: bool,
    pub webhook_secret: String,
    #[serde(default)]
    pub command: Option<String>,
    #[serde(default)]
    pub entrypoint: Option<String>,
    #[serde(default)]
    pub extra_networks: Option<String>,
    #[serde(default)]
    pub service_kind: Option<String>,
    #[serde(default)]
    pub build_cmd: Option<String>,
    #[serde(default)]
    pub start_cmd: Option<String>,
    #[serde(default)]
    pub release_cmd: Option<String>,
    #[serde(default)]
    pub static_config_json: Option<String>,
    #[serde(default)]
    pub volumes: Vec<SnapshotAppVolume>,
    #[serde(default)]
    pub domains: Vec<SnapshotDomain>,
    #[serde(default)]
    pub env: Vec<SnapshotEnvVar>,
}

fn default_snapshot_compose_path() -> String {
    crate::compose::DEFAULT_COMPOSE_FILE.to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotAppVolume {
    pub mount_path: String,
    pub kind: String,
    pub read_only: bool,
    pub owned: bool,
}

fn default_snapshot_domain_path() -> String {
    "/".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotDomain {
    pub host: String,
    pub tls_mode: TlsMode,
    pub access: Access,
    pub port: Option<u16>,
    #[serde(default = "default_snapshot_domain_path")]
    pub path: String,
    #[serde(default)]
    pub strip_path: bool,
    #[serde(default)]
    pub internal_path: Option<String>,
    #[serde(default)]
    pub container_port: Option<u16>,
    #[serde(default)]
    pub service_name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotEnvVar {
    pub key: String,
    pub value: String,
    pub is_secret: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotDatabase {
    pub project_slug: String,
    pub name: String,
    pub slug: String,
    pub engine: DatabaseEngine,
    pub version: String,
    pub db_name: String,
    pub username: String,
    pub password: String,
    pub was_running: bool,
    pub dump_archive_path: Option<String>,
    pub dump_size_bytes: Option<u64>,
    pub dump_error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotAlertChannel {
    pub name: String,
    pub url: String,
    pub url_host: String,
    pub signing_secret: String,
    pub events_raw: String,
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotGithubApp {
    pub app_id: i64,
    pub slug: String,
    pub name: String,
    pub html_url: String,
    pub owner: String,
    pub client_id: String,
    pub client_secret: String,
    pub webhook_secret: String,
    pub private_key: String,
}

pub struct ExportedSnapshot {
    pub archive_path: PathBuf,
    pub filename: String,
    pub encrypted: bool,
    pub size_bytes: u64,
    pub _temp_dir: tempfile::TempDir,
}

fn derive_passphrase_key(passphrase: &str, salt: &[u8; ENC_SALT_LEN]) -> Result<[u8; 32]> {
    let mut key = [0u8; 32];
    Argon2::default()
        .hash_password_into(passphrase.as_bytes(), salt, &mut key)
        .map_err(|e| anyhow!("deriving snapshot encryption key: {e}"))?;
    Ok(key)
}

#[cfg(test)]
fn encrypt_snapshot_bytes(plain: &[u8], passphrase: &str) -> Result<Vec<u8>> {
    let mut salt = [0u8; ENC_SALT_LEN];
    let mut nonce = [0u8; ENC_NONCE_LEN];
    rand::fill(&mut salt[..]);
    rand::fill(&mut nonce[..]);
    let key = derive_passphrase_key(passphrase, &salt)?;
    let cipher = XChaCha20Poly1305::new_from_slice(&key).map_err(|_| anyhow!("bad key"))?;
    let mut aad = Vec::with_capacity(9 + ENC_SALT_LEN);
    aad.extend_from_slice(SNAPSHOT_ENC_MAGIC);
    aad.push(ENC_FLAG_PASSPHRASE);
    aad.extend_from_slice(&salt);
    let ct = cipher
        .encrypt(
            &XNonce::from(nonce),
            Payload {
                msg: plain,
                aad: &aad,
            },
        )
        .map_err(|_| anyhow!("encrypting snapshot archive failed"))?;
    let mut out = Vec::with_capacity(ENC_HEADER_LEN + ct.len());
    out.extend_from_slice(SNAPSHOT_ENC_MAGIC);
    out.push(ENC_FLAG_PASSPHRASE);
    out.extend_from_slice(&salt);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Encrypts `src_path` to `dest_path` using streaming chunked XChaCha20-Poly1305
/// (`HOPSNAP1` || `0x02` || 16B salt || 16B nonce_base || frames `[u32 ct_len][u8 is_final][ct]`)
/// so large archives never need to be buffered into memory.
pub fn encrypt_snapshot_file_streaming(
    src_path: &Path,
    dest_path: &Path,
    passphrase: &str,
) -> Result<()> {
    let mut salt = [0u8; ENC_SALT_LEN];
    let mut nonce_base = [0u8; ENC_STREAM_NONCE_BASE_LEN];
    rand::fill(&mut salt[..]);
    rand::fill(&mut nonce_base[..]);
    let key = derive_passphrase_key(passphrase, &salt)?;
    let cipher = XChaCha20Poly1305::new_from_slice(&key).map_err(|_| anyhow!("bad key"))?;

    let src =
        fs::File::open(src_path).with_context(|| format!("opening {}", src_path.display()))?;
    let mut reader = BufReader::with_capacity(ENC_CHUNK_SIZE * 2, src);
    let dst =
        fs::File::create(dest_path).with_context(|| format!("creating {}", dest_path.display()))?;
    let mut writer = BufWriter::with_capacity(ENC_CHUNK_SIZE * 2, dst);

    writer.write_all(SNAPSHOT_ENC_MAGIC)?;
    writer.write_all(&[ENC_FLAG_PASSPHRASE_CHUNKED])?;
    writer.write_all(&salt)?;
    writer.write_all(&nonce_base)?;

    let mut buf = vec![0u8; ENC_CHUNK_SIZE];
    let mut chunk_index: u64 = 0;
    let mut aad = Vec::with_capacity(9 + ENC_SALT_LEN + 9);
    loop {
        let mut filled = 0usize;
        while filled < buf.len() {
            let n = reader.read(&mut buf[filled..])?;
            if n == 0 {
                break;
            }
            filled += n;
        }
        let is_final = filled < buf.len();
        let mut nonce = [0u8; ENC_NONCE_LEN];
        nonce[..ENC_STREAM_NONCE_BASE_LEN].copy_from_slice(&nonce_base);
        nonce[ENC_STREAM_NONCE_BASE_LEN..].copy_from_slice(&chunk_index.to_le_bytes());

        aad.clear();
        aad.extend_from_slice(SNAPSHOT_ENC_MAGIC);
        aad.push(ENC_FLAG_PASSPHRASE_CHUNKED);
        aad.extend_from_slice(&salt);
        aad.extend_from_slice(&chunk_index.to_le_bytes());
        aad.push(u8::from(is_final));

        let ct = cipher
            .encrypt(
                &XNonce::from(nonce),
                Payload {
                    msg: &buf[..filled],
                    aad: &aad,
                },
            )
            .map_err(|_| anyhow!("encrypting snapshot archive chunk failed"))?;
        let ct_len = u32::try_from(ct.len()).context("snapshot chunk too large")?;
        writer.write_all(&ct_len.to_le_bytes())?;
        writer.write_all(&[u8::from(is_final)])?;
        writer.write_all(&ct)?;
        chunk_index += 1;
        if is_final {
            break;
        }
    }
    writer.flush()?;
    writer.into_inner()?.sync_all()?;
    Ok(())
}

pub fn is_encrypted_snapshot(path: &Path) -> Result<bool> {
    let mut f = fs::File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let mut magic = [0u8; 8];
    let n = f.read(&mut magic)?;
    Ok(n == 8 && &magic == SNAPSHOT_ENC_MAGIC)
}

fn decode_snapshot_to_tar_zst(
    src_path: &Path,
    work_dir: &Path,
    passphrase: Option<&str>,
) -> Result<(PathBuf, bool)> {
    let encrypted = is_encrypted_snapshot(src_path)?;
    if !encrypted {
        return Ok((src_path.to_path_buf(), false));
    }
    let pass = passphrase
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            anyhow!("this snapshot is passphrase-encrypted; enter the passphrase to open it")
        })?;

    let src =
        fs::File::open(src_path).with_context(|| format!("opening {}", src_path.display()))?;
    let mut reader = BufReader::with_capacity(ENC_CHUNK_SIZE * 2, src);
    let mut prefix = [0u8; 9];
    reader
        .read_exact(&mut prefix)
        .map_err(|_| anyhow!("snapshot file is truncated"))?;
    let flag = prefix[8];
    let dec_path = work_dir.join("decrypted.tar.zst");

    match flag {
        ENC_FLAG_PASSPHRASE => {
            let mut salt = [0u8; ENC_SALT_LEN];
            let mut nonce = [0u8; ENC_NONCE_LEN];
            reader
                .read_exact(&mut salt)
                .map_err(|_| anyhow!("snapshot file is truncated"))?;
            reader
                .read_exact(&mut nonce)
                .map_err(|_| anyhow!("snapshot file is truncated"))?;
            let mut ct = Vec::new();
            reader.read_to_end(&mut ct)?;
            if ct.is_empty() {
                bail!("snapshot file is truncated");
            }
            let key = derive_passphrase_key(pass, &salt)?;
            let cipher = XChaCha20Poly1305::new_from_slice(&key).map_err(|_| anyhow!("bad key"))?;
            let mut aad = Vec::with_capacity(9 + ENC_SALT_LEN);
            aad.extend_from_slice(SNAPSHOT_ENC_MAGIC);
            aad.push(ENC_FLAG_PASSPHRASE);
            aad.extend_from_slice(&salt);
            let plain = cipher
                .decrypt(
                    &XNonce::from(nonce),
                    Payload {
                        msg: &ct,
                        aad: &aad,
                    },
                )
                .map_err(|_| anyhow!("wrong passphrase or corrupted snapshot file"))?;
            fs::write(&dec_path, plain)?;
            Ok((dec_path, true))
        }
        ENC_FLAG_PASSPHRASE_CHUNKED => {
            let mut salt = [0u8; ENC_SALT_LEN];
            let mut nonce_base = [0u8; ENC_STREAM_NONCE_BASE_LEN];
            reader
                .read_exact(&mut salt)
                .map_err(|_| anyhow!("snapshot file is truncated"))?;
            reader
                .read_exact(&mut nonce_base)
                .map_err(|_| anyhow!("snapshot file is truncated"))?;
            let key = derive_passphrase_key(pass, &salt)?;
            let cipher = XChaCha20Poly1305::new_from_slice(&key).map_err(|_| anyhow!("bad key"))?;

            let dst = fs::File::create(&dec_path)?;
            let mut writer = BufWriter::with_capacity(ENC_CHUNK_SIZE * 2, dst);
            let mut chunk_index: u64 = 0;
            let mut ct = Vec::with_capacity(ENC_CHUNK_SIZE + 16);
            let mut aad = Vec::with_capacity(9 + ENC_SALT_LEN + 9);

            loop {
                let mut frame_hdr = [0u8; 5];
                reader
                    .read_exact(&mut frame_hdr)
                    .map_err(|_| anyhow!("snapshot file is truncated"))?;
                let ct_len =
                    u32::from_le_bytes([frame_hdr[0], frame_hdr[1], frame_hdr[2], frame_hdr[3]])
                        as usize;
                if ct_len > ENC_CHUNK_SIZE + 64 {
                    bail!("corrupted snapshot file (invalid chunk length)");
                }
                let is_final = match frame_hdr[4] {
                    0 => false,
                    1 => true,
                    _ => bail!("corrupted snapshot file (invalid frame flag)"),
                };
                ct.resize(ct_len, 0);
                reader
                    .read_exact(&mut ct)
                    .map_err(|_| anyhow!("snapshot file is truncated"))?;

                let mut nonce = [0u8; ENC_NONCE_LEN];
                nonce[..ENC_STREAM_NONCE_BASE_LEN].copy_from_slice(&nonce_base);
                nonce[ENC_STREAM_NONCE_BASE_LEN..].copy_from_slice(&chunk_index.to_le_bytes());

                aad.clear();
                aad.extend_from_slice(SNAPSHOT_ENC_MAGIC);
                aad.push(ENC_FLAG_PASSPHRASE_CHUNKED);
                aad.extend_from_slice(&salt);
                aad.extend_from_slice(&chunk_index.to_le_bytes());
                aad.push(u8::from(is_final));

                let plain = cipher
                    .decrypt(
                        &XNonce::from(nonce),
                        Payload {
                            msg: &ct,
                            aad: &aad,
                        },
                    )
                    .map_err(|_| anyhow!("wrong passphrase or corrupted snapshot file"))?;
                if !plain.is_empty() {
                    writer.write_all(&plain)?;
                }
                chunk_index += 1;
                if is_final {
                    let mut trailing = [0u8; 1];
                    if reader.read(&mut trailing)? > 0 {
                        bail!("corrupted snapshot file (unexpected trailing data)");
                    }
                    break;
                }
            }
            writer.flush()?;
            Ok((dec_path, true))
        }
        _ => bail!("unsupported snapshot encryption format"),
    }
}

fn safe_archive_entry_path(raw: &Path) -> Result<PathBuf> {
    let mut clean = PathBuf::new();
    for comp in raw.components() {
        match comp {
            std::path::Component::Normal(p) => clean.push(p),
            std::path::Component::CurDir => {}
            _ => bail!("invalid path in snapshot archive: {}", raw.display()),
        }
    }
    if clean.as_os_str().is_empty() {
        bail!("empty path in snapshot archive");
    }
    Ok(clean)
}

fn extract_snapshot_archive(
    src_path: &Path,
    extract_dir: &Path,
    passphrase: Option<&str>,
) -> Result<(SnapshotManifest, bool)> {
    let (tar_zst_path, encrypted) = decode_snapshot_to_tar_zst(src_path, extract_dir, passphrase)?;
    let file = fs::File::open(&tar_zst_path)
        .with_context(|| format!("opening {}", tar_zst_path.display()))?;
    let decoder = zstd::Decoder::new(file).context("snapshot is not a valid zstd archive")?;
    let mut archive = tar::Archive::new(decoder);

    let unpacked = extract_dir.join("unpacked");
    fs::create_dir_all(&unpacked)?;

    for entry in archive.entries().context("reading snapshot tar entries")? {
        let mut entry = entry.context("reading snapshot tar entry")?;
        let rel = safe_archive_entry_path(&entry.path().context("reading entry path")?)?;
        if !entry.header().entry_type().is_file() {
            continue;
        }
        let dest = unpacked.join(&rel);
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)?;
        }
        entry.unpack(&dest)?;
    }

    let manifest_path = unpacked.join("manifest.json");
    let meta = fs::metadata(&manifest_path).context("snapshot archive is missing manifest.json")?;
    if meta.len() > MAX_MANIFEST_BYTES {
        bail!("snapshot manifest exceeds size limit");
    }
    let manifest_raw = fs::read_to_string(&manifest_path).context("reading manifest.json")?;
    let manifest: SnapshotManifest =
        serde_json::from_str(&manifest_raw).context("parsing snapshot manifest.json")?;
    if manifest.format_version > SNAPSHOT_FORMAT_VERSION {
        bail!(
            "snapshot format v{} is newer than this Hoplet server supports (v{SNAPSHOT_FORMAT_VERSION})",
            manifest.format_version
        );
    }
    Ok((manifest, encrypted))
}

/// Export a complete, portable snapshot archive of `org_id`.
pub async fn export_snapshot(
    state: &AppState,
    org_id: &str,
    req: &SnapshotExportRequest,
) -> Result<ExportedSnapshot> {
    let tmp_dir = tempfile::tempdir().context("creating snapshot staging directory")?;
    let dumps_dir = tmp_dir.path().join("dumps");
    fs::create_dir_all(&dumps_dir)?;

    let org_row = sqlx::query(
        "SELECT name, slug, logo_url, accent_color, env_label, env_color
           FROM organizations WHERE id = ?",
    )
    .bind(org_id)
    .fetch_one(&state.db)
    .await
    .context("loading organization")?;
    let org_slug: String = org_row.get("slug");
    let logo_url: Option<String> = org_row.get("logo_url");
    let logo_media_id = logo_url
        .as_deref()
        .and_then(media_id_from_url)
        .map(str::to_owned);
    let logo_external_url = logo_url
        .as_deref()
        .filter(|u| !u.starts_with(MEDIA_PREFIX))
        .map(str::to_owned);

    let org = SnapshotOrg {
        name: org_row.get("name"),
        slug: org_slug.clone(),
        logo_media_id,
        logo_external_url,
        accent_color: org_row.get("accent_color"),
        env_label: org_row.get("env_label"),
        env_color: org_row.get("env_color"),
    };

    // Media blobs (org logos, uploaded images)
    let media_rows = sqlx::query(
        "SELECT id, content_type, data, is_public FROM media WHERE org_id = ? ORDER BY created_at",
    )
    .bind(org_id)
    .fetch_all(&state.db)
    .await?;
    let mut media_entries = Vec::with_capacity(media_rows.len());
    let mut media_blobs: Vec<(String, Vec<u8>)> = Vec::with_capacity(media_rows.len());
    for r in media_rows {
        let id: String = r.get("id");
        let content_type: String = r.get("content_type");
        let data: Vec<u8> = r.get("data");
        let is_public = r.get::<i64, _>("is_public") != 0;
        let archive_path = format!("media/{id}");
        media_entries.push(SnapshotMedia {
            id,
            content_type,
            is_public,
            archive_path: archive_path.clone(),
            size_bytes: data.len() as u64,
        });
        media_blobs.push((archive_path, data));
    }

    // Projects
    let project_rows = sqlx::query(
        "SELECT id, name, slug, description FROM projects WHERE org_id = ? ORDER BY created_at",
    )
    .bind(org_id)
    .fetch_all(&state.db)
    .await?;
    let mut project_slug_by_id: HashMap<String, String> = HashMap::new();
    let mut projects = Vec::with_capacity(project_rows.len());
    for r in project_rows {
        let id: String = r.get("id");
        let slug: String = r.get("slug");
        project_slug_by_id.insert(id, slug.clone());
        projects.push(SnapshotProject {
            name: r.get("name"),
            slug,
            description: r.get("description"),
        });
    }

    // Project Vault secrets (decrypted for cross-server portability)
    let project_secret_rows = sqlx::query(
        "SELECT ps.project_id, ps.path, ps.value_enc, ps.version, ps.updated_at
           FROM project_secrets ps
           JOIN projects p ON p.id = ps.project_id
          WHERE p.org_id = ?
          ORDER BY p.slug, ps.path",
    )
    .bind(org_id)
    .fetch_all(&state.db)
    .await?;
    let mut project_secrets = Vec::with_capacity(project_secret_rows.len());
    for r in project_secret_rows {
        let project_id: String = r.get("project_id");
        let Some(project_slug) = project_slug_by_id.get(&project_id).cloned() else {
            continue;
        };
        let path: String = r.get("path");
        let enc: String = r.get("value_enc");
        let value = state.vault.decrypt(&enc).with_context(|| {
            format!("decrypting project vault secret {project_slug}/vault:{path}")
        })?;
        project_secrets.push(SnapshotProjectSecret {
            project_slug,
            path,
            value,
            version: r.get("version"),
            updated_at: r.get("updated_at"),
        });
    }

    // Apps + env vars + domains + volumes
    let app_rows = sqlx::query(
        "SELECT id, project_id, name, slug, source_kind, build_type, image, git_url, git_branch,
                dockerfile_path, compose_path, compose_service, port, memory_mb, cpu_millis, health_path, status,
                webhook_secret, auto_deploy, command, entrypoint, extra_networks,
                service_kind, build_cmd, start_cmd, release_cmd, static_config_json
           FROM apps WHERE org_id = ? ORDER BY created_at",
    )
    .bind(org_id)
    .fetch_all(&state.db)
    .await?;

    let mut apps = Vec::with_capacity(app_rows.len());
    for r in app_rows {
        let app_id: String = r.get("id");
        let project_id: String = r.get("project_id");
        let Some(project_slug) = project_slug_by_id.get(&project_id).cloned() else {
            continue;
        };
        let source_kind =
            SourceKind::parse(r.get::<&str, _>("source_kind")).unwrap_or(SourceKind::Image);
        let webhook_raw: String = r.get("webhook_secret");
        let webhook_secret = state.vault.decrypt(&webhook_raw).unwrap_or(webhook_raw);
        let status: String = r.get("status");

        let vol_rows = sqlx::query(
            "SELECT mount_path, kind, read_only, owned FROM app_volumes WHERE app_id = ? ORDER BY mount_path",
        )
        .bind(&app_id)
        .fetch_all(&state.db)
        .await?;
        let volumes = vol_rows
            .into_iter()
            .map(|vr| SnapshotAppVolume {
                mount_path: vr.get("mount_path"),
                kind: vr.get("kind"),
                read_only: vr.get::<i64, _>("read_only") != 0,
                owned: vr.get::<i64, _>("owned") != 0,
            })
            .collect();

        let dom_rows = sqlx::query(
            "SELECT host, tls_mode, access, port, path, strip_path, internal_path, container_port, service_name
               FROM domains WHERE app_id = ? ORDER BY host, path",
        )
        .bind(&app_id)
        .fetch_all(&state.db)
        .await?;
        let domains = dom_rows
            .into_iter()
            .map(|dr| SnapshotDomain {
                host: dr.get("host"),
                tls_mode: TlsMode::parse(dr.get("tls_mode")).unwrap_or(TlsMode::Auto),
                access: Access::parse(dr.get("access")).unwrap_or(Access::Public),
                port: dr
                    .get::<Option<i64>, _>("port")
                    .and_then(|p| u16::try_from(p).ok()),
                path: dr.get("path"),
                strip_path: dr.get::<i64, _>("strip_path") != 0,
                internal_path: dr.get("internal_path"),
                container_port: dr
                    .get::<Option<i64>, _>("container_port")
                    .and_then(|p| u16::try_from(p).ok()),
                service_name: dr.get("service_name"),
            })
            .collect();

        let env_rows = sqlx::query(
            "SELECT key, value_enc, is_secret FROM env_vars WHERE app_id = ? ORDER BY key",
        )
        .bind(&app_id)
        .fetch_all(&state.db)
        .await?;
        let mut env = Vec::with_capacity(env_rows.len());
        for er in env_rows {
            let enc: String = er.get("value_enc");
            let val = state
                .vault
                .decrypt(&enc)
                .with_context(|| format!("decrypting env var {}", er.get::<String, _>("key")))?;
            env.push(SnapshotEnvVar {
                key: er.get("key"),
                value: val,
                is_secret: er.get::<i64, _>("is_secret") != 0,
            });
        }

        apps.push(SnapshotApp {
            project_slug,
            name: r.get("name"),
            slug: r.get("slug"),
            source_kind,
            build_type: hoplet_api::BuildType::parse(r.get::<String, _>("build_type").as_str())
                .unwrap_or_default(),
            image: r.get("image"),
            git_url: r.get("git_url"),
            git_branch: r.get("git_branch"),
            dockerfile_path: r.get("dockerfile_path"),
            compose_path: r.get("compose_path"),
            compose_service: r.get("compose_service"),
            port: u16::try_from(r.get::<i64, _>("port")).unwrap_or(80),
            memory_mb: r
                .get::<Option<i64>, _>("memory_mb")
                .and_then(|v| u32::try_from(v).ok()),
            cpu_millis: r
                .get::<Option<i64>, _>("cpu_millis")
                .and_then(|v| u32::try_from(v).ok()),
            health_path: r.get("health_path"),
            auto_deploy: r.get::<i64, _>("auto_deploy") != 0,
            was_running: status == "running",
            webhook_secret,
            command: r.get("command"),
            entrypoint: r.get("entrypoint"),
            extra_networks: r.get("extra_networks"),
            service_kind: r.try_get("service_kind").ok(),
            build_cmd: r.try_get("build_cmd").ok().flatten(),
            start_cmd: r.try_get("start_cmd").ok().flatten(),
            release_cmd: r.try_get("release_cmd").ok().flatten(),
            static_config_json: r.try_get("static_config_json").ok().flatten(),
            volumes,
            domains,
            env,
        });
    }

    // Databases + live dumps (or latest ok backup fallback if stopped)
    let db_rows = sqlx::query(
        "SELECT id, project_id, name, slug, engine, version, db_name, username, password_enc, status
           FROM databases WHERE org_id = ? ORDER BY created_at",
    )
    .bind(org_id)
    .fetch_all(&state.db)
    .await?;

    let mut dbs = Vec::with_capacity(db_rows.len());
    let mut dump_files: Vec<(String, PathBuf)> = Vec::new();
    for r in db_rows {
        let db_id: String = r.get("id");
        let project_id: String = r.get("project_id");
        let Some(project_slug) = project_slug_by_id.get(&project_id).cloned() else {
            continue;
        };
        let slug: String = r.get("slug");
        let engine = DatabaseEngine::parse(r.get("engine"))
            .ok_or_else(|| anyhow!("unknown database engine"))?;
        let password = state
            .vault
            .decrypt(&r.get::<String, _>("password_enc"))
            .context("decrypting database password")?;
        let status: String = r.get("status");
        let was_running = status == "running";

        let mut dump_archive_path = None;
        let mut dump_size_bytes = None;
        let mut dump_error = None;

        if req.include_database_dumps {
            let stem = format!("{project_slug}__{slug}");
            if was_running {
                match backups::dump_plaintext_to_file(state, &db_id, &dumps_dir, &stem).await {
                    Ok((path, ext, sz)) => {
                        let arch = format!("databases/{stem}.{ext}");
                        dump_archive_path = Some(arch.clone());
                        dump_size_bytes = Some(sz);
                        dump_files.push((arch, path));
                    }
                    Err(e) => {
                        dump_error = Some(format!("{e:#}"));
                    }
                }
            } else {
                // If stopped, try reusing the latest successful on-disk backup.
                let latest_backup: Option<String> = sqlx::query_scalar(
                    "SELECT path FROM backups WHERE database_id = ? AND status = 'ok' AND path IS NOT NULL
                      ORDER BY created_at DESC LIMIT 1",
                )
                .bind(&db_id)
                .fetch_optional(&state.db)
                .await?
                .flatten();
                if let Some(bk_path) = latest_backup {
                    let bk_p = Path::new(&bk_path);
                    if bk_p.exists() {
                        let ext = bk_p.extension().and_then(|e| e.to_str()).unwrap_or("dump");
                        let out_p = dumps_dir.join(format!("{stem}.{ext}"));
                        match backups::open_decrypted(state.vault.clone(), bk_p).await {
                            Ok(mut reader) => {
                                let mut out_f = tokio::fs::File::create(&out_p).await?;
                                match tokio::io::copy(&mut reader, &mut out_f).await {
                                    Ok(sz) if sz > 0 => {
                                        let arch = format!("databases/{stem}.{ext}");
                                        dump_archive_path = Some(arch.clone());
                                        dump_size_bytes = Some(sz);
                                        dump_files.push((arch, out_p));
                                    }
                                    Ok(_) => {
                                        let _ = tokio::fs::remove_file(&out_p).await;
                                        dump_error = Some(
                                            "Database was stopped and latest backup was empty"
                                                .into(),
                                        );
                                    }
                                    Err(e) => {
                                        let _ = tokio::fs::remove_file(&out_p).await;
                                        dump_error = Some(format!("decrypting latest backup: {e}"));
                                    }
                                }
                            }
                            Err(e) => {
                                dump_error = Some(format!("opening latest backup: {e:#}"));
                            }
                        }
                    } else {
                        dump_error = Some("Database is stopped and has no saved backup".into());
                    }
                } else {
                    dump_error =
                        Some("Database is stopped; start it to include a live dump".into());
                }
            }
        }

        dbs.push(SnapshotDatabase {
            project_slug,
            name: r.get("name"),
            slug,
            engine,
            version: r.get("version"),
            db_name: r.get("db_name"),
            username: r.get("username"),
            password,
            was_running,
            dump_archive_path,
            dump_size_bytes,
            dump_error,
        });
    }

    // Alert channels
    let mut alert_channels = Vec::new();
    if req.include_alerts {
        let rows = sqlx::query(
            "SELECT name, url_enc, url_host, signing_secret, events, enabled
               FROM alert_channels WHERE org_id = ? ORDER BY created_at",
        )
        .bind(org_id)
        .fetch_all(&state.db)
        .await?;
        for r in rows {
            let url = state.vault.decrypt(&r.get::<String, _>("url_enc"))?;
            let sig_raw: String = r.get("signing_secret");
            let signing_secret = state.vault.decrypt(&sig_raw).unwrap_or(sig_raw);
            alert_channels.push(SnapshotAlertChannel {
                name: r.get("name"),
                url,
                url_host: r.get("url_host"),
                signing_secret,
                events_raw: r.get("events"),
                enabled: r.get::<i64, _>("enabled") != 0,
            });
        }
    }

    // Optional GitHub App
    let github_app = if req.include_github {
        sqlx::query(
            "SELECT app_id, slug, name, html_url, owner, client_id, client_secret, webhook_secret, private_key
               FROM github_apps WHERE org_id = ?",
        )
        .bind(org_id)
        .fetch_optional(&state.db)
        .await?
        .map(|r| -> Result<SnapshotGithubApp> {
            Ok(SnapshotGithubApp {
                app_id: r.get("app_id"),
                slug: r.get("slug"),
                name: r.get("name"),
                html_url: r.get("html_url"),
                owner: r.get("owner"),
                client_id: r.get("client_id"),
                client_secret: state.vault.decrypt(&r.get::<String, _>("client_secret"))?,
                webhook_secret: state.vault.decrypt(&r.get::<String, _>("webhook_secret"))?,
                private_key: state.vault.decrypt(&r.get::<String, _>("private_key"))?,
            })
        })
        .transpose()?
    } else {
        None
    };

    let manifest = SnapshotManifest {
        format_version: SNAPSHOT_FORMAT_VERSION,
        created_at: now(),
        hoplet_version: env!("CARGO_PKG_VERSION").to_owned(),
        source_url: proxy::dashboard_domain(&state.db).await?.map(|domain| {
            let scheme = if domain.tls_mode == TlsMode::Off {
                "http"
            } else {
                "https"
            };
            format!("{scheme}://{}", domain.host)
        }),
        org,
        media: media_entries,
        projects,
        project_secrets,
        apps,
        databases: dbs,
        alert_channels,
        github_app,
    };

    let manifest_bytes = serde_json::to_vec_pretty(&manifest)?;
    let passphrase = req
        .passphrase
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let encrypted = passphrase.is_some();

    let tar_zst_path = tmp_dir.path().join("snapshot.tar.zst");
    let final_path = tmp_dir.path().join(if encrypted {
        "snapshot.hoplet-snapshot.enc"
    } else {
        "snapshot.hoplet-snapshot.tar.zst"
    });
    let tar_zst_clone = tar_zst_path.clone();
    let final_clone = final_path.clone();

    tokio::task::spawn_blocking(move || -> Result<()> {
        let out_file = fs::File::create(&tar_zst_clone)?;
        let mut encoder = zstd::Encoder::new(out_file, 3)?;
        let mut raw_size: u64 = media_blobs.iter().map(|(_, d)| d.len() as u64).sum();
        for (_, disk_path) in &dump_files {
            raw_size += fs::metadata(disk_path)?.len();
        }
        // Large exports get up to two zstd workers, leaving one core free.
        if raw_size > 4 * 1024 * 1024 {
            let cores = std::thread::available_parallelism().map_or(1, |n| n.get());
            encoder.multithread(cores.saturating_sub(1).min(2) as u32)?;
        }
        let mut tar = tar::Builder::new(encoder);

        let mut hdr = tar::Header::new_gnu();
        hdr.set_size(manifest_bytes.len() as u64);
        hdr.set_mode(0o600);
        hdr.set_cksum();
        tar.append_data(&mut hdr, "manifest.json", manifest_bytes.as_slice())?;

        for (arch_path, data) in media_blobs {
            let mut mhdr = tar::Header::new_gnu();
            mhdr.set_size(data.len() as u64);
            mhdr.set_mode(0o600);
            mhdr.set_cksum();
            tar.append_data(&mut mhdr, arch_path, data.as_slice())?;
        }

        for (arch_path, disk_path) in dump_files {
            tar.append_path_with_name(&disk_path, &arch_path)?;
        }

        let encoder = tar.into_inner()?;
        let mut out_file = encoder.finish()?;
        out_file.flush()?;
        drop(out_file);

        if let Some(pass) = passphrase {
            encrypt_snapshot_file_streaming(&tar_zst_clone, &final_clone, &pass)?;
            let _ = fs::remove_file(&tar_zst_clone);
        } else {
            fs::rename(&tar_zst_clone, &final_clone)?;
        }
        Ok(())
    })
    .await
    .map_err(|e| anyhow!("snapshot packaging task failed: {e}"))??;

    let size_bytes = fs::metadata(&final_path)?.len();
    let stamp = time::OffsetDateTime::now_utc().format(time::macros::format_description!(
        "[year][month][day]-[hour][minute][second]"
    ))?;
    let ext = if encrypted {
        "hoplet-snapshot.enc"
    } else {
        "hoplet-snapshot.tar.zst"
    };
    let filename = format!("{org_slug}-snapshot-{stamp}.{ext}");

    Ok(ExportedSnapshot {
        archive_path: final_path,
        filename,
        encrypted,
        size_bytes,
        _temp_dir: tmp_dir,
    })
}

/// Inspect a snapshot archive on disk and compare against `org_id`'s current state.
pub async fn inspect_snapshot(
    state: &AppState,
    org_id: &str,
    archive_path: &Path,
    passphrase: Option<&str>,
) -> Result<SnapshotInspectResult> {
    let work_dir = tempfile::tempdir()?;
    let src = archive_path.to_path_buf();
    let work = work_dir.path().to_path_buf();
    let pass = passphrase.map(str::to_owned);
    let (manifest, encrypted) =
        tokio::task::spawn_blocking(move || extract_snapshot_archive(&src, &work, pass.as_deref()))
            .await
            .map_err(|e| anyhow!("snapshot inspect task failed: {e}"))??;

    let target_org_row = sqlx::query(
        "SELECT name, slug, logo_url, accent_color, env_label, env_color
           FROM organizations WHERE id = ?",
    )
    .bind(org_id)
    .fetch_one(&state.db)
    .await
    .context("loading target organization")?;
    let target_org_name: String = target_org_row.get("name");
    let target_org_slug: String = target_org_row.get("slug");
    let target_logo_url: Option<String> = target_org_row.get("logo_url");
    let target_accent_color: String = target_org_row.get("accent_color");
    let target_env_label: Option<String> = target_org_row.get("env_label");
    let target_env_color: Option<String> = target_org_row.get("env_color");

    let mut branding_changes = Vec::new();
    if manifest.org.name != target_org_name {
        branding_changes.push(format!(
            "Organization name: `{target_org_name}` -> `{}`",
            manifest.org.name
        ));
    }
    if manifest.org.accent_color != target_accent_color {
        branding_changes.push(format!(
            "Accent color: `{target_accent_color}` -> `{}`",
            manifest.org.accent_color
        ));
    }
    if manifest.org.env_label != target_env_label || manifest.org.env_color != target_env_color {
        let cur = target_env_label.as_deref().unwrap_or("none");
        let next = manifest.org.env_label.as_deref().unwrap_or("none");
        branding_changes.push(format!("Environment badge: `{cur}` -> `{next}`"));
    }
    let archive_has_logo =
        manifest.org.logo_media_id.is_some() || manifest.org.logo_external_url.is_some();
    if archive_has_logo {
        branding_changes.push("Organization logo will be updated from snapshot".into());
    } else if target_logo_url.is_some() {
        branding_changes.push("Organization logo will be cleared".into());
    }

    let existing_projects: Vec<(String, String, String)> =
        sqlx::query_as("SELECT id, name, slug FROM projects WHERE org_id = ? ORDER BY name")
            .bind(org_id)
            .fetch_all(&state.db)
            .await?;
    let project_id_by_slug: HashMap<String, String> = existing_projects
        .iter()
        .map(|(id, _, slug)| (slug.clone(), id.clone()))
        .collect();

    let existing_apps: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT p.slug, a.name, a.slug
           FROM apps a JOIN projects p ON p.id = a.project_id
          WHERE a.org_id = ?
          ORDER BY p.slug, a.name",
    )
    .bind(org_id)
    .fetch_all(&state.db)
    .await?;

    let existing_dbs: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT p.slug, d.name, d.slug
           FROM databases d JOIN projects p ON p.id = d.project_id
          WHERE d.org_id = ?
          ORDER BY p.slug, d.name",
    )
    .bind(org_id)
    .fetch_all(&state.db)
    .await?;

    let existing_secrets: Vec<(String, String)> = sqlx::query_as(
        "SELECT p.slug, ps.path
           FROM project_secrets ps JOIN projects p ON p.id = ps.project_id
          WHERE p.org_id = ?
          ORDER BY p.slug, ps.path",
    )
    .bind(org_id)
    .fetch_all(&state.db)
    .await?;

    let existing_alert_names: Vec<String> =
        sqlx::query_scalar("SELECT name FROM alert_channels WHERE org_id = ? ORDER BY name")
            .bind(org_id)
            .fetch_all(&state.db)
            .await?;

    let target_github_app_name: Option<String> =
        sqlx::query_scalar("SELECT name FROM github_apps WHERE org_id = ? LIMIT 1")
            .bind(org_id)
            .fetch_optional(&state.db)
            .await?;

    let mut warnings = Vec::new();

    let project_secret_count = manifest.project_secrets.len();
    let mut project_secret_conflict_paths = Vec::new();
    for ps in &manifest.project_secrets {
        if existing_secrets
            .iter()
            .any(|(slug, path)| slug == &ps.project_slug && path == &ps.path)
        {
            project_secret_conflict_paths.push(format!("{}/vault:{}", ps.project_slug, ps.path));
        }
    }
    let project_secret_conflicts = project_secret_conflict_paths.len();
    if project_secret_conflicts > 0 {
        warnings.push(format!(
            "{project_secret_conflicts} project vault secret{} already exist on target (skipped in Merge mode; overwritten in Replace mode).",
            if project_secret_conflicts == 1 { "" } else { "s" }
        ));
    }

    let archive_project_slugs: HashSet<&str> =
        manifest.projects.iter().map(|p| p.slug.as_str()).collect();
    let target_only_projects: Vec<SnapshotTargetResource> = existing_projects
        .iter()
        .filter(|(_, _, slug)| !archive_project_slugs.contains(slug.as_str()))
        .map(|(_, name, slug)| SnapshotTargetResource {
            project_slug: None,
            name: name.clone(),
            slug: slug.clone(),
        })
        .collect();

    let target_only_apps: Vec<SnapshotTargetResource> = existing_apps
        .iter()
        .filter(|(ps, name, slug)| {
            !manifest
                .apps
                .iter()
                .any(|a| &a.project_slug == ps && (&a.slug == slug || &a.name == name))
        })
        .map(|(ps, name, slug)| SnapshotTargetResource {
            project_slug: Some(ps.clone()),
            name: name.clone(),
            slug: slug.clone(),
        })
        .collect();

    let target_only_databases: Vec<SnapshotTargetResource> = existing_dbs
        .iter()
        .filter(|(ps, name, slug)| {
            !manifest
                .databases
                .iter()
                .any(|d| &d.project_slug == ps && (&d.slug == slug || &d.name == name))
        })
        .map(|(ps, name, slug)| SnapshotTargetResource {
            project_slug: Some(ps.clone()),
            name: name.clone(),
            slug: slug.clone(),
        })
        .collect();

    let alert_channels: Vec<SnapshotAlertChannelPreview> = manifest
        .alert_channels
        .iter()
        .map(|ch| SnapshotAlertChannelPreview {
            name: ch.name.clone(),
            exists_on_target: existing_alert_names
                .iter()
                .any(|existing| existing.eq_ignore_ascii_case(&ch.name)),
        })
        .collect();

    let projects = manifest
        .projects
        .iter()
        .map(|p| SnapshotProjectPreview {
            name: p.name.clone(),
            slug: p.slug.clone(),
            description: p.description.clone(),
            exists_on_target: project_id_by_slug.contains_key(&p.slug),
        })
        .collect();

    let apps = manifest
        .apps
        .iter()
        .map(|a| {
            if a.source_kind == SourceKind::Local {
                warnings.push(format!(
                    "App `{}` uses local source deploys; config, env vars, and domains will be restored, then re-push code via `hoplet up` or Local Git.",
                    a.name
                ));
            }
            let exists_on_target = existing_apps
                .iter()
                .any(|(ps, name, slug)| ps == &a.project_slug && (slug == &a.slug || name == &a.name))
                || existing_dbs
                    .iter()
                    .any(|(ps, _, slug)| ps == &a.project_slug && slug == &a.slug);
            SnapshotAppPreview {
                project_slug: a.project_slug.clone(),
                name: a.name.clone(),
                slug: a.slug.clone(),
                source_kind: a.source_kind,
                image: a.image.clone(),
                git_url: a.git_url.clone(),
                port: a.port,
                was_running: a.was_running,
                env_count: a.env.len(),
                domain_count: a.domains.len(),
                volume_count: a.volumes.len(),
                exists_on_target,
            }
        })
        .collect();

    let databases = manifest
        .databases
        .iter()
        .map(|d| {
            if d.engine == DatabaseEngine::Redis && d.dump_archive_path.is_some() {
                warnings.push(format!(
                    "Redis database `{}` includes an RDB snapshot file, but Redis in-place restore is not supported yet; credentials & container will be recreated.",
                    d.name
                ));
            } else if !d.was_running && d.dump_archive_path.is_some() && backups::restorable(d.engine)
            {
                warnings.push(format!(
                    "Database `{}/{}` was stopped at export; its archived dump will be staged as a ready backup to import after starting the database.",
                    d.project_slug, d.name
                ));
            }
            if let Some(err) = &d.dump_error {
                warnings.push(format!("Database `{}` dump note: {err}", d.name));
            }
            let exists_on_target = existing_dbs
                .iter()
                .any(|(ps, name, slug)| ps == &d.project_slug && (slug == &d.slug || name == &d.name))
                || existing_apps
                    .iter()
                    .any(|(ps, _, slug)| ps == &d.project_slug && slug == &d.slug);
            SnapshotDatabasePreview {
                project_slug: d.project_slug.clone(),
                name: d.name.clone(),
                slug: d.slug.clone(),
                engine: d.engine,
                version: d.version.clone(),
                was_running: d.was_running,
                has_dump: d.dump_archive_path.is_some(),
                dump_size_bytes: d.dump_size_bytes,
                dump_error: d.dump_error.clone(),
                exists_on_target,
            }
        })
        .collect();

    Ok(SnapshotInspectResult {
        format_version: manifest.format_version,
        encrypted,
        created_at: manifest.created_at,
        hoplet_version: manifest.hoplet_version,
        source_url: manifest.source_url,
        source_org_name: manifest.org.name,
        source_org_slug: manifest.org.slug,
        target_org_name,
        target_org_slug,
        has_logo: archive_has_logo,
        has_github_app: manifest.github_app.is_some(),
        archive_github_app_name: manifest.github_app.as_ref().map(|g| g.name.clone()),
        target_has_github_app: target_github_app_name.is_some(),
        target_github_app_name,
        branding_changes,
        media_count: manifest.media.len(),
        alert_channel_count: manifest.alert_channels.len(),
        alert_channels,
        target_alert_channel_count: existing_alert_names.len(),
        project_secret_count,
        project_secret_conflicts,
        project_secret_conflict_paths,
        projects,
        apps,
        databases,
        target_only_projects,
        target_only_apps,
        target_only_databases,
        warnings,
    })
}

fn store_restore_report(state: &AppState, org_id: &str, report: &SnapshotRestoreReport) {
    let Some(restore_id) = report.restore_id.as_deref() else {
        return;
    };
    let mut guard = state
        .caches
        .snapshot_restores
        .write()
        .unwrap_or_else(|p| p.into_inner());
    if let Some((_, existing)) = guard
        .iter_mut()
        .find(|(oid, r)| oid == org_id && r.restore_id.as_deref() == Some(restore_id))
    {
        *existing = report.clone();
        return;
    }
    while guard.len() >= MAX_TRACKED_RESTORES {
        guard.pop_front();
    }
    guard.push_back((org_id.to_owned(), report.clone()));
}

fn update_tracked_db_outcome(
    state: &AppState,
    org_id: &str,
    restore_id: &str,
    database_id: &str,
    dump_state: SnapshotDatabaseDumpState,
    error: Option<String>,
) {
    let mut guard = state
        .caches
        .snapshot_restores
        .write()
        .unwrap_or_else(|p| p.into_inner());
    let Some((_, report)) = guard
        .iter_mut()
        .find(|(oid, r)| oid == org_id && r.restore_id.as_deref() == Some(restore_id))
    else {
        return;
    };
    if let Some(outcome) = report
        .database_outcomes
        .iter_mut()
        .find(|o| o.database_id.as_deref() == Some(database_id))
    {
        outcome.dump_state = dump_state;
        outcome.error = error;
    }
}

/// Reflect an explicit backup replay in the original snapshot report so a later
/// status refresh cannot undo a manual retry in Desktop, CLI or MCP.
pub(crate) fn record_staged_replay(
    state: &AppState,
    org_id: &str,
    backup_id: &str,
    error: Option<String>,
) {
    let mut reports = state
        .caches
        .snapshot_restores
        .write()
        .unwrap_or_else(|p| p.into_inner());
    if let Some(outcome) = reports
        .iter_mut()
        .filter(|(org, _)| org == org_id)
        .flat_map(|(_, report)| &mut report.database_outcomes)
        .find(|o| o.staged_backup_id.as_deref() == Some(backup_id))
    {
        outcome.dump_state = if error.is_some() {
            SnapshotDatabaseDumpState::Failed
        } else {
            SnapshotDatabaseDumpState::Imported
        };
        outcome.error = error;
    }
}

/// Fetches the latest status of a previously initiated snapshot restore, refreshing
/// asynchronous database dump outcomes and queued app deployment states.
pub async fn get_restore_status(
    state: &AppState,
    org_id: &str,
    restore_id: &str,
) -> Result<Option<SnapshotRestoreReport>> {
    let report = {
        let guard = state
            .caches
            .snapshot_restores
            .read()
            .unwrap_or_else(|p| p.into_inner());
        guard
            .iter()
            .find(|(oid, r)| oid == org_id && r.restore_id.as_deref() == Some(restore_id))
            .map(|(_, r)| r.clone())
    };
    let Some(mut report) = report else {
        return Ok(None);
    };

    for dep in &mut report.app_deployments {
        if let Some(dep_id) = &dep.deployment_id
            && let Some((status, error)) = sqlx::query_as::<_, (String, Option<String>)>(
                "SELECT status, error FROM deployments WHERE id = ? AND org_id = ?",
            )
            .bind(dep_id)
            .bind(org_id)
            .fetch_optional(&state.db)
            .await?
        {
            dep.status = status;
            dep.error = error;
        }
    }

    report.database_dumps_succeeded = report
        .database_outcomes
        .iter()
        .filter(|o| o.dump_state == SnapshotDatabaseDumpState::Imported)
        .count();
    report.database_dumps_failed = report
        .database_outcomes
        .iter()
        .filter(|o| o.dump_state == SnapshotDatabaseDumpState::Failed)
        .count();

    report.database_dumps_unscheduled = report
        .database_outcomes
        .iter()
        .filter(|o| {
            matches!(
                o.dump_state,
                SnapshotDatabaseDumpState::StagedUnscheduled
                    | SnapshotDatabaseDumpState::UnsupportedEngine
            )
        })
        .count();
    Ok(Some(report))
}

/// Encrypts a plaintext snapshot dump file into Hoplet's standard `HOPBK1\0\0` chunked AEAD
/// backup file under `data_dir/backups/{database_id}/{backup_id}.{ext}`.
fn stage_encrypted_backup_file_sync(
    vault: &Vault,
    data_dir: &Path,
    database_id: &str,
    backup_id: &str,
    ext: &str,
    src_plaintext: &Path,
) -> Result<(PathBuf, i64)> {
    let backup_dir = data_dir.join("backups").join(database_id);
    let mut dir_builder = fs::DirBuilder::new();
    dir_builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        dir_builder.mode(0o700);
    }
    dir_builder
        .create(&backup_dir)
        .with_context(|| format!("creating {}", backup_dir.display()))?;

    let dest_path = backup_dir.join(format!("{backup_id}.{ext}"));
    let mut open_opts = fs::OpenOptions::new();
    open_opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open_opts.mode(0o600);
    }
    let dst_file = open_opts
        .open(&dest_path)
        .with_context(|| format!("creating {}", dest_path.display()))?;

    let src_file = fs::File::open(src_plaintext)
        .with_context(|| format!("opening staged dump {}", src_plaintext.display()))?;
    let mut reader = BufReader::with_capacity(BACKUP_CHUNK_SIZE * 2, src_file);
    let mut writer = BufWriter::with_capacity(BACKUP_CHUNK_SIZE * 2, dst_file);

    let mut base = [0u8; 16];
    rand::fill(&mut base[..]);
    let mut header = [0u8; 24];
    header[..8].copy_from_slice(BACKUP_MAGIC);
    header[8..].copy_from_slice(&base);
    writer.write_all(&header)?;

    let mut total: u64 = 0;
    let mut chunk_index: u64 = 0;
    let mut buf = vec![0u8; BACKUP_CHUNK_SIZE];
    let mut frame = Vec::with_capacity(5 + BACKUP_CHUNK_SIZE + 16);
    loop {
        let mut filled = 0usize;
        while filled < buf.len() {
            let n = reader.read(&mut buf[filled..])?;
            if n == 0 {
                break;
            }
            filled += n;
        }
        let is_final = filled < buf.len();
        let ct = vault.encrypt_chunk(&base, chunk_index, is_final, &buf[..filled])?;
        let ct_len = u32::try_from(ct.len()).context("backup chunk too large")?;
        frame.clear();
        frame.extend_from_slice(&ct_len.to_le_bytes());
        frame.push(u8::from(is_final));
        frame.extend_from_slice(&ct);
        writer.write_all(&frame)?;
        total = total.saturating_add(filled as u64);
        chunk_index += 1;
        if is_final {
            break;
        }
    }
    writer.flush()?;
    writer.into_inner()?.sync_all()?;
    Ok((dest_path, i64::try_from(total).unwrap_or(i64::MAX)))
}

struct StagedMedia {
    old_id: String,
    new_id: String,
    content_type: String,
    is_public: bool,
    bytes: Vec<u8>,
}

struct StagedProjectSecret {
    project_slug: String,
    path: String,
    value_enc: String,
    version: i64,
    updated_at: String,
}

struct StagedDump {
    backup_id: String,
    path: PathBuf,
    size_bytes: i64,
}

struct StagedDatabase {
    db_id: String,
    spec: SnapshotDatabase,
    password_enc: String,
    staged_dump: Option<StagedDump>,
    dump_missing_from_archive: bool,
}

struct StagedApp {
    app_id: String,
    spec: SnapshotApp,
    webhook_enc: String,
    env_enc: Vec<(String, String, bool)>,
}

struct StagedAlertChannel {
    name: String,
    url_enc: String,
    url_host: String,
    signing_secret_enc: String,
    events_raw: String,
    enabled: bool,
}

struct StagedGithubApp {
    app_id: i64,
    slug: String,
    name: String,
    html_url: String,
    owner: String,
    client_id: String,
    client_secret_enc: String,
    webhook_secret_enc: String,
    private_key_enc: String,
}

fn validate_manifest_before_restore(manifest: &SnapshotManifest) -> Result<()> {
    let mut project_slugs = HashSet::new();
    for p in &manifest.projects {
        if p.slug.trim().is_empty() || p.name.trim().is_empty() {
            bail!("snapshot contains a project with an empty name or slug");
        }
        if !project_slugs.insert(p.slug.as_str()) {
            bail!("snapshot contains duplicate project slug `{}`", p.slug);
        }
    }

    let mut secret_keys = HashSet::new();
    for ps in &manifest.project_secrets {
        if ps.path.trim().is_empty() {
            bail!(
                "snapshot contains a project vault secret with an empty path in project `{}`",
                ps.project_slug
            );
        }
        if !secret_keys.insert((ps.project_slug.as_str(), ps.path.as_str())) {
            bail!(
                "snapshot contains duplicate vault secret `{}/vault:{}`",
                ps.project_slug,
                ps.path
            );
        }
    }

    let mut db_slugs = HashSet::new();
    let mut db_names = HashSet::new();
    for d in &manifest.databases {
        if d.slug.trim().is_empty() || d.name.trim().is_empty() {
            bail!("snapshot contains a database with an empty name or slug");
        }
        if !db_slugs.insert((d.project_slug.as_str(), d.slug.as_str())) {
            bail!(
                "snapshot contains duplicate database slug `{}/{}`",
                d.project_slug,
                d.slug
            );
        }
        if !db_names.insert((d.project_slug.as_str(), d.name.as_str())) {
            bail!(
                "snapshot contains duplicate database name `{}/{}`",
                d.project_slug,
                d.name
            );
        }
        if let Some(arch) = &d.dump_archive_path {
            safe_archive_entry_path(Path::new(arch))?;
        }
    }

    let mut app_slugs = HashSet::new();
    let mut app_names = HashSet::new();
    for a in &manifest.apps {
        if a.slug.trim().is_empty() || a.name.trim().is_empty() {
            bail!("snapshot contains an app with an empty name or slug");
        }
        if !app_slugs.insert((a.project_slug.as_str(), a.slug.as_str())) {
            bail!(
                "snapshot contains duplicate app slug `{}/{}`",
                a.project_slug,
                a.slug
            );
        }
        if !app_names.insert((a.project_slug.as_str(), a.name.as_str())) {
            bail!(
                "snapshot contains duplicate app name `{}/{}`",
                a.project_slug,
                a.name
            );
        }
        if db_slugs.contains(&(a.project_slug.as_str(), a.slug.as_str())) {
            bail!(
                "snapshot app `{}/{}` collides with a database using the same slug",
                a.project_slug,
                a.slug
            );
        }
        let mut env_keys = HashSet::new();
        for ev in &a.env {
            if !env_keys.insert(ev.key.as_str()) {
                bail!(
                    "snapshot app `{}/{}` contains duplicate env var `{}`",
                    a.project_slug,
                    a.slug,
                    ev.key
                );
            }
        }
    }

    for m in &manifest.media {
        safe_archive_entry_path(Path::new(&m.archive_path))?;
    }

    Ok(())
}

fn cleanup_staged_files(paths: &[PathBuf]) {
    for p in paths {
        let _ = fs::remove_file(p);
        if let Some(parent) = p.parent() {
            let _ = fs::remove_dir(parent);
        }
    }
}

/// Restore a portable snapshot archive onto `org_id` on this server.
///
/// Validates and stages all archive inputs, re-encrypts secrets under the target vault,
/// and commits all SQLite record changes atomically inside a single transaction BEFORE
/// tearing down replaced target containers/volumes. If validation or the database
/// transaction fails, no target records or workloads are modified.
pub async fn restore_snapshot(
    state: &AppState,
    org_id: &str,
    actor_user_id: &str,
    archive_path: &Path,
    passphrase: Option<&str>,
    opts: &SnapshotRestoreOptions,
) -> Result<SnapshotRestoreReport> {
    let mut completed_steps: Vec<String> = Vec::new();
    let work_dir = tempfile::tempdir()?;
    let src = archive_path.to_path_buf();
    let work = work_dir.path().to_path_buf();
    let pass = passphrase.map(str::to_owned);
    let (manifest, _encrypted) =
        tokio::task::spawn_blocking(move || extract_snapshot_archive(&src, &work, pass.as_deref()))
            .await
            .map_err(|e| anyhow!("snapshot unpack task failed: {e}"))??;
    completed_steps.push("Unpacked and verified snapshot archive".into());

    // Phase 1: Validate manifest, read media, pre-encrypt all secrets, and stage encrypted
    // backup dump files BEFORE mutating any target server record or running workload.
    validate_manifest_before_restore(&manifest).map_err(|e| {
        anyhow!(
            "{e}. Target server was not modified (completed: {}). Fix the archive and retry restore.",
            completed_steps.join("; ")
        )
    })?;

    let unpacked_dir = work_dir.path().join("unpacked");
    let mut staged_backup_paths: Vec<PathBuf> = Vec::new();

    let stage_result: Result<(
        Vec<StagedMedia>,
        Vec<StagedProjectSecret>,
        Vec<StagedDatabase>,
        Vec<StagedApp>,
        Vec<StagedAlertChannel>,
        Option<StagedGithubApp>,
    )> = (|| {
        let mut staged_media = Vec::new();
        if opts.restore_branding {
            for m in &manifest.media {
                let rel = safe_archive_entry_path(Path::new(&m.archive_path))?;
                let disk = unpacked_dir.join(rel);
                if disk.exists() {
                    let bytes = fs::read(&disk)
                        .with_context(|| format!("reading media file {}", m.archive_path))?;
                    staged_media.push(StagedMedia {
                        old_id: m.id.clone(),
                        new_id: new_id(),
                        content_type: m.content_type.clone(),
                        is_public: m.is_public,
                        bytes,
                    });
                }
            }
        }

        let mut staged_secrets = Vec::with_capacity(manifest.project_secrets.len());
        for ps in &manifest.project_secrets {
            let value_enc = state.vault.encrypt(&ps.value)?;
            staged_secrets.push(StagedProjectSecret {
                project_slug: ps.project_slug.clone(),
                path: ps.path.clone(),
                value_enc,
                version: ps.version.max(1),
                updated_at: ps.updated_at.clone(),
            });
        }

        let mut staged_dbs = Vec::with_capacity(manifest.databases.len());
        for d in &manifest.databases {
            let db_id = new_id();
            let password_enc = state.vault.encrypt(&d.password)?;
            let mut staged_dump = None;
            let mut dump_missing_from_archive = false;
            if let Some(arch) = &d.dump_archive_path
                && backups::restorable(d.engine)
            {
                let rel = safe_archive_entry_path(Path::new(arch))?;
                let src_dump = unpacked_dir.join(rel);
                if src_dump.exists() {
                    let backup_id = new_id();
                    let ext = src_dump
                        .extension()
                        .and_then(|e| e.to_str())
                        .unwrap_or("dump");
                    let (dest_path, size_bytes) = stage_encrypted_backup_file_sync(
                        &state.vault,
                        &state.config.data_dir,
                        &db_id,
                        &backup_id,
                        ext,
                        &src_dump,
                    )?;
                    staged_backup_paths.push(dest_path.clone());
                    staged_dump = Some(StagedDump {
                        backup_id,
                        path: dest_path,
                        size_bytes,
                    });
                } else {
                    dump_missing_from_archive = true;
                }
            }
            staged_dbs.push(StagedDatabase {
                db_id,
                spec: d.clone(),
                password_enc,
                staged_dump,
                dump_missing_from_archive,
            });
        }

        let mut staged_apps = Vec::with_capacity(manifest.apps.len());
        for a in &manifest.apps {
            let app_id = new_id();
            let fallback_secret = random_token(24);
            let webhook_enc = state.vault.encrypt(if a.webhook_secret.is_empty() {
                &fallback_secret
            } else {
                &a.webhook_secret
            })?;
            let mut env_enc = Vec::with_capacity(a.env.len());
            for ev in &a.env {
                env_enc.push((
                    ev.key.clone(),
                    state.vault.encrypt(&ev.value)?,
                    ev.is_secret,
                ));
            }
            staged_apps.push(StagedApp {
                app_id,
                spec: a.clone(),
                webhook_enc,
                env_enc,
            });
        }

        let mut staged_alerts = Vec::new();
        if opts.restore_alerts {
            for ch in &manifest.alert_channels {
                staged_alerts.push(StagedAlertChannel {
                    name: ch.name.clone(),
                    url_enc: state.vault.encrypt(&ch.url)?,
                    url_host: ch.url_host.clone(),
                    signing_secret_enc: state.vault.encrypt(&ch.signing_secret)?,
                    events_raw: ch.events_raw.clone(),
                    enabled: ch.enabled,
                });
            }
        }

        let staged_github = if opts.restore_github
            && let Some(gh) = &manifest.github_app
        {
            Some(StagedGithubApp {
                app_id: gh.app_id,
                slug: gh.slug.clone(),
                name: gh.name.clone(),
                html_url: gh.html_url.clone(),
                owner: gh.owner.clone(),
                client_id: gh.client_id.clone(),
                client_secret_enc: state.vault.encrypt(&gh.client_secret)?,
                webhook_secret_enc: state.vault.encrypt(&gh.webhook_secret)?,
                private_key_enc: state.vault.encrypt(&gh.private_key)?,
            })
        } else {
            None
        };

        Ok((
            staged_media,
            staged_secrets,
            staged_dbs,
            staged_apps,
            staged_alerts,
            staged_github,
        ))
    })();

    let (staged_media, staged_secrets, staged_dbs, staged_apps, staged_alerts, staged_github) =
        match stage_result {
            Ok(v) => v,
            Err(e) => {
                cleanup_staged_files(&staged_backup_paths);
                return Err(anyhow!(
                    "Staging snapshot failed before modifying target server (completed: {}): {e:#}. Recovery: target records and workloads are unchanged; resolve the error and retry restore.",
                    completed_steps.join("; ")
                ));
            }
        };
    completed_steps
        .push("Validated manifest, re-encrypted secrets, and staged database dumps".into());

    // Phase 2: Commit all SQLite changes atomically inside ONE transaction.
    let at = now();
    let mut warnings: Vec<String> = Vec::new();
    let mut unused_staged_files: Vec<PathBuf> = Vec::new();
    let mut old_app_ids: Vec<String> = Vec::new();
    let mut old_owned_app_volumes: Vec<String> = Vec::new();
    let mut old_dbs: Vec<(String, String)> = Vec::new();
    let mut old_project_ids: Vec<String> = Vec::new();

    let mut media_restored = 0usize;
    let mut branding_restored = false;
    let mut projects_created = 0usize;
    let mut projects_skipped = 0usize;
    let mut project_secrets_restored = 0usize;
    let mut project_secrets_skipped = 0usize;
    let mut databases_created = 0usize;
    let mut databases_skipped = 0usize;
    let mut databases_provisioning = 0usize;
    let mut database_dumps_scheduled = 0usize;
    let mut database_dumps_unscheduled = 0usize;
    let mut database_dumps_failed = 0usize;
    let mut database_outcomes: Vec<SnapshotDatabaseRestoreOutcome> = Vec::new();
    let mut pending_db_restores: Vec<(String, String, Option<PathBuf>)> = Vec::new();

    let mut apps_created = 0usize;
    let mut apps_skipped = 0usize;
    let mut env_vars_restored = 0usize;
    let mut domains_restored = 0usize;
    let mut volumes_restored = 0usize;
    let mut apps_to_deploy: Vec<(String, String, String, String, SourceKind)> = Vec::new();
    let mut alerts_created = 0usize;
    let mut alerts_skipped = 0usize;
    let mut github_restored = false;

    let tx_result: Result<()> = async {
        let mut tx = state.db.begin().await?;

        if opts.mode == SnapshotRestoreMode::Replace {
            old_app_ids = sqlx::query_scalar("SELECT id FROM apps WHERE org_id = ?")
                .bind(org_id)
                .fetch_all(&mut *tx)
                .await?;
            old_owned_app_volumes = sqlx::query_scalar(
                "SELECT av.name
                   FROM app_volumes av
                   JOIN apps a ON a.id = av.app_id
                  WHERE a.org_id = ? AND av.kind = 'volume' AND av.owned = 1
                 UNION
                 SELECT iv.name
                   FROM app_image_volumes iv
                   JOIN apps a ON a.id = iv.app_id
                  WHERE a.org_id = ?",
            )
            .bind(org_id)
            .bind(org_id)
            .fetch_all(&mut *tx)
            .await?;
            old_dbs = sqlx::query_as("SELECT id, volume FROM databases WHERE org_id = ?")
                .bind(org_id)
                .fetch_all(&mut *tx)
                .await?;
            old_project_ids = sqlx::query_scalar("SELECT id FROM projects WHERE org_id = ?")
                .bind(org_id)
                .fetch_all(&mut *tx)
                .await?;

            sqlx::query("DELETE FROM projects WHERE org_id = ?")
                .bind(org_id)
                .execute(&mut *tx)
                .await?;
            if opts.restore_alerts {
                sqlx::query("DELETE FROM alert_channels WHERE org_id = ?")
                    .bind(org_id)
                    .execute(&mut *tx)
                    .await?;
            }
        }

        let server_id: Option<String> = sqlx::query_scalar(
            "SELECT id FROM servers WHERE org_id = ? AND kind = 'local' LIMIT 1",
        )
        .bind(org_id)
        .fetch_optional(&mut *tx)
        .await?;

        // 1. Media blobs (map old media ID -> new media ID)
        let mut media_id_map: HashMap<String, String> = HashMap::new();
        for m in &staged_media {
            sqlx::query(
                "INSERT INTO media (id, org_id, content_type, data, is_public, created_at)
                 VALUES (?, ?, ?, ?, ?, ?)",
            )
            .bind(&m.new_id)
            .bind(org_id)
            .bind(&m.content_type)
            .bind(&m.bytes)
            .bind(if m.is_public { 1i64 } else { 0i64 })
            .bind(&at)
            .execute(&mut *tx)
            .await?;
            media_id_map.insert(m.old_id.clone(), m.new_id.clone());
            media_restored += 1;
        }

        // 2. Organization branding
        if opts.restore_branding {
            let next_logo = if let Some(old_mid) = &manifest.org.logo_media_id {
                media_id_map
                    .get(old_mid)
                    .map(|nid| format!("{MEDIA_PREFIX}{nid}"))
            } else {
                manifest.org.logo_external_url.clone()
            };
            sqlx::query(
                "UPDATE organizations
                    SET name = ?, logo_url = ?, accent_color = ?, env_label = ?, env_color = ?
                  WHERE id = ?",
            )
            .bind(&manifest.org.name)
            .bind(&next_logo)
            .bind(&manifest.org.accent_color)
            .bind(&manifest.org.env_label)
            .bind(&manifest.org.env_color)
            .bind(org_id)
            .execute(&mut *tx)
            .await?;
            branding_restored = true;
        }

        // 3. Projects
        let mut project_id_by_slug: HashMap<String, String> = HashMap::new();
        let existing_projs: Vec<(String, String)> =
            sqlx::query_as("SELECT id, slug FROM projects WHERE org_id = ?")
                .bind(org_id)
                .fetch_all(&mut *tx)
                .await?;
        for (id, slug) in existing_projs {
            project_id_by_slug.insert(slug, id);
        }

        for p in &manifest.projects {
            if project_id_by_slug.contains_key(&p.slug) {
                projects_skipped += 1;
                continue;
            }
            let pid = new_id();
            sqlx::query(
                "INSERT INTO projects (id, org_id, name, slug, description, created_at)
                 VALUES (?, ?, ?, ?, ?, ?)",
            )
            .bind(&pid)
            .bind(org_id)
            .bind(&p.name)
            .bind(&p.slug)
            .bind(&p.description)
            .bind(&at)
            .execute(&mut *tx)
            .await?;
            project_id_by_slug.insert(p.slug.clone(), pid);
            projects_created += 1;
        }

        // 3b. Project Vault secrets (restored BEFORE apps so `vault:` references resolve on deploy)
        for ps in &staged_secrets {
            let Some(project_id) = project_id_by_slug.get(&ps.project_slug).cloned() else {
                warnings.push(format!(
                    "Skipped vault secret `{}/vault:{}`: project `{}` was not found",
                    ps.project_slug, ps.path, ps.project_slug
                ));
                project_secrets_skipped += 1;
                continue;
            };
            let exists: Option<i64> = sqlx::query_scalar(
                "SELECT 1 FROM project_secrets WHERE project_id = ? AND path = ?",
            )
            .bind(&project_id)
            .bind(&ps.path)
            .fetch_optional(&mut *tx)
            .await?;
            if exists.is_some() {
                project_secrets_skipped += 1;
                warnings.push(format!(
                    "Skipped existing vault secret `{}/vault:{}` (use Replace mode to overwrite)",
                    ps.project_slug, ps.path
                ));
                continue;
            }
            let updated_at = if ps.updated_at.trim().is_empty() {
                at.as_str()
            } else {
                ps.updated_at.as_str()
            };
            sqlx::query(
                "INSERT INTO project_secrets (project_id, path, value_enc, version, created_by, updated_at)
                 VALUES (?, ?, ?, ?, ?, ?)",
            )
            .bind(&project_id)
            .bind(&ps.path)
            .bind(&ps.value_enc)
            .bind(ps.version)
            .bind(actor_user_id)
            .bind(updated_at)
            .execute(&mut *tx)
            .await?;
            project_secrets_restored += 1;
        }

        // 4. Databases + staged backup rows
        for sd in &staged_dbs {
            let d = &sd.spec;
            let has_dump = d.dump_archive_path.is_some();
            let Some(project_id) = project_id_by_slug.get(&d.project_slug).cloned() else {
                warnings.push(format!(
                    "Skipped database `{}`: project `{}` was not found",
                    d.name, d.project_slug
                ));
                databases_skipped += 1;
                if let Some(dump) = &sd.staged_dump {
                    unused_staged_files.push(dump.path.clone());
                }
                database_outcomes.push(SnapshotDatabaseRestoreOutcome {
                    database_id: None,
                    project_slug: d.project_slug.clone(),
                    name: d.name.clone(),
                    slug: d.slug.clone(),
                    engine: d.engine,
                    was_running: d.was_running,
                    has_dump,
                    dump_state: SnapshotDatabaseDumpState::SkippedExisting,
                    staged_backup_id: None,
                    error: Some(format!("project `{}` was not found", d.project_slug)),
                });
                continue;
            };
            let clash: i64 = sqlx::query_scalar(
                "SELECT (SELECT COUNT(*) FROM databases WHERE project_id = ?1 AND (slug = ?2 OR name = ?3))
                      + (SELECT COUNT(*) FROM apps WHERE project_id = ?1 AND slug = ?2)",
            )
            .bind(&project_id)
            .bind(&d.slug)
            .bind(&d.name)
            .fetch_one(&mut *tx)
            .await?;
            if clash > 0 {
                databases_skipped += 1;
                warnings.push(format!(
                    "Skipped existing database `{}/{}` (use Replace mode to overwrite)",
                    d.project_slug, d.name
                ));
                if let Some(dump) = &sd.staged_dump {
                    unused_staged_files.push(dump.path.clone());
                }
                database_outcomes.push(SnapshotDatabaseRestoreOutcome {
                    database_id: None,
                    project_slug: d.project_slug.clone(),
                    name: d.name.clone(),
                    slug: d.slug.clone(),
                    engine: d.engine,
                    was_running: d.was_running,
                    has_dump,
                    dump_state: SnapshotDatabaseDumpState::SkippedExisting,
                    staged_backup_id: None,
                    error: None,
                });
                continue;
            }

            let will_start = opts.start_databases && d.was_running;
            let initial_status = if will_start { "creating" } else { "stopped" };
            sqlx::query(
                "INSERT INTO databases (id, org_id, project_id, name, slug, engine, version, volume,
                                        db_name, username, password_enc, status, created_at)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(&sd.db_id)
            .bind(org_id)
            .bind(&project_id)
            .bind(&d.name)
            .bind(&d.slug)
            .bind(d.engine.as_str())
            .bind(&d.version)
            .bind(databases::volume_name(&sd.db_id))
            .bind(&d.db_name)
            .bind(&d.username)
            .bind(&sd.password_enc)
            .bind(initial_status)
            .bind(&at)
            .execute(&mut *tx)
            .await?;
            databases_created += 1;

            if let Some(dump) = &sd.staged_dump {
                sqlx::query(
                    "INSERT INTO backups (id, org_id, database_id, status, path, size_bytes, created_at, finished_at)
                     VALUES (?, ?, ?, 'ok', ?, ?, ?, ?)",
                )
                .bind(&dump.backup_id)
                .bind(org_id)
                .bind(&sd.db_id)
                .bind(dump.path.to_string_lossy().as_ref())
                .bind(dump.size_bytes)
                .bind(&at)
                .bind(&at)
                .execute(&mut *tx)
                .await?;
            }

            if will_start {
                databases_provisioning += 1;
                if let Some(dump) = &sd.staged_dump {
                    // Reserve replay before provisioning can publish Running. Otherwise
                    // another operation could acquire the database in between.
                    sqlx::query("UPDATE databases SET busy_op = 'restoring' WHERE id = ?")
                        .bind(&sd.db_id)
                        .execute(&mut *tx)
                        .await?;
                    database_dumps_scheduled += 1;
                    pending_db_restores.push((
                        sd.db_id.clone(),
                        d.name.clone(),
                        Some(dump.path.clone()),
                    ));
                    database_outcomes.push(SnapshotDatabaseRestoreOutcome {
                        database_id: Some(sd.db_id.clone()),
                        project_slug: d.project_slug.clone(),
                        name: d.name.clone(),
                        slug: d.slug.clone(),
                        engine: d.engine,
                        was_running: d.was_running,
                        has_dump: true,
                        dump_state: SnapshotDatabaseDumpState::Scheduled,
                        staged_backup_id: Some(dump.backup_id.clone()),
                        error: None,
                    });
                } else if has_dump && !backups::restorable(d.engine) {
                    database_dumps_unscheduled += 1;
                    warnings.push(format!(
                        "Database `{}` ({}) started fresh; in-place data restore is not supported for Redis.",
                        d.name,
                        d.engine.as_str()
                    ));
                    pending_db_restores.push((sd.db_id.clone(), d.name.clone(), None));
                    database_outcomes.push(SnapshotDatabaseRestoreOutcome {
                        database_id: Some(sd.db_id.clone()),
                        project_slug: d.project_slug.clone(),
                        name: d.name.clone(),
                        slug: d.slug.clone(),
                        engine: d.engine,
                        was_running: d.was_running,
                        has_dump: true,
                        dump_state: SnapshotDatabaseDumpState::UnsupportedEngine,
                        staged_backup_id: None,
                        error: Some("In-place data import is not supported for Redis".into()),
                    });
                } else if sd.dump_missing_from_archive {
                    database_dumps_failed += 1;
                    warnings.push(format!(
                        "Database `{}/{}` referenced a dump file that was missing from the archive.",
                        d.project_slug, d.name
                    ));
                    pending_db_restores.push((sd.db_id.clone(), d.name.clone(), None));
                    database_outcomes.push(SnapshotDatabaseRestoreOutcome {
                        database_id: Some(sd.db_id.clone()),
                        project_slug: d.project_slug.clone(),
                        name: d.name.clone(),
                        slug: d.slug.clone(),
                        engine: d.engine,
                        was_running: d.was_running,
                        has_dump: true,
                        dump_state: SnapshotDatabaseDumpState::Failed,
                        staged_backup_id: None,
                        error: Some("Dump file listed in manifest was missing from archive".into()),
                    });
                } else {
                    pending_db_restores.push((sd.db_id.clone(), d.name.clone(), None));
                    database_outcomes.push(SnapshotDatabaseRestoreOutcome {
                        database_id: Some(sd.db_id.clone()),
                        project_slug: d.project_slug.clone(),
                        name: d.name.clone(),
                        slug: d.slug.clone(),
                        engine: d.engine,
                        was_running: d.was_running,
                        has_dump: false,
                        dump_state: SnapshotDatabaseDumpState::NoDump,
                        staged_backup_id: None,
                        error: None,
                    });
                }
            } else if let Some(dump) = &sd.staged_dump {
                database_dumps_unscheduled += 1;
                let reason = if !opts.start_databases {
                    "database startup was disabled"
                } else {
                    "database was stopped at export"
                };
                warnings.push(format!(
                    "Database `{}/{}` has an archived dump saved as backup `{}` ({reason}); start the database and restore that backup to import its data.",
                    d.project_slug, d.name, dump.backup_id
                ));
                database_outcomes.push(SnapshotDatabaseRestoreOutcome {
                    database_id: Some(sd.db_id.clone()),
                    project_slug: d.project_slug.clone(),
                    name: d.name.clone(),
                    slug: d.slug.clone(),
                    engine: d.engine,
                    was_running: d.was_running,
                    has_dump: true,
                    dump_state: SnapshotDatabaseDumpState::StagedUnscheduled,
                    staged_backup_id: Some(dump.backup_id.clone()),
                    error: None,
                });
            } else if has_dump && !backups::restorable(d.engine) {
                database_dumps_unscheduled += 1;
                database_outcomes.push(SnapshotDatabaseRestoreOutcome {
                    database_id: Some(sd.db_id.clone()),
                    project_slug: d.project_slug.clone(),
                    name: d.name.clone(),
                    slug: d.slug.clone(),
                    engine: d.engine,
                    was_running: d.was_running,
                    has_dump: true,
                    dump_state: SnapshotDatabaseDumpState::UnsupportedEngine,
                    staged_backup_id: None,
                    error: Some("In-place data import is not supported for Redis".into()),
                });
            } else if sd.dump_missing_from_archive {
                database_dumps_failed += 1;
                database_outcomes.push(SnapshotDatabaseRestoreOutcome {
                    database_id: Some(sd.db_id.clone()),
                    project_slug: d.project_slug.clone(),
                    name: d.name.clone(),
                    slug: d.slug.clone(),
                    engine: d.engine,
                    was_running: d.was_running,
                    has_dump: true,
                    dump_state: SnapshotDatabaseDumpState::Failed,
                    staged_backup_id: None,
                    error: Some("Dump file listed in manifest was missing from archive".into()),
                });
            } else {
                database_outcomes.push(SnapshotDatabaseRestoreOutcome {
                    database_id: Some(sd.db_id.clone()),
                    project_slug: d.project_slug.clone(),
                    name: d.name.clone(),
                    slug: d.slug.clone(),
                    engine: d.engine,
                    was_running: d.was_running,
                    has_dump: false,
                    dump_state: SnapshotDatabaseDumpState::NoDump,
                    staged_backup_id: None,
                    error: None,
                });
            }
        }

        // 5. Apps + env vars + volumes + domains
        for sa in &staged_apps {
            let a = &sa.spec;
            let Some(project_id) = project_id_by_slug.get(&a.project_slug).cloned() else {
                warnings.push(format!(
                    "Skipped app `{}`: project `{}` was not found",
                    a.name, a.project_slug
                ));
                apps_skipped += 1;
                continue;
            };
            let clash: i64 = sqlx::query_scalar(
                "SELECT (SELECT COUNT(*) FROM apps WHERE project_id = ?1 AND (slug = ?2 OR name = ?3))
                      + (SELECT COUNT(*) FROM databases WHERE project_id = ?1 AND slug = ?2)",
            )
            .bind(&project_id)
            .bind(&a.slug)
            .bind(&a.name)
            .fetch_one(&mut *tx)
            .await?;
            if clash > 0 {
                apps_skipped += 1;
                warnings.push(format!(
                    "Skipped existing app `{}/{}` (use Replace mode to overwrite)",
                    a.project_slug, a.name
                ));
                continue;
            }

            sqlx::query(
                "INSERT INTO apps (id, org_id, project_id, server_id, name, slug, source_kind, build_type, image,
                                   git_url, git_branch, dockerfile_path, compose_path, compose_service, port, memory_mb, cpu_millis,
                                   health_path, status, webhook_secret, auto_deploy, command,
                                   entrypoint, extra_networks, service_kind, build_cmd, start_cmd, release_cmd,
                                   static_config_json, created_at, updated_at)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'idle', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(&sa.app_id)
            .bind(org_id)
            .bind(&project_id)
            .bind(&server_id)
            .bind(&a.name)
            .bind(&a.slug)
            .bind(a.source_kind.as_str())
            .bind(a.build_type.as_str())
            .bind(&a.image)
            .bind(&a.git_url)
            .bind(&a.git_branch)
            .bind(&a.dockerfile_path)
            .bind(&a.compose_path)
            .bind(&a.compose_service)
            .bind(i64::from(a.port))
            .bind(a.memory_mb.map(i64::from))
            .bind(a.cpu_millis.map(i64::from))
            .bind(&a.health_path)
            .bind(&sa.webhook_enc)
            .bind(if a.auto_deploy { 1i64 } else { 0i64 })
            .bind(&a.command)
            .bind(&a.entrypoint)
            .bind(&a.extra_networks)
            .bind(a.service_kind.as_deref().unwrap_or(if a.build_type == hoplet_api::BuildType::Spa {
                "static"
            } else {
                "server"
            }))
            .bind(&a.build_cmd)
            .bind(&a.start_cmd)
            .bind(&a.release_cmd)
            .bind(&a.static_config_json)
            .bind(&at)
            .bind(&at)
            .execute(&mut *tx)
            .await?;
            apps_created += 1;

            for v in &a.volumes {
                let vid = new_id();
                sqlx::query(
                    "INSERT INTO app_volumes (id, app_id, name, mount_path, kind, read_only, owned, created_at)
                     VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                )
                .bind(&vid)
                .bind(&sa.app_id)
                .bind(format!("hoplet-app-{vid}"))
                .bind(&v.mount_path)
                .bind(if v.kind == "bind" {
                    "volume"
                } else {
                    v.kind.as_str()
                })
                .bind(if v.read_only { 1i64 } else { 0i64 })
                .bind(if v.owned { 1i64 } else { 0i64 })
                .bind(&at)
                .execute(&mut *tx)
                .await?;
                volumes_restored += 1;
            }

            for (key, value_enc, is_secret) in &sa.env_enc {
                sqlx::query(
                    "INSERT INTO env_vars (id, org_id, app_id, key, value_enc, is_secret, updated_at)
                     VALUES (?, ?, ?, ?, ?, ?, ?)",
                )
                .bind(new_id())
                .bind(org_id)
                .bind(&sa.app_id)
                .bind(key)
                .bind(value_enc)
                .bind(if *is_secret { 1i64 } else { 0i64 })
                .bind(&at)
                .execute(&mut *tx)
                .await?;
                env_vars_restored += 1;
            }

            for dom in &a.domains {
                let path = if dom.path.trim().is_empty() {
                    "/".to_string()
                } else {
                    dom.path.clone()
                };
                let taken: Option<i64> = sqlx::query_scalar(
                    "SELECT 1 FROM domains WHERE host = ? COLLATE NOCASE AND ifnull(port, 0) = ifnull(?, 0) AND path = ?",
                )
                .bind(&dom.host)
                .bind(dom.port.map(i64::from))
                .bind(&path)
                .fetch_optional(&mut *tx)
                .await?;
                if taken.is_some() {
                    warnings.push(format!(
                        "Skipped domain `{}{}` for `{}` because it is already bound on this server",
                        dom.host,
                        if path == "/" { "" } else { path.as_str() },
                        a.name
                    ));
                    continue;
                }
                sqlx::query(
                    "INSERT INTO domains (id, org_id, app_id, host, tls_mode, access, port, path, strip_path, internal_path, container_port, service_name, created_at)
                     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                )
                .bind(new_id())
                .bind(org_id)
                .bind(&sa.app_id)
                .bind(&dom.host)
                .bind(dom.tls_mode.as_str())
                .bind(dom.access.as_str())
                .bind(dom.port.map(i64::from))
                .bind(&path)
                .bind(i64::from(dom.strip_path))
                .bind(&dom.internal_path)
                .bind(dom.container_port.map(i64::from))
                .bind(&dom.service_name)
                .bind(&at)
                .execute(&mut *tx)
                .await?;
                domains_restored += 1;
            }

            if opts.deploy_running_apps && a.was_running {
                apps_to_deploy.push((
                    sa.app_id.clone(),
                    a.project_slug.clone(),
                    a.name.clone(),
                    a.slug.clone(),
                    a.source_kind,
                ));
            }
        }

        // 6. Alert channels
        for ch in &staged_alerts {
            let exists: Option<i64> = sqlx::query_scalar(
                "SELECT 1 FROM alert_channels WHERE org_id = ? AND name = ? COLLATE NOCASE",
            )
            .bind(org_id)
            .bind(&ch.name)
            .fetch_optional(&mut *tx)
            .await?;
            if exists.is_some() {
                alerts_skipped += 1;
                continue;
            }
            sqlx::query(
                "INSERT INTO alert_channels (id, org_id, name, url_enc, url_host, signing_secret, events, enabled, created_at)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(new_id())
            .bind(org_id)
            .bind(&ch.name)
            .bind(&ch.url_enc)
            .bind(&ch.url_host)
            .bind(&ch.signing_secret_enc)
            .bind(&ch.events_raw)
            .bind(if ch.enabled { 1i64 } else { 0i64 })
            .bind(&at)
            .execute(&mut *tx)
            .await?;
            alerts_created += 1;
        }

        // 7. Optional GitHub App
        if let Some(gh) = &staged_github {
            sqlx::query(
                "INSERT OR REPLACE INTO github_apps
                 (org_id, app_id, slug, name, html_url, owner, client_id, client_secret, webhook_secret, private_key, created_by, created_at)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(org_id)
            .bind(gh.app_id)
            .bind(&gh.slug)
            .bind(&gh.name)
            .bind(&gh.html_url)
            .bind(&gh.owner)
            .bind(&gh.client_id)
            .bind(&gh.client_secret_enc)
            .bind(&gh.webhook_secret_enc)
            .bind(&gh.private_key_enc)
            .bind(actor_user_id)
            .bind(&at)
            .execute(&mut *tx)
            .await?;
            github_restored = true;
        }

        tx.commit().await?;
        Ok(())
    }
    .await;

    if let Err(e) = tx_result {
        cleanup_staged_files(&staged_backup_paths);
        return Err(anyhow!(
            "Database restore transaction rolled back (completed: {}): {e:#}. Recovery: no target records or running workloads were changed; fix the error and retry restore.",
            completed_steps.join("; ")
        ));
    }

    cleanup_staged_files(&unused_staged_files);
    completed_steps.push(format!(
        "Committed target database records atomically ({projects_created} projects, {apps_created} apps, {databases_created} databases)"
    ));

    // Phase 3: Tracked Replace runtime teardown (only runs AFTER SQLite commit succeeded,
    // tearing down the old IDs snapshotted prior to deletion while surfacing any errors).
    if opts.mode == SnapshotRestoreMode::Replace
        && (!old_app_ids.is_empty()
            || !old_owned_app_volumes.is_empty()
            || !old_dbs.is_empty()
            || !old_project_ids.is_empty())
    {
        let mut teardown_failures = 0usize;
        for aid in &old_app_ids {
            if let Err(e) = deploy::remove_app_containers(state, aid).await {
                teardown_failures += 1;
                warnings.push(format!(
                    "Previous app container teardown warning for `{aid}`: {e:#}"
                ));
            }
        }
        for vol in &old_owned_app_volumes {
            if let Err(e) = state.runtime.remove_volume(vol).await {
                teardown_failures += 1;
                warnings.push(format!(
                    "Previous app volume teardown warning for `{vol}`: {e:#}"
                ));
            }
        }
        for (db_id, vol) in &old_dbs {
            if let Err(e) = databases::destroy(state, db_id, vol).await {
                teardown_failures += 1;
                warnings.push(format!(
                    "Previous database teardown warning for `{db_id}`: {e:#}"
                ));
            }
            backups::remove_all(state, db_id).await;
        }
        for pid in &old_project_ids {
            if let Err(e) = state
                .runtime
                .remove_network(&deploy::project_network(pid))
                .await
            {
                teardown_failures += 1;
                warnings.push(format!(
                    "Previous project network teardown warning for `{pid}`: {e:#}"
                ));
            }
        }
        if teardown_failures == 0 {
            completed_steps.push(format!(
                "Tore down previous target workloads ({} apps, {} databases, {} projects)",
                old_app_ids.len(),
                old_dbs.len(),
                old_project_ids.len()
            ));
        } else {
            completed_steps.push(format!(
                "Tore down previous target workloads with {teardown_failures} runtime warning{} (see warnings)",
                if teardown_failures == 1 { "" } else { "s" }
            ));
        }
    }

    // Phase 4: Queue app deployments, spawn async DB provisioning + dump import tasks, sync proxy.
    let mut apps_deployments_queued = 0usize;
    let mut app_deployments: Vec<SnapshotAppDeployOutcome> = Vec::new();
    for (app_id, project_slug, name, slug, source_kind) in apps_to_deploy {
        match source_kind {
            SourceKind::Image | SourceKind::Git => {
                match deploy::enqueue(
                    state,
                    deploy::NewDeployment {
                        org_id,
                        app_id: &app_id,
                        trigger: "api",
                        created_by: Some(actor_user_id),
                        image_ref: None,
                        image_id: None,
                        source_dir: None,
                        commit_sha: None,
                        commit_msg: Some("Restored from server snapshot"),
                    },
                )
                .await
                {
                    Ok(deployment_id) => {
                        apps_deployments_queued += 1;
                        app_deployments.push(SnapshotAppDeployOutcome {
                            app_id,
                            deployment_id: Some(deployment_id),
                            project_slug,
                            name,
                            slug,
                            status: "queued".into(),
                            error: None,
                        });
                    }
                    Err(e) => {
                        let msg = format!("{e}");
                        warnings.push(format!(
                            "Could not queue deployment for restored app `{project_slug}/{name}`: {msg}"
                        ));
                        app_deployments.push(SnapshotAppDeployOutcome {
                            app_id,
                            deployment_id: None,
                            project_slug,
                            name,
                            slug,
                            status: "failed".into(),
                            error: Some(msg),
                        });
                    }
                }
            }
            SourceKind::Local => {
                warnings.push(format!(
                    "App `{name}` is a local-source app and cannot auto-deploy from snapshot; push its source with `hoplet up` or Local Git."
                ));
            }
        }
    }

    if let Err(e) = proxy::sync(state).await {
        tracing::warn!(error = %format!("{e:#}"), "proxy sync after snapshot restore");
        warnings.push(format!("Proxy route sync warning after restore: {e:#}"));
    } else {
        completed_steps.push("Synced proxy routes".into());
    }

    let restore_id = new_id();
    let report = SnapshotRestoreReport {
        restore_id: Some(restore_id.clone()),
        mode: opts.mode,
        branding_restored,
        media_restored,
        projects_created,
        projects_skipped,
        apps_created,
        apps_skipped,
        apps_deployments_queued,
        env_vars_restored,
        project_secrets_restored,
        project_secrets_skipped,
        domains_restored,
        volumes_restored,
        databases_created,
        databases_skipped,
        databases_provisioning,
        database_dumps_scheduled,
        database_dumps_unscheduled,
        database_dumps_succeeded: 0,
        database_dumps_failed,
        database_outcomes,
        app_deployments,
        alerts_created,
        alerts_skipped,
        github_restored,
        completed_steps,
        warnings,
    };

    store_restore_report(state, org_id, &report);

    // Spawn async database provisioning + dump restoration tasks that update tracked outcomes live.
    for (db_id, db_name, backup_path) in pending_db_restores {
        let st = state.clone();
        let oid = org_id.to_owned();
        let rid = restore_id.clone();
        tokio::spawn(async move {
            databases::provision(st.clone(), db_id.clone()).await;
            let Some(path) = backup_path else {
                return;
            };
            let db_state: Option<(String, Option<String>)> =
                sqlx::query_as("SELECT status, error FROM databases WHERE id = ?")
                    .bind(&db_id)
                    .fetch_optional(&st.db)
                    .await
                    .ok()
                    .flatten();
            let (status, db_err) = db_state.unwrap_or_else(|| ("failed".into(), None));
            if status != "running" {
                let _ = sqlx::query("UPDATE databases SET busy_op = NULL WHERE id = ?")
                    .bind(&db_id)
                    .execute(&st.db)
                    .await;
                let err_msg = db_err.unwrap_or_else(|| {
                    format!("database `{db_name}` did not reach running state (status: {status})")
                });
                tracing::warn!(
                    database = %db_id,
                    error = %err_msg,
                    "snapshot database dump restore skipped because database failed to start"
                );
                update_tracked_db_outcome(
                    &st,
                    &oid,
                    &rid,
                    &db_id,
                    SnapshotDatabaseDumpState::Failed,
                    Some(err_msg.clone()),
                );
                st.events.publish(
                    &oid,
                    "snapshot.db_restore_failed",
                    format!("Snapshot import failed for {db_name}"),
                    Some(err_msg),
                    None,
                    None,
                    Some("failed".into()),
                );
                return;
            }

            update_tracked_db_outcome(
                &st,
                &oid,
                &rid,
                &db_id,
                SnapshotDatabaseDumpState::Importing,
                None,
            );
            // Give newly initialized DB engines a brief settle window before streaming SQL/dump.
            tokio::time::sleep(Duration::from_secs(2)).await;
            let replay_res = backups::restore(&st, &db_id, &path).await;
            let _ = sqlx::query("UPDATE databases SET busy_op = NULL WHERE id = ?")
                .bind(&db_id)
                .execute(&st.db)
                .await;
            match replay_res {
                Ok(()) => {
                    tracing::info!(database = %db_id, "restored database dump from server snapshot");
                    update_tracked_db_outcome(
                        &st,
                        &oid,
                        &rid,
                        &db_id,
                        SnapshotDatabaseDumpState::Imported,
                        None,
                    );
                    st.events.publish(
                        &oid,
                        "snapshot.db_restore_completed",
                        format!("Imported snapshot dump for {db_name}"),
                        None,
                        None,
                        None,
                        Some("ok".into()),
                    );
                }
                Err(e) => {
                    let err_msg = format!("{e:#}");
                    tracing::warn!(
                        database = %db_id,
                        error = %err_msg,
                        "snapshot database dump restore failed"
                    );
                    update_tracked_db_outcome(
                        &st,
                        &oid,
                        &rid,
                        &db_id,
                        SnapshotDatabaseDumpState::Failed,
                        Some(err_msg.clone()),
                    );
                    st.events.publish(
                        &oid,
                        "snapshot.db_restore_failed",
                        format!("Snapshot import failed for {db_name}"),
                        Some(err_msg),
                        None,
                        None,
                        Some("failed".into()),
                    );
                }
            }
        });
    }

    Ok(report)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;

    struct DummyRuntime;

    #[async_trait::async_trait]
    impl crate::runtime::Runtime for DummyRuntime {
        async fn info(&self) -> Result<crate::runtime::EngineInfo> {
            Ok(crate::runtime::EngineInfo {
                name: "docker".into(),
                version: "27.0".into(),
            })
        }
        async fn pull(&self, _: &str, _: &crate::runtime::LogSink) -> Result<()> {
            Ok(())
        }
        async fn build(
            &self,
            _: crate::runtime::BuildSpec,
            _: &crate::runtime::LogSink,
        ) -> Result<()> {
            Ok(())
        }
        async fn build_plan(
            &self,
            _: crate::runtime::PlanSpec,
            _: &crate::runtime::LogSink,
        ) -> Result<()> {
            Ok(())
        }
        async fn run(&self, _: &crate::runtime::ContainerSpec) -> Result<crate::runtime::Started> {
            bail!("unused")
        }
        async fn state(&self, _: &str) -> Result<crate::runtime::ContainerState> {
            Ok(crate::runtime::ContainerState::Missing)
        }
        async fn health(&self, _: &str) -> Result<Option<crate::runtime::Health>> {
            Ok(None)
        }
        async fn start(&self, _: &str) -> Result<()> {
            Ok(())
        }
        async fn stop(&self, _: &str, _: u32) -> Result<()> {
            Ok(())
        }
        async fn remove(&self, _: &str) -> Result<()> {
            Ok(())
        }
        fn logs_with(&self, _: &str, _: crate::runtime::LogOptions) -> crate::runtime::LogStream {
            Box::pin(futures_util::stream::empty())
        }
        async fn list_by_label(&self, _: &str, _: &str) -> Result<Vec<String>> {
            Ok(Vec::new())
        }
        async fn remove_volume(&self, _: &str) -> Result<()> {
            Ok(())
        }
        async fn remove_network(&self, _: &str) -> Result<()> {
            Ok(())
        }
        async fn shell(&self, _: &str, _: u16, _: u16) -> Result<crate::runtime::Shell> {
            bail!("unused")
        }
        async fn image_id(&self, _: &str) -> Result<Option<String>> {
            Ok(None)
        }
        async fn usage(&self, _: &str) -> Result<Option<crate::runtime::Usage>> {
            Ok(None)
        }
        async fn resize_shell(&self, _: &str, _: u16, _: u16) -> Result<()> {
            Ok(())
        }
        async fn exec(
            &self,
            _: &str,
            _: Vec<String>,
            _: Vec<String>,
            _: Option<crate::runtime::ByteReader>,
            _: crate::runtime::ByteWriter,
        ) -> Result<crate::runtime::ExecOutcome> {
            bail!("unused")
        }
    }

    struct DummyProxy;
    #[async_trait::async_trait]
    impl crate::proxy::Proxy for DummyProxy {
        async fn ready(&self) -> bool {
            true
        }
        async fn apply(
            &self,
            _: &[crate::proxy::Route],
            _: Option<&hoplet_api::DashboardDomain>,
            _: &[String],
        ) -> Result<()> {
            Ok(())
        }
        fn ports(&self) -> (u16, u16) {
            (80, 443)
        }
    }

    async fn test_server(dir: &Path, org_id: &str, org_name: &str) -> AppState {
        let db = crate::state::open_db(&format!("sqlite://{}", dir.join("hoplet.db").display()))
            .await
            .unwrap();
        let vault = crate::crypto::Vault::open(dir).unwrap();
        sqlx::query("INSERT INTO organizations (id, name, slug, accent_color, env_label, env_color) VALUES (?, ?, 'acme', 'indigo', 'Production', 'amber')")
            .bind(org_id)
            .bind(org_name)
            .execute(&db)
            .await
            .unwrap();
        sqlx::query("INSERT INTO users (id, email, name, password_hash) VALUES ('u1', 'owner@example.com', 'Owner', 'hash')")
            .execute(&db)
            .await
            .unwrap();
        sqlx::query("INSERT INTO memberships (org_id, user_id, role) VALUES (?, 'u1', 'owner')")
            .bind(org_id)
            .execute(&db)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO servers (id, org_id, name, kind) VALUES ('srv1', ?, 'local', 'local')",
        )
        .bind(org_id)
        .execute(&db)
        .await
        .unwrap();
        AppState {
            db,
            vault,
            config: Arc::new(crate::state::Config {
                data_dir: dir.to_path_buf(),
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
            runtime: Arc::new(DummyRuntime),
            proxy: Arc::new(DummyProxy),
            deploys: Arc::new(crate::deploy::Deployer::new().unwrap()),
            access: crate::access::DashboardAccess::default(),
            caches: Arc::new(crate::state::RuntimeCaches::default()),
            events: Arc::new(crate::events::EventBus::new()),
            idle: Arc::new(crate::activator::IdleTracker::default()),
        }
    }

    #[tokio::test]
    async fn replace_rolls_back_target_project_and_branding_on_late_import_failure() {
        let source_dir = tempfile::tempdir().unwrap();
        let target_dir = tempfile::tempdir().unwrap();
        let source = test_server(source_dir.path(), "source", "Incoming").await;
        let target = test_server(target_dir.path(), "target", "Original").await;
        for (state, id) in [(&source, "source"), (&target, "target")] {
            sqlx::query("INSERT INTO projects (id, org_id, name, slug) VALUES (?, ?, ?, ?)")
                .bind(id)
                .bind(id)
                .bind(id)
                .bind(id)
                .execute(&state.db)
                .await
                .unwrap();
        }
        let archive = export_snapshot(&source, "source", &SnapshotExportRequest::default())
            .await
            .unwrap();
        // Fail a real SQLite write after Replace has attempted to clear the target.
        sqlx::query(
            "CREATE TRIGGER fail_import BEFORE INSERT ON projects
             BEGIN SELECT RAISE(ABORT, 'simulated import failure'); END",
        )
        .execute(&target.db)
        .await
        .unwrap();
        let result = restore_snapshot(
            &target,
            "target",
            "u1",
            &archive.archive_path,
            None,
            &SnapshotRestoreOptions {
                mode: SnapshotRestoreMode::Replace,
                restore_branding: true,
                ..Default::default()
            },
        )
        .await;
        assert!(format!("{:#}", result.unwrap_err()).contains("simulated import failure"));
        let rows: Vec<(String, String)> = sqlx::query_as(
            "SELECT p.id, o.name FROM projects p JOIN organizations o ON o.id = p.org_id",
        )
        .fetch_all(&target.db)
        .await
        .unwrap();
        assert_eq!(rows, [("target".to_owned(), "Original".to_owned())]);
    }

    #[tokio::test]
    async fn cross_server_encrypted_snapshot_reencrypts_secrets_for_new_vault() {
        let dir_a = tempfile::tempdir().unwrap();
        let dir_b = tempfile::tempdir().unwrap();
        let server_a = test_server(dir_a.path(), "org-a", "Source Cloud").await;
        let server_b = test_server(dir_b.path(), "org-b", "Fresh Target").await;

        // Populate server A with a project, app, encrypted env secret, volume, domain, and database
        sqlx::query("INSERT INTO projects (id, org_id, name, slug, description) VALUES ('p1', 'org-a', 'Core', 'core', 'Main workloads')")
            .execute(&server_a.db)
            .await
            .unwrap();
        let wh_enc = server_a.vault.encrypt("wh-secret-123").unwrap();
        sqlx::query(
            "INSERT INTO apps (id, org_id, project_id, server_id, name, slug, source_kind, image, port, memory_mb, cpu_millis, status, webhook_secret)
             VALUES ('a1', 'org-a', 'p1', 'srv1', 'API', 'api', 'image', 'nginx:alpine', 8080, 256, 500, 'stopped', ?)",
        )
        .bind(&wh_enc)
        .execute(&server_a.db)
        .await
        .unwrap();
        let secret_enc = server_a.vault.encrypt("super-secret-token").unwrap();
        sqlx::query(
            "INSERT INTO env_vars (id, org_id, app_id, key, value_enc, is_secret)
             VALUES ('e1', 'org-a', 'a1', 'API_SECRET', ?, 1)",
        )
        .bind(&secret_enc)
        .execute(&server_a.db)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO app_volumes (id, app_id, name, mount_path, created_at)
             VALUES ('v1', 'a1', 'hoplet-app-v1', '/data', '2026-11-24T00:00:00Z')",
        )
        .execute(&server_a.db)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO domains (id, org_id, app_id, host, tls_mode, access)
             VALUES ('d1', 'org-a', 'a1', 'api.example.com', 'auto', 'public')",
        )
        .execute(&server_a.db)
        .await
        .unwrap();
        let db_pass_enc = server_a.vault.encrypt("pg-pass-999").unwrap();
        sqlx::query(
            "INSERT INTO databases (id, org_id, project_id, name, slug, engine, version, volume, db_name, username, password_enc, status)
             VALUES ('db1', 'org-a', 'p1', 'MainDB', 'maindb', 'postgres', '17', 'hoplet-db-1', 'maindb', 'maindb', ?, 'stopped')",
        )
        .bind(&db_pass_enc)
        .execute(&server_a.db)
        .await
        .unwrap();

        // Export encrypted snapshot from Server A
        let exported = export_snapshot(
            &server_a,
            "org-a",
            &SnapshotExportRequest {
                include_database_dumps: false,
                include_alerts: true,
                include_github: false,
                passphrase: Some("my-strong-passphrase".into()),
            },
        )
        .await
        .unwrap();
        assert!(exported.encrypted);
        assert!(exported.size_bytes > 0);

        // Wrong passphrase must fail inspection
        assert!(
            inspect_snapshot(&server_b, "org-b", &exported.archive_path, Some("wrong"))
                .await
                .is_err()
        );

        // Correct passphrase inspects cleanly on Server B
        let preview = inspect_snapshot(
            &server_b,
            "org-b",
            &exported.archive_path,
            Some("my-strong-passphrase"),
        )
        .await
        .unwrap();
        assert!(preview.encrypted);
        assert_eq!(preview.source_org_name, "Source Cloud");
        assert_eq!(preview.projects.len(), 1);
        assert_eq!(preview.apps.len(), 1);
        assert_eq!(preview.databases.len(), 1);

        // Restore onto Server B (which has a completely different master.key!)
        let report = restore_snapshot(
            &server_b,
            "org-b",
            "u1",
            &exported.archive_path,
            Some("my-strong-passphrase"),
            &SnapshotRestoreOptions {
                mode: SnapshotRestoreMode::Merge,
                restore_branding: true,
                restore_alerts: true,
                restore_github: false,
                start_databases: false,
                deploy_running_apps: false,
            },
        )
        .await
        .unwrap();
        assert!(report.branding_restored);
        assert_eq!(report.projects_created, 1);
        assert_eq!(report.apps_created, 1);
        assert_eq!(report.env_vars_restored, 1);
        assert_eq!(report.domains_restored, 1);
        assert_eq!(report.volumes_restored, 1);
        assert_eq!(report.databases_created, 1);

        // Verify Server B's Vault can decrypt the re-encrypted secrets!
        let restored_env_enc: String = sqlx::query_scalar(
            "SELECT value_enc FROM env_vars WHERE org_id = 'org-b' AND key = 'API_SECRET'",
        )
        .fetch_one(&server_b.db)
        .await
        .unwrap();
        assert_eq!(
            server_b.vault.decrypt(&restored_env_enc).unwrap(),
            "super-secret-token"
        );
        let restored_db_enc: String = sqlx::query_scalar(
            "SELECT password_enc FROM databases WHERE org_id = 'org-b' AND slug = 'maindb'",
        )
        .fetch_one(&server_b.db)
        .await
        .unwrap();
        assert_eq!(
            server_b.vault.decrypt(&restored_db_enc).unwrap(),
            "pg-pass-999"
        );
    }

    #[tokio::test]
    async fn snapshot_round_trip_preserves_project_vault_secrets_and_detects_conflicts() {
        let dir_a = tempfile::tempdir().unwrap();
        let dir_b = tempfile::tempdir().unwrap();
        let server_a = test_server(dir_a.path(), "org-a", "Source Org").await;
        let server_b = test_server(dir_b.path(), "org-b", "Target Org").await;

        sqlx::query(
            "INSERT INTO projects (id, org_id, name, slug, description)
             VALUES ('p1', 'org-a', 'Billing', 'billing', 'Vault test')",
        )
        .execute(&server_a.db)
        .await
        .unwrap();

        let vault_enc = server_a
            .vault
            .encrypt("synthetic-stripe-vault-value-99")
            .unwrap();
        sqlx::query(
            "INSERT INTO project_secrets (project_id, path, value_enc, version, created_by, updated_at)
             VALUES ('p1', 'prod/stripe_key', ?, 3, 'u1', '2026-12-12T00:00:00Z')",
        )
        .bind(&vault_enc)
        .execute(&server_a.db)
        .await
        .unwrap();

        let exported = export_snapshot(
            &server_a,
            "org-a",
            &SnapshotExportRequest {
                include_database_dumps: false,
                include_alerts: false,
                include_github: false,
                passphrase: Some("synthetic-passphrase".into()),
            },
        )
        .await
        .unwrap();

        // Inspect on empty target: 1 project vault secret, 0 conflicts.
        let preview = inspect_snapshot(
            &server_b,
            "org-b",
            &exported.archive_path,
            Some("synthetic-passphrase"),
        )
        .await
        .unwrap();
        assert_eq!(preview.project_secret_count, 1);
        assert_eq!(preview.project_secret_conflicts, 0);

        // Restore onto Server B (different master.key) and verify re-encryption & version.
        let report = restore_snapshot(
            &server_b,
            "org-b",
            "u1",
            &exported.archive_path,
            Some("synthetic-passphrase"),
            &SnapshotRestoreOptions {
                mode: SnapshotRestoreMode::Merge,
                restore_branding: false,
                restore_alerts: false,
                restore_github: false,
                start_databases: false,
                deploy_running_apps: false,
            },
        )
        .await
        .unwrap();
        assert_eq!(report.project_secrets_restored, 1);
        assert_eq!(report.project_secrets_skipped, 0);

        let (restored_enc, restored_ver): (String, i64) = sqlx::query_as(
            "SELECT ps.value_enc, ps.version
               FROM project_secrets ps
               JOIN projects p ON p.id = ps.project_id
              WHERE p.org_id = 'org-b' AND ps.path = 'prod/stripe_key'",
        )
        .fetch_one(&server_b.db)
        .await
        .unwrap();
        assert_eq!(restored_ver, 3);
        assert_eq!(
            server_b.vault.decrypt(&restored_enc).unwrap(),
            "synthetic-stripe-vault-value-99"
        );

        // Re-inspect & re-restore in Merge mode: surfaces conflict and skips existing secret.
        let preview2 = inspect_snapshot(
            &server_b,
            "org-b",
            &exported.archive_path,
            Some("synthetic-passphrase"),
        )
        .await
        .unwrap();
        assert_eq!(preview2.project_secret_count, 1);
        assert_eq!(preview2.project_secret_conflicts, 1);
        assert!(preview2.warnings.iter().any(|w| w.contains("vault secret")));

        let report2 = restore_snapshot(
            &server_b,
            "org-b",
            "u1",
            &exported.archive_path,
            Some("synthetic-passphrase"),
            &SnapshotRestoreOptions {
                mode: SnapshotRestoreMode::Merge,
                restore_branding: false,
                restore_alerts: false,
                restore_github: false,
                start_databases: false,
                deploy_running_apps: false,
            },
        )
        .await
        .unwrap();
        assert_eq!(report2.project_secrets_restored, 0);
        assert_eq!(report2.project_secrets_skipped, 1);
    }

    #[test]
    fn streaming_chunked_encryption_and_legacy_format_roundtrip_with_tamper_and_truncation() {
        let dir = tempfile::tempdir().unwrap();
        let plain_path = dir.path().join("plain.tar.zst");
        let mut payload = vec![0u8; ENC_CHUNK_SIZE * 2 + 777];
        for (i, b) in payload.iter_mut().enumerate() {
            *b = (i % 251) as u8;
        }
        fs::write(&plain_path, &payload).unwrap();

        // Streaming chunked v2 format round-trip
        let enc_path = dir.path().join("stream.enc");
        encrypt_snapshot_file_streaming(&plain_path, &enc_path, "pass-1234").unwrap();
        assert!(is_encrypted_snapshot(&enc_path).unwrap());

        let work = dir.path().join("work-ok");
        fs::create_dir_all(&work).unwrap();
        let (dec_path, was_enc) =
            decode_snapshot_to_tar_zst(&enc_path, &work, Some("pass-1234")).unwrap();
        assert!(was_enc);
        assert_eq!(fs::read(&dec_path).unwrap(), payload);

        // Wrong passphrase rejected cleanly
        let work_bad = dir.path().join("work-bad");
        fs::create_dir_all(&work_bad).unwrap();
        let err = decode_snapshot_to_tar_zst(&enc_path, &work_bad, Some("wrong-pass"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("wrong passphrase"));

        // Truncated file rejected
        let mut bytes = fs::read(&enc_path).unwrap();
        let trunc_path = dir.path().join("trunc.enc");
        fs::write(&trunc_path, &bytes[..bytes.len() - 10]).unwrap();
        let work_trunc = dir.path().join("work-trunc");
        fs::create_dir_all(&work_trunc).unwrap();
        assert!(decode_snapshot_to_tar_zst(&trunc_path, &work_trunc, Some("pass-1234")).is_err());

        // Tampered ciphertext rejected
        *bytes.last_mut().unwrap() ^= 0xff;
        let tamper_path = dir.path().join("tamper.enc");
        fs::write(&tamper_path, &bytes).unwrap();
        let work_tamper = dir.path().join("work-tamper");
        fs::create_dir_all(&work_tamper).unwrap();
        assert!(decode_snapshot_to_tar_zst(&tamper_path, &work_tamper, Some("pass-1234")).is_err());

        // Legacy single-buffer format (0x01) still decrypts cleanly
        let legacy_path = dir.path().join("legacy.enc");
        let legacy_bytes = encrypt_snapshot_bytes(b"legacy-payload", "pass-1234").unwrap();
        fs::write(&legacy_path, legacy_bytes).unwrap();
        let work_legacy = dir.path().join("work-legacy");
        fs::create_dir_all(&work_legacy).unwrap();
        let (dec_legacy, was_enc_legacy) =
            decode_snapshot_to_tar_zst(&legacy_path, &work_legacy, Some("pass-1234")).unwrap();
        assert!(was_enc_legacy);
        assert_eq!(fs::read(&dec_legacy).unwrap(), b"legacy-payload");
    }

    #[tokio::test]
    async fn inspect_reports_target_only_resources_conflicts_branding_and_alerts() {
        let dir_a = tempfile::tempdir().unwrap();
        let dir_b = tempfile::tempdir().unwrap();
        let server_a = test_server(dir_a.path(), "org-a", "Source Org").await;
        let server_b = test_server(dir_b.path(), "org-b", "Target Org").await;

        // Source has project `atlas` (with app `web`), alert channels `Ops` and `Pager`.
        sqlx::query("INSERT INTO projects (id, org_id, name, slug, description) VALUES ('p1', 'org-a', 'Atlas', 'atlas', '')")
            .execute(&server_a.db).await.unwrap();
        let wh = server_a.vault.encrypt("wh").unwrap();
        sqlx::query("INSERT INTO apps (id, org_id, project_id, server_id, name, slug, source_kind, image, port, status, webhook_secret) VALUES ('a1', 'org-a', 'p1', 'srv1', 'Web', 'web', 'image', 'nginx:alpine', 80, 'stopped', ?)")
            .bind(&wh).execute(&server_a.db).await.unwrap();
        let u1 = server_a
            .vault
            .encrypt("https://hooks.example.com/ops")
            .unwrap();
        let s1 = server_a.vault.encrypt("sig1").unwrap();
        sqlx::query("INSERT INTO alert_channels (id, org_id, name, url_enc, url_host, signing_secret, events, enabled) VALUES ('al1', 'org-a', 'Ops', ?, 'hooks.example.com', ?, 'deploy_failed', 1)")
            .bind(&u1).bind(&s1).execute(&server_a.db).await.unwrap();
        sqlx::query("INSERT INTO alert_channels (id, org_id, name, url_enc, url_host, signing_secret, events, enabled) VALUES ('al2', 'org-a', 'Pager', ?, 'hooks.example.com', ?, 'deploy_failed', 1)")
            .bind(&u1).bind(&s1).execute(&server_a.db).await.unwrap();

        // Target has shared project `atlas` + app `web`, PLUS target-only project `only-target` + app `local-only` + alert `ops` (case-insensitive match).
        sqlx::query("INSERT INTO projects (id, org_id, name, slug, description) VALUES ('tp1', 'org-b', 'Atlas', 'atlas', '')")
            .execute(&server_b.db).await.unwrap();
        sqlx::query("INSERT INTO projects (id, org_id, name, slug, description) VALUES ('tp2', 'org-b', 'Target Only', 'only-target', '')")
            .execute(&server_b.db).await.unwrap();
        let twh = server_b.vault.encrypt("twh").unwrap();
        sqlx::query("INSERT INTO apps (id, org_id, project_id, server_id, name, slug, source_kind, image, port, status, webhook_secret) VALUES ('ta1', 'org-b', 'tp1', 'srv1', 'Web', 'web', 'image', 'nginx:alpine', 80, 'stopped', ?)")
            .bind(&twh).execute(&server_b.db).await.unwrap();
        sqlx::query("INSERT INTO apps (id, org_id, project_id, server_id, name, slug, source_kind, image, port, status, webhook_secret) VALUES ('ta2', 'org-b', 'tp2', 'srv1', 'Local Only', 'local-only', 'image', 'nginx:alpine', 80, 'stopped', ?)")
            .bind(&twh).execute(&server_b.db).await.unwrap();
        let tu1 = server_b
            .vault
            .encrypt("https://hooks.example.com/t")
            .unwrap();
        let ts1 = server_b.vault.encrypt("tsig").unwrap();
        sqlx::query("INSERT INTO alert_channels (id, org_id, name, url_enc, url_host, signing_secret, events, enabled) VALUES ('tal1', 'org-b', 'ops', ?, 'hooks.example.com', ?, 'deploy_failed', 1)")
            .bind(&tu1).bind(&ts1).execute(&server_b.db).await.unwrap();

        let exported = export_snapshot(
            &server_a,
            "org-a",
            &SnapshotExportRequest {
                include_database_dumps: false,
                include_alerts: true,
                include_github: false,
                passphrase: None,
            },
        )
        .await
        .unwrap();

        let preview = inspect_snapshot(&server_b, "org-b", &exported.archive_path, None)
            .await
            .unwrap();
        assert_eq!(preview.target_org_name, "Target Org");
        assert!(
            preview
                .branding_changes
                .iter()
                .any(|c| c.contains("Target Org") && c.contains("Source Org"))
        );
        assert_eq!(preview.target_only_projects.len(), 1);
        assert_eq!(preview.target_only_projects[0].slug, "only-target");
        assert_eq!(preview.target_only_apps.len(), 1);
        assert_eq!(preview.target_only_apps[0].slug, "local-only");
        assert_eq!(preview.target_alert_channel_count, 1);
        assert_eq!(preview.alert_channels.len(), 2);
        assert!(
            preview
                .alert_channels
                .iter()
                .any(|c| c.name == "Ops" && c.exists_on_target)
        );
        assert!(
            preview
                .alert_channels
                .iter()
                .any(|c| c.name == "Pager" && !c.exists_on_target)
        );
    }

    #[tokio::test]
    async fn replace_validation_failure_preserves_target_records() {
        let dir_b = tempfile::tempdir().unwrap();
        let server_b = test_server(dir_b.path(), "org-b", "Keep Org").await;
        sqlx::query("INSERT INTO projects (id, org_id, name, slug, description) VALUES ('keep-p', 'org-b', 'KeepMe', 'keep-me', '')")
            .execute(&server_b.db).await.unwrap();
        let u1 = server_b
            .vault
            .encrypt("https://hooks.example.com/keep")
            .unwrap();
        let s1 = server_b.vault.encrypt("keep-sig").unwrap();
        sqlx::query("INSERT INTO alert_channels (id, org_id, name, url_enc, url_host, signing_secret, events, enabled) VALUES ('keep-a', 'org-b', 'KeepAlert', ?, 'hooks.example.com', ?, 'deploy_failed', 1)")
            .bind(&u1).bind(&s1).execute(&server_b.db).await.unwrap();

        // Build a crafted snapshot with duplicate project slugs to trigger pre-mutation validation error.
        let bad_manifest = SnapshotManifest {
            format_version: SNAPSHOT_FORMAT_VERSION,
            created_at: now(),
            hoplet_version: "0.0.1".into(),
            source_url: None,
            org: SnapshotOrg {
                name: "Bad Org".into(),
                slug: "bad".into(),
                logo_media_id: None,
                logo_external_url: None,
                accent_color: "emerald".into(),
                env_label: None,
                env_color: None,
            },
            media: Vec::new(),
            projects: vec![
                SnapshotProject {
                    name: "Dup".into(),
                    slug: "dup".into(),
                    description: "".into(),
                },
                SnapshotProject {
                    name: "Dup 2".into(),
                    slug: "dup".into(),
                    description: "".into(),
                },
            ],
            project_secrets: Vec::new(),
            apps: Vec::new(),
            databases: Vec::new(),
            alert_channels: Vec::new(),
            github_app: None,
        };
        let bad_archive = dir_b.path().join("bad.tar.zst");
        {
            let f = fs::File::create(&bad_archive).unwrap();
            let enc = zstd::Encoder::new(f, 1).unwrap();
            let mut tar = tar::Builder::new(enc);
            let bytes = serde_json::to_vec(&bad_manifest).unwrap();
            let mut hdr = tar::Header::new_gnu();
            hdr.set_size(bytes.len() as u64);
            hdr.set_mode(0o600);
            hdr.set_cksum();
            tar.append_data(&mut hdr, "manifest.json", bytes.as_slice())
                .unwrap();
            tar.into_inner().unwrap().finish().unwrap();
        }

        let err = restore_snapshot(
            &server_b,
            "org-b",
            "u1",
            &bad_archive,
            None,
            &SnapshotRestoreOptions {
                mode: SnapshotRestoreMode::Replace,
                restore_branding: true,
                restore_alerts: true,
                restore_github: false,
                start_databases: false,
                deploy_running_apps: false,
            },
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(err.contains("not modified"), "got: {err}");

        // Existing target project and alert channel must be completely intact!
        let proj_count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM projects WHERE id = 'keep-p'")
                .fetch_one(&server_b.db)
                .await
                .unwrap();
        let alert_count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM alert_channels WHERE id = 'keep-a'")
                .fetch_one(&server_b.db)
                .await
                .unwrap();
        assert_eq!(proj_count, 1);
        assert_eq!(alert_count, 1);
    }

    #[tokio::test]
    async fn stopped_db_dump_is_staged_as_encrypted_backup_and_restore_status_tracks_outcomes() {
        let dir_a = tempfile::tempdir().unwrap();
        let dir_b = tempfile::tempdir().unwrap();
        let server_a = test_server(dir_a.path(), "org-a", "Source Org").await;
        let server_b = test_server(dir_b.path(), "org-b", "Target Org").await;

        sqlx::query("INSERT INTO projects (id, org_id, name, slug, description) VALUES ('p1', 'org-a', 'Core', 'core', '')")
            .execute(&server_a.db).await.unwrap();
        let db_pass = server_a.vault.encrypt("db-secret").unwrap();
        sqlx::query("INSERT INTO databases (id, org_id, project_id, name, slug, engine, version, volume, db_name, username, password_enc, status) VALUES ('db1', 'org-a', 'p1', 'Orders', 'orders', 'postgres', '17', 'hoplet-db-1', 'orders', 'orders', ?, 'stopped')")
            .bind(&db_pass).execute(&server_a.db).await.unwrap();
        // Stage a saved backup file on Server A for the stopped database
        let src_bk = dir_a.path().join("orders.dump");
        fs::write(&src_bk, b"PGDMP-SYNTHETIC-CONTENT-12345").unwrap();
        sqlx::query("INSERT INTO backups (id, org_id, database_id, status, path, size_bytes) VALUES ('bk1', 'org-a', 'db1', 'ok', ?, 29)")
            .bind(src_bk.to_string_lossy().as_ref())
            .execute(&server_a.db).await.unwrap();

        // Also add a running image app so deployment tracking is verified
        let wh = server_a.vault.encrypt("wh").unwrap();
        sqlx::query("INSERT INTO apps (id, org_id, project_id, server_id, name, slug, source_kind, image, port, status, webhook_secret) VALUES ('a1', 'org-a', 'p1', 'srv1', 'API', 'api', 'image', 'nginx:alpine', 80, 'running', ?)")
            .bind(&wh).execute(&server_a.db).await.unwrap();

        let exported = export_snapshot(
            &server_a,
            "org-a",
            &SnapshotExportRequest {
                include_database_dumps: true,
                include_alerts: false,
                include_github: false,
                passphrase: None,
            },
        )
        .await
        .unwrap();

        let report = restore_snapshot(
            &server_b,
            "org-b",
            "u1",
            &exported.archive_path,
            None,
            &SnapshotRestoreOptions {
                mode: SnapshotRestoreMode::Merge,
                restore_branding: false,
                restore_alerts: false,
                restore_github: false,
                start_databases: true,
                deploy_running_apps: true,
            },
        )
        .await
        .unwrap();

        assert_eq!(report.database_dumps_scheduled, 0);
        assert_eq!(report.database_dumps_unscheduled, 1);
        assert_eq!(report.database_outcomes.len(), 1);
        let outcome = &report.database_outcomes[0];
        assert_eq!(
            outcome.dump_state,
            SnapshotDatabaseDumpState::StagedUnscheduled
        );
        let staged_id = outcome
            .staged_backup_id
            .as_deref()
            .expect("staged backup id");

        // Verify the staged backup row exists and decrypts cleanly under Server B's vault
        let staged_path: String =
            sqlx::query_scalar("SELECT path FROM backups WHERE id = ? AND status = 'ok'")
                .bind(staged_id)
                .fetch_one(&server_b.db)
                .await
                .unwrap();
        let mut reader = backups::open_decrypted(server_b.vault.clone(), Path::new(&staged_path))
            .await
            .unwrap();
        let mut recovered = Vec::new();
        tokio::io::AsyncReadExt::read_to_end(&mut reader, &mut recovered)
            .await
            .unwrap();
        assert_eq!(recovered, b"PGDMP-SYNTHETIC-CONTENT-12345");

        record_staged_replay(&server_b, "org-b", staged_id, Some("replay error".into()));
        let id = report.restore_id.as_deref().unwrap();
        let failed = get_restore_status(&server_b, "org-b", id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(failed.database_dumps_failed, 1);
        record_staged_replay(&server_b, "org-b", staged_id, None);
        let retried = get_restore_status(&server_b, "org-b", id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(retried.database_dumps_succeeded, 1);
        assert_eq!(retried.database_dumps_failed, 0);
        assert_eq!(retried.database_dumps_unscheduled, 0);

        // Verify app deployment outcome is tracked and refreshes live via get_restore_status
        assert_eq!(report.apps_deployments_queued, 1);
        assert_eq!(report.app_deployments.len(), 1);
        assert_eq!(report.app_deployments[0].status, "queued");
        let dep_id = report.app_deployments[0].deployment_id.as_deref().unwrap();
        sqlx::query(
            "UPDATE deployments SET status = 'failed', error = 'image pull failed' WHERE id = ?",
        )
        .bind(dep_id)
        .execute(&server_b.db)
        .await
        .unwrap();

        let live = get_restore_status(&server_b, "org-b", report.restore_id.as_deref().unwrap())
            .await
            .unwrap()
            .expect("tracked restore report");
        assert_eq!(live.app_deployments[0].status, "failed");
        assert_eq!(
            live.app_deployments[0].error.as_deref(),
            Some("image pull failed")
        );
    }

    #[tokio::test]
    async fn dump_replay_reserves_database_until_failed_startup_is_reported() {
        let dir = tempfile::tempdir().unwrap();
        let server = test_server(dir.path(), "org", "Target").await;
        // DummyRuntime rejects run(). Capture whether replay was already reserved
        // at the moment provisioning published the startup failure.
        sqlx::query("CREATE TABLE startup_observation (op TEXT)")
            .execute(&server.db)
            .await
            .unwrap();
        sqlx::query(
            "CREATE TRIGGER record_start AFTER UPDATE OF status ON databases
             WHEN NEW.status = 'failed' BEGIN
                INSERT INTO startup_observation VALUES (NEW.busy_op);
             END",
        )
        .execute(&server.db)
        .await
        .unwrap();
        let archive = dir.path().join("server.tar.zst");
        let mut tar =
            tar::Builder::new(zstd::Encoder::new(fs::File::create(&archive).unwrap(), 1).unwrap());
        let manifest = serde_json::json!({
            "format_version": SNAPSHOT_FORMAT_VERSION, "created_at": now(), "hoplet_version": "1",
            "org": {"name":"Source","slug":"source","accent_color":"emerald"},
            "projects":[{"slug":"core","name":"Core","description":""}],
            "databases":[{"project_slug":"core","name":"Orders","slug":"orders",
                "engine":"postgres","version":"17","db_name":"orders","username":"orders",
                "password":"test","was_running":true,"dump_archive_path":"db/orders.dump"}]
        });
        let data = serde_json::to_vec(&manifest).unwrap();
        for (name, bytes) in [
            ("manifest.json", data.as_slice()),
            ("db/orders.dump", &b"PGDMP"[..]),
        ] {
            let mut header = tar::Header::new_gnu();
            header.set_size(bytes.len() as u64);
            header.set_mode(0o600);
            header.set_cksum();
            tar.append_data(&mut header, name, bytes).unwrap();
        }
        tar.into_inner().unwrap().finish().unwrap();
        let report = restore_snapshot(
            &server,
            "org",
            "u1",
            &archive,
            None,
            &SnapshotRestoreOptions::default(),
        )
        .await
        .unwrap();
        assert_eq!(report.database_dumps_scheduled, 1);
        let id = report.restore_id.unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let live = get_restore_status(&server, "org", &id)
                    .await
                    .unwrap()
                    .unwrap();
                if live.database_dumps_failed == 1 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        let (during, after): (Option<String>, Option<String>) =
            sqlx::query_as("SELECT op, busy_op FROM startup_observation CROSS JOIN databases")
                .fetch_one(&server.db)
                .await
                .unwrap();
        assert_eq!(during.as_deref(), Some("restoring"));
        assert!(after.is_none());
    }

    struct FailingTeardownRuntime;

    #[async_trait::async_trait]
    impl crate::runtime::Runtime for FailingTeardownRuntime {
        async fn info(&self) -> Result<crate::runtime::EngineInfo> {
            Ok(crate::runtime::EngineInfo {
                name: "docker".into(),
                version: "27.0".into(),
            })
        }
        async fn pull(&self, _: &str, _: &crate::runtime::LogSink) -> Result<()> {
            Ok(())
        }
        async fn build(
            &self,
            _: crate::runtime::BuildSpec,
            _: &crate::runtime::LogSink,
        ) -> Result<()> {
            Ok(())
        }
        async fn build_plan(
            &self,
            _: crate::runtime::PlanSpec,
            _: &crate::runtime::LogSink,
        ) -> Result<()> {
            Ok(())
        }
        async fn run(&self, _: &crate::runtime::ContainerSpec) -> Result<crate::runtime::Started> {
            bail!("unused")
        }
        async fn state(&self, _: &str) -> Result<crate::runtime::ContainerState> {
            Ok(crate::runtime::ContainerState::Missing)
        }
        async fn health(&self, _: &str) -> Result<Option<crate::runtime::Health>> {
            Ok(None)
        }
        async fn start(&self, _: &str) -> Result<()> {
            Ok(())
        }
        async fn stop(&self, _: &str, _: u32) -> Result<()> {
            Ok(())
        }
        async fn remove(&self, _: &str) -> Result<()> {
            Ok(())
        }
        fn logs_with(&self, _: &str, _: crate::runtime::LogOptions) -> crate::runtime::LogStream {
            Box::pin(futures_util::stream::empty())
        }
        async fn list_by_label(&self, _: &str, _: &str) -> Result<Vec<String>> {
            Ok(Vec::new())
        }
        async fn remove_volume(&self, name: &str) -> Result<()> {
            bail!("simulated volume removal error for {name}")
        }
        async fn remove_network(&self, name: &str) -> Result<()> {
            bail!("simulated network removal error for {name}")
        }
        async fn shell(&self, _: &str, _: u16, _: u16) -> Result<crate::runtime::Shell> {
            bail!("unused")
        }
        async fn image_id(&self, _: &str) -> Result<Option<String>> {
            Ok(None)
        }
        async fn usage(&self, _: &str) -> Result<Option<crate::runtime::Usage>> {
            Ok(None)
        }
        async fn resize_shell(&self, _: &str, _: u16, _: u16) -> Result<()> {
            Ok(())
        }
        async fn exec(
            &self,
            _: &str,
            _: Vec<String>,
            _: Vec<String>,
            _: Option<crate::runtime::ByteReader>,
            _: crate::runtime::ByteWriter,
        ) -> Result<crate::runtime::ExecOutcome> {
            bail!("unused")
        }
    }

    #[tokio::test]
    async fn replace_surfaces_teardown_warnings_and_preserves_alerts_when_opted_out() {
        let dir_a = tempfile::tempdir().unwrap();
        let dir_b = tempfile::tempdir().unwrap();
        let server_a = test_server(dir_a.path(), "org-a", "Source Org").await;
        let mut server_b = test_server(dir_b.path(), "org-b", "Target Org").await;
        server_b.runtime = Arc::new(FailingTeardownRuntime);

        sqlx::query("INSERT INTO projects (id, org_id, name, slug, description) VALUES ('pa', 'org-a', 'Fresh', 'fresh', '')")
            .execute(&server_a.db).await.unwrap();
        sqlx::query("INSERT INTO projects (id, org_id, name, slug, description) VALUES ('pb', 'org-b', 'OldTarget', 'old-target', '')")
            .execute(&server_b.db).await.unwrap();
        let u1 = server_b
            .vault
            .encrypt("https://hooks.example.com/keep")
            .unwrap();
        let s1 = server_b.vault.encrypt("sig").unwrap();
        sqlx::query("INSERT INTO alert_channels (id, org_id, name, url_enc, url_host, signing_secret, events, enabled) VALUES ('al-keep', 'org-b', 'KeepAlert', ?, 'hooks.example.com', ?, 'deploy_failed', 1)")
            .bind(&u1).bind(&s1).execute(&server_b.db).await.unwrap();

        let exported = export_snapshot(
            &server_a,
            "org-a",
            &SnapshotExportRequest {
                include_database_dumps: false,
                include_alerts: false,
                include_github: false,
                passphrase: None,
            },
        )
        .await
        .unwrap();

        let report = restore_snapshot(
            &server_b,
            "org-b",
            "u1",
            &exported.archive_path,
            None,
            &SnapshotRestoreOptions {
                mode: SnapshotRestoreMode::Replace,
                restore_branding: false,
                restore_alerts: false,
                restore_github: false,
                start_databases: false,
                deploy_running_apps: false,
            },
        )
        .await
        .unwrap();

        assert_eq!(report.projects_created, 1);
        assert!(
            report
                .warnings
                .iter()
                .any(|w| w.contains("simulated network removal error")),
            "expected teardown warning, got: {:?}",
            report.warnings
        );
        assert!(
            report
                .completed_steps
                .iter()
                .any(|s| s.contains("runtime warning")),
            "expected completed_steps teardown note, got: {:?}",
            report.completed_steps
        );
        let kept_alerts: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM alert_channels WHERE id = 'al-keep'")
                .fetch_one(&server_b.db)
                .await
                .unwrap();
        assert_eq!(kept_alerts, 1);
    }
}
