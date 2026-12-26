# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- One Hoplet agent skill with four on-demand guides for setup, deployment, backups and troubleshooting. The documentation build publishes the pack and links it from `llms.txt` and `llms-full.txt`.
- Copyable install and update commands for Claude Code, Cursor, Codex and Gemini CLI.
- Persistent MCP tasks with progress updates, approval tracking and cancellation of safe waits.
- Seven MCP resources and five operational prompts, with reference tables generated from Rust.
- The `diagnose_app` tool and incident endpoint combine runtime state, deployment details, environment names, redacted log excerpts and root-cause hints.

## [0.0.1-pre.1] - 2026-12-25

First pre-release, for testing before 0.0.1.

### Security

- Desktop keeps new device tokens in memory when the OS keychain is unavailable. Users of the previous file fallback should [revoke old pairings and remove the legacy file](docs/content/docs/platform/dashboard-and-rbac.mdx#desktop-token-storage).
- Server and Desktop releases require CI and dependency checks on the release revision. Publication verifies provenance for the staged files.
- Removed the dashboard’s shadcn CLI dependency, replaced direct Chrono usage with time, updated yanked Rust dependencies and backported the GLib string iterator fix for Linux Desktop.

### Changed

- New grasshopper logo and a black, white and grey look. The command is `hoplet`, the project file is `hoplet.toml` and the server binary is `hoplet-server`.
- Removed accent colors.
- App catalog now includes 33 templates, with bundled Compose deployments for Immich, Nextcloud, Paperless-ngx, Umami, Karakeep and WordPress. FileBrowser Quantum replaces File Browser for new installs.
- App catalog shows each project's own logo and licence, with links to its website, docs and source.

### Added

#### Server (`hoplet-server`)

- Self-hosted deploy platform as a single Rust binary (Axum + SQLite) with an embedded React dashboard and Caddy for domains and automatic HTTPS.
- Run modes `--mode full|headless` and access modes `--access public|lan|tailscale|local`; `local` restricts API and dashboard requests to loopback peers.
- Docker and rootless Podman runtimes.
- Five build types: `auto`, `dockerfile`, `railpack`, `spa` (pre-compressed static files served directly by Caddy), and `compose` (multi-service stacks with service-targeted domain routing).
- Git and GitHub App deploys, deploy webhooks, health-checked zero-downtime deployments with rollback, and scale-to-zero for idle apps.
- Ephemeral preview environments.
- Managed databases (PostgreSQL, MySQL, MariaDB, Redis, MongoDB) with local backups, encrypted off-site copies to S3-compatible storage (`hoplet storage`), and restore. `backups = { schedule, keep }` in `hoplet.toml` takes backups on a schedule and prunes old ones.
- Project vault secrets, per-app environment variables, domains, persistent volumes, CPU and RAM limits, alerts, and metrics history.
- Local-folder and binary deploys (`hoplet up`) and one-click adoption of running containers (`hoplet adopt`) with Podman Quadlet export.
- Data in paths an image declares with `VOLUME`, and in unnamed volumes of adopted containers, survives deploys, stops and restarts.
- Portable server snapshots (export, inspect, restore) with passphrase encryption. `hoplet snapshot download` and the MCP export refuse to save without one unless told to (`--unencrypted`, `allow_unencrypted`).
- Users, roles (`Viewer`, `Developer`, `Admin`, `Owner`), TOTP 2FA, API tokens, paired device tokens, and an audit log that names the token or device behind each action.
- Organization branding and per-user workspace preferences.

#### Declarative config (`hoplet-config`)

- `hoplet.toml` v2 for projects, services, databases, RAM budgets, scale-to-zero rules, previews, and `vault:` secret references.
- Format-preserving parser, framework auto-detection, 3-way merge, diff, and drift detection.
- Plan and apply through a single server write path with numbered revisions and optional human approval of MCP plans.

#### CLI and MCP (`hoplet-cli`)

- `hoplet` CLI covering setup, apps, databases, deployments, domains, env, backups, snapshots, and network and GitHub settings, plus `hoplet init|plan|apply|pull|drift|secrets|previews|config|export`.
- `hoplet mcp` stdio MCP server and remote `/mcp` HTTP endpoint with OAuth 2.1 (ChatGPT, Gemini, Claude), shared through `hoplet-mcp`, with 52 tools, `hoplet mcp remote` management commands, and a configurable apply-approval policy.

#### Hoplet Desktop (`apps/desktop`)

- Tauri 2 multi-server desktop app for Linux, macOS, and Windows.
- OS keychain token storage, native Rust networking (no direct HTTP from the webview), and pinned TLS certificates with in-place re-pinning.
- Topology view with 3-way conflict resolution, MCP approval inbox, previews, vault secrets, app catalog, local repository discovery, cancellable local builds, metrics charts, interactive terminal, and snapshot backup with periodic reminders.
- Signed updates from inside the app (Windows, macOS, and Linux AppImage), with automatic checks that can be turned off.

#### Shared libraries and docs

- [Anonymous usage and error reports](docs/content/docs/operations/telemetry.mdx) from the server, CLI and Desktop, on by default. A notice comes first and nothing is sent for the next 24 hours. `HOPLET_TELEMETRY=off` or `DO_NOT_TRACK=1` turns them off, and source builds never send any.
- `hoplet-api` wire types and OpenAPI schemas, `hoplet-client` typed HTTP/SSE/WebSocket client, and `@hoplet/ui` component library.
- Fumadocs documentation site, an installer (`install.sh`) with an interactive wizard and flags, and a release-bundle script (`scripts/package.sh`).

#### Releases, installers and MCP install links

- ARM64 (`aarch64`) Linux server bundles alongside `x86_64`.
- Prebuilt CLI and Hoplet Desktop builds for macOS, Windows, and Linux (`x64` and `arm64`).
- CLI installers (`install-cli.sh` for macOS/Linux and `install-cli.ps1` for Windows) with checksum verification, `HOPLET_VERSION`, `HOPLET_INSTALL_DIR`, and no root required.
- One-click MCP install links (Cursor, VS Code, VS Code Insiders, LM Studio, Claude) without tokens in URLs, shared across the website, docs, web dashboard, and Hoplet Desktop.
- Single `.github/workflows/release.yml` workflow replacing separate server and desktop release workflows, publishing all assets and `SHA256SUMS` atomically.

#### Licensing

- Open source under the Apache License 2.0.

### Known limitations

- Only database backups are copied to S3-compatible storage. App volumes and server snapshots are stored locally or downloaded.
