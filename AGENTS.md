# Hoplet Monorepo — Agent & Developer Guide

## Workspace Layout

- `apps/web` — Embedded single-server React dashboard (`hoplet-web`) compiled and pre-compressed into `hoplet-server` (`apps/web/dist`) for `--mode full`. See `apps/web/README.md`.
- `apps/desktop` — Tauri 2 native multi-server desktop app (`hoplet-desktop`: `src-tauri/` Rust core + `src/` React/Tailwind/TanStack Virtual/xterm.js shell organized by `views/`, `panels/`, `modals/`, `components/`, `lib/`). See `apps/desktop/AGENTS.md`.
- `packages/ui` — Shared `@hoplet/ui` Fluid Functionalism component library, hooks, app primitives (`Logo`, `Page`, `Panel`, `Status`, `PasswordInput`), shared catalog data, and warm-graphite design tokens used by both `apps/web` and `apps/desktop`.
- `crates/hoplet-api` — Shared wire types and OpenAPI schemas (`utoipa`), including `hoplet.toml` v2 spec, plan, diff, budget, preview, and secret types (`src/spec.rs`). Single source of truth for REST/SSE payloads.
- `crates/hoplet-config` — Shared `hoplet.toml` v2 parser/renderer (`toml_edit` format-preserving), framework auto-detector (`detect.rs`), canonical normalizer, 3-way merger/differ/patcher, secret classifier, and Podman Quadlet exporter used by `hoplet-server`, `hoplet-cli`, and `apps/desktop`.
- `crates/hoplet-client` — Shared typed HTTP, resumable SSE, WebSocket, TLS-pinning (with explicit `TlsPinMismatch` detection), and sealed-box client (`src/seal.rs`) used by `hoplet-cli` (CLI + MCP) and `apps/desktop`.
- `crates/hoplet-mcp` — Shared MCP protocol (`2026-07-28` stateless + legacy `initialize` eras), 53 tool definitions/execution (`src/tools.rs`), shared ops (`src/ops/`), and API adapter (`src/api/`), used by both `hoplet-cli` (`Profile::Local`, stdio) and `hoplet-server` (`Profile::Remote { role }`, `POST /mcp`).
- `crates/hoplet-server` — Rust + Axum + SQLite + Caddy control plane (`src/` domain services, `src/routes/` HTTP handlers, `src/runtime/` Docker/Podman driver, `migrations/` SQLite schema). Supports `--mode full|headless`, `--access public|lan|tailscale|local`, 5 build types (`auto`, `dockerfile`, `railpack`, `spa`, `compose`), declarative `SpecService` revisions/plans/approvals, project vault secrets, ephemeral previews, idle scale-to-zero activation, and opt-in remote MCP (`POST /mcp`) with OAuth 2.1 (`src/oauth.rs`, `src/remote_mcp.rs`).
- `crates/hoplet-cli` — `hoplet` CLI (`src/commands/`, `src/ops/`), `hoplet mcp` stdio MCP server (`src/mcp/`), and `hoplet mcp remote` management commands, thin adapter over `hoplet-client`, `hoplet-config`, and `hoplet-mcp`.
- `crates/hoplet-telemetry` — Anonymous usage and error reports shared by server, CLI and Desktop: the public field list (`src/schema.rs`), on/off and notice rules, local store, sender. The Cloudflare Worker that receives reports is in the private `hoplet-org/telemetry` repository and copies the generated `schema.json`, so deploy it before releasing new fields.
- `docs` — Standalone Next.js + Fumadocs public website and documentation (`app/`, `components/`, `content/docs/`, `scripts/validate-docs.mjs`, own `pnpm-lock.yaml`). Also houses long-lived public engineering docs (`deploy-on-a-server.md`, `security-audit-2026-11-22.md`, `performance-optimization-2026-11-24.md`).
- `packaging` — Linux server installer (`install.sh`), CLI installers (`install-cli.sh`, `install-cli.ps1`), and hardened systemd unit (`hoplet.service`).
- `scripts` — Top-level dev/test/release entrypoints (`dev.sh`, `e2e.sh`, `package.sh`, `vm-test.sh`, `test-install-cli.sh`), release asset checks and notes (`scripts/release/`), E2E mock helpers (`scripts/e2e/`), and brand asset generator (`scripts/brand/`).
- Root specs & policies — `HOPLET.md` (architecture & product spec), `PRODUCT.md` (product context), `CONTRIBUTING.md` (how to contribute; build and test steps are in `docs/development.md`, release steps in `docs/releasing.md`), `SECURITY.md`, `CHANGELOG.md`, `package.json` (root JS/TS workspace scripts).

## Where to Look (Agent Navigation)

| Task | Primary Paths |
| --- | --- |
| Add/change REST API types or OpenAPI | `crates/hoplet-api/src/`, `crates/hoplet-server/src/routes/`, then `pnpm gen:api` → `apps/web/src/api/schema.d.ts` |
| Change `hoplet.toml` schema, diff, merge, or detection | `crates/hoplet-config/src/`, `crates/hoplet-api/src/spec.rs`, `crates/hoplet-server/src/spec_service.rs` |
| Add/change HTTP/SSE/WS client transport or TLS pinning | `crates/hoplet-client/src/` (shared by `hoplet-cli` and `apps/desktop/src-tauri/`) |
| Add/change CLI subcommands | `crates/hoplet-cli/src/commands/`, `crates/hoplet-cli/src/ops/` |
| Add/change MCP tools or protocol | `crates/hoplet-mcp/src/tools.rs`, `crates/hoplet-mcp/src/protocol.rs`, `crates/hoplet-mcp/src/ops/`, `crates/hoplet-cli/src/mcp/local.rs` (local-only tools), then run `node docs/scripts/sync-mcp-reference.mjs` |
| Change remote MCP (`/mcp`) or OAuth 2.1 | `crates/hoplet-server/src/remote_mcp.rs`, `crates/hoplet-server/src/oauth.rs`, `crates/hoplet-server/src/routes/{mcp_http,mcp,oauth}.rs`, `packages/ui/src/lib/mcp-clients.ts` |
| Add/change telemetry fields | `crates/hoplet-telemetry/src/schema.rs`, `crates/hoplet-server/src/telemetry.rs`, `crates/hoplet-cli/src/telemetry.rs`, `apps/desktop/src-tauri/src/telemetry.rs`, then `HOPLET_BLESS=1 cargo test -p hoplet-telemetry` |
| Edit embedded web dashboard screens/routes | `apps/web/src/routes/`, `apps/web/src/components/app/`, `apps/web/src/api/` |
| Edit Hoplet Desktop UI or native Rust IPC | `apps/desktop/src/{views,panels,modals,components,lib}/`, `apps/desktop/src-tauri/src/` |
| Edit shared UI primitives or App Catalog templates | `packages/ui/src/components/`, `packages/ui/src/app/`, `packages/ui/src/lib/catalog.json` |
| Change Desktop self-update or its manifest | `apps/desktop/src-tauri/src/updater.rs`, `apps/desktop/src/lib/{updates,updateStatus}.ts`, `scripts/release/updater-manifest.mjs`, `.github/workflows/release.yml` |
| Edit installers, systemd unit, or release workflow | `packaging/install.sh`, `packaging/install-cli.{sh,ps1}`, `packaging/hoplet.service`, `.github/workflows/release.yml`, `scripts/package.sh` |
| Edit public site or documentation | `docs/app/`, `docs/components/`, `docs/content/docs/` (sidebar order in `meta.json`). `api/endpoints.mdx` and `mcp/tools-reference.mdx` are generated: run `node docs/scripts/sync-api-reference.mjs` or `sync-mcp-reference.mjs` after changing routes or tools. `docs/scripts/agent-docs.mjs` writes `llms.txt` and the Markdown copy of each page at build time |

## Key Invariants

- **One client transport**: Auth headers, retries, SSE resume (`Last-Event-ID` / `?after=`), TLS certificate pinning (`lan` / `internal`, surfacing `ClientError::TlsPinMismatch` on rotation), and version negotiation (`GET /api/v1/meta`) live exclusively in `crates/hoplet-client`.
- **Desktop security boundary**: `apps/desktop/src/` never calls `fetch()` or opens browser WebSockets against Hoplet servers and never handles bearer tokens. All networking runs in `apps/desktop/src-tauri/` with tokens in the OS keychain.
- **Local access mode**: `--access local` restricts API/dashboard requests to direct loopback peers (`127.0.0.1` / `::1`, ignoring forwarded headers) and omits the Hoplet dashboard route from Caddy while preserving app domains.
- **Device pairing & interactive actions**: Device tokens live in `api_tokens` with `kind = 'device'`, inheriting existing RBAC ceilings, audit logging, and `verify_still_valid` stream revocation. Interactive user/account/network endpoints (password change, TOTP 2FA enrollment/disable/recovery codes, profile/avatar edits, active session list/revoke, device pairing/revocation, dashboard domain/access changes, MCP approval policy, GitHub App connect/disconnect) use `auth.require_interactive(...)` so paired Desktop/CLI devices work alongside browser sessions while non-interactive `kind = 'api'` tokens remain blocked.
- **Remote MCP & OAuth boundary**: Remote MCP (`/mcp` and `/oauth/*`) is off by default (`remote_mcp_enabled` setting; returns 404 when disabled or without an HTTPS dashboard domain) and refuses `device` tokens. Headless servers serve `/mcp` to API tokens only, since there is no dashboard to approve OAuth on. OAuth app tokens live in `api_tokens` with `kind = 'oauth'`, expire after 1 h (60 d sliding rotated refresh tokens; reuse revokes the connection), are capped below `owner` and at the approver's role, and are accepted on `/api/v1/*` only when carrying the per-process `x-hoplet-mcp-internal` header from loopback `/mcp` tool calls. Every new MCP tool in `crates/hoplet-mcp/src/tools.rs` must declare an accurate `min_role` and mark disk-dependent tools/params `.local()` (and required-when-remote params `.remote_required()`).
- **Declarative `hoplet.toml` v2 & single write path**: Topology mutations flow through `SpecService` (`crates/hoplet-server/src/spec_service.rs`) producing numbered `spec_revisions` for 3-way conflict detection, host RAM budget checks, and optional human approval of MCP plans.
- **Portable server snapshots (`server_snapshot` capability)**: `POST /api/v1/system/snapshot/{export,inspect,restore}` stream zstd tarballs (optionally wrapped in the `HOPSNAP1` Argon2id + XChaCha20-Poly1305 envelope) without buffering large archives in browser memory. Export decrypts app/alert/GitHub secrets for cross-server portability; restore re-encrypts them under the target server's `master.key` while preserving target users, sessions, and paired devices.
- **Off-site backups (`backup_storage` capability)**: A backup is done once it is on the server's disk. One worker (`crates/hoplet-server/src/offsite.rs`, S3 client in `src/s3.rs`) then makes the bucket match, so storage trouble backs off the destination and never fails a backup. Copies are encrypted under the recovery key, never `master.key`. Object keys and the `HOPBK1` format are a recovery contract with other servers: do not change them without a new format. Connecting, disconnecting and revealing the key require `auth.require_interactive(...)`; MCP tools never carry storage secrets. Real-service check: `scripts/e2e/offsite-backups.sh`.
- **Telemetry**: Only fields in `crates/hoplet-telemetry/src/schema.rs` can be sent; the Worker allowlist and docs page are generated from it. Never send names, addresses, messages or anything a person typed: map to a fixed list or drop it. Nothing is counted before the notice is shown or sent for 24 h after; a new kind of data raises `NOTICE_VERSION`. There is no install ID; do not add one. Reports only exist in builds with `HOPLET_TELEMETRY_URL` set at compile time (debug builds also read it at run time).
- **Installers come from GitHub only**: Install commands use `https://github.com/hoplet-org/hoplet/releases/latest/download/<script>`, and the scripts in `packaging/` link only to GitHub. The website's domain may change, so never put it in either.
- **Addresses that ship to users**: `docs/public/schema/hoplet.v2.json` is linked from every generated `hoplet.toml`, so never move or rename it. The Desktop identifier `io.github.hoplet-org.hoplet` (`tauri.conf.json`, and `SERVICE_NAME` in `keychain.rs`) must not change after the first release: saved tokens and preferences are stored under it.
- **CSP-safe media in Desktop**: Server-uploaded org logos, user avatars (`/api/v1/media/{id}`), and validated external `https://` avatars/logos are fetched through native Rust IPC (`fetch_media_data_url`) so strict Tauri CSP (`img-src 'self' data: blob:`) and pinned LAN TLS certificates are always honored.

## Shared UI Components: One per Job

Both apps use the same component for the same job. Do not add a second style, import `sonner` directly, or hand-roll one of these at a call site.

| Job | Component (`@hoplet/ui/…`) |
| --- | --- |
| Notifications | `toast` (`toast.success(…)`, one `<Toaster />` per app) |
| Dialogs | `dialog`: grows out of the clicked control on its own, nothing to pass |
| Confirming anything destructive or disruptive | `confirm-dialog`: press-and-hold; `requireTypedTarget` for permanently deleting an app, database or project. `onConfirm` returns the promise and rejects on failure; the dialog shows the error, stays open, and keeps its text while closing |
| Showing a secret | `key-reveal`: pass `onReveal` to fetch only when asked; `defaultRevealed` for shown-once values |
| One-time and pairing codes | `code-slots` (recovery codes use `input`) |
| Multi-step flows | `stepper` (indicator only; the flow owns its state) |
| Deployment, build, backup, restore status | `job-chip`; background jobs in the header use `status-island`. Resource health (Running, Stopped) uses `Status` |
| Usage charts / live headline numbers | `usage-chart` / `sliding-number` (not in tables or logs) |
| File selection | `file-upload` (`onBrowse` for the native desktop picker) |
| Avatars / account menu | `user-avatar`, `avatar-picker` / `profile-menu` |
| Empty states | `EmptyState` from `app/state` |
| Copying | `copyText` from `lib/clipboard` (works over plain HTTP) |

Run `pnpm --filter @hoplet/ui typecheck` after changing `packages/ui`.

## UI & Layout Skills (Web Dashboard & Desktop App)

When designing, building, modifying, or auditing any UI in `apps/web/`, `apps/desktop/`, or `packages/ui/`:

1. **Start with `app-ui-architecture`** (`~/.gemini/config/skills/app-ui-architecture/SKILL.md` / `~/.agents/skills/app-ui-architecture/SKILL.md`):
   - **Scope ownership ("Where does this belong?")**: Strictly respect Hoplet's 5-tier boundary — **Desktop App Preferences** (`DesktopSettingsView`: theme, zoom, density, shortcuts, local CLI, server list) → **Server / Workspace Settings** (`SettingsView` / `/settings`: org branding, team, alerts, MCP policy, snapshots, audit) → **Account** (profile, password, 2FA, personal tokens) → **Project** (services, `hoplet.toml`, project secrets, drift, approvals) → **App / Database** (env, domains, logs, deployments, backups). Never leak a higher-scope setting into a lower-scope view.
   - **Signal-only data & zero fluff**: Omit redundant `<Page description>` / `<Panel description>` prose that restates the title, marketing punchlines, or obvious field descriptions. Replace prose with live metadata (URL, version, counts, status) or concise constraint/consequence notes only.
   - **Symmetry & smart control placement**: Never leave orphan blank cells in fixed grids (e.g., 7 items in a 3-col grid); use vertical divided rows for settings, balanced splits (`1 + 2×3` or `3 + 4`) or dense tables/lists, right-aligned instant `Switch` controls separated from Save-button forms, `tabular-nums` for all live metrics/counts, and isolated `tone="danger"` sections for destructive actions.
2. **Cross-verify for slop, UX, and polish** using the installed UI/UX skill suite:
   - `impeccable` (`Operate` mode, `layout`, `critique`, `scripts/detect.mjs`) — craft floor, rhythm, and mechanical slop scan.
   - `web-design-guidelines` — optical alignment, `min-w-0`/truncation, form ergonomics, keyboard/focus, accessibility, virtualization (`file:line`).
   - `interface-design` — surface layering, token consistency, and cross-session design cohesion.
   - `ux-heuristics` — Nielsen's 10 heuristics & Krug's laws usability audit.
   - `ui-ux-pro-max`, `apple-design` / `emil-design-eng`, `refactoring-ui`, and `ux-writing` — stack/chart patterns, native desktop interaction feel, visual hierarchy, and crisp UI copy.
   - *(Do not use marketing-only skills such as `design-taste-frontend` on Hoplet's authenticated dashboard or desktop views.)*

## Verification Commands

```bash
# Default Rust workspace: hoplet-api, hoplet-config, hoplet-client, hoplet-server, hoplet-cli
cargo test

# Embedded web dashboard typecheck + bundle + lint
pnpm build:web && pnpm lint:web

# Hoplet Desktop frontend typecheck + bundle
pnpm build:desktop

# Hoplet Desktop native Rust core unit tests
cargo test -p hoplet-desktop

# Run Hoplet Desktop in dev mode (Vite HMR + Tauri window)
pnpm dev:desktop

# Docs site validation + typecheck (standalone pnpm project)
pnpm validate:docs && pnpm typecheck:docs

# Installer & shell scripts syntax check
(for script in packaging/install.sh scripts/*.sh scripts/release/*.sh; do bash -n "$script" || exit 1; done)
```
