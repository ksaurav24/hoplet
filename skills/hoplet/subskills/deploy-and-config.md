# Deploy and Config

Use this sub-skill when deploying services, choosing a build path, writing or validating `hoplet.toml` v2, configuring healthchecks and domains, or setting up previews and scale-to-zero.

## 1. Choose the Right Deploy Path

| Source | Command / MCP Tool | Notes |
| --- | --- | --- |
| Local project folder | `hoplet up` / `deploy_local` | Builds locally with Docker/Podman when a Dockerfile exists (or when server RAM < 2 GB and Railpack + Buildx are available); otherwise uploads a zstd delta and builds on the server. Force with `--local-build` or `--remote-build`. |
| Pre-compiled Linux binary | `hoplet up ./path/to/bin --port 8080` | Wraps an ELF binary matching server arch (`--base-image`, repeatable `--arg`). No Dockerfile required. |
| Git repository | `hoplet deploy <project/app>` / `deploy_app` | Use `--wait-healthy --timeout 10m` in scripts; `--attach` attaches to an active deploy; `--no-follow` returns after queueing. |
| Existing app from local edits | `hoplet deploy --local-build` or `--remote-build` | Deploys current working copy onto an existing app; pass `--force` to bypass `.hoplet/cache.json`. |
| Docker image / Compose | Define in `hoplet.toml` (`image`, `build_type = "compose"`, `compose_path`, `compose_service`) | Or create via dashboard/CLI. |
| Ready-made catalog stack | `hoplet catalog ls --json` / `list_catalog` then `hoplet catalog deploy <id>` | Check RAM headroom before deploying stacks. |

Inspect apps and projects first:
- MCP: `list_projects`, `list_apps`, `get_app`, `github_status`, `list_github_repos`, `list_github_branches`
- CLI: `hoplet projects ls --json`, `hoplet apps ls --json`, `hoplet apps show <app> --json`

## 2. `hoplet.toml` v2 Best Practices

Schema reference (always validate against the canonical JSON Schema):
- Repo path: `docs/public/schema/hoplet.v2.json`
- Public URL: `https://raw.githubusercontent.com/hoplet-org/hoplet/main/docs/public/schema/hoplet.v2.json`
- Local CLI check: `hoplet config schema` and `hoplet config validate --json`

Minimal example:

```toml
version = 2

[project]
name = "acme"

[services.web]
source = "./apps/web"
port = 3000
domains = ["app.example.com"]
health = { path = "/healthz", grace = "30s" }
memory = { high = "256M", max = "512M" }
sleep_after = "off"

[services.web.env]
DATABASE_URL = "${databases.db.url}"
API_KEY = "vault:prod/api_key"

[databases.db]
engine = "postgres"
version = "17"
backups = { schedule = "daily", keep = 7 }

[previews]
domain = "preview.example.com"
sleep_after = "10m"
ttl = "7d"

[previews.env]
DATABASE_URL = "vault:preview/database_url"
API_KEY = "vault:preview/api_key"
```

Key invariants from `crates/hoplet-config` and `SpecService`:
- `version = 2` marks a full declarative project file (separate from the tiny link file written by `hoplet link`).
- Supported `build_type` values: `auto`, `dockerfile`, `railpack`, `spa`, `compose`.
- Supported `build_where` values: `auto`, `local`, `remote`.
- Keep secrets out of `hoplet.toml`. Store them in the project vault and reference `vault:<path>`:
  ```sh
  printf '%s' "$SECRET_VALUE" | hoplet secrets set prod/api_key
  hoplet secrets ls --json
  ```
- If plaintext secrets were accidentally written to `hoplet.toml`, run `hoplet plan --fix` to seal them into the vault and rewrite the file to `vault:` references.
- Migrate legacy v1 files non-destructively with `hoplet config migrate` (preview) or `hoplet config migrate --write`.
- Export Podman Quadlet units when needed with `hoplet export quadlet --out <dir>`.

## 3. Declarative Workflow: Plan → Apply → Drift → Pull

Always follow the single-write-path `SpecService` flow:

```sh
# 1. Validate locally (offline, no server calls)
hoplet config validate --json

# 2. Preview diff, RAM budget, warnings, and conflicts
#    Exit code 11 = pending changes, 12 = conflict, 13 = RAM budget error
hoplet plan --detailed-exitcode --json

# 3. Apply only after reviewing the plan (MCP: hoplet_apply_config)
hoplet apply --json
```

When using MCP:
- Read current config: `hoplet_read_config`
- Plan changes: `hoplet_plan_config`
- Check drift: `hoplet_check_drift`
- Apply an approved plan: `hoplet_apply_config`

Check and reconcile changes made outside `hoplet.toml`:

```sh
hoplet drift --json
hoplet pull          # merges dashboard changes into hoplet.toml, keeping comments
hoplet revisions ls --json
```

Never force past exit code `12` (3-way conflict) or `13` (RAM budget error). Resolve conflicts with the user and right-size memory limits first.

## 4. Healthchecks and Zero-Downtime Deploys

- Configure `health = { path = "/healthz", grace = "30s" }` on every HTTP service so Hoplet waits for a `2xx`/`3xx` answer before switching Caddy traffic.
- The app must listen on `0.0.0.0` (not `127.0.0.1`) on the configured `port`.
- If a deploy fails its healthcheck within 90 seconds, the previous healthy container keeps serving traffic.
- To update via CLI on non-spec apps: `hoplet apps set <app> --port 3000 --health /healthz` (pass `--health ""` for TCP-only port checks).

## 5. Custom Domains and Caddy HTTPS

- MCP: `list_domains`, `add_domain`, `remove_domain`
- CLI:
  ```sh
  hoplet domains ls production/web --json
  hoplet domains add production/web app.example.com --tls auto --access public
  hoplet domains rm production/web app.example.com --yes
  ```
- Under the default **Require approval** MCP policy, `add_domain`, `remove_domain`, and `set_env` are blocked; propose those changes through `hoplet_plan_config` + `hoplet_apply_config` instead.

## 6. Ephemeral Previews and Scale-to-Zero

Previews require `[previews]` with a `domain` (and wildcard DNS `*.preview.example.com` pointing at the server):

```sh
hoplet up --preview fix-login --wait-healthy
hoplet deploy --preview fix-login --branch fix-login --wait-healthy
hoplet previews ls --json
hoplet previews open fix-login
hoplet previews rm fix-login --yes
```

MCP equivalents: `list_previews`, `create_preview`, `delete_preview`.

For staging or low-traffic apps on small VPSes, set idle scale-to-zero:

```sh
hoplet apps set production/staging --sleep-after 30m
```

Or in `hoplet.toml`: `sleep_after = "30m"`. Wake manually with `hoplet wake production/staging` (MCP: `wake_app`). Avoid scale-to-zero for latency-sensitive production endpoints.
