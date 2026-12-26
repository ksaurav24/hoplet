# Setup and Connect

Use this sub-skill when installing `hoplet-server` or the `hoplet` CLI, claiming a new server, configuring dashboard TLS/access modes, or connecting MCP clients.

## 1. Install `hoplet-server` (Linux with systemd)

Supported hosts: Debian 12+, Ubuntu 24.04+, Fedora 40+, RHEL 9+ (`x86_64` or `aarch64`), ports 80 and 443 open.

```sh
# Interactive
curl -fsSL https://github.com/hoplet-org/hoplet/releases/latest/download/install.sh | sudo bash

# Non-interactive examples
curl -fsSL https://github.com/hoplet-org/hoplet/releases/latest/download/install.sh \
  | sudo bash -s -- --podman --domain hoplet.example.com --tls auto --yes

curl -fsSL https://github.com/hoplet-org/hoplet/releases/latest/download/install.sh \
  | sudo bash -s -- --podman --tls tailscale --access tailscale --yes

curl -fsSL https://github.com/hoplet-org/hoplet/releases/latest/download/install.sh \
  | sudo bash -s -- --docker --tls off --yes
```

Key flags: `--podman` / `--docker`, `--domain <host>`, `--tls <auto|internal|tailscale|off>`, `--access <public|lan|tailscale|local>`, `--mode <full|headless>` (`--headless`), `--version <ver>`, `--yes`.

Notes:
- Install commands use GitHub release URLs only (`github.com/hoplet-org/hoplet`).
- The server installer places `hoplet-server` and `hoplet` in `/usr/local/bin`, config in `/etc/hoplet/hoplet.env`, and state (including `master.key`) in `/var/lib/hoplet`.
- Always back up `/var/lib/hoplet/master.key` off the server; without it, stored secrets and local backups cannot be decrypted.

## 2. Install the `hoplet` CLI (laptop / CI / agent host)

```sh
# macOS and Linux (installs to ~/.local/bin)
curl -fsSL https://github.com/hoplet-org/hoplet/releases/latest/download/install-cli.sh | sh

# Windows PowerShell (installs to %LOCALAPPDATA%\Programs\Hoplet)
irm https://github.com/hoplet-org/hoplet/releases/latest/download/install-cli.ps1 | iex
```

From a source checkout: `cargo install --path crates/hoplet-cli`.

## 3. Claim a Fresh Server

The installer prints a one-time setup token (valid for 30 minutes). If it expired:

```sh
sudo -u hoplet hoplet-server --data-dir /var/lib/hoplet setup-token
```

- **Full mode (browser):** Open the printed dashboard URL and complete the setup form.
- **Headless / terminal:** Run `hoplet setup <url>`. For non-interactive automation, set `HOPLET_SETUP_TOKEN` and `HOPLET_SETUP_PASSWORD` instead of passing secrets on argv:

```sh
export HOPLET_SETUP_TOKEN='<token>'
export HOPLET_SETUP_PASSWORD='<min-10-char-password>'
hoplet setup https://hoplet.example.com \
  --org "Acme" \
  --name "Ada Lovelace" \
  --email ada@example.com \
  --context-name prod \
  --json
```

For `--tls internal` (self-signed/Private CA), pass `--tls-pin <sha256>` in non-interactive shells.

## 4. Access Modes, TLS, and SSH Tunneling

| Scenario | Recommended flags | How to reach dashboard |
| --- | --- | --- |
| Public domain (required for remote `/mcp` OAuth) | `hoplet network domain hoplet.example.com --tls auto` + `hoplet network access public` | `https://hoplet.example.com` |
| Tailnet only | `hoplet network domain <ts-host> --tls tailscale` + `hoplet network access tailscale` | Tailnet HTTPS URL |
| LAN only | `hoplet network domain <lan-host> --tls internal` + `hoplet network access lan` | LAN HTTPS URL (pin cert with `--tls-pin`) |
| Local-only / HTTP fallback | `hoplet network access local` (or `--tls off`) | `ssh -L 7460:127.0.0.1:7460 you@your-server`, then `http://localhost:7460` |

Changing dashboard domain or access mode requires Owner role and an interactive sign-in (`hoplet login`), not an API token.

## 5. Sign In and Manage Contexts

```sh
hoplet login https://hoplet.example.com --email you@example.com --name prod
hoplet login https://hoplet.example.com --pair ABCD-1234 --name prod
hoplet context
hoplet context use prod
hoplet status --json
```

In CI or agent shells, set `HOPLET_URL` and `HOPLET_TOKEN` (scoped API token; avoid Owner role). Context precedence: `--server`/`HOPLET_URL` > `--context`/`HOPLET_CONTEXT` > local `hoplet.toml` > active context.

## 6. Connect MCP (Local stdio vs Remote HTTP)

### Local stdio (`hoplet mcp`)

Use when the agent needs local disk access (`deploy_local`, local `hoplet.toml` reads/edits, or server snapshots).

```sh
# Claude Code (scoped token recommended so agent cannot approve its own plans)
claude mcp add hoplet \
  -e HOPLET_URL=https://hoplet.example.com \
  -e HOPLET_TOKEN=hoplet_your_token \
  -- hoplet mcp

# Multiple saved servers
# Args: ["--context", "prod", "mcp"]
```

Verify the MCP server responds without starting an agent:

```sh
printf '%s\n%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/list"}' \
  | hoplet mcp
```

### Remote HTTP (`POST /mcp` with OAuth 2.1)

Requirements:
- Public dashboard access (`hoplet network access public`)
- Automatic HTTPS domain (`hoplet network domain hoplet.example.com --tls auto`)
- Full mode for OAuth browser approval (headless servers accept `Authorization: Bearer <api-token>` on `/mcp`)

Enable and manage from a paired Admin device (API tokens cannot change this):

```sh
hoplet mcp remote status --json
hoplet mcp remote enable
hoplet mcp remote connections
hoplet mcp remote access <id-or-name> viewer
hoplet mcp remote revoke <id-or-name> --yes
```

Connect clients:

```sh
claude mcp add --transport http hoplet https://hoplet.example.com/mcp
codex mcp add hoplet --url https://hoplet.example.com/mcp
gemini mcp add --transport http hoplet https://hoplet.example.com/mcp
```

Key remote MCP differences:
- Disk-dependent tools are excluded: `deploy_local`, `export_server_snapshot`, `inspect_server_snapshot`, `restore_server_snapshot`.
- Config tools require `project`: `hoplet_read_config`, `hoplet_check_drift`, `hoplet_apply_config` (and `hoplet_plan_config` unless `[project].name` is present in `toml`).
- Remote OAuth tokens expire after 1 hour, cannot hold `owner`, and cannot approve `pending_approval` plans.
- Synchronous deploy waits stop after 45 seconds and return an in-progress status with the deployment id.
- For longer deploys, send `task: {}` in the 2025-11-25 tool call or declare the 2026 tasks extension. Check `tasks/get` with the returned task ID before retrying.
