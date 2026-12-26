# Databases and Backups

Use this sub-skill when provisioning managed databases, connecting apps or laptops privately, scheduling local backups, setting up S3-compatible off-site backups, or restoring data safely.

## 1. Provision Managed Databases

Supported engines and default ports:

| Engine | Supported versions | Internal port |
| --- | --- | --- |
| `postgres` | 17, 16, 15 | 5432 |
| `mysql` | 8.4, 8.0 | 3306 |
| `mariadb` | 11.4, 10.11 | 3306 |
| `redis` | 7.4, 7.2 | 6379 |
| `mongodb` | 8.0, 7.0 | 27017 |

Each database defaults to up to 1 GB RAM. Check host memory headroom (`system_status` / `hoplet status --json`) first.

```sh
hoplet db engines --json
hoplet db create main-db --project production --engine postgres --wait --json
hoplet db ls --project production --json
hoplet db show production/main-db --json
```

Prefer declaring databases in `hoplet.toml` when the project uses declarative config, and wire connection strings with `${databases.<name>.url}` instead of hardcoding credentials.

MCP tools: `list_databases`, `create_database`, `start_database`, `stop_database`, `delete_database` (Admin, destructive).

Note: Under the default **Require approval** MCP policy, `create_database` and `delete_database` are blocked; use `hoplet_plan_config` + `hoplet_apply_config` instead.

## 2. Keep Databases Private

- Databases are never exposed to the public internet. Apps in the same project reach them by internal hostname (e.g. `postgres://...@main-db:5432/main_db`).
- To connect from a laptop, read the bound loopback port and tunnel over SSH:

```sh
hoplet db show production/main-db
ssh -L <local-port>:127.0.0.1:<local-port> you@your-server
hoplet db connect production/main-db
```

- `hoplet db url production/main-db` prints the full URL including password and is **audit-logged**. Never echo or paste its output into committed files, logs, or chat transcripts.
- Prefer `hoplet db connect --print` if you only want to inspect the client invocation.

## 3. Local Backups & Schedules

Roles: Viewer can list (`list_backups`), Developer can create (`create_backup`), Admin can download, restore, import, or delete (`restore_backup`, `delete_backup`).

```sh
hoplet backup create production/main-db --wait --json
hoplet backup ls production/main-db --json
hoplet backup download <backup-id> -f main-db.dump
```

Backups are encrypted on the server disk using `master.key`. A downloaded dump file is **unencrypted** — store it securely and delete temporary copies when finished.

Schedule automatic backups in `hoplet.toml`:

```toml
[databases.main-db]
engine = "postgres"
backups = { schedule = "daily", keep = 7 }
```

- `schedule` accepts `hourly`, `daily`, `weekly`, or a duration like `6h` or `2d` (minimum `1h`).
- `keep` controls how many **scheduled** backups are retained; manual backups are never auto-pruned.
- Stopped databases are skipped. Failures trigger `backup_failed` alerts and retry after an hour.

## 4. Encrypted S3-Compatible Off-Site Backups

Backups always complete on the server disk first; the off-site worker then syncs encrypted copies (`HOPBK1`) to the S3-compatible bucket (AWS S3, Cloudflare R2, Backblaze B2, Wasabi, MinIO, etc.). Storage outages never fail a local backup.

**Key distinction:**
- `master.key` encrypts secrets and **local** backups on the server disk.
- A separate **recovery key** encrypts **off-site** S3 copies. Losing the recovery key makes off-site copies unreadable if the server is lost.

Connecting, disconnecting, and revealing the recovery key require an interactive Admin sign-in (`hoplet login`), never an API token or MCP tool.

```sh
# Pass the secret key via env var, never argv
export HOPLET_S3_ACCESS_KEY_ID='AKIA...'
export HOPLET_S3_SECRET_ACCESS_KEY='...'
hoplet storage connect \
  --endpoint https://s3.eu-west-1.amazonaws.com \
  --bucket my-backups

hoplet storage status --json
hoplet storage check --json
hoplet storage ls --json
hoplet storage ls --orphans --json
```

MCP tools (no storage credentials ever pass through MCP):
- `get_backup_storage` (Viewer)
- `check_backup_storage` (Admin)
- `list_offsite_backups` (Admin)
- `import_offsite_backup` (Admin)

Retention nuance:
- Deleting a single backup (`hoplet backup rm <id>`) also deletes its off-site copy (unless the bucket denies deletes).
- Deleting a database (`hoplet db rm <db>`) removes local data and local backups, **while off-site copies stay** in the bucket until removed with `hoplet storage rm <key>` (or a lifecycle rule).

## 5. Safe Restore Procedure

Always confirm with the user before restoring. Restores modify live data in place.

1. **Take a fresh backup first** (if the database is still healthy/readable):
   ```sh
   hoplet backup create production/main-db --wait --json
   ```
2. **Verify backup availability and integrity:**
   - Check `restorable: true` in `hoplet backup ls production/main-db --json` (or `list_backups`).
   - If the local dump is missing or damaged, Hoplet automatically falls back to the off-site copy when storage is connected.
   - To recover onto a new server:
     ```sh
     export HOPLET_RECOVERY_KEY='<saved-recovery-key>'
     hoplet storage connect --endpoint <url> --bucket <bucket> --access-key-id <id> --existing
     hoplet storage ls --json
     hoplet backup import production/main-db <object-key>
     ```
3. **Restore (only after explicit user confirmation):**
   ```sh
   hoplet backup restore <backup-id> --yes
   ```
   (MCP equivalent: `restore_backup`.)

Important caveats:
- Hoplet verifies the full backup file before mutating the database.
- Restores are object-scoped (`pg_restore --clean`, SQL replay, or `mongorestore --drop`): objects created after the backup can remain.
- Redis backups can be downloaded, **not** restored through Hoplet.
- If a database is only being paused, use `hoplet db stop` (`stop_database`) — it preserves data.
