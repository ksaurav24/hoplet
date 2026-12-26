-- Persistent MCP task ledger for long-running and approval-gated tool calls.

CREATE TABLE mcp_tasks (
  id              TEXT PRIMARY KEY,
  org_id          TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  user_id         TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  token_id        TEXT REFERENCES api_tokens(id) ON DELETE CASCADE,
  -- Caller credential boundary: 'token:<token_id>' or 'session:<sha256_hash>'.
  credential_key  TEXT NOT NULL,
  tool            TEXT NOT NULL CHECK (tool IN (
    'deploy_app',
    'hoplet_apply_config',
    'restore_backup',
    'export_server_snapshot',
    'restore_server_snapshot'
  )),
  status          TEXT NOT NULL CHECK (status IN (
    'working',
    'input_required',
    'completed',
    'failed',
    'cancelled'
  )),
  progress        TEXT NOT NULL,
  result_json     TEXT,
  plan_id         TEXT REFERENCES spec_plans(id) ON DELETE SET NULL,
  ttl_ms          INTEGER NOT NULL,
  created_at      TEXT NOT NULL,
  last_updated_at TEXT NOT NULL,
  expires_at      TEXT NOT NULL
);

CREATE INDEX idx_mcp_tasks_owner
  ON mcp_tasks (org_id, user_id, credential_key, created_at DESC, id DESC);
CREATE INDEX idx_mcp_tasks_status_expiry
  ON mcp_tasks (status, expires_at, last_updated_at);
CREATE INDEX idx_mcp_tasks_prune
  ON mcp_tasks (created_at, last_updated_at);
CREATE INDEX idx_mcp_tasks_plan
  ON mcp_tasks (plan_id) WHERE plan_id IS NOT NULL;
