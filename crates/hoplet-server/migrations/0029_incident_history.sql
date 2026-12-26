-- Keep a small, structured history across successful deployments. Older
-- installations only have the latest watcher observation in apps.
CREATE TABLE app_crashes (
    app_id TEXT NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
    at TEXT NOT NULL,
    reason TEXT NOT NULL,
    restarts INTEGER NOT NULL,
    oom_killed INTEGER,
    exit_code INTEGER,
    PRIMARY KEY(app_id, at)
) WITHOUT ROWID;

INSERT INTO app_crashes (app_id, at, reason, restarts)
SELECT id, last_crash_at, last_crash_reason, restart_count FROM apps
WHERE last_crash_at IS NOT NULL AND last_crash_reason IS NOT NULL;

CREATE TRIGGER trim_app_crashes AFTER INSERT ON app_crashes BEGIN
    DELETE FROM app_crashes WHERE app_id = NEW.app_id AND at IN (
        SELECT at FROM app_crashes WHERE app_id = NEW.app_id
        ORDER BY at DESC LIMIT -1 OFFSET 10
    );
END;
