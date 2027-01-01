PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS apps (
    slug TEXT PRIMARY KEY,
    status TEXT NOT NULL DEFAULT 'stopped',
    active_release_id TEXT,
    memory_mb INTEGER NOT NULL DEFAULT 128,
    cpu_millicores INTEGER NOT NULL DEFAULT 500,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS releases (
    id TEXT PRIMARY KEY,
    slug TEXT NOT NULL REFERENCES apps(slug) ON DELETE CASCADE,
    binary_sha256 TEXT NOT NULL,
    status TEXT NOT NULL,
    test_log TEXT NOT NULL DEFAULT '',
    pre_deploy_backup_id TEXT,
    created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_releases_slug_created
    ON releases (slug, created_at DESC);

CREATE TABLE IF NOT EXISTS backups (
    id TEXT PRIMARY KEY,
    slug TEXT NOT NULL REFERENCES apps(slug) ON DELETE CASCADE,
    release_id TEXT,
    trigger TEXT NOT NULL,
    file_path TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_backups_slug_created
    ON backups (slug, created_at DESC);

CREATE TABLE IF NOT EXISTS metrics_samples (
    slug TEXT NOT NULL REFERENCES apps(slug) ON DELETE CASCADE,
    ts INTEGER NOT NULL,
    cpu_millis INTEGER NOT NULL,
    memory_bytes INTEGER NOT NULL,
    req_count INTEGER NOT NULL,
    req_errors INTEGER NOT NULL,
    PRIMARY KEY (slug, ts)
);
