PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS apps (
    slug TEXT PRIMARY KEY,
    status TEXT NOT NULL DEFAULT 'stopped',
    access TEXT NOT NULL DEFAULT 'private' CHECK (access IN ('public', 'private')),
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

CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    is_admin INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY,
    user_id TEXT REFERENCES users(id) ON DELETE CASCADE,
    data BLOB NOT NULL,
    expires_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions (user_id);
CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions (expires_at);

CREATE TABLE IF NOT EXISTS auth_tokens (
    token_hash TEXT PRIMARY KEY,
    kind TEXT NOT NULL CHECK (kind IN ('invite', 'reset')),
    user_id TEXT REFERENCES users(id) ON DELETE CASCADE,
    is_admin INTEGER NOT NULL DEFAULT 0,
    expires_at INTEGER NOT NULL,
    created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_auth_tokens_expires ON auth_tokens (expires_at);

CREATE TABLE IF NOT EXISTS app_access (
    slug TEXT NOT NULL REFERENCES apps(slug) ON DELETE CASCADE,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (slug, user_id)
);
