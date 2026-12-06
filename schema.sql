-- Secure Task Manager schema. Every statement is idempotent so init_db can run
-- on every start and an existing data/taskmanager.db keeps working.

CREATE TABLE IF NOT EXISTS users (
    id                  INTEGER PRIMARY KEY,
    email               TEXT    NOT NULL UNIQUE,
    password_hash       TEXT    NOT NULL,              -- Argon2id
    state               TEXT    NOT NULL DEFAULT 'active',
    created_at          INTEGER NOT NULL,
    last_login_at       INTEGER,
    password_changed_at INTEGER,
    failed_logins       INTEGER NOT NULL DEFAULT 0,
    locked_until        INTEGER
);

CREATE TABLE IF NOT EXISTS sessions (
    id             INTEGER PRIMARY KEY,
    user_id        INTEGER NOT NULL REFERENCES users(id),
    token_hash     TEXT    NOT NULL UNIQUE,            -- SHA-256 of the cookie token
    created_at     INTEGER NOT NULL,
    last_seen      INTEGER NOT NULL,
    expires_at     INTEGER NOT NULL,                   -- absolute expiry
    revoked        INTEGER NOT NULL DEFAULT 0,
    revoked_reason TEXT
);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);

CREATE TABLE IF NOT EXISTS tasks (
    id          INTEGER PRIMARY KEY,
    public_id   TEXT    NOT NULL UNIQUE,               -- random, non-enumerable
    user_id     INTEGER NOT NULL REFERENCES users(id),
    title_enc   TEXT    NOT NULL,                      -- Fernet ciphertext
    details_enc TEXT    NOT NULL,                      -- Fernet ciphertext
    status      TEXT    NOT NULL DEFAULT 'pending'
                CHECK (status IN ('pending', 'in_progress', 'done')),
    due_date    TEXT,                                  -- ISO date, optional
    created_at  INTEGER NOT NULL,
    updated_at  INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_tasks_user_status ON tasks(user_id, status);

CREATE TABLE IF NOT EXISTS audit_log (
    id         INTEGER PRIMARY KEY,
    ts         INTEGER NOT NULL,
    user_id    INTEGER,
    action     TEXT    NOT NULL,
    success    INTEGER NOT NULL,
    detail     TEXT    NOT NULL DEFAULT '',
    ip         TEXT    NOT NULL DEFAULT '',
    prev_hash  TEXT    NOT NULL,                       -- hash chain
    entry_hash TEXT    NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_user ON audit_log(user_id, id);

CREATE TABLE IF NOT EXISTS password_resets (
    id         INTEGER PRIMARY KEY,
    token_hash TEXT    NOT NULL UNIQUE,                -- SHA-256 of the reset token
    user_id    INTEGER NOT NULL REFERENCES users(id),
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    used       INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_resets_user ON password_resets(user_id);
