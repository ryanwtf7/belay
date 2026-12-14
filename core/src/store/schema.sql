-- Belay daemon state. Additive changes only; schema version tracked in meta.

CREATE TABLE IF NOT EXISTS sessions (
    id            TEXT PRIMARY KEY,
    host          TEXT NOT NULL,
    name          TEXT NOT NULL,
    kind          TEXT NOT NULL,
    agent_type    TEXT NOT NULL,
    cwd           TEXT NOT NULL,
    state         TEXT NOT NULL,
    pid           INTEGER,
    tmux_target   TEXT,
    created_at    INTEGER NOT NULL,
    last_output_at INTEGER NOT NULL,
    exit_code     INTEGER,
    restart_policy TEXT NOT NULL DEFAULT 'never',
    output_base   INTEGER NOT NULL DEFAULT 0,
    output_bytes  INTEGER NOT NULL DEFAULT 0,
    idle_ms       INTEGER NOT NULL DEFAULT 4000
);

CREATE TABLE IF NOT EXISTS jobs (
    id          TEXT PRIMARY KEY,
    host        TEXT NOT NULL,
    command     TEXT NOT NULL,
    cwd         TEXT NOT NULL,
    state       TEXT NOT NULL,
    pid         INTEGER,
    started_at  INTEGER NOT NULL,
    finished_at INTEGER,
    exit_code   INTEGER,
    tier        TEXT NOT NULL,
    timeout_s   INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS events (
    seq        INTEGER PRIMARY KEY AUTOINCREMENT,
    ts         INTEGER NOT NULL,
    kind       TEXT NOT NULL,
    subject_id TEXT,
    severity   TEXT NOT NULL,
    summary    TEXT NOT NULL,
    data_json  TEXT NOT NULL,
    host       TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS watches (
    id         TEXT PRIMARY KEY,
    session_id TEXT NOT NULL,
    regex      TEXT NOT NULL,
    once       INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL,
    fired_at   INTEGER
);

CREATE TABLE IF NOT EXISTS approvals (
    id           TEXT PRIMARY KEY,
    command      TEXT NOT NULL,
    cwd          TEXT NOT NULL,
    reason       TEXT NOT NULL,
    command_hash TEXT NOT NULL,
    tier         TEXT NOT NULL,
    requested_at INTEGER NOT NULL,
    expires_at   INTEGER NOT NULL,
    state        TEXT NOT NULL,
    decided_via  TEXT,
    decided_at   INTEGER
);

CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS events_seq ON events(seq);
CREATE INDEX IF NOT EXISTS sessions_state ON sessions(state);
CREATE INDEX IF NOT EXISTS jobs_state ON jobs(state);
CREATE INDEX IF NOT EXISTS watches_session ON watches(session_id);
