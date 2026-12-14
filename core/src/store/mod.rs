//! SQLite persistence for sessions, jobs, events, watches, and approvals.

use std::path::Path;
use std::sync::Mutex;

use belay_proto::event::{Event, EventKind, Severity, WatchInfo};
use belay_proto::ids::{ApprovalId, JobId, SessionId, WatchId};
use belay_proto::ipc::{ApprovalInfo, ApprovalState};
use belay_proto::job::{JobInfo, JobState};
use belay_proto::session::{SessionInfo, SessionKind, SessionState};
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::Value;

/// Store failures.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// SQLite error.
    #[error("store error: {0}")]
    Sql(#[from] rusqlite::Error),
    /// Serialization error.
    #[error("store encoding error: {0}")]
    Encode(#[from] serde_json::Error),
    /// A stored value could not be parsed.
    #[error("store contains invalid value: {0}")]
    Invalid(String),
    /// Mutex poisoning.
    #[error("store lock poisoned")]
    Locked,
}

/// Raw session row.
#[derive(Debug, Clone)]
pub struct SessionRecord {
    /// Session id.
    pub id: String,
    /// Host label.
    pub host: String,
    /// Display name.
    pub name: String,
    /// `pty` or `tmux`.
    pub kind: String,
    /// Agent definition.
    pub agent_type: String,
    /// Working directory.
    pub cwd: String,
    /// State string.
    pub state: String,
    /// Process id.
    pub pid: Option<u32>,
    /// tmux target.
    pub tmux_target: Option<String>,
    /// Unix seconds.
    pub created_at: u64,
    /// Unix seconds.
    pub last_output_at: u64,
    /// Exit code.
    pub exit_code: Option<i32>,
    /// Restart policy.
    pub restart_policy: String,
    /// Byte offset of the current log.
    pub output_base: u64,
    /// Bytes in the current log.
    pub output_bytes: u64,
    /// Idle threshold.
    pub idle_ms: u64,
}

/// Raw job row.
#[derive(Debug, Clone)]
pub struct JobRecord {
    /// Job id.
    pub id: String,
    /// Host label.
    pub host: String,
    /// Command.
    pub command: String,
    /// Working directory.
    pub cwd: String,
    /// State string.
    pub state: String,
    /// Process id.
    pub pid: Option<u32>,
    /// Unix seconds.
    pub started_at: u64,
    /// Unix seconds.
    pub finished_at: Option<u64>,
    /// Exit code.
    pub exit_code: Option<i32>,
    /// Tier.
    pub tier: String,
    /// Timeout seconds.
    pub timeout_s: u64,
}

/// Raw event row.
#[derive(Debug, Clone)]
pub struct EventRecord {
    /// Sequence.
    pub seq: i64,
    /// Unix seconds.
    pub ts: u64,
    /// Kind.
    pub kind: String,
    /// Subject.
    pub subject_id: Option<String>,
    /// Severity.
    pub severity: String,
    /// Summary.
    pub summary: String,
    /// JSON data.
    pub data: Value,
    /// Host.
    pub host: String,
}

/// SQLite store.
pub struct Store {
    connection: Mutex<Connection>,
}

impl Store {
    /// Open or create the database.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        let connection = Connection::open(path)?;
        connection.execute_batch("PRAGMA journal_mode=WAL; PRAGMA busy_timeout=5000;")?;
        Self::from_connection(connection)
    }

    /// In-memory store for tests.
    pub fn open_in_memory() -> Result<Self, StoreError> {
        Self::from_connection(Connection::open_in_memory()?)
    }

    fn from_connection(connection: Connection) -> Result<Self, StoreError> {
        connection.busy_timeout(std::time::Duration::from_secs(5))?;
        connection.execute_batch(include_str!("schema.sql"))?;
        Ok(Self {
            connection: Mutex::new(connection),
        })
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, Connection>, StoreError> {
        self.connection.lock().map_err(|_| StoreError::Locked)
    }

    /// Insert a session.
    pub fn insert_session(&self, session: &SessionRecord) -> Result<(), StoreError> {
        self.lock()?.execute(
            "INSERT INTO sessions
             (id, host, name, kind, agent_type, cwd, state, pid, tmux_target, created_at,
              last_output_at, exit_code, restart_policy, output_base, output_bytes, idle_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)",
            params![
                session.id,
                session.host,
                session.name,
                session.kind,
                session.agent_type,
                session.cwd,
                session.state,
                session.pid.map(i64::from),
                session.tmux_target,
                session.created_at as i64,
                session.last_output_at as i64,
                session.exit_code,
                session.restart_policy,
                session.output_base as i64,
                session.output_bytes as i64,
                session.idle_ms as i64,
            ],
        )?;
        Ok(())
    }

    /// Look up a session.
    pub fn session(&self, id: &SessionId) -> Result<Option<SessionRecord>, StoreError> {
        self.lock()?
            .query_row(
                "SELECT id, host, name, kind, agent_type, cwd, state, pid, tmux_target,
                        created_at, last_output_at, exit_code, restart_policy,
                        output_base, output_bytes, idle_ms
                 FROM sessions WHERE id = ?1",
                params![id.0],
                map_session,
            )
            .optional()
            .map_err(StoreError::from)
    }

    /// All sessions.
    pub fn sessions(&self) -> Result<Vec<SessionRecord>, StoreError> {
        let conn = self.lock()?;
        let mut statement = conn.prepare(
            "SELECT id, host, name, kind, agent_type, cwd, state, pid, tmux_target,
                    created_at, last_output_at, exit_code, restart_policy,
                    output_base, output_bytes, idle_ms
             FROM sessions ORDER BY created_at ASC",
        )?;
        let rows = statement.query_map([], map_session)?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    /// Update state, pid, tmux target, and exit code.
    pub fn update_session_runtime(
        &self,
        id: &SessionId,
        state: &str,
        pid: Option<u32>,
        tmux_target: Option<&str>,
        exit_code: Option<i32>,
    ) -> Result<(), StoreError> {
        self.lock()?.execute(
            "UPDATE sessions SET state = ?2, pid = ?3, tmux_target = ?4, exit_code = ?5
             WHERE id = ?1",
            params![id.0, state, pid.map(i64::from), tmux_target, exit_code],
        )?;
        Ok(())
    }

    /// Update last output timestamp.
    pub fn touch_output(&self, id: &SessionId, ts: u64) -> Result<(), StoreError> {
        self.lock()?.execute(
            "UPDATE sessions SET last_output_at = ?2 WHERE id = ?1",
            params![id.0, ts as i64],
        )?;
        Ok(())
    }

    /// Update log offsets.
    pub fn set_output_meta(&self, id: &SessionId, base: u64, bytes: u64) -> Result<(), StoreError> {
        self.lock()?.execute(
            "UPDATE sessions SET output_base = ?2, output_bytes = ?3 WHERE id = ?1",
            params![id.0, base as i64, bytes as i64],
        )?;
        Ok(())
    }

    /// Delete a session row.
    pub fn delete_session(&self, id: &SessionId) -> Result<(), StoreError> {
        self.lock()?
            .execute("DELETE FROM sessions WHERE id = ?1", params![id.0])?;
        Ok(())
    }

    /// Insert a job.
    pub fn insert_job(&self, job: &JobRecord) -> Result<(), StoreError> {
        self.lock()?.execute(
            "INSERT INTO jobs
             (id, host, command, cwd, state, pid, started_at, finished_at, exit_code, tier, timeout_s)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                job.id,
                job.host,
                job.command,
                job.cwd,
                job.state,
                job.pid.map(i64::from),
                job.started_at as i64,
                job.finished_at.map(|value| value as i64),
                job.exit_code,
                job.tier,
                job.timeout_s as i64,
            ],
        )?;
        Ok(())
    }

    /// Look up a job.
    pub fn job(&self, id: &JobId) -> Result<Option<JobRecord>, StoreError> {
        self.lock()?
            .query_row(
                "SELECT id, host, command, cwd, state, pid, started_at, finished_at,
                        exit_code, tier, timeout_s
                 FROM jobs WHERE id = ?1",
                params![id.0],
                map_job,
            )
            .optional()
            .map_err(StoreError::from)
    }

    /// All jobs, newest first.
    pub fn jobs(&self) -> Result<Vec<JobRecord>, StoreError> {
        let conn = self.lock()?;
        let mut statement = conn.prepare(
            "SELECT id, host, command, cwd, state, pid, started_at, finished_at,
                    exit_code, tier, timeout_s
             FROM jobs ORDER BY started_at DESC",
        )?;
        let rows = statement.query_map([], map_job)?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    /// Move a job to a terminal state only if it is still queued or running.
    ///
    /// This closes the race between the waiter and the timeout/kill tasks.
    pub fn finish_job_if_active(
        &self,
        id: &JobId,
        state: &str,
        pid: Option<u32>,
        finished_at: u64,
        exit_code: Option<i32>,
    ) -> Result<bool, StoreError> {
        Ok(self.lock()?.execute(
            "UPDATE jobs SET state = ?2, pid = COALESCE(?3, pid), finished_at = ?4, exit_code = ?5
             WHERE id = ?1 AND state IN ('queued', 'running')",
            params![
                id.0,
                state,
                pid.map(i64::from),
                finished_at as i64,
                exit_code
            ],
        )? > 0)
    }

    /// Update job state fields.
    pub fn update_job(
        &self,
        id: &JobId,
        state: &str,
        pid: Option<u32>,
        finished_at: Option<u64>,
        exit_code: Option<i32>,
    ) -> Result<(), StoreError> {
        self.lock()?.execute(
            "UPDATE jobs SET state = ?2, pid = ?3, finished_at = ?4, exit_code = ?5
             WHERE id = ?1",
            params![
                id.0,
                state,
                pid.map(i64::from),
                finished_at.map(|value| value as i64),
                exit_code
            ],
        )?;
        Ok(())
    }

    /// Append an event and return its sequence number.
    pub fn append_event(
        &self,
        kind: &str,
        subject_id: Option<&str>,
        severity: &str,
        summary: &str,
        data: &Value,
        host: &str,
    ) -> Result<i64, StoreError> {
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO events (ts, kind, subject_id, severity, summary, data_json, host)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                now_unix() as i64,
                kind,
                subject_id,
                severity,
                summary,
                serde_json::to_string(data)?,
                host
            ],
        )?;
        Ok(conn.last_insert_rowid())
    }

    /// Events after a cursor.
    pub fn events_since(
        &self,
        cursor: i64,
        kinds: Option<&[String]>,
        limit: u64,
    ) -> Result<Vec<EventRecord>, StoreError> {
        let conn = self.lock()?;
        let mut statement = conn.prepare(
            "SELECT seq, ts, kind, subject_id, severity, summary, data_json, host
             FROM events WHERE seq > ?1 ORDER BY seq ASC LIMIT ?2",
        )?;
        let rows = statement.query_map(params![cursor, limit.max(1) as i64], map_event)?;
        let mut events = Vec::new();
        for row in rows {
            let event = row?;
            if let Some(kinds) = kinds {
                if !kinds.iter().any(|kind| kind == &event.kind) {
                    continue;
                }
            }
            events.push(event);
        }
        Ok(events)
    }

    /// Insert a watch.
    pub fn insert_watch(&self, watch: &WatchInfo) -> Result<(), StoreError> {
        self.lock()?.execute(
            "INSERT INTO watches (id, session_id, regex, once, created_at, fired_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                watch.id.0,
                watch.session_id.0,
                watch.regex,
                i64::from(watch.once),
                watch.created_at as i64,
                watch.fired_at.map(|value| value as i64)
            ],
        )?;
        Ok(())
    }

    /// All watches.
    pub fn watches(&self) -> Result<Vec<WatchInfo>, StoreError> {
        let conn = self.lock()?;
        let mut statement = conn.prepare(
            "SELECT id, session_id, regex, once, created_at, fired_at FROM watches ORDER BY created_at ASC",
        )?;
        let rows = statement.query_map([], |row| {
            Ok(WatchInfo {
                id: WatchId(row.get(0)?),
                session_id: SessionId(row.get(1)?),
                regex: row.get(2)?,
                once: row.get::<_, i64>(3)? != 0,
                created_at: row.get::<_, i64>(4)?.max(0) as u64,
                fired_at: row
                    .get::<_, Option<i64>>(5)?
                    .map(|value| value.max(0) as u64),
            })
        })?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    /// Mark a watch as fired, deleting it when `once` is set.
    pub fn fire_watch(&self, id: &WatchId, ts: u64, once: bool) -> Result<(), StoreError> {
        let conn = self.lock()?;
        if once {
            conn.execute("DELETE FROM watches WHERE id = ?1", params![id.0])?;
        } else {
            conn.execute(
                "UPDATE watches SET fired_at = ?2 WHERE id = ?1",
                params![id.0, ts as i64],
            )?;
        }
        Ok(())
    }

    /// Delete a watch.
    pub fn delete_watch(&self, id: &WatchId) -> Result<bool, StoreError> {
        Ok(self
            .lock()?
            .execute("DELETE FROM watches WHERE id = ?1", params![id.0])?
            > 0)
    }

    /// Update the scan cursor for a session's watches.
    pub fn watch_cursor(&self, session: &SessionId) -> Result<u64, StoreError> {
        Ok(self
            .get_meta(&format!("watch_cursor:{}", session.0))?
            .and_then(|value| value.parse().ok())
            .unwrap_or(0))
    }

    /// Persist the scan cursor for a session's watches.
    pub fn set_watch_cursor(&self, session: &SessionId, cursor: u64) -> Result<(), StoreError> {
        self.set_meta(&format!("watch_cursor:{}", session.0), &cursor.to_string())
    }

    /// Insert an approval.
    pub fn insert_approval(&self, approval: &ApprovalInfo) -> Result<(), StoreError> {
        self.lock()?.execute(
            "INSERT INTO approvals
             (id, command, cwd, reason, command_hash, tier, requested_at, expires_at, state, decided_via)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                approval.id.0,
                approval.command,
                approval.cwd,
                approval.reason,
                approval.command_hash,
                approval.tier,
                approval.requested_at as i64,
                approval.expires_at as i64,
                approval.state.as_str(),
                approval.decided_via
            ],
        )?;
        Ok(())
    }

    /// Look up an approval.
    pub fn approval(&self, id: &ApprovalId) -> Result<Option<ApprovalInfo>, StoreError> {
        self.lock()?
            .query_row(
                "SELECT id, command, cwd, reason, command_hash, tier, requested_at,
                        expires_at, state, decided_via
                 FROM approvals WHERE id = ?1",
                params![id.0],
                map_approval,
            )
            .optional()
            .map_err(StoreError::from)
    }

    /// Set approval state.
    pub fn set_approval_state(
        &self,
        id: &ApprovalId,
        state: ApprovalState,
        decided_via: Option<&str>,
    ) -> Result<bool, StoreError> {
        let now = now_unix();
        Ok(self.lock()?.execute(
            "UPDATE approvals SET state = ?2, decided_via = ?3, decided_at = ?4 WHERE id = ?1",
            params![id.0, state.as_str(), decided_via, now as i64],
        )? > 0)
    }

    /// Claim an approved command for one execution. Returns false if it was
    /// not approved, expired, or already used.
    pub fn claim_approval(
        &self,
        id: &ApprovalId,
        now: u64,
    ) -> Result<Option<ApprovalInfo>, StoreError> {
        let mut conn = self.lock()?;
        let tx = conn.transaction()?;
        let approval = tx
            .query_row(
                "SELECT id, command, cwd, reason, command_hash, tier, requested_at,
                        expires_at, state, decided_via
                 FROM approvals WHERE id = ?1",
                params![id.0],
                map_approval,
            )
            .optional()?;
        let Some(approval) = approval else {
            return Ok(None);
        };
        if approval.state != ApprovalState::Approved || approval.expires_at < now {
            return Ok(None);
        }
        tx.execute(
            "UPDATE approvals SET state = 'used', decided_via = COALESCE(decided_via, 'executed')
             WHERE id = ?1 AND state = 'approved'",
            params![id.0],
        )?;
        tx.commit()?;
        Ok(Some(approval))
    }

    /// Metadata get.
    pub fn get_meta(&self, key: &str) -> Result<Option<String>, StoreError> {
        Ok(self
            .lock()?
            .query_row(
                "SELECT value FROM meta WHERE key = ?1",
                params![key],
                |row| row.get(0),
            )
            .optional()?)
    }

    /// Metadata set.
    pub fn set_meta(&self, key: &str, value: &str) -> Result<(), StoreError> {
        self.lock()?.execute(
            "INSERT INTO meta (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, value],
        )?;
        Ok(())
    }

    /// Number of jobs in queued or running state.
    pub fn active_job_count(&self) -> Result<u64, StoreError> {
        Ok(self.lock()?.query_row(
            "SELECT COUNT(*) FROM jobs WHERE state IN ('queued', 'running')",
            [],
            |row| row.get::<_, i64>(0),
        )? as u64)
    }

    /// Number of sessions not exited or failed.
    pub fn live_session_count(&self) -> Result<u64, StoreError> {
        Ok(self.lock()?.query_row(
            "SELECT COUNT(*) FROM sessions WHERE state NOT IN ('exited', 'failed')",
            [],
            |row| row.get::<_, i64>(0),
        )? as u64)
    }
}

impl SessionRecord {
    /// Convert to the public type.
    pub fn to_info(&self, idle_ms: u64) -> SessionInfo {
        let state = parse_session_state(&self.state);
        SessionInfo {
            id: SessionId(self.id.clone()),
            host: self.host.clone(),
            name: self.name.clone(),
            kind: if self.kind == "tmux" {
                SessionKind::Tmux
            } else {
                SessionKind::Pty
            },
            agent_type: self.agent_type.clone(),
            cwd: self.cwd.clone(),
            state,
            pid: self.pid,
            tmux_target: self.tmux_target.clone(),
            created_at: self.created_at,
            last_output_at: self.last_output_at,
            exit_code: self.exit_code,
            idle_ms,
            status: status_line(state, idle_ms),
        }
    }
}

impl JobRecord {
    /// Convert to the public type.
    pub fn to_info(&self) -> JobInfo {
        let state = parse_job_state(&self.state);
        JobInfo {
            id: JobId(self.id.clone()),
            host: self.host.clone(),
            command: self.command.clone(),
            cwd: self.cwd.clone(),
            state,
            pid: self.pid,
            started_at: self.started_at,
            finished_at: self.finished_at,
            exit_code: self.exit_code,
            tier: self.tier.clone(),
            running: matches!(state, JobState::Queued | JobState::Running),
        }
    }
}

impl EventRecord {
    /// Convert to the public type.
    pub fn to_event(&self) -> Event {
        Event {
            seq: self.seq,
            ts: self.ts,
            kind: parse_event_kind(&self.kind),
            subject_id: self.subject_id.clone(),
            severity: if self.severity == "critical" {
                Severity::Critical
            } else if self.severity == "warning" {
                Severity::Warning
            } else {
                Severity::Info
            },
            summary: self.summary.clone(),
            data: self.data.clone(),
            host: self.host.clone(),
        }
    }
}

fn map_session(row: &rusqlite::Row<'_>) -> rusqlite::Result<SessionRecord> {
    Ok(SessionRecord {
        id: row.get(0)?,
        host: row.get(1)?,
        name: row.get(2)?,
        kind: row.get(3)?,
        agent_type: row.get(4)?,
        cwd: row.get(5)?,
        state: row.get(6)?,
        pid: row
            .get::<_, Option<i64>>(7)?
            .map(|value| value.max(0) as u32),
        tmux_target: row.get(8)?,
        created_at: row.get::<_, i64>(9)?.max(0) as u64,
        last_output_at: row.get::<_, i64>(10)?.max(0) as u64,
        exit_code: row.get(11)?,
        restart_policy: row.get(12)?,
        output_base: row.get::<_, i64>(13)?.max(0) as u64,
        output_bytes: row.get::<_, i64>(14)?.max(0) as u64,
        idle_ms: row.get::<_, i64>(15)?.max(0) as u64,
    })
}

fn map_job(row: &rusqlite::Row<'_>) -> rusqlite::Result<JobRecord> {
    Ok(JobRecord {
        id: row.get(0)?,
        host: row.get(1)?,
        command: row.get(2)?,
        cwd: row.get(3)?,
        state: row.get(4)?,
        pid: row
            .get::<_, Option<i64>>(5)?
            .map(|value| value.max(0) as u32),
        started_at: row.get::<_, i64>(6)?.max(0) as u64,
        finished_at: row
            .get::<_, Option<i64>>(7)?
            .map(|value| value.max(0) as u64),
        exit_code: row.get(8)?,
        tier: row.get(9)?,
        timeout_s: row.get::<_, i64>(10)?.max(0) as u64,
    })
}

fn map_event(row: &rusqlite::Row<'_>) -> rusqlite::Result<EventRecord> {
    let data: String = row.get(6)?;
    Ok(EventRecord {
        seq: row.get(0)?,
        ts: row.get::<_, i64>(1)?.max(0) as u64,
        kind: row.get(2)?,
        subject_id: row.get(3)?,
        severity: row.get(4)?,
        summary: row.get(5)?,
        data: serde_json::from_str(&data).unwrap_or(Value::Null),
        host: row.get(7)?,
    })
}

fn map_approval(row: &rusqlite::Row<'_>) -> rusqlite::Result<ApprovalInfo> {
    let state: String = row.get(8)?;
    Ok(ApprovalInfo {
        id: ApprovalId(row.get(0)?),
        command: row.get(1)?,
        cwd: row.get(2)?,
        reason: row.get(3)?,
        command_hash: row.get(4)?,
        tier: row.get(5)?,
        requested_at: row.get::<_, i64>(6)?.max(0) as u64,
        expires_at: row.get::<_, i64>(7)?.max(0) as u64,
        state: parse_approval_state(&state),
        decided_via: row.get(9)?,
    })
}

fn parse_session_state(value: &str) -> SessionState {
    match value {
        "idle" => SessionState::Idle,
        "awaiting_input" => SessionState::AwaitingInput,
        "exited" => SessionState::Exited,
        "failed" => SessionState::Failed,
        _ => SessionState::Running,
    }
}

fn parse_job_state(value: &str) -> JobState {
    match value {
        "queued" => JobState::Queued,
        "ok" => JobState::Ok,
        "failed" => JobState::Failed,
        "killed" => JobState::Killed,
        "timeout" => JobState::Timeout,
        _ => JobState::Running,
    }
}

fn parse_event_kind(value: &str) -> EventKind {
    match value {
        "session_started" => EventKind::SessionStarted,
        "session_state" => EventKind::SessionState,
        "session_exited" => EventKind::SessionExited,
        "job_started" => EventKind::JobStarted,
        "job_finished" => EventKind::JobFinished,
        "watch_matched" => EventKind::WatchMatched,
        "approval_requested" => EventKind::ApprovalRequested,
        "approval_decided" => EventKind::ApprovalDecided,
        "notification" => EventKind::Notification,
        _ => EventKind::System,
    }
}

fn parse_approval_state(value: &str) -> ApprovalState {
    match value {
        "approved" => ApprovalState::Approved,
        "denied" => ApprovalState::Denied,
        "expired" => ApprovalState::Expired,
        "used" => ApprovalState::Used,
        _ => ApprovalState::Pending,
    }
}

fn status_line(state: SessionState, idle_ms: u64) -> String {
    match state {
        SessionState::Running => format!("running, {idle_ms} ms without output"),
        SessionState::Idle => "idle, waiting for input".to_owned(),
        SessionState::AwaitingInput => "awaiting input or approval".to_owned(),
        SessionState::Exited => "exited".to_owned(),
        SessionState::Failed => "failed".to_owned(),
    }
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn session() -> SessionRecord {
        SessionRecord {
            id: "s1".to_owned(),
            host: "local".to_owned(),
            name: "agent".to_owned(),
            kind: "pty".to_owned(),
            agent_type: "claude-code".to_owned(),
            cwd: "/srv".to_owned(),
            state: "running".to_owned(),
            pid: Some(42),
            tmux_target: None,
            created_at: 1,
            last_output_at: 2,
            exit_code: None,
            restart_policy: "never".to_owned(),
            output_base: 0,
            output_bytes: 0,
            idle_ms: 4000,
        }
    }

    #[test]
    fn session_round_trip() {
        let store = Store::open_in_memory().unwrap();
        store.insert_session(&session()).unwrap();
        let loaded = store.session(&SessionId("s1".to_owned())).unwrap().unwrap();
        assert_eq!(loaded.name, "agent");
        assert_eq!(loaded.pid, Some(42));
        assert_eq!(loaded.to_info(0).state, SessionState::Running);
    }

    #[test]
    fn events_are_monotonic_and_filterable() {
        let store = Store::open_in_memory().unwrap();
        let first = store
            .append_event(
                "job_finished",
                Some("j1"),
                "info",
                "done",
                &Value::Null,
                "local",
            )
            .unwrap();
        let second = store
            .append_event(
                "session_state",
                Some("s1"),
                "info",
                "idle",
                &Value::Null,
                "local",
            )
            .unwrap();
        assert!(second > first);
        let all = store.events_since(0, None, 10).unwrap();
        assert_eq!(all.len(), 2);
        let filtered = store
            .events_since(0, Some(&["job_finished".to_owned()]), 10)
            .unwrap();
        assert_eq!(filtered.len(), 1);
    }

    #[test]
    fn approvals_are_claimed_once() {
        let store = Store::open_in_memory().unwrap();
        let approval = ApprovalInfo {
            id: ApprovalId("a1".to_owned()),
            command: "whoami".to_owned(),
            cwd: "/srv".to_owned(),
            reason: "test".to_owned(),
            command_hash: "hash".to_owned(),
            tier: "root".to_owned(),
            requested_at: 1,
            expires_at: 1_000,
            state: ApprovalState::Pending,
            decided_via: None,
        };
        store.insert_approval(&approval).unwrap();
        assert!(store.claim_approval(&approval.id, 10).unwrap().is_none());
        assert!(store
            .set_approval_state(&approval.id, ApprovalState::Approved, Some("test"))
            .unwrap());
        assert!(store.claim_approval(&approval.id, 10).unwrap().is_some());
        assert!(store.claim_approval(&approval.id, 10).unwrap().is_none());
    }

    #[test]
    fn state_database_opens_on_disk() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path().join("state.sqlite3")).unwrap();
        store
            .append_event("system", None, "info", "ok", &Value::Null, "local")
            .unwrap();
    }

    #[test]
    fn expired_approval_cannot_be_claimed() {
        let store = Store::open_in_memory().unwrap();
        let approval = ApprovalInfo {
            id: ApprovalId("a2".to_owned()),
            command: "id".to_owned(),
            cwd: "/srv".to_owned(),
            reason: "test".to_owned(),
            command_hash: "hash".to_owned(),
            tier: "root".to_owned(),
            requested_at: 1,
            expires_at: 5,
            state: ApprovalState::Approved,
            decided_via: Some("test".to_owned()),
        };
        store.insert_approval(&approval).unwrap();
        assert!(store.claim_approval(&approval.id, 10).unwrap().is_none());
    }
}
