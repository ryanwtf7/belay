//! Session manager: PTY and tmux backends, cursors, screens, and detection.

pub mod pty;
pub mod screen;
pub mod tmux;

use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use belay_proto::event::{EventKind, Severity};
use belay_proto::ids::SessionId;
use belay_proto::session::{
    ReadMode, SessionInfo, SessionReadResult, SessionScreenResult, SessionState, SessionWaitResult,
    WaitUntil,
};
use belay_proto::{ErrorCode, ToolError};
use regex::Regex;
use serde_json::json;
use tokio::sync::Mutex;

use crate::agent::AgentConfig;
use crate::config::Config;
use crate::event::EventHub;
use crate::policy::Policy;
use crate::store::{SessionRecord, Store};

struct LiveSession {
    writer: Option<Box<dyn Write + Send>>,
}

/// Runs and inspects agent sessions.
pub struct SessionManager {
    store: Arc<Store>,
    config: Arc<Config>,
    policy: Arc<Policy>,
    events: Arc<EventHub>,
    agents: Arc<HashMap<String, AgentConfig>>,
    live: Mutex<HashMap<String, LiveSession>>,
}

impl SessionManager {
    /// Build a session manager.
    pub fn new(
        store: Arc<Store>,
        config: Arc<Config>,
        policy: Arc<Policy>,
        events: Arc<EventHub>,
        agents: HashMap<String, AgentConfig>,
    ) -> Self {
        Self {
            store,
            config,
            policy,
            events,
            agents: Arc::new(agents),
            live: Mutex::new(HashMap::new()),
        }
    }

    /// Mark PTY sessions left running by a previous daemon as failed.
    ///
    /// A PTY master cannot be reattached across process death. tmux sessions
    /// are left alone; the detector reattaches to them.
    pub fn reconcile_after_restart(&self) -> Result<(), ToolError> {
        let sessions = self.store.sessions().map_err(store_error)?;
        for record in sessions {
            if record.kind == "pty"
                && matches!(record.state.as_str(), "running" | "idle" | "awaiting_input")
            {
                self.store
                    .update_session_runtime(
                        &SessionId(record.id.clone()),
                        "failed",
                        record.pid,
                        None,
                        None,
                    )
                    .map_err(store_error)?;
                let _ = self.events.emit(
                    EventKind::SessionExited,
                    Some(&record.id),
                    Severity::Warning,
                    format!("session {} was detached by a daemon restart", record.id),
                    json!({ "reason": "pty_master_detached" }),
                );
            }
        }
        Ok(())
    }

    /// List sessions, refreshing state first.
    pub async fn list(&self) -> Result<Vec<SessionInfo>, ToolError> {
        self.refresh_states().await;
        let now = now_unix();
        Ok(self
            .store
            .sessions()
            .map_err(store_error)?
            .into_iter()
            .map(|record| record.to_info(idle_ms(&record, now)))
            .collect())
    }

    /// Start an agent session.
    pub async fn start(
        &self,
        agent_type: &str,
        name: Option<String>,
        cwd: Option<String>,
        prompt: Option<String>,
    ) -> Result<SessionInfo, ToolError> {
        if self.store.live_session_count().map_err(store_error)? >= self.config.daemon.max_sessions
        {
            return Err(ToolError::new(
                ErrorCode::RateLimited,
                "session cap reached",
            ));
        }
        let agent = self
            .agents
            .get(agent_type)
            .ok_or_else(|| {
                ToolError::new(
                    ErrorCode::NotFound,
                    format!("unknown agent type: {agent_type}"),
                )
            })?
            .clone();
        let cwd = cwd
            .or_else(|| agent.cwd_default.clone())
            .unwrap_or_else(|| "/srv".to_owned());
        let cwd = self
            .policy
            .read_path(&cwd, belay_proto::Scope::Operate)
            .map_err(|error| ToolError::new(ErrorCode::InvalidRequest, error.to_string()))?;
        if !cwd.is_dir() {
            return Err(ToolError::new(
                ErrorCode::InvalidRequest,
                "cwd is not a directory",
            ));
        }
        let id = SessionId::new();
        let name = name.unwrap_or_else(|| format!("{agent_type}-{}", short_id(&id)));
        let log_dir = self.config.sessions_dir().join(&id.0);
        std::fs::create_dir_all(&log_dir)
            .map_err(|error| ToolError::new(ErrorCode::Internal, error.to_string()))?;
        let log_path = log_dir.join("output.log");
        std::fs::File::create(&log_path)
            .map_err(|error| ToolError::new(ErrorCode::Internal, error.to_string()))?;
        let record = SessionRecord {
            id: id.0.clone(),
            host: "local".to_owned(),
            name: name.clone(),
            kind: if agent.backend == "tmux" {
                "tmux"
            } else {
                "pty"
            }
            .to_owned(),
            agent_type: agent_type.to_owned(),
            cwd: cwd.display().to_string(),
            state: "running".to_owned(),
            pid: None,
            tmux_target: None,
            created_at: now_unix(),
            last_output_at: now_unix(),
            exit_code: None,
            restart_policy: agent.restart.clone().unwrap_or_else(|| "never".to_owned()),
            output_base: 0,
            output_bytes: 0,
            idle_ms: agent.idle_ms,
        };
        self.store.insert_session(&record).map_err(store_error)?;
        if let Err(error) = self.launch(&record, &agent).await {
            let _ = self
                .store
                .update_session_runtime(&id, "failed", None, None, None);
            return Err(error);
        }
        let _ = self.events.emit(
            EventKind::SessionStarted,
            Some(&id.0),
            Severity::Info,
            format!("session {id} ({name}) started"),
            json!({ "agent_type": agent_type, "cwd": cwd, "kind": record.kind }),
        );
        if let Some(prompt) = prompt {
            tokio::time::sleep(Duration::from_millis(400)).await;
            self.send(&id, &prompt, true).await?;
        }
        self.info(&id).await
    }

    async fn launch(&self, record: &SessionRecord, agent: &AgentConfig) -> Result<(), ToolError> {
        let cwd = PathBuf::from(&record.cwd);
        if agent.backend == "tmux" {
            let target = format!("belay-{}", short_id(&SessionId(record.id.clone())));
            if !tmux::available() {
                return Err(ToolError::new(
                    ErrorCode::Internal,
                    "tmux backend requested but tmux is not installed",
                ));
            }
            tmux::new_session(&target, &cwd, &agent.command, &agent.env)?;
            let log_path = self.log_path(&record.id);
            tmux::pipe_pane(&target, &log_path)?;
            let pid = tmux::pane_pid(&target);
            self.store
                .update_session_runtime(
                    &SessionId(record.id.clone()),
                    "running",
                    pid,
                    Some(&target),
                    None,
                )
                .map_err(store_error)?;
            self.live
                .lock()
                .await
                .insert(record.id.clone(), LiveSession { writer: None });
            return Ok(());
        }

        let launch_start = pty::spawn(&agent.command, &cwd, &agent.env)?;
        let id = SessionId(record.id.clone());
        self.store
            .update_session_runtime(&id, "running", launch_start.pid, None, None)
            .map_err(store_error)?;
        self.live.lock().await.insert(
            record.id.clone(),
            LiveSession {
                writer: Some(launch_start.writer),
            },
        );

        let store = Arc::clone(&self.store);
        let config = Arc::clone(&self.config);
        let id_for_reader = record.id.clone();
        let mut reader = launch_start.reader;
        tokio::task::spawn_blocking(move || {
            let mut buffer = [0u8; 8192];
            loop {
                match reader.read(&mut buffer) {
                    Ok(0) | Err(_) => break,
                    Ok(read) => {
                        if append_bytes(&store, &config, &id_for_reader, &buffer[..read]).is_err() {
                            break;
                        }
                    }
                }
            }
        });

        let events = Arc::clone(&self.events);
        let store_for_wait = Arc::clone(&self.store);
        let id_for_wait = id.clone();
        let mut child = launch_start.child;
        tokio::task::spawn_blocking(move || {
            let code = child.wait().ok().map(|status| status.exit_code() as i32);
            if let Ok(Some(record)) = store_for_wait.session(&id_for_wait) {
                if !matches!(record.state.as_str(), "exited" | "failed") {
                    let _ = store_for_wait.update_session_runtime(
                        &id_for_wait,
                        "exited",
                        record.pid,
                        record.tmux_target.as_deref(),
                        code,
                    );
                    let _ = events.emit(
                        EventKind::SessionExited,
                        Some(&id_for_wait.0),
                        Severity::Info,
                        format!("session {id_for_wait} exited"),
                        json!({ "exit_code": code }),
                    );
                }
            }
        });
        Ok(())
    }

    /// Adopt an existing tmux session.
    pub async fn adopt(
        &self,
        target: &str,
        name: Option<String>,
    ) -> Result<SessionInfo, ToolError> {
        if target.is_empty()
            || target.len() > 128
            || target.starts_with('-')
            || !target
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.' | ':'))
        {
            return Err(ToolError::new(
                ErrorCode::InvalidRequest,
                "invalid tmux target",
            ));
        }
        if !tmux::exists(target) {
            return Err(ToolError::new(
                ErrorCode::NotFound,
                format!("tmux target not found: {target}"),
            ));
        }
        let id = SessionId::new();
        let name = name.unwrap_or_else(|| format!("adopted-{}", short_id(&id)));
        let log_dir = self.config.sessions_dir().join(&id.0);
        std::fs::create_dir_all(&log_dir)
            .map_err(|error| ToolError::new(ErrorCode::Internal, error.to_string()))?;
        std::fs::File::create(log_dir.join("output.log"))
            .map_err(|error| ToolError::new(ErrorCode::Internal, error.to_string()))?;
        let pid = tmux::pane_pid(target);
        let record = SessionRecord {
            id: id.0.clone(),
            host: "local".to_owned(),
            name: name.clone(),
            kind: "tmux".to_owned(),
            agent_type: "adopted".to_owned(),
            cwd: "/".to_owned(),
            state: "running".to_owned(),
            pid,
            tmux_target: Some(target.to_owned()),
            created_at: now_unix(),
            last_output_at: now_unix(),
            exit_code: None,
            restart_policy: "never".to_owned(),
            output_base: 0,
            output_bytes: 0,
            idle_ms: 4000,
        };
        self.store.insert_session(&record).map_err(store_error)?;
        tmux::pipe_pane(target, &self.log_path(&id.0))?;
        self.live
            .lock()
            .await
            .insert(id.0.clone(), LiveSession { writer: None });
        let _ = self.events.emit(
            EventKind::SessionStarted,
            Some(&id.0),
            Severity::Info,
            format!("adopted tmux session {target} as {id}"),
            json!({ "target": target }),
        );
        self.info(&id).await
    }

    /// Send text.
    pub async fn send(&self, id: &SessionId, text: &str, enter: bool) -> Result<(), ToolError> {
        let record = self.record(id)?;
        if record.kind == "tmux" {
            let target = record
                .tmux_target
                .as_deref()
                .ok_or_else(|| ToolError::new(ErrorCode::Internal, "tmux target missing"))?;
            return tmux::send_text(target, text, enter);
        }
        let mut live = self.live.lock().await;
        let session = live
            .get_mut(&id.0)
            .ok_or_else(|| ToolError::new(ErrorCode::NotFound, "session is not live"))?;
        let writer = session
            .writer
            .as_mut()
            .ok_or_else(|| ToolError::new(ErrorCode::NotFound, "session writer is gone"))?;
        writer
            .write_all(text.as_bytes())
            .map_err(|error| ToolError::new(ErrorCode::Internal, error.to_string()))?;
        if enter {
            writer
                .write_all(b"\r")
                .map_err(|error| ToolError::new(ErrorCode::Internal, error.to_string()))?;
        }
        writer
            .flush()
            .map_err(|error| ToolError::new(ErrorCode::Internal, error.to_string()))?;
        Ok(())
    }

    /// Send a named key.
    pub async fn key(&self, id: &SessionId, key: &str) -> Result<(), ToolError> {
        let record = self.record(id)?;
        if record.kind == "tmux" {
            let target = record
                .tmux_target
                .as_deref()
                .ok_or_else(|| ToolError::new(ErrorCode::Internal, "tmux target missing"))?;
            return tmux::send_key(target, key);
        }
        let bytes: &[u8] = match key {
            "ctrl-c" | "C-c" => &[0x03],
            "ctrl-d" | "C-d" => &[0x04],
            "esc" | "Escape" => &[0x1b],
            "enter" | "Enter" => b"\r",
            "tab" | "Tab" => b"\t",
            "up" | "Up" => b"\x1b[A",
            "down" | "Down" => b"\x1b[B",
            "right" | "Right" => b"\x1b[C",
            "left" | "Left" => b"\x1b[D",
            "backspace" => &[0x7f],
            other => {
                return Err(ToolError::new(
                    ErrorCode::InvalidRequest,
                    format!("unsupported key: {other}"),
                ))
            }
        };
        let mut live = self.live.lock().await;
        let session = live
            .get_mut(&id.0)
            .ok_or_else(|| ToolError::new(ErrorCode::NotFound, "session is not live"))?;
        let writer = session
            .writer
            .as_mut()
            .ok_or_else(|| ToolError::new(ErrorCode::NotFound, "session writer is gone"))?;
        writer
            .write_all(bytes)
            .map_err(|error| ToolError::new(ErrorCode::Internal, error.to_string()))?;
        writer
            .flush()
            .map_err(|error| ToolError::new(ErrorCode::Internal, error.to_string()))?;
        Ok(())
    }

    /// Read output from a cursor, optionally long-polling for new bytes.
    pub async fn read(
        &self,
        id: &SessionId,
        since: Option<u64>,
        wait_ms: u64,
        max_bytes: u64,
        mode: ReadMode,
    ) -> Result<SessionReadResult, ToolError> {
        let deadline = tokio::time::Instant::now() + Duration::from_millis(wait_ms.min(25_000));
        loop {
            let record = self.record(id)?;
            let path = self.log_path(&id.0);
            let len = file_len(&path);
            let end = record.output_base + len;
            let cursor = since.unwrap_or(record.output_base);
            if cursor < record.output_base {
                return Err(ToolError::new(
                    ErrorCode::CursorExpired,
                    format!("cursor expired; oldest available is {}", record.output_base),
                ));
            }
            if end > cursor || wait_ms == 0 || tokio::time::Instant::now() >= deadline {
                return self.read_now(&record, cursor, max_bytes, mode);
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    fn read_now(
        &self,
        record: &SessionRecord,
        cursor: u64,
        max_bytes: u64,
        mode: ReadMode,
    ) -> Result<SessionReadResult, ToolError> {
        let path = self.log_path(&record.id);
        let len = file_len(&path);
        let end = record.output_base + len;
        let max_bytes = max_bytes.clamp(1, self.config.daemon.max_output_bytes);
        let start = cursor.saturating_sub(record.output_base).min(len);
        let to_read = (len - start).min(max_bytes);
        let mut file = std::fs::File::open(&path)
            .map_err(|error| ToolError::new(ErrorCode::Internal, error.to_string()))?;
        use std::io::{Read, Seek, SeekFrom};
        file.seek(SeekFrom::Start(start))
            .map_err(|error| ToolError::new(ErrorCode::Internal, error.to_string()))?;
        let mut buffer = vec![0u8; to_read as usize];
        let read = file
            .read(&mut buffer)
            .map_err(|error| ToolError::new(ErrorCode::Internal, error.to_string()))?;
        buffer.truncate(read);
        let text = match mode {
            ReadMode::Raw => String::from_utf8_lossy(&buffer).into_owned(),
            ReadMode::Text => screen::strip_ansi(&buffer),
            ReadMode::Screen => self.screen_text(record)?,
        };
        let now = now_unix();
        Ok(SessionReadResult {
            cursor: record.output_base + start + read as u64,
            oldest_cursor: record.output_base,
            text,
            state: parse_state(&record.state),
            idle_ms: idle_ms(record, now),
            truncated: start + (read as u64) < end,
        })
    }

    /// Capture the visible screen.
    pub async fn screen(&self, id: &SessionId) -> Result<SessionScreenResult, ToolError> {
        let record = self.record(id)?;
        Ok(SessionScreenResult {
            text: self.screen_text(&record)?,
            state: parse_state(&record.state),
            idle_ms: idle_ms(&record, now_unix()),
        })
    }

    fn screen_text(&self, record: &SessionRecord) -> Result<String, ToolError> {
        if record.kind == "tmux" {
            let target = record
                .tmux_target
                .as_deref()
                .ok_or_else(|| ToolError::new(ErrorCode::Internal, "tmux target missing"))?;
            return tmux::capture(target);
        }
        let bytes = screen::read_tail(&self.log_path(&record.id), 2 * 1024 * 1024)?;
        Ok(screen::render_screen(&bytes))
    }

    /// Wait for a state, exit, or regex.
    pub async fn wait(
        &self,
        id: &SessionId,
        until: WaitUntil,
        timeout_ms: u64,
    ) -> Result<SessionWaitResult, ToolError> {
        let deadline = tokio::time::Instant::now() + Duration::from_millis(timeout_ms.min(25_000));
        let regex = match &until {
            WaitUntil::Regex { pattern } => Some(
                Regex::new(pattern)
                    .map_err(|_| ToolError::new(ErrorCode::InvalidRequest, "invalid wait regex"))?,
            ),
            _ => None,
        };
        loop {
            self.refresh_one(id).await?;
            let record = self.record(id)?;
            let state = parse_state(&record.state);
            let screen = if regex.is_some() {
                Some(self.screen_text(&record).unwrap_or_default())
            } else {
                None
            };
            let matched = match &until {
                WaitUntil::Idle => state == SessionState::Idle,
                WaitUntil::AwaitingInput => state == SessionState::AwaitingInput,
                WaitUntil::Exit => matches!(state, SessionState::Exited | SessionState::Failed),
                WaitUntil::Regex { .. } => regex
                    .as_ref()
                    .is_some_and(|regex| regex.is_match(screen.as_deref().unwrap_or_default())),
            };
            if matched {
                return Ok(SessionWaitResult {
                    matched: true,
                    reason: describe_wait(&until),
                    session: record.to_info(idle_ms(&record, now_unix())),
                });
            }
            if tokio::time::Instant::now() >= deadline {
                return Ok(SessionWaitResult {
                    matched: false,
                    reason: "timeout".to_owned(),
                    session: record.to_info(idle_ms(&record, now_unix())),
                });
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    /// Stop a session.
    pub async fn stop(
        &self,
        id: &SessionId,
        signal: Option<String>,
    ) -> Result<SessionInfo, ToolError> {
        let record = self.record(id)?;
        if record.kind == "tmux" {
            if let Some(target) = &record.tmux_target {
                tmux::kill(target);
            }
        } else if let Some(pid) = record.pid {
            let signal = signal.as_deref().unwrap_or("TERM");
            let _ = std::process::Command::new("kill")
                .args([format!("-{signal}"), pid.to_string()])
                .status();
        }
        self.store
            .update_session_runtime(
                id,
                "exited",
                record.pid,
                record.tmux_target.as_deref(),
                None,
            )
            .map_err(store_error)?;
        self.live.lock().await.remove(&id.0);
        let _ = self.events.emit(
            EventKind::SessionExited,
            Some(&id.0),
            Severity::Info,
            format!("session {id} stopped"),
            json!({}),
        );
        self.info(id).await
    }

    /// Restart a managed session.
    pub async fn restart(&self, id: &SessionId) -> Result<SessionInfo, ToolError> {
        let record = self.record(id)?;
        if record.agent_type == "adopted" {
            return Err(ToolError::new(
                ErrorCode::Denied,
                "adopted sessions cannot be restarted; start a new managed session",
            ));
        }
        let agent = self
            .agents
            .get(&record.agent_type)
            .ok_or_else(|| ToolError::new(ErrorCode::NotFound, "agent definition is gone"))?
            .clone();
        if record.kind == "tmux" {
            if let Some(target) = &record.tmux_target {
                tmux::kill(target);
            }
        } else if let Some(pid) = record.pid {
            let _ = std::process::Command::new("kill")
                .arg("-TERM")
                .arg(pid.to_string())
                .status();
        }
        self.live.lock().await.remove(&id.0);
        self.store
            .update_session_runtime(id, "running", None, None, None)
            .map_err(store_error)?;
        let mut fresh = record.clone();
        fresh.state = "running".to_owned();
        fresh.pid = None;
        self.launch(&fresh, &agent).await?;
        self.info(id).await
    }

    /// Refresh state for all sessions.
    pub async fn refresh_states(&self) {
        let Ok(sessions) = self.store.sessions() else {
            return;
        };
        for record in sessions {
            if matches!(record.state.as_str(), "exited" | "failed") {
                continue;
            }
            let _ = self.refresh_record(record).await;
        }
    }

    async fn refresh_one(&self, id: &SessionId) -> Result<(), ToolError> {
        let record = self.record(id)?;
        self.refresh_record(record).await
    }

    async fn refresh_record(&self, record: SessionRecord) -> Result<(), ToolError> {
        let alive = if record.kind == "tmux" {
            record.tmux_target.as_deref().is_some_and(tmux::exists)
        } else {
            record.pid.is_some_and(pid_alive)
        };
        let next = if !alive {
            "exited"
        } else {
            let idle = idle_ms(&record, now_unix());
            if idle < record.idle_ms {
                "running"
            } else {
                let agent = self.agents.get(&record.agent_type);
                let patterns = agent.map(|agent| agent.patterns());
                let text = self.screen_text(&record).unwrap_or_default();
                let awaiting = patterns
                    .as_ref()
                    .and_then(|patterns| patterns.approval.as_ref())
                    .is_some_and(|regex| regex.is_match(&text));
                let ready = patterns
                    .as_ref()
                    .and_then(|patterns| patterns.ready.as_ref())
                    .is_some_and(|regex| regex.is_match(&text));
                if awaiting {
                    "awaiting_input"
                } else if ready || idle >= record.idle_ms {
                    "idle"
                } else {
                    "running"
                }
            }
        };
        if next != record.state {
            let _ = self.store.update_session_runtime(
                &SessionId(record.id.clone()),
                next,
                record.pid,
                record.tmux_target.as_deref(),
                record.exit_code,
            );
            let _ = self
                .events
                .session_state(&SessionId(record.id.clone()), next, &record.state);
        }
        Ok(())
    }

    /// Background state detector.
    pub fn spawn_detector(self: Arc<Self>) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            loop {
                self.refresh_states().await;
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        })
    }

    /// Background tmux output synchronizer and compactor.
    pub fn spawn_tmux_watcher(self: Arc<Self>) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            loop {
                if let Ok(sessions) = self.store.sessions() {
                    for record in sessions {
                        if record.kind == "tmux" {
                            let _ = self.sync_tmux_output(&record);
                        }
                    }
                }
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
        })
    }

    fn sync_tmux_output(&self, record: &SessionRecord) -> Result<(), ToolError> {
        let path = self.log_path(&record.id);
        let len = file_len(&path);
        if len > self.log_cap_bytes() {
            if let Some(target) = &record.tmux_target {
                tmux::unpipe(target);
                rotate_log(&self.store, &self.config, &record.id)?;
                tmux::pipe_pane(target, &path)?;
            }
            return Ok(());
        }
        if len != record.output_bytes {
            self.store
                .set_output_meta(&SessionId(record.id.clone()), record.output_base, len)
                .map_err(store_error)?;
            self.store
                .touch_output(&SessionId(record.id.clone()), now_unix())
                .map_err(store_error)?;
        }
        Ok(())
    }

    fn log_cap_bytes(&self) -> u64 {
        self.config
            .daemon
            .session_log_cap_mb
            .saturating_mul(1024 * 1024)
    }

    fn log_path(&self, id: &str) -> PathBuf {
        self.config.sessions_dir().join(id).join("output.log")
    }

    fn record(&self, id: &SessionId) -> Result<SessionRecord, ToolError> {
        self.store
            .session(id)
            .map_err(store_error)?
            .ok_or_else(|| ToolError::new(ErrorCode::NotFound, "unknown session"))
    }

    async fn info(&self, id: &SessionId) -> Result<SessionInfo, ToolError> {
        let record = self.record(id)?;
        Ok(record.to_info(idle_ms(&record, now_unix())))
    }
}

fn append_bytes(store: &Store, config: &Config, id: &str, bytes: &[u8]) -> std::io::Result<()> {
    let path = config.sessions_dir().join(id).join("output.log");
    let cap = config.daemon.session_log_cap_mb.saturating_mul(1024 * 1024);
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)?;
    let len = file.metadata()?.len();
    if len + bytes.len() as u64 > cap {
        drop(file);
        rotate_log_io(store, config, id)?;
        file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)?;
    }
    file.write_all(bytes)?;
    file.flush().ok();
    let new_len = file.metadata()?.len();
    let base = store
        .session(&SessionId(id.to_owned()))
        .ok()
        .flatten()
        .map(|record| record.output_base)
        .unwrap_or(0);
    let _ = store.set_output_meta(&SessionId(id.to_owned()), base, new_len);
    let _ = store.touch_output(&SessionId(id.to_owned()), now_unix());
    Ok(())
}

fn rotate_log(store: &Store, config: &Config, id: &str) -> Result<(), ToolError> {
    rotate_log_io(store, config, id)
        .map_err(|error| ToolError::new(ErrorCode::Internal, error.to_string()))
}

fn rotate_log_io(store: &Store, config: &Config, id: &str) -> std::io::Result<()> {
    let dir = config.sessions_dir().join(id);
    let path = dir.join("output.log");
    let len = file_len(&path);
    let base = store
        .session(&SessionId(id.to_owned()))
        .ok()
        .flatten()
        .map(|record| record.output_base)
        .unwrap_or(0);
    let rotated = dir.join("output.log.1");
    let _ = std::fs::remove_file(&rotated);
    let _ = std::fs::rename(&path, &rotated);
    std::fs::File::create(&path)?;
    let _ = store.set_output_meta(&SessionId(id.to_owned()), base + len, 0);
    Ok(())
}

fn file_len(path: &Path) -> u64 {
    std::fs::metadata(path).map(|meta| meta.len()).unwrap_or(0)
}

fn pid_alive(pid: u32) -> bool {
    Path::new(&format!("/proc/{pid}")).exists()
}

fn idle_ms(record: &SessionRecord, now: u64) -> u64 {
    now.saturating_sub(record.last_output_at)
        .saturating_mul(1000)
}

fn parse_state(value: &str) -> SessionState {
    match value {
        "idle" => SessionState::Idle,
        "awaiting_input" => SessionState::AwaitingInput,
        "exited" => SessionState::Exited,
        "failed" => SessionState::Failed,
        _ => SessionState::Running,
    }
}

fn short_id(id: &SessionId) -> String {
    id.0.chars().take(8).collect()
}

fn describe_wait(until: &WaitUntil) -> String {
    match until {
        WaitUntil::Idle => "session is idle".to_owned(),
        WaitUntil::AwaitingInput => "session is awaiting input".to_owned(),
        WaitUntil::Exit => "session exited".to_owned(),
        WaitUntil::Regex { pattern } => format!("screen matched {pattern}"),
    }
}

fn store_error(error: crate::store::StoreError) -> ToolError {
    ToolError::new(ErrorCode::Internal, error.to_string())
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}
