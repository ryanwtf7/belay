//! Detached job execution and output tails.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use belay_proto::event::{EventKind, Severity};
use belay_proto::ids::JobId;
use belay_proto::ipc::{JobListData, JobStatusData, JobWaitData};
use belay_proto::job::{JobInfo, JobState, JobTailResult};
use belay_proto::{ErrorCode, ToolError};
use serde_json::json;
use tokio::sync::Mutex;

use crate::config::Config;
use crate::event::EventHub;
use crate::policy::{CommandDecision, Policy};
use crate::store::{JobRecord, Store};

/// Runs detached jobs and reconciles them after daemon restarts.
pub struct JobManager {
    store: Arc<Store>,
    config: Arc<Config>,
    policy: Arc<Policy>,
    events: Arc<EventHub>,
    timeout_tasks: Mutex<Vec<tokio::task::JoinHandle<()>>>,
}

impl JobManager {
    /// Build a job manager.
    pub fn new(
        store: Arc<Store>,
        config: Arc<Config>,
        policy: Arc<Policy>,
        events: Arc<EventHub>,
    ) -> Self {
        Self {
            store,
            config,
            policy,
            events,
            timeout_tasks: Mutex::new(Vec::new()),
        }
    }

    /// Start a detached job.
    pub async fn start(
        &self,
        command: String,
        cwd: Option<String>,
        timeout_s: u64,
        tier: String,
    ) -> Result<JobInfo, ToolError> {
        match self.policy.assess_command(&command) {
            CommandDecision::Allow => {}
            CommandDecision::RequiresApproval => {
                return Err(ToolError::new(
                    ErrorCode::ApprovalRequired,
                    "command matches an approval rule; use root_exec for a gated execution",
                ))
            }
            CommandDecision::Deny(reason) => {
                return Err(ToolError::new(ErrorCode::Denied, reason));
            }
        }
        if self.store.active_job_count().map_err(store_error)? >= self.config.daemon.max_jobs {
            return Err(ToolError::new(
                ErrorCode::RateLimited,
                "job concurrency cap reached",
            ));
        }
        let cwd = cwd.unwrap_or_else(|| "/srv".to_owned());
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
        let id = JobId::new();
        let dir = self.config.jobs_dir().join(&id.0);
        std::fs::create_dir_all(&dir)
            .map_err(|error| ToolError::new(ErrorCode::Internal, error.to_string()))?;
        let stdout_path = dir.join("stdout.log");
        let stderr_path = dir.join("stderr.log");
        let exit_path = dir.join("exit.json");
        let tmp_exit = dir.join("exit.tmp");
        let stdout = File::create(&stdout_path)
            .map_err(|error| ToolError::new(ErrorCode::Internal, error.to_string()))?;
        let stderr = File::create(&stderr_path)
            .map_err(|error| ToolError::new(ErrorCode::Internal, error.to_string()))?;

        let script = format!(
            "{command}\n__belay_status=$?\nprintf '%s' \"$__belay_status\" > {tmp}\nmv {tmp} {exit}",
            command = command,
            tmp = shell_quote(&tmp_exit),
            exit = shell_quote(&exit_path)
        );
        let mut process = Command::new("setsid");
        process
            .arg("sh")
            .arg("-c")
            .arg(script)
            .current_dir(&cwd)
            .env("BELAY_JOB_ID", &id.0)
            .stdout(Stdio::from(stdout))
            .stderr(Stdio::from(stderr))
            .stdin(Stdio::null());
        let mut child = process.spawn().map_err(|error| {
            ToolError::new(ErrorCode::Internal, format!("cannot start job: {error}"))
        })?;
        let pid = child.id();
        let started_at = now_unix();
        let record = JobRecord {
            id: id.0.clone(),
            host: "local".to_owned(),
            command: command.clone(),
            cwd: cwd.display().to_string(),
            state: "running".to_owned(),
            pid: Some(pid),
            started_at,
            finished_at: None,
            exit_code: None,
            tier,
            timeout_s,
        };
        self.store.insert_job(&record).map_err(store_error)?;
        let _ = self.events.emit(
            EventKind::JobStarted,
            Some(&id.0),
            Severity::Info,
            format!("job {id} started"),
            json!({ "command": redact_command(&command), "pid": pid }),
        );

        let store = Arc::clone(&self.store);
        let events = Arc::clone(&self.events);
        let job_id = id.clone();
        let exit_path_clone = exit_path.clone();
        tokio::task::spawn_blocking(move || {
            let status = child.wait();
            let exit_code = read_exit_code(&exit_path_clone)
                .or_else(|| status.ok().and_then(|status| status.code()));
            finalize_job(&store, &events, &job_id, exit_code);
        });

        if timeout_s > 0 {
            let manager = self.clone_handle();
            let job_id = id.clone();
            let task = tokio::spawn(async move {
                tokio::time::sleep(Duration::from_secs(timeout_s)).await;
                let _ = manager.kill_internal(&job_id, JobState::Timeout).await;
            });
            self.timeout_tasks.lock().await.push(task);
        }

        self.store
            .job(&id)
            .map_err(store_error)?
            .map(|record| record.to_info())
            .ok_or_else(|| ToolError::new(ErrorCode::Internal, "job disappeared"))
    }

    fn clone_handle(&self) -> JobHandle {
        JobHandle {
            store: Arc::clone(&self.store),
            events: Arc::clone(&self.events),
        }
    }

    /// Get a job.
    pub fn status(&self, id: &JobId) -> Result<JobStatusData, ToolError> {
        let job = self
            .store
            .job(id)
            .map_err(store_error)?
            .ok_or_else(|| ToolError::new(ErrorCode::NotFound, "unknown job"))?;
        Ok(JobStatusData { job: job.to_info() })
    }

    /// List jobs.
    pub fn list(&self) -> Result<JobListData, ToolError> {
        let jobs = self
            .store
            .jobs()
            .map_err(store_error)?
            .into_iter()
            .map(|job| job.to_info())
            .collect();
        Ok(JobListData { jobs })
    }

    /// Tail both streams from a cursor.
    pub fn tail(
        &self,
        id: &JobId,
        since: Option<u64>,
        max_bytes: u64,
    ) -> Result<JobTailResult, ToolError> {
        let job = self
            .store
            .job(id)
            .map_err(store_error)?
            .ok_or_else(|| ToolError::new(ErrorCode::NotFound, "unknown job"))?;
        let dir = self.config.jobs_dir().join(&id.0);
        let since = since.unwrap_or(0);
        let max_bytes = max_bytes.clamp(1, 1024 * 1024);
        let (stdout, stdout_cursor, stdout_more) =
            read_from(&dir.join("stdout.log"), since, max_bytes)?;
        let (stderr, stderr_cursor, stderr_more) =
            read_from(&dir.join("stderr.log"), since, max_bytes)?;
        Ok(JobTailResult {
            state: job.to_info().state,
            stdout,
            stderr,
            stdout_cursor,
            stderr_cursor,
            truncated: stdout_more || stderr_more,
        })
    }

    /// Wait for a job to leave queued/running.
    pub async fn wait(&self, id: &JobId, timeout_ms: u64) -> Result<JobWaitData, ToolError> {
        let deadline = tokio::time::Instant::now() + Duration::from_millis(timeout_ms.min(25_000));
        loop {
            let job = self
                .store
                .job(id)
                .map_err(store_error)?
                .ok_or_else(|| ToolError::new(ErrorCode::NotFound, "unknown job"))?;
            let info = job.to_info();
            if !info.running {
                return Ok(JobWaitData {
                    finished: true,
                    job: info,
                });
            }
            if tokio::time::Instant::now() >= deadline {
                return Ok(JobWaitData {
                    finished: false,
                    job: info,
                });
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    /// Kill a job.
    pub async fn kill(&self, id: &JobId) -> Result<JobInfo, ToolError> {
        self.kill_internal(id, JobState::Killed).await?;
        self.status(id).map(|data| data.job)
    }

    async fn kill_internal(&self, id: &JobId, state: JobState) -> Result<(), ToolError> {
        let Some(job) = self.store.job(id).map_err(store_error)? else {
            return Err(ToolError::new(ErrorCode::NotFound, "unknown job"));
        };
        if !matches!(
            parse_state(&job.state),
            JobState::Running | JobState::Queued
        ) {
            return Ok(());
        }
        let updated = self
            .store
            .finish_job_if_active(id, state_str(state), job.pid, now_unix(), None)
            .map_err(store_error)?;
        if !updated {
            return Ok(());
        }
        let _ = self.events.emit(
            EventKind::JobFinished,
            Some(&id.0),
            Severity::Warning,
            format!("job {id} {}", state_str(state)),
            json!({ "state": state_str(state) }),
        );
        if let Some(pid) = job.pid {
            let _ = Command::new("kill")
                .args(["-TERM", &format!("-{pid}")])
                .status();
            tokio::time::sleep(Duration::from_millis(200)).await;
            let _ = Command::new("kill")
                .args(["-KILL", &format!("-{pid}")])
                .status();
        }
        Ok(())
    }

    /// Reconcile jobs left running by a previous daemon process.
    pub fn recover(&self) -> Result<(), ToolError> {
        for job in self.store.jobs().map_err(store_error)? {
            let state = parse_state(&job.state);
            if !matches!(state, JobState::Running | JobState::Queued) {
                continue;
            }
            let exit_path = self.config.jobs_dir().join(&job.id).join("exit.json");
            if let Some(code) = read_exit_code(&exit_path) {
                finalize_job(
                    &self.store,
                    &self.events,
                    &JobId(job.id.clone()),
                    Some(code),
                );
                continue;
            }
            let alive = job.pid.is_some_and(pid_alive);
            if !alive {
                let _ = self.store.update_job(
                    &JobId(job.id.clone()),
                    "failed",
                    job.pid,
                    Some(now_unix()),
                    None,
                );
                let _ = self.events.emit(
                    EventKind::JobFinished,
                    Some(&job.id),
                    Severity::Warning,
                    format!("job {} was lost before completion", job.id),
                    json!({ "state": "failed" }),
                );
                continue;
            }
            let store = Arc::clone(&self.store);
            let events = Arc::clone(&self.events);
            let id = JobId(job.id.clone());
            let exit_path = exit_path.clone();
            tokio::spawn(async move {
                loop {
                    if let Some(code) = read_exit_code(&exit_path) {
                        finalize_job(&store, &events, &id, Some(code));
                        break;
                    }
                    let Some(job) = store.job(&id).ok().flatten() else {
                        break;
                    };
                    if !job.pid.is_some_and(pid_alive) {
                        finalize_job(&store, &events, &id, None);
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(500)).await;
                }
            });
        }
        Ok(())
    }
}

struct JobHandle {
    store: Arc<Store>,
    events: Arc<EventHub>,
}

impl JobHandle {
    async fn kill_internal(&self, id: &JobId, state: JobState) -> Result<(), ToolError> {
        let Some(job) = self.store.job(id).map_err(store_error)? else {
            return Ok(());
        };
        if !matches!(
            parse_state(&job.state),
            JobState::Running | JobState::Queued
        ) {
            return Ok(());
        }
        let updated = self
            .store
            .finish_job_if_active(id, state_str(state), job.pid, now_unix(), None)
            .map_err(store_error)?;
        if !updated {
            return Ok(());
        }
        let _ = self.events.emit(
            EventKind::JobFinished,
            Some(&id.0),
            Severity::Warning,
            format!("job {id} {}", state_str(state)),
            json!({ "state": state_str(state) }),
        );
        if let Some(pid) = job.pid {
            let _ = Command::new("kill")
                .args(["-TERM", &format!("-{pid}")])
                .status();
            tokio::time::sleep(Duration::from_millis(200)).await;
            let _ = Command::new("kill")
                .args(["-KILL", &format!("-{pid}")])
                .status();
        }
        Ok(())
    }
}

fn finalize_job(store: &Store, events: &EventHub, id: &JobId, exit_code: Option<i32>) {
    let Ok(Some(job)) = store.job(id) else {
        return;
    };
    if !matches!(
        parse_state(&job.state),
        JobState::Running | JobState::Queued
    ) {
        return;
    }
    let state = if exit_code == Some(0) { "ok" } else { "failed" };
    let Ok(updated) = store.finish_job_if_active(id, state, job.pid, now_unix(), exit_code) else {
        return;
    };
    if !updated {
        return;
    }
    let _ = events.emit(
        EventKind::JobFinished,
        Some(&id.0),
        if state == "ok" {
            Severity::Info
        } else {
            Severity::Warning
        },
        format!(
            "job {id} finished with exit code {}",
            exit_code.unwrap_or(-1)
        ),
        json!({ "state": state, "exit_code": exit_code }),
    );
}

fn parse_state(value: &str) -> JobState {
    match value {
        "queued" => JobState::Queued,
        "ok" => JobState::Ok,
        "failed" => JobState::Failed,
        "killed" => JobState::Killed,
        "timeout" => JobState::Timeout,
        _ => JobState::Running,
    }
}

fn state_str(state: JobState) -> &'static str {
    match state {
        JobState::Queued => "queued",
        JobState::Running => "running",
        JobState::Ok => "ok",
        JobState::Failed => "failed",
        JobState::Killed => "killed",
        JobState::Timeout => "timeout",
    }
}

fn read_exit_code(path: &Path) -> Option<i32> {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|text| text.trim().parse().ok())
}

fn read_from(path: &Path, since: u64, max_bytes: u64) -> Result<(String, u64, bool), ToolError> {
    let mut file = match File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok((String::new(), since, false))
        }
        Err(error) => return Err(ToolError::new(ErrorCode::Internal, error.to_string())),
    };
    let len = file
        .metadata()
        .map_err(|error| ToolError::new(ErrorCode::Internal, error.to_string()))?
        .len();
    let start = since.min(len);
    file.seek(SeekFrom::Start(start))
        .map_err(|error| ToolError::new(ErrorCode::Internal, error.to_string()))?;
    let to_read = (len - start).min(max_bytes);
    let mut buffer = vec![0u8; to_read as usize];
    let read = file
        .read(&mut buffer)
        .map_err(|error| ToolError::new(ErrorCode::Internal, error.to_string()))?;
    buffer.truncate(read);
    Ok((
        String::from_utf8_lossy(&buffer).into_owned(),
        start + read as u64,
        start + (read as u64) < len,
    ))
}

fn pid_alive(pid: u32) -> bool {
    Path::new(&format!("/proc/{pid}")).exists()
}

fn shell_quote(path: &Path) -> String {
    format!("'{}'", path.display().to_string().replace('\'', "'\\''"))
}

fn redact_command(command: &str) -> String {
    let mut text = command.chars().take(200).collect::<String>();
    if command.len() > 200 {
        text.push('…');
    }
    text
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
