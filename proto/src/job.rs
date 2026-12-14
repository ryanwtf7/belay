//! Detached job types.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::ids::JobId;

/// Lifecycle of a detached job.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum JobState {
    /// Accepted, not yet spawned.
    Queued,
    /// Running.
    Running,
    /// Exited zero.
    Ok,
    /// Non-zero exit or spawn failure.
    Failed,
    /// Killed by request.
    Killed,
    /// Exceeded its timeout.
    Timeout,
}

/// Job metadata.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct JobInfo {
    /// Job id.
    pub id: JobId,
    /// Host label.
    pub host: String,
    /// Shell command.
    pub command: String,
    /// Working directory.
    pub cwd: String,
    /// State.
    pub state: JobState,
    /// Process id.
    pub pid: Option<u32>,
    /// Unix seconds.
    pub started_at: u64,
    /// Unix seconds.
    pub finished_at: Option<u64>,
    /// Exit code.
    pub exit_code: Option<i32>,
    /// Access tier used to start it.
    pub tier: String,
    /// Whether the job is still running.
    pub running: bool,
}

/// Result of `job_tail`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct JobTailResult {
    /// Job state.
    pub state: JobState,
    /// Standard output chunk.
    pub stdout: String,
    /// Standard error chunk.
    pub stderr: String,
    /// Cursor for the next stdout read.
    pub stdout_cursor: u64,
    /// Cursor for the next stderr read.
    pub stderr_cursor: u64,
    /// Whether either stream was cut at `max_bytes`.
    pub truncated: bool,
}
