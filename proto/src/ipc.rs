//! IPC envelope and requests between `belay-mcp` and `belayd`.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::ids::{ApprovalId, JobId, SessionId, WatchId};
use crate::scope::Scope;
use crate::session::{ReadMode, WaitUntil};
use crate::tool::ToolOutput;

/// One request from the MCP server, with audit context.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpcEnvelope {
    /// Tool name as exposed to the model.
    pub tool: String,
    /// Scope the caller presented.
    pub scope: Scope,
    /// The operation.
    pub request: Request,
}

/// Daemon operations.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "method", rename_all = "snake_case")]
pub enum Request {
    /// Liveness check.
    Ping,
    /// All sessions.
    SessionList,
    /// Start an agent session.
    SessionStart {
        /// Agent definition name.
        agent_type: String,
        /// Display name.
        name: Option<String>,
        /// Working directory override.
        cwd: Option<String>,
        /// Text sent after the agent starts.
        prompt: Option<String>,
    },
    /// Adopt an existing tmux session.
    SessionAdopt {
        /// Existing tmux target.
        target: String,
        /// Display name.
        name: Option<String>,
    },
    /// Send text to a session.
    SessionSend {
        /// Session id.
        id: SessionId,
        /// Text.
        text: String,
        /// Append Enter after the text.
        enter: bool,
    },
    /// Send a named key to a session.
    SessionKey {
        /// Session id.
        id: SessionId,
        /// Key name, e.g. `C-c`, `Escape`, `Up`.
        key: String,
    },
    /// Read output from a cursor.
    SessionRead {
        /// Session id.
        id: SessionId,
        /// Byte cursor. `None` reads from the oldest available byte.
        since: Option<u64>,
        /// Long-poll wait, milliseconds.
        wait_ms: u64,
        /// Maximum bytes returned.
        max_bytes: u64,
        /// Rendering mode.
        mode: ReadMode,
    },
    /// Capture the visible screen.
    SessionScreen {
        /// Session id.
        id: SessionId,
    },
    /// Wait for a state or regex.
    SessionWait {
        /// Session id.
        id: SessionId,
        /// Condition.
        until: WaitUntil,
        /// Maximum wait, milliseconds.
        timeout_ms: u64,
    },
    /// Stop a session.
    SessionStop {
        /// Session id.
        id: SessionId,
        /// Signal name; defaults to TERM.
        signal: Option<String>,
    },
    /// Restart a session's process.
    SessionRestart {
        /// Session id.
        id: SessionId,
    },
    /// Start a detached job.
    JobStart {
        /// Shell command.
        command: String,
        /// Working directory.
        cwd: Option<String>,
        /// Timeout in seconds; zero means none.
        timeout_s: u64,
        /// Access tier label.
        tier: String,
    },
    /// Job metadata.
    JobStatus {
        /// Job id.
        id: JobId,
    },
    /// Read job output.
    JobTail {
        /// Job id.
        id: JobId,
        /// Byte cursor for both streams. `None` starts at zero.
        since: Option<u64>,
        /// Maximum bytes per stream.
        max_bytes: u64,
    },
    /// Wait for a job to finish.
    JobWait {
        /// Job id.
        id: JobId,
        /// Maximum wait, milliseconds.
        timeout_ms: u64,
    },
    /// Kill a job process group.
    JobKill {
        /// Job id.
        id: JobId,
    },
    /// All jobs.
    JobList,
    /// Events after a cursor.
    EventsSince {
        /// Last seen sequence number. Zero means from the start.
        cursor: i64,
        /// Optional kind filter.
        kinds: Option<Vec<String>>,
        /// Maximum events.
        limit: u64,
    },
    /// Create a regex watch.
    WatchCreate {
        /// Session id.
        session_id: SessionId,
        /// Rust regex.
        regex: String,
        /// Fire once.
        once: bool,
    },
    /// All watches.
    WatchList,
    /// Delete a watch.
    WatchDelete {
        /// Watch id.
        id: WatchId,
    },
    /// Registered projects.
    ProjectList,
    /// Project details.
    ProjectInfo {
        /// Project name.
        name: String,
    },
    /// Run a named project task.
    ProjectRun {
        /// Project name.
        name: String,
        /// Task name.
        task: String,
    },
    /// List a directory.
    FsList {
        /// Path.
        path: String,
    },
    /// Read a file.
    FsRead {
        /// Path.
        path: String,
        /// Byte offset.
        offset: u64,
        /// Maximum bytes.
        limit: u64,
    },
    /// Write a file.
    FsWrite {
        /// Path.
        path: String,
        /// Full contents.
        content: String,
        /// Unix mode, e.g. 0644.
        mode: Option<u32>,
    },
    /// Regex search under a root.
    FsSearch {
        /// Pattern.
        pattern: String,
        /// Root to search; defaults to the first allowed root.
        root: Option<String>,
    },
    /// Apply a unified diff.
    FsPatch {
        /// Path.
        path: String,
        /// Unified diff.
        diff: String,
    },
    /// Git status.
    GitStatus {
        /// Repository path.
        path: String,
    },
    /// Git diff.
    GitDiff {
        /// Repository path.
        path: String,
        /// Include staged changes.
        staged: bool,
    },
    /// Git log.
    GitLog {
        /// Repository path.
        path: String,
        /// Number of commits.
        limit: u64,
    },
    /// Git pull --ff-only.
    GitPull {
        /// Repository path.
        path: String,
    },
    /// Git commit.
    GitCommit {
        /// Repository path.
        path: String,
        /// Commit message.
        message: String,
    },
    /// Git push.
    GitPush {
        /// Repository path.
        path: String,
    },
    /// Host metrics.
    HostStatus,
    /// systemd unit status.
    ServiceStatus {
        /// Unit name.
        unit: String,
    },
    /// systemd unit logs.
    ServiceLogs {
        /// Unit name.
        unit: String,
        /// Number of lines.
        lines: u64,
    },
    /// Restart a systemd unit.
    ServiceRestart {
        /// Unit name.
        unit: String,
    },
    /// Running containers.
    DockerPs,
    /// Container logs.
    DockerLogs {
        /// Container id or name.
        container: String,
        /// Number of lines.
        lines: u64,
    },
    /// Request root execution. Never executes directly.
    RootExec {
        /// Shell command.
        command: String,
        /// Working directory.
        cwd: Option<String>,
        /// Why it is needed.
        reason: String,
    },
    /// Run an approved root command once.
    RootRunApproved {
        /// Approval id.
        id: ApprovalId,
    },
    /// Approval details.
    ApprovalStatus {
        /// Approval id.
        id: ApprovalId,
    },
    /// Send a test notification.
    NotifyTest,
    /// Drop scopes above read.
    Lockdown {
        /// Enable or disable.
        enabled: bool,
    },
    /// Stop the MCP server and revoke tokens.
    Panic,
    /// Verify the audit chain.
    AuditVerify,
}

/// Result of every IPC request.
pub type IpcResponse = ToolOutput<Value>;

/// Job status payload.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobStatusData {
    /// Job metadata.
    pub job: crate::job::JobInfo,
}

/// Job list payload.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobListData {
    /// Jobs, newest first.
    pub jobs: Vec<crate::job::JobInfo>,
}

/// Job wait payload.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobWaitData {
    /// Whether it finished.
    pub finished: bool,
    /// Final metadata.
    pub job: crate::job::JobInfo,
}

/// Session list payload.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionListData {
    /// Sessions.
    pub sessions: Vec<crate::session::SessionInfo>,
}

/// Event list payload.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EventsData {
    /// Events after the requested cursor.
    pub events: Vec<crate::event::Event>,
    /// Cursor for the next call.
    pub cursor: i64,
}

/// Watch list payload.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WatchListData {
    /// Watches.
    pub watches: Vec<crate::event::WatchInfo>,
}

/// Approval state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalState {
    /// Waiting for the owner.
    Pending,
    /// Approved, not yet run.
    Approved,
    /// Denied by the owner.
    Denied,
    /// Expired before decision.
    Expired,
    /// Already executed once.
    Used,
}

impl ApprovalState {
    /// Wire string.
    pub fn as_str(self) -> &'static str {
        match self {
            ApprovalState::Pending => "pending",
            ApprovalState::Approved => "approved",
            ApprovalState::Denied => "denied",
            ApprovalState::Expired => "expired",
            ApprovalState::Used => "used",
        }
    }
}

/// Approval details.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalInfo {
    /// Approval id.
    pub id: ApprovalId,
    /// Command to run.
    pub command: String,
    /// Working directory.
    pub cwd: String,
    /// Reason given by the requester.
    pub reason: String,
    /// Bound command hash.
    pub command_hash: String,
    /// Tier that requested it.
    pub tier: String,
    /// Unix seconds.
    pub requested_at: u64,
    /// Unix seconds.
    pub expires_at: u64,
    /// State.
    pub state: ApprovalState,
    /// How it was decided.
    pub decided_via: Option<String>,
}

/// Approval status payload.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalStatusData {
    /// Approval.
    pub approval: ApprovalInfo,
}
