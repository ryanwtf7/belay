//! Session types shared by the daemon, the MCP server, and clients.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::ids::SessionId;

/// Which session backend owns the process.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SessionKind {
    /// A PTY started by Belay.
    Pty,
    /// A tmux session, started by Belay or adopted.
    Tmux,
}

/// Observable session state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SessionState {
    /// Producing output or actively working.
    Running,
    /// Quiet past the agent's idle threshold.
    Idle,
    /// Waiting for a decision or input, based on the agent's approval regex.
    AwaitingInput,
    /// The process ended normally.
    Exited,
    /// The process or backend failed.
    Failed,
}

/// How to render output returned by `session_read`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ReadMode {
    /// ANSI-stripped text.
    Text,
    /// Raw bytes decoded lossily.
    Raw,
    /// Current terminal screen.
    Screen,
}

/// Condition for `session_wait`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WaitUntil {
    /// Wait until the session is idle.
    Idle,
    /// Wait until the session is awaiting input.
    AwaitingInput,
    /// Wait until the session exits.
    Exit,
    /// Wait until the visible screen matches a regex.
    Regex {
        /// Regular expression, Rust syntax.
        pattern: String,
    },
}

/// A session as reported by `session_list`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SessionInfo {
    /// Session id.
    pub id: SessionId,
    /// Host label; `local` until the hub milestone.
    pub host: String,
    /// Human-readable name.
    pub name: String,
    /// Backend.
    pub kind: SessionKind,
    /// Agent definition used to start it.
    pub agent_type: String,
    /// Working directory.
    pub cwd: String,
    /// Current state.
    pub state: SessionState,
    /// OS process id, when known.
    pub pid: Option<u32>,
    /// tmux target, when applicable.
    pub tmux_target: Option<String>,
    /// Unix seconds.
    pub created_at: u64,
    /// Unix seconds of the last observed output.
    pub last_output_at: u64,
    /// Exit code, once exited.
    pub exit_code: Option<i32>,
    /// Milliseconds without output.
    pub idle_ms: u64,
    /// One-line status summary.
    pub status: String,
}

/// Result of `session_read`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SessionReadResult {
    /// Cursor to pass to the next read.
    pub cursor: u64,
    /// Oldest cursor still available after log compaction.
    pub oldest_cursor: u64,
    /// Output text.
    pub text: String,
    /// State at read time.
    pub state: SessionState,
    /// Milliseconds without output.
    pub idle_ms: u64,
    /// Whether `max_bytes` cut the output short.
    pub truncated: bool,
}

/// Result of `session_screen`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SessionScreenResult {
    /// Visible screen text.
    pub text: String,
    /// State at capture time.
    pub state: SessionState,
    /// Milliseconds without output.
    pub idle_ms: u64,
}

/// Result of `session_wait`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SessionWaitResult {
    /// Whether the condition was met before the timeout.
    pub matched: bool,
    /// Why it returned.
    pub reason: String,
    /// Final session snapshot.
    pub session: SessionInfo,
}
