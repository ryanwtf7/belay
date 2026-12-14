//! Event journal types.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// What happened.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    /// A session started.
    SessionStarted,
    /// A session changed state.
    SessionState,
    /// A session exited or failed.
    SessionExited,
    /// A job started.
    JobStarted,
    /// A job finished.
    JobFinished,
    /// A watch regex matched.
    WatchMatched,
    /// A root approval was requested.
    ApprovalRequested,
    /// A root approval was decided.
    ApprovalDecided,
    /// A notification was sent.
    Notification,
    /// System information, such as low disk.
    System,
}

/// Importance of an event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    /// Routine.
    Info,
    /// Needs attention soon.
    Warning,
    /// Needs attention now.
    Critical,
}

/// A journal entry.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct Event {
    /// Monotonic sequence number, used as the cursor.
    pub seq: i64,
    /// Unix seconds.
    pub ts: u64,
    /// Event type.
    pub kind: EventKind,
    /// Related session, job, watch, or approval.
    pub subject_id: Option<String>,
    /// Importance.
    pub severity: Severity,
    /// One-line summary. Machine text is redacted before it reaches here.
    pub summary: String,
    /// Structured details.
    pub data: Value,
    /// Host label.
    pub host: String,
}

/// A regex watch attached to a session's output.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct WatchInfo {
    /// Watch id.
    pub id: crate::ids::WatchId,
    /// Session watched.
    pub session_id: crate::ids::SessionId,
    /// Regex pattern.
    pub regex: String,
    /// Fire once and disable.
    pub once: bool,
    /// Unix seconds.
    pub created_at: u64,
    /// Unix seconds of the last match.
    pub fired_at: Option<u64>,
}
