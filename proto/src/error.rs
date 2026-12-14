//! Stable error codes shared by every tool result.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Machine-readable failure reason carried in [`ToolOutput::error`](crate::ToolOutput).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    /// Credentials are missing, invalid, or expired.
    Unauthenticated,
    /// The caller lacks the scope required by this tool.
    Forbidden,
    /// The request is malformed or an argument is invalid.
    InvalidRequest,
    /// The requested subject does not exist.
    NotFound,
    /// A cursor points at output that has been compacted away.
    CursorExpired,
    /// The operation timed out.
    Timeout,
    /// A rate limit or concurrency cap was hit.
    RateLimited,
    /// Policy denied the operation.
    Denied,
    /// Root execution is waiting for an out-of-band approval.
    ApprovalRequired,
    /// The approval expired or was denied.
    ApprovalExpired,
    /// The approval no longer matches the command it was bound to.
    ApprovalMismatch,
    /// Internal failure; details are logged, not returned.
    Internal,
}

impl ErrorCode {
    /// Stable wire string for the code.
    pub const fn as_str(self) -> &'static str {
        match self {
            ErrorCode::Unauthenticated => "unauthenticated",
            ErrorCode::Forbidden => "forbidden",
            ErrorCode::InvalidRequest => "invalid_request",
            ErrorCode::NotFound => "not_found",
            ErrorCode::CursorExpired => "cursor_expired",
            ErrorCode::Timeout => "timeout",
            ErrorCode::RateLimited => "rate_limited",
            ErrorCode::Denied => "denied",
            ErrorCode::ApprovalRequired => "approval_required",
            ErrorCode::ApprovalExpired => "approval_expired",
            ErrorCode::ApprovalMismatch => "approval_mismatch",
            ErrorCode::Internal => "internal",
        }
    }
}

/// The `error` member of a tool envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema, thiserror::Error)]
#[error("{code:?}: {message}")]
pub struct ToolError {
    /// Machine-readable category.
    pub code: ErrorCode,
    /// Short human-readable explanation. Never contains secrets or tokens.
    pub message: String,
}

impl ToolError {
    /// Build an error.
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}
