//! Approval claiming and command binding.

use belay_core::store::Store;
use belay_proto::ids::ApprovalId;
use belay_proto::ipc::ApprovalInfo;
use belay_proto::{ErrorCode, ToolError, ToolOutput};
use sha2::{Digest, Sha256};

/// Claim an approved command exactly once.
pub fn claim(
    store: &Store,
    id: &ApprovalId,
) -> Result<Option<ApprovalInfo>, belay_core::store::StoreError> {
    store.claim_approval(id, now_unix())
}

/// Command hash bound into the approval row.
pub fn command_hash(command: &str, cwd: &str) -> String {
    hex::encode(Sha256::digest(format!("{cwd}\n{command}").as_bytes()))
}

/// Convert an approval error into a tool result.
pub fn denied(message: &str) -> ToolOutput<serde_json::Value> {
    ToolOutput::err(ErrorCode::Denied, message)
}

/// Validate that an approval exists and is pending.
pub fn require_pending(approval: Option<ApprovalInfo>) -> Result<ApprovalInfo, ToolError> {
    approval.ok_or_else(|| ToolError::new(ErrorCode::ApprovalRequired, "unknown approval"))
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}
