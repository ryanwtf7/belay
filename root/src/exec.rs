//! Root command execution.

use std::process::{Command, Stdio};
use std::time::Duration;

use belay_proto::{ErrorCode, ToolError};
use serde_json::json;

const MAX_OUTPUT: usize = 64 * 1024;

/// Execute a command under a hard timeout, capturing bounded output.
pub async fn run(command: &str, cwd: &str) -> Result<serde_json::Value, ToolError> {
    let child = Command::new("timeout")
        .arg("120")
        .arg("sh")
        .arg("-c")
        .arg(command)
        .current_dir(cwd)
        .env_clear()
        .env(
            "PATH",
            "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        )
        .env("HOME", "/root")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| ToolError::new(ErrorCode::Internal, format!("exec failed: {error}")))?;

    let output = tokio::time::timeout(
        Duration::from_secs(130),
        tokio::task::spawn_blocking(move || child.wait_with_output()),
    )
    .await
    .map_err(|_| ToolError::new(ErrorCode::Timeout, "root command timed out"))?
    .map_err(|error| ToolError::new(ErrorCode::Internal, error.to_string()))?
    .map_err(|error| ToolError::new(ErrorCode::Internal, error.to_string()))?;

    Ok(json!({
        "exit_code": output.status.code(),
        "stdout": truncate(&output.stdout),
        "stderr": truncate(&output.stderr),
        "truncated": output.stdout.len() > MAX_OUTPUT || output.stderr.len() > MAX_OUTPUT,
    }))
}

fn truncate(bytes: &[u8]) -> String {
    let slice = &bytes[..bytes.len().min(MAX_OUTPUT)];
    String::from_utf8_lossy(slice).into_owned()
}
