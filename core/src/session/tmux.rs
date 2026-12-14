//! tmux backend.

use std::path::Path;
use std::process::Command;

use belay_proto::{ErrorCode, ToolError};

/// Whether tmux is available.
pub fn available() -> bool {
    Command::new("tmux")
        .arg("-V")
        .output()
        .map(|output| output.status.success())
        .unwrap_or(false)
}

/// Whether a target exists.
pub fn exists(target: &str) -> bool {
    Command::new("tmux")
        .args(["has-session", "-t", target])
        .output()
        .map(|output| output.status.success())
        .unwrap_or(false)
}

/// Create a detached session running `command`.
pub fn new_session(
    target: &str,
    cwd: &Path,
    command: &[String],
    env: &std::collections::HashMap<String, String>,
) -> Result<(), ToolError> {
    let mut process = Command::new("tmux");
    process
        .args(["new-session", "-d", "-s", target, "-c"])
        .arg(cwd);
    for (key, value) in env {
        process.arg("-e").arg(format!("{key}={value}"));
    }
    process.args(command);
    let output = process.output().map_err(|error| {
        ToolError::new(ErrorCode::Internal, format!("tmux unavailable: {error}"))
    })?;
    if !output.status.success() {
        return Err(ToolError::new(
            ErrorCode::Internal,
            format!(
                "tmux new-session failed: {}",
                String::from_utf8_lossy(&output.stderr)
            ),
        ));
    }
    Ok(())
}

/// Attach a pipe that appends pane output to `log`.
pub fn pipe_pane(target: &str, log: &Path) -> Result<(), ToolError> {
    let command = format!("cat >> {}", shell_quote(log));
    let output = Command::new("tmux")
        .args(["pipe-pane", "-t", target, &command])
        .output()
        .map_err(|error| ToolError::new(ErrorCode::Internal, error.to_string()))?;
    if !output.status.success() {
        return Err(ToolError::new(
            ErrorCode::Internal,
            format!(
                "tmux pipe-pane failed: {}",
                String::from_utf8_lossy(&output.stderr)
            ),
        ));
    }
    Ok(())
}

/// Stop piping pane output.
pub fn unpipe(target: &str) {
    let _ = Command::new("tmux")
        .args(["pipe-pane", "-t", target])
        .output();
}

/// Capture the visible pane.
pub fn capture(target: &str) -> Result<String, ToolError> {
    let output = Command::new("tmux")
        .args(["capture-pane", "-p", "-t", target])
        .output()
        .map_err(|error| ToolError::new(ErrorCode::Internal, error.to_string()))?;
    if !output.status.success() {
        return Err(ToolError::new(
            ErrorCode::NotFound,
            format!("tmux target {target} is unavailable"),
        ));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// Send literal text, optionally followed by Enter.
pub fn send_text(target: &str, text: &str, enter: bool) -> Result<(), ToolError> {
    let output = Command::new("tmux")
        .args(["send-keys", "-t", target, "-l", text])
        .output()
        .map_err(|error| ToolError::new(ErrorCode::Internal, error.to_string()))?;
    if !output.status.success() {
        return Err(ToolError::new(
            ErrorCode::NotFound,
            format!("tmux target {target} is unavailable"),
        ));
    }
    if enter {
        let output = Command::new("tmux")
            .args(["send-keys", "-t", target, "Enter"])
            .output()
            .map_err(|error| ToolError::new(ErrorCode::Internal, error.to_string()))?;
        if !output.status.success() {
            return Err(ToolError::new(ErrorCode::Internal, "tmux send-keys failed"));
        }
    }
    Ok(())
}

/// Send a named key.
pub fn send_key(target: &str, key: &str) -> Result<(), ToolError> {
    let name = match key {
        "ctrl-c" | "C-c" => "C-c",
        "ctrl-d" | "C-d" => "C-d",
        "esc" | "Escape" => "Escape",
        "enter" | "Enter" => "Enter",
        "tab" | "Tab" => "Tab",
        "up" | "Up" => "Up",
        "down" | "Down" => "Down",
        "left" | "Left" => "Left",
        "right" | "Right" => "Right",
        "backspace" => "BSpace",
        other => {
            return Err(ToolError::new(
                ErrorCode::InvalidRequest,
                format!("unsupported key: {other}"),
            ))
        }
    };
    let output = Command::new("tmux")
        .args(["send-keys", "-t", target, name])
        .output()
        .map_err(|error| ToolError::new(ErrorCode::Internal, error.to_string()))?;
    if !output.status.success() {
        return Err(ToolError::new(
            ErrorCode::NotFound,
            "tmux target is unavailable",
        ));
    }
    Ok(())
}

/// Pane pid.
pub fn pane_pid(target: &str) -> Option<u32> {
    let output = Command::new("tmux")
        .args(["list-panes", "-t", target, "-F", "#{pane_pid}"])
        .output()
        .ok()?;
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .next()
        .and_then(|line| line.trim().parse().ok())
}

/// Kill a session.
pub fn kill(target: &str) {
    let _ = Command::new("tmux")
        .args(["kill-session", "-t", target])
        .output();
}

fn shell_quote(path: &Path) -> String {
    format!("'{}'", path.display().to_string().replace('\'', "'\\''"))
}
