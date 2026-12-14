//! Git operations, shelling out to the installed `git`.

use std::path::Path;
use std::process::Command;

use belay_proto::{ErrorCode, Scope, ToolError};
use serde_json::json;

use crate::policy::Policy;

/// Git tools bound to a policy.
pub struct GitOps<'a> {
    policy: &'a Policy,
}

impl<'a> GitOps<'a> {
    /// Build the operations facade.
    pub fn new(policy: &'a Policy) -> Self {
        Self { policy }
    }

    /// `git status`.
    pub fn status(&self, path: &str) -> Result<serde_json::Value, ToolError> {
        let path = self.path(path, Scope::Read)?;
        let output = git(&path, &["status", "--porcelain=v1", "--branch"])?;
        Ok(json!({ "path": path, "status": output }))
    }

    /// `git diff`.
    pub fn diff(&self, path: &str, staged: bool) -> Result<serde_json::Value, ToolError> {
        let path = self.path(path, Scope::Read)?;
        let mut args = vec!["diff", "--no-color"];
        if staged {
            args.push("--staged");
        }
        let output = git(&path, &args)?;
        Ok(json!({ "path": path, "staged": staged, "diff": output }))
    }

    /// `git log`.
    pub fn log(&self, path: &str, limit: u64) -> Result<serde_json::Value, ToolError> {
        let path = self.path(path, Scope::Read)?;
        let limit = limit.clamp(1, 200).to_string();
        let output = git(&path, &["log", "--oneline", "--decorate", "-n", &limit])?;
        Ok(json!({ "path": path, "log": output }))
    }

    /// `git pull --ff-only`.
    pub fn pull(&self, path: &str) -> Result<serde_json::Value, ToolError> {
        let path = self.path(path, Scope::Operate)?;
        let output = git(&path, &["pull", "--ff-only"])?;
        Ok(json!({ "path": path, "output": output }))
    }

    /// `git add -A` + `git commit`.
    pub fn commit(&self, path: &str, message: &str) -> Result<serde_json::Value, ToolError> {
        let path = self.path(path, Scope::Operate)?;
        if message.trim().is_empty() || message.len() > 500 {
            return Err(ToolError::new(
                ErrorCode::InvalidRequest,
                "commit message must be 1-500 characters",
            ));
        }
        git(&path, &["add", "-A"])?;
        let output = git(&path, &["commit", "-m", message])?;
        Ok(json!({ "path": path, "output": output }))
    }

    /// `git push`.
    pub fn push(&self, path: &str) -> Result<serde_json::Value, ToolError> {
        let path = self.path(path, Scope::Operate)?;
        let output = git(&path, &["push"])?;
        Ok(json!({ "path": path, "output": output }))
    }

    fn path(&self, path: &str, scope: Scope) -> Result<String, ToolError> {
        let canonical = self
            .policy
            .read_path(path, scope)
            .map_err(|error| ToolError::new(ErrorCode::InvalidRequest, error.to_string()))?;
        if !canonical.is_dir() {
            return Err(ToolError::new(
                ErrorCode::InvalidRequest,
                "git path is not a directory",
            ));
        }
        Ok(canonical.display().to_string())
    }
}

fn git(path: &str, args: &[&str]) -> Result<String, ToolError> {
    let output = Command::new("git")
        .arg("-C")
        .arg(path)
        .args(args)
        .output()
        .map_err(|error| {
            ToolError::new(ErrorCode::Internal, format!("git unavailable: {error}"))
        })?;
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    if !output.status.success() {
        return Err(ToolError::new(
            ErrorCode::InvalidRequest,
            format!("git {} failed: {}", args.join(" "), stderr.trim()),
        ));
    }
    Ok(format!("{stdout}{stderr}").trim_end().to_owned())
}

/// Whether a path is a git work tree.
pub fn is_repository(path: &Path) -> bool {
    Command::new("git")
        .arg("-C")
        .arg(path)
        .args(["rev-parse", "--is-inside-work-tree"])
        .output()
        .map(|output| output.status.success())
        .unwrap_or(false)
}
