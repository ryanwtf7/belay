//! File operations jailed by policy.

use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use belay_proto::{ErrorCode, Scope, ToolError};
use regex::Regex;
use serde_json::json;

use crate::policy::Policy;

/// File tools bound to a policy.
pub struct FsOps<'a> {
    policy: &'a Policy,
}

impl<'a> FsOps<'a> {
    /// Build the operations facade.
    pub fn new(policy: &'a Policy) -> Self {
        Self { policy }
    }

    /// List a directory.
    pub fn list(&self, path: &str) -> Result<serde_json::Value, ToolError> {
        let dir = self
            .policy
            .read_path(path, Scope::Read)
            .map_err(policy_error)?;
        if !dir.is_dir() {
            return Err(ToolError::new(ErrorCode::InvalidRequest, "not a directory"));
        }
        let mut entries = Vec::new();
        let iterator = fs::read_dir(&dir)
            .map_err(|error| ToolError::new(ErrorCode::Internal, error.to_string()))?;
        for entry in iterator.flatten().take(1000) {
            let metadata = match entry.metadata() {
                Ok(metadata) => metadata,
                Err(_) => continue,
            };
            let kind = if metadata.is_dir() {
                "dir"
            } else if metadata.file_type().is_symlink() {
                "symlink"
            } else {
                "file"
            };
            entries.push(json!({
                "name": entry.file_name().to_string_lossy(),
                "kind": kind,
                "size": metadata.len(),
                "mode": metadata.permissions().mode() & 0o777,
                "modified": metadata.modified().ok().and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok()).map(|duration| duration.as_secs()),
            }));
        }
        entries.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
        Ok(json!({ "path": dir, "entries": entries }))
    }

    /// Read a file range.
    pub fn read(
        &self,
        path: &str,
        offset: u64,
        limit: u64,
    ) -> Result<serde_json::Value, ToolError> {
        let file_path = self
            .policy
            .read_path(path, Scope::Read)
            .map_err(policy_error)?;
        let metadata = fs::metadata(&file_path)
            .map_err(|error| ToolError::new(ErrorCode::Internal, error.to_string()))?;
        if metadata.is_dir() {
            return Err(ToolError::new(
                ErrorCode::InvalidRequest,
                "path is a directory",
            ));
        }
        let limit = limit.clamp(1, 1024 * 1024);
        let bytes = read_range(&file_path, offset, limit)?;
        let binary = bytes.contains(&0);
        Ok(json!({
            "path": file_path,
            "offset": offset,
            "next": offset + bytes.len() as u64,
            "size": metadata.len(),
            "binary": binary,
            "text": String::from_utf8_lossy(&bytes),
        }))
    }

    /// Write a file atomically inside the jail.
    pub fn write(
        &self,
        path: &str,
        content: &str,
        mode: Option<u32>,
    ) -> Result<serde_json::Value, ToolError> {
        let target = self
            .policy
            .write_path(path, Scope::Admin)
            .map_err(policy_error)?;
        let parent = target
            .parent()
            .ok_or_else(|| ToolError::new(ErrorCode::InvalidRequest, "invalid path"))?;
        let temporary = parent.join(format!(".belay-write-{}", std::process::id()));
        {
            let mut file = fs::File::create(&temporary)
                .map_err(|error| ToolError::new(ErrorCode::Internal, error.to_string()))?;
            file.write_all(content.as_bytes())
                .map_err(|error| ToolError::new(ErrorCode::Internal, error.to_string()))?;
            file.sync_all()
                .map_err(|error| ToolError::new(ErrorCode::Internal, error.to_string()))?;
        }
        if let Some(mode) = mode {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&temporary, fs::Permissions::from_mode(mode & 0o777))
                .map_err(|error| ToolError::new(ErrorCode::Internal, error.to_string()))?;
        }
        fs::rename(&temporary, &target)
            .map_err(|error| ToolError::new(ErrorCode::Internal, error.to_string()))?;
        Ok(json!({ "path": target, "bytes": content.len(), "mode": mode }))
    }

    /// Recursively search text files under a root.
    pub fn search(
        &self,
        pattern: &str,
        root: Option<&str>,
    ) -> Result<serde_json::Value, ToolError> {
        let regex = Regex::new(pattern)
            .map_err(|_| ToolError::new(ErrorCode::InvalidRequest, "invalid search regex"))?;
        let root = root
            .map(str::to_owned)
            .or_else(|| {
                self.policy
                    .roots()
                    .first()
                    .map(|path| path.display().to_string())
            })
            .ok_or_else(|| ToolError::new(ErrorCode::InvalidRequest, "no search root"))?;
        let root = self
            .policy
            .read_path(&root, Scope::Read)
            .map_err(policy_error)?;
        let mut matches = Vec::new();
        let mut stack = vec![root.clone()];
        let mut visited = 0u32;
        let mut truncated = false;
        while let Some(dir) = stack.pop() {
            let Ok(entries) = fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.flatten() {
                visited += 1;
                if visited > 5000 || matches.len() >= 200 {
                    truncated = true;
                    break;
                }
                let path = entry.path();
                let Ok(metadata) = entry.metadata() else {
                    continue;
                };
                if metadata.is_dir() {
                    let name = entry.file_name();
                    if matches!(
                        name.to_str(),
                        Some(".git" | "node_modules" | "target" | ".cache")
                    ) {
                        continue;
                    }
                    stack.push(path);
                } else if metadata.is_file() && metadata.len() <= 2 * 1024 * 1024 {
                    let Ok(bytes) = fs::read(&path) else {
                        continue;
                    };
                    if bytes.contains(&0) {
                        continue;
                    }
                    let text = String::from_utf8_lossy(&bytes);
                    for (index, line) in text.lines().enumerate() {
                        if regex.is_match(line) {
                            matches.push(json!({
                                "path": path.strip_prefix(&root).unwrap_or(&path).display().to_string(),
                                "line": index + 1,
                                "text": line.chars().take(300).collect::<String>(),
                            }));
                            if matches.len() >= 200 {
                                truncated = true;
                                break;
                            }
                        }
                    }
                }
            }
            if truncated {
                break;
            }
        }
        Ok(json!({ "root": root, "matches": matches, "truncated": truncated }))
    }

    /// Apply a unified diff to one file.
    pub fn patch(&self, path: &str, diff: &str) -> Result<serde_json::Value, ToolError> {
        let target = self
            .policy
            .read_path(path, Scope::Admin)
            .map_err(policy_error)?;
        for line in diff.lines() {
            if let Some(header) = line
                .strip_prefix("+++ ")
                .or_else(|| line.strip_prefix("--- "))
            {
                let candidate = header.split('\t').next().unwrap_or(header).trim();
                let candidate = candidate
                    .strip_prefix("a/")
                    .or_else(|| candidate.strip_prefix("b/"))
                    .unwrap_or(candidate);
                if Path::new(candidate).is_absolute()
                    || candidate.contains("..")
                    || candidate != path
                        && candidate
                            != target
                                .file_name()
                                .and_then(|name| name.to_str())
                                .unwrap_or_default()
                {
                    return Err(ToolError::new(
                        ErrorCode::Denied,
                        "diff touches a path outside the requested file",
                    ));
                }
            }
        }
        let parent = target
            .parent()
            .ok_or_else(|| ToolError::new(ErrorCode::InvalidRequest, "invalid path"))?;
        let diff_path = parent.join(format!(".belay-patch-{}", std::process::id()));
        fs::write(&diff_path, diff)
            .map_err(|error| ToolError::new(ErrorCode::Internal, error.to_string()))?;
        let strip = if diff
            .lines()
            .any(|line| line.starts_with("--- a/") || line.starts_with("+++ b/"))
        {
            "-p1"
        } else {
            "-p0"
        };
        let output = std::process::Command::new("patch")
            .args([strip, "-i"])
            .arg(&diff_path)
            .current_dir(parent)
            .output();
        let _ = fs::remove_file(&diff_path);
        let output =
            output.map_err(|error| ToolError::new(ErrorCode::Internal, error.to_string()))?;
        if !output.status.success() {
            return Err(ToolError::new(
                ErrorCode::InvalidRequest,
                format!("patch failed: {}", String::from_utf8_lossy(&output.stderr)),
            ));
        }
        Ok(json!({ "path": target, "applied": true }))
    }
}

fn read_range(path: &Path, offset: u64, limit: u64) -> Result<Vec<u8>, ToolError> {
    use std::io::{Read, Seek, SeekFrom};
    let mut file = fs::File::open(path)
        .map_err(|error| ToolError::new(ErrorCode::Internal, error.to_string()))?;
    file.seek(SeekFrom::Start(offset))
        .map_err(|error| ToolError::new(ErrorCode::Internal, error.to_string()))?;
    let mut buffer = vec![0u8; limit as usize];
    let read = file
        .read(&mut buffer)
        .map_err(|error| ToolError::new(ErrorCode::Internal, error.to_string()))?;
    buffer.truncate(read);
    Ok(buffer)
}

fn policy_error(error: crate::policy::PathError) -> ToolError {
    let code = match error {
        crate::policy::PathError::Denied => ErrorCode::Denied,
        crate::policy::PathError::Missing => ErrorCode::NotFound,
        _ => ErrorCode::InvalidRequest,
    };
    ToolError::new(code, error.to_string())
}

/// Expand a `~` prefix for CLI use.
pub fn expand_home(path: &str) -> PathBuf {
    if let Some(rest) = path.strip_prefix("~/") {
        if let Some(home) = std::env::var_os("HOME") {
            return PathBuf::from(home).join(rest);
        }
    }
    PathBuf::from(path)
}
