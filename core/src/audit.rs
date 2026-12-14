//! Append-only, hash-chained audit log.

use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// One audit line.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntry {
    /// Monotonic sequence.
    pub seq: u64,
    /// Unix seconds.
    pub ts: u64,
    /// Tool name.
    pub tool: String,
    /// Presented scope.
    pub scope: String,
    /// SHA-256 of the request arguments.
    pub args_hash: String,
    /// Result label, e.g. `ok`, `denied`, or an error code.
    pub result: String,
    /// Hash of the previous entry.
    pub prev: String,
    /// Hash of this entry.
    pub hash: String,
}

/// Result of `belayctl audit verify`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditVerify {
    /// Whether every line and link is valid.
    pub ok: bool,
    /// Number of entries read.
    pub entries: u64,
    /// Sequence of the first broken entry, when invalid.
    pub broken_at: Option<u64>,
    /// Explanation.
    pub message: String,
}

struct AuditState {
    file: File,
    seq: u64,
    last_hash: String,
}

/// Hash-chained audit writer.
pub struct AuditLog {
    path: PathBuf,
    state: Mutex<AuditState>,
}

impl AuditLog {
    /// Open or create the log, resuming the chain from the last valid line.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, AuditError> {
        let path = path.as_ref().to_owned();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|source| AuditError::Io {
                path: path.display().to_string(),
                source,
            })?;
        }
        let (seq, last_hash) = read_tail(&path)?;
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .map_err(|source| AuditError::Io {
                path: path.display().to_string(),
                source,
            })?;
        Ok(Self {
            path,
            state: Mutex::new(AuditState {
                file,
                seq,
                last_hash,
            }),
        })
    }

    /// Append one entry.
    pub fn append(
        &self,
        tool: &str,
        scope: &str,
        args_hash: &str,
        result: &str,
        ts: u64,
    ) -> Result<(), AuditError> {
        let mut state = self.state.lock().map_err(|_| AuditError::Locked)?;
        let seq = state.seq + 1;
        let prev = state.last_hash.clone();
        let hash = entry_hash(seq, ts, tool, scope, args_hash, result, &prev);
        let entry = AuditEntry {
            seq,
            ts,
            tool: tool.to_owned(),
            scope: scope.to_owned(),
            args_hash: args_hash.to_owned(),
            result: result.to_owned(),
            prev,
            hash: hash.clone(),
        };
        let line = serde_json::to_string(&entry)?;
        writeln!(state.file, "{line}").map_err(|source| AuditError::Io {
            path: self.path.display().to_string(),
            source,
        })?;
        state.file.flush().ok();
        state.seq = seq;
        state.last_hash = hash;
        Ok(())
    }

    /// Verify the whole chain.
    pub fn verify(&self) -> AuditVerify {
        verify_path(&self.path)
    }

    /// Path of the log file.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

/// Verify a chain without opening it for append. This is safe for read-only
/// callers such as `belayctl doctor` running as root.
pub fn verify_path(path: &Path) -> AuditVerify {
    match verify_file(path) {
        Ok(verify) => verify,
        Err(error) => AuditVerify {
            ok: false,
            entries: 0,
            broken_at: None,
            message: error.to_string(),
        },
    }
}

fn entry_hash(
    seq: u64,
    ts: u64,
    tool: &str,
    scope: &str,
    args_hash: &str,
    result: &str,
    prev: &str,
) -> String {
    let mut digest = Sha256::new();
    digest
        .update(format!("{seq}\n{ts}\n{tool}\n{scope}\n{args_hash}\n{result}\n{prev}").as_bytes());
    hex::encode(digest.finalize())
}

fn verify_file(path: &Path) -> Result<AuditVerify, AuditError> {
    let file = match File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(AuditVerify {
                ok: true,
                entries: 0,
                broken_at: None,
                message: "audit log does not exist yet".to_owned(),
            })
        }
        Err(source) => {
            return Err(AuditError::Io {
                path: path.display().to_string(),
                source,
            })
        }
    };
    let mut expected_seq = 1u64;
    let mut expected_prev = String::new();
    let mut entries = 0u64;
    for line in BufReader::new(file).lines() {
        let line = line.map_err(|source| AuditError::Io {
            path: path.display().to_string(),
            source,
        })?;
        if line.trim().is_empty() {
            continue;
        }
        let entry: AuditEntry = serde_json::from_str(&line)?;
        let computed = entry_hash(
            entry.seq,
            entry.ts,
            &entry.tool,
            &entry.scope,
            &entry.args_hash,
            &entry.result,
            &entry.prev,
        );
        if entry.seq != expected_seq || entry.prev != expected_prev || computed != entry.hash {
            return Ok(AuditVerify {
                ok: false,
                entries,
                broken_at: Some(entry.seq),
                message: "audit chain is broken".to_owned(),
            });
        }
        expected_seq += 1;
        expected_prev = entry.hash;
        entries += 1;
    }
    Ok(AuditVerify {
        ok: true,
        entries,
        broken_at: None,
        message: "audit chain is valid".to_owned(),
    })
}

fn read_tail(path: &Path) -> Result<(u64, String), AuditError> {
    let file = match File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok((0, String::new()))
        }
        Err(source) => {
            return Err(AuditError::Io {
                path: path.display().to_string(),
                source,
            })
        }
    };
    let mut last: Option<AuditEntry> = None;
    for line in BufReader::new(file).lines() {
        let line = line.map_err(|source| AuditError::Io {
            path: path.display().to_string(),
            source,
        })?;
        if line.trim().is_empty() {
            continue;
        }
        last = Some(serde_json::from_str(&line)?);
    }
    Ok(match last {
        Some(entry) => (entry.seq, entry.hash),
        None => (0, String::new()),
    })
}

/// Audit errors.
#[derive(Debug, thiserror::Error)]
pub enum AuditError {
    /// I/O failure.
    #[error("audit I/O error at {path}: {source}")]
    Io {
        /// Path.
        path: String,
        /// Underlying error.
        source: std::io::Error,
    },
    /// JSON failure.
    #[error("audit encoding error: {0}")]
    Json(#[from] serde_json::Error),
    /// Mutex poisoning.
    #[error("audit lock poisoned")]
    Locked,
}

/// Hash request arguments for the audit entry.
pub fn hash_args(value: &serde_json::Value) -> String {
    let text = serde_json::to_string(value).unwrap_or_default();
    hex::encode(Sha256::digest(text.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chain_verifies_and_detects_tampering() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let log = AuditLog::open(&path).unwrap();
        log.append("ping", "belay.read", "args1", "ok", 1).unwrap();
        log.append("session_read", "belay.read", "args2", "ok", 2)
            .unwrap();
        assert!(log.verify().ok);
        let mut text = std::fs::read_to_string(&path).unwrap();
        text = text.replacen("\"result\":\"ok\"", "\"result\":\"forged\"", 1);
        std::fs::write(&path, text).unwrap();
        let verify = log.verify();
        assert!(!verify.ok);
        assert_eq!(verify.broken_at, Some(1));
    }

    #[test]
    fn reopened_log_continues_chain() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        {
            let log = AuditLog::open(&path).unwrap();
            log.append("ping", "belay.read", "a", "ok", 1).unwrap();
        }
        let log = AuditLog::open(&path).unwrap();
        log.append("ping", "belay.read", "b", "ok", 2).unwrap();
        let verify = log.verify();
        assert!(verify.ok);
        assert_eq!(verify.entries, 2);
    }
}
