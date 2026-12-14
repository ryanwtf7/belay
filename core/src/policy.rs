//! Policy: path jail and command classification.

use std::path::{Path, PathBuf};

use glob::Pattern;
use serde::Deserialize;
use thiserror::Error;

use belay_proto::Scope;

/// Default approval lifetime in seconds.
pub const DEFAULT_APPROVAL_TTL_S: u64 = 300;

/// Hard denials applied even if the config omits them.
const HARD_DENY_PATHS: &[&str] = &[
    "/etc/belay/secrets",
    "/etc/belay/secrets/**",
    "/var/lib/belay/audit/**",
    "/var/lib/belay/state.sqlite3",
    "/var/lib/belay/auth.sqlite3",
];

/// Hard-denied commands.
const HARD_DENY_COMMANDS: &[&str] = &["rm -rf /", "mkfs", "mkfs.*", ":(){ :|:& };:"];

/// Paths policy.
#[derive(Debug, Clone, Deserialize)]
pub struct PathPolicy {
    /// Roots the file tools may touch.
    #[serde(default)]
    pub allowed_roots: Vec<String>,
    /// Glob patterns denied to non-root scopes.
    #[serde(default)]
    pub deny: Vec<String>,
}

impl Default for PathPolicy {
    fn default() -> Self {
        Self {
            allowed_roots: vec!["/srv".to_owned(), "/root".to_owned()],
            deny: Vec::new(),
        }
    }
}

/// Command policy.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct CommandPolicy {
    /// Commands that always require an approval.
    #[serde(default)]
    pub approval_required: Vec<String>,
    /// Commands that are never allowed.
    #[serde(default)]
    pub deny: Vec<String>,
}

/// Defaults.
#[derive(Debug, Clone, Deserialize)]
pub struct PolicyDefaults {
    /// Approval lifetime.
    #[serde(default = "default_ttl")]
    pub approval_ttl_s: u64,
}

fn default_ttl() -> u64 {
    DEFAULT_APPROVAL_TTL_S
}

impl Default for PolicyDefaults {
    fn default() -> Self {
        Self {
            approval_ttl_s: DEFAULT_APPROVAL_TTL_S,
        }
    }
}

/// Policy file shape.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct PolicyConfig {
    /// Defaults.
    #[serde(default)]
    pub defaults: PolicyDefaults,
    /// Paths.
    #[serde(default)]
    pub paths: PathPolicy,
    /// Commands.
    #[serde(default)]
    pub commands: CommandPolicy,
}

/// Result of a command assessment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommandDecision {
    /// Allowed without an approval.
    Allow,
    /// Allowed only after an out-of-band approval.
    RequiresApproval,
    /// Never allowed.
    Deny(String),
}

/// Path checks.
#[derive(Debug, Error)]
pub enum PathError {
    /// The path is outside the jail.
    #[error("path is outside allowed roots")]
    OutsideRoots,
    /// The path matches a deny rule.
    #[error("path is denied by policy")]
    Denied,
    /// The path does not exist.
    #[error("path does not exist")]
    Missing,
    /// The path is not a suitable parent.
    #[error("path parent is invalid")]
    InvalidParent,
    /// Canonicalization failed.
    #[error("cannot resolve path: {0}")]
    Resolve(std::io::Error),
}

/// Loaded policy with canonical roots and compiled globs.
#[derive(Debug, Clone)]
pub struct Policy {
    config: PolicyConfig,
    roots: Vec<PathBuf>,
    deny_paths: Vec<Pattern>,
    deny_commands: Vec<Pattern>,
    approval_commands: Vec<Pattern>,
}

impl Policy {
    /// Load a policy file. Missing files use safe defaults.
    pub fn load(path: &Path) -> Result<Self, PolicyLoadError> {
        let mut config = match std::fs::read_to_string(path) {
            Ok(text) => toml::from_str(&text).map_err(|source| PolicyLoadError::Parse {
                path: path.display().to_string(),
                source,
            })?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => PolicyConfig::default(),
            Err(source) => {
                return Err(PolicyLoadError::Read {
                    path: path.display().to_string(),
                    source,
                })
            }
        };
        for pattern in HARD_DENY_PATHS {
            config.paths.deny.push((*pattern).to_owned());
        }
        for pattern in HARD_DENY_COMMANDS {
            config.commands.deny.push((*pattern).to_owned());
        }
        Self::from_config(config)
    }

    /// Build from an in-memory configuration. Used by tests.
    pub fn from_config(mut config: PolicyConfig) -> Result<Self, PolicyLoadError> {
        for pattern in HARD_DENY_PATHS {
            config.paths.deny.push((*pattern).to_owned());
        }
        for pattern in HARD_DENY_COMMANDS {
            config.commands.deny.push((*pattern).to_owned());
        }
        let mut roots = Vec::new();
        for root in &config.paths.allowed_roots {
            let canonical =
                std::fs::canonicalize(root).map_err(|source| PolicyLoadError::Root {
                    root: root.clone(),
                    source,
                })?;
            roots.push(canonical);
        }
        let deny_paths = compile_patterns(&config.paths.deny)?;
        let deny_commands = compile_patterns(&config.commands.deny)?;
        let approval_commands = compile_patterns(&config.commands.approval_required)?;
        Ok(Self {
            config,
            roots,
            deny_paths,
            deny_commands,
            approval_commands,
        })
    }

    /// Configured approval lifetime.
    pub fn approval_ttl_s(&self) -> u64 {
        self.config.defaults.approval_ttl_s
    }

    /// Allowed roots, canonicalized.
    pub fn roots(&self) -> &[PathBuf] {
        &self.roots
    }

    /// Resolve a path for reading, applying the jail and deny list.
    pub fn read_path(&self, path: &str, scope: Scope) -> Result<PathBuf, PathError> {
        let canonical = std::fs::canonicalize(path).map_err(|error| {
            if error.kind() == std::io::ErrorKind::NotFound {
                PathError::Missing
            } else {
                PathError::Resolve(error)
            }
        })?;
        self.check_resolved(&canonical, scope)?;
        Ok(canonical)
    }

    /// Resolve a path for writing. Missing files are allowed if the parent is
    /// inside an allowed root.
    pub fn write_path(&self, path: &str, scope: Scope) -> Result<PathBuf, PathError> {
        let requested = Path::new(path);
        let resolved = if requested.exists() {
            std::fs::canonicalize(requested).map_err(PathError::Resolve)?
        } else {
            let parent = requested.parent().ok_or(PathError::InvalidParent)?;
            let parent = std::fs::canonicalize(parent).map_err(PathError::Resolve)?;
            let name = requested.file_name().ok_or(PathError::InvalidParent)?;
            parent.join(name)
        };
        self.check_resolved(&resolved, scope)?;
        Ok(resolved)
    }

    fn check_resolved(&self, resolved: &Path, scope: Scope) -> Result<(), PathError> {
        if !self.roots.iter().any(|root| resolved.starts_with(root)) {
            return Err(PathError::OutsideRoots);
        }
        if scope < Scope::Root {
            let text = resolved.to_string_lossy();
            if self.deny_paths.iter().any(|pattern| pattern.matches(&text)) {
                return Err(PathError::Denied);
            }
        }
        Ok(())
    }

    /// Classify a shell command.
    pub fn assess_command(&self, command: &str) -> CommandDecision {
        for pattern in &self.deny_commands {
            if pattern.matches(command) {
                return CommandDecision::Deny(format!("command matches deny rule: {pattern}"));
            }
        }
        for pattern in &self.approval_commands {
            if pattern.matches(command) {
                return CommandDecision::RequiresApproval;
            }
        }
        CommandDecision::Allow
    }

    /// Whether a path is allowed without consulting the deny list. Used by
    /// tests and diagnostics.
    pub fn is_inside_roots(&self, path: &Path) -> bool {
        self.roots.iter().any(|root| path.starts_with(root))
    }
}

fn compile_patterns(patterns: &[String]) -> Result<Vec<Pattern>, PolicyLoadError> {
    patterns
        .iter()
        .map(|pattern| {
            Pattern::new(pattern).map_err(|source| PolicyLoadError::Pattern {
                pattern: pattern.clone(),
                source,
            })
        })
        .collect()
}

/// Policy loading errors.
#[derive(Debug, Error)]
pub enum PolicyLoadError {
    /// File read failed.
    #[error("cannot read policy {path}: {source}")]
    Read {
        /// Path.
        path: String,
        /// I/O error.
        source: std::io::Error,
    },
    /// TOML parse failed.
    #[error("invalid policy {path}: {source}")]
    Parse {
        /// Path.
        path: String,
        /// TOML error.
        source: toml::de::Error,
    },
    /// A glob is invalid.
    #[error("invalid pattern {pattern}: {source}")]
    Pattern {
        /// Pattern text.
        pattern: String,
        /// Glob error.
        source: glob::PatternError,
    },
    /// An allowed root is missing or unreadable.
    #[error("invalid allowed root {root}: {source}")]
    Root {
        /// Root text.
        root: String,
        /// I/O error.
        source: std::io::Error,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy(root: &Path) -> Policy {
        Policy::from_config(PolicyConfig {
            defaults: PolicyDefaults::default(),
            paths: PathPolicy {
                allowed_roots: vec![root.display().to_string()],
                deny: vec!["**/*.pem".to_owned()],
            },
            commands: CommandPolicy {
                approval_required: vec!["rm -rf *".to_owned()],
                deny: vec!["shutdown*".to_owned()],
            },
        })
        .unwrap()
    }

    #[test]
    fn write_path_inside_root_is_allowed() {
        let dir = tempfile::tempdir().unwrap();
        let policy = policy(dir.path());
        let path = policy
            .write_path(
                &dir.path().join("notes.txt").display().to_string(),
                Scope::Admin,
            )
            .unwrap();
        assert!(policy.is_inside_roots(&path));
    }

    #[test]
    fn traversal_outside_root_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let policy = policy(dir.path());
        let outside = dir.path().parent().unwrap().join("outside.txt");
        assert!(matches!(
            policy.write_path(&outside.display().to_string(), Scope::Admin),
            Err(PathError::OutsideRoots)
        ));
    }

    #[test]
    fn symlink_outside_root_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let target = outside.path().join("secret.txt");
        std::fs::write(&target, "secret").unwrap();
        let link = dir.path().join("link.txt");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let policy = policy(dir.path());
        assert!(matches!(
            policy.read_path(&link.display().to_string(), Scope::Read),
            Err(PathError::OutsideRoots)
        ));
    }

    #[test]
    fn deny_glob_blocks_pem() {
        let dir = tempfile::tempdir().unwrap();
        let pem = dir.path().join("key.pem");
        std::fs::write(&pem, "x").unwrap();
        let policy = policy(dir.path());
        assert!(matches!(
            policy.read_path(&pem.display().to_string(), Scope::Admin),
            Err(PathError::Denied)
        ));
        assert!(policy
            .read_path(&pem.display().to_string(), Scope::Root)
            .is_ok());
    }

    #[test]
    fn commands_are_classified() {
        let dir = tempfile::tempdir().unwrap();
        let policy = policy(dir.path());
        assert_eq!(policy.assess_command("git status"), CommandDecision::Allow);
        assert_eq!(
            policy.assess_command("rm -rf /tmp/x"),
            CommandDecision::RequiresApproval
        );
        assert!(matches!(
            policy.assess_command("shutdown now"),
            CommandDecision::Deny(_)
        ));
    }
}
