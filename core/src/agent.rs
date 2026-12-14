//! Agent CLI definitions loaded from `/etc/belay/agents.d/*.toml`.

use std::collections::HashMap;
use std::path::Path;

use regex::Regex;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// One agent definition.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct AgentConfig {
    /// Unique name, also the file stem.
    pub name: String,
    /// Executable and arguments.
    pub command: Vec<String>,
    /// Default working directory.
    #[serde(default)]
    pub cwd_default: Option<String>,
    /// `pty` or `tmux`.
    #[serde(default = "default_backend")]
    pub backend: String,
    /// Restart policy label.
    #[serde(default)]
    pub restart: Option<String>,
    /// No-output threshold for `idle`.
    #[serde(default = "default_idle_ms")]
    pub idle_ms: u64,
    /// Regex that indicates a ready prompt.
    #[serde(default)]
    pub ready_regex: Option<String>,
    /// Regex that indicates a pending approval or question.
    #[serde(default)]
    pub approval_regex: Option<String>,
    /// Extra environment variables.
    #[serde(default)]
    pub env: HashMap<String, String>,
}

fn default_backend() -> String {
    "pty".to_owned()
}

fn default_idle_ms() -> u64 {
    4000
}

/// Errors loading agent definitions.
#[derive(Debug, Error)]
pub enum AgentError {
    /// Directory could not be read.
    #[error("cannot read agents directory {path}: {source}")]
    Read {
        /// Path.
        path: String,
        /// I/O error.
        source: std::io::Error,
    },
    /// A file could not be parsed.
    #[error("invalid agent definition {path}: {source}")]
    Parse {
        /// Path.
        path: String,
        /// TOML error.
        source: toml::de::Error,
    },
    /// A regex is invalid.
    #[error("agent {agent}: invalid regex {field}: {source}")]
    Regex {
        /// Agent name.
        agent: String,
        /// Field name.
        field: &'static str,
        /// Regex error.
        source: regex::Error,
    },
    /// A command is empty.
    #[error("agent {0}: command must not be empty")]
    EmptyCommand(String),
}

/// Load every `*.toml` file in `dir`. Missing directories yield an empty map.
pub fn load_agents(dir: &Path) -> Result<HashMap<String, AgentConfig>, AgentError> {
    let mut agents = HashMap::new();
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(agents),
        Err(source) => {
            return Err(AgentError::Read {
                path: dir.display().to_string(),
                source,
            })
        }
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|ext| ext.to_str()) != Some("toml") {
            continue;
        }
        let text = std::fs::read_to_string(&path).map_err(|source| AgentError::Read {
            path: path.display().to_string(),
            source,
        })?;
        let agent: AgentConfig = toml::from_str(&text).map_err(|source| AgentError::Parse {
            path: path.display().to_string(),
            source,
        })?;
        if agent.command.is_empty() {
            return Err(AgentError::EmptyCommand(agent.name));
        }
        for (field, pattern) in [
            ("ready_regex", agent.ready_regex.as_deref()),
            ("approval_regex", agent.approval_regex.as_deref()),
        ] {
            if let Some(pattern) = pattern {
                Regex::new(pattern).map_err(|source| AgentError::Regex {
                    agent: agent.name.clone(),
                    field,
                    source,
                })?;
            }
        }
        agents.insert(agent.name.clone(), agent);
    }
    Ok(agents)
}

/// Compiled detection regexes for an agent.
pub struct AgentPatterns {
    /// Ready-for-input pattern.
    pub ready: Option<Regex>,
    /// Approval-needed pattern.
    pub approval: Option<Regex>,
}

impl AgentConfig {
    /// Compile the optional detection patterns.
    pub fn patterns(&self) -> AgentPatterns {
        AgentPatterns {
            ready: self
                .ready_regex
                .as_deref()
                .and_then(|re| Regex::new(re).ok()),
            approval: self
                .approval_regex
                .as_deref()
                .and_then(|re| Regex::new(re).ok()),
        }
    }
}
