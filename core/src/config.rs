//! Loading and validation of `/etc/belay/belay.toml`.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use url::Url;

use belay_proto::Scope;

/// Fully validated Belay configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    /// HTTP listener and public identity.
    pub server: ServerConfig,
    /// On-disk locations.
    pub paths: PathsConfig,
    /// OAuth and owner settings.
    #[serde(default)]
    pub auth: AuthConfig,
    /// Daemon settings.
    #[serde(default)]
    pub daemon: DaemonConfig,
    /// Optional push notifications.
    #[serde(default)]
    pub notify: NotifyConfig,
}

/// HTTP listener and public identity.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerConfig {
    /// Listener address. Must be a loopback address; public exposure goes
    /// through a Cloudflare Tunnel only.
    pub bind: String,
    /// Canonical public URL of this server, without a trailing slash.
    pub public_url: String,
    /// Path where the MCP endpoint is mounted.
    #[serde(default = "default_resource_path")]
    pub resource_path: String,
}

/// On-disk locations.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PathsConfig {
    /// State directory, normally `/var/lib/belay`.
    pub state_dir: PathBuf,
    /// Secrets directory, normally `/etc/belay/secrets`.
    pub secrets_dir: PathBuf,
    /// Agent definitions.
    #[serde(default = "default_agents_dir")]
    pub agents_dir: PathBuf,
    /// Projects registry.
    #[serde(default = "default_projects_toml")]
    pub projects_toml: PathBuf,
    /// Policy file.
    #[serde(default = "default_policy_toml")]
    pub policy_toml: PathBuf,
}

/// Daemon settings.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonConfig {
    /// MCP-to-daemon Unix socket.
    #[serde(default = "default_daemon_socket")]
    pub socket: PathBuf,
    /// Daemon-to-root helper Unix socket.
    #[serde(default = "default_root_socket")]
    pub root_socket: PathBuf,
    /// Per-session log cap before compaction.
    #[serde(default = "default_log_cap_mb")]
    pub session_log_cap_mb: u64,
    /// Maximum live sessions.
    #[serde(default = "default_max_sessions")]
    pub max_sessions: u64,
    /// Maximum queued or running jobs.
    #[serde(default = "default_max_jobs")]
    pub max_jobs: u64,
    /// Default job timeout when the request sets none.
    #[serde(default = "default_job_timeout")]
    pub default_job_timeout_s: u64,
    /// Maximum bytes returned by one read.
    #[serde(default = "default_max_output_bytes")]
    pub max_output_bytes: u64,
}

impl Default for DaemonConfig {
    fn default() -> Self {
        Self {
            socket: default_daemon_socket(),
            root_socket: default_root_socket(),
            session_log_cap_mb: default_log_cap_mb(),
            max_sessions: default_max_sessions(),
            max_jobs: default_max_jobs(),
            default_job_timeout_s: default_job_timeout(),
            max_output_bytes: default_max_output_bytes(),
        }
    }
}

/// Notification settings. Unset fields disable that channel.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NotifyConfig {
    /// ntfy server origin, e.g. `https://ntfy.sh`.
    #[serde(default)]
    pub ntfy_url: Option<String>,
    /// ntfy topic.
    #[serde(default)]
    pub ntfy_topic: Option<String>,
    /// Telegram bot token.
    #[serde(default)]
    pub telegram_token: Option<String>,
    /// Telegram chat id.
    #[serde(default)]
    pub telegram_chat_id: Option<String>,
}

/// OAuth and owner settings.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthConfig {
    /// Single owner account name.
    #[serde(default = "default_owner")]
    pub owner: String,
    /// Access token lifetime in seconds.
    #[serde(default = "default_access_ttl")]
    pub access_token_ttl_s: u64,
    /// Refresh token lifetime in seconds.
    #[serde(default = "default_refresh_ttl")]
    pub refresh_token_ttl_s: u64,
    /// Scopes this server is willing to issue. `belay.root` should stay out
    /// until the root milestone; it is a separate opt-in grant.
    #[serde(default = "default_allowed_scopes")]
    pub allowed_scopes: Vec<Scope>,
}

fn default_resource_path() -> String {
    "/mcp".to_owned()
}

fn default_owner() -> String {
    "owner".to_owned()
}

fn default_access_ttl() -> u64 {
    900
}

fn default_refresh_ttl() -> u64 {
    30 * 24 * 60 * 60
}

fn default_allowed_scopes() -> Vec<Scope> {
    vec![Scope::Read, Scope::Operate]
}

fn default_agents_dir() -> PathBuf {
    PathBuf::from("/etc/belay/agents.d")
}

fn default_projects_toml() -> PathBuf {
    PathBuf::from("/etc/belay/projects.toml")
}

fn default_policy_toml() -> PathBuf {
    PathBuf::from("/etc/belay/policy.toml")
}

fn default_daemon_socket() -> PathBuf {
    PathBuf::from("/run/belay/belayd.sock")
}

fn default_root_socket() -> PathBuf {
    PathBuf::from("/run/belay/root.sock")
}

fn default_log_cap_mb() -> u64 {
    256
}

fn default_max_sessions() -> u64 {
    16
}

fn default_max_jobs() -> u64 {
    8
}

fn default_job_timeout() -> u64 {
    3600
}

fn default_max_output_bytes() -> u64 {
    64 * 1024
}

impl Default for AuthConfig {
    fn default() -> Self {
        Self {
            owner: default_owner(),
            access_token_ttl_s: default_access_ttl(),
            refresh_token_ttl_s: default_refresh_ttl(),
            allowed_scopes: default_allowed_scopes(),
        }
    }
}

/// Configuration errors. Messages never contain secret material.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// The file could not be read.
    #[error("cannot read config {path}: {source}")]
    Read {
        /// Path that failed.
        path: PathBuf,
        /// Underlying I/O error.
        source: std::io::Error,
    },
    /// The TOML could not be parsed.
    #[error("invalid config {path}: {source}")]
    Parse {
        /// Path that failed.
        path: PathBuf,
        /// TOML error.
        source: toml::de::Error,
    },
    /// A value is invalid.
    #[error("invalid config: {0}")]
    Invalid(String),
}

impl Config {
    /// Load and validate a config file.
    pub fn load(path: impl AsRef<Path>) -> Result<Self, ConfigError> {
        let path = path.as_ref();
        let text = std::fs::read_to_string(path).map_err(|source| ConfigError::Read {
            path: path.to_owned(),
            source,
        })?;
        let config: Config = toml::from_str(&text).map_err(|source| ConfigError::Parse {
            path: path.to_owned(),
            source,
        })?;
        config.validate()?;
        Ok(config)
    }

    /// Validate invariants that the design treats as non-negotiable.
    pub fn validate(&self) -> Result<(), ConfigError> {
        let bind: SocketAddr = self.server.bind.parse().map_err(|_| {
            ConfigError::Invalid(format!(
                "server.bind is not a socket address: {}",
                self.server.bind
            ))
        })?;
        if !bind.ip().is_loopback() {
            return Err(ConfigError::Invalid(
                "server.bind must be a loopback address; expose Belay through a Cloudflare Tunnel"
                    .to_owned(),
            ));
        }

        let url = Url::parse(&self.server.public_url)
            .map_err(|_| ConfigError::Invalid("server.public_url is not a URL".to_owned()))?;
        if !matches!(url.scheme(), "http" | "https") {
            return Err(ConfigError::Invalid(
                "server.public_url must use http or https".to_owned(),
            ));
        }
        if url.query().is_some() || url.fragment().is_some() || url.path() != "/" {
            return Err(ConfigError::Invalid(
                "server.public_url must be a bare origin without path, query, or fragment"
                    .to_owned(),
            ));
        }
        if self.server.resource_path.trim() != self.server.resource_path
            || !self.server.resource_path.starts_with('/')
            || self.server.resource_path.len() < 2
        {
            return Err(ConfigError::Invalid(
                "server.resource_path must start with '/' and contain no whitespace".to_owned(),
            ));
        }
        if self.auth.owner.trim().is_empty() {
            return Err(ConfigError::Invalid(
                "auth.owner must not be empty".to_owned(),
            ));
        }
        if self.auth.allowed_scopes.is_empty() {
            return Err(ConfigError::Invalid(
                "auth.allowed_scopes must not be empty".to_owned(),
            ));
        }
        if self.auth.access_token_ttl_s < 60 || self.auth.access_token_ttl_s > 3600 {
            return Err(ConfigError::Invalid(
                "auth.access_token_ttl_s must be between 60 and 3600 seconds".to_owned(),
            ));
        }
        if self.auth.refresh_token_ttl_s < 300 || self.auth.refresh_token_ttl_s > 90 * 24 * 60 * 60
        {
            return Err(ConfigError::Invalid(
                "auth.refresh_token_ttl_s must be between 300 and 7776000 seconds".to_owned(),
            ));
        }
        if self.daemon.session_log_cap_mb < 16 || self.daemon.session_log_cap_mb > 4096 {
            return Err(ConfigError::Invalid(
                "daemon.session_log_cap_mb must be between 16 and 4096".to_owned(),
            ));
        }
        if self.daemon.max_sessions == 0 || self.daemon.max_sessions > 256 {
            return Err(ConfigError::Invalid(
                "daemon.max_sessions must be between 1 and 256".to_owned(),
            ));
        }
        if self.daemon.max_jobs == 0 || self.daemon.max_jobs > 128 {
            return Err(ConfigError::Invalid(
                "daemon.max_jobs must be between 1 and 128".to_owned(),
            ));
        }
        if self.daemon.max_output_bytes < 1024 || self.daemon.max_output_bytes > 1024 * 1024 {
            return Err(ConfigError::Invalid(
                "daemon.max_output_bytes must be between 1024 and 1048576".to_owned(),
            ));
        }
        Ok(())
    }

    /// Canonical public origin, without a trailing slash.
    pub fn issuer(&self) -> &str {
        self.server.public_url.trim_end_matches('/')
    }

    /// OAuth resource identifier: public origin plus the MCP path.
    pub fn resource_url(&self) -> String {
        format!("{}{}", self.issuer(), self.server.resource_path)
    }

    /// Audiences accepted on access tokens.
    ///
    /// Some clients send the bare origin as the `resource` parameter, others
    /// send the full MCP URL; both are accepted to avoid needless logins.
    pub fn accepted_audiences(&self) -> Vec<String> {
        vec![self.issuer().to_owned(), self.resource_url()]
    }

    /// Directory holding runtime secrets.
    ///
    /// Under systemd, `LoadCredential=` copies secrets into
    /// `$CREDENTIALS_DIRECTORY`, which is readable only by this service.
    pub fn credentials_dir(&self) -> PathBuf {
        std::env::var_os("CREDENTIALS_DIRECTORY")
            .map(PathBuf::from)
            .unwrap_or_else(|| self.paths.secrets_dir.clone())
    }

    /// Resolve a secret file, preferring systemd credentials when present.
    pub fn secret_file(&self, name: &str) -> PathBuf {
        self.credentials_dir().join(name)
    }

    /// Path of the SQLite database used by the auth layer in M0.
    pub fn auth_db_path(&self) -> PathBuf {
        self.paths.state_dir.join("auth.sqlite3")
    }

    /// Path of the daemon state database.
    pub fn state_db_path(&self) -> PathBuf {
        self.paths.state_dir.join("state.sqlite3")
    }

    /// Path of the hash-chained audit log.
    pub fn audit_path(&self) -> PathBuf {
        self.paths.state_dir.join("audit").join("audit.jsonl")
    }

    /// Directory holding session logs.
    pub fn sessions_dir(&self) -> PathBuf {
        self.paths.state_dir.join("sessions")
    }

    /// Directory holding job logs.
    pub fn jobs_dir(&self) -> PathBuf {
        self.paths.state_dir.join("jobs")
    }

    /// Agent definitions directory.
    pub fn agents_dir(&self) -> &Path {
        &self.paths.agents_dir
    }

    /// Policy file path.
    pub fn policy_path(&self) -> &Path {
        &self.paths.policy_toml
    }

    /// Projects registry path.
    pub fn projects_path(&self) -> &Path {
        &self.paths.projects_toml
    }

    /// Path of the example config this process was built for.
    pub fn default_path() -> PathBuf {
        PathBuf::from("/etc/belay/belay.toml")
    }

    /// Render a starter config for `belayctl init`.
    pub fn render(public_url: &str) -> String {
        format!(
            r#"[server]
bind = "127.0.0.1:8443"
public_url = "{public_url}"
resource_path = "/mcp"

[paths]
state_dir = "/var/lib/belay"
secrets_dir = "/etc/belay/secrets"
agents_dir = "/etc/belay/agents.d"
projects_toml = "/etc/belay/projects.toml"
policy_toml = "/etc/belay/policy.toml"

[auth]
owner = "owner"
access_token_ttl_s = 900
refresh_token_ttl_s = 2592000
allowed_scopes = ["belay.read", "belay.operate"]

[daemon]
socket = "/run/belay/belayd.sock"
root_socket = "/run/belay/root.sock"
session_log_cap_mb = 256
max_sessions = 16
max_jobs = 8
default_job_timeout_s = 3600
max_output_bytes = 65536
"#
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Config {
        Config {
            server: ServerConfig {
                bind: "127.0.0.1:8443".to_owned(),
                public_url: "https://belay.example.com".to_owned(),
                resource_path: "/mcp".to_owned(),
            },
            paths: PathsConfig {
                state_dir: "/var/lib/belay".into(),
                secrets_dir: "/etc/belay/secrets".into(),
                agents_dir: "/etc/belay/agents.d".into(),
                projects_toml: "/etc/belay/projects.toml".into(),
                policy_toml: "/etc/belay/policy.toml".into(),
            },
            auth: AuthConfig::default(),
            daemon: DaemonConfig::default(),
            notify: NotifyConfig::default(),
        }
    }

    #[test]
    fn sample_round_trips() {
        let config = sample();
        config.validate().unwrap();
        let text = toml::to_string(&config).unwrap();
        let parsed: Config = toml::from_str(&text).unwrap();
        parsed.validate().unwrap();
    }

    #[test]
    fn non_loopback_bind_is_rejected() {
        let mut config = sample();
        config.server.bind = "0.0.0.0:8443".to_owned();
        assert!(config.validate().is_err());
    }

    #[test]
    fn public_url_must_be_an_origin() {
        let mut config = sample();
        config.server.public_url = "https://belay.example.com/foo".to_owned();
        assert!(config.validate().is_err());
    }

    #[test]
    fn root_scope_is_not_issued_by_default() {
        assert!(!AuthConfig::default().allowed_scopes.contains(&Scope::Root));
    }

    #[test]
    fn resource_url_joins_origin_and_path() {
        assert_eq!(sample().resource_url(), "https://belay.example.com/mcp");
    }

    #[test]
    fn rendered_config_parses_with_documented_scopes() {
        let rendered = Config::render("https://belay.example.com");
        let config: Config = toml::from_str(&rendered).unwrap();
        config.validate().unwrap();
        assert!(config.auth.allowed_scopes.contains(&Scope::Read));
        assert!(config.auth.allowed_scopes.contains(&Scope::Operate));
    }
}
