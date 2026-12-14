//! `belayctl`: admin CLI for Belay.

#![forbid(unsafe_code)]

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use anyhow::{bail, Context, Result};
use clap::{Args, Parser, Subcommand};

use belay_auth::oauth::{AuthService, OAuthConfig};
use belay_auth::secrets::{self, Secrets};
use belay_auth::store::AuthStore;
use belay_auth::tokens::scopes_from_names;
use belay_auth::totp::TotpAuth;
use belay_core::Config;
use belay_proto::ScopeSet;

#[derive(Debug, Parser)]
#[command(name = "belayctl", version, about = "Belay administration")]
struct Cli {
    /// Path to belay.toml.
    #[arg(long, global = true, default_value = "/etc/belay/belay.toml")]
    config: PathBuf,

    #[command(subcommand)]
    command: CommandKind,
}

#[derive(Debug, Subcommand)]
enum CommandKind {
    /// Create directories, secrets, config, and the auth database.
    Init(InitArgs),
    /// Print a short-lived local test token. Not exposed over HTTP.
    Token(TokenArgs),
    /// Check config, secrets, permissions, and the store.
    Doctor,
}

#[derive(Debug, Args)]
struct InitArgs {
    /// Public origin of the connector, e.g. https://belay.example.com.
    #[arg(long)]
    public_url: Option<String>,
    /// Owner account name.
    #[arg(long, default_value = "owner")]
    owner: String,
    /// Overwrite existing config and secrets.
    #[arg(long)]
    force: bool,
}

#[derive(Debug, Args)]
struct TokenArgs {
    /// Scope to grant. Repeatable.
    #[arg(long = "scope", default_value = "belay.read")]
    scopes: Vec<String>,
    /// Audience. Defaults to the canonical MCP resource URL.
    #[arg(long)]
    audience: Option<String>,
    /// Lifetime in seconds.
    #[arg(long, default_value_t = 300)]
    ttl: u64,
}

fn main() {
    if let Err(error) = run() {
        eprintln!("belayctl: {error:#}");
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        CommandKind::Init(args) => cmd_init(&cli.config, args),
        CommandKind::Token(args) => cmd_token(&cli.config, args),
        CommandKind::Doctor => cmd_doctor(&cli.config),
    }
}

fn cmd_init(config_path: &Path, args: InitArgs) -> Result<()> {
    require_root()?;
    require_user("belay")?;

    let existing_config = config_path.exists();
    if existing_config && !args.force {
        bail!(
            "{} already exists; pass --force to overwrite",
            config_path.display()
        );
    }

    let public_url = match args.public_url {
        Some(url) => url,
        None => prompt("Public URL (e.g. https://belay.example.com): ")?,
    };
    let public_url = public_url.trim().trim_end_matches('/').to_owned();
    if public_url.is_empty() {
        bail!("public URL is required");
    }
    let parsed_url = url::Url::parse(&public_url).context("public URL is not a URL")?;
    if !matches!(parsed_url.scheme(), "http" | "https")
        || parsed_url.query().is_some()
        || parsed_url.fragment().is_some()
        || parsed_url.path() != "/"
    {
        bail!("public URL must be a bare http(s) origin, e.g. https://belay.example.com");
    }
    let public_url = parsed_url.origin().ascii_serialization();
    let config_text = Config::render(&public_url);
    let parsed: Config = toml::from_str(&config_text).context("generated config is invalid")?;
    parsed.validate().context("generated config is invalid")?;

    let password = rpassword::prompt_password("Owner password (min 12 chars): ")?;
    let confirm = rpassword::prompt_password("Repeat password: ")?;
    if password != confirm {
        bail!("passwords do not match");
    }

    let generated = secrets::generate(&password)?;

    let config_dir = Path::new("/etc/belay");
    let secrets_dir = Path::new("/etc/belay/secrets");
    let state_dir = Path::new("/var/lib/belay");
    for dir in [config_dir, secrets_dir, state_dir] {
        fs::create_dir_all(dir).with_context(|| format!("cannot create {}", dir.display()))?;
    }
    set_mode(config_dir, 0o750)?;
    set_mode(secrets_dir, 0o700)?;
    set_mode(state_dir, 0o750)?;

    if let Some(parent) = config_path.parent() {
        fs::create_dir_all(parent)?;
    }
    write_file(config_path, config_text.as_bytes(), 0o640)?;
    write_file(
        &secrets_dir.join(secrets::PASSWORD_FILE),
        generated.password_hash.as_bytes(),
        0o600,
    )?;
    write_file(
        &secrets_dir.join(secrets::SIGNING_KEY_FILE),
        generated.signing_key_hex.as_bytes(),
        0o600,
    )?;
    write_file(
        &secrets_dir.join(secrets::TOTP_FILE),
        generated.totp_secret_hex.as_bytes(),
        0o600,
    )?;

    let config = Config::load(config_path)?;
    let store = AuthStore::open(config.auth_db_path()).context("cannot create auth database")?;
    drop(store);
    chown_tree(state_dir, "belay:belay")?;
    chown(config_dir, "root:belay")?;
    chown(config_path, "root:belay")?;
    chown(secrets_dir, "root:root")?;
    install_runtime_dir()?;

    let secret_bytes =
        hex::decode(&generated.totp_secret_hex).context("invalid generated secret")?;
    let totp = TotpAuth::new(&secret_bytes, &args.owner, "Belay")
        .context("cannot build TOTP provisioning URL")?;

    println!();
    println!("Belay initialized.");
    println!("  config:  {}", config_path.display());
    println!("  state:   {}", state_dir.display());
    println!(
        "  TOTP:    {}",
        totp.to_url().unwrap_or_else(|_| "<unavailable>".to_owned())
    );
    println!();
    println!("Next:");
    println!("  1. Add this URL as a custom connector in Claude (web or mobile).");
    println!("  2. Keep the TOTP secret in your authenticator app now; it is not shown again.");
    println!("  3. Start the service: systemctl enable --now belay-mcp");
    Ok(())
}

fn cmd_token(config_path: &Path, args: TokenArgs) -> Result<()> {
    let config = Config::load(config_path)?;
    let secrets = Secrets::load(&config.credentials_dir())?;
    let store = AuthStore::open(config.auth_db_path()).context("cannot open auth store")?;
    let auth = AuthService::new(Arc::new(store), &secrets, oauth_config(&config))?;
    let scopes: ScopeSet = scopes_from_names(&args.scopes)?;
    if args.ttl < 60 || args.ttl > 3600 {
        bail!("--ttl must be between 60 and 3600 seconds");
    }
    let audience = args.audience.unwrap_or_else(|| config.resource_url());
    let token = auth.issue_local_token(&scopes, &audience, args.ttl)?;
    println!("{token}");
    Ok(())
}

fn cmd_doctor(config_path: &Path) -> Result<()> {
    let mut failures = 0u32;
    println!("belayctl doctor");

    match Config::load(config_path) {
        Ok(config) => {
            println!(
                "  ok    config loads and validates (public_url={})",
                config.issuer()
            );
            match Secrets::load(&config.credentials_dir()) {
                Ok(_) => println!("  ok    secrets load"),
                Err(error) => {
                    failures += 1;
                    println!("  FAIL  secrets: {error}");
                }
            }
            match AuthStore::open(config.auth_db_path()) {
                Ok(_) => println!("  ok    auth database opens"),
                Err(error) => {
                    failures += 1;
                    println!("  FAIL  auth database: {error}");
                }
            }
            for path in [&config.paths.secrets_dir, &config.paths.state_dir] {
                match fs::metadata(path) {
                    Ok(metadata) => println!(
                        "  ok    {} mode {:04o}",
                        path.display(),
                        metadata.permissions().mode() & 0o777
                    ),
                    Err(error) => {
                        failures += 1;
                        println!("  FAIL  {}: {error}", path.display());
                    }
                }
            }
        }
        Err(error) => {
            failures += 1;
            println!("  FAIL  config: {error}");
        }
    }

    if failures == 0 {
        println!("All checks passed.");
        Ok(())
    } else {
        bail!("{failures} check(s) failed")
    }
}

fn oauth_config(config: &Config) -> OAuthConfig {
    OAuthConfig {
        issuer: config.issuer().to_owned(),
        resource: config.resource_url(),
        resource_path: config.server.resource_path.clone(),
        owner: config.auth.owner.clone(),
        access_token_ttl_s: config.auth.access_token_ttl_s,
        refresh_token_ttl_s: config.auth.refresh_token_ttl_s,
        allowed_scopes: config.auth.allowed_scopes.clone(),
        secure_cookie: config.issuer().starts_with("https://"),
    }
}

fn require_root() -> Result<()> {
    let output = Command::new("id")
        .arg("-u")
        .output()
        .context("cannot run id")?;
    let uid = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    if uid != "0" {
        bail!("belayctl init must run as root");
    }
    Ok(())
}

fn require_user(name: &str) -> Result<()> {
    let status = Command::new("getent")
        .args(["passwd", name])
        .status()
        .context("cannot run getent")?;
    if !status.success() {
        bail!("system user {name} is missing; run deploy/install.sh first");
    }
    Ok(())
}

fn prompt(message: &str) -> Result<String> {
    print!("{message}");
    std::io::stdout().flush().context("cannot write prompt")?;
    let mut value = String::new();
    std::io::stdin()
        .read_line(&mut value)
        .context("cannot read input")?;
    Ok(value.trim().to_owned())
}

fn write_file(path: &Path, contents: &[u8], mode: u32) -> Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(mode)
        .open(path)
        .with_context(|| format!("cannot write {}", path.display()))?;
    file.write_all(contents)?;
    file.sync_all()?;
    set_mode(path, mode)?;
    Ok(())
}

fn set_mode(path: &Path, mode: u32) -> Result<()> {
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
        .with_context(|| format!("cannot chmod {}", path.display()))
}

fn chown(path: &Path, owner: &str) -> Result<()> {
    let status = Command::new("chown")
        .arg(owner)
        .arg(path)
        .status()
        .with_context(|| format!("cannot chown {}", path.display()))?;
    if !status.success() {
        bail!("chown {owner} {} failed", path.display());
    }
    Ok(())
}

fn chown_tree(path: &Path, owner: &str) -> Result<()> {
    let status = Command::new("chown")
        .args(["-R", owner])
        .arg(path)
        .status()
        .with_context(|| format!("cannot chown -R {}", path.display()))?;
    if !status.success() {
        bail!("chown -R {owner} {} failed", path.display());
    }
    Ok(())
}

fn install_runtime_dir() -> Result<()> {
    let run_dir = Path::new("/run/belay");
    fs::create_dir_all(run_dir).with_context(|| format!("cannot create {}", run_dir.display()))?;
    set_mode(run_dir, 0o755)?;
    chown(run_dir, "belay:belay")
}
