//! `belay-root` entry point: approval-gated root execution.

#![forbid(unsafe_code)]

use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::Context;
use belay_core::audit::AuditLog;
use belay_core::policy::Policy;
use belay_core::store::Store;
use belay_proto::ipc::IpcResponse;
use belay_proto::{ErrorCode, ToolOutput};
use belay_root::{approval, exec};
use clap::Parser;
use serde::Deserialize;
use serde_json::json;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(name = "belay-root", version, about = "Belay privileged helper")]
struct Cli {
    /// Path to belay.toml.
    #[arg(long, env = "BELAY_CONFIG", default_value = "/etc/belay/belay.toml")]
    config: PathBuf,
}

#[derive(Debug, Deserialize)]
struct RootRequest {
    approval_id: String,
}

struct RootState {
    config: belay_core::Config,
    policy: Policy,
    store: Arc<Store>,
    audit: Arc<AuditLog>,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new("info,belay=debug")),
        )
        .init();

    let cli = Cli::parse();
    let config = belay_core::Config::load(&cli.config)
        .with_context(|| format!("cannot load {}", cli.config.display()))?;
    let policy = Policy::load(config.policy_path()).context("cannot load policy")?;
    let store = Arc::new(Store::open(config.state_db_path()).context("cannot open state db")?);
    let audit = Arc::new(AuditLog::open(config.audit_path()).context("cannot open audit log")?);
    let state = Arc::new(RootState {
        config,
        policy,
        store,
        audit,
    });

    let socket = state.config.daemon.root_socket.clone();
    if let Some(parent) = socket.parent() {
        std::fs::create_dir_all(parent)?;
        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o770))?;
        let _ = std::process::Command::new("chown")
            .arg("root:belay")
            .arg(parent)
            .status();
    }
    if socket.exists() {
        std::fs::remove_file(&socket)?;
    }
    let listener =
        UnixListener::bind(&socket).with_context(|| format!("cannot bind {}", socket.display()))?;
    set_permissions(&socket)?;
    info!(path = %socket.display(), "belay-root listening");

    loop {
        let (stream, _) = listener.accept().await?;
        let state = Arc::clone(&state);
        tokio::spawn(async move {
            if let Err(error) = handle(state, stream).await {
                warn!(error = %error, "root request failed");
            }
        });
    }
}

async fn handle(state: Arc<RootState>, stream: UnixStream) -> anyhow::Result<()> {
    let (reader, mut writer) = stream.into_split();
    let mut reader = BufReader::new(reader);
    let mut line = String::new();
    reader.read_line(&mut line).await?;
    let response = match serde_json::from_str::<RootRequest>(line.trim()) {
        Ok(request) => run(&state, request).await,
        Err(error) => ToolOutput::<serde_json::Value>::err(
            ErrorCode::InvalidRequest,
            format!("invalid root request: {error}"),
        ),
    };
    writer
        .write_all(format!("{}\n", serde_json::to_string(&response)?).as_bytes())
        .await?;
    writer.flush().await?;
    Ok(())
}

async fn run(state: &RootState, request: RootRequest) -> IpcResponse {
    let approval_id = belay_proto::ids::ApprovalId(request.approval_id);
    let approval = match approval::claim(&state.store, &approval_id) {
        Ok(Some(approval)) => approval,
        Ok(None) => {
            return ToolOutput::err(
                ErrorCode::ApprovalRequired,
                "approval is missing, expired, or already used",
            )
        }
        Err(error) => return ToolOutput::err(ErrorCode::Internal, error.to_string()),
    };
    if approval.tier != "root" {
        return ToolOutput::err(
            ErrorCode::ApprovalMismatch,
            "approval was not issued for the root tier",
        );
    }
    let expected = approval::command_hash(&approval.command, &approval.cwd);
    if expected != approval.command_hash {
        return ToolOutput::err(
            ErrorCode::ApprovalMismatch,
            "approval does not match the stored command",
        );
    }
    if let belay_core::policy::CommandDecision::Deny(reason) =
        state.policy.assess_command(&approval.command)
    {
        return ToolOutput::err(ErrorCode::Denied, reason);
    }
    let result = exec::run(&approval.command, &approval.cwd).await;
    let label = match &result {
        Ok(value) => value
            .get("exit_code")
            .and_then(serde_json::Value::as_i64)
            .map(|code| format!("exit:{code}"))
            .unwrap_or_else(|| "ok".to_owned()),
        Err(_) => "error".to_owned(),
    };
    let _ = state.audit.append(
        "root_run_approved",
        "belay.root",
        &belay_core::audit::hash_args(&json!({ "approval_id": approval_id })),
        &label,
        now_unix(),
    );
    match result {
        Ok(value) => ToolOutput::ok(value),
        Err(error) => ToolOutput::err(error.code, error.message),
    }
}

fn set_permissions(path: &std::path::Path) -> anyhow::Result<()> {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))?;
    let status = std::process::Command::new("chown")
        .args(["root:belay"])
        .arg(path)
        .status();
    if let Ok(status) = status {
        if !status.success() {
            warn!("could not chown root socket to root:belay");
        }
    }
    Ok(())
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}
