//! `belay-mcp` entry point.

#![forbid(unsafe_code)]

use std::path::PathBuf;

use anyhow::Context;
use clap::Parser;
use tracing_subscriber::EnvFilter;

use belay_core::Config;

#[derive(Debug, Parser)]
#[command(name = "belay-mcp", version, about = "Belay MCP control plane (HTTP)")]
struct Cli {
    /// Path to belay.toml.
    #[arg(long, env = "BELAY_CONFIG", default_value = "/etc/belay/belay.toml")]
    config: PathBuf,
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
    let config = Config::load(&cli.config)
        .with_context(|| format!("cannot load {}", cli.config.display()))?;
    belay_mcp::serve(config).await
}
