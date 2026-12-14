//! Newline-delimited JSON IPC over a Unix socket.

use std::sync::Arc;

use anyhow::Context;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tracing::{error, warn};

use belay_core::audit::hash_args;
use belay_proto::ipc::IpcEnvelope;
use belay_proto::ErrorCode;

use crate::dispatch;
use crate::App;

const MAX_LINE: usize = 1024 * 1024;

/// Accept connections until the listener fails.
pub async fn serve(app: Arc<App>, listener: UnixListener) -> anyhow::Result<()> {
    loop {
        let (stream, _) = listener.accept().await.context("accept failed")?;
        let app = Arc::clone(&app);
        tokio::spawn(async move {
            if let Err(error) = handle(app, stream).await {
                warn!(error = %error, "IPC connection ended");
            }
        });
    }
}

async fn handle(app: Arc<App>, stream: UnixStream) -> anyhow::Result<()> {
    let (reader, mut writer) = stream.into_split();
    let mut reader = BufReader::new(reader);
    let mut line = String::new();
    loop {
        line.clear();
        let read = reader.read_line(&mut line).await?;
        if read == 0 {
            break;
        }
        if read > MAX_LINE {
            let response = belay_proto::ToolOutput::<serde_json::Value>::err(
                ErrorCode::InvalidRequest,
                "IPC request is too large",
            );
            writer
                .write_all(format!("{}\n", serde_json::to_string(&response)?).as_bytes())
                .await?;
            break;
        }
        let envelope: IpcEnvelope = match serde_json::from_str(&line) {
            Ok(envelope) => envelope,
            Err(error) => {
                let response = belay_proto::ToolOutput::<serde_json::Value>::err(
                    ErrorCode::InvalidRequest,
                    format!("invalid IPC request: {error}"),
                );
                writer
                    .write_all(format!("{}\n", serde_json::to_string(&response)?).as_bytes())
                    .await?;
                continue;
            }
        };

        let args = serde_json::to_value(&envelope.request).unwrap_or(serde_json::Value::Null);
        let response = dispatch::dispatch(&app, envelope.clone()).await;
        let label = if response.ok {
            "ok".to_owned()
        } else {
            response
                .error
                .as_ref()
                .map(|error| error.code.as_str().to_owned())
                .unwrap_or_else(|| "error".to_owned())
        };
        if let Err(error) = app.audit.append(
            &envelope.tool,
            &envelope.scope.to_string(),
            &hash_args(&args),
            &label,
            belay_auth_now(),
        ) {
            error!(error = %error, "audit append failed");
        }
        let encoded = serde_json::to_string(&response)?;
        writer.write_all(encoded.as_bytes()).await?;
        writer.write_all(b"\n").await?;
        writer.flush().await?;
    }
    Ok(())
}

fn belay_auth_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}
