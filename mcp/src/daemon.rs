//! Client for the daemon's Unix socket.

use std::path::PathBuf;
use std::time::Duration;

use belay_proto::ipc::{IpcEnvelope, IpcResponse, Request};
use belay_proto::{ErrorCode, Scope, ToolOutput};
use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tracing::warn;

/// Calls `belayd` over its Unix socket.
#[derive(Clone)]
pub struct DaemonClient {
    socket: PathBuf,
}

impl DaemonClient {
    /// Build a client for a socket path.
    pub fn new(socket: PathBuf) -> Self {
        Self { socket }
    }

    /// Send one request. Transport failures become structured tool errors.
    pub async fn call(&self, tool: &str, scope: Scope, request: Request) -> IpcResponse {
        let envelope = IpcEnvelope {
            tool: tool.to_owned(),
            scope,
            request,
        };
        match self.try_call(&envelope).await {
            Ok(response) => response,
            Err(message) => {
                warn!(tool, error = %message, "daemon call failed");
                ToolOutput::err(ErrorCode::Internal, message)
            }
        }
    }

    async fn try_call(&self, envelope: &IpcEnvelope) -> Result<IpcResponse, String> {
        let stream =
            tokio::time::timeout(Duration::from_secs(3), UnixStream::connect(&self.socket))
                .await
                .map_err(|_| "belayd did not accept the connection".to_owned())?
                .map_err(|error| format!("belayd is not running: {error}"))?;
        let (reader, mut writer) = stream.into_split();
        let encoded = serde_json::to_string(envelope)
            .map_err(|error| format!("cannot encode request: {error}"))?;
        writer
            .write_all(encoded.as_bytes())
            .await
            .map_err(|error| format!("cannot write to belayd: {error}"))?;
        writer
            .write_all(b"\n")
            .await
            .map_err(|error| error.to_string())?;
        writer.flush().await.map_err(|error| error.to_string())?;

        let mut reader = BufReader::new(reader);
        let mut line = String::new();
        tokio::time::timeout(Duration::from_secs(40), reader.read_line(&mut line))
            .await
            .map_err(|_| "belayd did not answer in time".to_owned())?
            .map_err(|error| format!("cannot read from belayd: {error}"))?;
        if line.trim().is_empty() {
            return Err("belayd closed the connection without a response".to_owned());
        }
        serde_json::from_str::<IpcResponse>(line.trim())
            .map_err(|error| format!("invalid response from belayd: {error}"))
    }
}

/// Convert a daemon response into its data, preserving errors.
pub fn expect_data(response: IpcResponse) -> ToolOutput<Value> {
    response
}

/// Convenience for constructing an empty success payload.
pub fn empty_ok() -> ToolOutput<Value> {
    ToolOutput::ok(serde_json::json!({}))
}
