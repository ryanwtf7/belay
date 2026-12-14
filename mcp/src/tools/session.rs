//! Session tools.

use belay_proto::ipc::{Request, SessionListData};
use belay_proto::session::{ReadMode, WaitUntil};
use belay_proto::{Scope, ToolOutput};
use rmcp::handler::server::wrapper::Parameters;
use rmcp::service::RequestContext;
use rmcp::{ErrorData as McpError, Json, RoleServer};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::Value;

use crate::server::BelayServer;

/// Arguments for `session_start`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct SessionStartArgs {
    /// Agent definition name from agents.d.
    pub agent_type: String,
    /// Optional display name.
    #[serde(default)]
    pub name: Option<String>,
    /// Working directory; defaults to the agent's cwd_default.
    #[serde(default)]
    pub cwd: Option<String>,
    /// Text sent once the agent starts.
    #[serde(default)]
    pub prompt: Option<String>,
}

/// Arguments for `session_adopt_tmux`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct SessionAdoptArgs {
    /// Existing tmux target, e.g. `work:0.0`.
    pub target: String,
    /// Optional display name.
    #[serde(default)]
    pub name: Option<String>,
}

/// Arguments for `session_send`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct SessionSendArgs {
    /// Session id.
    pub id: String,
    /// Text to send.
    pub text: String,
    /// Append Enter. Defaults to true.
    #[serde(default)]
    pub enter: Option<bool>,
}

/// Arguments for `session_key`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct SessionKeyArgs {
    /// Session id.
    pub id: String,
    /// Key name: C-c, Escape, Enter, Tab, Up, Down, Left, Right, Backspace.
    pub key: String,
}

/// Arguments for `session_read`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct SessionReadArgs {
    /// Session id.
    pub id: String,
    /// Byte cursor from the previous read.
    #[serde(default)]
    pub since_cursor: Option<u64>,
    /// Long-poll wait in milliseconds, at most 25000.
    #[serde(default)]
    pub wait_ms: Option<u64>,
    /// Maximum bytes, at most 65536 by default.
    #[serde(default)]
    pub max_bytes: Option<u64>,
    /// text, raw, or screen.
    #[serde(default)]
    pub mode: Option<String>,
}

/// Arguments for `session_screen`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct SessionIdArgs {
    /// Session id.
    pub id: String,
}

/// Arguments for `session_wait`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct SessionWaitArgs {
    /// Session id.
    pub id: String,
    /// idle, awaiting_input, exit, or regex.
    pub until: String,
    /// Pattern when `until` is regex.
    #[serde(default)]
    pub regex: Option<String>,
    /// Maximum wait in milliseconds, at most 25000.
    #[serde(default)]
    pub timeout_ms: Option<u64>,
}

/// Arguments for `session_stop`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct SessionStopArgs {
    /// Session id.
    pub id: String,
    /// Signal name, default TERM.
    #[serde(default)]
    pub signal: Option<String>,
}

/// List sessions.
pub async fn list(
    server: &BelayServer,
    ctx: &RequestContext<RoleServer>,
) -> Result<Json<ToolOutput<Value>>, McpError> {
    Ok(Json(
        server
            .call_tool(
                ctx,
                Scope::Read,
                "session_list",
                Request::SessionList,
                false,
            )
            .await,
    ))
}

/// Start a session.
pub async fn start(
    server: &BelayServer,
    ctx: &RequestContext<RoleServer>,
    Parameters(args): Parameters<SessionStartArgs>,
) -> Result<Json<ToolOutput<Value>>, McpError> {
    Ok(Json(
        server
            .call_tool(
                ctx,
                Scope::Operate,
                "session_start",
                Request::SessionStart {
                    agent_type: args.agent_type,
                    name: args.name,
                    cwd: args.cwd,
                    prompt: args.prompt,
                },
                false,
            )
            .await,
    ))
}

/// Adopt a tmux session.
pub async fn adopt(
    server: &BelayServer,
    ctx: &RequestContext<RoleServer>,
    Parameters(args): Parameters<SessionAdoptArgs>,
) -> Result<Json<ToolOutput<Value>>, McpError> {
    Ok(Json(
        server
            .call_tool(
                ctx,
                Scope::Operate,
                "session_adopt_tmux",
                Request::SessionAdopt {
                    target: args.target,
                    name: args.name,
                },
                false,
            )
            .await,
    ))
}

/// Send text.
pub async fn send(
    server: &BelayServer,
    ctx: &RequestContext<RoleServer>,
    Parameters(args): Parameters<SessionSendArgs>,
) -> Result<Json<ToolOutput<Value>>, McpError> {
    Ok(Json(
        server
            .call_tool(
                ctx,
                Scope::Operate,
                "session_send",
                Request::SessionSend {
                    id: args.id.into(),
                    text: args.text,
                    enter: args.enter.unwrap_or(true),
                },
                false,
            )
            .await,
    ))
}

/// Send a key.
pub async fn key(
    server: &BelayServer,
    ctx: &RequestContext<RoleServer>,
    Parameters(args): Parameters<SessionKeyArgs>,
) -> Result<Json<ToolOutput<Value>>, McpError> {
    Ok(Json(
        server
            .call_tool(
                ctx,
                Scope::Operate,
                "session_key",
                Request::SessionKey {
                    id: args.id.into(),
                    key: args.key,
                },
                false,
            )
            .await,
    ))
}

/// Read output.
pub async fn read(
    server: &BelayServer,
    ctx: &RequestContext<RoleServer>,
    Parameters(args): Parameters<SessionReadArgs>,
) -> Result<Json<ToolOutput<Value>>, McpError> {
    let mode = match args.mode.as_deref() {
        Some("raw") => ReadMode::Raw,
        Some("screen") => ReadMode::Screen,
        _ => ReadMode::Text,
    };
    Ok(Json(
        server
            .call_tool(
                ctx,
                Scope::Read,
                "session_read",
                Request::SessionRead {
                    id: args.id.into(),
                    since: args.since_cursor,
                    wait_ms: args.wait_ms.unwrap_or(0).min(25_000),
                    max_bytes: args.max_bytes.unwrap_or(65_536),
                    mode,
                },
                true,
            )
            .await,
    ))
}

/// Capture a screen.
pub async fn screen(
    server: &BelayServer,
    ctx: &RequestContext<RoleServer>,
    Parameters(args): Parameters<SessionIdArgs>,
) -> Result<Json<ToolOutput<Value>>, McpError> {
    Ok(Json(
        server
            .call_tool(
                ctx,
                Scope::Read,
                "session_screen",
                Request::SessionScreen { id: args.id.into() },
                true,
            )
            .await,
    ))
}

/// Wait for a state.
pub async fn wait(
    server: &BelayServer,
    ctx: &RequestContext<RoleServer>,
    Parameters(args): Parameters<SessionWaitArgs>,
) -> Result<Json<ToolOutput<Value>>, McpError> {
    let until = match args.until.as_str() {
        "idle" => WaitUntil::Idle,
        "awaiting_input" => WaitUntil::AwaitingInput,
        "exit" => WaitUntil::Exit,
        "regex" => WaitUntil::Regex {
            pattern: args.regex.unwrap_or_default(),
        },
        _ => {
            return Ok(Json(ToolOutput::err(
                belay_proto::ErrorCode::InvalidRequest,
                "until must be idle, awaiting_input, exit, or regex",
            )))
        }
    };
    Ok(Json(
        server
            .call_tool(
                ctx,
                Scope::Read,
                "session_wait",
                Request::SessionWait {
                    id: args.id.into(),
                    until,
                    timeout_ms: args.timeout_ms.unwrap_or(0).min(25_000),
                },
                false,
            )
            .await,
    ))
}

/// Stop a session.
pub async fn stop(
    server: &BelayServer,
    ctx: &RequestContext<RoleServer>,
    Parameters(args): Parameters<SessionStopArgs>,
) -> Result<Json<ToolOutput<Value>>, McpError> {
    Ok(Json(
        server
            .call_tool(
                ctx,
                Scope::Operate,
                "session_stop",
                Request::SessionStop {
                    id: args.id.into(),
                    signal: args.signal,
                },
                false,
            )
            .await,
    ))
}

/// Restart a session.
pub async fn restart(
    server: &BelayServer,
    ctx: &RequestContext<RoleServer>,
    Parameters(args): Parameters<SessionIdArgs>,
) -> Result<Json<ToolOutput<Value>>, McpError> {
    Ok(Json(
        server
            .call_tool(
                ctx,
                Scope::Operate,
                "session_restart",
                Request::SessionRestart { id: args.id.into() },
                false,
            )
            .await,
    ))
}

/// Helper used by resources.
pub fn list_data(sessions: Vec<belay_proto::session::SessionInfo>) -> SessionListData {
    SessionListData { sessions }
}
