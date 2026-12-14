//! Job tools.

use rmcp::handler::server::wrapper::Parameters;
use rmcp::service::RequestContext;
use rmcp::{ErrorData as McpError, Json, RoleServer};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::Value;

use belay_proto::ipc::Request;
use belay_proto::{Scope, ToolOutput};

use crate::server::BelayServer;

/// Arguments for `job_start`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct JobStartArgs {
    /// Shell command.
    pub command: String,
    /// Working directory.
    #[serde(default)]
    pub cwd: Option<String>,
    /// Timeout in seconds; zero means the daemon default.
    #[serde(default)]
    pub timeout_s: Option<u64>,
    /// Access tier label. Defaults to operate.
    #[serde(default)]
    pub tier: Option<String>,
}

/// Arguments for `job_status`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct JobIdArgs {
    /// Job id.
    pub id: String,
}

/// Arguments for `job_tail`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct JobTailArgs {
    /// Job id.
    pub id: String,
    /// Byte cursor. Defaults to zero.
    #[serde(default)]
    pub since: Option<u64>,
    /// Maximum bytes per stream.
    #[serde(default)]
    pub max_bytes: Option<u64>,
}

/// Arguments for `job_wait`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct JobWaitArgs {
    /// Job id.
    pub id: String,
    /// Maximum wait in milliseconds.
    #[serde(default)]
    pub timeout_ms: Option<u64>,
}

pub async fn start(
    server: &BelayServer,
    ctx: &RequestContext<RoleServer>,
    Parameters(args): Parameters<JobStartArgs>,
) -> Result<Json<ToolOutput<Value>>, McpError> {
    Ok(Json(
        server
            .call_tool(
                ctx,
                Scope::Operate,
                "job_start",
                Request::JobStart {
                    command: args.command,
                    cwd: args.cwd,
                    timeout_s: args.timeout_s.unwrap_or(0),
                    tier: args.tier.unwrap_or_else(|| "operate".to_owned()),
                },
                false,
            )
            .await,
    ))
}

pub async fn status(
    server: &BelayServer,
    ctx: &RequestContext<RoleServer>,
    Parameters(args): Parameters<JobIdArgs>,
) -> Result<Json<ToolOutput<Value>>, McpError> {
    Ok(Json(
        server
            .call_tool(
                ctx,
                Scope::Read,
                "job_status",
                Request::JobStatus { id: args.id.into() },
                false,
            )
            .await,
    ))
}

pub async fn tail(
    server: &BelayServer,
    ctx: &RequestContext<RoleServer>,
    Parameters(args): Parameters<JobTailArgs>,
) -> Result<Json<ToolOutput<Value>>, McpError> {
    Ok(Json(
        server
            .call_tool(
                ctx,
                Scope::Read,
                "job_tail",
                Request::JobTail {
                    id: args.id.into(),
                    since: args.since,
                    max_bytes: args.max_bytes.unwrap_or(65_536),
                },
                true,
            )
            .await,
    ))
}

pub async fn wait(
    server: &BelayServer,
    ctx: &RequestContext<RoleServer>,
    Parameters(args): Parameters<JobWaitArgs>,
) -> Result<Json<ToolOutput<Value>>, McpError> {
    Ok(Json(
        server
            .call_tool(
                ctx,
                Scope::Read,
                "job_wait",
                Request::JobWait {
                    id: args.id.into(),
                    timeout_ms: args.timeout_ms.unwrap_or(0).min(25_000),
                },
                false,
            )
            .await,
    ))
}

pub async fn kill(
    server: &BelayServer,
    ctx: &RequestContext<RoleServer>,
    Parameters(args): Parameters<JobIdArgs>,
) -> Result<Json<ToolOutput<Value>>, McpError> {
    Ok(Json(
        server
            .call_tool(
                ctx,
                Scope::Operate,
                "job_kill",
                Request::JobKill { id: args.id.into() },
                false,
            )
            .await,
    ))
}

pub async fn list(
    server: &BelayServer,
    ctx: &RequestContext<RoleServer>,
) -> Result<Json<ToolOutput<Value>>, McpError> {
    Ok(Json(
        server
            .call_tool(ctx, Scope::Read, "job_list", Request::JobList, false)
            .await,
    ))
}
