//! System and Docker tools.

use rmcp::handler::server::wrapper::Parameters;
use rmcp::service::RequestContext;
use rmcp::{ErrorData as McpError, Json, RoleServer};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::Value;

use belay_proto::ipc::Request;
use belay_proto::{Scope, ToolOutput};

use crate::server::BelayServer;

/// Arguments for unit tools.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct UnitArgs {
    /// systemd unit name.
    pub unit: String,
}

/// Arguments for `service_logs`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct ServiceLogsArgs {
    /// systemd unit name.
    pub unit: String,
    /// Number of lines.
    #[serde(default)]
    pub lines: Option<u64>,
}

/// Arguments for `docker_logs`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct DockerLogsArgs {
    /// Container id or name.
    pub container: String,
    /// Number of lines.
    #[serde(default)]
    pub lines: Option<u64>,
}

pub async fn host_status(
    server: &BelayServer,
    ctx: &RequestContext<RoleServer>,
) -> Result<Json<ToolOutput<Value>>, McpError> {
    Ok(Json(
        server
            .call_tool(ctx, Scope::Read, "host_status", Request::HostStatus, false)
            .await,
    ))
}

pub async fn service_status(
    server: &BelayServer,
    ctx: &RequestContext<RoleServer>,
    Parameters(args): Parameters<UnitArgs>,
) -> Result<Json<ToolOutput<Value>>, McpError> {
    Ok(Json(
        server
            .call_tool(
                ctx,
                Scope::Read,
                "service_status",
                Request::ServiceStatus { unit: args.unit },
                true,
            )
            .await,
    ))
}

pub async fn service_logs(
    server: &BelayServer,
    ctx: &RequestContext<RoleServer>,
    Parameters(args): Parameters<ServiceLogsArgs>,
) -> Result<Json<ToolOutput<Value>>, McpError> {
    Ok(Json(
        server
            .call_tool(
                ctx,
                Scope::Read,
                "service_logs",
                Request::ServiceLogs {
                    unit: args.unit,
                    lines: args.lines.unwrap_or(200),
                },
                true,
            )
            .await,
    ))
}

pub async fn service_restart(
    server: &BelayServer,
    ctx: &RequestContext<RoleServer>,
    Parameters(args): Parameters<UnitArgs>,
) -> Result<Json<ToolOutput<Value>>, McpError> {
    Ok(Json(
        server
            .call_tool(
                ctx,
                Scope::Operate,
                "service_restart",
                Request::ServiceRestart { unit: args.unit },
                false,
            )
            .await,
    ))
}

pub async fn docker_ps(
    server: &BelayServer,
    ctx: &RequestContext<RoleServer>,
) -> Result<Json<ToolOutput<Value>>, McpError> {
    Ok(Json(
        server
            .call_tool(ctx, Scope::Read, "docker_ps", Request::DockerPs, true)
            .await,
    ))
}

pub async fn docker_logs(
    server: &BelayServer,
    ctx: &RequestContext<RoleServer>,
    Parameters(args): Parameters<DockerLogsArgs>,
) -> Result<Json<ToolOutput<Value>>, McpError> {
    Ok(Json(
        server
            .call_tool(
                ctx,
                Scope::Read,
                "docker_logs",
                Request::DockerLogs {
                    container: args.container,
                    lines: args.lines.unwrap_or(200),
                },
                true,
            )
            .await,
    ))
}
