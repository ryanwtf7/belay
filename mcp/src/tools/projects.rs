//! Project tools.

use rmcp::handler::server::wrapper::Parameters;
use rmcp::service::RequestContext;
use rmcp::{ErrorData as McpError, Json, RoleServer};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::Value;

use belay_proto::ipc::Request;
use belay_proto::{Scope, ToolOutput};

use crate::server::BelayServer;

/// Arguments for `project_info`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct ProjectNameArgs {
    /// Project name.
    pub name: String,
}

/// Arguments for `project_run`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct ProjectRunArgs {
    /// Project name.
    pub name: String,
    /// Task name from projects.toml.
    pub task: String,
}

pub async fn list(
    server: &BelayServer,
    ctx: &RequestContext<RoleServer>,
) -> Result<Json<ToolOutput<Value>>, McpError> {
    Ok(Json(
        server
            .call_tool(
                ctx,
                Scope::Read,
                "project_list",
                Request::ProjectList,
                false,
            )
            .await,
    ))
}

pub async fn info(
    server: &BelayServer,
    ctx: &RequestContext<RoleServer>,
    Parameters(args): Parameters<ProjectNameArgs>,
) -> Result<Json<ToolOutput<Value>>, McpError> {
    Ok(Json(
        server
            .call_tool(
                ctx,
                Scope::Read,
                "project_info",
                Request::ProjectInfo { name: args.name },
                false,
            )
            .await,
    ))
}

pub async fn run(
    server: &BelayServer,
    ctx: &RequestContext<RoleServer>,
    Parameters(args): Parameters<ProjectRunArgs>,
) -> Result<Json<ToolOutput<Value>>, McpError> {
    Ok(Json(
        server
            .call_tool(
                ctx,
                Scope::Operate,
                "project_run",
                Request::ProjectRun {
                    name: args.name,
                    task: args.task,
                },
                false,
            )
            .await,
    ))
}
