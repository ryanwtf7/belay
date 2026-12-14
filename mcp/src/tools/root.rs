//! Root and approval tools.

use rmcp::handler::server::wrapper::Parameters;
use rmcp::service::RequestContext;
use rmcp::{ErrorData as McpError, Json, RoleServer};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::Value;

use belay_proto::ids::ApprovalId;
use belay_proto::ipc::Request;
use belay_proto::{Scope, ToolOutput};

use crate::server::BelayServer;

/// Arguments for `root_exec`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct RootExecArgs {
    /// Shell command.
    pub command: String,
    /// Working directory.
    #[serde(default)]
    pub cwd: Option<String>,
    /// Why root is needed.
    pub reason: String,
}

/// Arguments for approval tools.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct ApprovalIdArgs {
    /// Approval id.
    pub id: String,
}

pub async fn root_exec(
    server: &BelayServer,
    ctx: &RequestContext<RoleServer>,
    Parameters(args): Parameters<RootExecArgs>,
) -> Result<Json<ToolOutput<Value>>, McpError> {
    Ok(Json(
        server
            .call_tool(
                ctx,
                Scope::Root,
                "root_exec",
                Request::RootExec {
                    command: args.command,
                    cwd: args.cwd,
                    reason: args.reason,
                },
                false,
            )
            .await,
    ))
}

pub async fn approval_status(
    server: &BelayServer,
    ctx: &RequestContext<RoleServer>,
    Parameters(args): Parameters<ApprovalIdArgs>,
) -> Result<Json<ToolOutput<Value>>, McpError> {
    Ok(Json(
        server
            .call_tool(
                ctx,
                Scope::Read,
                "approval_status",
                Request::ApprovalStatus {
                    id: ApprovalId(args.id),
                },
                false,
            )
            .await,
    ))
}

pub async fn root_run_approved(
    server: &BelayServer,
    ctx: &RequestContext<RoleServer>,
    Parameters(args): Parameters<ApprovalIdArgs>,
) -> Result<Json<ToolOutput<Value>>, McpError> {
    Ok(Json(
        server
            .call_tool(
                ctx,
                Scope::Root,
                "root_run_approved",
                Request::RootRunApproved {
                    id: ApprovalId(args.id),
                },
                true,
            )
            .await,
    ))
}
