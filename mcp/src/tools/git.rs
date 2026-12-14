//! Git tools.

use rmcp::handler::server::wrapper::Parameters;
use rmcp::service::RequestContext;
use rmcp::{ErrorData as McpError, Json, RoleServer};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::Value;

use belay_proto::ipc::Request;
use belay_proto::{Scope, ToolOutput};

use crate::server::BelayServer;

/// Arguments for repository-only tools.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct GitPathArgs {
    /// Repository path.
    pub path: String,
}

/// Arguments for `git_diff`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct GitDiffArgs {
    /// Repository path.
    pub path: String,
    /// Include staged changes.
    #[serde(default)]
    pub staged: bool,
}

/// Arguments for `git_log`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct GitLogArgs {
    /// Repository path.
    pub path: String,
    /// Number of commits.
    #[serde(default)]
    pub limit: Option<u64>,
}

/// Arguments for `git_commit`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct GitCommitArgs {
    /// Repository path.
    pub path: String,
    /// Commit message.
    pub message: String,
}

pub async fn status(
    server: &BelayServer,
    ctx: &RequestContext<RoleServer>,
    Parameters(args): Parameters<GitPathArgs>,
) -> Result<Json<ToolOutput<Value>>, McpError> {
    Ok(Json(
        server
            .call_tool(
                ctx,
                Scope::Read,
                "git_status",
                Request::GitStatus { path: args.path },
                true,
            )
            .await,
    ))
}

pub async fn diff(
    server: &BelayServer,
    ctx: &RequestContext<RoleServer>,
    Parameters(args): Parameters<GitDiffArgs>,
) -> Result<Json<ToolOutput<Value>>, McpError> {
    Ok(Json(
        server
            .call_tool(
                ctx,
                Scope::Read,
                "git_diff",
                Request::GitDiff {
                    path: args.path,
                    staged: args.staged,
                },
                true,
            )
            .await,
    ))
}

pub async fn log(
    server: &BelayServer,
    ctx: &RequestContext<RoleServer>,
    Parameters(args): Parameters<GitLogArgs>,
) -> Result<Json<ToolOutput<Value>>, McpError> {
    Ok(Json(
        server
            .call_tool(
                ctx,
                Scope::Read,
                "git_log",
                Request::GitLog {
                    path: args.path,
                    limit: args.limit.unwrap_or(20),
                },
                true,
            )
            .await,
    ))
}

pub async fn pull(
    server: &BelayServer,
    ctx: &RequestContext<RoleServer>,
    Parameters(args): Parameters<GitPathArgs>,
) -> Result<Json<ToolOutput<Value>>, McpError> {
    Ok(Json(
        server
            .call_tool(
                ctx,
                Scope::Operate,
                "git_pull",
                Request::GitPull { path: args.path },
                true,
            )
            .await,
    ))
}

pub async fn commit(
    server: &BelayServer,
    ctx: &RequestContext<RoleServer>,
    Parameters(args): Parameters<GitCommitArgs>,
) -> Result<Json<ToolOutput<Value>>, McpError> {
    Ok(Json(
        server
            .call_tool(
                ctx,
                Scope::Operate,
                "git_commit",
                Request::GitCommit {
                    path: args.path,
                    message: args.message,
                },
                true,
            )
            .await,
    ))
}

pub async fn push(
    server: &BelayServer,
    ctx: &RequestContext<RoleServer>,
    Parameters(args): Parameters<GitPathArgs>,
) -> Result<Json<ToolOutput<Value>>, McpError> {
    Ok(Json(
        server
            .call_tool(
                ctx,
                Scope::Operate,
                "git_push",
                Request::GitPush { path: args.path },
                true,
            )
            .await,
    ))
}
