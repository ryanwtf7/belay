//! File tools.

use rmcp::handler::server::wrapper::Parameters;
use rmcp::service::RequestContext;
use rmcp::{ErrorData as McpError, Json, RoleServer};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::Value;

use belay_proto::ipc::Request;
use belay_proto::{Scope, ToolOutput};

use crate::server::BelayServer;

/// Arguments for `fs_list`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct FsListArgs {
    /// Directory path.
    pub path: String,
}

/// Arguments for `fs_read`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct FsReadArgs {
    /// File path.
    pub path: String,
    /// Byte offset.
    #[serde(default)]
    pub offset: Option<u64>,
    /// Maximum bytes.
    #[serde(default)]
    pub limit: Option<u64>,
}

/// Arguments for `fs_write`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct FsWriteArgs {
    /// File path.
    pub path: String,
    /// Full contents.
    pub content: String,
    /// Unix mode, e.g. 0644.
    #[serde(default)]
    pub mode: Option<u32>,
}

/// Arguments for `fs_search`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct FsSearchArgs {
    /// Rust regex.
    pub pattern: String,
    /// Root to search.
    #[serde(default)]
    pub root: Option<String>,
}

/// Arguments for `fs_patch`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct FsPatchArgs {
    /// File path.
    pub path: String,
    /// Unified diff.
    pub unified_diff: String,
}

pub async fn list(
    server: &BelayServer,
    ctx: &RequestContext<RoleServer>,
    Parameters(args): Parameters<FsListArgs>,
) -> Result<Json<ToolOutput<Value>>, McpError> {
    Ok(Json(
        server
            .call_tool(
                ctx,
                Scope::Read,
                "fs_list",
                Request::FsList { path: args.path },
                true,
            )
            .await,
    ))
}

pub async fn read(
    server: &BelayServer,
    ctx: &RequestContext<RoleServer>,
    Parameters(args): Parameters<FsReadArgs>,
) -> Result<Json<ToolOutput<Value>>, McpError> {
    Ok(Json(
        server
            .call_tool(
                ctx,
                Scope::Read,
                "fs_read",
                Request::FsRead {
                    path: args.path,
                    offset: args.offset.unwrap_or(0),
                    limit: args.limit.unwrap_or(65_536),
                },
                true,
            )
            .await,
    ))
}

pub async fn write(
    server: &BelayServer,
    ctx: &RequestContext<RoleServer>,
    Parameters(args): Parameters<FsWriteArgs>,
) -> Result<Json<ToolOutput<Value>>, McpError> {
    Ok(Json(
        server
            .call_tool(
                ctx,
                Scope::Admin,
                "fs_write",
                Request::FsWrite {
                    path: args.path,
                    content: args.content,
                    mode: args.mode,
                },
                false,
            )
            .await,
    ))
}

pub async fn search(
    server: &BelayServer,
    ctx: &RequestContext<RoleServer>,
    Parameters(args): Parameters<FsSearchArgs>,
) -> Result<Json<ToolOutput<Value>>, McpError> {
    Ok(Json(
        server
            .call_tool(
                ctx,
                Scope::Read,
                "fs_search",
                Request::FsSearch {
                    pattern: args.pattern,
                    root: args.root,
                },
                true,
            )
            .await,
    ))
}

pub async fn patch(
    server: &BelayServer,
    ctx: &RequestContext<RoleServer>,
    Parameters(args): Parameters<FsPatchArgs>,
) -> Result<Json<ToolOutput<Value>>, McpError> {
    Ok(Json(
        server
            .call_tool(
                ctx,
                Scope::Admin,
                "fs_patch",
                Request::FsPatch {
                    path: args.path,
                    diff: args.unified_diff,
                },
                false,
            )
            .await,
    ))
}
