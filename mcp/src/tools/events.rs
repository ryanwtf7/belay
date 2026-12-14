//! Event and watch tools.

use rmcp::handler::server::wrapper::Parameters;
use rmcp::service::RequestContext;
use rmcp::{ErrorData as McpError, Json, RoleServer};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::Value;

use belay_proto::ids::{SessionId, WatchId};
use belay_proto::ipc::Request;
use belay_proto::{Scope, ToolOutput};

use crate::server::BelayServer;

/// Arguments for `events_since`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct EventsSinceArgs {
    /// Last seen sequence number; zero starts at the beginning.
    pub cursor: i64,
    /// Optional kind filter.
    #[serde(default)]
    pub kinds: Option<Vec<String>>,
    /// Maximum events.
    #[serde(default)]
    pub limit: Option<u64>,
}

/// Arguments for `watch_create`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct WatchCreateArgs {
    /// Session to watch.
    pub session_id: String,
    /// Rust regex.
    pub regex: String,
    /// Fire once and remove.
    #[serde(default)]
    pub once: bool,
}

/// Arguments for `watch_delete`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct WatchDeleteArgs {
    /// Watch id.
    pub id: String,
}

pub async fn events_since(
    server: &BelayServer,
    ctx: &RequestContext<RoleServer>,
    Parameters(args): Parameters<EventsSinceArgs>,
) -> Result<Json<ToolOutput<Value>>, McpError> {
    Ok(Json(
        server
            .call_tool(
                ctx,
                Scope::Read,
                "events_since",
                Request::EventsSince {
                    cursor: args.cursor,
                    kinds: args.kinds,
                    limit: args.limit.unwrap_or(100),
                },
                true,
            )
            .await,
    ))
}

pub async fn watch_create(
    server: &BelayServer,
    ctx: &RequestContext<RoleServer>,
    Parameters(args): Parameters<WatchCreateArgs>,
) -> Result<Json<ToolOutput<Value>>, McpError> {
    Ok(Json(
        server
            .call_tool(
                ctx,
                Scope::Operate,
                "watch_create",
                Request::WatchCreate {
                    session_id: SessionId(args.session_id),
                    regex: args.regex,
                    once: args.once,
                },
                false,
            )
            .await,
    ))
}

pub async fn watch_list(
    server: &BelayServer,
    ctx: &RequestContext<RoleServer>,
) -> Result<Json<ToolOutput<Value>>, McpError> {
    Ok(Json(
        server
            .call_tool(ctx, Scope::Read, "watch_list", Request::WatchList, false)
            .await,
    ))
}

pub async fn watch_delete(
    server: &BelayServer,
    ctx: &RequestContext<RoleServer>,
    Parameters(args): Parameters<WatchDeleteArgs>,
) -> Result<Json<ToolOutput<Value>>, McpError> {
    Ok(Json(
        server
            .call_tool(
                ctx,
                Scope::Operate,
                "watch_delete",
                Request::WatchDelete {
                    id: WatchId(args.id),
                },
                false,
            )
            .await,
    ))
}

pub async fn notify_test(
    server: &BelayServer,
    ctx: &RequestContext<RoleServer>,
) -> Result<Json<ToolOutput<Value>>, McpError> {
    Ok(Json(
        server
            .call_tool(ctx, Scope::Admin, "notify_test", Request::NotifyTest, false)
            .await,
    ))
}
