//! MCP resources.

use rmcp::model::{
    ListResourcesResult, PaginatedRequestParams, ReadResourceRequestParams, ReadResourceResponse,
    Resource, ResourceContents,
};
use rmcp::service::RequestContext;
use rmcp::{ErrorData as McpError, RoleServer};

use belay_proto::ipc::Request;
use belay_proto::Scope;

use crate::server::BelayServer;

const PROJECTS: &str = "belay://projects";
const AGENTS: &str = "belay://agents";
const POLICY: &str = "belay://policy";

/// List the read-only resources.
pub async fn list(
    _server: &BelayServer,
    _request: Option<PaginatedRequestParams>,
) -> Result<ListResourcesResult, McpError> {
    Ok(ListResourcesResult {
        resources: vec![
            Resource::new(PROJECTS, "Registered projects".to_owned()),
            Resource::new(AGENTS, "Agent definitions".to_owned()),
            Resource::new(POLICY, "Policy summary".to_owned()),
        ],
        ..Default::default()
    })
}

/// Read one resource.
pub async fn read(
    server: &BelayServer,
    request: ReadResourceRequestParams,
    context: &RequestContext<RoleServer>,
) -> Result<ReadResourceResponse, McpError> {
    let uri = request.uri.clone();
    let text = match uri.as_str() {
        PROJECTS => {
            let output = server
                .call_tool(
                    context,
                    Scope::Read,
                    "resource_projects",
                    Request::ProjectList,
                    true,
                )
                .await;
            serde_json::to_string_pretty(&output).unwrap_or_else(|_| "{}".to_owned())
        }
        AGENTS => {
            let agents = belay_core::agent::load_agents(server.state.config.agents_dir())
                .map_err(|error| McpError::internal_error(error.to_string(), None))?;
            serde_json::to_string_pretty(&agents).unwrap_or_else(|_| "{}".to_owned())
        }
        POLICY => std::fs::read_to_string(server.state.config.policy_path())
            .unwrap_or_else(|_| "policy file not found; defaults apply".to_owned()),
        _ => {
            return Err(McpError::resource_not_found(
                "unknown_resource",
                Some(serde_json::json!({ "uri": uri })),
            ))
        }
    };
    Ok(ReadResourceResult::new(vec![ResourceContents::text(
        belay_core::redact::redact_text(&text),
        uri,
    )])
    .into())
}

use rmcp::model::ReadResourceResult;
