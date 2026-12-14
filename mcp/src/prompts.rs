//! MCP prompts: reusable situation summaries.

use rmcp::model::{
    GetPromptRequestParams, GetPromptResponse, GetPromptResult, Prompt, PromptArgument,
    PromptMessage, Role,
};
use rmcp::ErrorData as McpError;

use crate::server::BelayServer;

/// List prompts.
pub async fn list(_server: &BelayServer) -> Result<rmcp::model::ListPromptsResult, McpError> {
    use rmcp::model::ListPromptsResult;
    Ok(ListPromptsResult {
        prompts: vec![
            Prompt::new(
                "morning_check",
                Some("Summarize events, sessions, and host health since the last check."),
                None,
            ),
            Prompt::new(
                "resume_agent",
                Some("Resume work with a specific agent session."),
                Some(vec![PromptArgument::new("session_id")]),
            ),
            Prompt::new(
                "deploy_project",
                Some("Run the deploy task for a project and report the result."),
                Some(vec![PromptArgument::new("project")]),
            ),
        ],
        ..Default::default()
    })
}

/// Render a prompt.
pub async fn get(
    _server: &BelayServer,
    request: GetPromptRequestParams,
) -> Result<GetPromptResponse, McpError> {
    let args = request.arguments.unwrap_or_default();
    let messages = match request.name.as_str() {
        "morning_check" => vec![
            PromptMessage::new_text(
                Role::Assistant,
                "I will check the Belay journal, sessions, and host health, then summarize only what needs attention.",
            ),
            PromptMessage::new_text(
                Role::User,
                "Call events_since(cursor=0, limit=100), session_list(), and host_status(). Group the result into: active work, waiting on me, failures, disk/resource risks. Do not repeat raw logs; cite session and event ids.",
            ),
        ],
        "resume_agent" => {
            let session = args
                .get("session_id")
                .and_then(|value| value.as_str())
                .unwrap_or("<session_id>");
            vec![
                PromptMessage::new_text(
                    Role::User,
                    format!(
                        "Resume session {session}. Read its screen and the last output cursor, summarize where it stopped, then ask me before sending input."
                    ),
                ),
            ]
        }
        "deploy_project" => {
            let project = args
                .get("project")
                .and_then(|value| value.as_str())
                .unwrap_or("<project>");
            vec![
                PromptMessage::new_text(
                    Role::User,
                    format!(
                        "Deploy project {project}. Call project_info, then project_run(project=\"{project}\", task=\"deploy\"). Track the job with job_wait and job_tail, and report the exit code. Stop on failure; do not retry with a different command."
                    ),
                ),
            ]
        }
        other => {
            return Err(McpError::invalid_params(
                format!("unknown prompt: {other}"),
                None,
            ))
        }
    };
    Ok(GetPromptResult::new(messages).into())
}
