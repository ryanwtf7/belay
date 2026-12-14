//! Request dispatch.

use std::sync::Arc;
use std::time::Duration;

use belay_core::fs::FsOps;
use belay_core::git::GitOps;
use belay_core::system;
use belay_proto::event::{EventKind, Severity};
use belay_proto::ids::ApprovalId;
use belay_proto::ipc::{
    ApprovalInfo, ApprovalState, ApprovalStatusData, EventsData, IpcEnvelope, IpcResponse, Request,
    SessionListData, WatchListData,
};
use belay_proto::{ErrorCode, Scope, ToolError, ToolOutput};
use regex::Regex;
use serde::Serialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;

use crate::App;

/// Handle one request.
pub async fn dispatch(app: &Arc<App>, envelope: IpcEnvelope) -> IpcResponse {
    let request = envelope.request;
    let scope = envelope.scope;

    if app.config.paths.state_dir.join("panic.flag").exists() {
        return fail(ErrorCode::Denied, "panic switch is engaged");
    }
    if scope > Scope::Read && app.store.get_meta("lockdown").ok().flatten().as_deref() == Some("1")
    {
        return fail(ErrorCode::Denied, "lockdown is enabled");
    }

    match dispatch_inner(app, request).await {
        Ok(value) => ToolOutput::ok(value),
        Err(error) => ToolOutput::err(error.code, error.message),
    }
}

async fn dispatch_inner(app: &Arc<App>, request: Request) -> Result<Value, ToolError> {
    match request {
        Request::Ping => Ok(json!({
            "daemon": "belayd",
            "version": env!("CARGO_PKG_VERSION"),
            "time": now_unix(),
        })),
        Request::SessionList => {
            let sessions = app.sessions.list().await?;
            value(SessionListData { sessions })
        }
        Request::SessionStart {
            agent_type,
            name,
            cwd,
            prompt,
        } => value(app.sessions.start(&agent_type, name, cwd, prompt).await?),
        Request::SessionAdopt { target, name } => value(app.sessions.adopt(&target, name).await?),
        Request::SessionSend { id, text, enter } => {
            app.sessions.send(&id, &text, enter).await?;
            Ok(json!({ "sent": true, "id": id }))
        }
        Request::SessionKey { id, key } => {
            app.sessions.key(&id, &key).await?;
            Ok(json!({ "sent": true, "id": id, "key": key }))
        }
        Request::SessionRead {
            id,
            since,
            wait_ms,
            max_bytes,
            mode,
        } => value(
            app.sessions
                .read(&id, since, wait_ms, max_bytes, mode)
                .await?,
        ),
        Request::SessionScreen { id } => value(app.sessions.screen(&id).await?),
        Request::SessionWait {
            id,
            until,
            timeout_ms,
        } => value(app.sessions.wait(&id, until, timeout_ms).await?),
        Request::SessionStop { id, signal } => value(app.sessions.stop(&id, signal).await?),
        Request::SessionRestart { id } => value(app.sessions.restart(&id).await?),
        Request::JobStart {
            command,
            cwd,
            timeout_s,
            tier,
        } => {
            let timeout_s = if timeout_s == 0 {
                app.config.daemon.default_job_timeout_s
            } else {
                timeout_s
            };
            value(app.jobs.start(command, cwd, timeout_s, tier).await?)
        }
        Request::JobStatus { id } => value(app.jobs.status(&id)?),
        Request::JobTail {
            id,
            since,
            max_bytes,
        } => value(app.jobs.tail(&id, since, max_bytes)?),
        Request::JobWait { id, timeout_ms } => value(app.jobs.wait(&id, timeout_ms).await?),
        Request::JobKill { id } => value(app.jobs.kill(&id).await?),
        Request::JobList => value(app.jobs.list()?),
        Request::EventsSince {
            cursor,
            kinds,
            limit,
        } => {
            let limit = limit.clamp(1, 200);
            let rows = app
                .store
                .events_since(cursor, kinds.as_deref(), limit)
                .map_err(store_error)?;
            let events: Vec<_> = rows.iter().map(|row| row.to_event()).collect();
            let next = events.last().map(|event| event.seq).unwrap_or(cursor);
            value(EventsData {
                events,
                cursor: next,
            })
        }
        Request::WatchCreate {
            session_id,
            regex,
            once,
        } => {
            Regex::new(&regex)
                .map_err(|_| ToolError::new(ErrorCode::InvalidRequest, "invalid watch regex"))?;
            let watch = belay_proto::event::WatchInfo {
                id: belay_proto::ids::WatchId::new(),
                session_id,
                regex,
                once,
                created_at: now_unix(),
                fired_at: None,
            };
            app.store.insert_watch(&watch).map_err(store_error)?;
            value(watch)
        }
        Request::WatchList => value(WatchListData {
            watches: app.store.watches().map_err(store_error)?,
        }),
        Request::WatchDelete { id } => {
            let deleted = app.store.delete_watch(&id).map_err(store_error)?;
            Ok(json!({ "deleted": deleted }))
        }
        Request::ProjectList => {
            let projects = app
                .projects
                .list()
                .into_iter()
                .map(|(name, project)| {
                    json!({
                        "name": name,
                        "path": project.path,
                        "description": project.description,
                        "tasks": project.tasks.keys().cloned().collect::<Vec<_>>(),
                    })
                })
                .collect::<Vec<_>>();
            Ok(json!({ "projects": projects }))
        }
        Request::ProjectInfo { name } => {
            let project = app
                .projects
                .get(&name)
                .ok_or_else(|| ToolError::new(ErrorCode::NotFound, "unknown project"))?;
            Ok(json!({
                "name": name,
                "path": project.path,
                "description": project.description,
                "tasks": project.tasks,
            }))
        }
        Request::ProjectRun { name, task } => {
            let (cwd, command) = app
                .projects
                .task(&name, &task)
                .map_err(|error| ToolError::new(ErrorCode::NotFound, error.to_string()))?;
            let job = app
                .jobs
                .start(
                    command,
                    Some(cwd.display().to_string()),
                    app.config.daemon.default_job_timeout_s,
                    "operate".to_owned(),
                )
                .await?;
            value(job)
        }
        Request::FsList { path } => FsOps::new(&app.policy).list(&path),
        Request::FsRead {
            path,
            offset,
            limit,
        } => FsOps::new(&app.policy).read(&path, offset, limit),
        Request::FsWrite {
            path,
            content,
            mode,
        } => FsOps::new(&app.policy).write(&path, &content, mode),
        Request::FsSearch { pattern, root } => {
            FsOps::new(&app.policy).search(&pattern, root.as_deref())
        }
        Request::FsPatch { path, diff } => FsOps::new(&app.policy).patch(&path, &diff),
        Request::GitStatus { path } => GitOps::new(&app.policy).status(&path),
        Request::GitDiff { path, staged } => GitOps::new(&app.policy).diff(&path, staged),
        Request::GitLog { path, limit } => GitOps::new(&app.policy).log(&path, limit),
        Request::GitPull { path } => GitOps::new(&app.policy).pull(&path),
        Request::GitCommit { path, message } => GitOps::new(&app.policy).commit(&path, &message),
        Request::GitPush { path } => GitOps::new(&app.policy).push(&path),
        Request::HostStatus => system::host_status(),
        Request::ServiceStatus { unit } => system::service_status(&unit),
        Request::ServiceLogs { unit, lines } => system::service_logs(&unit, lines),
        Request::ServiceRestart { unit } => system::service_restart(&unit),
        Request::DockerPs => system::docker_ps(),
        Request::DockerLogs { container, lines } => system::docker_logs(&container, lines),
        Request::RootExec {
            command,
            cwd,
            reason,
        } => root_exec(app, command, cwd, reason).await,
        Request::RootRunApproved { id } => root_run(app, id).await,
        Request::ApprovalStatus { id } => {
            let mut approval = app
                .store
                .approval(&id)
                .map_err(store_error)?
                .ok_or_else(|| ToolError::new(ErrorCode::NotFound, "unknown approval"))?;
            if approval.state == ApprovalState::Pending && approval.expires_at < now_unix() {
                app.store
                    .set_approval_state(&id, ApprovalState::Expired, Some("expiry"))
                    .map_err(store_error)?;
                approval.state = ApprovalState::Expired;
            }
            value(ApprovalStatusData { approval })
        }
        Request::NotifyTest => {
            app.notifier
                .send("Belay test", "Notifications are configured.")
                .await;
            Ok(json!({ "sent": true }))
        }
        Request::Lockdown { enabled } => {
            app.store
                .set_meta("lockdown", if enabled { "1" } else { "0" })
                .map_err(store_error)?;
            let _ = app.events.emit(
                EventKind::System,
                None,
                if enabled {
                    Severity::Critical
                } else {
                    Severity::Info
                },
                if enabled {
                    "lockdown enabled; scopes above read are refused"
                } else {
                    "lockdown disabled"
                },
                json!({ "lockdown": enabled }),
            );
            Ok(json!({ "lockdown": enabled }))
        }
        Request::Panic => {
            let flag = app.config.paths.state_dir.join("panic.flag");
            std::fs::write(&flag, b"panic")
                .map_err(|error| ToolError::new(ErrorCode::Internal, error.to_string()))?;
            let _ = app.events.emit(
                EventKind::System,
                None,
                Severity::Critical,
                "panic engaged; MCP requests are refused",
                json!({}),
            );
            let _ = std::process::Command::new("systemctl")
                .args(["stop", "belay-mcp"])
                .spawn();
            Ok(json!({ "panic": true }))
        }
        Request::AuditVerify => value(app.audit.verify()),
    }
}

async fn root_exec(
    app: &Arc<App>,
    command: String,
    cwd: Option<String>,
    reason: String,
) -> Result<Value, ToolError> {
    if command.trim().is_empty() || command.len() > 4096 {
        return Err(ToolError::new(
            ErrorCode::InvalidRequest,
            "command must be 1-4096 characters",
        ));
    }
    if reason.trim().is_empty() || reason.len() > 500 {
        return Err(ToolError::new(
            ErrorCode::InvalidRequest,
            "reason must be 1-500 characters",
        ));
    }
    if let belay_core::policy::CommandDecision::Deny(message) = app.policy.assess_command(&command)
    {
        return Err(ToolError::new(ErrorCode::Denied, message));
    }
    let cwd = cwd.unwrap_or_else(|| "/srv".to_owned());
    let cwd = app
        .policy
        .read_path(&cwd, Scope::Root)
        .map_err(|error| ToolError::new(ErrorCode::InvalidRequest, error.to_string()))?;
    if !cwd.is_dir() {
        return Err(ToolError::new(
            ErrorCode::InvalidRequest,
            "cwd is not a directory",
        ));
    }
    let id = ApprovalId::new();
    let now = now_unix();
    let approval = ApprovalInfo {
        id: id.clone(),
        command: command.clone(),
        cwd: cwd.display().to_string(),
        reason: reason.clone(),
        command_hash: command_hash(&command, &cwd.display().to_string()),
        tier: "root".to_owned(),
        requested_at: now,
        expires_at: now + app.policy.approval_ttl_s(),
        state: ApprovalState::Pending,
        decided_via: None,
    };
    app.store.insert_approval(&approval).map_err(store_error)?;
    let _ = app.events.emit(
        EventKind::ApprovalRequested,
        Some(&id.0),
        Severity::Critical,
        format!(
            "root approval requested: {} ({})",
            first_line(&command),
            reason
        ),
        json!({ "approval_id": id, "command": command, "cwd": cwd }),
    );
    app.notifier
        .send_approval(&id.0, &command, &reason, approval.expires_at)
        .await;
    value(approval)
}

async fn root_run(app: &Arc<App>, id: ApprovalId) -> Result<Value, ToolError> {
    let approval = app
        .store
        .approval(&id)
        .map_err(store_error)?
        .ok_or_else(|| ToolError::new(ErrorCode::NotFound, "unknown approval"))?;
    if approval.state != ApprovalState::Approved {
        return Err(ToolError::new(
            ErrorCode::ApprovalRequired,
            "approval is not granted",
        ));
    }
    if approval.expires_at < now_unix() {
        return Err(ToolError::new(
            ErrorCode::ApprovalExpired,
            "approval expired",
        ));
    }
    let socket = &app.config.daemon.root_socket;
    let stream = tokio::time::timeout(Duration::from_secs(5), UnixStream::connect(socket))
        .await
        .map_err(|_| ToolError::new(ErrorCode::Timeout, "root helper did not answer"))?
        .map_err(|error| {
            ToolError::new(
                ErrorCode::Internal,
                format!("root helper unavailable: {error}"),
            )
        })?;
    let (reader, mut writer) = stream.into_split();
    let request = json!({ "approval_id": id.0 });
    writer
        .write_all(format!("{request}\n").as_bytes())
        .await
        .map_err(|error| ToolError::new(ErrorCode::Internal, error.to_string()))?;
    writer
        .flush()
        .await
        .map_err(|error| ToolError::new(ErrorCode::Internal, error.to_string()))?;
    let mut line = String::new();
    let mut reader = BufReader::new(reader);
    tokio::time::timeout(Duration::from_secs(120), reader.read_line(&mut line))
        .await
        .map_err(|_| ToolError::new(ErrorCode::Timeout, "root command timed out"))?
        .map_err(|error| ToolError::new(ErrorCode::Internal, error.to_string()))?;
    let response: IpcResponse = serde_json::from_str(line.trim()).map_err(|error| {
        ToolError::new(
            ErrorCode::Internal,
            format!("invalid root response: {error}"),
        )
    })?;
    if response.ok {
        response
            .data
            .ok_or_else(|| ToolError::new(ErrorCode::Internal, "root response had no data"))
    } else {
        let error = response
            .error
            .unwrap_or_else(|| ToolError::new(ErrorCode::Internal, "root command failed"));
        Err(error)
    }
}

pub fn command_hash(command: &str, cwd: &str) -> String {
    hex::encode(Sha256::digest(format!("{cwd}\n{command}").as_bytes()))
}

fn value<T: Serialize>(value: T) -> Result<Value, ToolError> {
    serde_json::to_value(value)
        .map_err(|error| ToolError::new(ErrorCode::Internal, error.to_string()))
}

fn fail(code: ErrorCode, message: impl Into<String>) -> IpcResponse {
    ToolOutput::err(code, message)
}

fn store_error(error: belay_core::store::StoreError) -> ToolError {
    ToolError::new(ErrorCode::Internal, error.to_string())
}

fn first_line(text: &str) -> String {
    text.lines()
        .next()
        .unwrap_or_default()
        .chars()
        .take(120)
        .collect()
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}
