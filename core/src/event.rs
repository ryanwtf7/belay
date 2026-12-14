//! Event journal writer and live subscribers.

use std::sync::Arc;

use belay_proto::event::{Event, EventKind, Severity};
use belay_proto::ids::SessionId;
use serde_json::Value;
use tokio::sync::broadcast;

use crate::store::{EventRecord, Store, StoreError};

/// Writes events to SQLite and fans them out to live readers.
pub struct EventHub {
    store: Arc<Store>,
    host: String,
    sender: broadcast::Sender<Event>,
}

impl EventHub {
    /// Create a hub.
    pub fn new(store: Arc<Store>, host: impl Into<String>) -> Self {
        let (sender, _) = broadcast::channel(256);
        Self {
            store,
            host: host.into(),
            sender,
        }
    }

    /// Subscribe to live events.
    pub fn subscribe(&self) -> broadcast::Receiver<Event> {
        self.sender.subscribe()
    }

    /// Emit an event. Failures are logged by the caller; the event is still
    /// returned for tests.
    pub fn emit(
        &self,
        kind: EventKind,
        subject_id: Option<&str>,
        severity: Severity,
        summary: impl Into<String>,
        data: Value,
    ) -> Result<Event, StoreError> {
        let summary = summary.into();
        let seq = self.store.append_event(
            kind_str(kind),
            subject_id,
            severity_str(severity),
            &summary,
            &data,
            &self.host,
        )?;
        let event = Event {
            seq,
            ts: now_unix(),
            kind,
            subject_id: subject_id.map(str::to_owned),
            severity,
            summary,
            data,
            host: self.host.clone(),
        };
        let _ = self.sender.send(event.clone());
        Ok(event)
    }

    /// Emit a session state change, deduplicating identical transitions.
    pub fn session_state(
        &self,
        id: &SessionId,
        state: &str,
        previous: &str,
    ) -> Result<Option<Event>, StoreError> {
        if state == previous {
            return Ok(None);
        }
        let severity = if state == "awaiting_input" {
            Severity::Warning
        } else {
            Severity::Info
        };
        self.emit(
            EventKind::SessionState,
            Some(&id.0),
            severity,
            format!("session {id} is now {state}"),
            serde_json::json!({ "state": state, "previous": previous }),
        )
        .map(Some)
    }
}

impl EventRecord {
    /// Re-export for callers that read raw rows.
    pub fn into_event(self) -> Event {
        self.to_event()
    }
}

fn kind_str(kind: EventKind) -> &'static str {
    match kind {
        EventKind::SessionStarted => "session_started",
        EventKind::SessionState => "session_state",
        EventKind::SessionExited => "session_exited",
        EventKind::JobStarted => "job_started",
        EventKind::JobFinished => "job_finished",
        EventKind::WatchMatched => "watch_matched",
        EventKind::ApprovalRequested => "approval_requested",
        EventKind::ApprovalDecided => "approval_decided",
        EventKind::Notification => "notification",
        EventKind::System => "system",
    }
}

fn severity_str(severity: Severity) -> &'static str {
    match severity {
        Severity::Info => "info",
        Severity::Warning => "warning",
        Severity::Critical => "critical",
    }
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}
