//! ntfy and Telegram notifications, including Telegram approval buttons.

use std::sync::Arc;
use std::time::Duration;

use belay_core::event::EventHub;
use belay_core::store::Store;
use belay_proto::event::{Event, EventKind, Severity};
use belay_proto::ipc::ApprovalState;
use reqwest::Client;
use serde_json::{json, Value};
use tracing::{info, warn};

/// Outbound notification channels.
pub struct Notifier {
    ntfy: Option<(String, String)>,
    telegram: Option<(String, String)>,
    http: Client,
}

impl Notifier {
    /// Configure channels from the `[notify]` section.
    pub fn new(config: belay_core::config::NotifyConfig) -> Self {
        let ntfy = config
            .ntfy_url
            .zip(config.ntfy_topic)
            .filter(|(url, topic)| !url.is_empty() && !topic.is_empty());
        let telegram = config
            .telegram_token
            .zip(config.telegram_chat_id)
            .filter(|(token, chat)| !token.is_empty() && !chat.is_empty());
        Self {
            ntfy,
            telegram,
            http: Client::new(),
        }
    }

    /// Whether any channel is configured.
    pub fn enabled(&self) -> bool {
        self.ntfy.is_some() || self.telegram.is_some()
    }

    /// Send a plain notification to every configured channel.
    pub async fn send(&self, title: &str, message: &str) {
        if let Some((base, topic)) = &self.ntfy {
            let url = format!("{}/{}", base.trim_end_matches('/'), topic);
            let result = self
                .http
                .post(&url)
                .header("Title", title)
                .body(message.to_owned())
                .timeout(Duration::from_secs(10))
                .send()
                .await;
            if let Err(error) = result {
                warn!(error = %error, "ntfy notification failed");
            }
        }
        if let Some((token, chat)) = &self.telegram {
            let url = format!("https://api.telegram.org/bot{token}/sendMessage");
            let result = self
                .http
                .post(&url)
                .form(&[
                    ("chat_id", chat.as_str()),
                    ("text", message),
                    ("disable_web_page_preview", "true"),
                ])
                .timeout(Duration::from_secs(10))
                .send()
                .await;
            if let Err(error) = result {
                warn!(error = %error, "telegram notification failed");
            }
        }
    }

    /// Send an approval request with Telegram inline buttons.
    pub async fn send_approval(&self, id: &str, command: &str, reason: &str, expires_at: u64) {
        let message = format!(
            "Root approval {id}\n\nCommand:\n{command}\n\nReason: {reason}\n\nExpires: {expires_at} (unix)\n\nApprove with the buttons, or run: belayctl approve {id} --totp <code>"
        );
        if let Some((base, topic)) = &self.ntfy {
            let url = format!("{}/{}", base.trim_end_matches('/'), topic);
            let _ = self
                .http
                .post(&url)
                .header("Title", "Belay root approval")
                .body(message.clone())
                .timeout(Duration::from_secs(10))
                .send()
                .await;
        }
        if let Some((token, chat)) = &self.telegram {
            let url = format!("https://api.telegram.org/bot{token}/sendMessage");
            let keyboard = json!({
                "inline_keyboard": [[
                    { "text": "Approve", "callback_data": format!("approve:{id}") },
                    { "text": "Deny", "callback_data": format!("deny:{id}") }
                ]]
            });
            let result = self
                .http
                .post(&url)
                .form(&[
                    ("chat_id", chat.as_str()),
                    ("text", message.as_str()),
                    ("reply_markup", &keyboard.to_string()),
                ])
                .timeout(Duration::from_secs(10))
                .send()
                .await;
            if let Err(error) = result {
                warn!(error = %error, "telegram approval notification failed");
            }
        }
    }

    /// Poll Telegram for approval callbacks. No-op without a token/chat.
    pub fn spawn_telegram_poller(
        self: Arc<Self>,
        store: Arc<Store>,
        events: Arc<EventHub>,
    ) -> Option<tokio::task::JoinHandle<()>> {
        let (token, chat) = self.telegram.clone()?;
        Some(tokio::spawn(async move {
            let mut offset: i64 = 0;
            let url = format!("https://api.telegram.org/bot{token}/getUpdates");
            loop {
                let response = self
                    .http
                    .get(&url)
                    .query(&[("offset", offset.to_string()), ("timeout", "25".to_owned())])
                    .timeout(Duration::from_secs(35))
                    .send()
                    .await;
                let value = match response {
                    Ok(response) => match response.json::<Value>().await {
                        Ok(value) => value,
                        Err(error) => {
                            warn!(error = %error, "telegram update decode failed");
                            tokio::time::sleep(Duration::from_secs(5)).await;
                            continue;
                        }
                    },
                    Err(error) => {
                        warn!(error = %error, "telegram polling failed");
                        tokio::time::sleep(Duration::from_secs(5)).await;
                        continue;
                    }
                };
                let Some(updates) = value.get("result").and_then(Value::as_array) else {
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    continue;
                };
                for update in updates {
                    if let Some(update_id) = update.get("update_id").and_then(Value::as_i64) {
                        offset = update_id + 1;
                    }
                    let Some(callback) = update.get("callback_query") else {
                        continue;
                    };
                    handle_callback(&self, &store, &events, callback, &chat).await;
                }
            }
        }))
    }
}

async fn handle_callback(
    notifier: &Notifier,
    store: &Store,
    events: &EventHub,
    callback: &Value,
    expected_chat: &str,
) {
    let data = callback
        .get("data")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let callback_id = callback
        .get("id")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let chat_id = callback
        .pointer("/message/chat/id")
        .map(|value| {
            value
                .as_str()
                .map(str::to_owned)
                .unwrap_or_else(|| value.to_string())
        })
        .unwrap_or_default();
    let (Some(token), _) = (&notifier.telegram, ()) else {
        return;
    };
    let answer_url = format!(
        "https://api.telegram.org/bot{}/answerCallbackQuery",
        token.0
    );
    if chat_id != expected_chat {
        let _ = notifier
            .http
            .post(&answer_url)
            .form(&[
                ("callback_query_id", callback_id),
                ("text", "Not authorized"),
            ])
            .send()
            .await;
        return;
    }
    let Some((action, id)) = data.split_once(':') else {
        return;
    };
    let approval_id = belay_proto::ids::ApprovalId(id.to_owned());
    let approval = match store.approval(&approval_id) {
        Ok(Some(approval)) => approval,
        _ => {
            let _ = notifier
                .http
                .post(&answer_url)
                .form(&[
                    ("callback_query_id", callback_id),
                    ("text", "Unknown approval"),
                ])
                .send()
                .await;
            return;
        }
    };
    if approval.expires_at < now_unix() || approval.state != ApprovalState::Pending {
        let _ = notifier
            .http
            .post(&answer_url)
            .form(&[
                ("callback_query_id", callback_id),
                ("text", "Expired or already decided"),
            ])
            .send()
            .await;
        return;
    }
    let state = if action == "approve" {
        ApprovalState::Approved
    } else if action == "deny" {
        ApprovalState::Denied
    } else {
        return;
    };
    let decided = store
        .set_approval_state(&approval_id, state, Some("telegram"))
        .unwrap_or(false);
    let answer = if decided {
        match state {
            ApprovalState::Approved => "Approved. Ask Claude to run it.",
            ApprovalState::Denied => "Denied.",
            _ => "Recorded.",
        }
    } else {
        "Could not record the decision."
    };
    let _ = notifier
        .http
        .post(&answer_url)
        .form(&[("callback_query_id", callback_id), ("text", answer)])
        .send()
        .await;
    if decided {
        let _ = events.emit(
            EventKind::ApprovalDecided,
            Some(&approval_id.0),
            if state == ApprovalState::Approved {
                Severity::Warning
            } else {
                Severity::Info
            },
            format!("root approval {approval_id} {answer}"),
            json!({ "state": state.as_str(), "via": "telegram" }),
        );
        info!(id = %approval_id, "approval decided via telegram");
    }
}

/// Forward warnings and terminal events to the notification channels.
pub async fn forward_event(notifier: &Notifier, event: &Event) {
    if event.kind == EventKind::ApprovalRequested {
        return;
    }
    let notify = match event.kind {
        EventKind::SessionExited | EventKind::JobFinished | EventKind::WatchMatched => true,
        EventKind::SessionState | EventKind::System | EventKind::JobStarted => {
            event.severity != Severity::Info
        }
        EventKind::Notification => true,
        _ => event.severity != Severity::Info,
    };
    if !notify || !notifier.enabled() {
        return;
    }
    let title = match event.kind {
        EventKind::JobFinished => "Belay job finished",
        EventKind::SessionExited => "Belay session exited",
        EventKind::WatchMatched => "Belay watch matched",
        EventKind::SessionState => "Belay session needs attention",
        _ => "Belay",
    };
    notifier.send(title, &event.summary).await;
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}
