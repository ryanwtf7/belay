//! Regex watches over session output.

use std::sync::Arc;
use std::time::Duration;

use belay_proto::event::{EventKind, Severity};
use belay_proto::session::ReadMode;
use regex::Regex;
use serde_json::json;
use tracing::warn;

use crate::App;

/// Spawn the watch scanner.
pub fn spawn(app: Arc<App>) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            scan(&app).await;
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    })
}

async fn scan(app: &Arc<App>) {
    let Ok(watches) = app.store.watches() else {
        return;
    };
    if watches.is_empty() {
        return;
    }
    let Ok(sessions) = app.store.sessions() else {
        return;
    };
    for session in sessions {
        let session_watches: Vec<_> = watches
            .iter()
            .filter(|watch| watch.session_id.0 == session.id)
            .collect();
        if session_watches.is_empty() {
            continue;
        }
        let id = belay_proto::ids::SessionId(session.id.clone());
        let cursor = app.store.watch_cursor(&id).unwrap_or(0);
        let cursor = cursor.max(session.output_base);
        let result = match app
            .sessions
            .read(&id, Some(cursor), 0, 64 * 1024, ReadMode::Text)
            .await
        {
            Ok(result) => result,
            Err(error) => {
                if error.code == belay_proto::ErrorCode::CursorExpired {
                    let _ = app.store.set_watch_cursor(&id, session.output_base);
                }
                continue;
            }
        };
        if result.text.is_empty() {
            continue;
        }
        for watch in session_watches {
            let Ok(regex) = Regex::new(&watch.regex) else {
                warn!(watch = %watch.id, "stored watch regex is invalid");
                continue;
            };
            if let Some(found) = regex.find(&result.text) {
                let snippet = result.text[found.start()..]
                    .lines()
                    .next()
                    .unwrap_or_default()
                    .chars()
                    .take(200)
                    .collect::<String>();
                let _ = app.events.emit(
                    EventKind::WatchMatched,
                    Some(&watch.session_id.0),
                    Severity::Warning,
                    format!("watch {} matched: {snippet}", watch.id),
                    json!({
                        "watch_id": watch.id,
                        "regex": watch.regex,
                        "match": snippet,
                    }),
                );
                let _ = app
                    .store
                    .fire_watch(&watch.id, belay_auth_now(), watch.once);
            }
        }
        let _ = app.store.set_watch_cursor(&id, result.cursor);
    }
}

fn belay_auth_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}
