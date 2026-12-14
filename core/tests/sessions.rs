//! PTY cursor and screen integration tests.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use belay_core::agent::AgentConfig;
use belay_core::config::{AuthConfig, DaemonConfig, NotifyConfig, PathsConfig, ServerConfig};
use belay_core::event::EventHub;
use belay_core::policy::{PathPolicy, Policy, PolicyConfig, PolicyDefaults};
use belay_core::session::{tmux, SessionManager};
use belay_core::store::Store;
use belay_core::Config;
use belay_proto::ids::SessionId;
use belay_proto::session::ReadMode;

fn setup() -> (Arc<SessionManager>, tempfile::TempDir) {
    setup_with_cap(256)
}

fn setup_with_cap(cap_mb: u64) -> (Arc<SessionManager>, tempfile::TempDir) {
    let root = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(root.path().join("state/sessions")).unwrap();
    let config = Config {
        server: ServerConfig {
            bind: "127.0.0.1:8443".to_owned(),
            public_url: "http://127.0.0.1:8443".to_owned(),
            resource_path: "/mcp".to_owned(),
        },
        paths: PathsConfig {
            state_dir: root.path().join("state"),
            secrets_dir: root.path().join("secrets"),
            agents_dir: root.path().join("agents"),
            projects_toml: root.path().join("projects.toml"),
            policy_toml: root.path().join("policy.toml"),
        },
        auth: AuthConfig::default(),
        daemon: DaemonConfig {
            session_log_cap_mb: cap_mb,
            ..DaemonConfig::default()
        },
        notify: NotifyConfig::default(),
    };
    let policy = Policy::from_config(PolicyConfig {
        defaults: PolicyDefaults::default(),
        paths: PathPolicy {
            allowed_roots: vec![root.path().display().to_string()],
            deny: Vec::new(),
        },
        commands: Default::default(),
    })
    .unwrap();
    let store = Arc::new(Store::open(config.state_db_path()).unwrap());
    let events = Arc::new(EventHub::new(Arc::clone(&store), "local"));
    let mut agents = HashMap::new();
    agents.insert(
        "shell".to_owned(),
        AgentConfig {
            name: "shell".to_owned(),
            command: vec!["sh".to_owned(), "-c".to_owned(), "cat".to_owned()],
            cwd_default: Some(root.path().display().to_string()),
            backend: "pty".to_owned(),
            restart: None,
            idle_ms: 500,
            ready_regex: None,
            approval_regex: None,
            env: HashMap::new(),
        },
    );
    agents.insert(
        "tmux-shell".to_owned(),
        AgentConfig {
            name: "tmux-shell".to_owned(),
            command: vec!["sh".to_owned(), "-c".to_owned(), "cat".to_owned()],
            cwd_default: Some(root.path().display().to_string()),
            backend: "tmux".to_owned(),
            restart: None,
            idle_ms: 500,
            ready_regex: None,
            approval_regex: None,
            env: HashMap::new(),
        },
    );
    let manager = Arc::new(SessionManager::new(
        store,
        Arc::new(config),
        Arc::new(policy),
        events,
        agents,
    ));
    (manager, root)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pty_send_and_cursor_read() {
    let (manager, root) = setup();
    let session = manager
        .start("shell", Some("test".to_owned()), None, None)
        .await
        .unwrap();
    manager
        .send(&session.id, "hello-cursor", true)
        .await
        .unwrap();
    let mut text = String::new();
    let mut cursor = 0;
    for _ in 0..20 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        let read = manager
            .read(&session.id, Some(cursor), 1_000, 65_536, ReadMode::Text)
            .await
            .unwrap();
        text.push_str(&read.text);
        cursor = read.cursor;
        if text.contains("hello-cursor") {
            break;
        }
    }
    assert!(text.contains("hello-cursor"), "output was: {text:?}");
    let screen = manager.screen(&session.id).await.unwrap();
    assert!(screen.text.contains("hello-cursor"));
    manager.stop(&session.id, None).await.unwrap();
    drop(root);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tmux_adopt_and_send_when_available() {
    if !tmux::available() {
        return;
    }
    let (manager, root) = setup();
    let target = format!("belay-test-{}", std::process::id());
    let status = std::process::Command::new("tmux")
        .args(["new-session", "-d", "-s", &target, "sh", "-c", "cat"])
        .status()
        .unwrap();
    assert!(status.success());
    let session = manager
        .adopt(&target, Some("adopted".to_owned()))
        .await
        .unwrap();
    manager.send(&session.id, "tmux-hello", true).await.unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    let screen = manager.screen(&session.id).await.unwrap();
    assert!(screen.text.contains("tmux-hello"));
    manager.stop(&session.id, None).await.unwrap();
    drop(root);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unknown_session_is_reported() {
    let (manager, _root) = setup();
    let error = manager
        .screen(&SessionId("missing".to_owned()))
        .await
        .unwrap_err();
    assert_eq!(error.code, belay_proto::ErrorCode::NotFound);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn compacted_cursor_reports_expiry_with_oldest() {
    let (manager, _root) = setup_with_cap(0);
    let session = manager
        .start("shell", Some("rotate".to_owned()), None, None)
        .await
        .unwrap();
    manager
        .send(&session.id, "first-output", true)
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    manager
        .send(&session.id, "second-output", true)
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    let mut expired = false;
    for _ in 0..100 {
        match manager
            .read(&session.id, Some(0), 0, 4096, ReadMode::Text)
            .await
        {
            Err(error) if error.code == belay_proto::ErrorCode::CursorExpired => {
                assert!(error.message.contains("oldest available"));
                expired = true;
                break;
            }
            _ => tokio::time::sleep(Duration::from_millis(100)).await,
        }
    }
    assert!(expired, "cursor never expired after compaction");
    manager.stop(&session.id, None).await.unwrap();
}
