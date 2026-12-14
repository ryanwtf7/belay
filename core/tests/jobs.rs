//! Detached job integration tests.

use std::sync::Arc;

use belay_core::config::{AuthConfig, DaemonConfig, NotifyConfig, PathsConfig, ServerConfig};
use belay_core::event::EventHub;
use belay_core::job::JobManager;
use belay_core::policy::{PathPolicy, Policy, PolicyConfig, PolicyDefaults};
use belay_core::store::Store;
use belay_core::Config;
use belay_proto::job::JobState;

fn config(root: &std::path::Path) -> Config {
    Config {
        server: ServerConfig {
            bind: "127.0.0.1:8443".to_owned(),
            public_url: "http://127.0.0.1:8443".to_owned(),
            resource_path: "/mcp".to_owned(),
        },
        paths: PathsConfig {
            state_dir: root.join("state"),
            secrets_dir: root.join("secrets"),
            agents_dir: root.join("agents"),
            projects_toml: root.join("projects.toml"),
            policy_toml: root.join("policy.toml"),
        },
        auth: AuthConfig::default(),
        daemon: DaemonConfig::default(),
        notify: NotifyConfig::default(),
    }
}

fn policy(root: &std::path::Path) -> Policy {
    Policy::from_config(PolicyConfig {
        defaults: PolicyDefaults::default(),
        paths: PathPolicy {
            allowed_roots: vec![root.display().to_string()],
            deny: Vec::new(),
        },
        commands: Default::default(),
    })
    .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn detached_job_runs_and_tails_both_streams() {
    let root = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(root.path().join("state")).unwrap();
    let config = Arc::new(config(root.path()));
    let policy = Arc::new(policy(root.path()));
    let store = Arc::new(Store::open(config.state_db_path()).unwrap());
    let events = Arc::new(EventHub::new(Arc::clone(&store), "local"));
    let jobs = JobManager::new(
        Arc::clone(&store),
        Arc::clone(&config),
        policy,
        Arc::clone(&events),
    );
    let job = jobs
        .start(
            "printf 'out-line'; printf 'err-line' >&2; exit 3".to_owned(),
            Some(root.path().display().to_string()),
            10,
            "operate".to_owned(),
        )
        .await
        .unwrap();
    let waited = jobs.wait(&job.id, 10_000).await.unwrap();
    assert!(waited.finished);
    assert_eq!(waited.job.state, JobState::Failed);
    assert_eq!(waited.job.exit_code, Some(3));
    let tail = jobs.tail(&job.id, None, 4096).unwrap();
    assert!(tail.stdout.contains("out-line"));
    assert!(tail.stderr.contains("err-line"));
    let next = jobs
        .tail(
            &job.id,
            Some(tail.stdout_cursor.min(tail.stderr_cursor)),
            4096,
        )
        .unwrap();
    assert!(next.stdout.is_empty() && next.stderr.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn destructive_job_requires_approval() {
    let root = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(root.path().join("state")).unwrap();
    let config = Arc::new(config(root.path()));
    let policy = Arc::new(
        Policy::from_config(PolicyConfig {
            defaults: PolicyDefaults::default(),
            paths: PathPolicy {
                allowed_roots: vec![root.path().display().to_string()],
                deny: Vec::new(),
            },
            commands: belay_core::policy::CommandPolicy {
                approval_required: vec!["rm -rf *".to_owned()],
                deny: vec![],
            },
        })
        .unwrap(),
    );
    let store = Arc::new(Store::open(config.state_db_path()).unwrap());
    let events = Arc::new(EventHub::new(Arc::clone(&store), "local"));
    let jobs = JobManager::new(Arc::clone(&store), Arc::clone(&config), policy, events);
    let error = jobs
        .start(
            "rm -rf /tmp/belay-test-never".to_owned(),
            Some(root.path().display().to_string()),
            10,
            "operate".to_owned(),
        )
        .await
        .unwrap_err();
    assert_eq!(error.code, belay_proto::ErrorCode::ApprovalRequired);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn job_timeout_and_kill_are_terminal() {
    let root = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(root.path().join("state")).unwrap();
    let config = Arc::new(config(root.path()));
    let policy = Arc::new(policy(root.path()));
    let store = Arc::new(Store::open(config.state_db_path()).unwrap());
    let events = Arc::new(EventHub::new(Arc::clone(&store), "local"));
    let jobs = JobManager::new(Arc::clone(&store), Arc::clone(&config), policy, events);

    let timed = jobs
        .start(
            "sleep 30".to_owned(),
            Some(root.path().display().to_string()),
            1,
            "operate".to_owned(),
        )
        .await
        .unwrap();
    let waited = jobs.wait(&timed.id, 5_000).await.unwrap();
    assert!(waited.finished);
    assert_eq!(waited.job.state, JobState::Timeout);

    let killed = jobs
        .start(
            "sleep 30".to_owned(),
            Some(root.path().display().to_string()),
            30,
            "operate".to_owned(),
        )
        .await
        .unwrap();
    let after = jobs.kill(&killed.id).await.unwrap();
    assert_eq!(after.state, JobState::Killed);
}
