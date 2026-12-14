//! Git and system tool tests.

use std::process::Command;

use belay_core::git::GitOps;
use belay_core::policy::{PathPolicy, Policy, PolicyConfig, PolicyDefaults};
use belay_core::system;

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

#[test]
fn git_status_commit_and_log() {
    let root = tempfile::tempdir().unwrap();
    let repo = root.path().join("repo");
    std::fs::create_dir_all(&repo).unwrap();
    let run = |args: &[&str]| {
        let status = Command::new("git")
            .arg("-C")
            .arg(&repo)
            .args(args)
            .status()
            .unwrap();
        assert!(status.success(), "git {args:?} failed");
    };
    run(&["init"]);
    run(&["config", "user.email", "test@example.com"]);
    run(&["config", "user.name", "Test"]);
    std::fs::write(repo.join("file.txt"), "one\n").unwrap();

    let policy = policy(root.path());
    let ops = GitOps::new(&policy);
    let repo_path = repo.display().to_string();
    let status = ops.status(&repo_path).unwrap();
    assert!(status["status"].as_str().unwrap().contains("file.txt"));
    let commit = ops.commit(&repo_path, "initial").unwrap();
    assert!(commit["output"].as_str().unwrap().contains("initial"));
    let log = ops.log(&repo_path, 5).unwrap();
    assert!(log["log"].as_str().unwrap().contains("initial"));

    std::fs::write(repo.join("file.txt"), "two\n").unwrap();
    let diff = ops.diff(&repo_path, false).unwrap();
    assert!(diff["diff"].as_str().unwrap().contains("-one"));
    assert!(diff["diff"].as_str().unwrap().contains("+two"));
}

#[test]
fn host_status_reports_real_counters() {
    let status = system::host_status().unwrap();
    assert!(status["cpu_count"].as_u64().unwrap() >= 1);
    assert!(status["memory"]["total"].as_u64().unwrap() > 0);
    assert!(status["disk"]["total"].as_u64().unwrap() > 0);
    assert!(status["uptime_s"].as_u64().unwrap() > 0);
}

#[test]
fn service_name_validation_blocks_flag_injection() {
    let error = system::service_status("--help").unwrap_err();
    assert_eq!(error.code, belay_proto::ErrorCode::InvalidRequest);
    let error = system::docker_logs("-rf", 10).unwrap_err();
    assert_eq!(error.code, belay_proto::ErrorCode::InvalidRequest);
}
