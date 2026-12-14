//! Privileged execution tests.

use belay_root::{approval, exec};

#[tokio::test]
async fn captures_stdout_stderr_and_exit_code() {
    let dir = tempfile::tempdir().unwrap();
    let value = exec::run(
        "printf 'out'; printf 'err' >&2; exit 7",
        &dir.path().display().to_string(),
    )
    .await
    .unwrap();
    assert_eq!(value["exit_code"], 7);
    assert_eq!(value["stdout"], "out");
    assert_eq!(value["stderr"], "err");
}

#[tokio::test]
async fn clears_inherited_environment() {
    let dir = tempfile::tempdir().unwrap();
    let value = exec::run(
        "printf '%s' \"${BELAY_TEST_SECRET:-missing}\"",
        &dir.path().display().to_string(),
    )
    .await
    .unwrap();
    assert_eq!(value["stdout"], "missing");
}

#[test]
fn command_hash_binds_cwd_and_command() {
    let first = approval::command_hash("id", "/srv");
    let second = approval::command_hash("id", "/root");
    let third = approval::command_hash("whoami", "/srv");
    assert_eq!(first.len(), 64);
    assert_ne!(first, second);
    assert_ne!(first, third);
}
