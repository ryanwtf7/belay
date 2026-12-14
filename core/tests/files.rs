//! File tool tests: jail, patch, search, atomic write.

use belay_core::fs::FsOps;
use belay_core::policy::{PathPolicy, Policy, PolicyConfig, PolicyDefaults};

fn policy(root: &std::path::Path) -> Policy {
    Policy::from_config(PolicyConfig {
        defaults: PolicyDefaults::default(),
        paths: PathPolicy {
            allowed_roots: vec![root.display().to_string()],
            deny: vec!["**/*.pem".to_owned()],
        },
        commands: Default::default(),
    })
    .unwrap()
}

#[test]
fn write_read_list_and_search() {
    let root = tempfile::tempdir().unwrap();
    let policy = policy(root.path());
    let ops = FsOps::new(&policy);
    let path = root.path().join("src.txt");
    ops.write(
        &path.display().to_string(),
        "alpha\nneedle here\n",
        Some(0o640),
    )
    .unwrap();
    let read = ops.read(&path.display().to_string(), 0, 1024).unwrap();
    assert!(read["text"].as_str().unwrap().contains("needle"));
    let list = ops.list(&root.path().display().to_string()).unwrap();
    assert_eq!(list["entries"][0]["name"], "src.txt");
    let found = ops
        .search("needle", Some(&root.path().display().to_string()))
        .unwrap();
    assert_eq!(found["matches"][0]["line"], 2);
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o640
    );
}

#[test]
fn symlink_and_deny_rules_are_enforced() {
    let root = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let secret = outside.path().join("secret.txt");
    std::fs::write(&secret, "secret").unwrap();
    let link = root.path().join("link.txt");
    std::os::unix::fs::symlink(&secret, &link).unwrap();
    let pem = root.path().join("key.pem");
    std::fs::write(&pem, "pem").unwrap();
    let policy = policy(root.path());
    let ops = FsOps::new(&policy);
    assert!(ops.read(&link.display().to_string(), 0, 1024).is_err());
    assert!(ops.read(&pem.display().to_string(), 0, 1024).is_err());
    assert!(ops
        .write(
            &outside.path().join("escape.txt").display().to_string(),
            "no",
            None
        )
        .is_err());
}

#[test]
fn unified_diff_applies_and_is_path_bound() {
    let root = tempfile::tempdir().unwrap();
    let policy = policy(root.path());
    let ops = FsOps::new(&policy);
    let path = root.path().join("file.txt");
    std::fs::write(&path, "one\n").unwrap();
    let diff = "--- a/file.txt\n+++ b/file.txt\n@@ -1 +1 @@\n-one\n+two\n";
    ops.patch(&path.display().to_string(), diff).unwrap();
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "two\n");

    let bad = "--- a/other.txt\n+++ b/other.txt\n@@ -1 +1 @@\n-one\n+two\n";
    assert!(ops.patch(&path.display().to_string(), bad).is_err());
}
