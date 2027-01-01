//! A failed `exec` or `run` must report the error on stderr when the log goes to a
//! file, as runc and crun do: callers such as conmon read the reason from stderr.
//! Without `--log` the log is stderr itself, so the error must appear only once.
//!
//! An invalid container id makes both commands fail before they touch any
//! container, so these tests need no privileges.

use std::fs;
use std::path::Path;
use std::process::{Command, Output};

const INVALID_ID: &str = "invalid$id";
const EXPECTED: &str = "container id contains invalid characters";

fn youki(root: &Path, log: Option<&Path>, args: &[&str]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_youki"));
    command.arg("--root").arg(root);
    if let Some(log) = log {
        command.arg("--log").arg(log).args(["--log-format", "json"]);
    }
    command.args(args).output().unwrap()
}

fn check_with_log_file(args: &[&str]) {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("youki.log");

    let output = youki(&dir.path().join("root"), Some(&log), args);

    assert_eq!(output.status.code(), Some(255));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains(EXPECTED), "stderr: {stderr:?}");
    let log_content = fs::read_to_string(&log).unwrap();
    assert!(log_content.contains(EXPECTED), "log: {log_content:?}");
}

fn check_without_log_file(args: &[&str]) {
    let dir = tempfile::tempdir().unwrap();

    let output = youki(&dir.path().join("root"), None, args);

    assert_eq!(output.status.code(), Some(255));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(stderr.matches(EXPECTED).count(), 1, "stderr: {stderr:?}");
}

#[test]
fn exec_error_with_log_file() {
    check_with_log_file(&["exec", INVALID_ID, "true"]);
}

#[test]
fn exec_json_log_keeps_diagnostics_when_debug_is_requested() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("root");
    let log = dir.path().join("youki.log");
    // A missing container produces both a library error and the CLI error.
    let output = youki(&root, Some(&log), &["exec", "missing", "true"]);
    assert_eq!(output.status.code(), Some(255));
    let error: serde_json::Value = serde_json::from_slice(&fs::read(&log).unwrap()).unwrap();
    assert_eq!(error["level"], "error");
    assert_eq!(error["target"], "youki");

    let debug_log = dir.path().join("debug.log");
    let output = youki(
        &root,
        Some(&debug_log),
        &["--debug", "exec", "missing", "true"],
    );
    assert_eq!(output.status.code(), Some(255));
    let data = fs::read_to_string(debug_log).unwrap();
    assert!(
        data.lines().any(|line| {
            let event: serde_json::Value = serde_json::from_str(line).unwrap();
            event["level"] == "error"
                && event["target"]
                    .as_str()
                    .is_some_and(|t| t.starts_with("libcontainer::"))
        }),
        "log: {data}"
    );
}

#[test]
fn exec_error_without_log_file() {
    check_without_log_file(&["exec", INVALID_ID, "true"]);
}

#[test]
fn run_error_with_log_file() {
    check_with_log_file(&["run", INVALID_ID]);
}

#[test]
fn run_error_without_log_file() {
    check_without_log_file(&["run", INVALID_ID]);
}
