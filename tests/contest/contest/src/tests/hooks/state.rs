use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, anyhow};
use oci_spec::runtime::{
    Hook, HookBuilder, HooksBuilder, ProcessBuilder, RootBuilder, SpecBuilder,
};
use serde_json::Value;
use test_framework::{Test, TestGroup, TestResult};

use crate::tests::hooks::delete_hook_output_file;
use crate::utils::{
    CreateOptions, LifecycleStatus, WaitTarget, create_container, delete_container, generate_uuid,
    is_runtime_runc, is_runtime_youki, prepare_bundle, set_config, start_container, wait_for_state,
};

const CREATE_STATE_FILE: &str = "create_container_state.json";
const START_STATE_FILE: &str = "start_container_state.json";
const STATE_WAIT_TIMEOUT: Duration = Duration::from_secs(5);
const STATE_POLL_INTERVAL: Duration = Duration::from_millis(100);

fn capture_stdin_hook(output_path: &str) -> Hook {
    let escaped = output_path.replace('\'', "'\\''");
    HookBuilder::default()
        .path("/bin/sh")
        .args(vec![
            "sh".to_string(),
            "-c".to_string(),
            format!("/bin/cat > '{escaped}'"),
        ])
        .build()
        .expect("could not build stdin capture hook")
}

fn read_hook_state(path: &Path, hook_name: &str) -> anyhow::Result<Value> {
    let raw = fs::read_to_string(path)
        .with_context(|| format!("failed to read {hook_name} stdin file {}", path.display()))?;
    serde_json::from_str(&raw)
        .with_context(|| format!("failed to parse {hook_name} stdin JSON: {raw}"))
}

fn verify_hook_state(
    state: &Value,
    hook_name: &str,
    expected_id: &str,
    expected_statuses: &[&str],
) -> anyhow::Result<()> {
    let id = state.get("id").and_then(Value::as_str);
    if id != Some(expected_id) {
        return Err(anyhow!(
            "{hook_name} stdin id mismatch: got {id:?}, expected {expected_id:?}, raw={state}"
        ));
    }

    let status = state.get("status").and_then(Value::as_str);
    if !status.is_some_and(|s| expected_statuses.contains(&s)) {
        return Err(anyhow!(
            "{hook_name} stdin status mismatch: got {status:?}, expected one of {expected_statuses:?}, raw={state}"
        ));
    }

    let pid = state.get("pid").and_then(Value::as_i64);
    if pid != Some(1) {
        return Err(anyhow!(
            "{hook_name} stdin pid mismatch: got {pid:?}, expected Some(1), raw={state}"
        ));
    }

    Ok(())
}

fn get_hook_state_test() -> Test {
    Test::new(
        "hook_stdin_state",
        Box::new(|| {
            let id = generate_uuid().to_string();
            let bundle = prepare_bundle().unwrap();
            let rootfs = bundle.as_ref().join("bundle").join("rootfs");
            let create_state_path = rootfs.join(CREATE_STATE_FILE);
            let start_state_path = rootfs.join(START_STATE_FILE);
            // Pre-create as writable so startContainer can write after capabilities are dropped
            // even when rootfs is owned by a non-root UID (as unpacked from bundle.tar.gz).
            fs::File::create(&start_state_path).unwrap();
            fs::set_permissions(&start_state_path, fs::Permissions::from_mode(0o666)).unwrap();
            let create_state_str = create_state_path.to_str().unwrap();
            let start_container_target = format!("/{START_STATE_FILE}");

            let spec = SpecBuilder::default()
                .root(
                    RootBuilder::default()
                        .path("rootfs")
                        .readonly(false)
                        .build()
                        .unwrap(),
                )
                .process(
                    ProcessBuilder::default()
                        .args(vec!["true".to_string()])
                        .build()
                        .unwrap(),
                )
                .hooks(
                    HooksBuilder::default()
                        .create_container(vec![capture_stdin_hook(create_state_str)])
                        .start_container(vec![capture_stdin_hook(&start_container_target)])
                        .build()
                        .expect("could not build hooks"),
                )
                .build()
                .unwrap();

            set_config(&bundle, &spec).unwrap();
            create_container(&id, &bundle, &CreateOptions::default())
                .unwrap()
                .wait()
                .unwrap();
            wait_for_state(
                &id,
                bundle.path(),
                WaitTarget::Status(LifecycleStatus::Created),
                STATE_WAIT_TIMEOUT,
                STATE_POLL_INTERVAL,
            )
            .unwrap();
            start_container(&id, &bundle).unwrap().wait().unwrap();
            wait_for_state(
                &id,
                bundle.path(),
                WaitTarget::Status(LifecycleStatus::Stopped),
                STATE_WAIT_TIMEOUT,
                STATE_POLL_INTERVAL,
            )
            .unwrap();
            delete_container(&id, &bundle).unwrap().wait().unwrap();
            wait_for_state(
                &id,
                bundle.path(),
                WaitTarget::Deleted,
                STATE_WAIT_TIMEOUT,
                STATE_POLL_INTERVAL,
            )
            .unwrap();

            let result = (|| {
                let create_state = read_hook_state(&create_state_path, "createContainer")?;
                let start_state = read_hook_state(&start_state_path, "startContainer")?;

                // runc and youki report "creating" during createContainer; crun reports "created".
                let create_statuses: &[&str] = if is_runtime_youki() || is_runtime_runc() {
                    &["creating"]
                } else {
                    &["creating", "created"]
                };

                verify_hook_state(&create_state, "createContainer", &id, create_statuses)?;
                verify_hook_state(&start_state, "startContainer", &id, &["created"])?;
                Ok(())
            })();

            let _ = delete_hook_output_file(&create_state_path);
            let _ = delete_hook_output_file(&start_state_path);

            match result {
                Ok(()) => TestResult::Passed,
                Err(err) => TestResult::Failed(err),
            }
        }),
    )
}

pub fn get_hook_state_tests() -> TestGroup {
    let mut tg = TestGroup::new("hook_stdin_state");
    tg.add(vec![Box::new(get_hook_state_test())]);
    tg
}

test_framework::register_test_group!(get_hook_state_tests);
