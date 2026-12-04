// Checks that a container can be created and started as a non-root user, with a
// user namespace and a single uid/gid mapping. The test skips itself when contest
// runs as root, so in practice it runs under `contest run --rootless`.

use std::path::Path;

use anyhow::{Context, Result};
use nix::unistd::{getegid, geteuid};
use oci_spec::runtime::{ProcessBuilder, Spec};
use test_framework::{Test, TestGroup, TestResult, test_result};

use crate::utils::test_utils::CreateOptions;
use crate::utils::{is_runtime_runc, test_inside_container};

fn missing_prerequisite() -> Option<&'static str> {
    if geteuid().is_root() {
        return Some("needs a non-root user");
    }
    // runc uses cgroupfs here; youki uses the systemd cgroup manager for a container
    // with its own user namespace, through the user session bus
    if is_runtime_runc() {
        return None;
    }
    if !Path::new("/run/systemd/system").is_dir() {
        return Some("systemd is not running");
    }
    let has_bus = std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_some()
        || std::env::var_os("XDG_RUNTIME_DIR")
            .is_some_and(|dir| Path::new(&dir).join("bus").exists());
    if !has_bus {
        return Some("no systemd user session bus");
    }
    None
}

fn create_spec() -> Result<Spec> {
    let mut spec = Spec::rootless(geteuid().as_raw(), getegid().as_raw());
    spec.set_process(Some(
        ProcessBuilder::default()
            .args(vec!["runtimetest".to_string(), "uid_mappings".to_string()])
            .build()
            .context("failed to build process")?,
    ));
    Ok(spec)
}

fn create_start_test() -> TestResult {
    if let Some(reason) = missing_prerequisite() {
        return TestResult::Skipped(reason.to_string());
    }
    let spec = test_result!(create_spec());
    test_inside_container(&spec, &CreateOptions::default(), &|_| Ok(()))
}

pub fn get_rootless_test() -> TestGroup {
    let mut test_group = TestGroup::new("rootless");
    test_group.set_rootless();
    let test = Test::new("create_start", Box::new(create_start_test));
    test_group.add(vec![Box::new(test)]);
    test_group
}

test_framework::register_test_group!(get_rootless_test);
