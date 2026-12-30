use std::collections::HashMap;
use std::path::Path;

use anyhow::{Context, Result, anyhow};
use oci_spec::runtime::{
    LinuxBuilder, LinuxNamespaceType, ProcessBuilder, Spec, SpecBuilder, get_default_namespaces,
};
use procfs::process::{MountInfo, Process};
use test_framework::{ConditionalTest, TestGroup, TestResult, test_result};

use crate::utils::test_utils::{CGROUP_ROOT, CreateOptions};
use crate::utils::{is_cgroup_v2, is_runtime_runc, test_inside_container};

type SuperOptions = HashMap<String, Option<String>>;

// The mount options of cgroup v2, which a new mount resets. Other options of the mount,
// such as seclabel from SELinux, stay as they are.
const CGROUP2_OPTIONS: [&str; 6] = [
    "nsdelegate",
    "favordynmods",
    "memory_localevents",
    "memory_recursiveprot",
    "memory_hugetlb_accounting",
    "pids_localevents",
];

// The default spec has a cgroup mount.
fn create_spec() -> Result<Spec> {
    let mut namespaces = get_default_namespaces();
    namespaces.retain(|ns| ns.typ() != LinuxNamespaceType::Cgroup);

    SpecBuilder::default()
        .process(
            ProcessBuilder::default()
                .args(vec!["runtimetest".to_string(), "cgroup_path".to_string()])
                .build()
                .context("failed to build process")?,
        )
        .linux(
            LinuxBuilder::default()
                .namespaces(namespaces)
                .build()
                .context("failed to build linux spec")?,
        )
        .build()
        .context("failed to build spec")
}

fn host_cgroup_mount() -> Result<MountInfo> {
    Process::myself()?
        .mountinfo()?
        .into_iter()
        .find(|m| m.fs_type == "cgroup2" && m.mount_point == Path::new(CGROUP_ROOT))
        .with_context(|| format!("no cgroup2 mount on {CGROUP_ROOT}"))
}

fn can_check_host_options(before: &SuperOptions) -> bool {
    // TODO: remove the runc exception when CI validates against a release with
    // https://github.com/opencontainers/runc/pull/5267
    if !is_cgroup_v2() || is_runtime_runc() {
        return false;
    }
    // Without any of them set, there is nothing that a new mount could reset.
    before.keys().any(|o| CGROUP2_OPTIONS.contains(&o.as_str()))
}

// runtimetest checks that its path in /proc/self/cgroup exists in the cgroup mount.
fn without_cgroup_namespace_test() -> TestResult {
    let spec = test_result!(create_spec());
    test_inside_container(&spec, &CreateOptions::default(), &|_| Ok(()))
}

// Mounting a new cgroup2 instance in the host's cgroup namespace resets the options of the
// whole hierarchy, such as nsdelegate and memory_recursiveprot, which systemd sets.
fn host_options_unchanged_test(before: &SuperOptions) -> TestResult {
    let spec = test_result!(create_spec());

    let result = test_inside_container(&spec, &CreateOptions::default(), &|_| Ok(()));
    if !matches!(result, TestResult::Passed) {
        return result;
    }

    let after = test_result!(host_cgroup_mount()).super_options;
    if *before != after {
        return TestResult::Failed(anyhow!(
            "options of the host's cgroup2 mount changed from {before:?} to {after:?}"
        ));
    }
    TestResult::Passed
}

pub fn get_cgroup_mount_test() -> TestGroup {
    // Read the options here, before any test runs. With a broken runtime, the container of
    // another test without a cgroup namespace, such as the one below, may reset them first,
    // and a baseline read in the test itself would miss that.
    let before = host_cgroup_mount()
        .map(|m| m.super_options)
        .unwrap_or_default();
    let baseline = before.clone();

    let mut tg = TestGroup::new("cgroup_mount");
    tg.add(vec![
        Box::new(ConditionalTest::new(
            "without_cgroup_namespace",
            Box::new(is_cgroup_v2),
            Box::new(without_cgroup_namespace_test),
        )),
        Box::new(ConditionalTest::new(
            "host_cgroup_options_unchanged",
            Box::new(move || can_check_host_options(&baseline)),
            Box::new(move || host_options_unchanged_test(&before)),
        )),
    ]);
    tg
}

test_framework::register_test_group!(get_cgroup_mount_test);
