// Run with `contest run --rootless` as a non-root user.

use std::collections::HashMap;
use std::path::Path;

use anyhow::{Context, Result, anyhow};
use nix::libc;
use nix::sched::{CloneFlags, unshare};
use nix::sys::wait::{WaitStatus, waitpid};
use nix::unistd::{ForkResult, User, fork, getegid, geteuid};
use oci_spec::runtime::{
    Linux, LinuxIdMapping, LinuxIdMappingBuilder, LinuxNamespace, LinuxNamespaceType,
    LinuxTimeOffset, ProcessBuilder, Spec,
};
use test_framework::{Test, TestGroup, TestResult, test_result};

use crate::utils::test_utils::{CreateOptions, check_container_created};
use crate::utils::{is_cgroup_v2, is_runtime_runc, test_inside_container, test_outside_container};

// Asks the kernel instead of reading sysctls. The limit can come from
// kernel.unprivileged_userns_clone, from user.max_user_namespaces of this or any ancestor
// namespace, or from seccomp or an LSM that denies the unshare. Ubuntu's AppArmor
// restriction lets the unshare succeed, so it is not caught here.
fn can_create_user_namespace() -> bool {
    // SAFETY: the child makes only async-signal-safe calls before it exits
    match unsafe { fork() } {
        Ok(ForkResult::Child) => {
            let code = unshare(CloneFlags::CLONE_NEWUSER).is_err() as i32;
            unsafe { libc::_exit(code) }
        }
        // anything but a clear "no" from the child lets the test decide
        Ok(ForkResult::Parent { child }) => {
            !matches!(waitpid(child, None), Ok(WaitStatus::Exited(_, 1)))
        }
        Err(_) => true,
    }
}

fn missing_prerequisite() -> Option<&'static str> {
    if geteuid().is_root() {
        return Some("needs a non-root user");
    }
    if !can_create_user_namespace() {
        return Some("cannot create a user namespace");
    }
    // runc uses cgroupfs here; youki uses the systemd cgroup manager for a container
    // with its own user namespace, through the user session bus. That is only on cgroup
    // v2: on a legacy or hybrid host youki takes the v1 manager, which has no rootless
    // fallback
    if is_runtime_runc() {
        return None;
    }
    if !is_cgroup_v2() {
        return Some("needs cgroup v2");
    }
    if !libcgroups::systemd::booted() {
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

fn add_time_offsets(linux: &mut Linux) {
    linux.namespaces_mut().get_or_insert_default().push(
        LinuxNamespace::default()
            .set_typ(LinuxNamespaceType::Time)
            .to_owned(),
    );
    linux.set_time_offsets(Some(HashMap::from([(
        "monotonic".to_owned(),
        LinuxTimeOffset::default().set_secs(Some(1)).to_owned(),
    )])));
}

// Returns the first of at least two consecutive gids that /etc/subgid gives the current user.
fn subordinate_gid() -> Option<u32> {
    let uid = geteuid();
    let name = User::from_uid(uid).ok().flatten().map(|user| user.name);
    let subgid = std::fs::read_to_string("/etc/subgid").ok()?;
    subgid.lines().find_map(|line| {
        let mut fields = line.trim().split(':');
        let owner = fields.next()?;
        if Some(owner) != name.as_deref() && owner != uid.to_string() {
            return None;
        }
        let start = fields.next()?.parse().ok()?;
        let count: u32 = fields.next()?.parse().ok()?;
        (count >= 2).then_some(start)
    })
}

fn create_start_test() -> TestResult {
    if let Some(reason) = missing_prerequisite() {
        return TestResult::Skipped(reason.to_string());
    }
    let spec = test_result!(create_spec());
    test_inside_container(&spec, &CreateOptions::default(), &|_| Ok(()))
}

// The kernel refuses a new cgroup2 mount in a user namespace that does not own the cgroup
// namespace, so the runtime has to bind mount the host's hierarchy.
fn without_cgroup_namespace() -> TestResult {
    if let Some(reason) = missing_prerequisite() {
        return TestResult::Skipped(reason.to_string());
    }
    if !is_cgroup_v2() {
        return TestResult::Skipped("needs cgroup v2".to_string());
    }

    let mut spec = Spec::rootless(geteuid().as_raw(), getegid().as_raw());
    spec.set_process(Some(test_result!(
        ProcessBuilder::default()
            .args(vec!["runtimetest".to_string(), "cgroup_path".to_string()])
            .build()
            .context("failed to build process")
    )));
    let linux = spec.linux_mut().as_mut().unwrap();
    let namespaces = linux.namespaces_mut().as_mut().unwrap();
    namespaces.retain(|ns| ns.typ() != LinuxNamespaceType::Cgroup);

    test_inside_container(&spec, &CreateOptions::default(), &|_| Ok(()))
}

fn namespace_access_before_start() -> TestResult {
    if let Some(reason) = missing_prerequisite() {
        return TestResult::Skipped(reason.to_string());
    }

    for with_time_offsets in [false, true] {
        let mut spec = Spec::rootless(geteuid().as_raw(), getegid().as_raw());
        let linux = spec.linux_mut().as_mut().unwrap();
        let namespaces = linux.namespaces_mut().as_mut().unwrap();
        namespaces.push(
            LinuxNamespace::default()
                .set_typ(LinuxNamespaceType::Network)
                .to_owned(),
        );
        if with_time_offsets {
            add_time_offsets(linux);
        }

        // Check access while init is waiting for start, before execve resets dumpability.
        let result = test_outside_container(&spec, &|data| {
            test_result!(check_container_created(&data));
            let pid = test_result!(
                data.state
                    .and_then(|state| state.pid)
                    .context("missing init pid")
            );
            let path = format!("/proc/{pid}/ns/net");
            std::fs::read_link(&path)
                .map_err(|err| {
                    anyhow!("readlink {path} (time offsets: {with_time_offsets}): {err}")
                })
                .into()
        });
        if !matches!(result, TestResult::Passed) {
            return result;
        }
    }
    TestResult::Passed
}

// Becoming a root whose gid differs from the caller's resets dumpability to fs.suid_dumpable.
// If that is 2, /proc/<pid> is owned by root, as it is with 0, and the runtime has to make the
// process dumpable again before it can write the time offsets.
fn time_offsets_with_subordinate_root_gid() -> TestResult {
    if let Some(reason) = missing_prerequisite() {
        return TestResult::Skipped(reason.to_string());
    }
    if which::which("newuidmap").is_err() || which::which("newgidmap").is_err() {
        return TestResult::Skipped("needs newuidmap and newgidmap".to_string());
    }
    let Some(gid) = subordinate_gid() else {
        return TestResult::Skipped("needs a subordinate gid range".to_string());
    };

    let mut spec = Spec::rootless(geteuid().as_raw(), getegid().as_raw());
    let linux = spec.linux_mut().as_mut().unwrap();
    // youki uses newgidmap only for more than one mapping
    let gid_mappings: Vec<LinuxIdMapping> = test_result!(
        (0..2)
            .map(|id| {
                LinuxIdMappingBuilder::default()
                    .container_id(id)
                    .host_id(gid + id)
                    .size(1u32)
                    .build()
                    .context("failed to build gid mapping")
            })
            .collect()
    );
    linux.set_gid_mappings(Some(gid_mappings));
    add_time_offsets(linux);

    test_outside_container(&spec, &|data| check_container_created(&data).into())
}

pub fn get_rootless_test() -> TestGroup {
    let mut test_group = TestGroup::new("rootless");
    test_group.set_rootless();
    let test = Test::new("create_start", Box::new(create_start_test));
    let namespace_access = Test::new(
        "namespace_access_before_start",
        Box::new(namespace_access_before_start),
    );
    let subordinate_root_gid = Test::new(
        "time_offsets_with_subordinate_root_gid",
        Box::new(time_offsets_with_subordinate_root_gid),
    );
    let without_cgroup_namespace = Test::new(
        "without_cgroup_namespace",
        Box::new(without_cgroup_namespace),
    );
    test_group.add(vec![
        Box::new(test),
        Box::new(without_cgroup_namespace),
        Box::new(namespace_access),
        Box::new(subordinate_root_gid),
    ]);
    test_group
}

test_framework::register_test_group!(get_rootless_test);
