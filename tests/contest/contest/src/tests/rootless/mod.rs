// Run with `contest run --rootless` as a non-root user.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{Context, Result, anyhow, bail};
use nix::libc;
use nix::sched::{CloneFlags, unshare};
use nix::sys::wait::{WaitStatus, waitpid};
use nix::unistd::{ForkResult, User, fork, getegid, geteuid};
use oci_spec::runtime::{
    Linux, LinuxDeviceCgroupBuilder, LinuxIdMapping, LinuxIdMappingBuilder, LinuxNamespace,
    LinuxNamespaceType, LinuxResourcesBuilder, LinuxTimeOffset, ProcessBuilder, Spec,
};
use test_framework::{Test, TestGroup, TestResult, test_result};

use crate::utils::test_utils::{ContainerData, CreateOptions, check_container_created};
use crate::utils::{
    delete_container_with_force, generate_uuid, get_runtime_path, get_state, is_cgroup_v2,
    is_runtime_runc, prepare_bundle, set_config, test_inside_container, test_outside_container,
};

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

// Returns the cgroup that `systemd-run --user --scope` gives a scope named `unit`. A
// throwaway scope shows where the user's systemd instance puts such scopes.
fn user_scope_cgroup(unit: &str) -> Result<PathBuf> {
    let output = Command::new("systemd-run")
        .args(["--user", "--scope", "--quiet", "cat", "/proc/self/cgroup"])
        .output()
        .context("failed to run systemd-run")?;
    if !output.status.success() {
        bail!("{}", String::from_utf8_lossy(&output.stderr).trim());
    }
    let cgroups = String::from_utf8_lossy(&output.stdout);
    let scope = cgroups
        .lines()
        .find_map(|line| line.strip_prefix("0::"))
        .context("no cgroup v2 entry in /proc/self/cgroup")?;
    let slice = Path::new(scope)
        .parent()
        .context("the scope has no parent cgroup")?;
    Ok(slice.join(unit))
}

// An absolute cgroupsPath selects the cgroupfs manager, for a rootless container too, and
// rootless podman passes one with --cgroups=split. A rootless runtime is not permitted to
// load the device filter, which must not fail the container.
fn cgroups_path_in_delegated_cgroup() -> TestResult {
    if let Some(reason) = missing_prerequisite() {
        return TestResult::Skipped(reason.to_string());
    }
    if !is_cgroup_v2() {
        return TestResult::Skipped("needs cgroup v2".to_string());
    }
    // A process may only move itself into a cgroup below one that is delegated to its user,
    // and only from within that cgroup. So the runtime starts in a delegated scope of the
    // user's systemd instance, and the container's cgroup is below that scope.
    //
    // The scope itself must hold no process, or the cgroups below it cannot be entered once
    // the runtime enables controllers for them. Podman moves itself to a sub-cgroup of its
    // unit before it starts the runtime, and the shell does the same here. Writing 0 moves
    // the writer; systemd-run can expand `$$` before the shell sees it.
    const ENTER_SUBGROUP: &str = r#"cg=/sys/fs/cgroup$(sed -n 's/^0:://p' /proc/self/cgroup) &&
        mkdir "$cg/supervisor" && echo 0 > "$cg/supervisor/cgroup.procs" && exec "$@""#;
    let unit = format!("contest-{}.scope", generate_uuid());
    let scope = match user_scope_cgroup(&unit) {
        Ok(scope) => scope,
        Err(err) => return TestResult::Skipped(format!("cannot start a user scope: {err:#}")),
    };

    let mut spec = Spec::rootless(geteuid().as_raw(), getegid().as_raw());
    let linux = spec.linux_mut().as_mut().unwrap();
    linux.set_cgroups_path(Some(scope.join("container")));
    // the rootless spec has no resources, and without them the runtime applies no device rules
    let deny_all = test_result!(
        LinuxDeviceCgroupBuilder::default()
            .allow(false)
            .access("rwm")
            .build()
            .context("failed to build device rule")
    );
    linux.set_resources(Some(test_result!(
        LinuxResourcesBuilder::default()
            .devices(vec![deny_all])
            .build()
            .context("failed to build resources")
    )));

    let id = generate_uuid().to_string();
    let bundle = test_result!(prepare_bundle());
    test_result!(set_config(&bundle, &spec));

    let create_result = Command::new("systemd-run")
        .args(["--user", "--scope", "--quiet", "--property=Delegate=yes"])
        .args(["--unit", &unit])
        .args(["sh", "-c", ENTER_SUBGROUP, "sh"])
        .arg(get_runtime_path())
        .arg("--root")
        .arg(bundle.path().join("runtime"))
        .arg("create")
        .arg(&id)
        .arg("--bundle")
        .arg(bundle.path().join("bundle"))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .and_then(|mut child| child.wait());
    let (out, err) = test_result!(get_state(&id, &bundle));
    let data = ContainerData {
        id: id.clone(),
        state: serde_json::from_str(&out).ok(),
        state_err: err,
        create_result,
        bundle: bundle.path().to_path_buf(),
    };
    let result = check_container_created(&data);

    if let Ok(mut delete) = delete_container_with_force(&id, &bundle) {
        let _ = delete.wait();
    }
    result.into()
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
    let delegated_cgroup = Test::new(
        "cgroups_path_in_delegated_cgroup",
        Box::new(cgroups_path_in_delegated_cgroup),
    );
    test_group.add(vec![
        Box::new(test),
        Box::new(namespace_access),
        Box::new(subordinate_root_gid),
        Box::new(delegated_cgroup),
    ]);
    test_group
}

test_framework::register_test_group!(get_rootless_test);
