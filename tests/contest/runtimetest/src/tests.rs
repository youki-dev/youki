use std::ffi::OsStr;
use std::fs::{self, File, read_dir};
use std::io::{self, BufRead};
use std::os::linux::fs::MetadataExt;
use std::os::unix::fs::{FileTypeExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::{env, mem};

use anyhow::{Result, bail};
use caps::CapSet;
use netlink_packet_core::{NLM_F_DUMP, NLM_F_REQUEST, NetlinkMessage, NetlinkPayload};
use netlink_packet_route::RouteNetlinkMessage;
use netlink_packet_route::address::AddressMessage;
use netlink_packet_route::link::{LinkAttribute, LinkMessage};
use netlink_sys::Socket;
use netlink_sys::protocols::NETLINK_ROUTE;
use nix::errno::Errno;
use nix::libc;
use nix::mount::{MsFlags, mount};
use nix::sys::resource::{Resource, getrlimit};
use nix::sys::stat::{Mode, umask};
use nix::sys::utsname;
use nix::unistd::{Gid, Uid, getcwd, getgid, getgroups, getuid};
use oci_spec::runtime::IOPriorityClass::{self, IoprioClassBe, IoprioClassIdle, IoprioClassRt};
use oci_spec::runtime::MemoryPolicyFlagType::*;
use oci_spec::runtime::{
    Capability, LinuxDevice, LinuxDeviceType, LinuxIdMapping, LinuxSchedulerPolicy,
    MemoryPolicyModeType, PosixRlimit, PosixRlimitType, Spec,
};
use procfs::process::{MountInfo, MountOptFields, Process};
use tempfile::Builder;

use crate::utils::{
    self, test_dir_read_access, test_dir_write_access, test_read_access, test_write_access,
};

// #region example_hello_world
pub fn hello_world(_spec: &Spec) {
    println!("Hello world");
}
// #endregion example_hello_world

pub fn validate_readonly_paths(spec: &Spec) {
    let linux = spec.linux().as_ref().unwrap();
    let ro_paths = match linux.readonly_paths() {
        Some(p) => p,
        None => {
            eprintln!("in readonly paths, expected some readonly paths to be set, found none");
            return;
        }
    };

    if ro_paths.is_empty() {
        return;
    }

    // TODO when https://github.com/rust-lang/rust/issues/86442 stabilizes,
    // change manual matching of i32 to e.kind() and match statement
    for path in ro_paths {
        if let std::io::Result::Err(e) = test_read_access(path) {
            let errno = Errno::from_raw(e.raw_os_error().unwrap());
            // In the integration tests we test for both existing and non-existing readonly paths
            // to be specified in the spec, so we allow ENOENT here
            if errno == Errno::ENOENT {
                /* This is expected */
            } else {
                eprintln!(
                    "in readonly paths, error in testing read access for path {path} : {e:?}"
                );
                return;
            }
        } else {
            /* Expected */
        }

        if let std::io::Result::Err(e) = test_write_access(path) {
            let errno = Errno::from_raw(e.raw_os_error().unwrap());
            // In the integration tests we test for both existing and non-existing readonly paths
            // being specified in the spec, so we allow ENOENT, and we expect EROFS as the paths
            // should be read-only
            if errno == Errno::ENOENT || errno == Errno::EROFS {
                /* This is expected */
            } else {
                eprintln!(
                    "in readonly paths, error in testing write access for path {path} : {e:?}"
                );
                return;
            }
        } else {
            eprintln!("in readonly paths, path {path} expected to not be writable, found writable");
            return;
        }
    }
}

pub fn validate_hostname(spec: &Spec) {
    if let Some(expected_hostname) = spec.hostname() {
        if expected_hostname.is_empty() {
            // Skipping empty hostname
            return;
        }
        let actual_hostname = nix::unistd::gethostname().expect("failed to get current hostname");
        let actual_hostname = actual_hostname.to_str().unwrap();
        if actual_hostname != expected_hostname {
            eprintln!(
                "Unexpected hostname, expected: {expected_hostname:?} found: {actual_hostname:?}"
            );
        }
    }
}

pub fn validate_domainname(spec: &Spec) {
    if let Some(expected_domainname) = spec.domainname() {
        if expected_domainname.is_empty() {
            return;
        }

        let uname_info = utsname::uname().unwrap();
        let actual_domainname = uname_info.domainname();
        if actual_domainname.to_str().unwrap() != expected_domainname {
            eprintln!(
                "Unexpected domainname, expected: {:?} found: {:?}",
                expected_domainname,
                actual_domainname.to_str().unwrap()
            );
        }
    }
}

// Run argument test recursively for files after base_dir
fn do_test_mounts_recursive(base_dir: &Path, test_fn: &dyn Fn(&Path) -> Result<()>) -> Result<()> {
    let dirs = read_dir(base_dir).unwrap();
    for dir in dirs {
        let dir = dir.unwrap();
        let f_type = dir.file_type().unwrap();
        if f_type.is_dir() {
            do_test_mounts_recursive(dir.path().as_path(), test_fn)?;
        }

        if f_type.is_file() {
            test_fn(dir.path().as_path())?;
        }
    }

    Ok(())
}

pub fn validate_mounts_recursive(spec: &Spec) {
    if let Some(mounts) = spec.mounts() {
        for mount in mounts {
            if let Some(options) = mount.options() {
                let subdir_path = mount.destination().join("mount_subdir");
                let null_device_path = subdir_path.join("null");
                for option in options {
                    match option.as_str() {
                        "rro" => {
                            if let Err(e) =
                                do_test_mounts_recursive(mount.destination(), &|test_file_path| {
                                    if utils::test_write_access(test_file_path.to_str().unwrap())
                                        .is_ok()
                                    {
                                        // Return Err if writeable
                                        bail!(
                                            "path {:?} expected to be read-only, found writable",
                                            test_file_path
                                        );
                                    }
                                    Ok(())
                                })
                            {
                                eprintln!("error in testing rro recursive mounting : {e}");
                            }
                        }
                        "rrw" => {
                            if let Err(e) =
                                do_test_mounts_recursive(mount.destination(), &|test_file_path| {
                                    if utils::test_write_access(test_file_path.to_str().unwrap())
                                        .is_err()
                                    {
                                        // Return Err if not writeable
                                        bail!(
                                            "path {:?} expected to be  writable, found read-only",
                                            test_file_path
                                        );
                                    }
                                    Ok(())
                                })
                            {
                                eprintln!("error in testing rrw recursive mounting : {e}");
                            }
                        }
                        "rnoexec" => {
                            if let Err(e) = do_test_mounts_recursive(
                                mount.destination(),
                                &|test_file_path| {
                                    if utils::test_file_executable(test_file_path.to_str().unwrap())
                                        .is_ok()
                                    {
                                        bail!(
                                            "path {:?} expected to be not executable, found executable",
                                            test_file_path
                                        );
                                    }
                                    Ok(())
                                },
                            ) {
                                eprintln!("error in testing rnoexec recursive mounting: {e}");
                            }
                        }
                        "rexec" => {
                            if let Err(e) = do_test_mounts_recursive(
                                mount.destination(),
                                &|test_file_path| {
                                    if let Err(ee) = utils::test_file_executable(
                                        test_file_path.to_str().unwrap(),
                                    ) {
                                        bail!(
                                            "path {:?} expected to be executable, found not executable, error: {ee}",
                                            test_file_path
                                        );
                                    }
                                    Ok(())
                                },
                            ) {
                                eprintln!("error in testing rexec recursive mounting: {e}");
                            }
                        }
                        "rdiratime" => {
                            let rest =
                                utils::test_dir_update_access_time(subdir_path.to_str().unwrap());
                            if let Err(e) = rest {
                                eprintln!("error in testing rdiratime recursive mounting: {e}");
                            }
                        }
                        "rnodiratime" => {
                            let rest = utils::test_dir_not_update_access_time(
                                subdir_path.to_str().unwrap(),
                            );
                            if let Err(e) = rest {
                                eprintln!("error in testing rnodiratime recursive mounting: {e}");
                            }
                        }
                        "rdev" => {
                            let rest =
                                utils::test_device_access(null_device_path.to_str().unwrap());
                            if let Err(e) = rest {
                                eprintln!("error in testing rdev recursive mounting: {e}");
                            }
                        }
                        "rnodev" => {
                            let rest =
                                utils::test_device_access(null_device_path.to_str().unwrap());
                            if rest.is_ok() {
                                // because /mnt/mount_subdir/null device not access,so rest is err
                                eprintln!("error in testing rnodev recursive mounting");
                            }
                        }
                        "rnosymfollow" => {
                            if let Err(e) =
                                utils::test_mount_rnosymfollow_option(subdir_path.to_str().unwrap())
                            {
                                eprintln!(
                                    "path expected to be rnosymfollow, found not rnosymfollow, error: {e}"
                                );
                            }
                        }
                        "rsymfollow" => {
                            if let Err(e) =
                                utils::test_mount_rsymfollow_option(subdir_path.to_str().unwrap())
                            {
                                eprintln!(
                                    "path expected to be rsymfollow, found not rsymfollow, error: {e}"
                                );
                            }
                        }
                        "rrelatime" => {
                            if let Err(e) =
                                utils::assert_atime_mode(subdir_path.to_str().unwrap(), "relatime")
                            {
                                eprintln!(
                                    "path expected to be rrelatime, found not rrelatime, error: {e}"
                                );
                            }
                        }
                        "rnorelatime" => {
                            if let Err(e) =
                                utils::assert_atime_mode(subdir_path.to_str().unwrap(), "relatime")
                            {
                                eprintln!(
                                    "path expected to be rnorelatime, found not rnorelatime, error: {e}"
                                );
                            }
                        }
                        "rnoatime" => {
                            if let Err(e) =
                                utils::assert_atime_mode(subdir_path.to_str().unwrap(), "noatime")
                            {
                                eprintln!(
                                    "path expected to be rnoatime, found not rnoatime, error: {e}"
                                );
                            }
                        }
                        "rstrictatime" => {
                            if let Err(e) = utils::assert_atime_mode(
                                subdir_path.to_str().unwrap(),
                                "strictatime",
                            ) {
                                eprintln!(
                                    "path expected to be rstrictatime, found not rstrictatime, error: {e}"
                                );
                            }
                        }
                        "ratime" => {
                            if let Err(e) =
                                utils::assert_atime_mode(subdir_path.to_str().unwrap(), "relatime")
                            {
                                eprintln!(
                                    "path expected to be ratime, found not ratime, error: {e}"
                                );
                            }
                        }
                        "rnostrictatime" => {
                            if let Err(e) =
                                utils::assert_atime_mode(subdir_path.to_str().unwrap(), "relatime")
                            {
                                eprintln!(
                                    "path expected to be rnostrictatime, found not rnostrictatime, error: {e}"
                                );
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
    }
}

pub fn validate_mounts_recursive_rbind_ro() {
    let path = Path::new("/mnt").join("bar");
    if matches!(test_write_access(path.to_str().unwrap()), Ok(())) {
        eprintln!(
            "in readonly paths, path expected to not be writable, found writable: {}",
            path.display()
        );
        return;
    }

    let sub_path = Path::new("/mnt/mount_subdir").join("bar");
    if let Err(e) = test_write_access(sub_path.to_str().unwrap()) {
        eprintln!(
            "subpath expected to be writable, found read-only: {} err: {}",
            sub_path.display(),
            e
        );
    }
}

pub fn validate_seccomp(spec: &Spec) {
    let linux = spec.linux().as_ref().unwrap();
    if linux.seccomp().is_some() {
        if let Err(errno) = getcwd() {
            if errno != Errno::EPERM {
                eprintln!(
                    "'getcwd()' failed with unexpected error code '{errno}', expected  'EPERM'"
                );
            }
        } else {
            eprintln!(
                "'getcwd()' syscall succeeded. It was expected to fail due to seccomp policies."
            );
        }
    }
}

pub fn validate_seccomp_enforced(spec: &Spec) {
    let linux = spec.linux().as_ref().unwrap();
    if linux.seccomp().is_some() {
        let result = unsafe { libc::syscall(libc::SYS_getpriority, libc::PRIO_PROCESS, 0) };
        if result != -1 {
            eprintln!(
                "'getpriority()' syscall succeeded. It was expected to fail due to seccomp policies."
            );
        } else if Errno::last() != Errno::EPERM {
            eprintln!(
                "'getpriority()' failed with unexpected error code '{}', expected  'EPERM'",
                Errno::last()
            );
        }
    }
}

pub fn validate_sysctl(spec: &Spec) {
    let linux = spec.linux().as_ref().unwrap();
    if let Some(expected_linux_sysctl) = linux.sysctl() {
        for (key, expected_value) in expected_linux_sysctl {
            let key_path = Path::new("/proc/sys").join(key.replace('.', "/"));
            let actual_value = match fs::read(&key_path) {
                Ok(actual_value_bytes) => String::from_utf8_lossy(&actual_value_bytes)
                    .trim()
                    .to_string(),
                Err(e) => {
                    return eprintln!(
                        "error due to fail to read the file {key_path:?}, error: {e}"
                    );
                }
            };
            if &actual_value != expected_value {
                eprintln!(
                    "Unexpected kernel parameter, expected: {expected_value} found: {actual_value}"
                );
            }
        }
    }
}

pub fn validate_scheduler_policy(spec: &Spec) {
    let proc = spec.process().as_ref().unwrap();
    let sc = proc.scheduler().as_ref().unwrap();
    let mut get_sched_attr = libc::sched_attr {
        size: 0,
        sched_policy: 0,
        sched_flags: 0,
        sched_nice: 0,
        sched_priority: 0,
        sched_runtime: 0,
        sched_deadline: 0,
        sched_period: 0,
    };
    let result = unsafe {
        libc::syscall(
            libc::SYS_sched_getattr,
            0,
            &raw mut get_sched_attr,
            mem::size_of::<libc::sched_attr>() as libc::c_uint,
            0,
        )
    };
    if let Err(e) = Errno::result(result) {
        return eprintln!("error due to fail to get sched attr error: {e}");
    }
    let sp = get_sched_attr.sched_policy;
    let want_sp: u32 = match *sc.policy() {
        LinuxSchedulerPolicy::SchedOther => 0,
        LinuxSchedulerPolicy::SchedFifo => 1,
        LinuxSchedulerPolicy::SchedRr => 2,
        LinuxSchedulerPolicy::SchedBatch => 3,
        LinuxSchedulerPolicy::SchedIso => 4,
        LinuxSchedulerPolicy::SchedIdle => 5,
        LinuxSchedulerPolicy::SchedDeadline => 6,
    };
    if sp != want_sp {
        return eprintln!("error due to sched_policy want {want_sp}, got {sp}");
    }
    let sn = get_sched_attr.sched_nice;
    let want_sn = sc.nice().unwrap();
    if sn != want_sn {
        eprintln!("error due to sched_nice want {want_sn}, got {sn}")
    }
}

pub fn validate_devices(spec: &Spec) {
    let linux = spec.linux().as_ref().unwrap();
    if let Some(devices) = linux.devices() {
        for (i, device) in devices.iter().enumerate() {
            validate_device(
                device,
                &format!(
                    "{} (linux.devices[{}])",
                    device.path().as_path().to_str().unwrap(),
                    i
                ),
            );
        }
    }
}

fn validate_device(device: &LinuxDevice, description: &str) {
    let file_data = match fs::metadata(device.path()) {
        Ok(data) => data,
        Err(e) => {
            if e.kind() == std::io::ErrorKind::NotFound {
                eprintln!(
                    "error due to device not being present in path: {:?}",
                    device.path()
                );
            } else {
                eprintln!(
                    "error due to fail to get metadata for device path {:?}, error: {}",
                    device.path(),
                    e
                );
            }
            return;
        }
    };

    let mut expected_type = device.typ();
    if expected_type == LinuxDeviceType::U {
        expected_type = LinuxDeviceType::C;
    }

    let file_type = file_data.file_type();
    let actual_type = if file_type.is_char_device() {
        LinuxDeviceType::C
    } else if file_type.is_block_device() {
        LinuxDeviceType::B
    } else if file_type.is_fifo() {
        LinuxDeviceType::P
    } else {
        LinuxDeviceType::U
    };

    if actual_type != expected_type {
        eprintln!("error due to device type want {expected_type:?}, got {actual_type:?}");
    }

    if actual_type != LinuxDeviceType::P {
        let dev = file_data.st_rdev();
        let major = (dev >> 8) & 0xfff;
        let minor = (dev & 0xff) | ((dev >> 12) & 0xfff00);
        if major != device.major() as u64 {
            eprintln!(
                "error due to device major want {}, got {}",
                device.major(),
                major
            );
        }
        if minor != device.minor() as u64 {
            eprintln!(
                "error due to device minor want {}, got {}",
                device.minor(),
                minor
            );
        }
    }

    let expected_permissions = device.file_mode().unwrap_or(0o666);
    let actual_permissions = file_data.permissions().mode() & 0o777;
    if actual_permissions != expected_permissions {
        eprintln!(
            "error due to device file mode want {expected_permissions:?}, got {actual_permissions:?}"
        );
    }

    if description == "/dev/console (default device)" {
        eprintln!("we need the major/minor from the controlling TTY");
    }

    if let Some(expected_uid) = device.uid()
        && file_data.st_uid() != expected_uid
    {
        eprintln!(
            "error due to device uid want {}, got {}",
            expected_uid,
            file_data.st_uid()
        );
    }

    if let Some(expected_gid) = device.gid()
        && file_data.st_gid() != expected_gid
    {
        eprintln!(
            "error due to device gid want {}, got {}",
            expected_gid,
            file_data.st_gid()
        );
    }
}

pub fn validate_device_missing_parent_dirs(spec: &Spec) {
    validate_devices(spec);

    let devices = spec
        .linux()
        .as_ref()
        .and_then(|linux| linux.devices().as_ref())
        .cloned()
        .unwrap_or_default();
    for device in devices {
        for dir in device
            .path()
            .ancestors()
            .skip(1)
            .take_while(|dir| *dir != Path::new("/") && *dir != Path::new("/dev"))
        {
            match fs::metadata(dir) {
                Ok(dir_data) => {
                    let dir_mode = dir_data.permissions().mode() & 0o7777;
                    if dir_mode & 0o022 != 0 {
                        eprintln!(
                            "error due to device parent dir {dir:?} being group/world writable, got mode {dir_mode:o}"
                        );
                    }
                }
                Err(e) => {
                    eprintln!(
                        "error due to fail to get metadata for device parent dir {dir:?}, error: {e}"
                    );
                }
            }
        }
    }
}

pub fn test_io_priority_class(spec: &Spec, io_priority_class: IOPriorityClass) {
    let io_priority_spec = spec
        .process()
        .as_ref()
        .unwrap()
        .io_priority()
        .as_ref()
        .unwrap();
    if io_priority_spec.class() != io_priority_class {
        let io_class = io_priority_spec.class();
        return eprintln!("error io_priority class want {io_priority_class:?}, got {io_class:?}");
    }

    let io_priority_who_progress: libc::c_int = 1;
    let io_priority_who_pid = 0;
    let res = unsafe {
        libc::syscall(
            libc::SYS_ioprio_get,
            io_priority_who_progress,
            io_priority_who_pid,
        )
    };
    if let Err(e) = Errno::result(res) {
        return eprintln!("error ioprio_get error {e}");
    }

    // ref: https://docs.kernel.org/block/ioprio.html
    let class = res as u16 >> 13;
    let priority = res as u16 & 0xFF;

    let expected_class = match io_priority_class {
        IoprioClassRt => 1,
        IoprioClassBe => 2,
        IoprioClassIdle => 3,
    };
    if class != expected_class {
        return eprintln!(
            "error ioprio_get class expected {io_priority_class:?} ({expected_class}), got {class}"
        );
    }

    // these number mappings are arbitrary, we set the priority in test cases io_priority_test.rs file
    let expected_priority = match io_priority_class {
        IoprioClassRt => 1,
        IoprioClassBe => 2,
        IoprioClassIdle => 3,
    };
    if priority != expected_priority {
        eprintln!("error ioprio_get expected priority {expected_priority:?}, got {priority}")
    }
}

fn parse_node_string(nodes: &str) -> Vec<u32> {
    let mut out = Vec::new();
    let s = nodes.trim();
    if s.is_empty() {
        return out;
    }
    for part in s.split(',') {
        let p = part.trim();
        if p.is_empty() {
            continue;
        }
        if let Some(dash) = p.find('-') {
            let start = p[..dash].trim().parse::<u32>();
            let end = p[dash + 1..].trim().parse::<u32>();
            match (start, end) {
                (Ok(a), Ok(b)) if a <= b => {
                    for n in a..=b {
                        out.push(n);
                    }
                }
                _ => {
                    // invalid token, ignore
                }
            }
        } else if let Ok(n) = p.parse::<u32>() {
            out.push(n);
        }
    }
    out
}

fn mems_allowed_list() -> Option<Vec<u32>> {
    let s = std::fs::read_to_string("/proc/self/status").ok()?;
    let line = s.lines().find(|l| l.starts_with("Mems_allowed_list:"))?;
    let list = line.split_once(':')?.1.trim();
    let mut nodes = parse_node_string(list);
    nodes.sort_unstable();
    nodes.dedup();
    Some(nodes)
}

struct ExpectedNodeSets {
    physical_from_spec: Vec<u32>,
    effective_allowed: Vec<u32>,
}

fn expected_node_sets(spec: &Spec) -> Option<ExpectedNodeSets> {
    let linux = spec.linux().as_ref()?;
    let mp = linux.memory_policy().as_ref()?;
    let nodes_spec = mp.nodes().as_deref().unwrap_or("").trim();
    let nodes = parse_node_string(nodes_spec);

    let mut relative = false;
    let mut _static = false;
    if let Some(flags) = mp.flags() {
        for f in flags {
            match f {
                MpolFRelativeNodes => relative = true,
                MpolFStaticNodes => _static = true,
                _ => {}
            }
        }
    }

    let mems = mems_allowed_list().unwrap_or_default();

    let physical_from_spec: Vec<u32> = if relative {
        nodes
            .into_iter()
            .filter_map(|i| mems.get(i as usize).copied())
            .collect()
    } else {
        nodes
    };

    let mut effective: Vec<u32> = physical_from_spec
        .iter()
        .copied()
        .filter(|n| mems.contains(n))
        .collect();

    effective.sort_unstable();
    effective.dedup();

    Some(ExpectedNodeSets {
        physical_from_spec,
        effective_allowed: effective,
    })
}

fn nodes_in_numa_maps_policy(policy_field: &str) -> Vec<u32> {
    if let Some((_, nodes_spec)) = policy_field.rsplit_once(':') {
        let mut v = parse_node_string(nodes_spec);
        v.sort_unstable();
        v.dedup();
        return v;
    }
    Vec::new()
}

pub fn validate_memory_policy(spec: &Spec) {
    let linux = spec.linux().as_ref().unwrap();
    let memory_policy = linux.memory_policy();
    let expected_mode = memory_policy.as_ref().map(|p| p.mode());

    let numa_maps_content = match fs::read_to_string("/proc/self/numa_maps") {
        Ok(content) => content,
        Err(e) => {
            eprintln!("failed to read /proc/self/numa_maps: {}", e);
            return;
        }
    };

    let policy_entries: Vec<(&str, &str)> = numa_maps_content
        .lines()
        .filter_map(|line| {
            if line.trim().is_empty() {
                return None;
            }
            let mut parts = line.split_whitespace();
            parts.next()?;
            let policy_field = parts.next()?;
            Some((policy_field, line))
        })
        .collect();

    if policy_entries.is_empty() {
        eprintln!("no parsable entries found in /proc/self/numa_maps");
        return;
    }

    let fallback_entry = policy_entries[0];
    let default_policy_field = fallback_entry.0;
    let find_with_substring = |needle: &str| -> (&str, &str) {
        policy_entries
            .iter()
            .copied()
            .find(|(policy, _)| policy.contains(needle))
            .unwrap_or(fallback_entry)
    };

    let (nodes_is_empty, has_static_flag, has_relative_flag) = if let Some(p) = memory_policy {
        let nodes_is_empty = p.nodes().as_ref().is_none_or(|n| n.trim().is_empty());
        let mut has_static = false;
        let mut has_relative = false;
        if let Some(flags) = p.flags() {
            for f in flags {
                match f {
                    MpolFStaticNodes => has_static = true,
                    MpolFRelativeNodes => has_relative = true,
                    _ => {}
                }
            }
        }
        (nodes_is_empty, has_static, has_relative)
    } else {
        (true, false, false)
    };

    match expected_mode {
        Some(MemoryPolicyModeType::MpolDefault) => {
            let (policy_field, _) = find_with_substring("default");
            if !policy_field.contains("default") {
                eprintln!("expected default policy, but found: {}", policy_field);
            }
        }
        Some(MemoryPolicyModeType::MpolInterleave) => {
            let (policy_field, full_line) = find_with_substring("interleave");
            if !policy_field.contains("interleave") {
                eprintln!("expected interleave policy, but found: {}", policy_field);
            }
            if let Some(expect) = expected_node_sets(spec) {
                let got_nodes = nodes_in_numa_maps_policy(policy_field);
                if got_nodes != expect.effective_allowed {
                    eprintln!(
                        "expected interleave nodes {:?}, got {:?} (line: {})",
                        expect.effective_allowed, got_nodes, full_line
                    );
                }
            }
        }
        Some(MemoryPolicyModeType::MpolBind) => {
            let (policy_field, full_line) = find_with_substring("bind");
            if !policy_field.contains("bind") {
                eprintln!("expected bind policy, but found: {}", policy_field);
            }
            if has_static_flag && !policy_field.contains("static") {
                eprintln!("expected bind static, but found: {}", policy_field);
            }
            if let Some(expect) = expected_node_sets(spec) {
                let got_nodes = nodes_in_numa_maps_policy(policy_field);
                if got_nodes != expect.effective_allowed {
                    eprintln!(
                        "expected bind nodes {:?}, got {:?} (line: {})",
                        expect.effective_allowed, got_nodes, full_line
                    );
                }
            }
        }
        Some(MemoryPolicyModeType::MpolPreferred) => {
            if nodes_is_empty {
                let (policy_field, _) = find_with_substring("local");
                if !policy_field.contains("local") {
                    eprintln!(
                        "expected preferred(empty)->local, but found: {}",
                        policy_field
                    );
                }
            } else {
                let (policy_field, full_line) = find_with_substring("prefer");
                if let Some(expect) = expected_node_sets(spec) {
                    let prefer = expect.physical_from_spec.first().copied();
                    let mems = mems_allowed_list().unwrap_or_default();
                    if let Some(prefer_node) = prefer {
                        if mems.contains(&prefer_node) {
                            let got_nodes = nodes_in_numa_maps_policy(policy_field);
                            if !(policy_field.contains("prefer") && got_nodes == vec![prefer_node])
                            {
                                eprintln!(
                                    "expected prefer {} within mems_allowed, got {} (line: {})",
                                    prefer_node, policy_field, full_line
                                );
                            }
                        } else if !policy_field.contains("local") {
                            eprintln!(
                                "expected local fallback (preferred disallowed), got {} (line: {})",
                                policy_field, full_line
                            );
                        }
                    }
                } else if !policy_field.contains("prefer") {
                    eprintln!("expected preferred policy, but found: {}", policy_field);
                }
                if has_relative_flag && !policy_field.contains("relative") {
                    eprintln!("expected preferred relative, but found: {}", policy_field);
                }
            }
        }
        Some(MemoryPolicyModeType::MpolLocal) => {
            let (policy_field, _) = find_with_substring("local");
            if !policy_field.contains("local") {
                eprintln!("expected local policy, but found: {}", policy_field);
            }
        }
        Some(_) => {
            println!(
                "memory policy {} applied (non-strict check)",
                default_policy_field
            );
        }
        None => {
            if !policy_entries.iter().any(|(policy_field, _)| {
                policy_field.contains("default") || policy_field.contains("local")
            }) {
                eprintln!(
                    "expected default/local with no expected policy, got: {}",
                    default_policy_field
                );
            }
        }
    }
}

pub fn validate_process_capabilities_bounding_unset(_spec: &Spec) {
    let status = match fs::read_to_string("/proc/self/status") {
        Ok(s) => s,
        Err(e) => return eprintln!("failed to read /proc/self/status: {e}"),
    };

    for label in ["CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"] {
        let expected = format!("{label}:\t0000000000000000");
        if !status.contains(&expected) {
            let actual = status
                .lines()
                .find(|l| l.starts_with(label))
                .unwrap_or("<missing>");
            eprintln!(
                "expected {label} to be all zeros when bounding is unset and other caps are empty, got: {actual}"
            );
        }
    }
}

fn spec_capabilities(
    caps: Option<&std::collections::HashSet<Capability>>,
    supported: &caps::CapsHashSet,
) -> caps::CapsHashSet {
    caps.into_iter()
        .flat_map(|set| set.iter())
        .filter_map(|cap| format!("CAP_{cap}").parse().ok())
        .filter(|cap| supported.contains(cap))
        .collect()
}

fn validate_capability_set(
    name: &str,
    configured: Option<&std::collections::HashSet<Capability>>,
    set: CapSet,
    supported: &caps::CapsHashSet,
) {
    let expected = spec_capabilities(configured, supported);
    match caps::read(None, set) {
        Ok(actual) if actual == expected => {}
        Ok(actual) => {
            eprintln!("unexpected {name} capabilities: {actual:?}, expected {expected:?}")
        }
        Err(e) => eprintln!("failed to read {name} capabilities: {e}"),
    }
}

pub fn validate_process_capabilities(spec: &Spec) {
    let Some(process) = spec.process().as_ref() else {
        return eprintln!("process not set in spec");
    };
    let Some(config) = process.capabilities().as_ref() else {
        return eprintln!("process.capabilities not set in spec");
    };
    let supported = caps::runtime::procfs_all_supported(None)
        .unwrap_or_else(|_| caps::runtime::thread_all_supported());

    for (name, configured, set) in [
        ("inheritable", config.inheritable(), CapSet::Inheritable),
        ("permitted", config.permitted(), CapSet::Permitted),
        ("effective", config.effective(), CapSet::Effective),
        ("bounding", config.bounding(), CapSet::Bounding),
        ("ambient", config.ambient(), CapSet::Ambient),
    ] {
        validate_capability_set(name, configured.as_ref(), set, &supported);
    }
}

pub fn test_validate_root_readonly(spec: &Spec) {
    let root = spec.root().as_ref().unwrap();
    if root.readonly().unwrap() {
        if let Err(e) = test_dir_write_access("/") {
            let errno = Errno::from_raw(e.raw_os_error().unwrap());
            if errno == Errno::EROFS {
                /* This is expected */
            } else {
                eprintln!(
                    "readonly root filesystem, error in testing write access for path /, error: {}",
                    errno
                );
            }
        }
        if let Err(e) = test_dir_read_access("/") {
            eprintln!(
                "readonly root filesystem, but error in testing read access for path /, error: {}",
                e
            );
        }
    } else {
        if let Err(e) = test_dir_write_access("/") {
            eprintln!(
                "readonly root filesystem is false, but error in testing write access for path /, error: {}",
                e
            );
        }
        if let Err(e) = test_dir_read_access("/") {
            eprintln!(
                "readonly root filesystem is false, but error in testing read access for path /, error: {}",
                e
            );
        }
    }
}

pub fn validate_process(spec: &Spec) {
    let process = spec.process().as_ref().unwrap();
    let expected_cwd = process.cwd();
    let cwd = &getcwd().unwrap();

    if expected_cwd != cwd {
        eprintln!(
            "error due to spec cwd want {:?}, got {:?}",
            expected_cwd, cwd
        )
    }

    for env_str in process.env().as_ref().unwrap().iter() {
        match env_str.split_once("=") {
            Some((env_key, expected_val)) => {
                let actual_val = env::var(env_key).unwrap();
                if actual_val != expected_val {
                    eprintln!(
                        "error due to spec environment value of {:?} want {:?}, got {:?}",
                        env_key, expected_val, actual_val
                    )
                }
            }
            None => {
                eprintln!(
                    "spec env value is not correct : expected key=value format, got {env_str}"
                )
            }
        }
    }
}

pub fn validate_process_user(spec: &Spec) {
    let process = spec.process().as_ref().unwrap();
    let expected_uid = Uid::from(process.user().uid());
    let expected_gid = Gid::from(process.user().gid());
    let expected_umask = Mode::from_bits(process.user().umask().unwrap()).unwrap();

    let uid = getuid();
    let gid = getgid();
    // The umask function not only gets the current mask, but also has the ability to set a new mask,
    // so we need to set it back after getting the latest value.
    let current_umask = umask(nix::sys::stat::Mode::empty());
    umask(current_umask);

    if expected_uid != uid {
        eprintln!("error due to uid want {}, got {}", expected_uid, uid)
    }

    if expected_gid != gid {
        eprintln!("error due to gid want {}, got {}", expected_gid, gid)
    }

    if let Err(e) = validate_additional_gids(
        process
            .user()
            .additional_gids()
            .as_deref()
            .unwrap_or_default(),
    ) {
        eprintln!("error additional gids {e}");
    }

    if expected_umask != current_umask {
        eprintln!(
            "error due to umask want {:?}, got {:?}",
            expected_umask, current_umask
        )
    }
}

// validate_additional_gids function is used to validate additional groups of user
fn validate_additional_gids(expected_gids: &[u32]) -> Result<()> {
    let current_gids = getgroups().unwrap();

    if expected_gids.len() != current_gids.len() {
        bail!(
            "error : additional group mismatch, want {:?}, got {:?}",
            expected_gids,
            current_gids
        );
    }

    for gid in expected_gids {
        if !current_gids.contains(&Gid::from_raw(*gid)) {
            bail!(
                "error : additional gid {} is not in current groups, expected {:?}, got {:?}",
                gid,
                expected_gids,
                current_gids
            );
        }
    }

    Ok(())
}

pub fn validate_process_rlimits(spec: &Spec) {
    let process = spec.process().as_ref().unwrap();
    let spec_rlimits: &Vec<PosixRlimit> = process.rlimits().as_ref().unwrap();

    for spec_rlimit in spec_rlimits.iter() {
        let (soft_limit, hard_limit) = getrlimit(change_resource_type(spec_rlimit.typ())).unwrap();
        if spec_rlimit.hard() != hard_limit {
            eprintln!(
                "error type of {:?} hard rlimit expected {:?} , got {:?}",
                spec_rlimit.typ(),
                spec_rlimit.hard(),
                hard_limit
            )
        }

        if spec_rlimit.soft() != soft_limit {
            eprintln!(
                "error type of {:?} soft rlimit expected {:?} , got {:?}",
                spec_rlimit.typ(),
                spec_rlimit.soft(),
                soft_limit
            )
        }
    }
}

fn change_resource_type(resource_type: PosixRlimitType) -> Resource {
    match resource_type {
        PosixRlimitType::RlimitCpu => Resource::RLIMIT_CPU,
        PosixRlimitType::RlimitFsize => Resource::RLIMIT_FSIZE,
        PosixRlimitType::RlimitData => Resource::RLIMIT_DATA,
        PosixRlimitType::RlimitStack => Resource::RLIMIT_STACK,
        PosixRlimitType::RlimitCore => Resource::RLIMIT_CORE,
        PosixRlimitType::RlimitRss => Resource::RLIMIT_RSS,
        PosixRlimitType::RlimitNproc => Resource::RLIMIT_NPROC,
        PosixRlimitType::RlimitNofile => Resource::RLIMIT_NOFILE,
        PosixRlimitType::RlimitMemlock => Resource::RLIMIT_MEMLOCK,
        PosixRlimitType::RlimitAs => Resource::RLIMIT_AS,
        PosixRlimitType::RlimitLocks => Resource::RLIMIT_LOCKS,
        PosixRlimitType::RlimitSigpending => Resource::RLIMIT_SIGPENDING,
        PosixRlimitType::RlimitMsgqueue => Resource::RLIMIT_MSGQUEUE,
        PosixRlimitType::RlimitNice => Resource::RLIMIT_NICE,
        PosixRlimitType::RlimitRtprio => Resource::RLIMIT_RTPRIO,
        PosixRlimitType::RlimitRttime => Resource::RLIMIT_RTTIME,
    }
}

// the validate_rootfs function is used to validate the rootfs of the container is
// as expected. This function is used in the no_pivot test to validate the rootfs
pub fn validate_rootfs() {
    // list the first level directories in the rootfs
    let mut entries = fs::read_dir("/")
        .unwrap()
        .filter_map(|entry| {
            entry.ok().and_then(|e| {
                let path = e.path();
                if path.is_dir() {
                    path.file_name()
                        .and_then(|name| name.to_str().map(|s| s.to_owned()))
                } else {
                    None
                }
            })
        })
        .collect::<Vec<String>>();
    // sort the entries to make the test deterministic
    entries.sort();

    // this is the list of directories that we expect to find in the rootfs
    let mut expected = vec![
        "bin", "dev", "etc", "home", "proc", "root", "sys", "tmp", "usr", "var",
    ];
    // sort the expected entries to make the test deterministic
    expected.sort();

    // compare the expected entries with the actual entries
    if entries != expected {
        eprintln!("error due to rootfs want {expected:?}, got {entries:?}");
    }
}

pub fn validate_process_oom_score_adj(spec: &Spec) {
    let process = spec.process().as_ref().unwrap();
    let expected_value = process.oom_score_adj().unwrap();

    let pid = std::process::id();
    let oom_score_adj_path = format!("/proc/{}/oom_score_adj", pid);

    let actual_value = fs::read_to_string(oom_score_adj_path)
        .unwrap_or_else(|_| panic!("Failed to read file content"));

    if actual_value.trim() != expected_value.to_string() {
        eprintln!("Unexpected oom_score_adj, expected: {expected_value} found: {actual_value}");
    }
}

pub fn validate_fd_control(_spec: &Spec) {
    // --preserve-fds does not get passed via the spec so we have to communicate information
    // via the root filesystem
    let expected_num_fds: usize = fs::read_to_string("/num-fds").unwrap().parse().unwrap();

    let mut entries = vec![];
    let stdio: &[&OsStr] = &["0".as_ref(), "1".as_ref(), "2".as_ref()];
    for entry in fs::read_dir("/proc/self/fd").unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name();
        if stdio.contains(&name.as_os_str()) {
            // Ignore stdio
            continue;
        }
        entries.push((entry.path(), fs::read_link(entry.path())))
    }

    // NOTE: we do this in a separate loop so we can filter out the dirfd used behind
    // the scenes in 'fs::read_dir'. It is important to *not* store the full DirEntry
    // type, as that keeps the dirfd open.
    let mut fd_details = vec![];
    let mut found_dirfd = false;
    for (path, linkpath) in &entries {
        // The difference between metadata.unwrap() and fs::metadata is that the latter
        // will now try to follow the symlink
        match fs::metadata(path) {
            Ok(m) => fd_details.push((path, linkpath, m)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && !found_dirfd => {
                // Expected for the dirfd
                found_dirfd = true
            }
            Err(e) => {
                eprintln!("unexpected error reading metadata: {}", e)
            }
        }
    }

    if fd_details.len() != expected_num_fds {
        eprintln!("mismatched fds inside container! {:?}", fd_details);
    }
}

pub fn validate_masked_paths(spec: &Spec) {
    let linux = spec.linux().as_ref().unwrap();
    let masked_paths = match linux.masked_paths() {
        Some(p) => p,
        None => {
            eprintln!("in masked paths, expected some masked paths to be set, found none");
            return;
        }
    };

    for path in masked_paths.iter().map(Path::new) {
        if !path.is_absolute() {
            eprintln!("in masked paths, the path must be absolute.")
        }
        match test_read_access(path) {
            Ok(true) => {
                eprintln!(
                    "in masked paths, expected path {:?} to be masked, but was found readable",
                    path.iter().as_path(),
                );
                return;
            }
            Ok(false) => { /* This is expected */ }
            Err(e) => {
                let errno = Errno::from_raw(e.raw_os_error().unwrap());
                if errno == Errno::ENOENT {
                    /* This is expected */
                } else {
                    eprintln!(
                        "in masked paths, error in testing read access for path {:?} : {errno:?}",
                        path.iter().as_path(),
                    );
                    return;
                }
            }
        }
    }
}

// The masked paths are symlinks, and the last argument of the process is the
// file or directory they point to, which must be masked too.
pub fn validate_masked_paths_symlink(spec: &Spec) {
    validate_masked_paths(spec);

    let args = spec.process().as_ref().unwrap().args().as_ref().unwrap();
    let target = Path::new(args.last().unwrap());
    match test_read_access(target) {
        Ok(true) => eprintln!(
            "in masked paths, expected {target:?}, the target of a masked symlink, to be masked, but was found readable",
        ),
        Ok(false) => { /* This is expected */ }
        Err(e) => {
            eprintln!("in masked paths, error in testing read access for path {target:?} : {e:?}")
        }
    }

    // A directory is masked with a read-only tmpfs. A file is masked with /dev/null,
    // which stays writable.
    if target.is_dir() {
        match test_dir_write_access(args.last().unwrap()) {
            Err(e) if e.raw_os_error() == Some(libc::EROFS) => { /* This is expected */ }
            res => eprintln!(
                "in masked paths, expected writing to {target:?} to fail with EROFS, got {res:?}"
            ),
        }
    }
}

pub fn validate_rootfs_propagation(spec: &Spec) {
    let linux = spec.linux().as_ref().unwrap();
    let propagation = linux.rootfs_propagation().as_ref().unwrap();

    let target_dir = Builder::new()
        .prefix("target")
        .tempdir()
        .expect("create target directory");
    let target_path = target_dir.path();

    match propagation.as_str() {
        "shared" | "slave" | "private" | "rshared" | "rslave" | "rprivate" => {
            if let Err(e) = mount(
                Some("/"),
                target_dir.path(),
                None::<&str>,
                MsFlags::MS_BIND | MsFlags::MS_REC,
                None::<&str>,
            ) {
                eprintln!("bind-mount / {}: {}", target_dir.path().display(), e);
            }

            let mount_dir = Builder::new()
                .prefix("mount")
                .tempdir()
                .expect("create mount directory");
            let test_dir = Builder::new()
                .prefix("test")
                .tempdir()
                .expect("create test directory");
            let tmpfile_path = test_dir.path().join("example");
            let _file = File::create(&tmpfile_path).expect("create temp file");

            mount(
                Some(test_dir.path()),
                mount_dir.path(),
                None::<&str>,
                MsFlags::MS_BIND | MsFlags::MS_REC,
                None::<&str>,
            )
            .map_err(|e| {
                format!(
                    "Failed to bind-mount {} to {}: {}",
                    test_dir.path().display(),
                    mount_dir.path().display(),
                    e
                )
            })
            .unwrap();

            let target_file = target_path
                .join(mount_dir.path().strip_prefix("/").unwrap())
                .join(tmpfile_path.file_name().unwrap());
            let file_visible = target_file.exists();

            match propagation.as_str() {
                "shared" | "rshared" => {
                    if !file_visible {
                        eprintln!(
                            "Error: shared root propagation failed to expose {:?}",
                            target_file
                        );
                    }
                }
                "slave" | "private" | "rslave" | "rprivate" => {
                    if file_visible {
                        eprintln!(
                            "Error: {} root propagation unexpectedly exposed {:?}",
                            propagation, target_file
                        );
                    }
                }
                _ => unreachable!(),
            }
        }
        "unbindable" | "runbindable" => {
            if let Err(e) = mount(
                Some("/"),
                target_dir.path(),
                None::<&str>,
                MsFlags::MS_BIND | MsFlags::MS_REC,
                None::<&str>,
            ) && e != nix::errno::Errno::EINVAL
            {
                eprintln!("Error occurred during mount: {}", e);
            }
        }
        _ => {
            eprintln!("Unrecognized rootfsPropagation: {}", propagation);
        }
    }
}

fn validate_id_mappings(expected_id_mappings: &[LinuxIdMapping], path: &str, property: &str) {
    let file = match File::open(path) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("Failed to open {}: {}", path, e);
            return;
        }
    };

    let reader = io::BufReader::new(file);
    let lines: Vec<String> = reader.lines().map_while(|line| line.ok()).collect();

    if expected_id_mappings.len() != lines.len() {
        eprintln!(
            "Mismatch in {}: expected {} lines, found {}",
            property,
            expected_id_mappings.len(),
            lines.len()
        );
    }

    for (expected, line) in expected_id_mappings.iter().zip(lines.iter()) {
        let parts: Vec<&str> = line.split_whitespace().collect();

        // "man 7 user_namespaces" explains the format of uid_map and gid_map:
        // <container_id> <host_id> <map_size>
        if parts.len() != 3 {
            eprintln!("Unexpected format in {}: {}", path, line);
            continue;
        }

        let actual_container_id = parts.first().unwrap().parse::<u32>().unwrap();
        let actual_host_id = parts.get(1).unwrap().parse::<u32>().unwrap();
        let actual_map_size = parts.get(2).unwrap().parse::<u32>().unwrap();

        if !(actual_host_id == expected.host_id()
            && actual_container_id == expected.container_id()
            && actual_map_size == expected.size())
        {
            eprintln!(
                "Unexpected {}, expected: ({} {} {}) found: ({} {} {})",
                property,
                expected.container_id(),
                expected.host_id(),
                expected.size(),
                actual_container_id,
                actual_host_id,
                actual_map_size
            );
        }
    }
}

pub fn validate_uid_mappings(spec: &Spec) {
    let linux = spec.linux().as_ref().unwrap();

    let expected_uid_mappings = linux.uid_mappings().as_ref().unwrap();
    validate_id_mappings(expected_uid_mappings, "/proc/self/uid_map", "uid_mappings");

    let expected_gid_mappings = linux.gid_mappings().as_ref().unwrap();
    validate_id_mappings(expected_gid_mappings, "/proc/self/gid_map", "gid_mappings");
}

pub fn validate_net_devices(spec: &Spec) {
    let mut socket = Socket::new(NETLINK_ROUTE).unwrap();
    socket.bind_auto().unwrap();
    let linux = spec.linux().as_ref().unwrap();
    if let Some(net_devices) = linux.net_devices() {
        for (name, net_device) in net_devices {
            let net_device_name = net_device
                .name()
                .as_ref()
                .filter(|d| !d.is_empty())
                .map_or(name.clone(), |d| d.to_string());

            let mut message = LinkMessage::default();
            message
                .attributes
                .push(LinkAttribute::IfName(net_device_name.clone()));

            let mut req = NetlinkMessage::from(RouteNetlinkMessage::GetLink(message));
            req.header.flags = NLM_F_REQUEST;
            req.finalize();

            let mut send_buf = vec![0; req.header.length as usize];
            req.serialize(&mut send_buf[..]);
            socket.send(&send_buf[..], 0).unwrap();

            let mut receive_buf = vec![0u8; 4096];
            let n_received = socket.recv(&mut &mut receive_buf[..], 0).unwrap();
            let bytes = &receive_buf[..n_received];
            let rx_packet = <NetlinkMessage<RouteNetlinkMessage>>::deserialize(bytes).unwrap();

            let index = match rx_packet.payload {
                NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewLink(link)) => {
                    println!("network device {} is present", net_device_name);
                    link.header.index
                }
                _ => {
                    eprintln!("network device {} is not present", net_device_name);
                    continue;
                }
            };

            let mut message = AddressMessage::default();
            message.header.index = index;
            let mut req = NetlinkMessage::from(RouteNetlinkMessage::GetAddress(message));
            req.header.flags = NLM_F_REQUEST | NLM_F_DUMP;
            req.finalize();

            let mut send_buf = vec![0; req.header.length as usize];
            req.serialize(&mut send_buf[..]);
            socket.send(&send_buf[..], 0).unwrap();

            let mut receive_buf = vec![0u8; 4096];
            let n_received = socket.recv(&mut &mut receive_buf[..], 0).unwrap();
            let bytes = &receive_buf[..n_received];
            let rx_packet = <NetlinkMessage<RouteNetlinkMessage>>::deserialize(bytes).unwrap();

            match rx_packet.payload {
                NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewAddress(_address)) => {
                    println!("address is present for network device {}", net_device_name);
                }
                _ => {
                    eprintln!(
                        "address is not present for network device {}",
                        net_device_name
                    );
                }
            }
        }
    }
}

pub fn validate_time_offsets(spec: &Spec) {
    let linux = spec.linux().as_ref().unwrap();
    let time_offsets_mapping = linux.time_offsets();

    let (boottime_secs, boottime_nanosecs, monotonic_secs, monotonic_nanosecs) =
        if let Some(offsets) = time_offsets_mapping {
            let boottime_values = offsets.get("boottime").unwrap();
            let boottime_secs = boottime_values.secs().unwrap_or(0);
            let boottime_nanosecs = boottime_values.nanosecs().unwrap_or(0);

            let monotonic_values = offsets.get("monotonic").unwrap();
            let monotonic_secs = monotonic_values.secs().unwrap_or(0);
            let monotonic_nanosecs = monotonic_values.nanosecs().unwrap_or(0);

            (
                boottime_secs,
                boottime_nanosecs,
                monotonic_secs,
                monotonic_nanosecs,
            )
        } else {
            (0, 0, 0, 0)
        };

    let actual_offsets = match fs::read_to_string("/proc/self/timens_offsets") {
        Ok(contents) => contents,
        Err(e) => {
            eprintln!("Failed to read /proc/self/timens_offsets: {}", e);
            return;
        }
    };

    for line in actual_offsets.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() != 3 {
            eprintln!("Invalid time offset format: {line}");
            continue;
        }

        let clock_type = parts[0];
        let actual_secs = match parts[1].parse::<i64>() {
            Ok(value) => value,
            Err(e) => {
                eprintln!("Invalid seconds value in `{line}`: {e}");
                continue;
            }
        };

        let actual_nanosecs = match parts[2].parse::<u32>() {
            Ok(value) => value,
            Err(e) => {
                eprintln!("Invalid nanoseconds value in `{line}`: {e}");
                continue;
            }
        };

        let expected = match clock_type {
            "monotonic" => Some((monotonic_secs, monotonic_nanosecs)),
            "boottime" => Some((boottime_secs, boottime_nanosecs)),
            _ => None,
        };
        if let Some((expected_secs, expected_nanosecs)) = expected
            && (actual_secs != expected_secs || actual_nanosecs != expected_nanosecs)
        {
            eprintln!(
                "Unexpected {clock_type} time offset, expected: {expected_secs} {expected_nanosecs}, found: {actual_secs} {actual_nanosecs}"
            );
        }
    }
}

pub fn validate_mount_propagation(spec: &Spec) {
    let Some(mounts) = spec.mounts() else {
        eprintln!("Error: mounts are not set in spec");
        return;
    };

    let mountinfo: Vec<MountInfo> = match Process::myself().and_then(|p| p.mountinfo()) {
        std::result::Result::Ok(mi) => mi.into_iter().collect(),
        Err(e) => {
            eprintln!("Error: failed to read mountinfo: {e}");
            return;
        }
    };
    let find = |path: &Path| mountinfo.iter().find(|m| m.mount_point == path);
    let has_shared = |m: &MountInfo| {
        m.opt_fields
            .iter()
            .any(|f| matches!(f, MountOptFields::Shared(_)))
    };
    let has_master = |m: &MountInfo| {
        m.opt_fields
            .iter()
            .any(|f| matches!(f, MountOptFields::Master(_)))
    };
    let has_unbindable = |m: &MountInfo| {
        m.opt_fields
            .iter()
            .any(|f| matches!(f, MountOptFields::Unbindable))
    };

    for mount in mounts {
        let Some(options) = mount.options() else {
            continue;
        };
        let Some(propagation) = options.iter().find(|o| {
            matches!(
                o.as_str(),
                "shared"
                    | "rshared"
                    | "slave"
                    | "rslave"
                    | "private"
                    | "rprivate"
                    | "unbindable"
                    | "runbindable"
            )
        }) else {
            continue;
        };

        let dest = mount.destination();
        let Some(top) = find(dest) else {
            eprintln!("Error: mount {dest:?} not found in mountinfo");
            continue;
        };
        let sub = find(&dest.join("sub"));

        match propagation.as_str() {
            "shared" | "rshared" => {
                if !has_shared(top) {
                    eprintln!(
                        "Error: expected {dest:?} to be shared, got optional fields {:?}",
                        top.opt_fields
                    );
                }
                if let Some(sub) = sub {
                    let expect_sub_shared = propagation == "rshared";
                    if has_shared(sub) != expect_sub_shared {
                        eprintln!(
                            "Error: expected submount shared to be {expect_sub_shared} for {propagation}, got optional fields {:?}",
                            sub.opt_fields
                        );
                    }
                }
            }
            "slave" | "rslave" => {
                if !has_master(top) || has_shared(top) {
                    eprintln!(
                        "Error: expected {dest:?} to be a slave, got optional fields {:?}",
                        top.opt_fields
                    );
                }
                if propagation == "rslave"
                    && let Some(sub) = sub
                    && (!has_master(sub) || has_shared(sub))
                {
                    eprintln!(
                        "Error: expected submount to be a slave for rslave, got optional fields {:?}",
                        sub.opt_fields
                    );
                }
            }
            "private" | "rprivate" => {
                if has_shared(top) || has_master(top) || has_unbindable(top) {
                    eprintln!(
                        "Error: expected {dest:?} to be private, got optional fields {:?}",
                        top.opt_fields
                    );
                }
                if let Some(sub) = sub {
                    let sub_private = !has_shared(sub) && !has_master(sub) && !has_unbindable(sub);
                    let expect_sub_private = propagation == "rprivate";
                    if sub_private != expect_sub_private {
                        eprintln!(
                            "Error: expected submount private to be {expect_sub_private} for {propagation}, got optional fields {:?}",
                            sub.opt_fields
                        );
                    }
                }
            }
            "unbindable" | "runbindable" => {
                if !has_unbindable(top) {
                    eprintln!(
                        "Error: expected {dest:?} to be unbindable, got optional fields {:?}",
                        top.opt_fields
                    );
                }
                if let Some(sub) = sub {
                    let expect_sub_unbindable = propagation == "runbindable";
                    if has_unbindable(sub) != expect_sub_unbindable {
                        eprintln!(
                            "Error: expected submount unbindable to be {expect_sub_unbindable} for {propagation}, got optional fields {:?}",
                            sub.opt_fields
                        );
                    }
                }
            }
            _ => unreachable!(),
        }
    }
}

pub fn validate_default_symlinks(_spec: &Spec) {
    let default_symlinks = [
        ("/dev/fd", "/proc/self/fd"),
        ("/dev/ptmx", "pts/ptmx"),
        ("/dev/stdin", "/proc/self/fd/0"),
        ("/dev/stdout", "/proc/self/fd/1"),
        ("/dev/stderr", "/proc/self/fd/2"),
    ];

    for (link, target) in default_symlinks.iter() {
        match std::fs::read_link(link) {
            Ok(target_path) => {
                if target_path != Path::new(target) {
                    eprintln!(
                        "Error: expected symlink {} to point to {}, but it points to {}",
                        link,
                        target,
                        target_path.display()
                    );
                }
            }
            Err(e) => {
                eprintln!("Error: failed to read symlink {}: {:?}", link, e);
            }
        }
    }
}

pub fn validate_tmpcopyup(spec: &Spec) {
    for mount in spec.mounts().as_deref().unwrap_or_default() {
        let options = mount.options().as_deref().unwrap_or_default();
        if !options.iter().any(|o| o == "tmpcopyup") {
            continue;
        }
        let dest = mount.destination();

        match nix::sys::statfs::statfs(dest) {
            Ok(fs) if fs.filesystem_type() == nix::sys::statfs::TMPFS_MAGIC => {}
            Ok(_) => eprintln!("{dest:?} is not a tmpfs"),
            Err(e) => eprintln!("statfs {dest:?}: {e}"),
        }

        // set up by the test: dir2 with mode 0777 in the image's directory under the tmpfs
        let dir2 = dest.join("dir2");
        match fs::metadata(&dir2) {
            Ok(m) if m.is_dir() && m.permissions().mode() & 0o7777 == 0o777 => {}
            Ok(m) => eprintln!(
                "{dir2:?} was not copied up as a 0777 directory: mode {:o}",
                m.permissions().mode()
            ),
            Err(e) => eprintln!("{dir2:?} was not copied up: {e}"),
        }

        let readonly = options.iter().any(|o| o == "ro");
        match (test_dir_write_access(dest.to_str().unwrap()), readonly) {
            (Ok(()), false) => {}
            (Err(e), true) if e.raw_os_error() == Some(libc::EROFS) => {}
            (Ok(()), true) => eprintln!("{dest:?} is writable but mounted ro"),
            (Err(e), _) => eprintln!("write to {dest:?}: {e}"),
        }
    }
}
/// Checks that the tmpfs mounts have the expected mode specified in the
/// `org.youki.contest.tmpfs` annotation as an octal value.
pub fn validate_tmpfs(spec: &Spec) {
    const EXPECTED_MODE_ANNOTATION: &str = "org.youki.contest.tmpfs.mode";

    let Some(expected) = spec
        .annotations()
        .as_ref()
        .and_then(|a| a.get(EXPECTED_MODE_ANNOTATION))
        .and_then(|m| u32::from_str_radix(m, 8).ok())
    else {
        eprintln!("invalid or missing {EXPECTED_MODE_ANNOTATION} annotation");
        return;
    };

    let Some(mount) = spec
        .mounts()
        .as_deref()
        .unwrap_or_default()
        .iter()
        .find(|m| m.typ().as_deref() == Some("tmpfs") && m.destination() == Path::new("/tmpfs"))
    else {
        eprintln!("the spec has no /tmpfs mount");
        return;
    };

    let dest = mount.destination();

    match nix::sys::statfs::statfs(dest) {
        Ok(fs) if fs.filesystem_type() == nix::sys::statfs::TMPFS_MAGIC => {}
        Ok(_) => eprintln!("{dest:?} is not a tmpfs"),
        Err(e) => eprintln!("statfs {dest:?}: {e}"),
    }

    match fs::metadata(dest) {
        Ok(metadata) => {
            let mode = metadata.permissions().mode() & 0o7777;
            if mode != expected {
                eprintln!("{dest:?} has mode {mode:04o}, expected {expected:04o}");
            }
        }
        Err(e) => eprintln!("stat {dest:?}: {e}"),
    }
}

/// Checks in mountinfo that every tmpfs in the spec is read-only or writable as its "ro"
/// option says.
pub fn validate_tmpfs_readonly(spec: &Spec) {
    let mounts = spec.mounts().as_deref().unwrap_or_default();
    let mountinfo: Vec<MountInfo> = match Process::myself().and_then(|p| p.mountinfo()) {
        std::result::Result::Ok(mi) => mi.into_iter().collect(),
        Err(e) => {
            eprintln!("failed to read mountinfo: {e}");
            return;
        }
    };

    for (i, mount) in mounts.iter().enumerate() {
        if mount.typ().as_deref() != Some("tmpfs") {
            continue;
        }
        let dest = mount.destination();
        let readonly = mount
            .options()
            .as_deref()
            .unwrap_or_default()
            .iter()
            .any(|o| o == "ro");

        // Mounts stacked on the same destination are listed in mountinfo in the order they
        // were mounted, so the n-th spec mount on a destination is the n-th entry for it.
        let nth = mounts[..i]
            .iter()
            .filter(|m| m.destination() == dest)
            .count();
        match mountinfo.iter().filter(|m| m.mount_point == *dest).nth(nth) {
            // A mount refuses writes if either the mount or its superblock is read-only.
            Some(info)
                if (info.mount_options.contains_key("ro")
                    || info.super_options.contains_key("ro"))
                    == readonly => {}
            Some(info) => eprintln!(
                "mount #{nth} on {dest:?} has options {:?} and super options {:?}, expected readonly={readonly}",
                info.mount_options, info.super_options
            ),
            None => eprintln!("mount #{nth} on {dest:?} not found in mountinfo"),
        }
    }
}

pub fn validate_mount_label(spec: &Spec) {
    let Some(label) = spec
        .linux()
        .as_ref()
        .and_then(|l| l.mount_label().as_deref())
    else {
        return eprintln!("the spec has no linux.mountLabel");
    };
    for mount in spec.mounts().as_deref().unwrap_or_default() {
        if mount.typ().as_deref() != Some("mqueue") {
            continue;
        }
        let dest = mount.destination();

        let path = std::ffi::CString::new(dest.as_os_str().as_encoded_bytes()).unwrap();
        let mut buf = [0u8; 256];
        // SAFETY: path and name are NUL-terminated, buf is writable for its length.
        let n = unsafe {
            libc::getxattr(
                path.as_ptr(),
                c"security.selinux".as_ptr(),
                buf.as_mut_ptr().cast(),
                buf.len(),
            )
        };
        if n < 0 {
            eprintln!("getxattr {dest:?}: {}", io::Error::last_os_error());
        } else {
            let got = &buf[..n as usize];
            let got = got.strip_suffix(b"\0").unwrap_or(got);
            if got != label.as_bytes() {
                eprintln!(
                    "{dest:?} is labelled {:?}, want {label:?}",
                    String::from_utf8_lossy(got)
                );
            }
        }

        let readonly = mount
            .options()
            .as_deref()
            .unwrap_or_default()
            .iter()
            .any(|o| o == "ro");
        match nix::sys::statvfs::statvfs(dest) {
            Ok(st) if st.flags().contains(nix::sys::statvfs::FsFlags::ST_RDONLY) == readonly => {}
            Ok(_) => eprintln!("{dest:?}: read-only is not {readonly}"),
            Err(e) => eprintln!("statvfs {dest:?}: {e}"),
        }
    }
}

/// With a mount label, the cgroup mount must still be the container's own cgroup. The
/// process is the only thing known to be in it, so its pid is looked up in cgroup.procs:
/// a mount of another cgroup, such as the host's root, does not list it.
pub fn validate_cgroup_mount_label(spec: &Spec) {
    let pid = std::process::id().to_string();
    for mount in spec.mounts().as_deref().unwrap_or_default() {
        if mount.typ().as_deref() != Some("cgroup") {
            continue;
        }
        let procs = mount.destination().join("cgroup.procs");
        match fs::read_to_string(&procs) {
            Ok(content) if content.lines().any(|line| line == pid) => {}
            Ok(_) => eprintln!("{procs:?} does not list this process ({pid})"),
            Err(e) => eprintln!("read {procs:?}: {e}"),
        }
    }
}

fn device_rules(spec: &Spec) -> impl Iterator<Item = &oci_spec::runtime::LinuxDeviceCgroup> {
    spec.linux()
        .as_ref()
        .and_then(|linux| linux.resources().as_ref())
        .and_then(|resources| resources.devices().as_ref())
        .into_iter()
        .flatten()
}

/// Whether the spec's device rules grant `access` on the `typ` device `major:minor`. The
/// rules apply in order with a deny-all default, and a type "a" rule matches every device.
fn spec_allows_device(
    spec: &Spec,
    typ: LinuxDeviceType,
    major: i64,
    minor: i64,
    access: char,
) -> bool {
    device_rules(spec).fold(false, |allowed, rule| {
        let rule_typ = rule.typ().unwrap_or_default();
        let matches = rule_typ == LinuxDeviceType::A
            || (rule_typ == typ
                && rule.major().is_none_or(|m| m < 0 || m == major)
                && rule.minor().is_none_or(|m| m < 0 || m == minor)
                && rule.access().as_deref().is_some_and(|a| a.contains(access)));
        if matches { rule.allow() } else { allowed }
    })
}

/// Opens each block device node the spec has the runtime create (`linux.devices`) and checks
/// that reading and writing it are allowed or denied as the spec's device cgroup rules say.
/// Each node is also opened for reading and writing at once. The write check opens the device
/// without writing data. Only block devices: the runtime's default rules (the same list in runc
/// and youki) allow a few char devices whatever the spec says, so a char node cannot be checked
/// from the spec alone.
pub fn validate_device_cgroup(spec: &Spec) {
    let block_nodes: Vec<_> = spec
        .linux()
        .as_ref()
        .and_then(|linux| linux.devices().as_ref())
        .into_iter()
        .flatten()
        .filter(|node| node.typ() == LinuxDeviceType::B)
        .collect();
    if block_nodes.is_empty() {
        eprintln!("error due to the spec creating no block device whose access could be checked");
        return;
    }

    for node in block_nodes {
        let path = node.path();
        let (major, minor) = (node.major(), node.minor());
        let allows = |access| spec_allows_device(spec, LinuxDeviceType::B, major, minor, access);
        let probes = [
            (true, false, "reading"),
            (false, true, "writing"),
            (true, true, "reading and writing"),
        ];
        for (read, write, verb) in probes {
            let expected = (!read || allows('r')) && (!write || allows('w'));
            let result = fs::OpenOptions::new()
                .read(read)
                .write(write)
                .custom_flags(libc::O_NONBLOCK)
                .open(path);
            // The device cgroup answers before the driver does, so EPERM is the only error
            // it can give; whether a disk with that number exists on the host is not the
            // question.
            let denied = matches!(&result, Err(e) if e.raw_os_error() == Some(libc::EPERM));
            if denied == expected {
                eprintln!(
                    "error due to {verb} block device {} ({major}:{minor}) being {}, the spec's \
                     device rules {} it: {result:?}",
                    path.display(),
                    if denied { "denied" } else { "allowed" },
                    if expected { "allow" } else { "deny" },
                );
            }
        }
    }
}
pub fn validate_idmap(_spec: &Spec) {
    let args = env::args().collect::<Vec<_>>();
    let Some(case) = args.get(2) else {
        eprintln!("idmap test case argument missing");
        std::process::exit(1);
    };
    if let Err(err) = validate_idmap_case(case) {
        eprintln!("idmap test case {case} failed: {err:?}");
        std::process::exit(1);
    }
}

fn validate_idmap_case(case: &str) -> Result<()> {
    match case {
        "target_userns_sleep" => {
            std::thread::sleep(std::time::Duration::from_secs(1000));
            Ok(())
        }
        "simple_idmap_mount_userns" | "idmap_mount_with_relative_path_userns" => {
            expect_ids("/tmp/mount-1/foo.txt", 0, 0)
        }
        "simple_idmap_mount_no_userns" => expect_ids("/tmp/mount-1/foo.txt", 100000, 100000),
        "write_to_an_idmap_mount_userns" => {
            fs::File::create("/tmp/mount-1/bar")?;
            expect_ids("/tmp/mount-1/bar", 0, 0)
        }
        "write_to_an_idmap_mount_no_userns" => match fs::File::create("/tmp/mount-1/bar") {
            Ok(_) => bail!("write to idmapped mount without userns unexpectedly succeeded"),
            Err(err) if err.raw_os_error() == Some(libc::EOVERFLOW) => Ok(()),
            Err(err) => Err(err.into()),
        },
        "idmap_mount_with_propagation_flag_userns" => {
            expect_mount_shared("/tmp/mount-1")?;
            expect_ids("/tmp/mount-1/foo.txt", 0, 0)
        }
        "idmap_mount_with_bind_mount_userns" => {
            let (overflow_uid, overflow_gid) = overflow_ids()?;
            expect_ids("/tmp/mount-1/foo.txt", 0, 0)?;
            expect_ids("/tmp/bind-mount-1/foo.txt", overflow_uid, overflow_gid)
        }
        "idmap_mount_with_bind_mount_no_userns" => {
            expect_ids("/tmp/mount-1/foo.txt", 100000, 100000)?;
            expect_ids("/tmp/bind-mount-1/foo.txt", 0, 0)
        }
        "two_idmap_mounts_same_mapping_with_two_bind_mounts_userns" => {
            expect_ids("/tmp/mount-1/foo.txt", 0, 0)?;
            expect_ids("/tmp/mount-2/foo.txt", 1, 1)
        }
        "same_idmap_mount_different_mappings_userns" => {
            expect_multi1("/tmp/mount-multi1", &[(0, 11), (1, 22), (2, 33)])?;
            expect_multi1(
                "/tmp/mount-multi1-alt",
                &[(1000, 2011), (1001, 2022), (1002, 2033)],
            )?;
            expect_multi1(
                "/tmp/mount-multi1-alt-sym",
                &[(2000, 3011), (2001, 3022), (2002, 3033)],
            )
        }
        "same_idmap_mount_different_mappings_no_userns" => {
            expect_multi1(
                "/tmp/mount-multi1",
                &[(100000, 100011), (100001, 100022), (100002, 100033)],
            )?;
            expect_multi1(
                "/tmp/mount-multi1-alt",
                &[(101000, 102011), (101001, 102022), (101002, 102033)],
            )?;
            expect_multi1(
                "/tmp/mount-multi1-alt-sym",
                &[(102000, 103011), (102001, 103022), (102002, 103033)],
            )
        }
        "multiple_idmap_mounts_different_mappings_userns"
        | "multiple_idmap_mounts_different_mappings_no_userns" => {
            expect_multi1(
                "/tmp/mount-multi1",
                &[(1100, 1911), (1101, 1922), (1102, 1933)],
            )?;
            expect_multi1(
                "/tmp/mount-multi2",
                &[(2200, 2911), (2201, 2922), (2202, 2933)],
            )?;
            expect_multi1(
                "/tmp/mount-multi3",
                &[(3528, 3491), (3133, 3337), (3999, 3444)],
            )
        }
        "idmap_mount_complicated_mapping_userns" | "idmap_mount_complicated_mapping_no_userns" => {
            expect_multi1(
                "/tmp/mount-multi1",
                &[(1000, 1101), (2000, 2202), (3000, 3303)],
            )
        }
        "idmap_mount_non_recursive_idmap_userns" | "idmap_mount_idmap_flag_userns" => {
            expect_tree_top(true)?;
            expect_tree_children_unmapped(true)
        }
        "idmap_mount_non_recursive_idmap_no_userns" | "idmap_mount_idmap_flag_no_userns" => {
            expect_tree_top(false)?;
            expect_tree_children_unmapped(false)
        }
        "idmap_mount_ridmap_flag_userns" => {
            expect_tree_top(true)?;
            expect_tree_children_recursive(true)
        }
        "idmap_mount_ridmap_flag_no_userns" => {
            expect_tree_top(false)?;
            expect_tree_children_recursive(false)
        }
        "idmap_mount_idmap_flag_implied_mapping_userns" => {
            expect_multi1("/tmp/mount-tree", &[(100, 211), (200, 222), (300, 233)])?;
            expect_tree_children_unmapped(true)
        }
        "idmap_mount_ridmap_flag_implied_mapping_userns" => {
            expect_multi1("/tmp/mount-tree", &[(100, 211), (200, 222), (300, 233)])?;
            expect_multi1(
                "/tmp/mount-tree/multi1",
                &[(100, 211), (101, 222), (102, 233)],
            )?;
            expect_multi1(
                "/tmp/mount-tree/multi2",
                &[(200, 211), (201, 222), (202, 233)],
            )
        }
        "idmap_mount_idmap_flag_implied_mapping_userns_join_userns" => {
            expect_multi1("/tmp/mount-tree", &[(100, 211), (200, 222), (300, 233)])?;
            expect_tree_children_unmapped(true)
        }
        _ => bail!("unknown idmap test case: {case}"),
    }
}

fn expect_ids(path: &str, expected_uid: u32, expected_gid: u32) -> Result<()> {
    let (actual_uid, actual_gid) = stat_ids(path)?;
    if (actual_uid, actual_gid) != (expected_uid, expected_gid) {
        bail!(
            "{path}: expected uid/gid {expected_uid}:{expected_gid}, got {actual_uid}:{actual_gid}"
        );
    }
    Ok(())
}

fn expect_mount_shared(path: &str) -> Result<()> {
    let mountinfo = fs::read_to_string("/proc/self/mountinfo")?;
    for line in mountinfo.lines() {
        let fields = line.split_whitespace().collect::<Vec<_>>();
        if fields.len() < 7 || fields[4] != path {
            continue;
        }
        let Some(separator) = fields.iter().position(|field| *field == "-") else {
            continue;
        };
        if fields[6..separator]
            .iter()
            .any(|field| field.starts_with("shared:"))
        {
            return Ok(());
        }
    }
    bail!("{path}: expected shared propagation in mountinfo")
}

fn expect_multi1(prefix: &str, expected: &[(u32, u32); 3]) -> Result<()> {
    expect_ids(&format!("{prefix}/foo.txt"), expected[0].0, expected[0].1)?;
    expect_ids(&format!("{prefix}/bar.txt"), expected[1].0, expected[1].1)?;
    expect_ids(&format!("{prefix}/baz.txt"), expected[2].0, expected[2].1)
}

fn expect_tree_children_recursive(userns: bool) -> Result<()> {
    if userns {
        expect_multi1(
            "/tmp/mount-tree/multi1",
            &[(1000, 1101), (1001, 2202), (1002, 3303)],
        )?;
        expect_multi1(
            "/tmp/mount-tree/multi2",
            &[(2000, 1101), (2001, 2202), (2002, 3303)],
        )
    } else {
        expect_multi1(
            "/tmp/mount-tree/multi1",
            &[(101000, 101101), (101001, 102202), (101002, 103303)],
        )?;
        expect_multi1(
            "/tmp/mount-tree/multi2",
            &[(102000, 101101), (102001, 102202), (102002, 103303)],
        )
    }
}

fn expect_tree_children_unmapped(userns: bool) -> Result<()> {
    if userns {
        let (uid, gid) = overflow_ids()?;
        for dir in ["multi1", "multi2"] {
            for file in ["foo.txt", "bar.txt", "baz.txt"] {
                expect_ids(&format!("/tmp/mount-tree/{dir}/{file}"), uid, gid)?;
            }
        }
        return Ok(());
    }

    expect_multi1(
        "/tmp/mount-tree/multi1",
        &[(100, 211), (101, 222), (102, 233)],
    )?;
    expect_multi1(
        "/tmp/mount-tree/multi2",
        &[(200, 211), (201, 222), (202, 233)],
    )
}

fn expect_tree_top(userns: bool) -> Result<()> {
    if userns {
        expect_ids("/tmp/mount-tree/foo.txt", 1000, 1101)?;
        expect_ids("/tmp/mount-tree/bar.txt", 2000, 2202)?;
        expect_ids("/tmp/mount-tree/baz.txt", 3000, 3303)
    } else {
        expect_ids("/tmp/mount-tree/foo.txt", 101000, 101101)?;
        expect_ids("/tmp/mount-tree/bar.txt", 102000, 102202)?;
        expect_ids("/tmp/mount-tree/baz.txt", 103000, 103303)
    }
}

fn overflow_ids() -> Result<(u32, u32)> {
    let uid = fs::read_to_string("/proc/sys/kernel/overflowuid")?
        .trim()
        .parse::<u32>()?;
    let gid = fs::read_to_string("/proc/sys/kernel/overflowgid")?
        .trim()
        .parse::<u32>()?;
    Ok((uid, gid))
}

fn stat_ids(path: &str) -> Result<(u32, u32)> {
    let metadata = fs::metadata(path)?;
    Ok((metadata.st_uid(), metadata.st_gid()))
}
