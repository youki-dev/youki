use std::collections::HashSet;
use std::path::Path;

use libc::IFNAMSIZ;
use nix::sys::stat::stat;
use oci_spec::runtime::{
    LinuxDeviceType, LinuxIOPriority, LinuxNamespaceType, LinuxResources, LinuxSchedulerPolicy,
    LinuxSeccompAction, Process, Scheduler, Spec, User,
};

use crate::container::mount_validation::validate_idmapped_mounts;
use crate::error::ErrInvalidSpec;
use crate::selinux::{self, SelinuxError};
use crate::utils::{is_in_new_userns, normalize_sysctl_name};

pub struct Validator;

impl Validator {
    pub fn validate_spec(spec: &Spec, is_rootless: bool) -> Result<(), ErrInvalidSpec> {
        Self::validate_namespace_types(spec)?;
        Self::validate_spec_for_uts_namespace(spec)?;
        Self::validate_spec_for_mnt_namespace(spec)?;
        Self::validate_spec_for_sysctl(spec)?;
        if let Some(process) = spec.process() {
            Self::validate_process(process)?;
        }
        Self::validate_spec_for_intel_rdt(spec)?;
        Self::validate_spec_for_time_namespace(spec)?;
        Self::validate_spec_for_seccomp(spec)?;
        if let Some(resources) = spec.linux().as_ref().and_then(|l| l.resources().as_ref()) {
            Self::validate_resources(resources)?;
        }
        if let Some(mounts) = spec.mounts() {
            Self::validate_spec_for_mount_options(mounts)?;
            validate_idmapped_mounts(mounts, spec.linux().as_ref(), is_rootless)?;
        }
        Self::validate_spec_for_net_devices(spec, is_rootless)?;
        Self::validate_spec_for_new_user_ns(spec, is_rootless)?;

        Ok(())
    }

    fn validate_namespace_types(spec: &Spec) -> Result<(), ErrInvalidSpec> {
        if let Some(namespaces) = spec.linux().as_ref().and_then(|l| l.namespaces().as_ref()) {
            let mut seen = HashSet::new();
            for namespace in namespaces {
                if !seen.insert(namespace.typ()) {
                    return Err(ErrInvalidSpec::DuplicateNamespace(namespace.typ()));
                }
            }
        }
        Ok(())
    }

    // https://elixir.bootlin.com/linux/v6.12/source/net/core/dev.c#L1066
    fn dev_valid_name(name: &str) -> bool {
        if name.is_empty() || name.len() >= IFNAMSIZ {
            return false;
        }
        if name.eq(".") || name.eq("..") {
            return false;
        }

        for c in name.chars() {
            if c == '/' || c == ':' || c.is_whitespace() {
                return false;
            }
        }

        true
    }

    /// Validates process-level fields shared by spec validation (`create`, `run`)
    /// and the `exec` path (including `--process` files).
    pub(crate) fn validate_process(process: &Process) -> Result<(), ErrInvalidSpec> {
        Self::validate_process_cwd(process)?;
        Self::validate_scheduler(process.scheduler().as_ref())?;
        Self::validate_io_priority(process.io_priority().as_ref())?;
        Self::validate_user(process.user())?;
        Self::validate_selinux_label(process.selinux_label().as_deref())?;
        Ok(())
    }

    /// A process label on a host without SELinux is an error, as in runc's validateProcessSpec.
    fn validate_selinux_label(label: Option<&str>) -> Result<(), ErrInvalidSpec> {
        if label.is_some_and(|l| !l.is_empty()) && !selinux::is_enabled() {
            return Err(SelinuxError::NotEnabled.into());
        }
        Ok(())
    }

    fn validate_process_cwd(process: &Process) -> Result<(), ErrInvalidSpec> {
        if !process.cwd().is_absolute() {
            return Err(ErrInvalidSpec::ProcessCwdNotAbsolute);
        }
        Ok(())
    }

    // check if given spec is valid for netDevices
    fn validate_spec_for_net_devices(spec: &Spec, is_rootless: bool) -> Result<(), ErrInvalidSpec> {
        let Some(devices) = spec.linux().as_ref().and_then(|l| l.net_devices().as_ref()) else {
            return Ok(());
        };

        if devices.is_empty() {
            return Ok(());
        }

        let has_net_namespace = spec
            .linux()
            .as_ref()
            .and_then(|l| l.namespaces().as_ref())
            .is_some_and(|namespaces| {
                namespaces
                    .iter()
                    .any(|ns| ns.typ() == LinuxNamespaceType::Network)
            });

        if !has_net_namespace {
            return Err(ErrInvalidSpec::NetDevicesNoNetNamespace);
        }

        if is_rootless {
            return Err(ErrInvalidSpec::NetDevicesRootlessNotSupported);
        }

        for (name, net_dev) in devices {
            if !Validator::dev_valid_name(name) {
                return Err(ErrInvalidSpec::NetDevicesInvalidDeviceName(
                    name.to_string(),
                ));
            }
            if let Some(dev_name) = net_dev.name() {
                if !Validator::dev_valid_name(dev_name) {
                    return Err(ErrInvalidSpec::NetDevicesInvalidDeviceName(
                        dev_name.to_string(),
                    ));
                }
            }
        }

        Ok(())
    }

    // Validates mount destinations and warns about deprecated relative paths.
    // Follows the OCI Runtime Spec requirement that mount destinations SHOULD be absolute.
    // Relative paths are deprecated but still accepted for backward compatibility.
    fn validate_spec_for_mount_options(
        mounts: &[oci_spec::runtime::Mount],
    ) -> Result<(), ErrInvalidSpec> {
        mounts
          .iter()
          .filter(|mount| !mount.destination().is_absolute())
          .for_each(|mount| {
              tracing::warn!(
                  "mount destination {:?} is not absolute. \
                  Relative paths are deprecated in OCI Runtime Spec and may not be supported in future versions. \
                  The path will be interpreted as relative to '/'.",
                  mount.destination()
              );
          });
        Ok(())
    }

    fn validate_spec_for_uts_namespace(spec: &Spec) -> Result<(), ErrInvalidSpec> {
        let has_uts_namespace = spec
            .linux()
            .as_ref()
            .and_then(|l| l.namespaces().as_ref())
            .is_some_and(|namespaces| {
                namespaces
                    .iter()
                    .any(|ns| ns.typ() == LinuxNamespaceType::Uts)
            });

        if !has_uts_namespace {
            if spec.hostname().is_some() {
                return Err(ErrInvalidSpec::HostnameWithoutUTS);
            }

            if spec.domainname().is_some() {
                return Err(ErrInvalidSpec::DomainnameWithoutUTS);
            }
        }

        Ok(())
    }

    // checks if given spec is valid for current user namespace setup
    fn validate_spec_for_new_user_ns(spec: &Spec, is_rootless: bool) -> Result<(), ErrInvalidSpec> {
        let has_user_namespace = spec
            .linux()
            .as_ref()
            .and_then(|l| l.namespaces().as_ref())
            .is_some_and(|namespaces| {
                namespaces
                    .iter()
                    .any(|ns| ns.typ() == LinuxNamespaceType::User)
            });

        if !has_user_namespace {
            let has_uid_mappings = spec
                .linux()
                .as_ref()
                .is_some_and(|l| l.uid_mappings().as_ref().is_some_and(|m| !m.is_empty()));
            let has_gid_mappings = spec
                .linux()
                .as_ref()
                .is_some_and(|l| l.gid_mappings().as_ref().is_some_and(|m| !m.is_empty()));

            if has_uid_mappings || has_gid_mappings {
                return Err(ErrInvalidSpec::UserMappingsWithoutNamespace);
            }
        }

        let in_user_ns = is_in_new_userns().map_err(ErrInvalidSpec::IO)?;
        // In case of rootless, there are 2 possible cases :
        // we have a new user ns specified in the spec
        // or the youki is launched in a new user ns (this is how podman does it)
        // So here, we check if rootless is required,
        // but we are neither in a new user ns nor a new user ns is specified in spec
        // then it is an error
        if is_rootless && !in_user_ns && !has_user_namespace {
            return Err(ErrInvalidSpec::NoUserNamespace);
        }

        Ok(())
    }

    fn validate_spec_for_mnt_namespace(spec: &Spec) -> Result<(), ErrInvalidSpec> {
        let has_mnt_namespace = spec
            .linux()
            .as_ref()
            .and_then(|l| l.namespaces().as_ref())
            .is_some_and(|namespaces| {
                namespaces
                    .iter()
                    .any(|ns| ns.typ() == LinuxNamespaceType::Mount)
            });

        if !has_mnt_namespace {
            let has_masked_paths = spec
                .linux()
                .as_ref()
                .is_some_and(|l| l.masked_paths().as_ref().is_some_and(|m| !m.is_empty()));
            let has_readonly_paths = spec
                .linux()
                .as_ref()
                .is_some_and(|l| l.readonly_paths().as_ref().is_some_and(|m| !m.is_empty()));

            if has_masked_paths || has_readonly_paths {
                return Err(ErrInvalidSpec::SysEntriesWithoutMntNamespace);
            }

            if spec
                .linux()
                .as_ref()
                .is_some_and(|l| l.rootfs_propagation().is_some())
            {
                return Err(ErrInvalidSpec::RootfsPropagationWithoutMntNamespace);
            }
        }

        Ok(())
    }

    fn validate_spec_for_sysctl(spec: &Spec) -> Result<(), ErrInvalidSpec> {
        fn is_host_net_ns(path: &Path) -> Result<bool, nix::Error> {
            let current_netns = "/proc/self/ns/net";

            let host_stat = stat(current_netns)?;
            let target_stat = stat(path)?;

            Ok(host_stat.st_dev == target_stat.st_dev && host_stat.st_ino == target_stat.st_ino)
        }

        if let Some(linux) = spec.linux() {
            if let Some(sysctls) = linux.sysctl() {
                let has_ipc = linux
                    .namespaces()
                    .as_ref()
                    .is_some_and(|ns| ns.iter().any(|n| n.typ() == LinuxNamespaceType::Ipc));
                let has_uts = linux
                    .namespaces()
                    .as_ref()
                    .is_some_and(|ns| ns.iter().any(|n| n.typ() == LinuxNamespaceType::Uts));
                let has_user = linux
                    .namespaces()
                    .as_ref()
                    .is_some_and(|ns| ns.iter().any(|n| n.typ() == LinuxNamespaceType::User));

                let mut valid_ipc_sysctls = HashSet::with_capacity(8);
                valid_ipc_sysctls.insert("kernel.msgmax");
                valid_ipc_sysctls.insert("kernel.msgmnb");
                valid_ipc_sysctls.insert("kernel.msgmni");
                valid_ipc_sysctls.insert("kernel.sem");
                valid_ipc_sysctls.insert("kernel.shmall");
                valid_ipc_sysctls.insert("kernel.shmmax");
                valid_ipc_sysctls.insert("kernel.shmmni");
                valid_ipc_sysctls.insert("kernel.shm_rmid_forced");

                let mut is_host_net_cache: Option<bool> = None;
                let namespaces = linux.namespaces().as_ref();

                for key in sysctls.keys() {
                    // Otherwise a name such as net/../kernel/sysrq passes the
                    // net. check below but writes a sysctl outside the netns.
                    if normalize_sysctl_name(key, '/')
                        .split('/')
                        .any(|c| c.is_empty() || c == "." || c == "..")
                    {
                        return Err(ErrInvalidSpec::SysctlInvalidName(key.clone()));
                    }
                    let s = normalize_sysctl_name(key, '.');
                    if valid_ipc_sysctls.contains(&s.as_str()) || s.starts_with("fs.mqueue.") {
                        if !has_ipc {
                            return Err(ErrInvalidSpec::SysctlNotAllowedInHostIpc(s));
                        }
                        continue;
                    }

                    if s.starts_with("net.") {
                        let is_host_net = if let Some(cached_result) = is_host_net_cache {
                            cached_result
                        } else {
                            let computed_result = match namespaces.and_then(|ns| {
                                ns.iter().find(|n| n.typ() == LinuxNamespaceType::Network)
                            }) {
                                // No NEWNET namespace means it uses the host's
                                None => true,
                                Some(ns) => match ns.path() {
                                    // No path means a completely fresh, isolated namespace is being created
                                    None => false,
                                    // Empty string is effectively the same as None
                                    Some(path) if path.as_os_str().is_empty() => false,
                                    // A path is provided; we must verify it isn't the host's network namespace
                                    Some(path) => is_host_net_ns(path).map_err(|e| {
                                        ErrInvalidSpec::InvalidNetNsPath(e.to_string())
                                    })?,
                                },
                            };
                            is_host_net_cache = Some(computed_result);
                            computed_result
                        };

                        if is_host_net {
                            return Err(ErrInvalidSpec::SysctlNotAllowedInHostNet(s));
                        }
                        continue;
                    }

                    if has_uts {
                        match s.as_str() {
                            "kernel.domainname" => continue,
                            "kernel.hostname" => {
                                // hostname is supported via an explicit OCI field, so it is denied here
                                return Err(ErrInvalidSpec::SysctlConflictsWithOci(
                                    s,
                                    "hostname".to_string(),
                                ));
                            }
                            _ => {}
                        }
                    }

                    if s.starts_with("user.") {
                        if !has_user {
                            return Err(ErrInvalidSpec::SysctlNotAllowedInHostUser(s));
                        }
                        continue;
                    }

                    return Err(ErrInvalidSpec::SysctlNotInSeparateNamespace(s));
                }
            }
        }

        Ok(())
    }

    fn validate_scheduler(scheduler: Option<&Scheduler>) -> Result<(), ErrInvalidSpec> {
        // https://man7.org/linux/man-pages/man2/sched_setattr.2.html#top_of_page
        if let Some(scheduler) = scheduler {
            let policy = scheduler.policy();

            if *policy == LinuxSchedulerPolicy::SchedOther
                || *policy == LinuxSchedulerPolicy::SchedBatch
            {
                if let Some(nice) = scheduler.nice() {
                    if !(-20..=19).contains(nice) {
                        return Err(ErrInvalidSpec::Scheduler(format!(
                            "invalid scheduler.nice: '{}', must be within -20 to 19",
                            nice
                        )));
                    }
                }
            }

            if let Some(priority) = scheduler.priority() {
                if *priority != 0
                    && *policy != LinuxSchedulerPolicy::SchedFifo
                    && *policy != LinuxSchedulerPolicy::SchedRr
                {
                    return Err(ErrInvalidSpec::Scheduler(
                        "scheduler.priority can only be specified for SchedFIFO or SchedRR policy"
                            .to_string(),
                    ));
                }
            }

            if *policy != LinuxSchedulerPolicy::SchedDeadline
                && (scheduler.runtime().is_some_and(|r| r != 0)
                    || scheduler.deadline().is_some_and(|d| d != 0)
                    || scheduler.period().is_some_and(|p| p != 0))
            {
                return Err(ErrInvalidSpec::Scheduler(
                    "scheduler runtime/deadline/period can only be specified for SchedDeadline policy"
                        .to_string(),
                ));
            }
        }

        Ok(())
    }

    fn validate_io_priority(io_priority: Option<&LinuxIOPriority>) -> Result<(), ErrInvalidSpec> {
        if let Some(io_priority) = io_priority {
            let priority = io_priority.priority();

            if !(0..=7).contains(&priority) {
                return Err(ErrInvalidSpec::IoPriority);
            }
        }

        Ok(())
    }

    /// Rejects a uid or gid of 4294967295, i.e. (uid_t)-1 / (gid_t)-1, which
    /// setresuid(2) / setresgid(2) read as "leave the id unchanged" while
    /// reporting success, so it can never name a real user or group. Shared by
    /// spec validation (create, run) and the exec path, whose --user / --process
    /// ids are applied after the validator runs; set_id is the common backstop.
    fn validate_user(user: &User) -> Result<(), ErrInvalidSpec> {
        if user.uid() == u32::MAX {
            return Err(ErrInvalidSpec::InvalidUserId("uid", user.uid()));
        }
        if user.gid() == u32::MAX {
            return Err(ErrInvalidSpec::InvalidUserId("gid", user.gid()));
        }
        Ok(())
    }

    fn validate_spec_for_intel_rdt(spec: &Spec) -> Result<(), ErrInvalidSpec> {
        if let Some(linux) = spec.linux() {
            if let Some(intel_rdt) = linux.intel_rdt() {
                if let Some(clos_id) = intel_rdt.clos_id() {
                    if clos_id == "."
                        || clos_id == ".."
                        || (clos_id.len() > 1 && clos_id.contains('/'))
                    {
                        return Err(ErrInvalidSpec::InvalidIntelRdtClosId);
                    }
                }
            }
        }

        Ok(())
    }

    // Validates time namespace configuration. Rejects two invalid combinations
    // when time_offsets is set:
    //   (1) no time namespace in the spec -- nothing for the offsets to apply to
    //   (2) time namespace has a path -- joining an existing NS, whose offsets are
    //       already fixed and cannot be rewritten
    fn validate_spec_for_time_namespace(spec: &Spec) -> Result<(), ErrInvalidSpec> {
        if let Some(linux) = spec.linux()
            && linux.time_offsets().is_some()
        {
            let time_ns = linux
                .namespaces()
                .as_ref()
                .and_then(|nss| nss.iter().find(|ns| ns.typ() == LinuxNamespaceType::Time))
                .ok_or(ErrInvalidSpec::TimeNamespace)?;
            if time_ns.path().is_some() {
                return Err(ErrInvalidSpec::TimeOffsetsWithPath);
            }
        }
        Ok(())
    }

    // The runtime spec only allows defaultErrnoRet and errnoRet with an action
    // that supports an errno, and says the runtime must fail otherwise. Every
    // rule is checked, including one that is later skipped because it has the
    // default action.
    fn validate_spec_for_seccomp(spec: &Spec) -> Result<(), ErrInvalidSpec> {
        let Some(seccomp) = spec.linux().as_ref().and_then(|l| l.seccomp().as_ref()) else {
            return Ok(());
        };
        let supports_errno = |action| {
            matches!(
                action,
                LinuxSeccompAction::ScmpActErrno | LinuxSeccompAction::ScmpActTrace
            )
        };

        if seccomp.default_errno_ret().is_some() && !supports_errno(seccomp.default_action()) {
            return Err(ErrInvalidSpec::SeccompErrnoRet(
                "defaultErrnoRet".to_string(),
            ));
        }
        if seccomp.listener_metadata().is_some() && seccomp.listener_path().is_none() {
            return Err(ErrInvalidSpec::SeccompListenerMetadataWithoutPath);
        }
        for syscall in seccomp.syscalls().iter().flatten() {
            if syscall.names().is_empty() {
                return Err(ErrInvalidSpec::SeccompEmptySyscallNames);
            }
            if syscall.errno_ret().is_some() && !supports_errno(syscall.action()) {
                return Err(ErrInvalidSpec::SeccompErrnoRet(format!(
                    "errnoRet of syscall {:?}",
                    syscall.names().join(",")
                )));
            }
        }

        Ok(())
    }

    /// Checks `linux.resources`. Called for the spec on create and for the
    /// resources passed to update.
    pub fn validate_resources(resources: &LinuxResources) -> Result<(), ErrInvalidSpec> {
        Self::validate_device_cgroup_rules(resources)
    }

    // The runtime spec only allows 'a', 'c' and 'b' in linux.resources.devices.
    // 'u' and 'p' are only valid in linux.devices, and the device cgroup has no
    // way to enforce them. runc rejects them the same way in specconv.
    fn validate_device_cgroup_rules(resources: &LinuxResources) -> Result<(), ErrInvalidSpec> {
        for rule in resources.devices().iter().flatten() {
            let typ = rule.typ().unwrap_or_default();
            if matches!(typ, LinuxDeviceType::U | LinuxDeviceType::P) {
                return Err(ErrInvalidSpec::InvalidCgroupDeviceType(typ));
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::path::PathBuf;

    use nix::unistd::{Gid, Uid};
    use oci_spec::runtime::{
        IOPriorityClass, LinuxBuilder, LinuxDeviceCgroupBuilder, LinuxIOPriorityBuilder,
        LinuxIdMappingBuilder, LinuxIntelRdtBuilder, LinuxNamespaceBuilder, LinuxNetDevice,
        LinuxSeccompBuilder, LinuxSyscallBuilder, ProcessBuilder, SchedulerBuilder, SpecBuilder,
        UserBuilder,
    };
    use serial_test::serial;

    use super::*;
    use crate::syscall::syscall::create_syscall;
    use crate::test_utils;
    use crate::utils::rootless_required;

    #[test]
    fn test_reject_duplicate_namespace_types() {
        for typ in [
            LinuxNamespaceType::Mount,
            LinuxNamespaceType::Pid,
            LinuxNamespaceType::Network,
            LinuxNamespaceType::Ipc,
            LinuxNamespaceType::Uts,
            LinuxNamespaceType::User,
            LinuxNamespaceType::Cgroup,
            LinuxNamespaceType::Time,
        ] {
            for path in [None, Some("/proc/self/ns/example")] {
                let first = LinuxNamespaceBuilder::default().typ(typ).build().unwrap();
                let mut duplicate = first.clone();
                duplicate.set_path(path.map(PathBuf::from));
                let spec = serde_json::from_value(serde_json::json!({
                    "ociVersion": "1.0.2",
                    "linux": { "namespaces": [first, duplicate] }
                }))
                .unwrap();
                let error = Validator::validate_spec(&spec, false).unwrap_err();
                assert!(matches!(error, ErrInvalidSpec::DuplicateNamespace(found) if found == typ));
            }
        }
    }

    #[test]
    fn test_accept_unique_or_missing_namespace_types() {
        for linux in [
            serde_json::Value::Null,
            serde_json::json!({}),
            serde_json::json!({ "namespaces": [] }),
            serde_json::json!({ "namespaces": [{ "type": "ipc" }, { "type": "uts" }] }),
        ] {
            let spec = serde_json::from_value(serde_json::json!({
                "ociVersion": "1.0.2",
                "linux": linux
            }))
            .unwrap();
            Validator::validate_spec(&spec, false).unwrap();
        }
    }

    #[test]
    fn test_validate_spec_for_uts_namespace() {
        let spec_no_uts_with_hostname = SpecBuilder::default()
            .hostname("some-host")
            .linux(LinuxBuilder::default().namespaces(vec![]).build().unwrap())
            .build()
            .unwrap();
        assert!(matches!(
            Validator::validate_spec_for_uts_namespace(&spec_no_uts_with_hostname).unwrap_err(),
            ErrInvalidSpec::HostnameWithoutUTS
        ));

        let mut spec_no_uts_with_domainname = SpecBuilder::default()
            .domainname("some-domain")
            .linux(LinuxBuilder::default().namespaces(vec![]).build().unwrap())
            .build()
            .unwrap();
        spec_no_uts_with_domainname.set_hostname(None);
        assert!(matches!(
            Validator::validate_spec_for_uts_namespace(&spec_no_uts_with_domainname).unwrap_err(),
            ErrInvalidSpec::DomainnameWithoutUTS
        ));

        let spec_with_uts_and_host_domain_names = SpecBuilder::default()
            .hostname("my-host")
            .domainname("my-domain")
            .linux(
                LinuxBuilder::default()
                    .namespaces(vec![
                        LinuxNamespaceBuilder::default()
                            .typ(LinuxNamespaceType::Uts)
                            .build()
                            .unwrap(),
                    ])
                    .build()
                    .unwrap(),
            )
            .build()
            .unwrap();
        assert!(
            Validator::validate_spec_for_uts_namespace(&spec_with_uts_and_host_domain_names)
                .is_ok()
        );

        let spec_no_uts_no_host_domain_names = SpecBuilder::default()
            .linux(LinuxBuilder::default().build().unwrap())
            .build()
            .unwrap();
        assert!(
            Validator::validate_spec_for_uts_namespace(&spec_no_uts_no_host_domain_names).is_ok()
        );
    }

    #[test]
    fn test_validate_user_ns_mappings() {
        let spec_with_mappings_no_ns = SpecBuilder::default()
            .linux(
                LinuxBuilder::default()
                    .namespaces(vec![])
                    .uid_mappings(vec![
                        LinuxIdMappingBuilder::default()
                            .container_id(0_u32)
                            .host_id(1000_u32)
                            .size(1_u32)
                            .build()
                            .unwrap(),
                    ])
                    .build()
                    .unwrap(),
            )
            .build()
            .unwrap();
        let syscall = create_syscall();
        assert!(matches!(
            Validator::validate_spec_for_new_user_ns(
                &spec_with_mappings_no_ns,
                rootless_required(&*syscall).unwrap(),
            )
            .unwrap_err(),
            ErrInvalidSpec::UserMappingsWithoutNamespace
        ));
    }

    // the following test is marked as serial because
    // we are doing unshare of user ns and fork, so better to run in serial,
    #[test]
    #[serial]
    fn test_userns_spec_validation() -> Result<(), test_utils::TestError> {
        use nix::sched::{CloneFlags, unshare};
        let syscall = create_syscall();
        // default rootful spec
        let rootful_spec = Spec::default();
        // as we are not in a user ns, and spec does not have user ns
        // we should get error here
        assert!(
            Validator::validate_spec_for_new_user_ns(
                &rootful_spec,
                rootless_required(&*syscall).unwrap(),
            )
            .is_err()
        );

        let rootless_spec = Spec::rootless(1000, 1000);
        // because the spec contains user ns info, we should not get error
        assert!(
            Validator::validate_spec_for_new_user_ns(
                &rootless_spec,
                rootless_required(&*syscall).unwrap(),
            )
            .is_ok()
        );

        test_utils::test_in_child_process(|| {
            unshare(CloneFlags::CLONE_NEWUSER).unwrap();
            // here we are in a new user namespace
            let rootful_spec = Spec::default();
            let syscall = create_syscall();
            // because we are already in a new user ns, it is fine if spec
            // does not have user ns, and because the test is running as
            // non root
            assert!(
                Validator::validate_spec_for_new_user_ns(
                    &rootful_spec,
                    rootless_required(&*syscall).unwrap(),
                )
                .is_ok()
            );

            let rootless_spec = Spec::rootless(1000, 1000);
            // following should succeed irrespective if we're in user ns or not
            assert!(
                Validator::validate_spec_for_new_user_ns(
                    &rootless_spec,
                    rootless_required(&*syscall).unwrap(),
                )
                .is_ok()
            );
            Ok(())
        })
    }

    #[test]
    fn test_validate_spec_for_mnt_namespace() {
        let spec_no_mnt_with_masked = SpecBuilder::default()
            .linux(
                LinuxBuilder::default()
                    .namespaces(vec![])
                    .masked_paths(vec!["/proc/keys".to_string()])
                    .build()
                    .unwrap(),
            )
            .build()
            .unwrap();
        assert!(matches!(
            Validator::validate_spec_for_mnt_namespace(&spec_no_mnt_with_masked).unwrap_err(),
            ErrInvalidSpec::SysEntriesWithoutMntNamespace
        ));

        let spec_no_mnt_with_readonly = SpecBuilder::default()
            .linux(
                LinuxBuilder::default()
                    .namespaces(vec![])
                    .readonly_paths(vec!["/proc/sys".to_string()])
                    .build()
                    .unwrap(),
            )
            .build()
            .unwrap();
        assert!(matches!(
            Validator::validate_spec_for_mnt_namespace(&spec_no_mnt_with_readonly).unwrap_err(),
            ErrInvalidSpec::SysEntriesWithoutMntNamespace
        ));

        let spec_with_mnt_and_masked = SpecBuilder::default()
            .linux(
                LinuxBuilder::default()
                    .namespaces(vec![
                        LinuxNamespaceBuilder::default()
                            .typ(LinuxNamespaceType::Mount)
                            .build()
                            .unwrap(),
                    ])
                    .masked_paths(vec!["/proc/keys".to_string()])
                    .build()
                    .unwrap(),
            )
            .build()
            .unwrap();
        assert!(Validator::validate_spec_for_mnt_namespace(&spec_with_mnt_and_masked).is_ok());

        let spec_with_mnt_and_readonly = SpecBuilder::default()
            .linux(
                LinuxBuilder::default()
                    .namespaces(vec![
                        LinuxNamespaceBuilder::default()
                            .typ(LinuxNamespaceType::Mount)
                            .build()
                            .unwrap(),
                    ])
                    .readonly_paths(vec!["/proc/sys".to_string()])
                    .build()
                    .unwrap(),
            )
            .build()
            .unwrap();
        assert!(Validator::validate_spec_for_mnt_namespace(&spec_with_mnt_and_readonly).is_ok());

        let spec_no_mnt_with_slave = SpecBuilder::default()
            .linux(
                LinuxBuilder::default()
                    .namespaces(vec![])
                    .masked_paths(vec![])
                    .readonly_paths(vec![])
                    .rootfs_propagation("slave")
                    .build()
                    .unwrap(),
            )
            .build()
            .unwrap();
        assert!(matches!(
            Validator::validate_spec_for_mnt_namespace(&spec_no_mnt_with_slave).unwrap_err(),
            ErrInvalidSpec::RootfsPropagationWithoutMntNamespace
        ));

        let spec_with_mnt_and_slave = SpecBuilder::default()
            .linux(
                LinuxBuilder::default()
                    .namespaces(vec![
                        LinuxNamespaceBuilder::default()
                            .typ(LinuxNamespaceType::Mount)
                            .build()
                            .unwrap(),
                    ])
                    .rootfs_propagation("slave")
                    .build()
                    .unwrap(),
            )
            .build()
            .unwrap();
        assert!(Validator::validate_spec_for_mnt_namespace(&spec_with_mnt_and_slave).is_ok());
    }

    #[test]
    fn test_validate_spec_for_sysctl() {
        use std::collections::HashMap;

        let mut sysctl_ipc = HashMap::new();
        sysctl_ipc.insert("fs.mqueue.msg_max".to_string(), "10".to_string());

        let spec_no_ipc = SpecBuilder::default()
            .linux(
                LinuxBuilder::default()
                    .namespaces(vec![])
                    .sysctl(sysctl_ipc)
                    .build()
                    .unwrap(),
            )
            .build()
            .unwrap();

        assert!(matches!(
            Validator::validate_spec_for_sysctl(&spec_no_ipc).unwrap_err(),
            ErrInvalidSpec::SysctlNotAllowedInHostIpc(_)
        ));

        let mut sysctl_net = HashMap::new();
        sysctl_net.insert("net.ipv4.ip_forward".to_string(), "1".to_string());

        let spec_no_net = SpecBuilder::default()
            .linux(
                LinuxBuilder::default()
                    .namespaces(vec![])
                    .sysctl(sysctl_net)
                    .build()
                    .unwrap(),
            )
            .build()
            .unwrap();

        assert!(matches!(
            Validator::validate_spec_for_sysctl(&spec_no_net).unwrap_err(),
            ErrInvalidSpec::SysctlNotAllowedInHostNet(_)
        ));

        let mut sysctl_uts_conflict = HashMap::new();
        sysctl_uts_conflict.insert("kernel.hostname".to_string(), "bad-host".to_string());

        let spec_uts_conflict = SpecBuilder::default()
            .linux(
                LinuxBuilder::default()
                    .namespaces(vec![
                        LinuxNamespaceBuilder::default()
                            .typ(LinuxNamespaceType::Uts)
                            .build()
                            .unwrap(),
                    ])
                    .sysctl(sysctl_uts_conflict)
                    .build()
                    .unwrap(),
            )
            .build()
            .unwrap();

        assert!(matches!(
            Validator::validate_spec_for_sysctl(&spec_uts_conflict).unwrap_err(),
            ErrInvalidSpec::SysctlConflictsWithOci(_, _)
        ));

        let spec_with_net_sysctl = |name: &str| {
            SpecBuilder::default()
                .linux(
                    LinuxBuilder::default()
                        .namespaces(vec![
                            LinuxNamespaceBuilder::default()
                                .typ(LinuxNamespaceType::Network)
                                .build()
                                .unwrap(),
                        ])
                        .sysctl(HashMap::from([(name.to_string(), "1".to_string())]))
                        .build()
                        .unwrap(),
                )
                .build()
                .unwrap()
        };
        for name in [
            "net.ipv4.conf.eth0/100.rp_filter",
            "net/ipv4/conf/eth0.100/rp_filter",
        ] {
            assert!(
                Validator::validate_spec_for_sysctl(&spec_with_net_sysctl(name)).is_ok(),
                "{name}"
            );
        }
        for name in [
            "net/../kernel/sysrq",
            "net...kernel.sysrq",
            "net.ipv4..ip_forward",
            "/net/ipv4/ip_forward",
            "net/ipv4/ip_forward/",
        ] {
            assert!(
                matches!(
                    Validator::validate_spec_for_sysctl(&spec_with_net_sysctl(name)).unwrap_err(),
                    ErrInvalidSpec::SysctlInvalidName(_)
                ),
                "{name}"
            );
        }
    }

    #[test]
    fn test_validate_spec_for_scheduler() {
        let build_process = |scheduler| {
            ProcessBuilder::default()
                .scheduler(scheduler)
                .build()
                .unwrap()
        };

        let process = build_process(
            SchedulerBuilder::default()
                .policy(LinuxSchedulerPolicy::SchedOther)
                .nice(0)
                .build()
                .unwrap(),
        );
        assert!(Validator::validate_process(&process).is_ok());

        let process = build_process(
            SchedulerBuilder::default()
                .policy(LinuxSchedulerPolicy::SchedBatch)
                .nice(19)
                .build()
                .unwrap(),
        );
        assert!(Validator::validate_process(&process).is_ok());

        let process = build_process(
            SchedulerBuilder::default()
                .policy(LinuxSchedulerPolicy::SchedOther)
                .nice(20)
                .build()
                .unwrap(),
        );
        assert!(Validator::validate_process(&process).is_err());

        let process = build_process(
            SchedulerBuilder::default()
                .policy(LinuxSchedulerPolicy::SchedBatch)
                .nice(-21)
                .build()
                .unwrap(),
        );
        assert!(Validator::validate_process(&process).is_err());

        let process = build_process(
            SchedulerBuilder::default()
                .policy(LinuxSchedulerPolicy::SchedFifo)
                .priority(99)
                .build()
                .unwrap(),
        );
        assert!(Validator::validate_process(&process).is_ok());

        let process = build_process(
            SchedulerBuilder::default()
                .policy(LinuxSchedulerPolicy::SchedRr)
                .priority(1)
                .build()
                .unwrap(),
        );
        assert!(Validator::validate_process(&process).is_ok());

        let process = build_process(
            SchedulerBuilder::default()
                .policy(LinuxSchedulerPolicy::SchedOther)
                .priority(0)
                .build()
                .unwrap(),
        );
        assert!(Validator::validate_process(&process).is_ok());

        let process = build_process(
            SchedulerBuilder::default()
                .policy(LinuxSchedulerPolicy::SchedOther)
                .priority(1)
                .build()
                .unwrap(),
        );
        assert!(Validator::validate_process(&process).is_err());

        let process = build_process(
            SchedulerBuilder::default()
                .policy(LinuxSchedulerPolicy::SchedIso)
                .priority(10)
                .build()
                .unwrap(),
        );
        assert!(Validator::validate_process(&process).is_err());

        let process = build_process(
            SchedulerBuilder::default()
                .policy(LinuxSchedulerPolicy::SchedDeadline)
                .runtime(100_u64)
                .deadline(200_u64)
                .period(300_u64)
                .build()
                .unwrap(),
        );
        assert!(Validator::validate_process(&process).is_ok());

        let process = build_process(
            SchedulerBuilder::default()
                .policy(LinuxSchedulerPolicy::SchedOther)
                .runtime(0_u64)
                .build()
                .unwrap(),
        );
        assert!(Validator::validate_process(&process).is_ok());

        let process = build_process(
            SchedulerBuilder::default()
                .policy(LinuxSchedulerPolicy::SchedFifo)
                .runtime(100_u64)
                .build()
                .unwrap(),
        );
        assert!(Validator::validate_process(&process).is_err());

        let process = build_process(
            SchedulerBuilder::default()
                .policy(LinuxSchedulerPolicy::SchedOther)
                .deadline(200_u64)
                .build()
                .unwrap(),
        );
        assert!(Validator::validate_process(&process).is_err());
    }

    #[test]
    fn test_validate_spec_for_io_priority() {
        let build_process = |io_priority| {
            ProcessBuilder::default()
                .io_priority(io_priority)
                .build()
                .unwrap()
        };

        let valid = build_process(
            LinuxIOPriorityBuilder::default()
                .class(IOPriorityClass::IoprioClassBe)
                .priority(4)
                .build()
                .unwrap(),
        );
        assert!(Validator::validate_process(&valid).is_ok());

        let invalid = build_process(
            LinuxIOPriorityBuilder::default()
                .class(IOPriorityClass::IoprioClassRt)
                .priority(8)
                .build()
                .unwrap(),
        );
        assert!(matches!(
            Validator::validate_process(&invalid).unwrap_err(),
            ErrInvalidSpec::IoPriority
        ));

        let low = build_process(
            LinuxIOPriorityBuilder::default()
                .class(IOPriorityClass::IoprioClassIdle)
                .priority(0)
                .build()
                .unwrap(),
        );
        assert!(Validator::validate_process(&low).is_ok());

        let edge = build_process(
            LinuxIOPriorityBuilder::default()
                .class(IOPriorityClass::IoprioClassRt)
                .priority(7)
                .build()
                .unwrap(),
        );
        assert!(Validator::validate_process(&edge).is_ok());
    }

    #[test]
    fn test_validate_user() {
        let user = |uid: u32, gid: u32| UserBuilder::default().uid(uid).gid(gid).build().unwrap();

        assert!(Validator::validate_user(&user(0, 0)).is_ok());
        assert!(Validator::validate_user(&user(1000, 1000)).is_ok());

        assert!(matches!(
            Validator::validate_user(&user(u32::MAX, 0)).unwrap_err(),
            ErrInvalidSpec::InvalidUserId("uid", v) if v == u32::MAX
        ));
        assert!(matches!(
            Validator::validate_user(&user(0, u32::MAX)).unwrap_err(),
            ErrInvalidSpec::InvalidUserId("gid", v) if v == u32::MAX
        ));
    }

    #[test]
    fn test_validate_spec_for_intel_rdt() {
        let intel_rdt_traversal_dotdot = LinuxIntelRdtBuilder::default()
            .clos_id("../escape")
            .build()
            .unwrap();
        let spec_traversal_dotdot = SpecBuilder::default()
            .linux(
                LinuxBuilder::default()
                    .intel_rdt(intel_rdt_traversal_dotdot)
                    .build()
                    .unwrap(),
            )
            .build()
            .unwrap();
        assert!(matches!(
            Validator::validate_spec_for_intel_rdt(&spec_traversal_dotdot).unwrap_err(),
            ErrInvalidSpec::InvalidIntelRdtClosId
        ));

        let intel_rdt_traversal_slash = LinuxIntelRdtBuilder::default()
            .clos_id("/absolute/path")
            .build()
            .unwrap();
        let spec_traversal_slash = SpecBuilder::default()
            .linux(
                LinuxBuilder::default()
                    .intel_rdt(intel_rdt_traversal_slash)
                    .build()
                    .unwrap(),
            )
            .build()
            .unwrap();
        assert!(matches!(
            Validator::validate_spec_for_intel_rdt(&spec_traversal_slash).unwrap_err(),
            ErrInvalidSpec::InvalidIntelRdtClosId
        ));

        let intel_rdt_valid_id = LinuxIntelRdtBuilder::default()
            .clos_id("valid-clos-id-123")
            .build()
            .unwrap();
        let spec_valid_id = SpecBuilder::default()
            .linux(
                LinuxBuilder::default()
                    .intel_rdt(intel_rdt_valid_id)
                    .build()
                    .unwrap(),
            )
            .build()
            .unwrap();
        assert!(Validator::validate_spec_for_intel_rdt(&spec_valid_id).is_ok());

        let intel_rdt_traversal_dot = LinuxIntelRdtBuilder::default()
            .clos_id(".")
            .build()
            .unwrap();
        let spec_traversal_dot = SpecBuilder::default()
            .linux(
                LinuxBuilder::default()
                    .intel_rdt(intel_rdt_traversal_dot)
                    .build()
                    .unwrap(),
            )
            .build()
            .unwrap();
        assert!(matches!(
            Validator::validate_spec_for_intel_rdt(&spec_traversal_dot).unwrap_err(),
            ErrInvalidSpec::InvalidIntelRdtClosId
        ));

        let intel_rdt_traversal_nested = LinuxIntelRdtBuilder::default()
            .clos_id("some/path")
            .build()
            .unwrap();
        let spec_traversal_nested = SpecBuilder::default()
            .linux(
                LinuxBuilder::default()
                    .intel_rdt(intel_rdt_traversal_nested)
                    .build()
                    .unwrap(),
            )
            .build()
            .unwrap();
        assert!(matches!(
            Validator::validate_spec_for_intel_rdt(&spec_traversal_nested).unwrap_err(),
            ErrInvalidSpec::InvalidIntelRdtClosId
        ));

        let intel_rdt_traversal_trailing = LinuxIntelRdtBuilder::default()
            .clos_id("clos_id/")
            .build()
            .unwrap();
        let spec_traversal_trailing = SpecBuilder::default()
            .linux(
                LinuxBuilder::default()
                    .intel_rdt(intel_rdt_traversal_trailing)
                    .build()
                    .unwrap(),
            )
            .build()
            .unwrap();
        assert!(matches!(
            Validator::validate_spec_for_intel_rdt(&spec_traversal_trailing).unwrap_err(),
            ErrInvalidSpec::InvalidIntelRdtClosId
        ));
    }

    fn timens_offsets() -> std::collections::HashMap<String, oci_spec::runtime::LinuxTimeOffset> {
        [(
            "monotonic".to_string(),
            oci_spec::runtime::LinuxTimeOffset::default(),
        )]
        .into_iter()
        .collect()
    }

    #[test]
    fn test_validate_spec_for_time_namespace_error() {
        let offsets = timens_offsets();

        // offsets set but no time namespace -> TimeNamespace
        let spec_offsets_without_ns = SpecBuilder::default()
            .linux(
                LinuxBuilder::default()
                    .namespaces(vec![])
                    .time_offsets(offsets.clone())
                    .build()
                    .unwrap(),
            )
            .build()
            .unwrap();
        assert!(matches!(
            Validator::validate_spec_for_time_namespace(&spec_offsets_without_ns).unwrap_err(),
            ErrInvalidSpec::TimeNamespace
        ));

        // offsets set and the time namespace joins an existing one (has a path) -> TimeOffsetsWithPath
        let spec_offsets_with_path = SpecBuilder::default()
            .linux(
                LinuxBuilder::default()
                    .namespaces(vec![
                        LinuxNamespaceBuilder::default()
                            .typ(LinuxNamespaceType::Time)
                            .path("/proc/1/ns/time")
                            .build()
                            .unwrap(),
                    ])
                    .time_offsets(offsets)
                    .build()
                    .unwrap(),
            )
            .build()
            .unwrap();
        assert!(matches!(
            Validator::validate_spec_for_time_namespace(&spec_offsets_with_path).unwrap_err(),
            ErrInvalidSpec::TimeOffsetsWithPath
        ));
    }

    #[test]
    fn test_validate_spec_for_time_namespace_success() {
        let offsets = timens_offsets();

        // offsets set with a new time namespace (no path) -> Ok
        let spec_valid = SpecBuilder::default()
            .linux(
                LinuxBuilder::default()
                    .namespaces(vec![
                        LinuxNamespaceBuilder::default()
                            .typ(LinuxNamespaceType::Time)
                            .build()
                            .unwrap(),
                    ])
                    .time_offsets(offsets)
                    .build()
                    .unwrap(),
            )
            .build()
            .unwrap();
        assert!(Validator::validate_spec_for_time_namespace(&spec_valid).is_ok());

        // no offsets at all -> Ok (nothing to validate)
        let spec_no_offsets = SpecBuilder::default()
            .linux(LinuxBuilder::default().namespaces(vec![]).build().unwrap())
            .build()
            .unwrap();
        assert!(Validator::validate_spec_for_time_namespace(&spec_no_offsets).is_ok());
    }

    fn spec_with_seccomp(
        default_action: LinuxSeccompAction,
        default_errno_ret: Option<u32>,
        rule: Option<(LinuxSeccompAction, Option<u32>)>,
    ) -> Spec {
        let mut seccomp = LinuxSeccompBuilder::default().default_action(default_action);
        if let Some(errno) = default_errno_ret {
            seccomp = seccomp.default_errno_ret(errno);
        }
        if let Some((action, errno)) = rule {
            let mut syscall = LinuxSyscallBuilder::default()
                .names(vec!["mkdir".to_string()])
                .action(action);
            if let Some(errno) = errno {
                syscall = syscall.errno_ret(errno);
            }
            seccomp = seccomp.syscalls(vec![syscall.build().unwrap()]);
        }
        SpecBuilder::default()
            .linux(
                LinuxBuilder::default()
                    .seccomp(seccomp.build().unwrap())
                    .build()
                    .unwrap(),
            )
            .build()
            .unwrap()
    }

    #[test]
    fn test_validate_spec_for_seccomp_errno_ret() {
        use LinuxSeccompAction::*;

        for action in [ScmpActErrno, ScmpActTrace] {
            let spec = spec_with_seccomp(action, Some(1), None);
            assert!(Validator::validate_spec_for_seccomp(&spec).is_ok());
            let spec = spec_with_seccomp(ScmpActAllow, None, Some((action, Some(1))));
            assert!(Validator::validate_spec_for_seccomp(&spec).is_ok());
        }

        for action in [ScmpActAllow, ScmpActKill, ScmpActTrap, ScmpActLog] {
            let spec = spec_with_seccomp(action, Some(1), None);
            assert!(matches!(
                Validator::validate_spec_for_seccomp(&spec).unwrap_err(),
                ErrInvalidSpec::SeccompErrnoRet(field) if field == "defaultErrnoRet"
            ));
            let spec = spec_with_seccomp(ScmpActErrno, None, Some((action, Some(1))));
            assert!(matches!(
                Validator::validate_spec_for_seccomp(&spec).unwrap_err(),
                ErrInvalidSpec::SeccompErrnoRet(field) if field == "errnoRet of syscall \"mkdir\""
            ));
        }

        // A rule with the default action is skipped when the filter is built,
        // but its errnoRet is still checked.
        let spec = spec_with_seccomp(ScmpActAllow, None, Some((ScmpActAllow, Some(1))));
        assert!(matches!(
            Validator::validate_spec_for_seccomp(&spec).unwrap_err(),
            ErrInvalidSpec::SeccompErrnoRet(_)
        ));

        // No errno anywhere -> Ok
        let spec = spec_with_seccomp(ScmpActAllow, None, Some((ScmpActKill, None)));
        assert!(Validator::validate_spec_for_seccomp(&spec).is_ok());
    }

    // Parses the spec from JSON, as the values come from config.json.
    fn validate_seccomp_json(seccomp: serde_json::Value) -> Result<(), ErrInvalidSpec> {
        let spec = serde_json::from_value(serde_json::json!({
            "ociVersion": "1.0.2",
            "linux": { "seccomp": seccomp }
        }))
        .unwrap();
        Validator::validate_spec_for_seccomp(&spec)
    }

    #[test]
    fn test_validate_spec_for_seccomp_listener_metadata() {
        assert!(matches!(
            validate_seccomp_json(serde_json::json!({
                "defaultAction": "SCMP_ACT_ALLOW",
                "listenerMetadata": "test-meta"
            })),
            Err(ErrInvalidSpec::SeccompListenerMetadataWithoutPath)
        ));

        for listener in [
            serde_json::json!({ "defaultAction": "SCMP_ACT_ALLOW" }),
            serde_json::json!({
                "defaultAction": "SCMP_ACT_ALLOW",
                "listenerPath": "/run/seccomp.sock"
            }),
            serde_json::json!({
                "defaultAction": "SCMP_ACT_ALLOW",
                "listenerPath": "/run/seccomp.sock",
                "listenerMetadata": "test-meta"
            }),
        ] {
            assert!(validate_seccomp_json(listener).is_ok());
        }
    }

    #[test]
    fn test_validate_spec_for_seccomp_syscall_names() {
        let with_syscalls = |syscalls: serde_json::Value| {
            validate_seccomp_json(serde_json::json!({
                "defaultAction": "SCMP_ACT_ALLOW",
                "syscalls": syscalls
            }))
        };
        let valid = serde_json::json!({ "names": ["mkdir"], "action": "SCMP_ACT_ERRNO" });
        let empty = serde_json::json!({ "names": [], "action": "SCMP_ACT_ERRNO" });

        assert!(with_syscalls(serde_json::json!([])).is_ok());
        assert!(with_syscalls(serde_json::json!([valid])).is_ok());
        // Every entry is checked, not only the first one.
        for syscalls in [
            serde_json::json!([empty]),
            serde_json::json!([valid, empty]),
        ] {
            assert!(matches!(
                with_syscalls(syscalls),
                Err(ErrInvalidSpec::SeccompEmptySyscallNames)
            ));
        }
    }

    #[test]
    fn test_dev_valid_name() {
        assert!(!Validator::dev_valid_name(""));

        let long_name = "a".repeat(IFNAMSIZ + 1);
        assert!(!Validator::dev_valid_name(&long_name));

        // The kernel rejects interface names whose length is >= IFNAMSIZ (16 bytes),
        // therefore valid names must be at most IFNAMSIZ - 1 (15 bytes).
        // https://elixir.bootlin.com/linux/v6.12/source/net/core/dev.c#L1066
        let over_length_name = "a".repeat(IFNAMSIZ);
        assert!(!Validator::dev_valid_name(&over_length_name));

        let valid_name = "a".repeat(IFNAMSIZ - 1);
        assert!(Validator::dev_valid_name(&valid_name));

        assert!(!Validator::dev_valid_name("."));
        assert!(!Validator::dev_valid_name(".."));

        assert!(!Validator::dev_valid_name("/: "));
        assert!(!Validator::dev_valid_name("eth0/: "));

        assert!(Validator::dev_valid_name("eth0"));
        assert!(Validator::dev_valid_name("veth123"));
        assert!(Validator::dev_valid_name("abc.def"));
    }

    #[test]
    fn test_net_devices_none() {
        let spec = Spec::default();
        let syscall = create_syscall();
        syscall.set_id(Uid::from_raw(0), Gid::from_raw(0)).unwrap();
        let result =
            Validator::validate_spec_for_net_devices(&spec, rootless_required(&*syscall).unwrap());
        assert!(result.is_ok());
    }

    fn build_spec_with_ns_and_devices(include_net_ns: bool, devices: Vec<(&str, &str)>) -> Spec {
        let mut namespaces = vec![];
        if include_net_ns {
            namespaces.push(
                LinuxNamespaceBuilder::default()
                    .typ(LinuxNamespaceType::Network)
                    .path(PathBuf::from("/dev/net"))
                    .build()
                    .unwrap(),
            );
        }

        let net_devices: HashMap<String, LinuxNetDevice> = devices
            .into_iter()
            .map(|(key, val)| {
                (
                    key.into(),
                    LinuxNetDevice::default().set_name(Some(val.into())).clone(),
                )
            })
            .collect();
        let linux = LinuxBuilder::default()
            .namespaces(namespaces)
            .net_devices(net_devices)
            .build()
            .unwrap();

        SpecBuilder::default().linux(linux).build().unwrap()
    }

    #[test]
    fn test_missing_net_namespace() {
        let spec = build_spec_with_ns_and_devices(false, vec![("eth0", "eth0_container")]);
        let syscall = create_syscall();
        let err =
            Validator::validate_spec_for_net_devices(&spec, rootless_required(&*syscall).unwrap())
                .unwrap_err();
        assert!(matches!(err, ErrInvalidSpec::NetDevicesNoNetNamespace));
    }

    #[test]
    fn test_invalid_device_name() {
        let spec = build_spec_with_ns_and_devices(true, vec![("eth0", "/:invalid")]);
        let syscall = create_syscall();
        syscall.set_id(Uid::from_raw(0), Gid::from_raw(0)).unwrap();
        let err =
            Validator::validate_spec_for_net_devices(&spec, rootless_required(&*syscall).unwrap())
                .unwrap_err();
        if let ErrInvalidSpec::NetDevicesInvalidDeviceName(name) = err {
            assert_eq!(name, "/:invalid");
        } else {
            panic!("Expected InvalidDeviceName error");
        }
    }

    #[test]
    fn test_valid_config() {
        let spec = build_spec_with_ns_and_devices(true, vec![("eth0", "eth0_container")]);
        let syscall = create_syscall();
        syscall.set_id(Uid::from_raw(0), Gid::from_raw(0)).unwrap();
        let result =
            Validator::validate_spec_for_net_devices(&spec, rootless_required(&*syscall).unwrap());
        assert!(result.is_ok());
    }

    fn spec_with_device_rules(rules: Vec<oci_spec::runtime::LinuxDeviceCgroup>) -> Spec {
        // Built from JSON so that nothing but the device rules is set.
        serde_json::from_value(serde_json::json!({
            "ociVersion": "1.0.2",
            "linux": { "resources": { "devices": rules } }
        }))
        .unwrap()
    }

    #[test]
    fn test_reject_u_and_p_device_cgroup_rules() {
        for typ in [LinuxDeviceType::U, LinuxDeviceType::P] {
            // The rule is invalid no matter what the other rules are, so put a deny
            // rule before it and a type 'a' rule after it.
            let spec = spec_with_device_rules(vec![
                LinuxDeviceCgroupBuilder::default()
                    .allow(false)
                    .access("rwm")
                    .build()
                    .unwrap(),
                LinuxDeviceCgroupBuilder::default()
                    .typ(typ)
                    .allow(true)
                    .major(10_i64)
                    .minor(229_i64)
                    .access("rwm")
                    .build()
                    .unwrap(),
                LinuxDeviceCgroupBuilder::default()
                    .typ(LinuxDeviceType::A)
                    .allow(true)
                    .build()
                    .unwrap(),
            ]);

            // This is what update runs.
            let resources = spec.linux().as_ref().unwrap().resources().as_ref().unwrap();
            let err = Validator::validate_resources(resources).unwrap_err();
            assert_eq!(
                err.to_string(),
                format!(
                    "invalid cgroup device type '{}' in linux.resources.devices, must be 'a', 'c' or 'b'",
                    typ.as_str()
                )
            );

            // validate_spec must run the check too.
            let err = Validator::validate_spec(&spec, false).unwrap_err();
            assert!(
                matches!(err, ErrInvalidSpec::InvalidCgroupDeviceType(t) if t == typ),
                "expected InvalidCgroupDeviceType({typ:?}), got {err:?}"
            );
        }
    }

    #[test]
    fn test_accept_a_c_b_device_cgroup_rules() {
        let mut rules: Vec<_> = [LinuxDeviceType::C, LinuxDeviceType::B]
            .into_iter()
            .map(|typ| {
                LinuxDeviceCgroupBuilder::default()
                    .typ(typ)
                    .allow(true)
                    .major(1_i64)
                    .minor(3_i64)
                    .access("rwm")
                    .build()
                    .unwrap()
            })
            .collect();
        rules.push(
            LinuxDeviceCgroupBuilder::default()
                .typ(LinuxDeviceType::A)
                .allow(false)
                .build()
                .unwrap(),
        );
        // A rule without a type defaults to 'a'.
        rules.push(
            LinuxDeviceCgroupBuilder::default()
                .allow(false)
                .build()
                .unwrap(),
        );

        for rules in [rules, vec![]] {
            let spec = spec_with_device_rules(rules);
            let resources = spec.linux().as_ref().unwrap().resources().as_ref().unwrap();
            Validator::validate_resources(resources).unwrap();
        }

        // No devices at all is fine too.
        Validator::validate_resources(&LinuxResources::default()).unwrap();
    }

    #[test]
    fn test_validate_selinux_label() {
        assert!(Validator::validate_selinux_label(None).is_ok());
        assert!(Validator::validate_selinux_label(Some("")).is_ok());
        let result = Validator::validate_selinux_label(Some("system_u:system_r:container_t:s0"));
        if selinux::is_enabled() {
            assert!(result.is_ok());
        } else {
            assert!(matches!(
                result,
                Err(ErrInvalidSpec::Selinux(SelinuxError::NotEnabled))
            ));
        }
    }
    #[test]
    fn test_validate_process_cwd() {
        let cases = [("tmp", false), ("", false), ("/tmp", true)];
        for (cwd, expected_ok) in cases {
            let path = PathBuf::from(cwd);
            let process = ProcessBuilder::default().cwd(path).build().unwrap();

            let spec = SpecBuilder::default().process(process).build().unwrap();

            let result = Validator::validate_spec(&spec, false);
            assert_eq!(
                result.is_ok(),
                expected_ok,
                "expected a relative cwd to be rejected"
            );
        }
    }

    #[test]
    fn test_validate_process() {
        let valid = ProcessBuilder::default().build().unwrap();
        assert!(Validator::validate_process(&valid).is_ok());

        let empty_selinux_label = ProcessBuilder::default().selinux_label("").build().unwrap();
        assert!(Validator::validate_process(&empty_selinux_label).is_ok());

        let labeled_process = ProcessBuilder::default()
            .selinux_label("system_u:system_r:container_t:s0")
            .build()
            .unwrap();
        let result = Validator::validate_process(&labeled_process);
        if selinux::is_enabled() {
            assert!(result.is_ok());
        } else {
            assert!(matches!(
                result,
                Err(ErrInvalidSpec::Selinux(SelinuxError::NotEnabled))
            ));
        }

        let bad_cwd = ProcessBuilder::default().cwd("tmp").build().unwrap();
        assert!(matches!(
            Validator::validate_process(&bad_cwd),
            Err(ErrInvalidSpec::ProcessCwdNotAbsolute)
        ));

        let bad_scheduler = ProcessBuilder::default()
            .scheduler(
                SchedulerBuilder::default()
                    .policy(LinuxSchedulerPolicy::SchedOther)
                    .nice(20)
                    .build()
                    .unwrap(),
            )
            .build()
            .unwrap();
        assert!(matches!(
            Validator::validate_process(&bad_scheduler),
            Err(ErrInvalidSpec::Scheduler(_))
        ));

        let bad_io_priority = ProcessBuilder::default()
            .io_priority(
                LinuxIOPriorityBuilder::default()
                    .class(IOPriorityClass::IoprioClassBe)
                    .priority(8)
                    .build()
                    .unwrap(),
            )
            .build()
            .unwrap();
        assert!(matches!(
            Validator::validate_process(&bad_io_priority),
            Err(ErrInvalidSpec::IoPriority)
        ));

        let bad_user = ProcessBuilder::default()
            .user(UserBuilder::default().uid(u32::MAX).build().unwrap())
            .build()
            .unwrap();
        assert!(matches!(
            Validator::validate_process(&bad_user),
            Err(ErrInvalidSpec::InvalidUserId("uid", u32::MAX))
        ));
    }
}
