use std::fs;
use std::io::Write;
use std::os::fd::{AsRawFd, OwnedFd};
use std::path::PathBuf;
use std::rc::Rc;

use libcgroups::common::CgroupManager;
use nix::unistd::Pid;
use oci_spec::runtime::{Linux, Spec};

use super::{Container, ContainerStatus};
use crate::error::{CreateContainerError, LibcontainerError, MissingSpecError};
use crate::notify_socket::NotifyListener;
use crate::process::args::{ContainerArgs, ContainerType};
use crate::process::intel_rdt::{cleanup_intel_rdt, setup_intel_rdt};
use crate::process::{self};
use crate::syscall::syscall::SyscallType;
use crate::user_ns::UserNamespaceConfig;
use crate::utils::PathBufExt;
use crate::workload::Executor;

pub(super) struct ContainerBuilderImpl {
    /// Flag indicating if an init or a tenant container should be created
    pub container_type: ContainerType,
    /// Interface to operating system primitives
    pub syscall: SyscallType,
    /// Flag indicating if systemd should be used for cgroup management
    pub use_systemd: bool,
    /// Id of the container
    pub container_id: String,
    /// OCI compliant runtime spec
    pub spec: Rc<Spec>,
    /// Root filesystem of the container
    pub rootfs: PathBuf,
    /// File which will be used to communicate the pid of the
    /// container process to the higher level runtime
    pub pid_file: Option<PathBuf>,
    /// Socket to communicate the file descriptor of the ptty
    pub console_socket: Option<OwnedFd>,
    /// Options for new user namespace
    pub user_ns_config: Option<UserNamespaceConfig>,
    /// Path to the Unix Domain Socket to communicate container start
    pub notify_path: PathBuf,
    /// Container state
    pub container: Option<Container>,
    /// File descriptos preserved/passed to the container init process.
    pub preserve_fds: i32,
    /// If the container is to be run in detached mode
    pub detached: bool,
    /// Default executes the specified execution of a generic command
    pub executor: Box<dyn Executor>,
    /// If do not use pivot root to jail process inside rootfs
    pub no_pivot: bool,
    // RawFd set to stdin of the container init process.
    pub stdin: Option<OwnedFd>,
    // RawFd set to stdout of the container init process.
    pub stdout: Option<OwnedFd>,
    // RawFd set to stderr of the container init process.
    pub stderr: Option<OwnedFd>,
    // Indicate if the init process should be a sibling of the main process.
    pub as_sibling: bool,
    /// Base cgroup path of the container, decided by the caller: the init
    /// builder derives it from the spec and the cgroup manager and saves it in
    /// the container's config; a tenant (exec) loads that saved path, so both
    /// end up in the same cgroup.
    pub cgroup_path: PathBuf,
    // Run the process in an (existing) sub-cgroup(s)
    pub sub_cgroup_path: Option<String>,
}

impl ContainerBuilderImpl {
    pub(super) fn create(&mut self) -> Result<(Pid, Option<OwnedFd>), LibcontainerError> {
        match self.run_container() {
            Ok(ret) => Ok(ret),
            Err(outer) => {
                // Only the init container should be cleaned up in the case of
                // an error.
                let cleanup_err = if self.is_init_container() {
                    self.cleanup_container().err()
                } else {
                    None
                };

                Err(CreateContainerError::new(outer, cleanup_err).into())
            }
        }
    }

    fn is_init_container(&self) -> bool {
        matches!(self.container_type, ContainerType::InitContainer)
    }

    fn run_container(&mut self) -> Result<(Pid, Option<OwnedFd>), LibcontainerError> {
        // Read LISTEN_FDS in the parent. The intermediate process clears
        // the host environment before cloning init.
        let mut spec = Rc::clone(&self.spec);
        let preserve_fds = match std::env::var_os("LISTEN_FDS") {
            Some(value) => setup_socket_activation(&mut spec, self.preserve_fds, &value)?,
            None => self.preserve_fds,
        };

        let linux = self.spec.linux().as_ref().ok_or(MissingSpecError::Linux)?;
        let mut final_cgroups_path = self.cgroup_path.clone();

        if let Some(sub_cgroup_path) = &self.sub_cgroup_path
            && sub_cgroup_path != "/"
        {
            let potential_path = final_cgroups_path.join(sub_cgroup_path);
            let normalized = potential_path.normalize();

            if !normalized.starts_with(&final_cgroups_path) {
                return Err(LibcontainerError::OtherCgroup(format!(
                    "{} is not a sub cgroup path",
                    sub_cgroup_path
                )));
            }
            final_cgroups_path = normalized;
        }

        let cgroup_config = libcgroups::common::CgroupConfig {
            cgroup_path: final_cgroups_path,
            systemd_cgroup: self.use_systemd,
            container_name: self.container_id.to_owned(),
        };
        let process = self
            .spec
            .process()
            .as_ref()
            .ok_or(MissingSpecError::Process)?;

        // Need to create the notify socket before we pivot root, since the unix
        // domain socket used here is outside of the rootfs of container. During
        // exec, need to create the socket before we enter into existing mount
        // namespace. We also need to create to socket before entering into the
        // user namespace in the case that the path is located in paths only
        // root can access.
        let notify_listener = NotifyListener::new(&self.notify_path)?;

        // If Out-of-memory score adjustment is set in specification.  set the score
        // value for the current process check
        // https://dev.to/rrampage/surviving-the-linux-oom-killer-2ki9 for some more
        // information.
        //
        // This has to be done before !dumpable because /proc/self/oom_score_adj
        // is not writeable unless you're an privileged user (if !dumpable is
        // set). All children inherit their parent's oom_score_adj value on
        // fork(2) so this will always be propagated properly.
        if let Some(oom_score_adj) = process.oom_score_adj() {
            tracing::debug!("Set OOM score to {}", oom_score_adj);
            let mut f = fs::File::create("/proc/self/oom_score_adj").map_err(|err| {
                tracing::error!("failed to open /proc/self/oom_score_adj: {}", err);
                LibcontainerError::OtherIO(err)
            })?;
            f.write_all(oom_score_adj.to_string().as_bytes())
                .map_err(|err| {
                    tracing::error!("failed to write to /proc/self/oom_score_adj: {}", err);
                    LibcontainerError::OtherIO(err)
                })?;
        }

        // Make the process non-dumpable, to avoid various race conditions that
        // could cause processes in namespaces we're joining to access host
        // resources (or potentially execute code).
        //
        // However, if the number of namespaces we are joining is 0, we are not
        // going to be switching to a different security context. Thus setting
        // ourselves to be non-dumpable only breaks things (like rootless
        // containers), which is the recommendation from the kernel folks.
        if joins_existing_namespaces(linux) {
            prctl::set_dumpable(false).map_err(|e| {
                LibcontainerError::Other(format!(
                    "error in setting dumpable to false : {}",
                    nix::errno::Errno::from_raw(e)
                ))
            })?;
        }

        // This container_args will be passed to the container processes,
        // therefore we will have to move all the variable by value. Since self
        // is a shared reference, we have to clone these variables here.
        let container_args = ContainerArgs {
            container_type: self.container_type,
            syscall: self.syscall,
            spec,
            rootfs: self.rootfs.to_owned(),
            console_socket: self.console_socket.as_ref().map(|c| c.as_raw_fd()),
            notify_listener,
            preserve_fds,
            container: self.container.to_owned(),
            user_ns_config: self.user_ns_config.to_owned(),
            cgroup_config,
            detached: self.detached,
            executor: self.executor.clone(),
            no_pivot: self.no_pivot,
            stdin: self.stdin.as_ref().map(|x| x.as_raw_fd()),
            stdout: self.stdout.as_ref().map(|x| x.as_raw_fd()),
            stderr: self.stderr.as_ref().map(|x| x.as_raw_fd()),
            as_sibling: self.as_sibling,
            pid_file: self.pid_file.to_owned(),
        };

        let (init_pid, foreground_pty_fd) =
            process::container_main_process::container_main_process(&container_args).map_err(
                |err| {
                    tracing::error!("failed to run container process {}", err);
                    LibcontainerError::MainProcess(err)
                },
            )?;

        let mut intel_rdt_dir = None;
        let mut intel_rdt_monitoring_dir = None;
        if let Some(linux) = self.spec.linux() {
            if let Some(intel_rdt) = linux.intel_rdt() {
                let container_id = self.container.as_ref().map(|c| c.id());
                let (dir, mon_dir) = setup_intel_rdt(container_id, &init_pid, intel_rdt)?;
                intel_rdt_dir = dir;
                intel_rdt_monitoring_dir = mon_dir;
            }
        }

        if let Some(container) = &mut self.container {
            // update status and pid of the container process
            container
                .set_status(ContainerStatus::Created)
                .set_creator(nix::unistd::geteuid().as_raw())
                .set_pid(init_pid.as_raw())
                .set_intel_rdt_dir(intel_rdt_dir)
                .set_intel_rdt_monitoring_dir(intel_rdt_monitoring_dir)
                .save()?;
        }

        Ok((init_pid, foreground_pty_fd))
    }

    fn cleanup_container(&self) -> Result<(), LibcontainerError> {
        let cmanager =
            libcgroups::common::create_cgroup_manager(libcgroups::common::CgroupConfig {
                cgroup_path: self.cgroup_path.clone(),
                systemd_cgroup: self.use_systemd,
                container_name: self.container_id.to_string(),
            })?;

        let mut errors = Vec::new();

        if let Err(e) = cmanager.remove() {
            tracing::error!(error = ?e, "failed to remove cgroup manager");
            errors.push(e.to_string());
        }

        if let Some(container) = &self.container {
            if let Err(e) = cleanup_intel_rdt(
                container.intel_rdt_dir().map(|p| p.as_path()),
                container.intel_rdt_monitoring_dir().map(|p| p.as_path()),
                container.clean_up_intel_rdt_subdirectory(),
                container.id(),
            ) {
                tracing::error!(id = ?container.id(), error = ?e, "failed to cleanup intel rdt");
                errors.push(e.to_string());
            }

            if container.root.exists() {
                if let Err(e) = fs::remove_dir_all(&container.root) {
                    tracing::error!(container_root = ?container.root, error = ?e, "failed to delete container root");
                    errors.push(e.to_string());
                }
            }
        }

        if !errors.is_empty() {
            return Err(LibcontainerError::Other(format!(
                "failed to cleanup container: {}",
                errors.join(";")
            )));
        }

        Ok(())
    }
}

// Socket activation takes precedence over the spec, just as it did in init.
// Only change the spec passed to the child, leaving the caller's copy intact.
fn setup_socket_activation(
    spec: &mut Rc<Spec>,
    preserve_fds: i32,
    value: &std::ffi::OsStr,
) -> Result<i32, LibcontainerError> {
    let count = match value.to_str().and_then(|s| s.parse::<i32>().ok()) {
        Some(0) => return Ok(preserve_fds),
        Some(n) if n > 0 => n,
        _ => {
            tracing::warn!("Ignoring invalid LISTEN_FDS");
            return Ok(preserve_fds);
        }
    };
    // close_range starts after the three standard descriptors.
    let total = preserve_fds
        .checked_add(count)
        .filter(|&n| n <= i32::MAX - 3)
        .ok_or_else(|| LibcontainerError::Other("too many preserved file descriptors".into()))?;
    let process = Rc::make_mut(spec)
        .process_mut()
        .as_mut()
        .ok_or(MissingSpecError::Process)?;
    let env = process.env_mut().get_or_insert_default();
    env.retain(|v| !v.starts_with("LISTEN_FDS=") && !v.starts_with("LISTEN_PID="));
    env.push(format!("LISTEN_FDS={count}"));
    env.push("LISTEN_PID=1".into());
    Ok(total)
}

/// Returns true if we join an existing namespace, like runc's check.
fn joins_existing_namespaces(linux: &Linux) -> bool {
    linux
        .namespaces()
        .iter()
        .flatten()
        .any(|ns| ns.path().is_some())
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use oci_spec::runtime::{Linux, LinuxNamespace, LinuxNamespaceBuilder, LinuxNamespaceType};

    use super::{Rc, Spec, joins_existing_namespaces, setup_socket_activation};

    #[test]
    fn socket_activation_preserves_extra_fds_and_overrides_spec() {
        let mut spec = Spec::default();
        spec.process_mut().as_mut().unwrap().set_env(Some(vec![
            "KEEP=value".into(),
            "LISTEN_FDS=9".into(),
            "LISTEN_PID=42".into(),
        ]));
        let original = Rc::new(spec);
        let mut child = Rc::clone(&original);
        assert_eq!(
            setup_socket_activation(&mut child, 1, "2".as_ref()).unwrap(),
            3
        );
        let env = child.process().as_ref().unwrap().env().as_ref().unwrap();
        assert_eq!(env, &["KEEP=value", "LISTEN_FDS=2", "LISTEN_PID=1"]);
        assert_eq!(
            original.process().as_ref().unwrap().env().as_ref().unwrap()[1],
            "LISTEN_FDS=9"
        );
    }

    #[test]
    fn inactive_socket_activation_leaves_spec_and_fds_alone() {
        let original = Rc::new(Spec::default());
        let mut child = Rc::clone(&original);
        for value in ["0", "-1", "invalid"] {
            assert_eq!(
                setup_socket_activation(&mut child, 1, value.as_ref()).unwrap(),
                1
            );
        }
        assert!(setup_socket_activation(&mut child, 1, "2147483647".as_ref()).is_err());
        assert!(Rc::ptr_eq(&child, &original));
    }

    fn new_namespace(typ: LinuxNamespaceType) -> LinuxNamespace {
        LinuxNamespaceBuilder::default().typ(typ).build().unwrap()
    }

    fn existing_namespace(typ: LinuxNamespaceType, path: &str) -> LinuxNamespace {
        LinuxNamespaceBuilder::default()
            .typ(typ)
            .path(PathBuf::from(path))
            .build()
            .unwrap()
    }

    #[test]
    fn test_no_namespaces_does_not_join() {
        let mut linux = Linux::default();
        linux.set_namespaces(None);
        assert!(!joins_existing_namespaces(&linux));
    }

    #[test]
    fn test_empty_namespaces_does_not_join() {
        let mut linux = Linux::default();
        linux.set_namespaces(Some(vec![]));
        assert!(!joins_existing_namespaces(&linux));
    }

    #[test]
    fn test_only_new_namespaces_does_not_join() {
        let mut linux = Linux::default();
        linux.set_namespaces(Some(vec![
            new_namespace(LinuxNamespaceType::Pid),
            new_namespace(LinuxNamespaceType::Mount),
        ]));
        assert!(!joins_existing_namespaces(&linux));
    }

    #[test]
    fn test_namespace_with_path_joins() {
        let mut linux = Linux::default();
        linux.set_namespaces(Some(vec![
            new_namespace(LinuxNamespaceType::Pid),
            existing_namespace(LinuxNamespaceType::Network, "/proc/1234/ns/net"),
        ]));
        assert!(joins_existing_namespaces(&linux));
    }

    #[test]
    fn test_all_namespaces_with_path_joins() {
        let mut linux = Linux::default();
        linux.set_namespaces(Some(vec![
            existing_namespace(LinuxNamespaceType::Pid, "/proc/1234/ns/pid"),
            existing_namespace(LinuxNamespaceType::Network, "/proc/1234/ns/net"),
        ]));
        assert!(joins_existing_namespaces(&linux));
    }
}
