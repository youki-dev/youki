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
use crate::hooks;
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
        let mut init_created = false;
        match self.run_container(&mut init_created) {
            Ok(ret) => Ok(ret),
            Err(outer) => {
                // Only the init container should be cleaned up in the case of
                // an error.
                let cleanup_err = if self.is_init_container() {
                    let cleanup_err = self.cleanup_container().err();
                    // OCI runtime spec, lifecycle steps 4, 5, 12 and 13: a
                    // createRuntime or createContainer hook failure destroys
                    // the container. The poststop hooks are still invoked.
                    // Run them for any failure after the init process was
                    // created, and only if the cleanup succeeded, as `delete`
                    // does.
                    if init_created && cleanup_err.is_none() {
                        self.run_poststop_hooks_after_failed_create();
                    }
                    cleanup_err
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

    /// Sets `init_created` once the init process exists (see
    /// `container_main_process`).
    fn run_container(
        &mut self,
        init_created: &mut bool,
    ) -> Result<(Pid, Option<OwnedFd>), LibcontainerError> {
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
            spec: Rc::clone(&self.spec),
            rootfs: self.rootfs.to_owned(),
            console_socket: self.console_socket.as_ref().map(|c| c.as_raw_fd()),
            notify_listener,
            preserve_fds: self.preserve_fds,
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
            process::container_main_process::container_main_process(&container_args, init_created)
                .map_err(|err| {
                    tracing::error!("failed to run container process {}", err);
                    LibcontainerError::MainProcess(err)
                })?;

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
            // Record init's start time with its pid, so that `start` can tell
            // init from a process that later reuses the pid. If it cannot be
            // read, the state records none, and `start` then does not signal
            // the pid itself.
            let init_process_start = procfs::process::Process::new(init_pid.as_raw())
                .and_then(|process| process.stat())
                .map(|stat| stat.starttime)
                .ok();
            // update status and pid of the container process
            container
                .set_status(ContainerStatus::Created)
                .set_creator(nix::unistd::geteuid().as_raw())
                .set_pid(init_pid.as_raw())
                .set_init_process_start(init_process_start)
                .set_intel_rdt_dir(intel_rdt_dir)
                .set_intel_rdt_monitoring_dir(intel_rdt_monitoring_dir)
                .save()?;
        }

        Ok((init_pid, foreground_pty_fd))
    }

    /// Runs the poststop hooks for an init container whose creation failed.
    /// A failing hook is logged, not returned: the caller gets the create error.
    fn run_poststop_hooks_after_failed_create(&self) {
        let Some(container) = &self.container else {
            return;
        };
        let Some(hooks) = self.spec.hooks().as_ref() else {
            return;
        };
        // The container has been destroyed, so the hooks see a stopped state
        // (the saved state still reads `creating`, and its directory is gone,
        // so the snapshot is not written back). As in lifecycle step 13, a
        // failing hook does not stop the hooks after it.
        let mut state = container.state.clone();
        state.status = ContainerStatus::Stopped;
        for hook in hooks.poststop().iter().flatten() {
            if let Err(err) =
                hooks::run_hooks(Some(&vec![hook.clone()]), Some(&state), None, None, None)
            {
                tracing::warn!(
                    id = ?container.id(),
                    ?err,
                    path = ?hook.path(),
                    "a post stop hook failed after a failed create"
                );
            }
        }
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

    use super::joins_existing_namespaces;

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
