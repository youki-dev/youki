use std::os::fd::FromRawFd;

use libcgroups::common::{CgroupManager, ControllerOpt};
use nix::unistd::{Gid, Pid, Uid, close, getpid, write};
use oci_spec::runtime::{LinuxNamespace, LinuxNamespaceType, LinuxResources};

use super::args::{ContainerArgs, ContainerType};
use super::channel::{IntermediateReceiver, MainSender};
use super::fork::CloneCb;
use super::init::process as init_process;
use crate::error::MissingSpecError;
use crate::namespaces::Namespaces;
use crate::process::message::format_error_chain;
use crate::process::{channel, cpu_affinity, fork};
use crate::utils::rootless_required;

#[derive(Debug, thiserror::Error)]
pub enum IntermediateProcessError {
    #[error(transparent)]
    Channel(#[from] channel::ChannelError),
    #[error(transparent)]
    Namespace(#[from] crate::namespaces::NamespaceError),
    #[error(transparent)]
    Syscall(#[from] crate::syscall::SyscallError),
    #[error("failed to launch init process")]
    InitProcess(#[source] fork::CloneError),
    #[error("cgroup error: {0}")]
    Cgroup(String),
    #[error(transparent)]
    Procfs(#[from] procfs::ProcError),
    #[error("exec notify failed")]
    ExecNotify(#[source] nix::Error),
    #[error(transparent)]
    MissingSpec(#[from] crate::error::MissingSpecError),
    #[error("CPU affinity error {0}")]
    CpuAffinity(#[from] cpu_affinity::CPUAffinityError),
    #[error("other error")]
    Other(String),
}

type Result<T> = std::result::Result<T, IntermediateProcessError>;

pub fn container_intermediate_process(
    args: &ContainerArgs,
    intermediate_chan: &mut (channel::IntermediateSender, channel::IntermediateReceiver),
    init_chan: &mut (channel::InitSender, channel::InitReceiver),
    intermediate_main_sender: &mut channel::MainSender,
    init_main_sender: &mut channel::MainSender,
) -> Result<()> {
    let (inter_sender, inter_receiver) = intermediate_chan;
    let (init_sender, init_receiver) = init_chan;
    // Close our copies of the main process's senders before the first wait below. Otherwise this
    // process keeps its own channel open and never sees EOF if the main process dies.
    close_main_ends(inter_sender, init_sender)?;
    let command = args.syscall.create_syscall();
    let spec = &args.spec;
    let linux = spec.linux().as_ref().ok_or(MissingSpecError::Linux)?;
    let namespaces = Namespaces::try_from(linux.namespaces().as_ref())?;
    // the systemd manager uses the real rootless state to treat device rules as
    // best effort; whether the v2 manager tolerates cgroup permission errors is
    // a separate decision
    let rootless = rootless_required(command.as_ref()).unwrap_or(false);
    let permission_fallback = cgroup_permission_fallback(
        rootless,
        linux.cgroups_path().is_some(),
        linux.resources().as_ref(),
    );
    let cgroup_manager = libcgroups::common::create_cgroup_manager(args.cgroup_config.to_owned())
        .map_err(|e| IntermediateProcessError::Cgroup(e.to_string()))?
        .with_rootless(rootless)
        .with_permission_fallback(permission_fallback)
        .with_initial_resources(linux.resources().as_ref());

    let current_pid = Pid::this();
    // setting CPU affinity for tenant container before cgroup move
    if matches!(args.container_type, ContainerType::TenantContainer { .. }) {
        if let Some(exec_cpu_affinity) = spec
            .process()
            .as_ref()
            .and_then(|p| p.exec_cpu_affinity().as_ref())
        {
            if let Some(initial) = exec_cpu_affinity.initial() {
                cpu_affinity::set_cpuset_affinity_from_string(current_pid, initial)?;
            }
        }
    }
    let _ = cpu_affinity::log_cpu_affinity();

    // this needs to be done before we create the init process, so that the init
    // process will already be captured by the cgroup. It also needs to be done
    // before we enter the user namespace because if a privileged user starts a
    // rootless container on a cgroup v1 system we can still fulfill resource
    // restrictions through the cgroup fs support (delegation through systemd is
    // not supported for v1 by us). This only works if the user has not yet been
    // mapped to an unprivileged user by the user namespace however.
    // In addition this needs to be done before we enter the cgroup namespace as
    // the cgroup of the process will form the root of the cgroup hierarchy in
    // the cgroup namespace.
    apply_cgroups(
        &cgroup_manager,
        linux.resources().as_ref(),
        matches!(args.container_type, ContainerType::InitContainer),
    )?;

    // setting CPU affinity for tenant container after cgroup move
    if matches!(args.container_type, ContainerType::TenantContainer { .. }) {
        if let Some(exec_cpu_affinity) = spec
            .process()
            .as_ref()
            .and_then(|p| p.exec_cpu_affinity().as_ref())
        {
            if let Some(cpu_affinity_final) = exec_cpu_affinity.cpu_affinity_final() {
                cpu_affinity::set_cpuset_affinity_from_string(current_pid, cpu_affinity_final)?;
            }
        }
    }

    // Set rlimits before entering the user namespace: raising a hard limit
    // requires CAP_SYS_RESOURCE in the initial user namespace, which is
    // lost after unshare(CLONE_NEWUSER).
    let proc = spec.process().as_ref().ok_or(MissingSpecError::Process)?;
    if let Some(rlimits) = proc.rlimits() {
        for rlimit in rlimits {
            command.set_rlimit(rlimit).map_err(|err| {
                tracing::error!(?err, ?rlimit, "failed to set rlimit");
                err
            })?;
        }
    }

    // if new user is specified in specification, this will be true and new
    // namespace will be created, check
    // https://man7.org/linux/man-pages/man7/user_namespaces.7.html for more
    // information
    if let Some(user_namespace) = namespaces.get(LinuxNamespaceType::User)? {
        setup_userns(
            &namespaces,
            user_namespace,
            intermediate_main_sender,
            inter_receiver,
        )?;

        // After UID and GID mapping is configured correctly in the Youki main
        // process, We want to make sure continue as the root user inside the
        // new user namespace. This is required because the process of
        // configuring the container process will require root, even though the
        // root in the user namespace likely is mapped to an non-privileged user
        // on the parent user namespace.
        command.set_id(Uid::from_raw(0), Gid::from_raw(0))?;
    }

    if let Some(time_namespace) = namespaces.get(LinuxNamespaceType::Time)? {
        namespaces.unshare_or_setns(time_namespace)?;
        if time_namespace.path().is_none()
            && linux
                .time_offsets()
                .as_ref()
                .is_some_and(|offsets| !offsets.is_empty())
        {
            setup_time_offsets(intermediate_main_sender, inter_receiver)?;
        }
    }

    // Pid namespace requires an extra fork to enter, so we enter pid namespace now.
    if let Some(pid_namespace) = namespaces.get(LinuxNamespaceType::Pid)? {
        namespaces.unshare_or_setns(pid_namespace)?;
    }

    let cb: CloneCb = {
        Box::new(|| {
            if let Err(ret) = prctl::set_name("youki:[2:INIT]") {
                tracing::error!(?ret, "failed to set name for child process");
                return ret;
            }

            // We are inside the forked process here. The first thing we have to do
            // is to close any unused senders, since fork will make a dup for all
            // the socket. The main process's senders are already closed: the intermediate
            // process did that before this clone, see `close_main_ends`.
            if let Err(err) = intermediate_main_sender.close() {
                tracing::error!(
                    ?err,
                    "failed to close intermediate main sender in init process"
                );
                return -1;
            }
            match init_process::container_init_process(args, init_main_sender, init_receiver) {
                Ok(_) => 0,
                Err(e) => {
                    let error_report = format_error_chain(&e);
                    tracing::error!("failed to initialize container process: {error_report}");
                    if let Err(err) = init_main_sender.exec_failed(error_report.clone()) {
                        tracing::error!(?err, "failed sending error to main sender");
                    }
                    if let ContainerType::TenantContainer { exec_notify_fd } = args.container_type {
                        let exec_notify_fd =
                            unsafe { std::os::fd::OwnedFd::from_raw_fd(exec_notify_fd) };
                        if let Err(err) = write(&exec_notify_fd, error_report.as_bytes()) {
                            tracing::error!(?err, "failed to write to exec notify fd");
                        }

                        // After sending the error through the exec_notify_fd,
                        // we need to explicitly close the pipe.
                        drop(exec_notify_fd);
                    }
                    -1
                }
            }
        })
    };

    // We have to record the pid of the init process. The init process will be
    // inside the pid namespace, so we can't rely on the init process to send us
    // the correct pid. We also want to clone the init process as a sibling
    // process to the intermediate process. The intermediate process is only
    // used as a jumping board to set the init process to the correct
    // configuration. The youki main process can decide what to do with the init
    // process and the intermediate process can just exit safely after the job
    // is done.
    let pid = fork::container_clone_sibling(cb).map_err(|err| {
        tracing::error!("failed to fork init process: {}", err);
        IntermediateProcessError::InitProcess(err)
    })?;

    // The init process has its own copies of these two now.
    init_main_sender.close().map_err(|err| {
        tracing::error!("failed to close unused init main sender: {}", err);
        err
    })?;
    init_receiver.close().map_err(|err| {
        tracing::error!("failed to close unused init receiver: {}", err);
        err
    })?;

    // Close the exec_notify_fd in this process
    if let ContainerType::TenantContainer { exec_notify_fd } = args.container_type {
        close(exec_notify_fd).map_err(|err| {
            tracing::error!("failed to close exec notify fd: {}", err);
            IntermediateProcessError::ExecNotify(err)
        })?;
    }

    intermediate_main_sender
        .intermediate_ready(pid)
        .map_err(|err| {
            tracing::error!("failed to wait on intermediate process: {}", err);
            err
        })?;

    // Close unused senders here so we don't have lingering socket around.
    intermediate_main_sender.close().map_err(|err| {
        tracing::error!("failed to close unused main sender: {}", err);
        err
    })?;
    Ok(())
}

/// Closes the intermediate process's copies of the main process's senders: `inter_sender`, the
/// write end of the channel the intermediate process itself reads, and `init_sender`.
///
/// This has to happen before the first wait, so that the wait sees EOF if the main process dies,
/// and before the init process is cloned, so that the init process does not inherit them.
fn close_main_ends(
    inter_sender: &channel::IntermediateSender,
    init_sender: &channel::InitSender,
) -> Result<()> {
    inter_sender.close().map_err(|err| {
        tracing::error!(
            "failed to close unused sender in the intermediate process: {}",
            err
        );
        err
    })?;
    init_sender.close().map_err(|err| {
        tracing::error!("failed to close unused init sender: {}", err);
        err
    })?;
    Ok(())
}

// Only 1 counts as dumpable. prctl::get_dumpable() is also true for 2, which
// set_id() can leave behind (fs.suid_dumpable), and /proc/<pid> is owned by root
// in that state, as it is with 0.
fn is_dumpable() -> Result<bool> {
    // SAFETY: PR_GET_DUMPABLE takes no pointers and only reads process state
    match unsafe { libc::prctl(libc::PR_GET_DUMPABLE, 0, 0, 0, 0) } {
        -1 => Err(IntermediateProcessError::Other(format!(
            "failed to get dumpable state: {}",
            nix::errno::Errno::last()
        ))),
        state => Ok(state == 1),
    }
}

// An unprivileged parent needs a dumpable child to write its ID maps or time
// offsets. Preserve the state the init process should inherit after the write.
fn with_dumpable(f: impl FnOnce() -> Result<()>) -> Result<()> {
    if is_dumpable()? {
        return f();
    }

    prctl::set_dumpable(true).map_err(|e| {
        IntermediateProcessError::Other(format!(
            "failed to enable dumpable: {}",
            nix::errno::Errno::from_raw(e)
        ))
    })?;
    let result = f();
    prctl::set_dumpable(false).map_err(|e| {
        IntermediateProcessError::Other(format!(
            "failed to restore dumpable state: {}",
            nix::errno::Errno::from_raw(e)
        ))
    })?;
    result
}

fn setup_userns(
    namespaces: &Namespaces,
    user_namespace: &LinuxNamespace,
    sender: &mut MainSender,
    receiver: &mut IntermediateReceiver,
) -> Result<()> {
    namespaces.unshare_or_setns(user_namespace)?;
    if user_namespace.path().is_some() {
        return Ok(());
    }

    tracing::debug!("creating new user namespace");
    with_dumpable(|| {
        sender.identifier_mapping_request().inspect_err(|err| {
            tracing::error!("failed to send id mapping request: {}", err);
        })?;
        receiver.wait_for_mapping_ack().inspect_err(|err| {
            tracing::error!("failed to receive id mapping ack: {}", err);
        })?;
        Ok(())
    })
}

fn setup_time_offsets(sender: &mut MainSender, receiver: &mut IntermediateReceiver) -> Result<()> {
    tracing::debug!("requesting parent to write time namespace offsets");

    with_dumpable(|| {
        sender.time_offset_request().inspect_err(|err| {
            tracing::error!("failed to send time offset request: {}", err);
        })?;
        receiver.wait_for_time_offsets_ack().inspect_err(|err| {
            tracing::error!("failed to receive time offsets ack: {}", err);
        })?;
        Ok(())
    })
}

// like runc, a rootless container may be left in its parent cgroup on a
// permission error only when the spec neither names a cgroup nor asks for
// limits; otherwise it would run outside the cgroup it asked for
fn cgroup_permission_fallback(
    rootless: bool,
    names_cgroup: bool,
    resources: Option<&LinuxResources>,
) -> bool {
    if !rootless || names_cgroup {
        return false;
    }
    let default = LinuxResources::default();
    let controller_opt = ControllerOpt {
        resources: resources.unwrap_or(&default),
        freezer_state: None,
        oom_score_adj: None,
        disable_oom_killer: false,
    };
    !libcgroups::v2::manager::Manager::needs_to_handle(&controller_opt)
}

fn apply_cgroups<
    C: CgroupManager<Error = E> + ?Sized,
    E: std::error::Error + Send + Sync + 'static,
>(
    cmanager: &C,
    resources: Option<&LinuxResources>,
    init: bool,
) -> Result<()> {
    let pid = getpid();
    cmanager.add_task(pid).map_err(|err| {
        tracing::error!(?pid, ?err, ?init, "failed to add task to cgroup");
        IntermediateProcessError::Cgroup(err.to_string())
    })?;

    if init && let Some(resources) = resources {
        let controller_opt = libcgroups::common::ControllerOpt {
            resources,
            freezer_state: None,
            oom_score_adj: None,
            disable_oom_killer: false,
        };

        cmanager.apply(&controller_opt).map_err(|err| {
            tracing::error!(?pid, ?err, ?init, "failed to apply cgroup");
            IntermediateProcessError::Cgroup(err.to_string())
        })?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use anyhow::Result;
    use libcgroups::test_manager::TestManager;
    use nix::unistd::Pid;
    use oci_spec::runtime::LinuxResources;
    use procfs::process::Process;

    use super::*;

    /// If the main process dies, the intermediate process must not wait for the mapping ack
    /// forever: once its own copies of the senders are closed, the wait sees EOF.
    #[test]
    fn an_intermediate_whose_main_is_gone_ends_its_wait_for_the_mapping() -> Result<()> {
        // Only the intermediate process's copies exist here, as if the main process had died.
        let (inter_sender, mut inter_receiver) = channel::intermediate_channel()?;
        let (init_sender, _init_receiver) = channel::init_channel()?;
        close_main_ends(&inter_sender, &init_sender)?;
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(inter_receiver.wait_for_mapping_ack().is_err());
        });
        assert_eq!(
            rx.recv_timeout(std::time::Duration::from_secs(1)),
            Ok(true),
            "the intermediate process still waits for an ack that nobody can send"
        );
        Ok(())
    }

    #[test]
    fn restores_non_dumpable_on_error() -> Result<()> {
        crate::test_utils::test_in_child_process(|| {
            prctl::set_dumpable(false).unwrap();
            let result = with_dumpable(|| {
                assert!(is_dumpable().unwrap());
                Err(IntermediateProcessError::Other("request failed".into()))
            });
            assert!(
                matches!(result, Err(IntermediateProcessError::Other(msg)) if msg == "request failed")
            );
            assert!(!is_dumpable().unwrap());
            Ok(())
        })?;
        Ok(())
    }

    #[test]
    fn keeps_dumpable_state_on_success() -> Result<()> {
        crate::test_utils::test_in_child_process(|| {
            for dumpable in [true, false] {
                prctl::set_dumpable(dumpable).unwrap();
                with_dumpable(|| {
                    assert!(is_dumpable().unwrap());
                    Ok(())
                })
                .unwrap();
                assert_eq!(is_dumpable().unwrap(), dumpable);
            }
            Ok(())
        })?;
        Ok(())
    }

    #[test]
    fn permission_fallback_needs_rootless_and_nothing_asked() -> Result<()> {
        use oci_spec::runtime::{LinuxMemoryBuilder, LinuxResourcesBuilder};

        let limits = LinuxResourcesBuilder::default()
            .memory(LinuxMemoryBuilder::default().limit(1 << 20).build()?)
            .build()?;

        // rootless, no cgroupsPath, no limits: tolerated
        assert!(cgroup_permission_fallback(true, false, None));
        assert!(cgroup_permission_fallback(
            true,
            false,
            Some(&LinuxResources::default())
        ));
        // a named cgroup or a limit is never tolerated
        assert!(!cgroup_permission_fallback(true, true, None));
        assert!(!cgroup_permission_fallback(true, false, Some(&limits)));
        assert!(!cgroup_permission_fallback(true, true, Some(&limits)));
        // not rootless: never tolerated
        assert!(!cgroup_permission_fallback(false, false, None));
        Ok(())
    }

    #[test]
    fn apply_cgroup_init() -> Result<()> {
        // arrange
        let cmanager = TestManager::default();
        let resources = LinuxResources::default();

        // act
        apply_cgroups(&cmanager, Some(&resources), true)?;

        // assert
        assert!(cmanager.get_add_task_args().len() == 1);
        assert_eq!(
            cmanager.get_add_task_args()[0],
            Pid::from_raw(Process::myself()?.pid())
        );
        assert!(cmanager.apply_called());
        Ok(())
    }

    #[test]
    fn apply_cgroup_tenant() -> Result<()> {
        // arrange
        let cmanager = TestManager::default();
        let resources = LinuxResources::default();

        // act
        apply_cgroups(&cmanager, Some(&resources), false)?;

        // assert
        assert_eq!(
            cmanager.get_add_task_args()[0],
            Pid::from_raw(Process::myself()?.pid())
        );
        assert!(!cmanager.apply_called());
        Ok(())
    }

    #[test]
    fn apply_cgroup_no_resources() -> Result<()> {
        // arrange
        let cmanager = TestManager::default();

        // act
        apply_cgroups(&cmanager, None, true)?;
        // assert
        assert_eq!(
            cmanager.get_add_task_args()[0],
            Pid::from_raw(Process::myself()?.pid())
        );
        assert!(!cmanager.apply_called());
        Ok(())
    }
}
