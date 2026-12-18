use std::collections::{HashMap, HashSet};
use std::fs;
use std::fs::File;
use std::os::fd::{AsRawFd, OwnedFd};
use std::path::PathBuf;

use nix::sys::wait::{WaitStatus, waitpid};
use nix::unistd::Pid;
use oci_spec::runtime::{Linux, LinuxNamespaceType, Spec};

use crate::container::Container;
use crate::container::mount_validation::is_idmap_requested;
use crate::hooks;
use crate::network::network_device::dev_change_net_namespace;
use crate::process::args::{ContainerArgs, ContainerType};
use crate::process::fork::{self, CloneCb};
use crate::process::idmapped_mount::{
    IdmappedMountError, MountFdService, mount_fd_service_required,
};
use crate::process::message::{Message, MountMsg, format_error_chain};
use crate::process::{channel, container_intermediate_process, mount_fd_request};
use crate::syscall::SyscallError;
use crate::user_ns::UserNamespaceConfig;

#[derive(Debug, thiserror::Error)]
pub enum ProcessError {
    #[error(transparent)]
    Channel(#[from] channel::ChannelError),
    #[error("failed to write deny to setgroups")]
    SetGroupsDeny(#[source] std::io::Error),
    #[error(transparent)]
    UserNamespace(#[from] crate::user_ns::UserNamespaceError),
    #[error("failed to wait for intermediate process")]
    WaitIntermediateProcess(#[source] nix::Error),
    #[error(transparent)]
    IntelRdt(#[from] crate::process::intel_rdt::IntelRdtError),
    #[error("failed to create intermediate process")]
    IntermediateProcessFailed(#[source] fork::CloneError),
    #[error("failed seccomp listener")]
    #[cfg(feature = "libseccomp")]
    SeccompListener(#[from] crate::process::seccomp_listener::SeccompListenerError),
    #[error("failed setup network device")]
    Network(#[from] crate::network::NetworkError),
    #[error("network device setup requested but {0}")]
    NetworkDeviceSetup(&'static str),
    #[error(transparent)]
    IdmappedMount(#[from] IdmappedMountError),
    #[error("failed syscall")]
    SyscallOther(#[source] SyscallError),
    #[error("failed hooks {0}")]
    Hooks(#[from] crate::hooks::HookError),
}

type Result<T> = std::result::Result<T, ProcessError>;

pub fn container_main_process(container_args: &ContainerArgs) -> Result<(Pid, Option<OwnedFd>)> {
    let mut expected_mount_fd_requests = container_args
        .spec
        .mounts()
        .as_deref()
        .unwrap_or_default()
        .iter()
        .filter(|mount| is_idmap_requested(mount))
        .map(mount_fd_request);
    // We use a set of channels to communicate between parent and child process.
    // Each channel is uni-directional. Because we will pass these channel to
    // cloned process, we have to be deligent about closing any unused channel.
    // At minimum, we have to close down any unused senders. The corresponding
    // receivers will be cleaned up once the senders are closed down.
    let (mut intermediate_main_sender, mut intermediate_main_receiver) = channel::main_channel()?;
    let (mut init_main_sender, mut init_main_receiver) = channel::main_channel()?;
    let mut inter_chan = channel::intermediate_channel()?;
    let mut init_chan = channel::init_channel()?;

    let cb: CloneCb = {
        Box::new(|| {
            if let Err(ret) = prctl::set_name("youki:[1:INTER]") {
                tracing::error!(?ret, "failed to set name for child process");
                return ret;
            }

            match container_intermediate_process::container_intermediate_process(
                container_args,
                &mut inter_chan,
                &mut init_chan,
                &mut intermediate_main_sender,
                &mut init_main_sender,
            ) {
                Ok(_) => 0,
                Err(err) => {
                    let error_report = format_error_chain(&err);
                    tracing::error!("failed to run intermediate process {error_report}");
                    match intermediate_main_sender.send_error(error_report) {
                        Ok(_) => {}
                        Err(e) => {
                            tracing::error!(
                                "error in sending intermediate error message {} to main: {}",
                                err,
                                e
                            )
                        }
                    }
                    -1
                }
            }
        })
    };

    let container_clone_fn = if container_args.as_sibling {
        fork::container_clone_sibling
    } else {
        fork::container_clone
    };

    let intermediate_pid = container_clone_fn(cb).map_err(|err| {
        tracing::error!("failed to fork intermediate process: {}", err);
        ProcessError::IntermediateProcessFailed(err)
    })?;

    // Close down unused fds. The corresponding fds are duplicated to the
    // child process during clone.
    intermediate_main_sender.close().map_err(|err| {
        tracing::error!("failed to close unused sender: {}", err);
        err
    })?;
    init_main_sender.close().map_err(|err| {
        tracing::error!("failed to close unused sender: {}", err);
        err
    })?;

    let (mut inter_sender, inter_receiver) = inter_chan;
    let (mut init_sender, init_receiver) = init_chan;

    // If creating a container with new user namespace, the intermediate process will ask
    // the main process to set up uid and gid mapping, once the intermediate
    // process enters into a new user namespace.
    if let Some(config) = &container_args.user_ns_config {
        intermediate_main_receiver.wait_for_mapping_request()?;
        setup_mapping(config, intermediate_pid)?;
        inter_sender.mapping_written()?;
    }

    // If creating a container with time namespace and offsets are specified,
    // the intermediate process will ask the main process to write the time offsets.
    container_args
        .spec
        .linux()
        .as_ref()
        .and_then(build_timens_offsets)
        .map(|time_offsets| -> Result<()> {
            // This must be done from the parent process since CAP_SYS_TIME is required.
            intermediate_main_receiver.wait_for_time_offset_request()?;
            tracing::debug!("write time offsets for pid {intermediate_pid:?}: '{time_offsets}'");
            std::fs::write(
                format!("/proc/{intermediate_pid}/timens_offsets"),
                &time_offsets,
            )
            .map_err(|err| {
                tracing::error!(
                    "failed to write timens_offsets for pid {intermediate_pid:?}: {err}"
                );
                ProcessError::SyscallOther(SyscallError::IO(err))
            })?;
            inter_sender.time_offsets_written()?;
            Ok(())
        })
        .transpose()?;

    // At this point, we don't need to send any message to intermediate process anymore,
    // so we want to close this sender at the earliest point.
    inter_sender.close().map_err(|err| {
        tracing::error!("failed to close unused intermediate sender: {}", err);
        err
    })?;

    // The intermediate process will send the init pid once it forks the init
    // process.  The intermediate process should exit after this point.
    let init_pid = intermediate_main_receiver.wait_for_intermediate_ready()?;

    // if file to write the pid to is specified, write pid of the child
    if let Some(pid_file) = &container_args.pid_file {
        if let Err(err) = fs::write(pid_file, format!("{init_pid}")) {
            tracing::warn!("failed to write pid to file: {err}");
        }
    }

    let mount_fd_service =
        if mount_fd_service_required(container_args.container_type, &container_args.spec) {
            Some(MountFdService::start(init_pid, container_args.syscall)?)
        } else {
            None
        };

    let mut sequence =
        InitRequestSequence::new(container_args.container_type, &container_args.spec);
    let foreground_pty_fd = loop {
        let (msg, fd) = init_main_receiver.recv_init_message()?;
        match sequence.accept(&msg)? {
            InitRequest::MountFd => {
                let Message::AskMountFd(request) = msg else {
                    unreachable!("mount fd request must carry a mount fd payload")
                };
                handle_mount_fd_request(
                    mount_fd_service.as_ref(),
                    expected_mount_fd_requests.next(),
                    request,
                    &mut init_sender,
                )?;
            }
            InitRequest::Ready => break fd,
            InitRequest::Hooks => {
                let hooks = container_args
                    .spec
                    .hooks()
                    .as_ref()
                    .expect("pending hook request requires hooks in spec");
                handle_hook_request(
                    hooks,
                    container_args.container.as_ref(),
                    init_pid,
                    &mut init_sender,
                )?;
            }
            InitRequest::Network => {
                let linux = container_args
                    .spec
                    .linux()
                    .as_ref()
                    .expect("pending network device setup requires linux in spec");
                handle_setup_network_device(linux, init_pid, &mut init_sender)?;
            }
            InitRequest::Seccomp => {
                #[cfg(feature = "libseccomp")]
                {
                    let seccomp = container_args
                        .spec
                        .linux()
                        .as_ref()
                        .and_then(|linux| linux.seccomp().as_ref())
                        .expect("pending seccomp notification requires seccomp in spec");
                    let seccomp_fd = fd.ok_or(ProcessError::Channel(
                        channel::ChannelError::MissingSeccompFds,
                    ))?;
                    handle_seccomp_notify(
                        container_args.container.as_ref(),
                        container_args.container_type,
                        init_pid,
                        seccomp,
                        seccomp_fd,
                        &mut init_sender,
                    )?;
                }
                #[cfg(not(feature = "libseccomp"))]
                let _ = fd;
            }
        }
    };

    // We don't need to send anything to the init process after this point, so
    // close the sender.
    init_sender.close().map_err(|err| {
        tracing::error!("failed to close unused init sender: {}", err);
        err
    })?;

    tracing::debug!("init pid is {:?}", init_pid);

    // Close the receiver ends to avoid leaking file descriptors.

    inter_receiver.close().map_err(|err| {
        tracing::error!("failed to close intermediate process receiver: {}", err);
        err
    })?;

    init_receiver.close().map_err(|err| {
        tracing::error!("failed to close init process receiver: {}", err);
        err
    })?;

    intermediate_main_receiver.close().map_err(|err| {
        tracing::error!("failed to close intermediate main receiver: {}", err);
        err
    })?;

    init_main_receiver.close().map_err(|err| {
        tracing::error!("failed to close init main receiver: {}", err);
        err
    })?;

    // Before the main process returns, we want to make sure the intermediate
    // process is exit and reaped. By this point, the intermediate process
    // should already exited successfully. If intermediate process errors out,
    // the `init_ready` will not be sent.
    match waitpid(intermediate_pid, None) {
        Ok(WaitStatus::Exited(_, 0)) => (),
        Ok(WaitStatus::Exited(_, s)) => {
            tracing::warn!("intermediate process failed with exit status: {s}");
        }
        Ok(WaitStatus::Signaled(_, sig, _)) => {
            tracing::warn!("intermediate process killed with signal: {sig}")
        }
        Ok(_) => (),
        Err(nix::errno::Errno::ECHILD) => {
            // This is safe because intermediate_process and main_process check if the process is
            // finished by piping instead of exit code.
            tracing::warn!("intermediate process already reaped");
        }
        Err(err) => return Err(ProcessError::WaitIntermediateProcess(err)),
    };

    Ok((init_pid, foreground_pty_fd))
}

/// Init-side setup requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum InitRequest {
    /// Requests a detached idmapped mount file descriptor during rootfs setup.
    MountFd,
    /// Indicates that the init process requests execution of the configured runtime hooks.
    Hooks,
    /// Indicates that the init process is ready for network device setup.
    Network,
    /// Indicates that the init process has sent a seccomp notify file descriptor.
    Seccomp,
    /// Indicates that the init process has completed its setup.
    Ready,
}

/// Ordering groups for init requests.
///
/// The declaration order is the protocol order. Requests in the same phase
/// may arrive in any order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum InitPhase {
    /// Accepts any number of mount fd requests while init prepares the rootfs.
    Mounts,
    /// Waits for configured hook and network requests. They have no ordering
    /// dependency and may arrive in either order.
    Setup,
    /// Waits for seccomp after setup requests. Once the init process applies
    /// the filter, its own system calls are subject to the container's seccomp
    /// policy, so hook and network setup must finish first.
    Seccomp,
    /// Waits for the init process to report that setup is complete.
    Ready,
}

impl InitRequest {
    fn phase(self) -> InitPhase {
        match self {
            Self::MountFd => InitPhase::Mounts,
            Self::Hooks | Self::Network => InitPhase::Setup,
            Self::Seccomp => InitPhase::Seccomp,
            Self::Ready => InitPhase::Ready,
        }
    }

    fn is_repeatable(self) -> bool {
        matches!(self, Self::MountFd)
    }
}

impl TryFrom<&Message> for InitRequest {
    type Error = channel::ChannelError;

    fn try_from(message: &Message) -> std::result::Result<Self, Self::Error> {
        match message {
            Message::AskMountFd(_) => Ok(Self::MountFd),
            Message::HookRequest => Ok(Self::Hooks),
            Message::SetupNetworkDeviceReady => Ok(Self::Network),
            Message::SeccompNotify => Ok(Self::Seccomp),
            Message::InitReady => Ok(Self::Ready),
            _ => Err(unexpected_init_message(message)),
        }
    }
}

struct InitRequestSequence {
    /// Expected requests that are still valid in the current protocol phase.
    pending_requests: HashSet<InitRequest>,
}

impl InitRequestSequence {
    fn new(container_type: ContainerType, spec: &Spec) -> Self {
        let mount_fd = mount_fd_service_required(container_type, spec);
        let hooks = match container_type {
            ContainerType::InitContainer => spec.hooks().is_some(),
            ContainerType::TenantContainer { .. } => false,
        };
        let network_device = spec.linux().as_ref().is_some_and(|linux| {
            linux
                .net_devices()
                .as_ref()
                .is_some_and(|devices| !devices.is_empty())
        });
        #[cfg(feature = "libseccomp")]
        let seccomp = spec
            .linux()
            .as_ref()
            .and_then(|linux| linux.seccomp().as_ref())
            .is_some_and(crate::seccomp::is_notify);
        #[cfg(not(feature = "libseccomp"))]
        let seccomp = false;

        Self::from_requirements(mount_fd, hooks, network_device, seccomp)
    }

    fn from_requirements(mount_fd: bool, hooks: bool, network: bool, seccomp: bool) -> Self {
        let mut pending_requests = HashSet::new();
        if mount_fd {
            pending_requests.insert(InitRequest::MountFd);
        }
        if hooks {
            pending_requests.insert(InitRequest::Hooks);
        }
        if network {
            pending_requests.insert(InitRequest::Network);
        }
        if seccomp {
            pending_requests.insert(InitRequest::Seccomp);
        }
        pending_requests.insert(InitRequest::Ready);

        Self { pending_requests }
    }

    fn accept(
        &mut self,
        message: &Message,
    ) -> std::result::Result<InitRequest, channel::ChannelError> {
        let received = InitRequest::try_from(message)?;

        if !self.pending_requests.contains(&received) {
            return Err(unexpected_init_message(message));
        }

        // Closes repeatable requests. Must run before the check below, which
        // would otherwise see them as pending and reject everything after.
        self.pending_requests
            .retain(|request| !(request.is_repeatable() && request.phase() < received.phase()));

        if self
            .pending_requests
            .iter()
            .any(|request| request.phase() < received.phase())
        {
            return Err(unexpected_init_message(message));
        }

        if !received.is_repeatable() {
            self.pending_requests.remove(&received);
        }
        Ok(received)
    }
}

fn unexpected_init_message(message: &Message) -> channel::ChannelError {
    channel::ChannelError::UnexpectedInitMessage(Box::new(message.clone()))
}

fn handle_hook_request(
    hooks: &oci_spec::runtime::Hooks,
    container: Option<&Container>,
    init_pid: Pid,
    init_sender: &mut channel::InitSender,
) -> Result<()> {
    if let Some(container) = container {
        hooks::run_hooks(
            hooks.prestart().as_ref(),
            Some(&container.state),
            None,
            Some(init_pid),
            None,
        )
        .map_err(|err| {
            tracing::error!("failed to run prestart hooks: {}", err);
            err
        })?;

        hooks::run_hooks(
            hooks.create_runtime().as_ref(),
            Some(&container.state),
            None,
            Some(init_pid),
            None,
        )
        .map_err(|err| {
            tracing::error!("failed to run create runtime hooks: {}", err);
            err
        })?;
    }

    init_sender.hook_done()?;
    Ok(())
}

fn handle_mount_fd_request(
    service: Option<&MountFdService>,
    expected_request: Option<std::result::Result<MountMsg, IdmappedMountError>>,
    request: MountMsg,
    init_sender: &mut channel::InitSender,
) -> Result<()> {
    // Init blocks until it gets a reply, so answer it even when failing.
    let Some(service) = service else {
        if let Err(send_err) =
            init_sender.send_mount_fd_error("unexpected mount fd request".to_string())
        {
            tracing::warn!(?send_err, "failed to send mount fd error to init");
        }
        return Err(ProcessError::Channel(
            channel::ChannelError::UnexpectedInitMessage(Box::new(Message::AskMountFd(request))),
        ));
    };

    let expected = match expected_request {
        Some(Ok(expected)) => expected,
        Some(Err(err)) => {
            if let Err(send_err) = init_sender.send_mount_fd_error(format_error_chain(&err)) {
                tracing::warn!(?send_err, "failed to send mount fd error to init");
            }
            return Err(err.into());
        }
        None => {
            let err = IdmappedMountError::UnexpectedRequest {
                received: Box::new(request),
            };
            if let Err(send_err) = init_sender.send_mount_fd_error(format_error_chain(&err)) {
                tracing::warn!(?send_err, "failed to send mount fd error to init");
            }
            return Err(err.into());
        }
    };
    if expected != request {
        let err = IdmappedMountError::RequestMismatch {
            expected: Box::new(expected),
            received: Box::new(request),
        };
        if let Err(send_err) = init_sender.send_mount_fd_error(format_error_chain(&err)) {
            tracing::warn!(?send_err, "failed to send mount fd error to init");
        }
        return Err(err.into());
    }

    // Main process -> worker: block until the worker replies.
    match service.request_mount_fd(request) {
        Ok(mount_fd) => {
            // Main process -> init: send the fd over the init channel.
            init_sender.send_mount_fd_reply(mount_fd.as_raw_fd())?;
            // Dropping `mount_fd` is safe: SCM_RIGHTS already duplicated it.
            Ok(())
        }
        Err(err) => {
            if let Err(send_err) = init_sender.send_mount_fd_error(err.to_string()) {
                tracing::warn!(?send_err, "failed to send mount fd error to init");
            }
            Err(err.into())
        }
    }
}

#[cfg(feature = "libseccomp")]
fn handle_seccomp_notify(
    container: Option<&Container>,
    container_type: ContainerType,
    init_pid: Pid,
    seccomp: &oci_spec::runtime::LinuxSeccomp,
    seccomp_fd: OwnedFd,
    init_sender: &mut channel::InitSender,
) -> Result<()> {
    let state = crate::process::seccomp_listener::build_container_process_state(
        container,
        container_type,
        init_pid,
        seccomp,
    )?;

    let listener_path = seccomp
        .listener_path()
        .as_ref()
        .ok_or(crate::process::seccomp_listener::SeccompListenerError::MissingListenerPath)?;
    let encoded_state = serde_json::to_vec(&state)
        .map_err(crate::process::seccomp_listener::SeccompListenerError::EncodeState)?;
    crate::process::seccomp_listener::sync_seccomp_send_msg(
        listener_path,
        &encoded_state,
        seccomp_fd.as_raw_fd(),
    )?;
    init_sender.seccomp_notify_done()?;
    // `seccomp_fd` is dropped here, closing the duplicated fd. The SCM_RIGHTS
    // msg already duplicated the fd to the process behind the listener.
    Ok(())
}

fn setup_mapping(config: &UserNamespaceConfig, pid: Pid) -> Result<()> {
    tracing::debug!("write mapping for pid {:?}", pid);
    if !config.privileged {
        // The main process is running as an unprivileged user and cannot write the mapping
        // until "deny" has been written to setgroups. See CVE-2014-8989.
        std::fs::write(format!("/proc/{pid}/setgroups"), "deny")
            .map_err(ProcessError::SetGroupsDeny)?;
    }

    config.write_uid_mapping(pid).map_err(|err| {
        tracing::error!("failed to write uid mapping for pid {:?}: {}", pid, err);
        err
    })?;
    config.write_gid_mapping(pid).map_err(|err| {
        tracing::error!("failed to write gid mapping for pid {:?}: {}", pid, err);
        err
    })?;
    Ok(())
}

/// Builds the payload to write to the kernel's `/proc/<pid>/timens_offsets`
/// from the spec's `timeOffsets`.
fn build_timens_offsets(linux: &Linux) -> Option<String> {
    let offsets = linux.time_offsets().as_ref()?;
    if offsets.is_empty() {
        return None;
    }
    let time_ns = linux
        .namespaces()
        .as_ref()?
        .iter()
        .find(|ns| ns.typ() == LinuxNamespaceType::Time)?;
    // Only set offsets when creating a new time namespace (no path to join).
    if time_ns.path().is_some() {
        return None;
    }
    Some(
        offsets
            .iter()
            .map(|(clock_type, offset)| {
                format!(
                    "{clock_type} {} {}",
                    offset.secs().unwrap_or(0),
                    offset.nanosecs().unwrap_or(0)
                )
            })
            .collect::<Vec<_>>()
            .join("\n"),
    )
}

/// Moves configured network devices from the host to the container's network namespace.
/// This runs after the init process has joined its namespace, then transfers each
/// configured device while preserving network addresses.
fn handle_setup_network_device(
    linux: &Linux,
    init_pid: Pid,
    init_sender: &mut channel::InitSender,
) -> Result<()> {
    // Builder validation should make these cases unreachable. Return an error
    // instead of silently skipping the reply init is waiting for.
    let devices = match linux.net_devices() {
        Some(devs) if !devs.is_empty() => devs,
        _ => {
            return Err(ProcessError::NetworkDeviceSetup(
                "no network devices are configured",
            ));
        }
    };
    let net_ns = linux
        .namespaces()
        .as_ref()
        .and_then(|namespaces| {
            namespaces
                .iter()
                .find(|ns| ns.typ() == LinuxNamespaceType::Network)
        })
        .ok_or(ProcessError::NetworkDeviceSetup(
            "the network namespace is not configured",
        ))?;

    // the container init process has already joined the provided net namespace,
    // so we can use the process's net ns path directly.
    let default_ns_path = PathBuf::from(format!("/proc/{}/ns/net", init_pid.as_raw()));
    let ns_path = net_ns.path().as_deref().unwrap_or(&default_ns_path);

    // Open the network namespace file and validate it exists before moving devices
    let netns_file = File::open(ns_path).map_err(|err| {
        tracing::error!(
            "failed to open network namespace at {}: {}",
            ns_path.display(),
            err
        );
        ProcessError::Network(err.into())
    })?;
    let netns_fd = netns_file.as_raw_fd();

    // If moving any of the network devices fails, we return an error immediately.
    // The runtime spec requires that the kernel handles moving back any devices
    // that were successfully moved before the failure occurred.
    // See: https://github.com/opencontainers/runtime-spec/blob/27cb0027fd92ef81eda1ea3a8153b8337f56d94a/config-linux.md#namespace-lifecycle-and-container-termination
    let addrs_map = devices
        .iter()
        .map(|(name, net_dev)| {
            let addrs = dev_change_net_namespace(name, netns_fd, net_dev).map_err(|err| {
                tracing::error!("failed to dev_change_net_namespace: {}", err);
                err
            })?;
            Ok((name.clone(), addrs))
        })
        .collect::<Result<HashMap<String, Vec<crate::network::cidr::CidrAddress>>>>()?;
    init_sender.move_network_device(addrs_map)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fs;

    use anyhow::Result;
    use nix::sched::{CloneFlags, unshare};
    use nix::unistd::{self, getgid, getuid};
    use oci_spec::runtime::{LinuxIdMappingBuilder, MountBuilder};
    use serial_test::serial;

    use super::*;
    use crate::process::channel::{intermediate_channel, main_channel};
    use crate::syscall::syscall::SyscallType;
    use crate::user_ns::UserNamespaceIDMapper;

    fn mount_fd_request() -> Message {
        Message::AskMountFd(MountMsg {
            source: PathBuf::from("/src"),
            idmap: None,
            clone_mount_tree_recursively: false,
        })
    }

    fn expected_mount_fd_request() -> Result<MountMsg> {
        let mount = MountBuilder::default()
            .destination(PathBuf::from("/mnt"))
            .typ("bind")
            .source(PathBuf::from("/src"))
            .options(vec!["bind".to_string(), "idmap".to_string()])
            .build()?;
        let request = crate::process::idmapped_mount::mount_fd_request(&mount)
            .map_err(ProcessError::IdmappedMount)?;
        Ok(request)
    }

    #[test]
    fn init_request_sequence_accepts_requests_in_order() {
        let mut sequence = InitRequestSequence::from_requirements(false, true, true, true);

        assert_eq!(
            sequence.accept(&Message::HookRequest).unwrap(),
            InitRequest::Hooks
        );
        assert_eq!(
            sequence.accept(&Message::SetupNetworkDeviceReady).unwrap(),
            InitRequest::Network
        );
        assert_eq!(
            sequence.accept(&Message::SeccompNotify).unwrap(),
            InitRequest::Seccomp
        );
        assert_eq!(
            sequence.accept(&Message::InitReady).unwrap(),
            InitRequest::Ready
        );
    }

    #[test]
    fn init_request_sequence_accepts_hooks_and_network_in_any_order() {
        let mut sequence = InitRequestSequence::from_requirements(false, true, true, true);

        assert_eq!(
            sequence.accept(&Message::SetupNetworkDeviceReady).unwrap(),
            InitRequest::Network
        );
        assert_eq!(
            sequence.accept(&Message::HookRequest).unwrap(),
            InitRequest::Hooks
        );
        assert_eq!(
            sequence.accept(&Message::SeccompNotify).unwrap(),
            InitRequest::Seccomp
        );
        assert_eq!(
            sequence.accept(&Message::InitReady).unwrap(),
            InitRequest::Ready
        );
    }

    #[test]
    fn init_request_sequence_skips_optional_requests() {
        let mut sequence = InitRequestSequence::from_requirements(false, false, true, false);

        assert_eq!(
            sequence.accept(&Message::SetupNetworkDeviceReady).unwrap(),
            InitRequest::Network
        );
        assert_eq!(
            sequence.accept(&Message::InitReady).unwrap(),
            InitRequest::Ready
        );
    }

    #[test]
    fn init_request_sequence_accepts_ready_when_no_setup_is_required() {
        let mut sequence = InitRequestSequence::from_requirements(false, false, false, false);

        assert_eq!(
            sequence.accept(&Message::InitReady).unwrap(),
            InitRequest::Ready
        );
    }

    #[test]
    fn init_request_sequence_accepts_repeatable_mount_requests() {
        let mut sequence = InitRequestSequence::from_requirements(true, true, false, false);

        assert_eq!(
            sequence.accept(&mount_fd_request()).unwrap(),
            InitRequest::MountFd
        );
        assert_eq!(
            sequence.accept(&mount_fd_request()).unwrap(),
            InitRequest::MountFd
        );
        assert_eq!(
            sequence.accept(&Message::HookRequest).unwrap(),
            InitRequest::Hooks
        );

        let err = sequence.accept(&mount_fd_request()).unwrap_err();
        assert!(matches!(
            err,
            channel::ChannelError::UnexpectedInitMessage(_)
        ));
    }

    #[test]
    fn init_request_sequence_closes_mount_requests_at_ready() {
        let mut sequence = InitRequestSequence::from_requirements(true, false, false, false);

        assert_eq!(
            sequence.accept(&mount_fd_request()).unwrap(),
            InitRequest::MountFd
        );
        assert_eq!(
            sequence.accept(&Message::InitReady).unwrap(),
            InitRequest::Ready
        );
    }

    #[test]
    fn init_request_sequence_rejects_seccomp_while_setup_is_pending() {
        let mut sequence = InitRequestSequence::from_requirements(false, true, true, true);

        let err = sequence.accept(&Message::SeccompNotify).unwrap_err();
        assert!(matches!(
            err,
            channel::ChannelError::UnexpectedInitMessage(_)
        ));
    }

    #[test]
    fn init_request_sequence_rejects_duplicate_request() {
        let mut sequence = InitRequestSequence::from_requirements(false, true, false, false);
        sequence.accept(&Message::HookRequest).unwrap();

        let err = sequence.accept(&Message::HookRequest).unwrap_err();
        assert!(matches!(
            err,
            channel::ChannelError::UnexpectedInitMessage(_)
        ));
    }

    #[test]
    fn init_request_sequence_rejects_ready_while_setup_is_pending() {
        let mut sequence = InitRequestSequence::from_requirements(false, false, true, false);

        let err = sequence.accept(&Message::InitReady).unwrap_err();
        assert!(matches!(
            err,
            channel::ChannelError::UnexpectedInitMessage(_)
        ));
    }

    #[test]
    fn init_request_sequence_rejects_ready_while_seccomp_is_pending() {
        let mut sequence = InitRequestSequence::from_requirements(false, false, false, true);

        let err = sequence.accept(&Message::InitReady).unwrap_err();
        assert!(matches!(
            err,
            channel::ChannelError::UnexpectedInitMessage(_)
        ));
    }

    #[test]
    fn init_request_sequence_rejects_seccomp_when_not_required() {
        let mut sequence = InitRequestSequence::from_requirements(false, false, false, false);

        let err = sequence.accept(&Message::SeccompNotify).unwrap_err();
        assert!(matches!(
            err,
            channel::ChannelError::UnexpectedInitMessage(_)
        ));
    }

    #[test]
    fn handle_mount_fd_request_without_service_is_unexpected() -> Result<()> {
        let (mut init_sender, mut init_receiver) = channel::init_channel()?;
        let expected_request = expected_mount_fd_request()?;
        let Message::AskMountFd(request) = mount_fd_request() else {
            unreachable!()
        };

        let err =
            handle_mount_fd_request(None, Some(Ok(expected_request)), request, &mut init_sender)
                .unwrap_err();
        assert!(matches!(
            err,
            ProcessError::Channel(channel::ChannelError::UnexpectedInitMessage(_))
        ));
        let reply_err = init_receiver.wait_for_mount_fd_reply().unwrap_err();
        assert!(matches!(reply_err, channel::ChannelError::MountFdError(_)));
        Ok(())
    }

    #[test]
    fn handle_mount_fd_request_forwards_fd_to_init() -> Result<()> {
        let (mut init_sender, mut init_receiver) = channel::init_channel()?;
        let service = MountFdService::start(Pid::this(), SyscallType::Test)
            .map_err(ProcessError::IdmappedMount)?;
        let request = expected_mount_fd_request()?;

        handle_mount_fd_request(
            Some(&service),
            Some(Ok(request.clone())),
            request,
            &mut init_sender,
        )?;

        let mount_fd = init_receiver.wait_for_mount_fd_reply()?;
        assert!(mount_fd.as_raw_fd() >= 0);
        Ok(())
    }

    #[test]
    fn handle_mount_fd_request_rejects_request_that_differs_from_spec() -> Result<()> {
        let (mut init_sender, mut init_receiver) = channel::init_channel()?;
        let service = MountFdService::start(Pid::this(), SyscallType::Test)
            .map_err(ProcessError::IdmappedMount)?;
        let expected_request = expected_mount_fd_request()?;
        let Message::AskMountFd(request) = mount_fd_request() else {
            unreachable!()
        };

        let err = handle_mount_fd_request(
            Some(&service),
            Some(Ok(expected_request)),
            request,
            &mut init_sender,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            ProcessError::IdmappedMount(IdmappedMountError::RequestMismatch { .. })
        ));
        let reply_err = init_receiver.wait_for_mount_fd_reply().unwrap_err();
        assert!(matches!(reply_err, channel::ChannelError::MountFdError(_)));
        Ok(())
    }

    #[test]
    fn handle_mount_fd_request_rejects_request_after_expected_mounts() -> Result<()> {
        let (mut init_sender, mut init_receiver) = channel::init_channel()?;
        let service = MountFdService::start(Pid::this(), SyscallType::Test)
            .map_err(ProcessError::IdmappedMount)?;
        let request = expected_mount_fd_request()?;

        let err =
            handle_mount_fd_request(Some(&service), None, request, &mut init_sender).unwrap_err();
        assert!(matches!(
            err,
            ProcessError::IdmappedMount(IdmappedMountError::UnexpectedRequest { .. })
        ));
        let reply_err = init_receiver.wait_for_mount_fd_reply().unwrap_err();
        assert!(matches!(reply_err, channel::ChannelError::MountFdError(_)));
        Ok(())
    }

    #[test]
    fn handle_mount_fd_request_reports_worker_error_to_init() -> Result<()> {
        let (mut init_sender, mut init_receiver) = channel::init_channel()?;
        let service = MountFdService::start(Pid::from_raw(-1), SyscallType::Test)
            .map_err(ProcessError::IdmappedMount)?;
        let request = expected_mount_fd_request()?;

        let err = handle_mount_fd_request(
            Some(&service),
            Some(Ok(request.clone())),
            request,
            &mut init_sender,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            ProcessError::IdmappedMount(IdmappedMountError::JoinMountNamespace(_))
        ));
        let reply_err = init_receiver.wait_for_mount_fd_reply().unwrap_err();
        assert!(matches!(reply_err, channel::ChannelError::MountFdError(_)));
        Ok(())
    }

    #[test]
    #[serial]
    fn setup_uid_mapping_should_succeed() -> Result<()> {
        let uid_mapping = LinuxIdMappingBuilder::default()
            .host_id(getuid())
            .container_id(0u32)
            .size(1u32)
            .build()?;
        let uid_mappings = vec![uid_mapping];
        let tmp = tempfile::tempdir()?;
        let id_mapper = UserNamespaceIDMapper::new_test(tmp.path().to_path_buf());
        let ns_config = UserNamespaceConfig {
            uid_mappings: Some(uid_mappings),
            privileged: true,
            id_mapper: id_mapper.clone(),
            ..Default::default()
        };
        let (mut parent_sender, mut parent_receiver) = main_channel()?;
        let (mut child_sender, mut child_receiver) = intermediate_channel()?;
        match unsafe { unistd::fork()? } {
            unistd::ForkResult::Parent { child } => {
                parent_receiver.wait_for_mapping_request()?;
                parent_receiver.close()?;

                // In test, we fake the uid path in /proc/{pid}/uid_map, so we
                // need to ensure the path exists before we write the mapping.
                // The path requires the pid we use, so we can only do do after
                // obtaining the child pid here.
                id_mapper.ensure_uid_path(&child)?;
                setup_mapping(&ns_config, child)?;
                let line = fs::read_to_string(id_mapper.get_uid_path(&child))?;
                let split_lines = line.split_whitespace();
                for (act, expect) in split_lines.zip([
                    uid_mapping.container_id().to_string(),
                    uid_mapping.host_id().to_string(),
                    uid_mapping.size().to_string(),
                ]) {
                    assert_eq!(act, expect);
                }
                child_sender.mapping_written()?;
                child_sender.close()?;
            }
            unistd::ForkResult::Child => {
                prctl::set_dumpable(true).unwrap();
                unshare(CloneFlags::CLONE_NEWUSER)?;
                parent_sender.identifier_mapping_request()?;
                parent_sender.close()?;
                child_receiver.wait_for_mapping_ack()?;
                child_receiver.close()?;
                std::process::exit(0);
            }
        }
        Ok(())
    }

    #[test]
    #[serial]
    fn setup_gid_mapping_should_succeed() -> Result<()> {
        let gid_mapping = LinuxIdMappingBuilder::default()
            .host_id(getgid())
            .container_id(0u32)
            .size(1u32)
            .build()?;
        let gid_mappings = vec![gid_mapping];
        let tmp = tempfile::tempdir()?;
        let id_mapper = UserNamespaceIDMapper::new_test(tmp.path().to_path_buf());
        let ns_config = UserNamespaceConfig {
            gid_mappings: Some(gid_mappings),
            id_mapper: id_mapper.clone(),
            ..Default::default()
        };
        let (mut parent_sender, mut parent_receiver) = main_channel()?;
        let (mut child_sender, mut child_receiver) = intermediate_channel()?;
        match unsafe { unistd::fork()? } {
            unistd::ForkResult::Parent { child } => {
                parent_receiver.wait_for_mapping_request()?;
                parent_receiver.close()?;

                // In test, we fake the gid path in /proc/{pid}/gid_map, so we
                // need to ensure the path exists before we write the mapping.
                // The path requires the pid we use, so we can only do do after
                // obtaining the child pid here.
                id_mapper.ensure_gid_path(&child)?;
                setup_mapping(&ns_config, child)?;
                let line = fs::read_to_string(id_mapper.get_gid_path(&child))?;
                let split_lines = line.split_whitespace();
                for (act, expect) in split_lines.zip([
                    gid_mapping.container_id().to_string(),
                    gid_mapping.host_id().to_string(),
                    gid_mapping.size().to_string(),
                ]) {
                    assert_eq!(act, expect);
                }
                assert_eq!(
                    fs::read_to_string(format!("/proc/{}/setgroups", child.as_raw()))?,
                    "deny\n",
                );
                child_sender.mapping_written()?;
                child_sender.close()?;
            }
            unistd::ForkResult::Child => {
                prctl::set_dumpable(true).unwrap();
                unshare(CloneFlags::CLONE_NEWUSER)?;
                parent_sender.identifier_mapping_request()?;
                parent_sender.close()?;
                child_receiver.wait_for_mapping_ack()?;
                child_receiver.close()?;
                std::process::exit(0);
            }
        }
        Ok(())
    }
}
