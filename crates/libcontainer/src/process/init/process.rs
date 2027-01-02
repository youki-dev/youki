use std::collections::HashMap;
use std::io::{Read, Write};
use std::os::fd::{AsFd, BorrowedFd, FromRawFd, OwnedFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::{env, fs, mem};

use nix::fcntl::{AT_FDCWD, OFlag, open};
use nix::mount::{MntFlags, MsFlags};
use nix::sched::CloneFlags;
use nix::sys::stat::{Mode, fstat};
use nix::sys::statfs::statfs;
use nix::unistd::{self, Gid, Uid, dup2_stderr, dup2_stdin, dup2_stdout, setsid};
use oci_spec::runtime::{
    IOPriorityClass, LinuxIOPriority, LinuxNamespaceType, LinuxNetDevice, LinuxPersonalityDomain,
    LinuxSchedulerFlag, LinuxSchedulerPolicy, Scheduler, Spec, User,
};
use pathrs::Root;
use pathrs::flags::OpenFlags;
use pathrs::procfs::{ProcfsBase, ProcfsHandle, ProcfsHandleBuilder};

use super::Result;
use super::context::InitContext;
use super::error::InitProcessError;
use crate::config::PersonalityDomain;
use crate::error::MissingSpecError;
use crate::namespaces::Namespaces;
use crate::network::address::AddressClient;
use crate::network::link::LinkClient;
use crate::network::network_device::{resolve_device_name, setup_addresses_in_network_namespace};
use crate::network::wrapper::create_network_client;
use crate::process::args::{ContainerArgs, ContainerType};
use crate::process::{channel, memory_policy};
use crate::rootfs::device::{open_device_fd, verify_dev_null};
use crate::rootfs::utils::mkdir_all;
use crate::rootfs::{PendingReadonly, RootFS};
#[cfg(feature = "libseccomp")]
use crate::seccomp;
use crate::syscall::{Syscall, SyscallError, linux};
use crate::user_ns::UserNamespaceConfig;
use crate::{apparmor, capabilities, hooks, selinux, tty, utils};

// Some variables are unused in the case where libseccomp feature is not enabled.
#[allow(unused_variables)]
pub fn container_init_process(
    args: &ContainerArgs,
    main_sender: &mut channel::MainSender,
    init_receiver: &mut channel::InitReceiver,
) -> Result<()> {
    let mut ctx = InitContext::try_from(args)?;
    let terminal = ctx.process.terminal().unwrap_or_default();

    setsid().map_err(|err| {
        tracing::error!(?err, "failed to setsid to create a session");
        InitProcessError::NixOther(err)
    })?;

    set_io_priority(ctx.syscall.as_ref(), ctx.process.io_priority())?;

    setup_scheduler(ctx.process.scheduler())?;

    memory_policy::setup_memory_policy(ctx.linux.memory_policy(), ctx.syscall.as_ref())?;

    // No console (no socket, no terminal): pass the provided stdio through now
    if args.console_socket.is_none() && !terminal {
        if let Some(stdin) = args.stdin {
            let stdin = unsafe { OwnedFd::from_raw_fd(stdin) };
            dup2_stdin(&stdin).map_err(InitProcessError::NixOther)?;
        }
        if let Some(stdout) = args.stdout {
            let stdout = unsafe { OwnedFd::from_raw_fd(stdout) };
            dup2_stdout(&stdout).map_err(InitProcessError::NixOther)?;
        }
        if let Some(stderr) = args.stderr {
            let stderr = unsafe { OwnedFd::from_raw_fd(stderr) };
            dup2_stderr(&stderr).map_err(InitProcessError::NixOther)?;
        }
    }

    apply_rest_namespaces(&ctx.ns, ctx.spec, ctx.syscall.as_ref())?;

    if let Some(true) = ctx.process.no_new_privileges() {
        prctl::set_no_new_privileges(true).map_err(|errno| {
            let err = nix::errno::Errno::from_raw(errno);
            tracing::error!(?err, "failed to set no_new_privileges");
            InitProcessError::NixOther(err)
        })?;
    }

    let mut pending_readonly = PendingReadonly::default();
    if matches!(args.container_type, ContainerType::InitContainer) {
        let in_user_ns = utils::is_in_new_userns().map_err(InitProcessError::Io)?;
        let bind_service = ctx.ns.get(LinuxNamespaceType::User)?.is_some() || in_user_ns;
        let rootfs = RootFS::new();
        pending_readonly = rootfs
            .prepare_rootfs(
                ctx.spec,
                ctx.rootfs,
                bind_service,
                ctx.ns.get(LinuxNamespaceType::Cgroup)?.is_some(),
            )
            .map_err(|err| {
                tracing::error!(?err, "failed to prepare rootfs");
                InitProcessError::RootFS(err)
            })?;

        if let Some(hooks) = ctx.hooks {
            // send a request to the main process to run prestart and create_runtime hooks.
            // prestart and create_runtime hook needs to be called after the namespace setup, but
            // before pivot_root is called. This runs in the runtime(not container) namespaces.
            main_sender.hook_request()?;
            init_receiver.wait_for_hook_request_done()?;

            // create_container hook needs to be called after the namespace setup, but
            // before pivot_root is called. This runs in the container namespaces.
            hooks::run_hooks(
                hooks.create_container().as_ref(),
                ctx.container.map(|c| &c.state),
                None,
                None,
                None,
            )
            .map_err(|err| {
                tracing::error!(?err, "failed to run create container hooks");
                InitProcessError::Hooks(err)
            })?;
        }

        // Entering into the rootfs jail. If mount namespace is specified, then
        // we use pivot_root, but if we are on the host mount namespace, we will
        // use simple chroot. Scary things will happen if you try to pivot_root
        // in the host mount namespace...
        do_pivot_root(ctx.syscall.as_ref(), &ctx.ns, args.no_pivot, ctx.rootfs)?;

        // As we have changed the root mount, from here on
        // logs are no longer visible in journalctl
        // so make sure that you bubble up any errors
        // and do not call unwrap() as any panics would not be correctly logged
        rootfs
            .adjust_root_mount_propagation(ctx.linux)
            .map_err(|err| {
                tracing::error!(?err, "failed to adjust root mount propagation");
                InitProcessError::RootFS(err)
            })?;

        reopen_dev_null().map_err(|err| {
            tracing::error!(?err, "failed to reopen /dev/null");
            err
        })?;

        if let Some(kernel_params) = ctx.linux.sysctl() {
            sysctl(kernel_params)?;
        }

        create_cwd(ctx.process.cwd())?;
    }

    // Setup console AFTER reopen_dev_null (for init) or at start (for exec).
    // This follows runc's order:
    //   - standard_init_linux.go: setupConsole() is called after prepareRootfs()
    //     (which includes pivotRoot and reOpenDevNull)
    //   - setns_init_linux.go: setupConsole() is called early
    // mount=true for init (mount /dev/console), false for exec (already mounted)
    // See: https://github.com/opencontainers/runc/blob/v1.4.0/libcontainer/standard_init_linux.go
    // See: https://github.com/opencontainers/runc/blob/v1.4.0/libcontainer/setns_init_linux.go
    let foreground_pty_fd = if args.console_socket.is_some() || terminal {
        let mount_console = matches!(args.container_type, ContainerType::InitContainer);
        match tty::setup_console(
            ctx.syscall.as_ref(),
            args.console_socket,
            mount_console,
            ctx.process.console_size(),
        )
        .map_err(|err| {
            tracing::error!(?err, "failed to set up tty");
            InitProcessError::Tty(err)
        })? {
            tty::PtyMaster::Foreground(fd) => Some(fd),
            tty::PtyMaster::SentToSocket => None,
        }
    } else {
        None
    };

    // Read-only tmpfs and /dev mounts stay writable up to here, as the console setup above
    // still mounts /dev/console.
    pending_readonly
        .make_readonly(ctx.syscall.as_ref())
        .map_err(|err| {
            tracing::error!(?err, "failed to make mounts read-only");
            InitProcessError::RootFS(err)
        })?;

    if let Some(personality) = ctx.linux.personality() {
        if let Some(flags) = personality.flags() {
            if !flags.is_empty() {
                tracing::error!("personality flag has not supported at this time");
                return Err(InitProcessError::UnsupportedPersonalityFlag);
            }
        }

        let domain = match personality.domain() {
            // https://github.com/opencontainers/runtime-spec/blob/main/config-linux.md#personality
            LinuxPersonalityDomain::PerLinux => PersonalityDomain::Linux,
            LinuxPersonalityDomain::PerLinux32 => PersonalityDomain::Linux32,
        };

        ctx.syscall.personality(domain).map_err(|err| {
            tracing::error!(?err, "failed to set linux personality ");
            InitProcessError::SyscallOther(err)
        })?;
    }

    if let Some(profile) = ctx.process.apparmor_profile() {
        apparmor::apply_profile(profile).map_err(|err| {
            tracing::error!(?err, "failed to apply apparmor profile");
            InitProcessError::AppArmor(err)
        })?;
    }

    if let Some(label) = ctx
        .process
        .selinux_label()
        .as_deref()
        .filter(|label| !label.is_empty())
    {
        selinux::set_exec_label(label).map_err(|err| {
            tracing::error!(?err, "failed to set the SELinux process label");
            InitProcessError::Selinux(err)
        })?;
    }

    if let Some(umask) = ctx.process.user().umask() {
        match Mode::from_bits(umask) {
            Some(mode) => {
                nix::sys::stat::umask(mode);
            }
            None => {
                return Err(InitProcessError::InvalidUmask(umask));
            }
        }
    }

    if matches!(args.container_type, ContainerType::InitContainer) {
        if ctx.rootfs_ro {
            let current_flags = statfs("/")
                .map_err(|err| {
                    tracing::error!(?err, "failed to statfs root '/' to get current mount flags");
                    InitProcessError::SyscallOther(SyscallError::Nix(err))
                })?
                .flags()
                .bits();
            ctx.syscall
                .mount(
                    None,
                    Path::new("/"),
                    None,
                    MsFlags::MS_RDONLY
                        | MsFlags::MS_REMOUNT
                        | MsFlags::MS_BIND
                        | MsFlags::from_bits_truncate(current_flags),
                    None,
                )
                .map_err(|err| {
                    tracing::error!(?err, "failed to remount root `/` as readonly");
                    InitProcessError::SyscallOther(err)
                })?;
        }

        if let Some(paths) = ctx.linux.readonly_paths() {
            // mount readonly path
            for path in paths {
                readonly_path(Path::new(path), ctx.syscall.as_ref()).map_err(|err| {
                    tracing::error!(?err, ?path, "failed to set readonly path");
                    err
                })?;
            }
        }

        if let Some(paths) = ctx.linux.masked_paths() {
            // mount masked paths
            masked_paths(paths, ctx.linux.mount_label(), ctx.syscall.as_ref()).map_err(|err| {
                tracing::error!(?err, "failed to set masked paths");
                err
            })?;
        }
    }

    let cwd = format!("{}", ctx.process.cwd().display());
    let do_chdir = if cwd.is_empty() {
        false
    } else {
        // This chdir must run before setting up the user.
        // This may allow the user running youki to access directories
        // that the container user cannot access.
        match unistd::chdir(ctx.process.cwd()) {
            std::result::Result::Ok(_) => false,
            // The container user may have access to a directory that the user
            // running youki does not, e.g. a volume owned by the container
            // user. Try again after setting up the user. chdir(2) reports
            // missing search permission as EACCES.
            Err(nix::Error::EACCES | nix::Error::EPERM) => true,
            Err(e) => {
                tracing::error!(?e, "failed to chdir");
                return Err(InitProcessError::NixOther(e));
            }
        }
    };

    set_supplementary_gids(
        ctx.process.user(),
        &args.user_ns_config,
        ctx.syscall.as_ref(),
    )
    .map_err(|err| {
        tracing::error!(?err, "failed to set supplementary gids");
        err
    })?;

    ctx.syscall
        .set_id(
            Uid::from_raw(ctx.process.user().uid()),
            Gid::from_raw(ctx.process.user().gid()),
        )
        .map_err(|err| {
            let uid = ctx.process.user().uid();
            let gid = ctx.process.user().gid();
            tracing::error!(?err, ?uid, ?gid, "failed to set uid and gid");
            InitProcessError::SyscallOther(err)
        })?;

    // Take care of LISTEN_FDS used for systemd-active-socket. If the value is
    // not 0, then we have to preserve those fds as well, and set up the correct
    // environment variables.
    let preserve_fds: i32 = match env::var("LISTEN_FDS") {
        std::result::Result::Ok(listen_fds_str) => {
            let listen_fds = match listen_fds_str.parse::<i32>() {
                std::result::Result::Ok(v) => v,
                Err(error) => {
                    tracing::warn!(
                        "LISTEN_FDS entered is not a fd. Ignore the value. {:?}",
                        error
                    );

                    0
                }
            };

            // The LISTEN_FDS will have to be passed to container init process.
            // The LISTEN_PID will be set to PID 1. Based on the spec, if
            // LISTEN_FDS is 0, the variable should be unset, so we just ignore
            // it here, if it is 0.
            if listen_fds > 0 {
                ctx.envs
                    .insert("LISTEN_FDS".to_owned(), listen_fds.to_string());
                ctx.envs.insert("LISTEN_PID".to_owned(), 1.to_string());
            }

            args.preserve_fds + listen_fds
        }
        Err(env::VarError::NotPresent) => args.preserve_fds,
        Err(env::VarError::NotUnicode(value)) => {
            tracing::warn!(
                "LISTEN_FDS entered is malformed: {:?}. Ignore the value.",
                &value
            );
            args.preserve_fds
        }
    };

    // Cleanup any extra file descriptors, so the new container process will not
    // leak a file descriptor from before execve gets executed. The first 3 fd will
    // stay open: stdio, stdout, and stderr. We would further preserve the next
    // "preserve_fds" number of fds. Set the rest of fd with CLOEXEC flag, so they
    // will be closed after execve into the container payload. We can't close the
    // fds immediately since we at least still need it for the pipe used to wait on
    // starting the container.
    //
    // Note: this should happen very late, in order to avoid accidentally leaking FDs
    // Please refer to https://github.com/opencontainers/runc/security/advisories/GHSA-xr7r-f8xq-vfvv for more details.
    ctx.syscall.close_range(preserve_fds).map_err(|err| {
        tracing::error!(?err, "failed to cleanup extra fds");
        InitProcessError::SyscallOther(err)
    })?;

    // Setup some operations in the network namespace.
    // This is done here before dropping capabilities because we need to be able to add IP addresses to the device
    // and set up the device.
    if let Some(network_devices) = ctx.linux.net_devices() {
        configure_container_network_devices(network_devices, main_sender, init_receiver).map_err(
            |err| {
                tracing::error!(?err, "failed to setup net_device");
                err
            },
        )?;
    }

    // Without no new privileges, seccomp is a privileged operation. We have to
    // do this before dropping capabilities. Otherwise, we should do it later,
    // as close to exec as possible.
    #[cfg(feature = "libseccomp")]
    if let Some(seccomp) = ctx.linux.seccomp() {
        if !ctx.process.no_new_privileges().unwrap_or(false) {
            let notify_fd = seccomp::initialize_seccomp(seccomp).map_err(|err| {
                tracing::error!(?err, "failed to initialize seccomp");
                err
            })?;
            sync_seccomp(notify_fd, main_sender, init_receiver).map_err(|err| {
                tracing::error!(?err, "failed to sync seccomp");
                err
            })?;
        }
    }
    #[cfg(not(feature = "libseccomp"))]
    if !ctx.process.no_new_privileges().unwrap_or(false) {
        tracing::warn!("seccomp not available, unable to enforce no_new_privileges!")
    }

    capabilities::reset_effective(ctx.syscall.as_ref()).map_err(|err| {
        tracing::error!(?err, "failed to reset effective capabilities");
        InitProcessError::SyscallOther(err)
    })?;
    if let Some(caps) = ctx.process.capabilities() {
        capabilities::drop_privileges(caps, ctx.syscall.as_ref()).map_err(|err| {
            tracing::error!(?err, "failed to drop capabilities");
            InitProcessError::SyscallOther(err)
        })?;
    }

    // Change directory to process.cwd if process.cwd is not empty
    if do_chdir {
        unistd::chdir(ctx.process.cwd()).map_err(|err| {
            let cwd = ctx.process.cwd();
            tracing::error!(?err, ?cwd, "failed to chdir to cwd");
            InitProcessError::NixOther(err)
        })?;
    }

    // Ensure that the current working directory is actually inside the container.
    verify_cwd().map_err(|err| {
        tracing::error!(?err, "failed to verify cwd");
        err
    })?;

    // Initialize seccomp profile right before we are ready to execute the
    // payload so as few syscalls will happen between here and payload exec. The
    // notify socket will still need network related syscalls.
    #[cfg(feature = "libseccomp")]
    if let Some(seccomp) = ctx.linux.seccomp() {
        if ctx.process.no_new_privileges().unwrap_or(false) {
            let notify_fd = seccomp::initialize_seccomp(seccomp).map_err(|err| {
                tracing::error!(?err, "failed to initialize seccomp");
                err
            })?;
            sync_seccomp(notify_fd, main_sender, init_receiver).map_err(|err| {
                tracing::error!(?err, "failed to sync seccomp");
                err
            })?;
        }
    }
    #[cfg(not(feature = "libseccomp"))]
    if ctx.process.no_new_privileges().unwrap_or(false) {
        tracing::warn!("seccomp not available, unable to set seccomp privileges!")
    }

    // add HOME into envs if not exists
    set_home_env_if_not_exists(&mut ctx.envs, ctx.process.user().uid().into());

    // Save a copy of the process environment for StartContainer hooks before
    // setup_envs consumes ctx.envs. This matches runc's behavior where
    // StartContainer hooks without explicit env use the container init
    // process's environment.
    let start_container_env = ctx.envs.clone();

    args.executor.validate(ctx.spec)?;
    args.executor.setup_envs(ctx.envs)?;

    // Notify main process that the init process is ready to execute the
    // payload.  Note, because we are already inside the pid namespace, the pid
    // outside the pid namespace should be recorded by the intermediate process
    // already.
    main_sender
        .init_ready(foreground_pty_fd.as_ref().map(|fd| fd.as_raw_fd()))
        .map_err(|err| {
            tracing::error!(
                ?err,
                "failed to notify main process that init process is ready"
            );
            InitProcessError::Channel(err)
        })?;
    main_sender.close().map_err(|err| {
        tracing::error!(?err, "failed to close down main sender in init process");
        InitProcessError::Channel(err)
    })?;

    // listing on the notify socket for container start command
    ctx.notify_listener
        .wait_for_container_start()
        .map_err(|err| {
            tracing::error!(?err, "failed to wait for container start");
            err
        })?;
    ctx.notify_listener.close().map_err(|err| {
        tracing::error!(?err, "failed to close notify socket");
        err
    })?;

    // start_container hook needs to be called after the namespace setup, but
    // before pivot_root is called. This runs in the container namespaces.
    if matches!(args.container_type, ContainerType::InitContainer) {
        if let Some(hooks) = ctx.hooks {
            hooks::run_hooks(
                hooks.start_container().as_ref(),
                ctx.container.map(|c| &c.state),
                None,
                None,
                Some(&start_container_env),
            )
            .map_err(|err| {
                tracing::error!(?err, "failed to run start container hooks");
                err
            })?;
        }
    }

    if ctx.process.args().is_none() {
        tracing::error!("on non-Windows, at least one process arg entry is required");
        Err(MissingSpecError::Args)?;
    }

    args.executor.exec(ctx.spec).map_err(|err| {
        tracing::error!(?err, "failed to execute payload");
        err
    })?;

    // Once the executor is executed without error, it should not return. For
    // example, the default executor is expected to call `exec` and replace the
    // current process.
    unreachable!("the executor should not return if it is successful.");
}

fn sysctl(kernel_params: &HashMap<String, String>) -> Result<()> {
    let procfs = ProcfsHandleBuilder::new().unmasked().build()?;
    let sys = PathBuf::from("sys");
    for (kernel_param, value) in kernel_params {
        tracing::debug!(
            "apply value {} to kernel parameter {}.",
            value,
            kernel_param
        );

        let subpath = sys.join(utils::normalize_sysctl_name(kernel_param, '/'));
        let mut f = procfs.open(
            ProcfsBase::ProcRoot,
            subpath,
            OpenFlags::O_WRONLY | OpenFlags::O_CLOEXEC,
        )?;
        f.write_all(value.as_bytes()).map_err(|err| {
            tracing::error!("failed to set sysctl {kernel_param}={value}: {err}");
            InitProcessError::Sysctl(err)
        })?;
    }

    Ok(())
}

// Makes a path read-only by bind mounting it over itself.
fn readonly_path(path: &Path, syscall: &dyn Syscall) -> Result<()> {
    // Open the path once, following symlinks as mount(2) does, so that the mount that
    // is made read-only is the one that covers what was opened.
    let target = match open(path, OFlag::O_PATH | OFlag::O_CLOEXEC, Mode::empty()) {
        Ok(fd) => fd,
        // ignore error if path is not exist.
        Err(nix::errno::Errno::ENOENT) => return Ok(()),
        Err(err) => {
            tracing::error!(?path, ?err, "failed to open readonly path");
            return Err(InitProcessError::MountPathReadonly(SyscallError::Nix(err)));
        }
    };

    let is_root = is_root_dir(&target).map_err(|err| {
        tracing::error!(?path, ?err, "failed to stat readonly path");
        InitProcessError::MountPathReadonly(SyscallError::Nix(err))
    })?;
    let result = if is_root {
        // A mount on top of the root is not seen by a process that is already in the
        // root, so the mount of the root itself has to be made read-only.
        set_mount_readonly(target.as_fd(), syscall)
    } else {
        bind_mount_readonly(&target, syscall)
    };
    result.map_err(|err| {
        tracing::error!(?path, ?err, "failed to mount path as readonly");
        InitProcessError::MountPathReadonly(err)
    })?;

    tracing::debug!("readonly path {:?} mounted", path);
    Ok(())
}

// Whether the fd refers to the root directory of this process, on the mount of the root.
// The mount ID is compared too, because the root directory can also be visible through
// another mount, where it is not the root of that mount.
fn is_root_dir(fd: &OwnedFd) -> nix::Result<bool> {
    const MASK: libc::c_uint = libc::STATX_INO | libc::STATX_MNT_ID;
    let fd = linux::statx(fd.as_fd(), c"", libc::AT_EMPTY_PATH, MASK)?;
    let root = linux::statx(AT_FDCWD, c"/", 0, MASK)?;
    let id = |st: &libc::statx| {
        (
            st.stx_mnt_id,
            st.stx_dev_major,
            st.stx_dev_minor,
            st.stx_ino,
        )
    };
    Ok(id(&fd) == id(&root))
}

// Makes the mount that the fd refers to read-only, but not the mounts below it.
fn set_mount_readonly(
    mount: BorrowedFd<'_>,
    syscall: &dyn Syscall,
) -> std::result::Result<(), SyscallError> {
    syscall.mount_setattr(
        mount,
        Path::new(""),
        linux::AT_EMPTY_PATH,
        &linux::MountAttr {
            attr_set: linux::MOUNT_ATTR_RDONLY
                | linux::MOUNT_ATTR_NOSUID
                | linux::MOUNT_ATTR_NODEV
                | linux::MOUNT_ATTR_NOEXEC,
            attr_clr: 0,
            propagation: 0,
            userns_fd: 0,
        },
        mem::size_of::<linux::MountAttr>(),
    )
}

// Bind mounts what target refers to over itself, read-only.
fn bind_mount_readonly(
    target: &OwnedFd,
    syscall: &dyn Syscall,
) -> std::result::Result<(), SyscallError> {
    // The mounts below the path are cloned too, but only the top one is made read-only.
    let mount_fd = syscall.open_tree(
        target.as_raw_fd(),
        None,
        (libc::OPEN_TREE_CLOEXEC as libc::c_uint)
            | (libc::OPEN_TREE_CLONE as libc::c_uint)
            | linux::AT_EMPTY_PATH
            | linux::AT_RECURSIVE,
    )?;
    set_mount_readonly(mount_fd.as_fd(), syscall)?;
    syscall.move_mount(
        mount_fd.as_fd(),
        None,
        target.as_fd(),
        None,
        linux::MOVE_MOUNT_F_EMPTY_PATH | linux::MOVE_MOUNT_T_EMPTY_PATH,
    )
}

// For files, bind mounts /dev/null over the top of the specified path.
// For directories, mounts read-only tmpfs over the top of the specified path.
fn masked_paths(
    paths: &Vec<String>,
    mount_label: &Option<String>,
    syscall: &dyn Syscall,
) -> Result<()> {
    let (dev_null_fd, dev_null_stat) =
        open_device_fd(Path::new("/dev/null")).map_err(InitProcessError::NixOther)?;
    verify_dev_null(&dev_null_stat).map_err(|err| {
        tracing::error!(?err, "invalid /dev/null device");
        InitProcessError::Device(err)
    })?;

    for path_str in paths {
        let path = Path::new(path_str);
        // Open the path once, following symlinks as runc and crun do, so that the
        // file that is checked is the one that gets masked.
        let target = match open(path, OFlag::O_PATH | OFlag::O_CLOEXEC, Mode::empty()) {
            Ok(fd) => fd,
            Err(nix::errno::Errno::ENOENT) => continue,
            Err(err) => {
                tracing::error!(?path, ?err, "failed to open masked path");
                return Err(InitProcessError::MountPathMasked(SyscallError::Nix(err)));
            }
        };
        let stat = fstat(&target).map_err(|err| {
            tracing::error!(?path, ?err, "failed to stat masked path");
            InitProcessError::MountPathMasked(SyscallError::Nix(err))
        })?;

        if stat.st_mode & libc::S_IFMT == libc::S_IFDIR {
            // Destination is a directory, mount a read-only tmpfs over the top of it.
            mount_masked_tmpfs(mount_label.as_deref(), &target, syscall).map_err(|err| {
                tracing::error!(?path, ?err, "failed to mount path as masked using tmpfs");
                InitProcessError::MountPathMasked(err)
            })?;
        } else {
            // Destination is a file, bind mount /dev/null over the top of it.
            mount_dev_null(&dev_null_fd, &target, syscall).map_err(|err| {
                tracing::error!(
                    ?path,
                    ?err,
                    "failed to mount path as masked using /dev/null"
                );
                InitProcessError::MountPathMasked(err)
            })?;
        }
    }

    Ok(())
}

// Bind mounts /dev/null on the file that target refers to. Unlike mount_from_fd,
// this does not look up a path again, so it never mounts on a symlink itself.
fn mount_dev_null(
    dev_null_fd: &OwnedFd,
    target: &OwnedFd,
    syscall: &dyn Syscall,
) -> std::result::Result<(), SyscallError> {
    let mount_fd = syscall.open_tree(
        dev_null_fd.as_raw_fd(),
        None,
        (libc::OPEN_TREE_CLOEXEC as libc::c_uint)
            | (libc::OPEN_TREE_CLONE as libc::c_uint)
            | (libc::AT_EMPTY_PATH as libc::c_uint),
    )?;
    syscall.move_mount(
        mount_fd.as_fd(),
        None,
        target.as_fd(),
        None,
        linux::MOVE_MOUNT_F_EMPTY_PATH | linux::MOVE_MOUNT_T_EMPTY_PATH,
    )
}

// Mounts a read-only tmpfs on the directory that target refers to.
fn mount_masked_tmpfs(
    mount_label: Option<&str>,
    target: &OwnedFd,
    syscall: &dyn Syscall,
) -> std::result::Result<(), SyscallError> {
    let fs_fd = syscall.fsopen(Some("tmpfs"), libc::FSOPEN_CLOEXEC)?;
    let set_string = |key, value| {
        syscall.fsconfig(
            fs_fd.as_fd(),
            linux::FSCONFIG_SET_STRING as u32,
            Some(key),
            Some(value),
            0,
        )
    };
    set_string("source", "tmpfs")?;
    if let Some(label) = mount_label {
        // Unlike in the data of mount(2), the label is not quoted: a comma in it
        // does not separate options here.
        set_string("context", label)?;
    }
    syscall.fsconfig(
        fs_fd.as_fd(),
        linux::FSCONFIG_SET_FLAG as u32,
        Some("ro"),
        None,
        0,
    )?;
    syscall.fsconfig(
        fs_fd.as_fd(),
        linux::FSCONFIG_CMD_CREATE as u32,
        None,
        None,
        0,
    )?;
    let mount_fd = syscall.fsmount(
        fs_fd.as_fd(),
        libc::FSMOUNT_CLOEXEC,
        Some(linux::MOUNT_ATTR_RDONLY),
    )?;
    syscall.move_mount(
        mount_fd.as_fd(),
        None,
        target.as_fd(),
        None,
        linux::MOVE_MOUNT_F_EMPTY_PATH | linux::MOVE_MOUNT_T_EMPTY_PATH,
    )
}

// Enter into rest of namespace. Note, we already entered into user and pid
// namespace. We also have to enter into mount namespace last since
// namespace may be bind to /proc path. The /proc path will need to be
// accessed before pivot_root.
fn apply_rest_namespaces(
    namespaces: &Namespaces,
    spec: &Spec,
    syscall: &dyn Syscall,
) -> Result<()> {
    namespaces
        .apply_namespaces(|ns_type| -> bool {
            ns_type != CloneFlags::CLONE_NEWUSER
                && ns_type != CloneFlags::CLONE_NEWPID
                && ns_type != crate::namespaces::CLONE_NEWTIME_FLAG
        })
        .map_err(|err| {
            tracing::error!(
                ?err,
                "failed to apply rest of the namespaces (exclude user and pid)"
            );
            InitProcessError::Namespaces(err)
        })?;

    // Only set the host name if entering into a new uts namespace
    if let Some(uts_namespace) = namespaces.get(LinuxNamespaceType::Uts)? {
        if uts_namespace.path().is_none() {
            if let Some(hostname) = spec.hostname() {
                syscall.set_hostname(hostname).map_err(|err| {
                    tracing::error!(?err, ?hostname, "failed to set hostname");
                    InitProcessError::SetHostname(err)
                })?;
            }

            if let Some(domainname) = spec.domainname() {
                syscall.set_domainname(domainname).map_err(|err| {
                    tracing::error!(?err, ?domainname, "failed to set domainname");
                    InitProcessError::SetDomainname(err)
                })?;
            }
        }
    }
    Ok(())
}

fn reopen_dev_null() -> Result<()> {
    // At this point we should be inside of the container and now
    // we can re-open /dev/null if it is in use to the /dev/null
    // in the container.
    let dev_null = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/null")
        .map_err(|err| {
            tracing::error!(?err, "failed to open /dev/null inside the container");
            InitProcessError::ReopenDevNull(err)
        })?;
    let dev_null_fstat_info = nix::sys::stat::fstat(&dev_null).map_err(|err| {
        tracing::error!(?err, "failed to fstat /dev/null inside the container");
        InitProcessError::NixOther(err)
    })?;
    verify_dev_null(&dev_null_fstat_info).map_err(|err| {
        tracing::error!(?err, "invalid /dev/null device inside the container");
        InitProcessError::Device(err)
    })?;

    // Check if stdin, stdout or stderr point to /dev/null
    for fd in 0..3 {
        let fstat_info =
            nix::sys::stat::fstat(unsafe { BorrowedFd::borrow_raw(fd) }).map_err(|err| {
                tracing::error!(?err, "failed to fstat stdio fd {}", fd);
                InitProcessError::NixOther(err)
            })?;

        if dev_null_fstat_info.st_rdev == fstat_info.st_rdev {
            // This FD points to /dev/null outside of the container.
            // Let's point to /dev/null inside of the container.
            let (res, stream) = match fd {
                0 => (nix::unistd::dup2_stdin(&dev_null), "stdin"),
                1 => (nix::unistd::dup2_stdout(&dev_null), "stdout"),
                2 => (nix::unistd::dup2_stderr(&dev_null), "stderr"),
                _ => unreachable!(),
            };

            res.map_err(|err| {
                tracing::error!(?err, "failed to dup2 {} to /dev/null", stream);
                InitProcessError::NixOther(err)
            })?;
        }
    }

    Ok(())
}

// umount or hide the target path. If the target path is mounted
// try to unmount it first if the unmount operation fails with EINVAL
// then mount a tmpfs with size 0k to hide the target path.
fn unmount_or_hide(syscall: &dyn Syscall, target: impl AsRef<Path>) -> Result<()> {
    let target_path = target.as_ref();
    match syscall.umount2(target_path, MntFlags::MNT_DETACH) {
        Ok(_) => Ok(()),
        Err(SyscallError::Nix(nix::errno::Errno::EINVAL)) => syscall
            .mount(
                None,
                target_path,
                Some("tmpfs"),
                MsFlags::MS_RDONLY,
                Some("size=0k"),
            )
            .map_err(InitProcessError::SyscallOther),
        Err(err) => Err(InitProcessError::SyscallOther(err)),
    }
}

fn move_root(syscall: &dyn Syscall, rootfs: &Path) -> Result<()> {
    unistd::chdir(rootfs).map_err(InitProcessError::NixOther)?;
    // umount /sys and /proc if they are mounted, the purpose is to
    // unmount or hide the /sys and /proc filesystems before the process changes its
    // root to the new rootfs. thus ensure that the /sys and /proc filesystems are not
    // accessible in the new rootfs. the logic is borrowed from crun
    // https://github.com/containers/crun/blob/53cd1c1c697d7351d0cad23708d29bf4a7980a3a/src/libcrun/linux.c#L2780
    unmount_or_hide(syscall, "/sys")?;
    unmount_or_hide(syscall, "/proc")?;
    syscall
        .mount(Some(rootfs), Path::new("/"), None, MsFlags::MS_MOVE, None)
        .map_err(|err| {
            tracing::error!(?err, ?rootfs, "failed to mount ms_move");
            InitProcessError::SyscallOther(err)
        })?;

    syscall.chroot(Path::new(".")).map_err(|err| {
        tracing::error!(?err, ?rootfs, "failed to chroot");
        InitProcessError::SyscallOther(err)
    })?;

    unistd::chdir("/").map_err(InitProcessError::NixOther)?;

    Ok(())
}

fn do_pivot_root(
    syscall: &dyn Syscall,
    namespaces: &Namespaces,
    no_pivot: bool,
    rootfs: impl AsRef<Path>,
) -> Result<()> {
    let rootfs_path = rootfs.as_ref();

    let handle_error = |err: SyscallError, msg: &str| -> InitProcessError {
        tracing::error!(?err, ?rootfs_path, msg);
        InitProcessError::SyscallOther(err)
    };

    match namespaces.get(LinuxNamespaceType::Mount)? {
        Some(_) if no_pivot => move_root(syscall, rootfs_path),
        Some(_) => syscall
            .pivot_rootfs(rootfs.as_ref())
            .map_err(|err| handle_error(err, "failed to pivot root")),
        None => syscall
            .chroot(rootfs_path)
            .map_err(|err| handle_error(err, "failed to chroot")),
    }
}

// Before 3.19 it was possible for an unprivileged user to enter an user namespace,
// become root and then call setgroups in order to drop membership in supplementary
// groups. This allowed access to files which blocked access based on being a member
// of these groups (see CVE-2014-8989)
//
// This leaves us with three scenarios:
//
// Unprivileged user starting a rootless container: The main process is running as an
// unprivileged user and therefore cannot write the mapping until "deny" has been written
// to /proc/{pid}/setgroups. Once written /proc/{pid}/setgroups cannot be reset and the
// setgroups system call will be disabled for all processes in this user namespace. This
// also means that we should detect if the user is unprivileged and additional gids have
// been specified and bail out early as this can never work. This is not handled here,
// but during the validation for rootless containers.
//
// Privileged user starting a rootless container: It is not necessary to write "deny" to
// /proc/setgroups in order to create the gid mapping and therefore we don't. This means
// that setgroups could be used to drop groups, but this is fine as the user is privileged
// and could do so anyway.
// We already have checked during validation if the specified supplemental groups fall into
// the range that are specified in the gid mapping and bail out early if they do not.
//
// Privileged user starting a normal container: The list from the spec is set as is,
// and an empty list drops the caller's supplementary groups.
//
fn set_supplementary_gids(
    user: &User,
    user_ns_config: &Option<UserNamespaceConfig>,
    syscall: &dyn Syscall,
) -> Result<()> {
    let mut setgroups = String::new();
    match ProcfsHandle::new()?.open(ProcfsBase::ProcSelf, "setgroups", OpenFlags::O_RDONLY) {
        Ok(mut handle) => {
            handle.read_to_string(&mut setgroups).map_err(|err| {
                tracing::error!(?err, "failed to read setgroups");
                InitProcessError::Io(err)
            })?;
        }
        // A missing file means setgroups is allowed, as in runc.
        Err(err) if err.kind() == pathrs::error::ErrorKind::OsError(Some(libc::ENOENT)) => {}
        Err(err) => return Err(err.into()),
    }

    set_supplementary_gids_with_setgroups(user, &setgroups, user_ns_config, syscall)
}

fn set_supplementary_gids_with_setgroups(
    user: &User,
    setgroups: &str,
    user_ns_config: &Option<UserNamespaceConfig>,
    syscall: &dyn Syscall,
) -> Result<()> {
    let gids: Vec<Gid> = user
        .additional_gids()
        .as_deref()
        .unwrap_or_default()
        .iter()
        .map(|gid| Gid::from_raw(*gid))
        .collect();

    if setgroups.trim() == "deny" {
        if gids.is_empty() {
            return Ok(());
        }
        tracing::error!("cannot set supplementary gids, setgroup is disabled");
        return Err(InitProcessError::SetGroupDisabled);
    }

    match user_ns_config {
        Some(r) if !r.privileged => {
            if gids.is_empty() {
                return Ok(());
            }
            // this should have been detected during validation
            unreachable!(
                "unprivileged users cannot set supplementary gids in containers with new user namespace"
            )
        }
        _ => syscall.set_groups(&gids).map_err(|err| {
            tracing::error!(?err, ?gids, "failed to set supplementary gids");
            InitProcessError::SyscallOther(err)
        }),
    }
}

/// set_io_priority set io priority
fn set_io_priority(syscall: &dyn Syscall, io_priority_op: &Option<LinuxIOPriority>) -> Result<()> {
    if let Some(io_priority) = io_priority_op {
        let io_prio_class_mapping: HashMap<_, _> = [
            (IOPriorityClass::IoprioClassRt, 1i64),
            (IOPriorityClass::IoprioClassBe, 2i64),
            (IOPriorityClass::IoprioClassIdle, 3i64),
        ]
        .iter()
        .filter_map(|(class, num)| match serde_json::to_string(&class) {
            Ok(class_str) => Some((class_str, *num)),
            Err(err) => {
                tracing::error!(?err, "failed to parse io priority class");
                None
            }
        })
        .collect();

        let iop_class = serde_json::to_string(&io_priority.class())
            .map_err(|err| InitProcessError::IoPriorityClass(err.to_string()))?;

        match io_prio_class_mapping.get(&iop_class) {
            Some(value) => {
                syscall
                    .set_io_priority(*value, io_priority.priority())
                    .map_err(|err| {
                        tracing::error!(?err, ?io_priority, "failed to set io_priority");
                        InitProcessError::SyscallOther(err)
                    })?;
            }
            None => {
                return Err(InitProcessError::IoPriorityClass(iop_class));
            }
        }
    }
    Ok(())
}

/// `libc::sched_attr` ends at `sched_period`. The kernel rejects the util clamp
/// flags unless the struct also has the two util fields that follow it.
#[repr(C)]
struct SchedAttr {
    base: libc::sched_attr,
    sched_util_min: u32,
    sched_util_max: u32,
}

/// Set the RT priority of a thread
fn setup_scheduler(sc_op: &Option<Scheduler>) -> Result<()> {
    if let Some(sc) = sc_op {
        let policy: u32 = match *sc.policy() {
            LinuxSchedulerPolicy::SchedOther => 0,
            LinuxSchedulerPolicy::SchedFifo => 1,
            LinuxSchedulerPolicy::SchedRr => 2,
            LinuxSchedulerPolicy::SchedBatch => 3,
            LinuxSchedulerPolicy::SchedIso => 4,
            LinuxSchedulerPolicy::SchedIdle => 5,
            LinuxSchedulerPolicy::SchedDeadline => 6,
        };
        let mut flags_value: u64 = 0;
        if let Some(flags) = sc.flags() {
            for flag in flags {
                match *flag {
                    LinuxSchedulerFlag::SchedResetOnFork => flags_value |= 0x01,
                    LinuxSchedulerFlag::SchedFlagReclaim => flags_value |= 0x02,
                    LinuxSchedulerFlag::SchedFlagDLOverrun => flags_value |= 0x04,
                    LinuxSchedulerFlag::SchedFlagKeepPolicy => flags_value |= 0x08,
                    LinuxSchedulerFlag::SchedFlagKeepParams => flags_value |= 0x10,
                    LinuxSchedulerFlag::SchedFlagUtilClampMin => flags_value |= 0x20,
                    LinuxSchedulerFlag::SchedFlagUtilClampMax => flags_value |= 0x40,
                }
            }
        }
        let a = SchedAttr {
            base: libc::sched_attr {
                // size of the structure should always be within u32 bounds,
                // so this unwrap should never fail
                size: mem::size_of::<SchedAttr>().try_into().unwrap(),
                sched_policy: policy,
                sched_flags: flags_value,
                sched_nice: sc.nice().unwrap_or(0),
                sched_priority: sc.priority().unwrap_or(0) as u32,
                sched_runtime: sc.runtime().unwrap_or(0),
                sched_deadline: sc.deadline().unwrap_or(0),
                sched_period: sc.period().unwrap_or(0),
            },
            sched_util_min: 0,
            sched_util_max: 0,
        };
        let result = unsafe { libc::syscall(libc::SYS_sched_setattr, 0, &raw const a, 0) };
        if let Err(err) = nix::errno::Errno::result(result) {
            tracing::error!(?err, "error setting scheduler");
            Err(InitProcessError::SchedSetattr(err.to_string()))?;
        }
    }
    Ok(())
}

#[cfg(feature = "libseccomp")]
fn sync_seccomp(
    fd: Option<i32>,
    main_sender: &mut channel::MainSender,
    init_receiver: &mut channel::InitReceiver,
) -> Result<()> {
    if let Some(fd) = fd {
        tracing::debug!("init process sync seccomp, notify fd: {}", fd);
        main_sender.seccomp_notify_request(fd).map_err(|err| {
            tracing::error!(?err, "failed to send seccomp notify request");
            InitProcessError::Channel(err)
        })?;
        init_receiver
            .wait_for_seccomp_request_done()
            .map_err(|err| {
                tracing::error!(?err, "failed to wait for seccomp request done");
                InitProcessError::Channel(err)
            })?;
        // Once we are sure the seccomp notify fd is sent, we can safely close
        // it. The fd is now duplicated to the main process and sent to seccomp
        // listener.
        let _ = unistd::close(fd);
    }

    Ok(())
}

fn configure_container_network_devices(
    net_device: &HashMap<String, LinuxNetDevice>,
    main_sender: &mut channel::MainSender,
    init_receiver: &mut channel::InitReceiver,
) -> Result<()> {
    if net_device.is_empty() {
        return Ok(());
    }

    main_sender.network_setup_ready()?;

    let addrs_map = init_receiver.wait_for_move_network_device()?;
    for (name, net_dev) in net_device {
        if let Some(cidr_addrs) = addrs_map.get(name) {
            // Get the device's final name (use configured name if provided, otherwise use original name)
            let new_name = resolve_device_name(net_dev, name.as_str());

            // Create network clients
            let mut link_client = LinkClient::new(create_network_client()).map_err(|err| {
                tracing::error!(?err, "failed to create link client");
                err
            })?;
            let mut addr_client = AddressClient::new(create_network_client()).map_err(|err| {
                tracing::error!(?err, "failed to create address client");
                err
            })?;

            // Get the device index
            let ns_link = link_client.get_by_name(new_name).map_err(|err| {
                tracing::error!(?err, "failed to get device by name: {}", new_name);
                err
            })?;

            // Assign IP addresses to the device
            setup_addresses_in_network_namespace(
                cidr_addrs,
                ns_link.header.index,
                new_name,
                &mut addr_client,
            )
            .map_err(|err| {
                tracing::error!(?err, "failed to setup addresses for device: {}", new_name);
                err
            })?;

            // Bring the device up
            link_client.set_up(ns_link.header.index).map_err(|err| {
                tracing::error!(?err, "failed to bring up device: {}", new_name);
                err
            })?;
        }
    }

    Ok(())
}

// Creates the cwd of the container process if it does not exist, as runc and crun do.
// This must run after pivot_root, so that the path is resolved inside the container,
// and before the rootfs is made read-only.
fn create_cwd(cwd: &Path) -> Result<()> {
    // Without a mount namespace, a relative path is resolved outside of the rootfs.
    if !cwd.is_absolute() {
        return Ok(());
    }

    // pathrs does not follow magic links, which can lead out of the rootfs even after
    // pivot_root.
    let root = Root::open("/")?;
    if let Err(err) = mkdir_all(&root, cwd, &fs::Permissions::from_mode(0o755)) {
        // The cwd may still be usable, e.g. if only the container user can reach it. The
        // chdir before or after setting up the user reports the error if it is not.
        tracing::debug!(?err, ?cwd, "failed to create cwd");
    }
    Ok(())
}

// verifyCwd ensures that the current directory is actually inside the mount
// namespace root of the current process.
// Please refer to https://github.com/opencontainers/runc/security/advisories/GHSA-xr7r-f8xq-vfvv for more details.
fn verify_cwd() -> Result<()> {
    let cwd = unistd::getcwd().map_err(|err| {
        if let nix::errno::Errno::ENOENT = err {
            // https://man7.org/linux/man-pages/man2/getcwd.2.html
            // ENOENT The current working directory has been unlinked.
            InitProcessError::InvalidCwd(err)
        } else {
            InitProcessError::NixOther(err)
        }
    })?;

    if !cwd.is_absolute() {
        // This should never happen, but just in case.
        return Err(InitProcessError::InvalidCwd(nix::errno::Errno::ENOENT));
    }

    Ok(())
}

/// Set the HOME environment variable if it is not already set or is empty.
fn set_home_env_if_not_exists(envs: &mut HashMap<String, String>, uid: Uid) {
    if envs.get("HOME").is_none_or(|v| v.is_empty()) {
        if let Some(dir_home) = utils::get_user_home(uid.into()) {
            set_home_from_path(envs, &dir_home);
        }
    }
}

/// Set the HOME environment variable if dir_home string is valid UTF-8
fn set_home_from_path(envs: &mut HashMap<String, String>, dir_home: &Path) {
    if let Some(home_str) = dir_home.to_str() {
        envs.insert("HOME".to_owned(), home_str.to_owned());
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;
    use std::fs;
    use std::os::unix::ffi::OsStrExt;
    use std::path::{Path, PathBuf};

    use anyhow::Result;
    #[cfg(feature = "libseccomp")]
    use nix::unistd;
    use nix::unistd::{Uid, User as NixUser};
    use oci_spec::runtime::{LinuxNamespaceBuilder, SpecBuilder, UserBuilder};
    #[cfg(feature = "libseccomp")]
    use serial_test::serial;

    use super::*;
    use crate::syscall::syscall::create_syscall;
    use crate::syscall::test::{ArgName, IoPriorityArgs, TestHelperSyscall};

    #[test]
    fn test_create_cwd_without_access() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let private = tmp.path().join("private");
        let dir = private.join("dir");
        let link = tmp.path().join("link");
        fs::create_dir_all(&dir)?;
        std::os::unix::fs::symlink(&dir, &link)?;

        fs::set_permissions(&private, fs::Permissions::from_mode(0o000))?;
        let results = [create_cwd(&dir), create_cwd(&link)];
        fs::set_permissions(&private, fs::Permissions::from_mode(0o700))?;

        for result in results {
            result?;
        }
        Ok(())
    }

    #[test]
    fn test_create_cwd_ignores_relative_path() -> Result<()> {
        // Relative to the directory the tests run in, which stands for the host here.
        let relative = Path::new("youki-relative-cwd/dir");
        create_cwd(relative)?;
        let created = relative.exists();
        // Do not leave it behind, or the next run fails as well.
        let _ = fs::remove_dir_all("youki-relative-cwd");
        assert!(!created);
        Ok(())
    }

    #[test]
    fn test_create_cwd_creates_missing_parents() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let target = tmp.path().join("target");
        fs::create_dir(&target)?;
        std::os::unix::fs::symlink(&target, tmp.path().join("link"))?;

        create_cwd(&tmp.path().join("a/b"))?;
        create_cwd(&tmp.path().join("link/c"))?;
        assert!(tmp.path().join("a/b").is_dir());
        assert!(target.join("c").is_dir());
        Ok(())
    }

    #[test]
    fn test_create_cwd_does_not_follow_magic_links() -> Result<()> {
        // The directory stands for one outside of the container, which a magic link
        // can reach even after pivot_root.
        let outside = tempfile::tempdir()?;
        let dir = fs::File::open(outside.path())?;
        let magic = PathBuf::from(format!("/proc/self/fd/{}", dir.as_raw_fd()));
        let tmp = tempfile::tempdir()?;
        let link = tmp.path().join("link");
        std::os::unix::fs::symlink(&magic, &link)?;

        create_cwd(&magic.join("direct"))?;
        create_cwd(&link.join("symlink"))?;
        assert_eq!(fs::read_dir(outside.path())?.count(), 0);
        Ok(())
    }

    #[test]
    fn test_reopen_dev_null_keeps_stdout_writable() -> Result<()> {
        crate::test_utils::test_in_child_process(|| {
            let host_null = fs::OpenOptions::new()
                .write(true)
                .open("/dev/null")
                .unwrap();
            nix::unistd::dup2_stdout(&host_null).unwrap();
            reopen_dev_null().unwrap();
            nix::unistd::write(std::io::stdout(), b"x").map_err(|err| {
                crate::test_utils::TestCallbackError::Custom(format!("write to stdout: {err}"))
            })?;
            Ok(())
        })?;
        Ok(())
    }

    #[test]
    fn test_readonly_path_mounts_via_fd() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let root = fs::canonicalize(tmp.path())?;
        let dir = root.join("dir");
        fs::create_dir(&dir)?;
        let file = root.join("file");
        fs::write(&file, "")?;
        let link = root.join("link");
        std::os::unix::fs::symlink("dir", &link)?;

        for (path, target) in [(&dir, &dir), (&file, &file), (&link, &dir)] {
            let syscall = create_syscall();
            readonly_path(path, syscall.as_ref())?;
            let mocks = syscall
                .as_any()
                .downcast_ref::<TestHelperSyscall>()
                .unwrap();

            let got = mocks.get_open_tree_args();
            assert_eq!(1, got.len());
            assert_eq!(None, got[0].path);
            assert_eq!(Some(target), got[0].dirfd_path.as_ref());
            assert_eq!(
                libc::OPEN_TREE_CLOEXEC
                    | libc::OPEN_TREE_CLONE
                    | linux::AT_EMPTY_PATH
                    | linux::AT_RECURSIVE,
                got[0].flags
            );
            let opened = got[0].dirfd;

            // Only the top mount is changed: no AT_RECURSIVE here.
            let got = mocks.get_mount_setattr_args();
            assert_eq!(1, got.len());
            assert_eq!(PathBuf::new(), got[0].pathname);
            assert_eq!(linux::AT_EMPTY_PATH, got[0].flags);
            assert_eq!(
                linux::MOUNT_ATTR_RDONLY
                    | linux::MOUNT_ATTR_NOSUID
                    | linux::MOUNT_ATTR_NODEV
                    | linux::MOUNT_ATTR_NOEXEC,
                got[0].attr_set
            );
            assert_eq!(0, got[0].attr_clr);
            assert_eq!(0, got[0].propagation);
            let cloned = got[0].dirfd;

            // The clone is moved onto the fd it was cloned from.
            let got = mocks.get_move_mount_args();
            assert_eq!(1, got.len());
            assert_eq!(cloned, got[0].from_dirfd);
            assert_eq!(None, got[0].from_path);
            assert_eq!(opened, got[0].to_dirfd);
            assert_eq!(None, got[0].to_path);
            assert_eq!(
                linux::MOVE_MOUNT_F_EMPTY_PATH | linux::MOVE_MOUNT_T_EMPTY_PATH,
                got[0].flags
            );

            // mount(2) would look the path up again.
            assert_eq!(0, mocks.get_mount_args().len());
        }
        Ok(())
    }

    #[test]
    fn test_readonly_path_root() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let link = tmp.path().join("link");
        std::os::unix::fs::symlink("/", &link)?;

        // Nothing is mounted on top of the root: its own mount is changed.
        for path in [Path::new("/"), &link] {
            let syscall = create_syscall();
            readonly_path(path, syscall.as_ref())?;
            let mocks = syscall
                .as_any()
                .downcast_ref::<TestHelperSyscall>()
                .unwrap();
            let got = mocks.get_mount_setattr_args();
            assert_eq!(1, got.len());
            assert_eq!(linux::AT_EMPTY_PATH, got[0].flags);
            assert_ne!(0, got[0].attr_set & linux::MOUNT_ATTR_RDONLY);
            assert_eq!(0, mocks.get_open_tree_args().len());
            assert_eq!(0, mocks.get_move_mount_args().len());
            assert_eq!(0, mocks.get_mount_args().len());
        }
        Ok(())
    }

    #[test]
    fn test_readonly_path_open_error() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let file = tmp.path().join("file");
        fs::write(&file, "")?;

        // A path that does not exist is skipped, any other error is reported.
        let syscall = create_syscall();
        readonly_path(&tmp.path().join("missing"), syscall.as_ref())?;
        let err = readonly_path(&file.join("child"), syscall.as_ref()).unwrap_err();
        assert!(
            matches!(
                err,
                InitProcessError::MountPathReadonly(SyscallError::Nix(nix::errno::Errno::ENOTDIR))
            ),
            "unexpected error: {err:?}"
        );

        let mocks = syscall
            .as_any()
            .downcast_ref::<TestHelperSyscall>()
            .unwrap();
        assert_eq!(0, mocks.get_open_tree_args().len());
        assert_eq!(0, mocks.get_move_mount_args().len());
        Ok(())
    }

    #[test]
    fn test_readonly_path_mount_error() -> Result<()> {
        let tmp = tempfile::tempdir()?;

        for name in [ArgName::OpenTree, ArgName::MountSetattr, ArgName::MoveMount] {
            let syscall = create_syscall();
            let mocks = syscall
                .as_any()
                .downcast_ref::<TestHelperSyscall>()
                .unwrap();
            mocks.set_ret_err(name, || Err(SyscallError::Nix(nix::errno::Errno::EPERM)));

            let err = readonly_path(tmp.path(), syscall.as_ref()).unwrap_err();
            assert!(
                matches!(
                    err,
                    InitProcessError::MountPathReadonly(SyscallError::Nix(
                        nix::errno::Errno::EPERM
                    ))
                ),
                "unexpected error: {err:?}"
            );
        }
        Ok(())
    }

    #[test]
    fn test_apply_rest_namespaces() -> Result<()> {
        let syscall = create_syscall();
        let spec = SpecBuilder::default().build()?;
        let linux_spaces = vec![
            LinuxNamespaceBuilder::default()
                .typ(LinuxNamespaceType::Uts)
                .build()?,
            LinuxNamespaceBuilder::default()
                .typ(LinuxNamespaceType::Pid)
                .build()?,
        ];
        let namespaces = Namespaces::try_from(Some(&linux_spaces))?;

        apply_rest_namespaces(&namespaces, &spec, syscall.as_ref())?;

        let got_hostnames = syscall
            .as_ref()
            .as_any()
            .downcast_ref::<TestHelperSyscall>()
            .unwrap()
            .get_hostname_args();
        assert_eq!(1, got_hostnames.len());
        assert_eq!("youki".to_string(), got_hostnames[0]);

        let got_domainnames = syscall
            .as_ref()
            .as_any()
            .downcast_ref::<TestHelperSyscall>()
            .unwrap()
            .get_domainname_args();
        assert_eq!(0, got_domainnames.len());
        Ok(())
    }

    #[test]
    fn test_set_supplementary_gids() -> Result<()> {
        let privileged_ns = UserNamespaceConfig {
            privileged: true,
            ..Default::default()
        };
        let tests = vec![
            (None, "allow\n", None, true, vec![vec![]]),
            (Some(vec![]), "allow\n", None, true, vec![vec![]]),
            // An empty setgroups string stands in for a missing file.
            (None, "", None, true, vec![vec![]]),
            (None, "deny\n", None, true, vec![]),
            (Some(vec![33, 34]), "deny\n", None, false, vec![]),
            (
                None,
                "allow\n",
                Some(UserNamespaceConfig::default()),
                true,
                vec![],
            ),
            (
                Some(vec![33, 34]),
                "allow\n",
                None,
                true,
                vec![vec![Gid::from_raw(33), Gid::from_raw(34)]],
            ),
            (
                Some(vec![37, 38]),
                "allow\n",
                Some(privileged_ns),
                true,
                vec![vec![Gid::from_raw(37), Gid::from_raw(38)]],
            ),
            (
                Some(vec![33, 34, 34]),
                "allow\n",
                None,
                true,
                vec![vec![
                    Gid::from_raw(33),
                    Gid::from_raw(34),
                    Gid::from_raw(34),
                ]],
            ),
        ];

        for (additional_gids, setgroups, ns_config, expect_ok, want_calls) in tests {
            let mut builder = UserBuilder::default();
            if let Some(gids) = additional_gids {
                builder = builder.additional_gids(gids);
            }
            let user = builder.build()?;
            let syscall = create_syscall();
            let result = set_supplementary_gids_with_setgroups(
                &user,
                setgroups,
                &ns_config,
                syscall.as_ref(),
            );
            if expect_ok {
                assert!(result.is_ok());
            } else {
                assert!(matches!(result, Err(InitProcessError::SetGroupDisabled)));
            }
            let got_calls = syscall
                .as_any()
                .downcast_ref::<TestHelperSyscall>()
                .unwrap()
                .get_groups_calls();
            assert_eq!(want_calls, got_calls);
        }
        Ok(())
    }

    #[test]
    #[serial]
    #[cfg(feature = "libseccomp")]
    fn test_sync_seccomp() -> Result<()> {
        use std::os::unix::io::IntoRawFd;
        use std::thread;

        let tmp_file = tempfile::tempfile()?;

        let (mut main_sender, mut main_receiver) = channel::main_channel()?;
        let (mut init_sender, mut init_receiver) = channel::init_channel()?;

        let fd = tmp_file.into_raw_fd();
        let th = thread::spawn(move || {
            assert!(main_receiver.wait_for_seccomp_request().is_ok());
            assert!(init_sender.seccomp_notify_done().is_ok());
        });

        // sync_seccomp close the fd,
        sync_seccomp(Some(fd), &mut main_sender, &mut init_receiver)?;
        // so expecting close the same fd again will causing EBADF error.
        assert_eq!(nix::errno::Errno::EBADF, unistd::close(fd).unwrap_err());
        assert!(th.join().is_ok());
        Ok(())
    }

    #[test]
    fn test_masked_path_does_not_exist() {
        let syscall = create_syscall();
        let mocks = syscall
            .as_any()
            .downcast_ref::<TestHelperSyscall>()
            .unwrap();

        let paths = vec!["/doesnotexist".to_string()];
        assert!(super::masked_paths(&paths, &None, syscall.as_ref()).is_ok());
        assert_eq!(0, mocks.get_open_tree_args().len());
        assert_eq!(0, mocks.get_move_mount_args().len());
        let got = mocks.get_mount_args();
        assert_eq!(0, got.len());
    }

    #[test]
    fn test_masked_path_mounts_via_fd() -> Result<()> {
        let syscall = create_syscall();
        let mocks = syscall
            .as_any()
            .downcast_ref::<TestHelperSyscall>()
            .unwrap();
        let paths = vec!["/proc/sys/kernel/core_pattern".to_string()];
        super::masked_paths(&paths, &None, syscall.as_ref()).map_err(anyhow::Error::from)?;

        // /dev/null is cloned from its fd, and moved onto the fd of the target.
        let got = mocks.get_open_tree_args();
        assert_eq!(1, got.len());
        assert_eq!(None, got[0].path);
        assert_eq!(Some(PathBuf::from("/dev/null")), got[0].dirfd_path);
        let got = mocks.get_move_mount_args();
        assert_eq!(1, got.len());
        assert_eq!(None, got[0].to_path);
        assert_eq!(
            Some(PathBuf::from("/proc/sys/kernel/core_pattern")),
            got[0].to_dirfd_path
        );
        assert_eq!(
            linux::MOVE_MOUNT_F_EMPTY_PATH | linux::MOVE_MOUNT_T_EMPTY_PATH,
            got[0].flags
        );
        Ok(())
    }

    #[test]
    fn test_masked_path_symlink_to_file() -> Result<()> {
        // A symlink to a file gets the file masked, as with runc and crun, not
        // the symlink itself.
        let tmp = tempfile::tempdir()?;
        let file = tmp.path().join("file");
        fs::write(&file, b"secrets")?;
        let abs_link = tmp.path().join("abs-link");
        std::os::unix::fs::symlink(&file, &abs_link)?;
        let rel_link = tmp.path().join("rel-link");
        std::os::unix::fs::symlink("file", &rel_link)?;

        let syscall = create_syscall();
        let mocks = syscall
            .as_any()
            .downcast_ref::<TestHelperSyscall>()
            .unwrap();
        let paths = vec![
            abs_link.to_string_lossy().to_string(),
            rel_link.to_string_lossy().to_string(),
        ];
        super::masked_paths(&paths, &None, syscall.as_ref()).map_err(anyhow::Error::from)?;

        let file = fs::canonicalize(&file)?;
        let got = mocks.get_move_mount_args();
        assert_eq!(2, got.len());
        assert_eq!(Some(file.clone()), got[0].to_dirfd_path);
        assert_eq!(Some(file), got[1].to_dirfd_path);
        assert_eq!(0, mocks.get_mount_args().len());
        Ok(())
    }

    #[test]
    fn test_masked_path_open_error() -> Result<()> {
        // Only a path that does not exist is skipped. Other errors are returned,
        // as with runc.
        let tmp = tempfile::tempdir()?;
        let file = tmp.path().join("file");
        fs::write(&file, b"secrets")?;
        let loop_link = tmp.path().join("loop");
        std::os::unix::fs::symlink("loop", &loop_link)?;
        let dangling_link = tmp.path().join("dangling");
        std::os::unix::fs::symlink("doesnotexist", &dangling_link)?;

        let syscall = create_syscall();
        let mask = |path: &Path| {
            let paths = vec![path.to_string_lossy().to_string()];
            super::masked_paths(&paths, &None, syscall.as_ref())
        };

        assert!(mask(&dangling_link).is_ok());
        for (path, errno) in [
            (loop_link, nix::errno::Errno::ELOOP),
            (file.join("child"), nix::errno::Errno::ENOTDIR),
        ] {
            let err = mask(&path).unwrap_err();
            assert!(
                matches!(
                    err,
                    InitProcessError::MountPathMasked(SyscallError::Nix(e)) if e == errno
                ),
                "unexpected error for {path:?}: {err:?}"
            );
        }

        let mocks = syscall
            .as_any()
            .downcast_ref::<TestHelperSyscall>()
            .unwrap();
        assert_eq!(0, mocks.get_move_mount_args().len());
        assert_eq!(0, mocks.get_mount_args().len());
        Ok(())
    }

    // Asserts that a read-only tmpfs was mounted on the fd of target, and that no
    // path was looked up for it.
    fn assert_masked_tmpfs(mocks: &TestHelperSyscall, label: Option<&str>, target: &Path) {
        let got = mocks.get_fsopen_args();
        assert_eq!(1, got.len());
        assert_eq!(Some("tmpfs".to_string()), got[0].fsname);

        let got: Vec<_> = mocks
            .get_fsconfig_args()
            .into_iter()
            .map(|arg| (arg.cmd as u64, arg.key, arg.val))
            .collect();
        let string = |key: &str, val: &str| {
            (
                linux::FSCONFIG_SET_STRING,
                Some(key.to_string()),
                Some(val.to_string()),
            )
        };
        let mut want = vec![string("source", "tmpfs")];
        want.extend(label.map(|l| string("context", l)));
        want.push((linux::FSCONFIG_SET_FLAG, Some("ro".to_string()), None));
        want.push((linux::FSCONFIG_CMD_CREATE, None, None));
        assert_eq!(want, got);

        let got = mocks.get_fsmount_args();
        assert_eq!(1, got.len());
        assert_eq!(Some(linux::MOUNT_ATTR_RDONLY), got[0].attr_flags);

        let got = mocks.get_move_mount_args();
        assert_eq!(1, got.len());
        assert_eq!(None, got[0].to_path);
        assert_eq!(Some(target.to_path_buf()), got[0].to_dirfd_path);
        assert_eq!(
            linux::MOVE_MOUNT_F_EMPTY_PATH | linux::MOVE_MOUNT_T_EMPTY_PATH,
            got[0].flags
        );

        assert_eq!(0, mocks.get_mount_args().len());
        assert_eq!(0, mocks.get_open_tree_args().len());
    }

    #[test]
    fn test_masked_path_is_directory() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let dir = fs::canonicalize(tmp.path())?.join("dir");
        fs::create_dir(&dir)?;
        let link = tmp.path().join("link");
        std::os::unix::fs::symlink("dir", &link)?;

        // The categories of an MCS label are separated by a comma.
        let label = "system_u:object_r:container_file_t:s0:c1,c2";
        for path in [&dir, &link] {
            for mount_label in [None, Some(label.to_string())] {
                let syscall = create_syscall();
                let paths = vec![path.to_string_lossy().to_string()];
                super::masked_paths(&paths, &mount_label, syscall.as_ref())
                    .map_err(anyhow::Error::from)?;

                let mocks = syscall
                    .as_any()
                    .downcast_ref::<TestHelperSyscall>()
                    .unwrap();
                assert_masked_tmpfs(mocks, mount_label.as_deref(), &dir);
            }
        }
        Ok(())
    }

    #[test]
    fn test_masked_path_directory_mount_error() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let paths = vec![tmp.path().to_string_lossy().to_string()];

        for name in [
            ArgName::Fsopen,
            ArgName::Fsconfig,
            ArgName::Fsmount,
            ArgName::MoveMount,
        ] {
            let syscall = create_syscall();
            let mocks = syscall
                .as_any()
                .downcast_ref::<TestHelperSyscall>()
                .unwrap();
            mocks.set_ret_err(name, || Err(SyscallError::Nix(nix::errno::Errno::EPERM)));

            let err = super::masked_paths(&paths, &None, syscall.as_ref()).unwrap_err();
            assert!(
                matches!(
                    err,
                    InitProcessError::MountPathMasked(SyscallError::Nix(nix::errno::Errno::EPERM))
                ),
                "unexpected error: {err:?}"
            );
        }
        Ok(())
    }

    #[test]
    fn test_masked_path_with_unknown_error() {
        let syscall = create_syscall();
        let mocks = syscall
            .as_any()
            .downcast_ref::<TestHelperSyscall>()
            .unwrap();
        mocks.set_ret_err(ArgName::MoveMount, || {
            Err(SyscallError::Nix(nix::errno::Errno::UnknownErrno))
        });

        let paths = vec!["/proc/self/exe".to_string()];
        assert!(super::masked_paths(&paths, &None, syscall.as_ref()).is_err());
        let got = mocks.get_mount_args();
        assert_eq!(0, got.len());
    }

    #[test]
    fn test_set_io_priority() {
        let test_command = TestHelperSyscall::default();
        let io_priority_op = None;
        assert!(set_io_priority(&test_command, &io_priority_op).is_ok());

        let data = "{\"class\":\"IOPRIO_CLASS_RT\",\"priority\":1}";
        let iop: LinuxIOPriority = serde_json::from_str(data).unwrap();
        let io_priority_op = Some(iop);
        assert!(set_io_priority(&test_command, &io_priority_op).is_ok());

        let want_io_priority = IoPriorityArgs {
            class: 1,
            priority: 1,
        };
        let set_io_prioritys = test_command.get_io_priority_args();
        assert_eq!(set_io_prioritys[0], want_io_priority);
    }

    #[test]
    fn test_set_home_env_if_not_exists_already_exists() {
        let mut envs = HashMap::new();
        envs.insert("HOME".to_owned(), "/existing/home".to_owned());

        set_home_env_if_not_exists(&mut envs, Uid::from_raw(0));
        assert_eq!(envs.get("HOME"), Some(&"/existing/home".to_string()));
    }

    #[test]
    fn test_set_home_env_if_not_exists_already_exists_non_root() {
        let mut envs = HashMap::new();
        envs.insert("HOME".to_owned(), "/existing/home".to_owned());

        set_home_env_if_not_exists(&mut envs, Uid::current());
        assert_eq!(envs.get("HOME"), Some(&"/existing/home".to_string()));
    }

    #[test]
    fn test_set_home_env_if_not_exists_already_exists_but_empty_value() {
        let mut envs = HashMap::new();
        envs.insert("HOME".to_owned(), "".to_owned());

        set_home_env_if_not_exists(&mut envs, Uid::from_raw(0));
        assert_eq!(envs.get("HOME"), Some(&"/root".to_string()));
    }

    #[test]
    fn test_set_home_env_if_not_exists_already_exists_but_empty_value_non_root() {
        let mut envs = HashMap::new();
        envs.insert("HOME".to_owned(), "".to_owned());

        // Make TEST_NON_ROOT_UID configurable to run tests on GitHub Actions runners.
        let test_uid = env::var("TEST_NON_ROOT_UID")
            .ok()
            .and_then(|s| s.parse::<u32>().ok())
            .map(Uid::from_raw)
            .unwrap_or_else(Uid::current);
        let expected = NixUser::from_uid(test_uid)
            .ok()
            .flatten()
            .and_then(|user| user.dir.to_str().map(|s| s.to_owned()))
            .unwrap_or_default();

        set_home_env_if_not_exists(&mut envs, test_uid);
        assert_eq!(envs.get("HOME"), Some(&expected));
    }

    #[test]
    fn test_set_home_env_if_not_exists_not_set() {
        let mut envs = HashMap::new();

        set_home_env_if_not_exists(&mut envs, Uid::from_raw(0));
        assert_eq!(envs.get("HOME"), Some(&"/root".to_string()));
    }

    #[test]
    fn test_set_home_env_if_not_exists_not_set_non_root() {
        let mut envs = HashMap::new();

        // Make TEST_NON_ROOT_UID configurable to run tests on GitHub Actions runners.
        let test_uid = env::var("TEST_NON_ROOT_UID")
            .ok()
            .and_then(|s| s.parse::<u32>().ok())
            .map(Uid::from_raw)
            .unwrap_or_else(Uid::current);
        let expected = NixUser::from_uid(test_uid)
            .ok()
            .flatten()
            .and_then(|user| user.dir.to_str().map(|s| s.to_owned()))
            .unwrap_or_default();

        set_home_env_if_not_exists(&mut envs, test_uid);
        assert_eq!(envs.get("HOME"), Some(&expected));
    }

    #[test]
    fn test_set_home_from_path_valid_utf8() {
        let mut envs = HashMap::new();
        let valid_path = PathBuf::from("/home/user");

        set_home_from_path(&mut envs, &valid_path);
        assert_eq!(envs.get("HOME"), Some(&"/home/user".to_string()));
    }

    #[test]
    fn test_set_home_from_path_invalid_utf8() {
        let mut envs = HashMap::new();

        let invalid_bytes = b"/home/user/\xFF\xFE";
        let invalid_path = PathBuf::from(OsStr::from_bytes(invalid_bytes));
        assert!(invalid_path.to_str().is_none());

        set_home_from_path(&mut envs, &invalid_path);
        assert_eq!(envs.get("HOME"), None);
    }
}
