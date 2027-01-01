use std::cell::RefCell;
use std::fs::{File, canonicalize, create_dir_all, read_to_string, remove_dir_all};
use std::os::unix::io::{AsRawFd, RawFd};
use std::path::{Path, PathBuf};

use chrono::Utc;
use libcgroups::common::{
    AnyCgroupManager, CgroupConfig, CgroupManager, WrappedIoError, create_cgroup_manager,
};
use nix::errno::Errno;
use nix::mount::{MntFlags, MsFlags, mount, umount2};
use nix::sys::signal::{Signal, kill};
use nix::sys::wait::{WaitPidFlag, WaitStatus, waitpid};
use nix::unistd::Pid;
use oci_spec::runtime::Spec;
use rust_criu::rust_criu_protobuf::rpc::Criu_notify;

use super::container_criu::{
    CRIU_ROOT_DIR, CRIU_VERSION_MINIMUM, CriuLog, DESCRIPTORS_JSON, add_external_mount,
    check_cgroup_v1_unsupported, check_criu_version, configure_criu_common_options,
    criu_was_started, handle_restoring_namespaces, open_image_dir, open_work_dir,
    resolve_mount_dest_in_rootfs,
};
use super::init_builder::InitContainerBuilder;
use super::{Container, ContainerStatus};
use crate::config::YoukiConfig;
use crate::container::container::RestoreOptions;
use crate::error::{LibcontainerError, RestoreContainerError};
use crate::rootfs::utils::is_bind;
use crate::tty::send_pty_master_to_socket;

const CRIU_RESTORE_LOG_FILE: &str = "restore.log";

#[derive(thiserror::Error, Debug)]
pub enum RestoreError {
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error("criu error: {0}")]
    CriuError(String),
    /// CRIU was run and failed, so there may be errors in its log.
    #[error("{0}")]
    CriuRestoreFailed(String),
}

struct RestoreContext {
    container: Container,
    console_socket: Option<PathBuf>,
}

// Thread-local storage for the restore context, used to pass state into the CRIU
// notification callback. The callback must be a bare `fn` pointer (not a closure),
// so it cannot capture variables directly. Thread-local storage is used instead of
// `static mut` to avoid requiring `unsafe` and to satisfy `Sync` bounds.
thread_local! {
    static RESTORE_CTX: RefCell<Option<RestoreContext>> = const { RefCell::new(None) };
}

fn restore_callback(script: &str, notify: &Criu_notify, fd: Option<RawFd>) -> i32 {
    match script {
        "post-restore" => {
            let pid = notify.pid();
            RESTORE_CTX.with(|ctx| {
                let Ok(mut borrow) = ctx.try_borrow_mut() else {
                    tracing::error!("restore context already borrowed in post-restore callback");
                    return -1;
                };
                let Some(context) = borrow.as_mut() else {
                    tracing::error!("restore context not set in post-restore callback");
                    return -1;
                };
                // Creation time and creator describe the restored container, not the
                // checkpointed one. Ref: runc criuNotifications "post-restore"
                context.container.state.created = Some(Utc::now());
                if let Err(e) = context
                    .container
                    .set_creator(nix::unistd::geteuid().as_raw())
                    .set_pid(pid)
                    .set_status(ContainerStatus::Running)
                    .save()
                {
                    tracing::error!("failed to save container state: {}", e);
                    return -1;
                }
                tracing::debug!(pid, "container state updated to Running");
                // TODO: apply cgroups after restore (criuApplyCgroups equivalent).
                // runc calls cgroupManager.Apply(pid) and cgroupManager.Set(resources)
                // here to move the restored process into the correct cgroup and apply
                // resource limits. Ref: runc criuNotifications "post-restore"
                0
            })
        }
        "orphan-pts-master" => {
            let Some(master_fd) = fd else {
                tracing::error!("orphan-pts-master: no fd received from CRIU");
                return -1;
            };
            tracing::debug!(
                master_fd,
                "received orphan-pts-master notification from CRIU"
            );
            RESTORE_CTX.with(|ctx| {
                let Ok(borrow) = ctx.try_borrow() else {
                    tracing::error!(
                        "restore context already mutably borrowed in orphan-pts-master callback"
                    );
                    return -1;
                };
                let Some(context) = borrow.as_ref() else {
                    tracing::error!("restore context not set in orphan-pts-master callback");
                    return -1;
                };
                let Some(ref console_socket) = context.console_socket else {
                    tracing::debug!("no console socket, skipping PTY master send");
                    return 0;
                };
                tracing::debug!(
                    ?console_socket,
                    master_fd,
                    "sending PTY master to console socket"
                );
                match send_pty_master_to_socket(console_socket, master_fd) {
                    Ok(()) => {
                        tracing::debug!("successfully sent PTY master to conmon");
                        0
                    }
                    Err(e) => {
                        tracing::error!("failed to send PTY master: {}", e);
                        -1
                    }
                }
            })
        }
        "network-lock" => {
            // TODO: implement network locking during restore.
            // runc calls lockNetwork() here to freeze the network namespace before
            // CRIU restores network state. Without this, network interfaces may be
            // briefly visible in an inconsistent state.
            // Ref: runc criuNotifications "network-lock"
            tracing::warn!("network-lock notification received but not implemented");
            0
        }
        "network-unlock" => {
            // TODO: implement network unlocking after restore.
            // runc calls unlockNetwork() here to unfreeze the network namespace after
            // CRIU has restored all network state (interfaces, routes, etc.).
            // Ref: runc criuNotifications "network-unlock"
            tracing::warn!("network-unlock notification received but not implemented");
            0
        }
        "setup-namespaces" => {
            // TODO: execute Prestart and CreateRuntime lifecycle hooks here.
            // runc runs these OCI hooks at the setup-namespaces notify point so that
            // network plugins (CNI) and other runtime hooks can configure the
            // restored container's namespaces before CRIU finishes restore.
            // Ref: runc criuNotifications "setup-namespaces"
            tracing::debug!("setup-namespaces notification received (hooks not yet implemented)");
            0
        }
        _ => 0,
    }
}

/// Kill a child process and reap it.
///
/// The restored process is a child of this process, because set_rst_sibling(true)
/// makes it a sibling of the CRIU swrk. Its PID can therefore not be reused until it is
/// reaped here. If it is no longer a child, it is already gone and nothing is signaled.
fn kill_and_reap_child(pid: Pid) -> nix::Result<()> {
    match waitpid(pid, Some(WaitPidFlag::WNOHANG)) {
        Ok(WaitStatus::Exited(..) | WaitStatus::Signaled(..)) | Err(Errno::ECHILD) => {
            return Ok(());
        }
        Ok(_) => {}
        Err(err) => return Err(err),
    }

    kill(pid, Signal::SIGKILL)?;
    loop {
        match waitpid(pid, None) {
            Ok(WaitStatus::Exited(..) | WaitStatus::Signaled(..)) | Err(Errno::ECHILD) => {
                return Ok(());
            }
            Ok(_) | Err(Errno::EINTR) => continue,
            Err(err) => return Err(err),
        }
    }
}

/// Whether an error of a cgroup manager means that the cgroup does not exist, or that it
/// was removed while it was read.
fn is_missing_cgroup(err: &(dyn std::error::Error + 'static)) -> bool {
    std::iter::successors(Some(err), |err| err.source())
        .filter_map(|err| err.downcast_ref::<WrappedIoError>())
        .any(|err| {
            matches!(
                err.inner().raw_os_error(),
                Some(libc::ENOENT) | Some(libc::ENODEV)
            )
        })
}

impl Container {
    /// Restore a checkpointed container using CRIU.
    /// This follows the runc pattern where:
    /// 1. The rootfs is bind-mounted to satisfy CRIU requirements
    /// 2. External mounts are configured for CRIU
    /// 3. CRIU restores the process
    /// 4. The restored PID is captured via notify callback
    pub fn restore(&mut self, opts: &RestoreOptions) -> Result<(), LibcontainerError> {
        // Only a container fresh from build_for_restore() can be restored. This has to be
        // checked before anything can fail, because the cleanup below removes the state
        // directory and would leave an existing container running but untracked.
        if self.status() != ContainerStatus::Creating || self.pid().is_some() {
            tracing::error!(status = ?self.status(), id = ?self.id(), "cannot restore into an existing container");
            return Err(LibcontainerError::IncorrectStatus(self.status()));
        }

        self.do_restore(opts)
            .map_err(|err| self.handle_restore_failure(opts, err))
    }

    /// Clean up after a failed restore, and log the CRIU errors if CRIU failed.
    fn handle_restore_failure(
        &self,
        opts: &RestoreOptions,
        err: LibcontainerError,
    ) -> LibcontainerError {
        // The cleanup removes the CRIU log if the work directory is in the state
        // directory, so open it before.
        let criu_log = matches!(
            err,
            LibcontainerError::Restore(RestoreError::CriuRestoreFailed(_))
        )
        .then(|| {
            CriuLog::open(
                &opts.image_path,
                opts.work_path.as_deref(),
                CRIU_RESTORE_LOG_FILE,
            )
        });

        // OCI spec Errors section requires that on failure the operation MUST leave
        // the system in the same state as if it had never been attempted. Doing this
        // outside do_restore() covers every early return, and guarantees
        // do_restore()'s cleanup guard has already run so the state directory no
        // longer holds a live bind mount.
        let cleanup_err = self.cleanup_failed_restore().err();
        // This can block if nobody reads stderr, so it must come after the cleanup.
        if let Some(criu_log) = criu_log {
            tracing::error!(%err, id = ?self.id(), "restoring container failed");
            criu_log.log_errors();
        }
        RestoreContainerError::new(err, cleanup_err).into()
    }

    /// Kill the restored process and remove its cgroup, if any, and remove the container
    /// state directory created by `build_for_restore()`.
    fn cleanup_failed_restore(&self) -> Result<(), LibcontainerError> {
        // CRIU can fail after post-restore, when the restored process already exists.
        // Keep the state directory if this cannot be undone, so that the container is
        // still tracked and can be deleted.
        if let Some(pid) = self.pid() {
            kill_and_reap_child(pid).map_err(|err| {
                tracing::error!(
                    ?err,
                    ?pid,
                    "failed to kill the restored process after restore failure"
                );
                LibcontainerError::OtherSyscall(err)
            })?;
            self.remove_restored_cgroup()?;
        }

        // do_restore() unmounts criu-root and removes the (then empty) directory, so
        // anything left here means the bind mount of the rootfs may still be live.
        // remove_dir_all() does not stop at mount points and would follow it, deleting
        // the container's rootfs.
        let criu_root = self.root.join(CRIU_ROOT_DIR);
        if criu_root.exists() {
            tracing::error!(
                ?criu_root,
                root = ?self.root,
                "skipping container state directory cleanup because criu-root still exists"
            );
            return Err(LibcontainerError::Other(format!(
                "{criu_root:?} still exists, refusing to remove the container state directory"
            )));
        }

        remove_dir_all(&self.root).map_err(|err| {
            tracing::error!(
                ?err,
                root = ?self.root,
                "failed to clean up container state directory after restore failure"
            );
            LibcontainerError::OtherIO(err)
        })
    }

    /// Return the manager of the container's cgroup, or `None` without a youki config.
    fn cgroup_manager(&self) -> Result<Option<AnyCgroupManager>, LibcontainerError> {
        let config = match YoukiConfig::load(&self.root) {
            Ok(config) => config,
            Err(err) => {
                tracing::warn!(?err, root = ?self.root, "failed to load youki config");
                return Ok(None);
            }
        };
        let cmanager = create_cgroup_manager(CgroupConfig {
            cgroup_path: config.cgroup_path,
            systemd_cgroup: self.systemd(),
            container_name: self.id().to_string(),
        })?;
        Ok(Some(cmanager))
    }

    /// Return an error if there are processes in the container's cgroup.
    ///
    /// The cgroup is removed when the restore fails and when the container is deleted,
    /// which kills every process in it. Ref: runc Create() in factory_linux.go
    fn check_cgroup_empty(&self) -> Result<(), LibcontainerError> {
        let Some(cmanager) = self.cgroup_manager()? else {
            return Ok(());
        };
        let pids = match cmanager.get_all_pids() {
            Ok(pids) => pids,
            Err(err) if is_missing_cgroup(&err) => return Ok(()),
            Err(err) => {
                tracing::error!(?err, id = ?self.id(), "failed to get the processes in the cgroup");
                return Err(err.into());
            }
        };
        if !pids.is_empty() {
            tracing::error!(?pids, id = ?self.id(), "cannot restore into a cgroup with processes");
            return Err(LibcontainerError::OtherCgroup(format!(
                "container's cgroup is not empty: {} process(es) found",
                pids.len()
            )));
        }
        Ok(())
    }

    /// Remove the cgroup of the restored process. check_cgroup_empty() made sure that
    /// there were no other processes in it.
    fn remove_restored_cgroup(&self) -> Result<(), LibcontainerError> {
        let Some(cmanager) = self.cgroup_manager()? else {
            return Ok(());
        };
        cmanager.remove().map_err(|err| {
            tracing::error!(?err, id = ?self.id(), "failed to remove cgroup after restore failure");
            err.into()
        })
    }

    fn do_restore(&mut self, opts: &RestoreOptions) -> Result<(), LibcontainerError> {
        check_cgroup_v1_unsupported("restore")?;
        self.check_cgroup_empty()?;
        check_criu_version(CRIU_VERSION_MINIMUM)?;

        let mut criu = rust_criu::Criu::new().map_err(|e| {
            LibcontainerError::Restore(RestoreError::CriuError(format!(
                "error in creating criu struct: {}",
                e
            )))
        })?;

        let directory = open_image_dir(&opts.image_path)?;
        criu.set_images_dir_fd(directory.as_raw_fd());

        let _work_dir = opts
            .work_path
            .as_ref()
            .map(|wp| -> Result<File, LibcontainerError> {
                let f = open_work_dir(wp)?;
                criu.set_work_dir_fd(f.as_raw_fd());
                Ok(f)
            })
            .transpose()?;

        let (rootfs, spec) = self.get_rootfs_and_spec()?;

        // TODO: apply cgroups after restore (criuApplyCgroups equivalent).
        // runc calls cgroupManager.Apply(pid) and cgroupManager.Set(resources) in the
        // post-restore notification callback. Ref: runc criuNotifications "post-restore"
        if spec
            .linux()
            .as_ref()
            .and_then(|l| l.resources().as_ref())
            .is_some()
        {
            tracing::warn!(
                "cgroup resource limits are configured but will not be applied after restore \
                 (not yet implemented). The restored container may exceed configured limits."
            );
        }

        // CRIU requires its root directory to be a mount point whose parent is not
        // overmounted, so the rootfs is bind-mounted here. Same pattern as runc.
        let criu_root = self.root.join(CRIU_ROOT_DIR);
        create_dir_all(&criu_root).map_err(|err| {
            tracing::error!(?criu_root, ?err, "failed to create criu-root directory");
            LibcontainerError::OtherIO(err)
        })?;
        // The guards run in reverse order: unmount first, then remove the directory.
        // This one is set before mounting so that a failed mount does not leave
        // criu-root behind, which would block the cleanup of the state directory.
        let _criu_root_dir = scopeguard::guard((), |_| {
            if let Err(e) = std::fs::remove_dir(&criu_root) {
                tracing::warn!(err = ?e, "failed to remove criu_root during cleanup");
            }
        });

        mount(
            Some(&rootfs),
            &criu_root,
            None::<&str>,
            MsFlags::MS_BIND | MsFlags::MS_REC,
            None::<&str>,
        )
        .map_err(|err| {
            tracing::error!(?rootfs, ?criu_root, ?err, "failed to bind mount rootfs");
            LibcontainerError::Other(format!("failed to bind mount rootfs: {}", err))
        })?;

        // Ensure we unmount even on error
        let _criu_root_mount = scopeguard::guard((), |_| {
            if let Err(e) = umount2(&criu_root, MntFlags::MNT_DETACH) {
                tracing::warn!(err = ?e, "failed to umount criu_root during cleanup");
            }
        });

        criu.set_log_file(CRIU_RESTORE_LOG_FILE.to_string());
        configure_criu_common_options(
            &mut criu,
            opts.ext_unix_sk,
            opts.shell_job,
            opts.tcp_established,
            opts.file_locks,
            opts.manage_cgroups_mode.clone(),
        );
        criu.set_notify_scripts(true);
        // The restored process must end up a sibling of youki rather than a child
        // of CRIU swrk, which dies with the service. This is the same as runc.
        criu.set_rst_sibling(true);
        criu.set_root(
            criu_root
                .to_str()
                .ok_or_else(|| LibcontainerError::Other("invalid criu root path".to_string()))?
                .to_string(),
        );
        // TODO: set EvasiveDevices flag (criu.set_evasive_devices(true)) once rust-criu exposes
        // this option. runc sets EvasiveDevices: true unconditionally on restore.
        // Ref: runc Restore() in criu_linux.go

        // TODO: implement prepareCriuRestoreMounts equivalent.
        // runc calls prepareCriuRestoreMounts() to pre-create missing mount point
        // directories/files inside rootfs and temporarily bind-mount them so that
        // CRIU can attach the external mounts. Without this, restore may fail when
        // a bind-mount destination does not exist in the rootfs image.
        // Ref: runc prepareCriuRestoreMounts() in criu_linux.go

        self.configure_external_mounts(&mut criu, &spec, &rootfs)?;

        self.register_pipe_descriptors(&mut criu, &opts.image_path)?;

        // extra_files keeps the namespace file descriptors alive until criu.restore()
        // sends them to CRIU via SCM_RIGHTS.
        let mut extra_files: Vec<File> = Vec::new();
        handle_restoring_namespaces(&mut criu, &spec, &mut extra_files)?;

        // TODO: implement restoreNetwork equivalent.
        // runc calls restoreNetwork() to configure veth pairs and other network
        // settings (CriuVethPair) for the restored container when --empty-ns does
        // not include the network namespace.
        // Ref: runc restoreNetwork() in criu_linux.go

        criu.set_notify_cb(restore_callback);
        RESTORE_CTX.with(|ctx| {
            *ctx.borrow_mut() = Some(RestoreContext {
                container: self.clone(),
                console_socket: opts.console_socket.clone(),
            });
        });

        let result = criu.restore().map_err(|err| {
            if criu_was_started(&err) {
                RestoreError::CriuRestoreFailed(err.to_string()).into()
            } else {
                LibcontainerError::Other(err.to_string())
            }
        });

        // The post-restore callback saved the restored state both into the
        // context's container clone and to disk. Copy it into self so callers can
        // use the container without reloading the state file, and have the PID
        // even if it cannot be reloaded afterwards. This includes the failure case,
        // where cleanup_failed_restore() needs the PID of the restored process.
        if let Some(context) = RESTORE_CTX.with(|ctx| ctx.borrow_mut().take()) {
            self.state = context.container.state;
        }

        result
    }

    /// Register stdin/stdout/stderr pipe fds from descriptors.json as CRIU InheritFd entries.
    ///
    /// During checkpoint, youki records the target of fds 0/1/2 in descriptors.json.
    /// If any of those were pipes, CRIU must inherit the corresponding fd from the
    /// restoring process so it can reconnect the pipe after restore. This matches
    /// runc's descriptor inheritance logic in criu_linux.go.
    fn register_pipe_descriptors(
        &self,
        criu: &mut rust_criu::Criu,
        image_path: &Path,
    ) -> Result<(), LibcontainerError> {
        let descriptors_path = image_path.join(DESCRIPTORS_JSON);
        if !descriptors_path.exists() {
            return Ok(());
        }

        let data = read_to_string(&descriptors_path).map_err(|err| {
            tracing::error!(?descriptors_path, ?err, "failed to read descriptors.json");
            LibcontainerError::OtherIO(err)
        })?;

        let descriptors: Vec<String> =
            serde_json::from_str(&data).map_err(LibcontainerError::OtherSerialization)?;

        // KNOWN LIMITATION (rust-criu): CRIU resolves inherit_fd numbers in its
        // own fd table, so fd 0 registered below must still be the caller's stdin
        // in `criu swrk`. rust-criu starts swrk with stdin set to Stdio::null(),
        // so when the checkpointed container's stdin was a pipe, the restored
        // process's stdin ends up as /dev/null instead of the original pipe.
        // runc passes the process stdio to swrk (cmd.Stdin = process.Stdin in
        // criu_linux.go), and libcriu used by crun forks and execs swrk without
        // touching stdio, so both inherit it.
        // TODO: remove once rust-criu inherits stdin for swrk.
        // Ref: https://github.com/checkpoint-restore/rust-criu/pull/104
        for (i, desc) in descriptors.iter().enumerate().take(3) {
            if !desc.starts_with("pipe:") {
                continue;
            }
            // fds 0/1/2 are always open as the process's own stdio, so no dup is needed.
            //
            // The key must match what the checkpoint recorded in descriptors.json:
            // the readlink target of /proc/<pid>/fd/<n>, e.g. "pipe:[12345]".
            // Using "fd:{i}" would not match and CRIU would fail to reconnect the pipe.
            // Ref: runc Restore() in criu_linux.go — InheritFd.Key = desc
            let fd = i as RawFd;
            let key = desc.clone();
            tracing::debug!(fd, key, "registering pipe fd as CRIU inherit_fd");
            criu.add_inherit_fd(fd, key).map_err(|e| {
                LibcontainerError::Other(format!("failed to add inherit_fd for fd {i}: {e}"))
            })?;
        }

        Ok(())
    }

    /// Configure external mounts for CRIU restore.
    /// This follows the crun pattern of register_masked_paths_mounts() and
    /// register_spec_mounts().
    fn configure_external_mounts(
        &self,
        criu: &mut rust_criu::Criu,
        spec: &Spec,
        rootfs: &Path,
    ) -> Result<(), LibcontainerError> {
        if let Some(mounts) = spec.mounts() {
            for m in mounts {
                let dest = m.destination();
                let dest_str = dest.to_string_lossy();

                // is_bind() is used here for the same reason as in checkpoint: the set of
                // mounts registered with CRIU must match on both sides.
                if is_bind(m) {
                    if let Some(source) = m.source() {
                        let source_str = source.to_string_lossy();
                        // Symlinks are resolved relative to rootfs so the key matches
                        // what CRIU recorded during checkpoint.
                        let resolved = resolve_mount_dest_in_rootfs(rootfs, &dest_str)?;
                        tracing::debug!("Adding external mount: {} -> {}", resolved, source_str);
                        add_external_mount(criu, resolved, source_str.to_string())?;
                    }
                }
            }
        }

        if let Some(linux) = spec.linux() {
            // Masked paths come in two kinds:
            //   - Files:       the OCI runtime bind-mounts /dev/null over them.
            //                  CRIU records these as external bind mounts and needs
            //                  --ext-mount-map to restore them.
            //   - Directories: the OCI runtime overlays a read-only tmpfs.
            //                  CRIU can restore tmpfs autonomously; no external
            //                  mount registration is required.
            //
            // For file masked paths, register the pair (path, "/dev/null"): the
            // checkpoint side recorded (path, path) (see container_checkpoint.rs),
            // so the keys match, and CRIU itself bind-mounts the host's /dev/null
            // over the restored file, reproducing the original masking mount.
            // No bind mount is created on the host here, so the resolved key
            // never resolves to a host path and cannot escape criu-root.
            //
            // TODO: crun registers masked directories via criu_add_ext_mount() as a
            // shared empty directory. Containers with directory masked paths may fail
            // to restore until this is implemented.
            // Ref: crun register_masked_paths_mounts() in criu.c
            if let Some(masked_paths) = linux.masked_paths() {
                for path in masked_paths {
                    let resolved = resolve_mount_dest_in_rootfs(rootfs, path)?;
                    let full_path = rootfs.join(resolved.trim_start_matches('/'));
                    // Only register FILE masked paths; directories are tmpfs and
                    // CRIU handles them without external mount registration.
                    if !full_path.exists() || full_path.is_dir() {
                        continue;
                    }

                    tracing::debug!(
                        "Adding masked path external mount: {} -> /dev/null",
                        resolved
                    );
                    add_external_mount(criu, resolved, "/dev/null".to_string())?;
                }
            }

            // Device nodes inside a container are bind-mounted from the host at
            // the same path.  CRIU records them as external bind mounts, so we
            // must tell it where to source each device on restore.
            // Only the key is resolved within the rootfs: the source is a host path,
            // which the symlinks of the container must not change (matching runc's
            // criu_linux.go loop that calls addCriuRestoreMount for each entry in
            // config.Devices).
            for device in linux.devices().iter().flatten() {
                let path = device.path().to_string_lossy();
                let resolved = resolve_mount_dest_in_rootfs(rootfs, &path)?;
                tracing::debug!("Adding device external mount: {}", resolved);
                add_external_mount(criu, resolved, path.into_owned())?;
            }
        }

        Ok(())
    }

    /// Get the rootfs path and spec from the bundle.
    fn get_rootfs_and_spec(&self) -> Result<(PathBuf, Spec), LibcontainerError> {
        let bundle = self.bundle();
        let config_path = bundle.join("config.json");
        let mut spec = Spec::load(&config_path).map_err(|err| {
            tracing::error!(?config_path, ?err, "failed to load spec");
            LibcontainerError::Other(format!("failed to load spec: {}", err))
        })?;
        // config.json is reloaded here, so relative bind sources have to be resolved
        // again. CRIU would otherwise look them up from the current directory.
        InitContainerBuilder::resolve_relative_bind_sources(bundle, &mut spec)?;

        let root = spec
            .root()
            .as_ref()
            .ok_or_else(|| LibcontainerError::Other("spec has no root".to_string()))?;

        let root_path = root.path();

        let rootfs_path = if root_path.is_absolute() {
            root_path.to_path_buf()
        } else {
            bundle.join(root_path)
        };

        if !rootfs_path.exists() {
            tracing::error!(
                ?rootfs_path,
                "rootfs does not exist - the container runtime caller (e.g. podman) \
                 must mount the rootfs before calling restore"
            );
            return Err(LibcontainerError::Other(format!(
                "rootfs does not exist at {:?}. The container manager must mount the \
                 rootfs before calling restore.",
                rootfs_path
            )));
        }

        let rootfs = canonicalize(&rootfs_path).map_err(|err| {
            tracing::error!(?rootfs_path, ?err, "failed to canonicalize rootfs path");
            LibcontainerError::OtherIO(err)
        })?;

        Ok((rootfs, spec))
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use oci_spec::runtime::{
        LinuxBuilder, LinuxDeviceBuilder, LinuxDeviceType, MountBuilder, RootBuilder, SpecBuilder,
    };
    use rust_criu::Criu;
    use tempfile::tempdir;

    use super::*;
    use crate::container::ContainerStatus;

    fn make_container(bundle: &Path, root: &Path) -> Container {
        Container::new(
            "test-restore",
            ContainerStatus::Creating,
            None,
            bundle,
            root,
        )
        .unwrap()
    }

    #[test]
    fn test_get_rootfs_and_spec_missing_config() {
        let tmp = tempdir().unwrap();
        let container = make_container(tmp.path(), tmp.path());
        let result = container.get_rootfs_and_spec();
        assert!(result.is_err());
    }

    #[test]
    fn test_get_rootfs_and_spec_missing_rootfs() {
        let tmp = tempdir().unwrap();
        let spec = SpecBuilder::default()
            .root(
                RootBuilder::default()
                    .path(PathBuf::from("nonexistent-rootfs"))
                    .build()
                    .unwrap(),
            )
            .build()
            .unwrap();
        spec.save(tmp.path().join("config.json")).unwrap();

        let container = make_container(tmp.path(), tmp.path());
        let result = container.get_rootfs_and_spec();
        assert!(result.is_err());
    }

    #[test]
    fn test_get_rootfs_and_spec_relative_rootfs() {
        let tmp = tempdir().unwrap();
        let rootfs = tmp.path().join("rootfs");
        create_dir_all(&rootfs).unwrap();

        let spec = SpecBuilder::default()
            .root(
                RootBuilder::default()
                    .path(PathBuf::from("rootfs"))
                    .build()
                    .unwrap(),
            )
            .build()
            .unwrap();
        spec.save(tmp.path().join("config.json")).unwrap();

        let container = make_container(tmp.path(), tmp.path());
        let (resolved, _) = container.get_rootfs_and_spec().unwrap();
        assert_eq!(resolved, canonicalize(&rootfs).unwrap());
    }

    #[test]
    fn test_get_rootfs_and_spec_absolute_rootfs() {
        let tmp = tempdir().unwrap();
        let rootfs = tmp.path().join("rootfs");
        create_dir_all(&rootfs).unwrap();
        let rootfs_abs = canonicalize(&rootfs).unwrap();

        let spec = SpecBuilder::default()
            .root(
                RootBuilder::default()
                    .path(rootfs_abs.clone())
                    .build()
                    .unwrap(),
            )
            .build()
            .unwrap();
        spec.save(tmp.path().join("config.json")).unwrap();

        let container = make_container(tmp.path(), tmp.path());
        let (resolved, _) = container.get_rootfs_and_spec().unwrap();
        assert_eq!(resolved, rootfs_abs);
    }

    #[test]
    fn test_get_rootfs_and_spec_relative_bind_source() {
        let tmp = tempdir().unwrap();
        create_dir_all(tmp.path().join("rootfs")).unwrap();

        let spec = SpecBuilder::default()
            .root(
                RootBuilder::default()
                    .path(PathBuf::from("rootfs"))
                    .build()
                    .unwrap(),
            )
            .mounts(vec![
                MountBuilder::default()
                    .typ("bind")
                    .source("data")
                    .destination("/data")
                    .options(vec!["bind".to_string()])
                    .build()
                    .unwrap(),
            ])
            .build()
            .unwrap();
        spec.save(tmp.path().join("config.json")).unwrap();

        let container = make_container(tmp.path(), tmp.path());
        let (_, spec) = container.get_rootfs_and_spec().unwrap();
        assert_eq!(
            spec.mounts().as_ref().unwrap()[0].source(),
            &Some(canonicalize(tmp.path()).unwrap().join("data"))
        );
    }

    #[test]
    fn test_restore_rejects_existing_container() {
        for (status, pid) in [
            (ContainerStatus::Running, Some(1)),
            (ContainerStatus::Stopped, None),
            (ContainerStatus::Creating, Some(1)),
        ] {
            let tmp = tempdir().unwrap();
            let mut container =
                Container::new("test-restore", status, pid, tmp.path(), tmp.path()).unwrap();
            container.save().unwrap();

            let opts = RestoreOptions {
                console_socket: None,
                ext_unix_sk: false,
                file_locks: false,
                image_path: tmp.path().join("missing"),
                manage_cgroups_mode: rust_criu::CgMode::SOFT,
                shell_job: false,
                tcp_established: false,
                work_path: None,
            };
            assert!(matches!(
                container.restore(&opts),
                Err(LibcontainerError::IncorrectStatus(s)) if s == status
            ));
            // The state of the existing container is untouched.
            assert_eq!(Container::load(tmp.path().into()).unwrap().status(), status);
        }
    }

    /// Handle a failed restore whose work directory is in the state directory, and return
    /// what was logged.
    fn log_of_failed_restore(err: LibcontainerError) -> String {
        let tmp = tempdir().unwrap();
        let root = tmp.path().join("state");
        let work = root.join("work");
        create_dir_all(&work).unwrap();
        std::fs::write(work.join(CRIU_RESTORE_LOG_FILE), "Error from CRIU\n").unwrap();
        let container = make_container(tmp.path(), &root);
        let opts = RestoreOptions {
            console_socket: None,
            ext_unix_sk: false,
            file_locks: false,
            image_path: tmp.path().to_path_buf(),
            manage_cgroups_mode: rust_criu::CgMode::SOFT,
            shell_job: false,
            tcp_established: false,
            work_path: Some(work),
        };

        let log = tmp.path().join("youki.log");
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(std::sync::Arc::new(File::create(&log).unwrap()))
            .finish();
        tracing::subscriber::with_default(subscriber, || {
            container.handle_restore_failure(&opts, err)
        });

        assert!(!root.exists());
        read_to_string(&log).unwrap()
    }

    #[test]
    fn test_handle_restore_failure_logs_criu_errors() {
        let err = RestoreError::CriuRestoreFailed("criu failed".to_string());
        let log = log_of_failed_restore(err.into());
        assert!(log.contains("1:Error from CRIU"), "{log}");
    }

    #[test]
    fn test_handle_restore_failure_ignores_old_criu_log() {
        let log = log_of_failed_restore(LibcontainerError::Other("not from CRIU".to_string()));
        assert!(!log.contains("Error from CRIU"), "{log}");
    }

    #[test]
    fn test_cleanup_failed_restore_kills_restored_process() {
        let tmp = tempdir().unwrap();
        let (bundle, root) = (tmp.path().join("bundle"), tmp.path().join("root"));
        create_dir_all(&bundle).unwrap();
        create_dir_all(&root).unwrap();
        let mut container = make_container(&bundle, &root);

        // Reaped by the code under test, not by wait().
        #[allow(clippy::zombie_processes)]
        let child = std::process::Command::new("sleep")
            .arg("60")
            .spawn()
            .unwrap();
        let pid = Pid::from_raw(child.id() as i32);
        container.set_pid(pid.as_raw());

        container.cleanup_failed_restore().unwrap();
        assert!(!root.exists());
        // Reaped, so it is not a child of this process anymore.
        assert_eq!(waitpid(pid, Some(WaitPidFlag::WNOHANG)), Err(Errno::ECHILD));

        // A process that is not a child is left alone.
        assert_eq!(kill_and_reap_child(pid), Ok(()));
    }

    #[test]
    fn test_is_missing_cgroup() {
        let err = |errno| WrappedIoError::Read {
            err: std::io::Error::from_raw_os_error(errno),
            path: PathBuf::from("/sys/fs/cgroup/test"),
        };
        assert!(is_missing_cgroup(&err(libc::ENOENT)));
        assert!(is_missing_cgroup(&err(libc::ENODEV)));
        assert!(!is_missing_cgroup(&err(libc::EACCES)));
    }

    #[test]
    fn test_cleanup_failed_restore_before_mount() {
        let tmp = tempdir().unwrap();
        let (bundle, root) = (tmp.path().join("bundle"), tmp.path().join("root"));
        create_dir_all(&bundle).unwrap();
        create_dir_all(&root).unwrap();
        let container = make_container(&bundle, &root);

        container.cleanup_failed_restore().unwrap();
        assert!(!root.exists());

        // The rootfs may still be mounted at criu-root, so nothing is removed.
        create_dir_all(root.join(CRIU_ROOT_DIR)).unwrap();
        assert!(container.cleanup_failed_restore().is_err());
        assert!(root.exists());
    }

    // ── configure_external_mounts: device registration ───────────────────────

    fn make_spec_with_devices(devices: Vec<oci_spec::runtime::LinuxDevice>) -> Spec {
        let linux = LinuxBuilder::default().devices(devices).build().unwrap();
        SpecBuilder::default().linux(linux).build().unwrap()
    }

    #[test]
    fn test_configure_external_mounts_no_devices() {
        let tmp = tempdir().unwrap();
        let container = make_container(tmp.path(), tmp.path());
        let mut criu = Criu::new().unwrap();
        let spec = SpecBuilder::default().build().unwrap();
        assert!(
            container
                .configure_external_mounts(&mut criu, &spec, tmp.path())
                .is_ok()
        );
    }

    #[test]
    fn test_configure_external_mounts_with_char_device() {
        let tmp = tempdir().unwrap();
        let container = make_container(tmp.path(), tmp.path());
        let mut criu = Criu::new().unwrap();
        let device = LinuxDeviceBuilder::default()
            .path("/dev/null")
            .typ(LinuxDeviceType::C)
            .major(1_i64)
            .minor(3_i64)
            .build()
            .unwrap();
        let spec = make_spec_with_devices(vec![device]);
        assert!(
            container
                .configure_external_mounts(&mut criu, &spec, tmp.path())
                .is_ok()
        );
    }

    #[test]
    fn test_configure_external_mounts_with_block_device() {
        let tmp = tempdir().unwrap();
        let container = make_container(tmp.path(), tmp.path());
        let mut criu = Criu::new().unwrap();
        let device = LinuxDeviceBuilder::default()
            .path("/dev/sda")
            .typ(LinuxDeviceType::B)
            .major(8_i64)
            .minor(0_i64)
            .build()
            .unwrap();
        let spec = make_spec_with_devices(vec![device]);
        assert!(
            container
                .configure_external_mounts(&mut criu, &spec, tmp.path())
                .is_ok()
        );
    }
}
