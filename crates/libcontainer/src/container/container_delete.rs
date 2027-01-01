use std::fs;

use libcgroups::common::CgroupManager;
use libcgroups::{self};
use nix::mount::{MntFlags, umount2};
use nix::sys::signal;

use super::container_criu::CRIU_ROOT_DIR;
use super::{Container, ContainerStatus};
use crate::config::YoukiConfig;
use crate::error::LibcontainerError;
use crate::hooks;
use crate::process::intel_rdt::cleanup_intel_rdt;

impl Container {
    /// Deletes the container
    ///
    /// # Example
    ///
    /// ```no_run
    /// use libcontainer::container::builder::ContainerBuilder;
    /// use libcontainer::syscall::syscall::SyscallType;
    ///
    /// # fn main() -> anyhow::Result<()> {
    /// let (mut container, _foreground_pty_fd) = ContainerBuilder::new(
    ///     "74f1a4cb3801".to_owned(),
    ///     SyscallType::default(),
    /// )
    /// .as_init("/var/run/docker/bundle")
    /// .build()?;
    ///
    /// container.delete(true)?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn delete(&mut self, force: bool) -> Result<(), LibcontainerError> {
        self.refresh_status()?;

        tracing::debug!("container status: {:?}", self.status());

        // Check if container is allowed to be deleted based on container status.
        match self.status() {
            ContainerStatus::Stopped => {}
            ContainerStatus::Created => {
                // Here, we differ from the OCI spec, but matches the same
                // behavior as `runc` and `crun`. The OCI spec does not allow
                // deletion of status `created` without `force` flag. But both
                // `runc` and `crun` allows deleting `created`. Therefore we
                // decided to follow `runc` and `crun`.
                self.do_kill(signal::Signal::SIGKILL, true)?;
                self.set_status(ContainerStatus::Stopped).save()?;
            }
            ContainerStatus::Creating | ContainerStatus::Running | ContainerStatus::Paused => {
                // Containers can't be deleted while in these status, unless
                // force flag is set. In the force case, we need to clean up any
                // processes associated with containers.
                if force {
                    self.do_kill(signal::Signal::SIGKILL, true)?;
                    self.set_status(ContainerStatus::Stopped).save()?;
                } else {
                    tracing::error!(
                        id = ?self.id(),
                        status = ?self.status(),
                        "delete requires the container state to be stopped or created",
                    );
                    return Err(LibcontainerError::IncorrectStatus(self.status()));
                }
            }
        }

        // Once reached here, the container is verified that it can be deleted.
        debug_assert!(self.status().can_delete());

        if let Err(err) = cleanup_intel_rdt(
            self.intel_rdt_dir().map(|p| p.as_path()),
            self.intel_rdt_monitoring_dir().map(|p| p.as_path()),
            self.clean_up_intel_rdt_subdirectory(),
            self.id(),
        ) {
            tracing::warn!("failed to cleanup intel rdt due to: {err:?}, continue to delete");
        }

        if self.root.exists() {
            let mut poststop_result = Ok(());
            match YoukiConfig::load(&self.root) {
                Ok(config) => {
                    tracing::debug!("config: {:?}", config);

                    // remove the cgroup created for the container
                    // check https://man7.org/linux/man-pages/man7/cgroups.7.html
                    // creating and removing cgroups section for more information on cgroups
                    let cmanager = libcgroups::common::create_cgroup_manager(
                        libcgroups::common::CgroupConfig {
                            cgroup_path: config.cgroup_path.to_owned(),
                            systemd_cgroup: self.systemd(),
                            container_name: self.id().to_string(),
                        },
                    )?;
                    cmanager.remove().map_err(|err| {
                        tracing::error!(cgroup_path = ?config.cgroup_path, "failed to remove cgroup due to: {err:?}");
                        err
                    })?;

                    if let Some(hooks) = config.hooks.as_ref() {
                        poststop_result = hooks::run_hooks(
                            hooks.poststop().as_ref(),
                            Some(&self.state),
                            None,
                            None,
                            None,
                        )
                        .map_err(|err| {
                            tracing::error!(err = ?err, "failed to run post stop hooks");
                            err
                        });
                    }
                }
                Err(err) => {
                    // There is a brief window where the container state is
                    // created, but the container config is not yet generated
                    // from the OCI spec. In this case, we assume as if we
                    // successfully deleted the config and moving on.
                    tracing::warn!(
                        "skipping loading youki config due to: {err:?}, continue to delete"
                    );
                }
            }

            // A restore in progress (or a restore that just failed) leaves the
            // container rootfs bind-mounted at <state dir>/criu-root.
            // remove_dir_all() does not stop at mount points and would follow
            // the mount, deleting the container's rootfs contents, so detach
            // and remove it first; refuse the delete if it is still there.
            // Ref: cleanup_failed_restore() in container_restore.rs
            let criu_root = self.root.join(CRIU_ROOT_DIR);
            if criu_root.exists() {
                tracing::warn!(
                    ?criu_root,
                    "criu-root still exists, detaching its bind mount"
                );
                if let Err(err) = umount2(&criu_root, MntFlags::MNT_DETACH) {
                    tracing::warn!(?err, ?criu_root, "failed to umount criu-root");
                }
                if let Err(err) = fs::remove_dir(&criu_root) {
                    tracing::warn!(?err, ?criu_root, "failed to remove criu-root directory");
                }
                if criu_root.exists() {
                    tracing::error!(
                        ?criu_root,
                        "refusing to remove container state directory while criu-root is present"
                    );
                    return Err(LibcontainerError::Other(format!(
                        "{criu_root:?} still exists, refusing to remove the container state directory"
                    )));
                }
            }

            // remove the directory storing container state
            tracing::debug!("remove dir {:?}", self.root);
            fs::remove_dir_all(&self.root).map_err(|err| {
                tracing::error!(?err, path = ?self.root, "failed to remove container dir");
                LibcontainerError::OtherIO(err)
            })?;

            // Remove the container state even if a poststop hook failed.
            poststop_result?;
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use anyhow::Result;
    use oci_spec::runtime::{HookBuilder, HooksBuilder};
    use serial_test::serial;

    use super::*;

    #[test]
    #[serial]
    fn test_delete_removes_root_when_poststop_hook_fails() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let root = tmp.path().join("container");
        fs::create_dir(&root)?;

        let hook = HookBuilder::default()
            .path("/bin/sh")
            .args(vec![
                "sh".to_string(),
                "-c".to_string(),
                "exit 1".to_string(),
            ])
            .build()?;
        YoukiConfig {
            hooks: Some(HooksBuilder::default().poststop(vec![hook]).build()?),
            cgroup_path: "/youki-test-nonexistent".into(),
            rootfs: None,
        }
        .save(&root)?;

        let mut container =
            Container::new("test", ContainerStatus::Stopped, None, tmp.path(), &root)?;
        assert!(container.delete(true).is_err());
        assert!(!root.exists());

        Ok(())
    }
}
