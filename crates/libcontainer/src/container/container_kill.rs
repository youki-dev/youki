use libcgroups::common::{CgroupManager, get_cgroup_setup};
use nix::sys::signal::{self};

use super::{Container, ContainerStatus};
use crate::error::LibcontainerError;
use crate::signal::Signal;

impl Container {
    /// Sends the specified signal to the container init process
    ///
    /// # Example
    ///
    /// ```no_run
    /// use libcontainer::container::builder::ContainerBuilder;
    /// use libcontainer::syscall::syscall::SyscallType;
    /// use nix::sys::signal::Signal;
    ///
    /// # fn main() -> anyhow::Result<()> {
    /// let (mut container, _foreground_pty_fd) = ContainerBuilder::new(
    ///     "74f1a4cb3801".to_owned(),
    ///     SyscallType::default(),
    /// )
    /// .as_init("/var/run/docker/bundle")
    /// .build()?;
    ///
    /// container.kill(Signal::SIGKILL, false)?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn kill<S: Into<Signal>>(&mut self, signal: S, all: bool) -> Result<(), LibcontainerError> {
        self.refresh_status()?;
        let signal = signal.into().into_raw();
        // Without a PID namespace of its own, killing the init process does
        // not take the other processes of the container with it, so SIGKILL
        // goes to every process in the cgroup, as runc does.
        let shared_pid_ns_kill =
            !all && signal == signal::Signal::SIGKILL && self.spec()?.shared_pid_ns;
        match self.can_kill() {
            true if shared_pid_ns_kill => {
                self.kill_all_or_init(signal)?;
            }
            true => {
                self.do_kill(signal, all)?;
            }
            false if shared_pid_ns_kill && self.status() == ContainerStatus::Stopped => {
                self.kill_all_or_init(signal)?;
            }
            false if all && self.status() == ContainerStatus::Stopped => {
                self.do_kill(signal, all)?;
            }
            false => {
                tracing::error!(id = ?self.id(), status = ?self.status(), "cannot kill container due to incorrect state");
                return Err(LibcontainerError::IncorrectStatus(self.status()));
            }
        }
        self.set_status(ContainerStatus::Stopped).save()?;
        Ok(())
    }

    pub(crate) fn do_kill<S: Into<Signal>>(
        &self,
        signal: S,
        all: bool,
    ) -> Result<(), LibcontainerError> {
        if all {
            self.kill_all_processes(signal).map(|_| ())
        } else {
            self.kill_one_process(signal)
        }
    }

    /// Signals every process in the container cgroup, or only init when
    /// creation left the container outside its cgroup.
    pub(crate) fn kill_all_or_init(&self, signal: signal::Signal) -> Result<(), LibcontainerError> {
        let fallback = self.spec()?.cgroup_permission_fallback;
        // a stopped container's pid may already belong to another process
        let init = match self.status() {
            ContainerStatus::Stopped => None,
            _ => self.pid(),
        };
        match self.kill_all_processes(signal) {
            // creation may have left the container in its parent cgroup, so
            // its own cgroup may be missing or not hold init
            Ok(pids) if fallback && init.is_some_and(|init| !pids.contains(&init)) => {
                tracing::warn!(id = ?self.id(), "init process is not in the container cgroup; killing it directly");
                self.kill_one_process(signal)
            }
            Ok(_) => Ok(()),
            // only an error reading the cgroup; a failed kill(2) is returned
            Err(
                err @ (LibcontainerError::CgroupManager(_) | LibcontainerError::CgroupCreate(_)),
            ) if fallback => {
                tracing::warn!(id = ?self.id(), ?err, "failed to kill all processes, possibly due to lack of cgroup");
                if init.is_none() {
                    return Err(LibcontainerError::IncorrectStatus(self.status()));
                }
                self.kill_one_process(signal)
            }
            Err(err) => Err(err),
        }
    }

    fn kill_one_process<S: Into<Signal>>(&self, signal: S) -> Result<(), LibcontainerError> {
        let signal = signal.into().into_raw();
        let pid = self.pid().ok_or(LibcontainerError::Other(
            "container process pid not found in state".into(),
        ))?;

        tracing::debug!("kill signal {} to {}", signal, pid);

        match signal::kill(pid, signal) {
            Ok(_) => {}
            Err(nix::errno::Errno::ESRCH) => {
                // the process does not exist, which is what we want
            }
            Err(err) => {
                tracing::error!(id = ?self.id(), err = ?err, ?pid, ?signal, "failed to kill process");
                return Err(LibcontainerError::OtherSyscall(err));
            }
        }

        // For cgroup V1, a frozon process cannot respond to signals,
        // so we need to thaw it. Only thaw the cgroup for SIGKILL.
        if self.status() == ContainerStatus::Paused && signal == signal::Signal::SIGKILL {
            match get_cgroup_setup()? {
                libcgroups::common::CgroupSetup::Legacy
                | libcgroups::common::CgroupSetup::Hybrid => {
                    let cmanager = libcgroups::common::create_cgroup_manager(
                        libcgroups::common::CgroupConfig {
                            cgroup_path: self.spec()?.cgroup_path,
                            systemd_cgroup: self.systemd(),
                            container_name: self.id().to_string(),
                        },
                    )?;
                    cmanager.freeze(libcgroups::common::FreezerState::Thawed)?;
                }
                libcgroups::common::CgroupSetup::Unified => {}
            }
        }
        Ok(())
    }

    fn kill_all_processes<S: Into<Signal>>(
        &self,
        signal: S,
    ) -> Result<Vec<nix::unistd::Pid>, LibcontainerError> {
        let signal = signal.into().into_raw();
        let cmanager =
            libcgroups::common::create_cgroup_manager(libcgroups::common::CgroupConfig {
                cgroup_path: self.spec()?.cgroup_path,
                systemd_cgroup: self.systemd(),
                container_name: self.id().to_string(),
            })?;

        if let Err(e) = cmanager.freeze(libcgroups::common::FreezerState::Frozen) {
            tracing::warn!(
                err = ?e,
                id = ?self.id(),
                "failed to freeze container",
            );
        }

        let pids = cmanager.get_all_pids()?;
        pids.iter()
            .try_for_each(|&pid| {
                tracing::debug!("kill signal {} to {}", signal, pid);
                let res = signal::kill(pid, signal);
                match res {
                    Err(nix::errno::Errno::ESRCH) => {
                        // the process does not exist, which is what we want
                        Ok(())
                    }
                    _ => res,
                }
            })
            .map_err(LibcontainerError::OtherSyscall)?;
        if let Err(err) = cmanager.freeze(libcgroups::common::FreezerState::Thawed) {
            tracing::warn!(
                err = ?err,
                id = ?self.id(),
                "failed to thaw container",
            );
        }

        Ok(pids)
    }
}
