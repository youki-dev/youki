use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::time::{Duration, Instant};

use nix::errno::Errno;
use nix::sys::signal::Signal;
use nix::unistd::Pid;

use super::{Container, ContainerStatus};
use crate::config::YoukiConfig;
use crate::error::LibcontainerError;
use crate::hooks;
use crate::notify_socket::{NOTIFY_FILE, NotifySocket};

/// How long `start` waits for init to exit after a poststart hook failure.
/// runc's `delete --force` waits up to 10 s too (`killContainer` in delete.go).
const INIT_EXIT_TIMEOUT: Duration = Duration::from_secs(10);
/// How often `wait_for_init_exit` checks whether init has exited.
const INIT_EXIT_POLL_INTERVAL: Duration = Duration::from_millis(10);

impl Container {
    /// Starts a previously created container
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
    /// container.start();
    /// # Ok(())
    /// # }
    /// ```
    pub fn start(&mut self) -> Result<(), LibcontainerError> {
        self.refresh_status()?;

        if !self.can_start() {
            tracing::error!(status = ?self.status(), id = ?self.id(), "cannot start container due to incorrect state");
            return Err(LibcontainerError::IncorrectStatus(self.status()));
        }

        let config = YoukiConfig::load(&self.root).map_err(|err| {
            tracing::error!(
                "failed to load runtime spec for container {}: {}",
                self.id(),
                err
            );
            err
        })?;

        let mut notify_socket = NotifySocket::new(self.root.join(NOTIFY_FILE));
        notify_socket.notify_container_start()?;
        self.set_status(ContainerStatus::Running)
            .save()
            .map_err(|err| {
                tracing::error!(id = ?self.id(), ?err, "failed to save state for container");
                err
            })?;

        // Run post start hooks. It runs after the container process is started.
        // It is called in the runtime namespace.
        if let Some(hooks) = config.hooks.as_ref() {
            if let Err(err) = hooks::run_hooks(
                hooks.poststart().as_ref(),
                Some(&self.state),
                Some(&self.root),
                None,
                None,
            ) {
                // The OCI runtime spec (lifecycle step 9): if any poststart hook
                // fails, the runtime MUST generate an error, stop the container,
                // and continue the lifecycle at step 12 (destroy). Kill every
                // process of the container, as `delete` does, so the container
                // is really stopped, record the state, and then return the hook
                // error; the caller's `delete` runs the poststop hooks.
                tracing::error!("failed to run post start hooks: {}", err);
                self.stop_after_poststart_failure();
                return Err(err.into());
            }
        }

        Ok(())
    }

    /// Kills the container after a poststart hook failure.
    /// Then waits up to `INIT_EXIT_TIMEOUT` for the init process to exit.
    /// Saves `Stopped` if init exited, and `Running` if not.
    /// With no pid in the state, it only does the cgroup kill.
    /// Errors are only logged, because `start` returns the hook error.
    fn stop_after_poststart_failure(&mut self) {
        if let Err(kill_err) = self.kill(Signal::SIGKILL, true) {
            tracing::error!(
                id = ?self.id(),
                ?kill_err,
                "failed to stop the container after a post start hook failure"
            );
        }
        // The cgroup kill reaches only the processes the cgroup lists.
        // A rootless cgroup v2 setup can leave init outside it.
        // Signal init by pid too, so the container stops either way.
        if let Some(pid) = self.pid() {
            // Open the pidfd before the identity check. The signal then
            // reaches the checked process, even if init exits and its pid is
            // reused after the check.
            let pidfd = pidfd_open(pid);
            let is_init = self.is_init_process(pid);
            let init_gone = is_init == Some(false);
            match (is_init, pidfd) {
                // Init has exited, and its pid is gone or now names another process.
                // Do not signal that pid: the container is already stopped.
                (Some(false), _) => {
                    self.set_status(ContainerStatus::Stopped);
                }
                (Some(true), Ok(pidfd)) => match pidfd_send_signal(&pidfd, Signal::SIGKILL) {
                    Ok(()) | Err(Errno::ESRCH) => {}
                    Err(kill_err) => tracing::error!(
                        id = ?self.id(),
                        ?kill_err,
                        ?pid,
                        "failed to kill the container process after a post start hook failure"
                    ),
                },
                // The process was gone when the pidfd was opened.
                (Some(true), Err(Errno::ESRCH)) => {}
                // No pidfd (ENOSYS: a kernel older than 5.3), so the pid
                // cannot be signalled without the risk above. Do not signal
                // it; rely on the cgroup kill and the wait below, as when the
                // identity is unknown.
                (Some(true), Err(open_err)) => tracing::warn!(
                    id = ?self.id(),
                    ?open_err,
                    ?pid,
                    "cannot open a pidfd for the container process; not signalling it directly"
                ),
                // Identity unknown (no recorded start time, or `/proc` not
                // readable): the pid may name another process. Do not signal
                // it; rely on the cgroup kill and the wait below.
                (None, _) => {}
            }
            // Wait for init to exit before returning, as `runc run` does.
            // If init still runs, `youki run` calls `delete`, which kills the cgroup.
            // Without a cgroup directory that kill fails, like the one above.
            // `delete` then stops early and leaves the state directory behind.
            if !init_gone && !self.wait_for_init_exit(INIT_EXIT_TIMEOUT) {
                tracing::error!(
                    id = ?self.id(),
                    ?pid,
                    timeout = ?INIT_EXIT_TIMEOUT,
                    "the container process did not exit after a post start hook failure"
                );
                // No poll saw init exit, so record it as running.
                // If the last `refresh_status` failed, the status is still what `kill` set.
                // `Running` makes `delete --force` kill again; `Stopped` would skip the kill.
                self.set_status(ContainerStatus::Running);
            }
            // Save the status chosen above. The state on disk is stale here.
            // If the cgroup kill fails, `kill` returns before saving anything.
            // If it succeeds, `kill` saves `Stopped` before init has exited.
            if let Err(save_err) = self.save() {
                tracing::error!(
                    id = ?self.id(),
                    ?save_err,
                    "failed to save the state after a post start hook failure"
                );
            }
        }
    }

    /// Refreshes the status until init has exited or `timeout` passes.
    /// Returns whether init exited.
    /// `refresh_status` reports a zombie init as `Stopped`.
    /// It also does so for a pid without a `/proc` entry.
    /// With a recorded start time, it also does so once another process
    /// reuses init's pid.
    fn wait_for_init_exit(&mut self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        loop {
            // A failed `refresh_status` counts as "not exited yet", so poll again.
            // It fails when `/proc/<pid>` or its `stat` cannot be read for a
            // reason other than the process being gone.
            if self.refresh_status().is_ok() && self.status() == ContainerStatus::Stopped {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(INIT_EXIT_POLL_INTERVAL);
        }
    }
}

/// Opens a pidfd for `pid` (`pidfd_open(2)`, Linux 5.3 and later).
/// The pidfd keeps referring to this process after it exits, even if its
/// pid is reused.
fn pidfd_open(pid: Pid) -> Result<OwnedFd, Errno> {
    // SAFETY: pidfd_open takes a pid and flags and returns a new fd or -1.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid.as_raw(), 0) };
    let fd = Errno::result(fd)?;
    // SAFETY: the kernel returned a new fd that nothing else owns.
    Ok(unsafe { OwnedFd::from_raw_fd(fd as i32) })
}

/// Sends `signal` to the process `pidfd` refers to (`pidfd_send_signal(2)`).
/// `ESRCH` once that process no longer exists: it has terminated and been
/// waited on.
fn pidfd_send_signal(pidfd: &OwnedFd, signal: Signal) -> Result<(), Errno> {
    // SAFETY: a valid pidfd, a signal number, no siginfo and no flags.
    let res = unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            pidfd.as_raw_fd(),
            signal as libc::c_int,
            std::ptr::null::<libc::siginfo_t>(),
            0,
        )
    };
    Errno::result(res).map(drop)
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use anyhow::Result;
    use nix::sys::wait::waitpid;
    use nix::unistd::{ForkResult, Pid, fork, pause};
    use procfs::process::Process;
    use serial_test::serial;

    use super::*;
    use crate::container::State;

    /// A forked child that waits in `pause()` until it is killed.
    /// Dropping it kills and reaps the child, even after a failed assert.
    struct SleepingChild(Pid);

    impl SleepingChild {
        fn spawn() -> Result<Self> {
            match unsafe { fork()? } {
                ForkResult::Parent { child } => Ok(Self(child)),
                ForkResult::Child => loop {
                    pause();
                },
            }
        }
    }

    impl Drop for SleepingChild {
        fn drop(&mut self) {
            let _ = nix::sys::signal::kill(self.0, Signal::SIGKILL);
            let _ = waitpid(self.0, None);
        }
    }

    /// The start time of `pid`, the value `create` records for init.
    fn start_time(pid: Pid) -> Result<u64> {
        Ok(Process::new(pid.as_raw())?.stat()?.starttime)
    }

    /// Whether `pidfd_open` works here: Linux 5.3 and later, and not
    /// denied by a seccomp filter.
    fn pidfd_supported() -> bool {
        pidfd_open(Pid::this()).is_ok()
    }

    #[test]
    #[serial]
    fn test_pidfd_send_signal_after_the_process_is_reaped() -> Result<()> {
        if !pidfd_supported() {
            return Ok(());
        }
        let child = SleepingChild::spawn()?;
        let pidfd = pidfd_open(child.0)?;
        nix::sys::signal::kill(child.0, Signal::SIGKILL)?;
        waitpid(child.0, None)?;
        std::mem::forget(child);

        // The child is reaped, and its pid may be reused from here on.
        // The pidfd still refers to the reaped child, so it signals nothing.
        assert_eq!(
            pidfd_send_signal(&pidfd, Signal::SIGKILL),
            Err(Errno::ESRCH)
        );
        Ok(())
    }

    #[test]
    #[serial]
    fn test_stop_after_poststart_failure_saves_stopped() -> Result<()> {
        // Without `pidfd_open` the child is not signalled by pid, and the
        // failing cgroup kill below leaves it running.
        if !pidfd_supported() {
            return Ok(());
        }
        let tmp_dir = tempfile::tempdir()?;
        let child = SleepingChild::spawn()?;
        let mut container = Container::new(
            "container_id",
            ContainerStatus::Running,
            Some(child.0.as_raw()),
            &PathBuf::from("."),
            tmp_dir.path(),
        )?;
        container.set_init_process_start(Some(start_time(child.0)?));
        container.save()?;

        // `tmp_dir` has no youki_config.json, so the cgroup kill in `kill` fails.
        // It fails before `kill` saves the state.
        // A missing cgroup directory makes it fail the same way.
        container.stop_after_poststart_failure();

        // Nothing reaps the killed child before `child` is dropped.
        // The wait therefore saw a zombie, which `refresh_status` reports as `Stopped`.
        assert_eq!(
            State::load(tmp_dir.path())?.status,
            ContainerStatus::Stopped
        );
        Ok(())
    }

    #[test]
    #[serial]
    fn test_stop_after_poststart_failure_skips_a_reused_pid() -> Result<()> {
        let tmp_dir = tempfile::tempdir()?;
        let child = SleepingChild::spawn()?;
        let mut container = Container::new(
            "container_id",
            ContainerStatus::Running,
            Some(child.0.as_raw()),
            &PathBuf::from("."),
            tmp_dir.path(),
        )?;
        // Record a start time that differs from the child's. The pid then
        // seems to name another process, as after init exited and its pid
        // was reused.
        container.set_init_process_start(Some(start_time(child.0)? + 1));
        container.save()?;

        container.stop_after_poststart_failure();

        // The child was not signalled, and the state is saved as stopped
        // without waiting for it.
        assert_eq!(
            waitpid(child.0, Some(nix::sys::wait::WaitPidFlag::WNOHANG))?,
            nix::sys::wait::WaitStatus::StillAlive
        );
        assert_eq!(
            State::load(tmp_dir.path())?.status,
            ContainerStatus::Stopped
        );
        Ok(())
    }

    #[test]
    #[serial]
    fn test_wait_for_init_exit_sees_a_reused_pid() -> Result<()> {
        // The child stays alive, but its start time is not the recorded one.
        let child = SleepingChild::spawn()?;
        let mut container = Container::default();
        container.set_pid(child.0.as_raw());
        container.set_init_process_start(Some(start_time(child.0)? + 1));
        container.set_status(ContainerStatus::Running);

        let exited = container.wait_for_init_exit(Duration::from_secs(10));

        assert!(exited);
        assert_eq!(container.status(), ContainerStatus::Stopped);
        Ok(())
    }

    #[test]
    #[serial]
    fn test_wait_for_init_exit_sees_a_later_exit() -> Result<()> {
        let child = SleepingChild::spawn()?;
        let pid = child.0;
        let mut container = Container::default();
        container.set_pid(pid.as_raw());
        container.set_status(ContainerStatus::Running);

        // Kill the child 50 ms after `started`; the first polls see it running.
        let started = Instant::now();
        let killer = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(50));
            nix::sys::signal::kill(pid, Signal::SIGKILL)
        });
        let exited = container.wait_for_init_exit(Duration::from_secs(10));
        let elapsed = started.elapsed();
        killer.join().expect("the killer thread panicked")?;

        assert!(exited);
        assert!(elapsed >= Duration::from_millis(50));
        assert_eq!(container.status(), ContainerStatus::Stopped);
        Ok(())
    }

    #[test]
    #[serial]
    fn test_wait_for_init_exit_times_out() -> Result<()> {
        let child = SleepingChild::spawn()?;
        let mut container = Container::default();
        container.set_pid(child.0.as_raw());
        container.set_status(ContainerStatus::Running);

        let started = Instant::now();
        let exited = container.wait_for_init_exit(Duration::from_millis(100));
        let elapsed = started.elapsed();

        assert!(!exited);
        assert_eq!(container.status(), ContainerStatus::Running);
        assert!(elapsed >= Duration::from_millis(100));
        Ok(())
    }

    #[test]
    #[serial]
    fn test_wait_for_init_exit_ignores_a_stale_stopped() -> Result<()> {
        // A successful cgroup kill saves `Stopped` before init has exited.
        // The wait must therefore read the process, not trust that status.
        let child = SleepingChild::spawn()?;
        let mut container = Container::default();
        container.set_pid(child.0.as_raw());
        container.set_status(ContainerStatus::Stopped);

        let exited = container.wait_for_init_exit(Duration::from_millis(100));

        assert!(!exited);
        assert_eq!(container.status(), ContainerStatus::Running);
        Ok(())
    }
}
