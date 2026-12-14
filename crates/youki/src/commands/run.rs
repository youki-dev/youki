use std::path::PathBuf;

use anyhow::{Context, Result};
use libcontainer::container::ContainerStatus;
use libcontainer::container::builder::ContainerBuilder;
use libcontainer::syscall::syscall::SyscallType;
use liboci_cli::Run;

use crate::commands::foreground;
use crate::workload::executor::default_executor;

pub fn run(args: Run, root_path: PathBuf, systemd_cgroup: bool) -> Result<i32> {
    let (mut container, foreground_pty_fd) =
        ContainerBuilder::new(args.container_id.clone(), SyscallType::default())
            .with_executor(default_executor())
            .with_pid_file(args.pid_file.as_ref())?
            .with_console_socket(args.console_socket.as_ref())
            .with_root_path(root_path)?
            .with_preserved_fds(args.preserve_fds)
            .validate_id()?
            .as_init(&args.bundle)
            .with_systemd(systemd_cgroup)
            .with_detach(args.detach)
            .with_no_pivot(args.no_pivot)
            .build()?;

    if let Err(err) = container.start() {
        // A failed start (for example a failing poststart hook) must not leave
        // the container behind. Destroy it and run its poststop hooks, then
        // report the start error. With `--keep` the container is kept, as it
        // is after a successful run.
        if !args.keep
            && let Err(delete_err) = container.delete(true)
        {
            tracing::error!(
                id = args.container_id,
                ?delete_err,
                "failed to delete container after a failed start"
            );
        }
        return Err(err)
            .with_context(|| format!("failed to start container {}", args.container_id));
    }

    if args.detach {
        return Ok(0);
    }

    // Using `debug_assert` here rather than returning an error because this is
    // a invariant. The design when the code path arrives to this point, is that
    // the container state must have recorded the container init pid.
    debug_assert!(
        container.pid().is_some(),
        "expects a container init pid in the container state"
    );
    let foreground_result =
        foreground::handle_foreground(container.pid().unwrap(), foreground_pty_fd);
    // A state or cleanup failure must not replace the workload's exit status.
    if args.keep {
        if foreground_result.is_ok() {
            // Ok also includes nonzero workload exit codes.
            // INIT has been reaped, so it no longer has a live PID.
            container.set_status(ContainerStatus::Stopped);
            container.state.pid = None;
            if let Err(err) = container.save() {
                tracing::error!(?err, id = ?args.container_id, "failed to save container status");
            }
        }
    } else if let Err(err) = container.delete(true) {
        tracing::error!(?err, id = ?args.container_id, "failed to delete container");
    }
    foreground_result
}
