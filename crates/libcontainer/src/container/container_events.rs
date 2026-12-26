use std::thread;
use std::time::Duration;

use libcgroups::common::{AnyCgroupManager, CgroupManager};

use super::{Container, ContainerStatus};
use crate::error::LibcontainerError;

impl Container {
    /// Displays container events
    ///
    /// # Example
    ///
    /// ```no_run
    /// use std::time::Duration;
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
    /// container.events(Duration::from_secs(5), false)?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn events(&mut self, interval: Duration, once: bool) -> Result<(), LibcontainerError> {
        if interval.is_zero() {
            tracing::error!(id = ?self.id(), "duration interval must be greater than 0");
            return Err(LibcontainerError::InvalidInput(
                "duration interval must be greater than 0".into(),
            ));
        }

        self.refresh_status()?;
        if !self.state.status.eq(&ContainerStatus::Running) {
            tracing::error!(id = ?self.id(), status = ?self.state.status, "container is not running");
            return Err(LibcontainerError::IncorrectStatus(self.status()));
        }

        let cgroup_manager =
            libcgroups::common::create_cgroup_manager(libcgroups::common::CgroupConfig {
                cgroup_path: self.spec()?.cgroup_path,
                systemd_cgroup: self.systemd(),
                container_name: self.id().to_string(),
            })?;
        if once {
            print_stats(&cgroup_manager)?;
        } else {
            loop {
                print_stats(&cgroup_manager)?;
                thread::sleep(interval);
            }
        }

        Ok(())
    }
}

fn print_stats(cgroup_manager: &AnyCgroupManager) -> Result<(), LibcontainerError> {
    let stats = cgroup_manager.stats()?;
    println!(
        "{}",
        serde_json::to_string_pretty(&stats).map_err(LibcontainerError::OtherSerialization)?
    );
    Ok(())
}
