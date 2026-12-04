use libcgroups::common::{CgroupManager, ControllerOpt};
use oci_spec::runtime::LinuxResources;

use super::Container;
use crate::error::LibcontainerError;

impl Container {
    /// Updates the cgroup resources of a created, running, or paused container.
    pub fn update(&mut self, resources: &LinuxResources) -> Result<(), LibcontainerError> {
        self.refresh_status()?;

        if !self.can_update() {
            tracing::error!(status = ?self.status(), id = ?self.id(), "cannot update container");
            return Err(LibcontainerError::IncorrectStatus(self.status()));
        }

        let cmanager =
            libcgroups::common::create_cgroup_manager(libcgroups::common::CgroupConfig {
                cgroup_path: self.spec()?.cgroup_path,
                systemd_cgroup: self.systemd(),
                container_name: self.id().to_string(),
            })?;
        cmanager.apply(&ControllerOpt {
            resources,
            disable_oom_killer: false,
            oom_score_adj: None,
            freezer_state: None,
        })?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use oci_spec::runtime::LinuxResourcesBuilder;

    use super::*;
    use crate::container::ContainerStatus;

    #[test]
    fn update_rejects_stopped_container_before_loading_spec() {
        let mut container = Container::default();
        let resources = LinuxResourcesBuilder::default().build().unwrap();

        assert!(matches!(
            container.update(&resources),
            Err(LibcontainerError::IncorrectStatus(ContainerStatus::Stopped))
        ));
    }

    #[test]
    fn update_statuses() {
        for status in [
            ContainerStatus::Created,
            ContainerStatus::Running,
            ContainerStatus::Paused,
        ] {
            assert!(status.can_update(), "{status:?} should allow updates");
        }
        for status in [ContainerStatus::Creating, ContainerStatus::Stopped] {
            assert!(!status.can_update(), "{status:?} should reject updates");
        }
    }
}
