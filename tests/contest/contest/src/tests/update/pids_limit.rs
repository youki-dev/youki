use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use oci_spec::runtime::{
    LinuxPidsBuilder, LinuxResourcesBuilder, ProcessBuilder, Spec, SpecBuilder,
};
use test_framework::{TestResult, test_result};

use super::check_cgroup_value;
use crate::utils::test_utils::check_container_created;
use crate::utils::{
    LifecycleStatus, WaitTarget, kill_container, start_container, test_outside_container,
    update_container, wait_for_state,
};

fn create_spec(cgroup_name: &str) -> Result<Spec> {
    let pids = LinuxPidsBuilder::default()
        .limit(20)
        .build()
        .context("failed to build pids spec")?;

    let resources = LinuxResourcesBuilder::default()
        .pids(pids)
        .build()
        .context("failed to build resources spec")?;

    let mut spec = SpecBuilder::default()
        .process(
            ProcessBuilder::default()
                .args(vec!["sleep".to_string(), "1000".to_string()])
                .build()?,
        )
        .build()
        .context("failed to build spec")?;

    if let Some(linux) = spec.linux_mut() {
        linux.set_cgroups_path(Some(Path::new("/runtime-test").join(cgroup_name)));
        linux.set_resources(Some(resources));
    }

    Ok(spec)
}

pub(crate) fn update_pids_limit_test() -> TestResult {
    const CGROUP_NAME: &str = "update_pids_limit";
    let spec = test_result!(create_spec(CGROUP_NAME));

    test_outside_container(&spec, &|data| {
        test_result!(check_container_created(&data));

        let id = &data.id;
        let dir = &data.bundle;

        let start_result = start_container(id, dir).unwrap().wait().unwrap();
        if !start_result.success() {
            return TestResult::Failed(anyhow!("container start failed"));
        }

        let cgroup_path = Path::new("/sys/fs/cgroup/runtime-test").join(CGROUP_NAME);

        // check the initial values were properly set
        test_result!(check_cgroup_value(&cgroup_path, "pids.max", "20"));

        // update pids.limit to a specific value
        update_container(id, dir, &["--pids-limit", "12345"])
            .unwrap()
            .wait()
            .unwrap();
        test_result!(check_cgroup_value(&cgroup_path, "pids.max", "12345"));

        // update pids.limit to -1, pids.max will become `max`
        update_container(id, dir, &["--pids-limit", "-1"])
            .unwrap()
            .wait()
            .unwrap();
        test_result!(check_cgroup_value(&cgroup_path, "pids.max", "max"));

        // update pids.limit to 0, pids.max will become 1
        // runc maps 0 to 1, because pids.max=0 would prevent any task from being created in the cgroup, making the container unusable
        // this test follows runc's behavior
        update_container(id, dir, &["--pids-limit", "0"])
            .unwrap()
            .wait()
            .unwrap();
        test_result!(check_cgroup_value(&cgroup_path, "pids.max", "1"));

        TestResult::Passed
    })
}

pub(crate) fn update_stopped_container_test() -> TestResult {
    const CGROUP_NAME: &str = "update_stopped_container";
    let spec = test_result!(create_spec(CGROUP_NAME));

    test_outside_container(&spec, &|data| {
        test_result!(check_container_created(&data));

        let id = &data.id;
        let dir = &data.bundle;
        let start = test_result!(start_container(id, dir));
        let output = test_result!(
            start
                .wait_with_output()
                .context("waiting for start command")
        );
        if !output.status.success() {
            return TestResult::Failed(anyhow!(
                "container start failed: {}",
                String::from_utf8_lossy(&output.stderr)
            ));
        }

        let kill = test_result!(kill_container(id, dir));
        let output = test_result!(kill.wait_with_output().context("waiting for kill command"));
        if !output.status.success() {
            return TestResult::Failed(anyhow!(
                "container kill failed: {}",
                String::from_utf8_lossy(&output.stderr)
            ));
        }
        test_result!(wait_for_state(
            id,
            dir,
            WaitTarget::Status(LifecycleStatus::Stopped),
            Duration::from_secs(5),
            Duration::from_millis(100),
        ));

        let cgroup_path = Path::new("/sys/fs/cgroup/runtime-test").join(CGROUP_NAME);
        test_result!(check_cgroup_value(&cgroup_path, "pids.max", "20"));

        let mut update = test_result!(update_container(id, dir, &["--pids-limit", "34"]));
        let status = test_result!(update.wait().context("waiting for update command"));
        if status.success() {
            return TestResult::Failed(anyhow!("update unexpectedly accepted a stopped container"));
        }
        test_result!(check_cgroup_value(&cgroup_path, "pids.max", "20"));

        TestResult::Passed
    })
}
