use std::fs;
use std::path::Path;

use anyhow::{Context, Result, anyhow};
use oci_spec::runtime::{
    Capability, LinuxBuilder, LinuxCapabilities, LinuxCapabilitiesBuilder, LinuxDevice,
    LinuxDeviceBuilder, LinuxDeviceCgroupBuilder, LinuxDeviceType, LinuxResources,
    LinuxResourcesBuilder, MountBuilder, Process, ProcessBuilder, Spec, SpecBuilder,
};
use test_framework::{TestResult, test_result};

use crate::utils::test_utils::runtime_command;
use crate::utils::{
    generate_uuid, prepare_bundle, set_config, update_container, wait_for_file_content,
};

fn create_spec(
    cgroup_name: &str,
    resources: LinuxResources,
    devices: Vec<LinuxDevice>,
    process: Process,
) -> Result<Spec> {
    let linux = LinuxBuilder::default()
        .cgroups_path(Path::new("/runtime-test").join(cgroup_name))
        .resources(resources)
        .devices(devices)
        .build()
        .context("failed to build linux spec")?;

    SpecBuilder::default()
        .linux(linux)
        .process(process)
        .build()
        .context("failed to build spec")
}

// "update devices [minimal transition rules]"
pub(crate) fn update_devices_minimal_transition_rules_test() -> TestResult {
    const CGROUP_NAME: &str = "update_devices_minimal_transition_rules";
    let deny_all = test_result!(
        LinuxDeviceCgroupBuilder::default()
            .allow(false)
            .access("rwm")
            .build()
            .context("failed to build deny-all device rule")
    );
    let deny_kmsg = test_result!(
        LinuxDeviceCgroupBuilder::default()
            .allow(false)
            .typ(LinuxDeviceType::C)
            .major(1)
            .minor(11)
            .access("rwm")
            .build()
            .context("failed to build /dev/kmsg device rule")
    );
    let resources = test_result!(
        LinuxResourcesBuilder::default()
            .devices(vec![deny_all, deny_kmsg])
            .build()
            .context("failed to build resources")
    );
    let kmsg = test_result!(
        LinuxDeviceBuilder::default()
            .path("/dev/kmsg")
            .typ(LinuxDeviceType::C)
            .major(1)
            .minor(11)
            .build()
            .context("failed to build /dev/kmsg")
    );

    // LinuxCapabilitiesBuilder setters replace whole sets, rather than appending capabilities.
    // Preserve the defaults when adding SYSLOG so capabilities left in the
    // default inheritable/ambient sets are also retained in permitted/bounding.
    let mut caps_with_syslog = LinuxCapabilities::default()
        .bounding()
        .clone()
        .unwrap_or_default();
    caps_with_syslog.insert(Capability::Syslog);

    let capabilities = test_result!(
        LinuxCapabilitiesBuilder::default()
            .bounding(caps_with_syslog.clone())
            .effective(caps_with_syslog.clone())
            .permitted(caps_with_syslog)
            .build()
            .context("failed to build capabilities")
    );

    // Run a basic shell script that tries to read from /dev/kmsg, but
    // due to lack of permissions, it prints the error message to /dev/null.
    // If any data is read from /dev/kmsg, it will be printed to stdout, and the
    // test will fail. In the same way, if access to /dev/null is denied, the
    // error will be printed to stderr, and the test will also fail.
    let process = test_result!(
        ProcessBuilder::default()
            .args(vec![
                "sh".to_string(),
                "-c".to_string(),
                concat!(
                    "exec > /probe-sync/output 2>&1; ",
                    "head -c 100 /dev/kmsg 2> /dev/null; ",
                    "echo ready > /probe-sync/ready; ",
                    "while [ ! -e /probe-sync/stop ]; do ",
                    "head -c 100 /dev/kmsg 2> /dev/null; done; ",
                    "echo done > /probe-sync/done"
                )
                .to_string(),
            ])
            .terminal(false)
            .capabilities(capabilities)
            .build()
            .context("failed to build process")
    );
    let mut spec = test_result!(create_spec(CGROUP_NAME, resources, vec![kmsg], process));

    let id = generate_uuid().to_string();
    let bundle = test_result!(prepare_bundle());
    let sync_dir = bundle.path().join("probe-sync");
    test_result!(
        fs::create_dir(&sync_dir).context("failed to create probe synchronization directory")
    );
    let sync_mount = test_result!(
        MountBuilder::default()
            .source(&sync_dir)
            .destination("/probe-sync")
            .options(vec!["bind".to_string(), "rw".to_string()])
            .build()
            .context("failed to build probe synchronization mount")
    );
    let mut mounts = spec.mounts().clone().unwrap_or_default();
    mounts.push(sync_mount);
    spec.set_mounts(Some(mounts));
    test_result!(set_config(&bundle, &spec));

    let dir = bundle.path();
    let result = (|| -> Result<()> {
        let status = runtime_command(dir)
            .args(["run", "-d", "--bundle"])
            .arg(dir.join("bundle"))
            .arg(&id)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::inherit())
            .status()
            .context("failed to run container")?;
        if !status.success() {
            return Err(anyhow!("container run failed ({status})"));
        }

        let timeout = std::time::Duration::from_secs(10);
        let poll_interval = std::time::Duration::from_millis(10);
        wait_for_file_content(&sync_dir.join("ready"), "ready", timeout, poll_interval)
            .context("probe did not become ready")?;

        // Trigger an update. This update doesn't actually change the device rules,
        // but it will trigger the devices cgroup code to reapply the current rules.
        // We trigger the update a few times to make sure we hit the race.
        for iteration in 1..=30 {
            let mut update_result = update_container(&id, dir, &["--pids-limit", "30"])?;
            if !update_result.wait()?.success() {
                return Err(anyhow!("container update failed on iteration {iteration}"));
            }
        }

        // Wait until the shell has completed any in-flight probe.
        fs::write(sync_dir.join("stop"), "stop").context("failed to stop probe")?;
        wait_for_file_content(&sync_dir.join("done"), "done", timeout, poll_interval)
            .context("probe did not stop")?;

        // There should have been no output from the probes.
        let output = fs::read(sync_dir.join("output")).context("failed to read probe output")?;
        if !output.is_empty() {
            return Err(anyhow!(
                "device access changed during update: {}",
                String::from_utf8_lossy(&output)
            ));
        }
        Ok(())
    })();

    // Clean up even if starting the container or checking its output failed.
    let cleanup = runtime_command(dir)
        .args(["delete", "--force", &id])
        .status()
        .context("failed to delete container");
    test_result!(result);
    if !test_result!(cleanup).success() {
        return TestResult::Failed(anyhow!("container delete failed"));
    }
    TestResult::Passed
}
