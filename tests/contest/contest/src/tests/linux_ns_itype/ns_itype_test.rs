use std::path::Path;

use anyhow::{Context, Result, anyhow, ensure};
use nix::mount::{MsFlags, mount, umount};
use oci_spec::runtime::{LinuxBuilder, Spec, SpecBuilder};
use procfs::process::{MountInfo, Process};
use test_framework::{Test, TestGroup, TestResult, test_result};

use crate::utils::test_outside_container;
use crate::utils::test_utils::{ContainerData, check_container_created};

// get spec for the test
fn get_spec() -> Spec {
    let mut r = SpecBuilder::default()
        .linux(
            LinuxBuilder::default()
                .namespaces(
                    // we have to remove all namespaces, so we directly
                    // provide an empty vec here
                    vec![],
                )
                // if these both are not empty, we cannot set a inherited
                // mnt namespace, as these both require a private mnt namespace
                .masked_paths(vec![])
                .readonly_paths(vec![])
                .build()
                .expect("could not build spec"),
        )
        .build()
        .unwrap();
    // We need to remove hostname to avoid test failures when not creating UTS namespace
    r.set_hostname(None);
    r
}

fn get_test(test_name: &'static str) -> Test {
    Test::new(
        test_name,
        Box::new(move || {
            let host_proc = Process::myself().expect("error in getting /proc/self");
            let host_namespaces = match host_proc.namespaces() {
                Ok(n) => n,
                Err(e) => {
                    return TestResult::Failed(anyhow!(
                        "error in resolving host namespaces : {}",
                        e
                    ));
                }
            };
            let spec = get_spec();
            test_outside_container(&spec, &move |data| {
                let pid = match data.state {
                    Some(s) => s.pid.unwrap(),
                    None => return TestResult::Failed(anyhow!("state command returned error")),
                };
                let container_process =
                    Process::new(pid).expect("error in getting /proc for container process");
                let container_namespaces = container_process
                    .namespaces()
                    .expect("error in getting namespaces of container process");
                if container_namespaces != host_namespaces {
                    return TestResult::Failed(anyhow!(
                        "error : namespaces are not correctly inherited"
                    ));
                }
                TestResult::Passed
            })
        }),
    )
}

fn mount_shared(path: &Path) -> Result<()> {
    mount::<Path, Path, str, str>(Some(path), path, None, MsFlags::MS_BIND, None)?;
    mount::<Path, Path, str, str>(None, path, None, MsFlags::MS_SHARED, None)?;
    Ok(())
}

fn get_host_mounts() -> Result<Vec<MountInfo>> {
    Ok(Process::myself()?.mountinfo()?.0)
}

fn check_host_mounts(before: &[MountInfo], data: &ContainerData) -> Result<()> {
    check_container_created(data)?;
    let after = get_host_mounts()?;

    for old in before {
        // skip a mount that the host has unmounted in the meantime
        let Some(new) = after
            .iter()
            .find(|m| m.mnt_id == old.mnt_id && m.mount_point == old.mount_point)
        else {
            continue;
        };
        let old_propagation = format!("{:?}", old.opt_fields);
        let new_propagation = format!("{:?}", new.opt_fields);
        ensure!(
            old_propagation == new_propagation,
            "propagation of {:?} changed from {old_propagation} to {new_propagation}",
            old.mount_point,
        );
    }

    // if the container mounts propagate to the host, they show up twice
    let proc = data.bundle.join("bundle/rootfs/proc");
    let count = after.iter().filter(|m| m.mount_point == proc).count();
    ensure!(count == 1, "expected 1 mount on {proc:?}, got {count}");
    Ok(())
}

fn host_mount_propagation_test() -> TestResult {
    // the host may have no shared mount, so create one
    let dir = tempfile::tempdir().expect("could not create temp dir");
    let path = dir.path();
    test_result!(mount_shared(path));

    let before = test_result!(get_host_mounts());
    let result = test_outside_container(&get_spec(), &|data| {
        test_result!(check_host_mounts(&before, &data));
        TestResult::Passed
    });

    test_result!(umount(path).context("could not unmount the shared mount"));
    result
}

pub fn get_ns_itype_tests() -> TestGroup {
    let mut tg = TestGroup::new("ns_itype");
    // these tests create a container without a mount namespace, so the container
    // mounts end up in the host mount namespace. A runtime may also change the
    // propagation of the host mounts, which breaks mount tests running in parallel
    tg.set_nonparallel();
    let host_mount_propagation = Test::new(
        "host_mount_propagation",
        Box::new(host_mount_propagation_test),
    );
    tg.add(vec![
        Box::new(get_test("ns_itype")),
        Box::new(host_mount_propagation),
    ]);
    tg
}

test_framework::register_test_group!(get_ns_itype_tests);
