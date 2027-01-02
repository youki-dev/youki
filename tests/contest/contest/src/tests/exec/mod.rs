mod cap_test;
mod cgroup_test;
mod ignore_paused_test;
mod mount_test;
mod preserve_fds_test;
mod seccomp_test;

use anyhow::{Context, Result};
use oci_spec::runtime::{ProcessBuilder, Spec, SpecBuilder};
use test_framework::{Test, TestGroup};

fn create_spec(process: Option<ProcessBuilder>) -> Result<Spec> {
    let p = process.unwrap_or_default().args(
        ["sleep", "1000"]
            .iter()
            .map(|s| s.to_string())
            .collect::<Vec<String>>(),
    );
    SpecBuilder::default()
        .process(p.build()?)
        .build()
        .context("failed to create spec")
}

pub fn get_exec_test() -> TestGroup {
    let mut test_group = TestGroup::new("exec");
    let preserve_fds_test = Test::new(
        "preserve_fds_test",
        Box::new(preserve_fds_test::preserve_fds_test),
    );
    let ignore_paused_test = Test::new(
        "ignore_paused_test",
        Box::new(ignore_paused_test::ignore_paused_test),
    );
    let cgroup_flag_test = Test::new("cgroup_flag_test", Box::new(cgroup_test::cgroup_flag_test));
    let cgroup_nested_inference_test = Test::new(
        "cgroup_nested_inference_test",
        Box::new(cgroup_test::cgroup_nested_inference_test),
    );
    let cgroup_top_level_test = Test::new(
        "cgroup_top_level_test",
        Box::new(cgroup_test::cgroup_top_level_test),
    );
    let no_capabilities_test = Test::new(
        "no_capabilities_test",
        Box::new(cap_test::get_test_no_capabilities),
    );
    let unset_bounding_capabilities_test = Test::new(
        "unset_bounding_capabilities_test",
        Box::new(cap_test::get_test_unset_bounding_capabilities),
    );
    let new_privileges_test = Test::new(
        "new_privileges_test",
        Box::new(cap_test::get_test_new_privileges),
    );
    let some_capabilities_test = Test::new(
        "some_capabilities_test",
        Box::new(cap_test::get_test_some_capabilities),
    );
    let capabilities_by_flag_test_case1 = Test::new(
        "capabilities_by_flag_test_case1",
        Box::new(cap_test::get_test_capabilities_by_flag_case1),
    );
    let capabilities_by_flag_test_case2 = Test::new(
        "capabilities_by_flag_test_case2",
        Box::new(cap_test::get_test_capabilities_by_flag_case2),
    );
    let mount_test = Test::new("mount_test", Box::new(mount_test::get_mount_test));

    let exec_seccomp_without_nnp_test = Test::new(
        "exec_seccomp_without_no_new_privileges_test",
        Box::new(seccomp_test::get_test_exec_seccomp_without_no_new_privileges),
    );
    let exec_seccomp_with_nnp_test = Test::new(
        "exec_seccomp_with_no_new_privileges_test",
        Box::new(seccomp_test::get_test_exec_seccomp_with_no_new_privileges),
    );
    let exec_seccomp_unset_nnp_test = Test::new(
        "exec_seccomp_with_unset_no_new_privileges_test",
        Box::new(seccomp_test::get_test_exec_seccomp_with_unset_no_new_privileges),
    );

    test_group.add(vec![
        Box::new(preserve_fds_test),
        Box::new(ignore_paused_test),
        Box::new(cgroup_flag_test),
        Box::new(cgroup_nested_inference_test),
        Box::new(cgroup_top_level_test),
        Box::new(no_capabilities_test),
        Box::new(unset_bounding_capabilities_test),
        Box::new(new_privileges_test),
        Box::new(some_capabilities_test),
        Box::new(capabilities_by_flag_test_case1),
        Box::new(capabilities_by_flag_test_case2),
        Box::new(mount_test),
        Box::new(exec_seccomp_without_nnp_test),
        Box::new(exec_seccomp_with_nnp_test),
        Box::new(exec_seccomp_unset_nnp_test),
    ]);

    test_group
}

test_framework::register_test_group!(get_exec_test);
