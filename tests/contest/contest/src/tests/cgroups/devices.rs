//! Checks the cgroupfs v2 device rules from inside the container with runtimetest's
//! `device_cgroup` check (block reads, writes and read+write opens). mknod is not checked: both
//! runtimes append `allow b *:* m` and `allow c *:* m`, and how a deny of it should behave is
//! open in opencontainers/runtime-spec#1321.

use std::path::PathBuf;

use oci_spec::runtime::{LinuxDevice, LinuxDeviceCgroup, LinuxDeviceType};
use test_framework::{ConditionalTest, TestGroup, TestResult, test_result};

use crate::utils::test_utils::CreateOptions;
use crate::utils::{
    block_node, create_spec_with_nodes, device_rule, is_cgroup_v2, test_inside_container,
};

/// runtimetest opens each node and checks it against `rules`.
fn run_device_test(
    cgroup_name: &str,
    rules: Vec<LinuxDeviceCgroup>,
    nodes: Vec<LinuxDevice>,
) -> TestResult {
    let spec = test_result!(create_spec_with_nodes(
        PathBuf::from("/runtime-test").join(cgroup_name),
        rules,
        nodes,
        vec!["runtimetest".into(), "device_cgroup".into()],
    ));
    test_inside_container(&spec, &CreateOptions::default(), &|_| Ok(()))
}

fn test_device_default_deny() -> TestResult {
    let rules = vec![test_result!(device_rule(false, None, None, None, "rwm"))];
    let nodes = vec![test_result!(block_node(8, 0))];
    run_device_test("devices_default_deny", rules, nodes)
}

fn test_device_allow_with_redundant_deny() -> TestResult {
    let rules = vec![
        test_result!(device_rule(false, None, None, None, "rwm")),
        test_result!(device_rule(
            true,
            Some(LinuxDeviceType::B),
            Some(8),
            Some(0),
            "rw"
        )),
        test_result!(device_rule(
            false,
            Some(LinuxDeviceType::B),
            Some(8),
            Some(1),
            "rw"
        )),
    ];
    let nodes = vec![
        test_result!(block_node(8, 0)),
        test_result!(block_node(8, 1)),
        test_result!(block_node(8, 2)),
    ];
    run_device_test("devices_redundant_deny", rules, nodes)
}

fn test_device_deny_on_allow_all() -> TestResult {
    let rules = vec![
        test_result!(device_rule(true, None, None, None, "rwm")),
        test_result!(device_rule(
            false,
            Some(LinuxDeviceType::B),
            Some(8),
            Some(0),
            "rw"
        )),
    ];
    let nodes = vec![
        test_result!(block_node(8, 0)),
        test_result!(block_node(8, 1)),
    ];
    run_device_test("devices_deny_on_allow_all", rules, nodes)
}

fn test_device_allow_then_deny_write() -> TestResult {
    let rules = vec![
        test_result!(device_rule(false, None, None, None, "rwm")),
        test_result!(device_rule(
            true,
            Some(LinuxDeviceType::B),
            Some(8),
            Some(0),
            "rw"
        )),
        test_result!(device_rule(
            false,
            Some(LinuxDeviceType::B),
            Some(8),
            Some(0),
            "w"
        )),
    ];
    let nodes = vec![test_result!(block_node(8, 0))];
    run_device_test("devices_allow_then_deny_write", rules, nodes)
}

fn test_device_allow_deny_allow_same_access() -> TestResult {
    let rules = vec![
        test_result!(device_rule(false, None, None, None, "rwm")),
        test_result!(device_rule(
            true,
            Some(LinuxDeviceType::B),
            Some(8),
            Some(0),
            "rw"
        )),
        test_result!(device_rule(
            false,
            Some(LinuxDeviceType::B),
            Some(8),
            Some(0),
            "w"
        )),
        test_result!(device_rule(
            true,
            Some(LinuxDeviceType::B),
            Some(8),
            Some(0),
            "w"
        )),
    ];
    let nodes = vec![test_result!(block_node(8, 0))];
    run_device_test("devices_allow_deny_allow_same_access", rules, nodes)
}

fn test_device_split_allow() -> TestResult {
    let rules = vec![
        test_result!(device_rule(false, None, None, None, "rwm")),
        test_result!(device_rule(
            true,
            Some(LinuxDeviceType::B),
            Some(8),
            Some(0),
            "r"
        )),
        test_result!(device_rule(
            true,
            Some(LinuxDeviceType::B),
            Some(8),
            Some(0),
            "w"
        )),
    ];
    let nodes = vec![test_result!(block_node(8, 0))];
    run_device_test("devices_split_allow", rules, nodes)
}

fn can_run() -> bool {
    nix::unistd::geteuid().is_root() && is_cgroup_v2()
}

pub fn get_test_group() -> TestGroup {
    let mut test_group = TestGroup::new("cgroup_v2_devices");
    let default_deny = ConditionalTest::new(
        "device_default_deny",
        Box::new(can_run),
        Box::new(test_device_default_deny),
    );
    let redundant_deny = ConditionalTest::new(
        "device_allow_with_redundant_deny",
        Box::new(can_run),
        Box::new(test_device_allow_with_redundant_deny),
    );
    let deny_on_allow_all = ConditionalTest::new(
        "device_deny_on_allow_all",
        Box::new(can_run),
        Box::new(test_device_deny_on_allow_all),
    );
    let allow_then_deny_write = ConditionalTest::new(
        "device_allow_then_deny_write",
        Box::new(can_run),
        Box::new(test_device_allow_then_deny_write),
    );
    let allow_deny_allow_same_access = ConditionalTest::new(
        "device_allow_deny_allow_same_access",
        Box::new(can_run),
        Box::new(test_device_allow_deny_allow_same_access),
    );
    let split_allow = ConditionalTest::new(
        "device_split_allow",
        Box::new(can_run),
        Box::new(test_device_split_allow),
    );
    test_group.add(vec![
        Box::new(default_deny),
        Box::new(redundant_deny),
        Box::new(deny_on_allow_all),
        Box::new(allow_then_deny_write),
        Box::new(allow_deny_allow_same_access),
        Box::new(split_allow),
    ]);
    test_group
}

test_framework::register_test_group!(get_test_group);
