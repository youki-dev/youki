use std::fs;
use std::path::PathBuf;

use anyhow::{Context, Result, anyhow};
use oci_spec::runtime::{
    LinuxBuilder, LinuxMemoryPolicyBuilder, MemoryPolicyFlagType, MemoryPolicyModeType,
    ProcessBuilder, Spec, SpecBuilder,
};
use serde_json::{Value, json};
use test_framework::{ConditionalTest, Test, TestGroup, TestResult, test_result};

use crate::utils::test_inside_container;
use crate::utils::test_utils::CreateOptions;

fn check_numa() -> bool {
    PathBuf::from("/sys/devices/system/node").exists()
}

fn spec_with_runtimetest(
    args_token: &str,
    mp: Option<(MemoryPolicyModeType, &str, Vec<MemoryPolicyFlagType>)>,
) -> Result<Spec> {
    let mut linux = LinuxBuilder::default();

    if let Some((mode, nodes, flags)) = mp {
        let mp = LinuxMemoryPolicyBuilder::default()
            .mode(mode)
            .nodes(nodes.to_string())
            .flags(flags)
            .build()?;
        linux = linux.memory_policy(mp);
    }

    SpecBuilder::default()
        .linux(linux.build()?)
        .process(
            ProcessBuilder::default()
                .args(vec!["runtimetest".to_string(), args_token.to_string()])
                .build()?,
        )
        .build()
        .context("failed to build spec")
}

fn interleave_without_flags() -> TestResult {
    let spec = match spec_with_runtimetest(
        "memory_policy",
        Some((MemoryPolicyModeType::MpolInterleave, "0", vec![])),
    ) {
        Ok(s) => s,
        Err(e) => return TestResult::Failed(e),
    };

    test_inside_container(&spec, &CreateOptions::default(), &|_| Ok(()))
}

fn bind_static() -> TestResult {
    let spec = match spec_with_runtimetest(
        "memory_policy",
        Some((
            MemoryPolicyModeType::MpolBind,
            "0",
            vec![MemoryPolicyFlagType::MpolFStaticNodes],
        )),
    ) {
        Ok(s) => s,
        Err(e) => return TestResult::Failed(e),
    };

    test_inside_container(&spec, &CreateOptions::default(), &|_| Ok(()))
}

fn preferred_relative() -> TestResult {
    let spec = match spec_with_runtimetest(
        "memory_policy",
        Some((
            MemoryPolicyModeType::MpolPreferred,
            "0",
            vec![MemoryPolicyFlagType::MpolFRelativeNodes],
        )),
    ) {
        Ok(s) => s,
        Err(e) => return TestResult::Failed(e),
    };

    test_inside_container(&spec, &CreateOptions::default(), &|_| Ok(()))
}

fn default_with_missing_nodes_ok() -> TestResult {
    let spec = match spec_with_runtimetest(
        "memory_policy",
        Some((MemoryPolicyModeType::MpolDefault, "", vec![])),
    ) {
        Ok(s) => s,
        Err(e) => return TestResult::Failed(e),
    };
    test_inside_container(&spec, &CreateOptions::default(), &|_| Ok(()))
}

/// Creates a container with `memory_policy` and checks that the runtime rejects it
/// with one of `expected_errors`.
///
/// The policy is written to the bundle's config.json as raw JSON, because the spec
/// types cannot represent an unknown mode or flag, or a missing mode.
fn expect_create_error(memory_policy: Value, expected_errors: &[&str]) -> TestResult {
    let spec = test_result!(spec_with_runtimetest("memory_policy", None));

    let res = test_inside_container(&spec, &CreateOptions::default(), &|rootfs| {
        let cfg_path = rootfs.join("../config.json");
        let mut v: Value =
            serde_json::from_str(&fs::read_to_string(&cfg_path)?).context("parse config.json")?;
        v["linux"]["memoryPolicy"] = memory_policy.clone();
        fs::write(&cfg_path, serde_json::to_vec_pretty(&v)?)?;
        Ok(())
    });

    match res {
        // Any other failure, e.g. in the setup above or ENOSYS from a kernel without
        // NUMA support, does not show that the runtime rejected the policy.
        TestResult::Failed(e) => {
            let err = format!("{e:?}");
            if expected_errors
                .iter()
                .any(|expected| err.contains(expected))
            {
                TestResult::Passed
            } else {
                TestResult::Failed(anyhow!(
                    "expected one of {expected_errors:?}, but got: {err}"
                ))
            }
        }
        TestResult::Passed => TestResult::Failed(anyhow!(
            "expected an error for memory policy {memory_policy}, found none"
        )),
        TestResult::Skipped(reason) => TestResult::Skipped(reason),
    }
}

// In the tests below, the first expected error is from youki and the second from runc.

fn invalid_mode_string() -> TestResult {
    expect_create_error(
        json!({
            "mode": "INTERLEAVE",
            "nodes": "0"
        }),
        &["unknown variant `INTERLEAVE`", "invalid memory policy mode"],
    )
}

fn invalid_flag_string() -> TestResult {
    expect_create_error(
        json!({
            "mode": "MPOL_PREFERRED",
            "nodes": "0",
            "flags": ["MPOL_F_RELATIVE_NODES", "badflag"]
        }),
        &["unknown variant `badflag`", "invalid memory policy flag"],
    )
}

fn missing_mode_but_nodes_present() -> TestResult {
    expect_create_error(
        json!({ "nodes": "0-7" }),
        &["missing field `mode`", "invalid memory policy mode"],
    )
}

fn syscall_invalid_arguments() -> TestResult {
    expect_create_error(
        json!({
            "mode": "MPOL_DEFAULT",
            "nodes": "0-7",
            "flags": ["MPOL_F_NUMA_BALANCING", "MPOL_F_STATIC_NODES", "MPOL_F_RELATIVE_NODES"]
        }),
        &[
            "MPOL_F_NUMA_BALANCING can only be used with MPOL_BIND",
            "memory policy mode requires 0 nodes but got 8",
        ],
    )
}

fn bind_way_too_large_node_number() -> TestResult {
    expect_create_error(
        json!({
            "mode": "MPOL_BIND",
            "nodes": "0-9876543210",
            "flags": []
        }),
        &[
            "Invalid node range end: 9876543210",
            "invalid memory policy nodes",
        ],
    )
}

pub fn get_linux_memory_policy_tests() -> TestGroup {
    let mut tg = TestGroup::new("memory_policy");

    let test_interleave_without_flags = ConditionalTest::new(
        "interleave_without_flags",
        Box::new(check_numa),
        Box::new(interleave_without_flags),
    );
    let test_bind_static =
        ConditionalTest::new("bind_static", Box::new(check_numa), Box::new(bind_static));
    let test_preferred_relative = ConditionalTest::new(
        "preferred_relative",
        Box::new(check_numa),
        Box::new(preferred_relative),
    );

    let test_default_with_missing_nodes_ok = ConditionalTest::new(
        "default_with_missing_nodes_ok",
        Box::new(check_numa),
        Box::new(default_with_missing_nodes_ok),
    );
    let test_invalid_mode_string = Test::new("invalid_mode_string", Box::new(invalid_mode_string));
    let test_invalid_flag_string = Test::new("invalid_flag_string", Box::new(invalid_flag_string));
    let test_missing_mode_but_nodes_present = Test::new(
        "missing_mode_but_nodes_present",
        Box::new(missing_mode_but_nodes_present),
    );
    let test_syscall_invalid_arguments = Test::new(
        "syscall_invalid_arguments",
        Box::new(syscall_invalid_arguments),
    );
    let test_bind_way_too_large_node_number = Test::new(
        "bind_way_too_large_node_number",
        Box::new(bind_way_too_large_node_number),
    );

    tg.add(vec![
        Box::new(test_interleave_without_flags),
        Box::new(test_bind_static),
        Box::new(test_preferred_relative),
        Box::new(test_default_with_missing_nodes_ok),
    ]);

    tg.add(vec![
        Box::new(test_invalid_mode_string),
        Box::new(test_invalid_flag_string),
        Box::new(test_missing_mode_but_nodes_present),
        Box::new(test_syscall_invalid_arguments),
        Box::new(test_bind_way_too_large_node_number),
    ]);

    tg
}

test_framework::register_test_group!(get_linux_memory_policy_tests);
