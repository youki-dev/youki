use std::fs;
use std::os::unix::fs::{PermissionsExt, chown};

use anyhow::{Context, Ok, Result, bail};
use oci_spec::runtime::{
    LinuxBuilder, LinuxIdMappingBuilder, LinuxNamespaceBuilder, LinuxNamespaceType, ProcessBuilder,
    RootBuilder, Spec, SpecBuilder, UserBuilder, get_default_namespaces,
};
use test_framework::{Test, TestGroup, TestResult, test_result};

use crate::utils::test_utils::{ContainerData, CreateOptions, check_container_created};
use crate::utils::{is_runtime_youki, test_inside_container, test_outside_container};

fn create_spec() -> Result<Spec> {
    let mut process = ProcessBuilder::default()
        .args(vec!["runtimetest".to_string(), "process".to_string()])
        .cwd("/test")
        .build()
        .expect("error in creating process config");
    let mut env = process.env().clone().unwrap();
    env.push("testa=valuea".to_string());
    env.push("testb=123".to_string());
    process.set_env(Some(env));

    let spec = SpecBuilder::default()
        .process(process)
        .build()
        .context("failed to build spec")?;

    Ok(spec)
}

fn process_test() -> TestResult {
    let spec = test_result!(create_spec());

    test_inside_container(&spec, &CreateOptions::default(), &|bundle| {
        match fs::create_dir(bundle.join("test")) {
            Result::Ok(_) => { /*This is expected*/ }
            Err(e) => {
                bail!(e)
            }
        }

        Ok(())
    })
}

const CWD_TEST_HOST_ID: u32 = 100_000;
const CWD_TEST_USER: u32 = 42;

fn create_cwd_user_only_spec() -> Result<Spec> {
    let id_mapping = LinuxIdMappingBuilder::default()
        .host_id(CWD_TEST_HOST_ID)
        .container_id(0_u32)
        .size(1000_u32)
        .build()?;
    let mut namespaces = get_default_namespaces();
    namespaces.push(
        LinuxNamespaceBuilder::default()
            .typ(LinuxNamespaceType::User)
            .build()?,
    );

    SpecBuilder::default()
        .linux(
            LinuxBuilder::default()
                .namespaces(namespaces)
                .uid_mappings(vec![id_mapping])
                .gid_mappings(vec![id_mapping])
                .build()?,
        )
        .process(
            ProcessBuilder::default()
                .args(vec!["runtimetest".to_string(), "process".to_string()])
                .cwd("/private")
                .user(
                    UserBuilder::default()
                        .uid(CWD_TEST_USER)
                        .gid(CWD_TEST_USER)
                        .build()?,
                )
                .build()?,
        )
        .build()
        .context("failed to build spec")
}

// The cwd can be entered by the container user, but not by the root user of the
// container: the group of the directory is not mapped into the user namespace,
// so the capabilities of the root user do not apply to it.
fn process_cwd_user_only_test() -> TestResult {
    let spec = test_result!(create_cwd_user_only_spec());

    test_inside_container(&spec, &CreateOptions::default(), &|rootfs| {
        let cwd = rootfs.join("private");
        fs::create_dir(&cwd)?;
        fs::set_permissions(&cwd, fs::Permissions::from_mode(0o700))?;
        chown(&cwd, Some(CWD_TEST_HOST_ID + CWD_TEST_USER), Some(0))?;

        Ok(())
    })
}

fn create_cwd_missing_spec() -> Result<Spec> {
    SpecBuilder::default()
        .root(
            RootBuilder::default()
                .path("rootfs")
                .readonly(true)
                .build()?,
        )
        .process(
            ProcessBuilder::default()
                .args(vec!["runtimetest".to_string(), "process".to_string()])
                .cwd("/missing/dir")
                .build()?,
        )
        .build()
        .context("failed to build spec")
}

// The runtime creates the cwd if it does not exist, also if the rootfs is read-only.
fn process_cwd_missing_test() -> TestResult {
    let spec = test_result!(create_cwd_missing_spec());

    test_inside_container(&spec, &CreateOptions::default(), &|_| Ok(()))
}

// Inspect our own container while init is waiting for start. After exec the
// kernel would report the workload's environment even on an unfixed runtime.
pub(crate) fn check_init_environment(data: ContainerData) -> TestResult {
    test_result!(check_container_created(&data));
    let pid = test_result!(
        data.state
            .and_then(|state| state.pid)
            .context("missing init pid")
    );
    let env =
        test_result!(fs::read(format!("/proc/{pid}/environ")).context("read init environment"));
    if env.is_empty() || env.iter().any(|&byte| byte != 0) {
        return TestResult::Failed(anyhow::anyhow!(
            "expected a nonempty, zeroed initial environment"
        ));
    }
    TestResult::Passed
}

fn host_env_before_start() -> TestResult {
    if !is_runtime_youki() {
        return TestResult::Skipped("checks Youki's init environment before exec".into());
    }
    test_outside_container(&Spec::default(), &check_init_environment)
}

pub fn get_process_test() -> TestGroup {
    let mut process_test_group = TestGroup::new("process");

    let test = Test::new("process_test", Box::new(process_test));
    let cwd_user_only_test = Test::new(
        "process_cwd_user_only_test",
        Box::new(process_cwd_user_only_test),
    );
    let cwd_missing_test = Test::new(
        "process_cwd_missing_test",
        Box::new(process_cwd_missing_test),
    );
    process_test_group.add(vec![
        Box::new(test),
        Box::new(Test::new(
            "host_env_before_start",
            Box::new(host_env_before_start),
        )),
        Box::new(cwd_user_only_test),
        Box::new(cwd_missing_test),
    ]);

    process_test_group
}

test_framework::register_test_group!(get_process_test);
