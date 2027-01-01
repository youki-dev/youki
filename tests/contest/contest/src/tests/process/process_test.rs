use std::fs;
use std::os::unix::fs::{PermissionsExt, chown};

use anyhow::{Context, Ok, Result, bail};
use oci_spec::runtime::{
    LinuxBuilder, LinuxIdMappingBuilder, LinuxNamespaceBuilder, LinuxNamespaceType, ProcessBuilder,
    RootBuilder, Spec, SpecBuilder, UserBuilder, get_default_namespaces,
};
use test_framework::{Test, TestGroup, TestResult, test_result};

use crate::utils::test_inside_container;
use crate::utils::test_utils::CreateOptions;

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

fn create_env_order_spec() -> Result<Spec> {
    // HOME is not set, so the runtime has to add it.
    let env = [
        "TERM=vt100",
        "NEW_LINE=\n",
        "ZZZ=1",
        "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        "AAA=x=y",
        "TERM=xterm",
        "MMM=",
    ]
    .map(String::from);

    SpecBuilder::default()
        .process(
            ProcessBuilder::default()
                .args(vec![
                    "runtimetest".to_string(),
                    "process_env_order".to_string(),
                ])
                .env(env)
                .build()?,
        )
        .build()
        .context("failed to build spec")
}

// The variables have to be in the order of the spec, with only the last value
// of the ones that are set more than once.
fn process_env_order_test() -> TestResult {
    let spec = test_result!(create_env_order_spec());

    test_inside_container(&spec, &CreateOptions::default(), &|_| Ok(()))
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
    let env_order_test = Test::new("process_env_order_test", Box::new(process_env_order_test));
    process_test_group.add(vec![
        Box::new(test),
        Box::new(cwd_user_only_test),
        Box::new(cwd_missing_test),
        Box::new(env_order_test),
    ]);

    process_test_group
}

test_framework::register_test_group!(get_process_test);
