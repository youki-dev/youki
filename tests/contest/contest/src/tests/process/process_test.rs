use std::fs;
use std::os::unix::fs::{PermissionsExt, chown};

use anyhow::{Context, Ok, Result, bail};
use oci_spec::runtime::{
    LinuxBuilder, LinuxIdMappingBuilder, LinuxNamespaceBuilder, LinuxNamespaceType,
    LinuxSeccompAction, LinuxSeccompArgBuilder, LinuxSeccompBuilder, LinuxSeccompOperator,
    LinuxSyscallBuilder, ProcessBuilder, RootBuilder, Spec, SpecBuilder, UserBuilder,
    get_default_namespaces,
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

// The runtime must not pass its own ignored SIGPIPE on to the container process.
// This uses a shell, because the Rust runtime of runtimetest ignores SIGPIPE too.
fn create_sigpipe_spec() -> Result<Spec> {
    // SIGPIPE is signal 13, so it is the lowest bit of the 4th hex digit from the right.
    let script = r#"
while read -r key value; do
    [ "$key" = "SigIgn:" ] || continue
    case "$value" in
    *[13579bdf]???) echo "SIGPIPE is ignored, SigIgn: $value" >&2 ;;
    esac
done </proc/self/status
"#;
    SpecBuilder::default()
        .process(
            ProcessBuilder::default()
                .args(vec!["sh".to_string(), "-c".to_string(), script.to_string()])
                .build()?,
        )
        .build()
        .context("failed to build spec")
}

fn process_sigpipe_test() -> TestResult {
    let spec = test_result!(create_sigpipe_spec());

    test_inside_container(&spec, &CreateOptions::default(), &|_| Ok(()))
}

// The seccomp profile does not allow changing the action of SIGPIPE, so the runtime must
// do that before it applies the profile. When it applies it depends on noNewPrivileges.
fn process_sigpipe_seccomp_test(no_new_privileges: bool) -> TestResult {
    let mut spec = test_result!(create_sigpipe_spec());
    let seccomp = LinuxSeccompBuilder::default()
        .default_action(LinuxSeccompAction::ScmpActAllow)
        .syscalls(vec![
            LinuxSyscallBuilder::default()
                .names(vec!["rt_sigaction".to_string()])
                .action(LinuxSeccompAction::ScmpActErrno)
                .args(vec![
                    LinuxSeccompArgBuilder::default()
                        .index(0usize)
                        .value(13u64)
                        .op(LinuxSeccompOperator::ScmpCmpEq)
                        .build()
                        .unwrap(),
                ])
                .build()
                .unwrap(),
        ])
        .build()
        .unwrap();
    let linux = LinuxBuilder::default().seccomp(seccomp).build().unwrap();
    spec.set_linux(Some(linux));
    let mut process = spec.process().clone().unwrap();
    process.set_no_new_privileges(Some(no_new_privileges));
    spec.set_process(Some(process));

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
    let sigpipe_test = Test::new("process_sigpipe_test", Box::new(process_sigpipe_test));
    let sigpipe_seccomp_test = Test::new(
        "process_sigpipe_seccomp_test",
        Box::new(|| process_sigpipe_seccomp_test(false)),
    );
    let sigpipe_seccomp_no_new_privileges_test = Test::new(
        "process_sigpipe_seccomp_no_new_privileges_test",
        Box::new(|| process_sigpipe_seccomp_test(true)),
    );
    process_test_group.add(vec![
        Box::new(test),
        Box::new(cwd_user_only_test),
        Box::new(cwd_missing_test),
        Box::new(sigpipe_test),
        Box::new(sigpipe_seccomp_test),
        Box::new(sigpipe_seccomp_no_new_privileges_test),
    ]);

    process_test_group
}

test_framework::register_test_group!(get_process_test);
