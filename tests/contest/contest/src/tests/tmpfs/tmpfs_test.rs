use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use anyhow::{Context, Result};
use oci_spec::runtime::{
    Mount, MountBuilder, ProcessBuilder, Spec, SpecBuilder, get_default_mounts,
};
use test_framework::{ConditionalTest, Test, TestGroup, TestResult, test_result};

use crate::utils::test_utils::CreateOptions;
use crate::utils::{is_runtime_runc, test_inside_container};

const TMPFS: &str = "/tmpfs";
/// Carries the expected tmpfs mode to runtimetest, since it only has access to the spec
/// and cannot know the mode of the destination directory before the tmpfs is mounted.
const EXPECTED_MODE_ANNOTATION: &str = "org.youki.contest.tmpfs.mode";

fn create_spec(options: &[&str], expected_mode: u32) -> Result<Spec> {
    let mut mounts = get_default_mounts();
    mounts.push(
        MountBuilder::default()
            .destination(TMPFS)
            .typ("tmpfs")
            .source("tmpfs")
            .options(options.iter().map(|o| o.to_string()).collect::<Vec<_>>())
            .build()
            .context("failed to build tmpfs mount")?,
    );

    SpecBuilder::default()
        .mounts(mounts)
        .annotations(HashMap::from([(
            EXPECTED_MODE_ANNOTATION.to_string(),
            format!("{expected_mode:o}"),
        )]))
        .process(
            ProcessBuilder::default()
                .args(vec!["runtimetest".to_string(), "tmpfs".to_string()])
                .build()
                .context("failed to build process")?,
        )
        .build()
        .context("failed to build spec")
}

fn check_tmpfs_mode(
    options: &[&str],
    existing_dir_mode: Option<u32>,
    expected_mode: u32,
) -> TestResult {
    let spec = test_result!(create_spec(options, expected_mode));
    test_inside_container(&spec, &CreateOptions::default(), &|rootfs| {
        let Some(mode) = existing_dir_mode else {
            return Ok(());
        };
        let dir = rootfs.join(TMPFS.trim_start_matches('/'));
        fs::create_dir(&dir).with_context(|| format!("failed to create {dir:?}"))?;
        fs::set_permissions(&dir, fs::Permissions::from_mode(mode))
            .with_context(|| format!("failed to chmod {dir:?} to {mode:o}"))
    })
}

// When the destination does not exist and no explicit mode is
// specified, tmpfs should use its default mode (01777).
fn mode_default_on_new_dir_test() -> TestResult {
    check_tmpfs_mode(&[], None, 0o1777)
}

// Without an explicit mode option, all permission bits of an existing directory are inherited,
// including setuid, setgid, and sticky bits (like runc's "runc run with tmpfs" test).
fn mode_inherit_all_bits_test() -> TestResult {
    check_tmpfs_mode(&["noexec", "nosuid", "nodev"], Some(0o7777), 0o7777)
}

// The following cases are those of runc's "runc run with tmpfs perms" test.

// Without an explicit mode option, an existing directory's mode is inherited.
fn mode_inherit_test() -> TestResult {
    check_tmpfs_mode(&[], Some(0o710), 0o710)
}

// An explicit mode option takes precedence over the existing directory's mode.
fn mode_option_overrides_existing_test() -> TestResult {
    check_tmpfs_mode(&["mode=0410"], Some(0o710), 0o410)
}

// When the destination does not already exist, the explicit mode option is used.
fn mode_option_on_new_dir_test() -> TestResult {
    check_tmpfs_mode(&["mode=0444"], None, 0o444)
}

fn tmpfs_mount(destination: &str, options: &[&str]) -> Result<Mount> {
    MountBuilder::default()
        .destination(destination)
        .typ("tmpfs")
        .source("tmpfs")
        .options(options.iter().map(|o| o.to_string()).collect::<Vec<_>>())
        .build()
        .context("failed to build tmpfs mount")
}

fn check_tmpfs_readonly(mounts: Vec<Mount>) -> TestResult {
    let spec = test_result!(
        SpecBuilder::default()
            .mounts(mounts)
            .process(test_result!(
                ProcessBuilder::default()
                    .args(vec![
                        "runtimetest".to_string(),
                        "tmpfs_readonly".to_string()
                    ])
                    .build()
                    .context("failed to build process")
            ))
            .build()
            .context("failed to build spec")
    );
    test_inside_container(&spec, &CreateOptions::default(), &|_| Ok(()))
}

// Verify that the parent tmpfs is read-only even with a submount.
fn ro_with_submount_test() -> TestResult {
    let mut mounts = get_default_mounts();
    mounts.push(test_result!(tmpfs_mount(TMPFS, &["ro", "nosuid"])));
    mounts.push(test_result!(tmpfs_mount("/tmpfs/sub", &["rw"])));
    check_tmpfs_readonly(mounts)
}

// Verify that "ro" applies to the tmpfs it was given for when two are stacked on the same
// destination: the covered one becomes read-only and the one on top stays writable.
fn ro_stacked_test() -> TestResult {
    let mut mounts = get_default_mounts();
    mounts.push(test_result!(tmpfs_mount(TMPFS, &["ro"])));
    mounts.push(test_result!(tmpfs_mount(TMPFS, &["rw"])));
    check_tmpfs_readonly(mounts)
}

// Verify that /dev is read-only when mounted as tmpfs with the ro option.
fn ro_dev_test() -> TestResult {
    let dev = test_result!(tmpfs_mount(
        "/dev",
        &["nosuid", "strictatime", "mode=755", "size=65536k", "ro"]
    ));
    let mounts = get_default_mounts()
        .into_iter()
        .map(|m| {
            if m.destination() == Path::new("/dev") {
                dev.clone()
            } else {
                m
            }
        })
        .collect();
    check_tmpfs_readonly(mounts)
}

pub fn get_tmpfs_test() -> TestGroup {
    let mut tg = TestGroup::new("tmpfs");
    tg.add(vec![
        Box::new(Test::new(
            "mode_default_on_new_dir_test",
            Box::new(mode_default_on_new_dir_test),
        )),
        Box::new(Test::new(
            "mode_inherit_all_bits_test",
            Box::new(mode_inherit_all_bits_test),
        )),
        Box::new(Test::new("mode_inherit_test", Box::new(mode_inherit_test))),
        Box::new(Test::new(
            "mode_option_overrides_existing_test",
            Box::new(mode_option_overrides_existing_test),
        )),
        Box::new(Test::new(
            "mode_option_on_new_dir_test",
            Box::new(mode_option_on_new_dir_test),
        )),
        Box::new(Test::new(
            "ro_with_submount_test",
            Box::new(ro_with_submount_test),
        )),
        Box::new(Test::new("ro_dev_test", Box::new(ro_dev_test))),
    ]);
    // runc remounts by path, so it makes the tmpfs on top read-only instead of the one that
    // has the "ro" option.
    tg.add(vec![Box::new(ConditionalTest::new(
        "ro_stacked_test",
        Box::new(|| !is_runtime_runc()),
        Box::new(ro_stacked_test),
    ))]);
    tg
}

test_framework::register_test_group!(get_tmpfs_test);
