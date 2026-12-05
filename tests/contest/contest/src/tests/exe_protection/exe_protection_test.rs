use std::fs::{File, OpenOptions};
use std::io::ErrorKind;
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileExt;
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use nix::errno::Errno;
use nix::unistd::{AccessFlags, access};
use oci_spec::runtime::{ProcessBuilder, Spec, SpecBuilder};
use test_framework::{Test, TestGroup, TestResult};

use crate::tests::lifecycle::ContainerLifecycle;
use crate::utils::get_container_pid;

fn create_spec() -> Result<Spec> {
    SpecBuilder::default()
        .process(
            ProcessBuilder::default()
                .args(vec!["true".to_string()])
                .build()
                .context("failed to build process spec")?,
        )
        .build()
        .context("failed to build spec")
}

/// Replays CVE-2019-5736 against the runtime binary: keep a handle to
/// `/proc/<init pid>/exe` while init still runs the runtime, let init exec
/// the container process, then try to write to the binary through the handle.
fn check_runtime_binary_not_writable(container: &ContainerLifecycle) -> Result<()> {
    let pid = get_container_pid(container.get_id(), container.get_project_path())?;
    let exe = File::open(format!("/proc/{pid}/exe")).context("failed to open the init's exe")?;

    if let TestResult::Failed(err) = container.start() {
        return Err(err);
    }
    if let TestResult::Failed(err) = container.wait_for_state("stopped", Duration::from_secs(5)) {
        return Err(err);
    }

    // While any process executes the binary, opening it for writing fails
    // with ETXTBSY, protected or not, and other tests can leave such processes
    // behind. access(2) skips that check, so a read-only mount still gives
    // EROFS here.
    let path = format!("/proc/self/fd/{}", exe.as_raw_fd());
    if access(path.as_str(), AccessFlags::W_OK) == Err(Errno::EROFS) {
        return Ok(());
    }
    // Otherwise the binary must be a sealed memfd, which opens for writing but
    // refuses the write with EPERM.
    let writable = OpenOptions::new()
        .write(true)
        .open(&path)
        .map_err(|err| anyhow!("failed to reopen the init's exe for writing: {err}"))?;
    let mut first = [0u8; 1];
    exe.read_exact_at(&mut first, 0)?;
    // Write back the byte that is already there, so a failed check does not
    // corrupt the binary.
    match writable.write_at(&first, 0) {
        Err(err) if err.kind() == ErrorKind::PermissionDenied => Ok(()),
        Err(err) => Err(anyhow!("failed to write to the init's exe: {err}")),
        Ok(_) => Err(anyhow!(
            "the runtime binary is writable through /proc/<pid>/exe of the container init"
        )),
    }
}

fn exe_protection_test() -> TestResult {
    let container = ContainerLifecycle::new();
    let spec = match create_spec() {
        Ok(spec) => spec,
        Err(err) => return TestResult::Failed(err),
    };
    if let TestResult::Failed(err) = container.create_with_spec(spec) {
        return TestResult::Failed(err);
    }

    let result = check_runtime_binary_not_writable(&container);
    container.delete();
    match result {
        Ok(()) => TestResult::Passed,
        Err(err) => TestResult::Failed(err),
    }
}

pub fn get_exe_protection_test() -> TestGroup {
    let mut test_group = TestGroup::new("exe_protection");
    let test = Test::new("exe_protection_test", Box::new(exe_protection_test));
    test_group.add(vec![Box::new(test)]);
    test_group
}

test_framework::register_test_group!(get_exe_protection_test);
