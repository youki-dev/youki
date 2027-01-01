use std::fs;
use std::os::unix::fs::PermissionsExt;

use anyhow::{Result, ensure};
use test_framework::{TestResult, test_result};

use crate::utils::is_runtime_youki;
use crate::utils::test_utils::{
    ContainerData, check_container_created, runtime_command, start_container,
    test_outside_container,
};

pub(crate) fn pid_file_test() -> TestResult {
    let spec = test_result!(super::create_spec(None));
    test_outside_container(&spec, &|data| check_exec(&data).into())
}

fn check_exec(data: &ContainerData) -> Result<()> {
    check_container_created(data)?;
    let dir = &data.bundle;
    let id = &data.id;
    ensure!(start_container(id, dir)?.wait()?.success(), "start failed");

    let pid_file = dir.join("exec.pid");
    let exec = |cmd: &str| {
        runtime_command(dir)
            .args(["exec", "--detach", "--pid-file"])
            .arg(&pid_file)
            .args([id, cmd])
            .output()
    };

    let mut failures = vec!["nosuchcmd", "/etc/passwd"];
    if is_runtime_youki() {
        // This passes validation but fails at execve, after InitReady.
        // runc 1.5.2 reports detached success in this case.
        let script = dir.join("bundle/rootfs/bad-interpreter");
        fs::write(&script, "#!/no-such-interpreter\n")?;
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755))?;
        failures.push("/bad-interpreter");
    }

    for cmd in failures {
        let output = exec(cmd)?;
        ensure!(
            !output.status.success(),
            "exec {cmd} unexpectedly succeeded"
        );
        ensure!(!pid_file.try_exists()?, "exec {cmd} left a pid file");
    }

    let output = exec("true")?;
    ensure!(output.status.success(), "exec true failed: {output:?}");
    ensure!(
        fs::read_to_string(pid_file)?.trim().parse::<i32>()? > 0,
        "invalid exec pid"
    );
    Ok(())
}
