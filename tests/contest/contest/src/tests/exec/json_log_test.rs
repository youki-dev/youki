use std::fs;
use std::os::unix::fs::PermissionsExt;

use anyhow::{Context, Result, ensure};
use test_framework::{TestResult, test_result};

use crate::utils::is_runtime_youki;
use crate::utils::test_utils::{
    ContainerData, check_container_created, runtime_command, start_container,
    test_outside_container,
};

pub(crate) fn json_log_test() -> TestResult {
    let spec = test_result!(super::create_spec(None));
    test_outside_container(&spec, &|data| check_log(&data).into())
}

fn check_log(data: &ContainerData) -> Result<()> {
    check_container_created(data)?;
    let dir = &data.bundle;
    let id = &data.id;
    ensure!(start_container(id, dir)?.wait()?.success(), "start failed");

    let mut failures = vec![
        ("nosuchcmd", "executable file not found in $PATH"),
        ("/etc/passwd", "permission denied"),
    ];
    if is_runtime_youki() {
        let script = dir.join("bundle/rootfs/bad-interpreter");
        fs::write(&script, "#!/no-such-interpreter\n")?;
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755))?;
        failures.push(("/bad-interpreter", "No such file or directory"));
    }

    for (i, (cmd, reason)) in failures.into_iter().enumerate() {
        let log = dir.join(format!("exec-{i}.json"));
        let output = runtime_command(dir)
            .args(["--log-format", "json", "--log"])
            .arg(&log)
            .args(["exec", "--detach", id, cmd])
            .output()?;
        ensure!(
            !output.status.success(),
            "exec {cmd} unexpectedly succeeded"
        );

        // Podman 6.2.1 parses the entire log as one JSON object.
        let error: serde_json::Value = serde_json::from_slice(&fs::read(&log)?)
            .with_context(|| format!("expected a single JSON error for {cmd}"))?;
        ensure!(
            error["level"] == "error"
                && error["msg"]
                    .as_str()
                    .is_some_and(|msg| msg.contains(reason) && !msg.contains('\0')),
            "unexpected error for {cmd}: {error}"
        );
    }
    Ok(())
}
