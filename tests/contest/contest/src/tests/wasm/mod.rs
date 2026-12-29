use std::collections::HashMap;
use std::process::Output;
use std::{env, fs};

use anyhow::{Context, Result, ensure};
use oci_spec::runtime::{ProcessBuilder, SpecBuilder};
use test_framework::{ConditionalTest, TestGroup};

use crate::utils::test_utils::runtime_command;
use crate::utils::{generate_uuid, is_runtime_youki, set_config};

const SAMPLE: &str = "CONTEST_WASM_SAMPLE";

fn enabled() -> bool {
    is_runtime_youki() && env::var_os(SAMPLE).is_some()
}

fn run_module(key: &str, value: &str, module: &[u8]) -> Result<Output> {
    let dir = tempfile::tempdir()?;
    let bundle = dir.path().join("bundle");
    let rootfs = bundle.join("rootfs");
    fs::create_dir_all(&rootfs)?;
    // Keep the module non-executable so a native binfmt handler cannot run it.
    fs::write(rootfs.join("app.wasm"), module)?;

    let process = ProcessBuilder::default()
        .terminal(false)
        .cwd("/")
        .args(vec!["/app.wasm".to_owned(), "wasm-test".to_owned()])
        .env(vec![
            "PATH=/bin".to_owned(),
            "YOUKI_WASM_TEST=ok".to_owned(),
        ])
        .build()?;
    let spec = SpecBuilder::default()
        .annotations(HashMap::from([(key.to_owned(), value.to_owned())]))
        .process(process)
        .build()?;
    set_config(&dir, &spec)?;

    runtime_command(&dir)
        .args(["--log-level", "error", "run", "--bundle"])
        .arg(bundle)
        .arg(generate_uuid().to_string())
        .output()
        .context("failed to run the Wasm container")
}

fn run_sample(key: &str, value: &str) -> Result<()> {
    let path = env::var_os(SAMPLE).context("missing CONTEST_WASM_SAMPLE")?;
    let module = fs::read(&path).with_context(|| format!("failed to read {path:?}"))?;
    let output = run_module(key, value, &module)?;
    // A guest can print the expected output and still panic on exit.
    ensure!(output.status.success(), "{key}={value}: {output:?}");
    let stdout = String::from_utf8(output.stdout)?;
    for expected in ["wasm-test", r#"("YOUKI_WASM_TEST", "ok")"#] {
        ensure!(
            stdout.lines().any(|line| line == expected),
            "{key}={value}: missing {expected:?} in {stdout:?}"
        );
    }
    Ok(())
}

fn invalid_module() -> Result<()> {
    let output = run_module("run.oci.handler", "wasm", b"invalid wasm")?;
    // A failure setting up the container must not satisfy this test.
    ensure!(
        output.status.code().is_some_and(|code| code != 0)
            && String::from_utf8_lossy(&output.stderr).contains("load wasm module"),
        "expected a module loading error: {output:?}"
    );
    Ok(())
}

pub fn get_wasm_test() -> TestGroup {
    let mut group = TestGroup::new("wasm");
    group.add(vec![
        Box::new(ConditionalTest::new(
            "oci_handler",
            Box::new(enabled),
            Box::new(|| run_sample("run.oci.handler", "wasm").into()),
        )),
        Box::new(ConditionalTest::new(
            "image_variant",
            Box::new(enabled),
            Box::new(|| run_sample("module.wasm.image/variant", "compat").into()),
        )),
        Box::new(ConditionalTest::new(
            "invalid_module",
            Box::new(enabled),
            Box::new(|| invalid_module().into()),
        )),
    ]);
    group
}

test_framework::register_test_group!(get_wasm_test);
