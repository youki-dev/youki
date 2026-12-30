mod utils;

use anyhow::{Result, ensure};
use test_framework::{ConditionalTest, TestGroup};

use self::utils::{Module, enabled, run_module};

const OCI_HANDLER: (&str, &str) = ("run.oci.handler", "wasm");
const IMAGE_VARIANT: (&str, &str) = ("module.wasm.image/variant", "compat");

fn args_env(annotation: (&str, &str)) -> Result<()> {
    let output = run_module(annotation, Module::Guest(&["args_env", "wasm-test"]))?;
    // A guest can print the expected output and still panic on exit.
    ensure!(output.status.success(), "{annotation:?}: {output:?}");
    let stdout = String::from_utf8(output.stdout)?;
    for expected in ["arg=wasm-test", "env=ok"] {
        ensure!(
            stdout.lines().any(|line| line == expected),
            "{annotation:?}: missing {expected:?} in {stdout:?}"
        );
    }
    Ok(())
}

fn expect_load_error(module: Module<'_>) -> Result<()> {
    let output = run_module(OCI_HANDLER, module)?;
    // A failure setting up the container must not satisfy this test.
    ensure!(
        output.status.code().is_some_and(|code| code != 0)
            && String::from_utf8_lossy(&output.stderr).contains("load wasm module"),
        "expected a module loading error: {output:?}"
    );
    Ok(())
}

fn wasm_trap() -> Result<()> {
    let output = run_module(OCI_HANDLER, Module::Guest(&["trap"]))?;
    // The engines report traps differently. Verify that the guest actually
    // reached the trap instruction before checking the exit status.
    ensure!(
        String::from_utf8_lossy(&output.stdout)
            .lines()
            .any(|line| line == "before-trap"),
        "guest did not reach the trap: {output:?}"
    );
    // WasmEdge exits with 101 on unreachable, while Wasmer and
    // Wasmtime propagate an execution error, resulting in exit code 255.
    // Reject signal-derived exit codes such as 139 (SIGSEGV).
    ensure!(
        matches!(output.status.code(), Some(101 | 255)),
        "unexpected exit status after the trap: {output:?}"
    );
    Ok(())
}

pub fn get_wasm_test() -> TestGroup {
    let mut group = TestGroup::new("wasm");
    group.add(vec![
        Box::new(ConditionalTest::new(
            "oci_handler",
            Box::new(enabled),
            Box::new(|| args_env(OCI_HANDLER).into()),
        )),
        Box::new(ConditionalTest::new(
            "image_variant",
            Box::new(enabled),
            Box::new(|| args_env(IMAGE_VARIANT).into()),
        )),
        Box::new(ConditionalTest::new(
            "invalid_module",
            Box::new(enabled),
            Box::new(|| expect_load_error(Module::Invalid).into()),
        )),
        Box::new(ConditionalTest::new(
            "missing_module",
            Box::new(enabled),
            Box::new(|| expect_load_error(Module::Missing).into()),
        )),
        Box::new(ConditionalTest::new(
            "wasm_trap",
            Box::new(enabled),
            Box::new(|| wasm_trap().into()),
        )),
    ]);
    group
}

test_framework::register_test_group!(get_wasm_test);
