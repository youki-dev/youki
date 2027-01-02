use std::collections::HashMap;
use std::process::Output;
use std::{env, fs};

use anyhow::{Context, Result};
use oci_spec::runtime::{ProcessBuilder, SpecBuilder};

use crate::utils::test_utils::runtime_command;
use crate::utils::{generate_uuid, is_runtime_youki, set_config};

const WASMTEST: &str = "CONTEST_WASMTEST";

pub(super) fn enabled() -> bool {
    is_runtime_youki() && env::var_os(WASMTEST).is_some()
}

pub(super) enum Module<'a> {
    Guest(&'a [&'a str]),
    Invalid,
    Missing,
}

pub(super) fn run_module((key, value): (&str, &str), module: Module<'_>) -> Result<Output> {
    let dir = tempfile::tempdir()?;
    let bundle = dir.path().join("bundle");
    let rootfs = bundle.join("rootfs");
    fs::create_dir_all(&rootfs)?;
    let app = rootfs.join("app.wasm");
    let mut args = vec!["/app.wasm".to_owned()];
    match module {
        Module::Guest(guest_args) => {
            let path = env::var_os(WASMTEST).context("missing CONTEST_WASMTEST")?;
            let bytes = fs::read(&path).with_context(|| format!("failed to read {path:?}"))?;
            // Keep the module non-executable so a native binfmt handler cannot run it.
            fs::write(app, bytes)?;
            args.extend(guest_args.iter().map(|arg| (*arg).to_owned()));
        }
        Module::Invalid => fs::write(app, b"invalid wasm")?,
        Module::Missing => {}
    }

    let process = ProcessBuilder::default()
        .terminal(false)
        .cwd("/")
        .args(args)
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
