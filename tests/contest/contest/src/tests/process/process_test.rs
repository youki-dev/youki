use std::fs;

use anyhow::{Context, Ok, Result, bail};
use oci_spec::runtime::{ProcessBuilder, Spec, SpecBuilder};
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

// The runtime must not pass its own ignored SIGPIPE on to the container process.
// This uses a shell, because the Rust runtime of runtimetest ignores SIGPIPE too.
fn process_sigpipe_test() -> TestResult {
    // SIGPIPE is signal 13, so it is the lowest bit of the 4th hex digit from the right.
    let script = r#"
while read -r key value; do
    [ "$key" = "SigIgn:" ] || continue
    case "$value" in
    *[13579bdf]???) echo "SIGPIPE is ignored, SigIgn: $value" >&2 ;;
    esac
done </proc/self/status
"#;
    let process = test_result!(
        ProcessBuilder::default()
            .args(vec!["sh".to_string(), "-c".to_string(), script.to_string()])
            .build()
            .context("failed to build process")
    );
    let spec = test_result!(
        SpecBuilder::default()
            .process(process)
            .build()
            .context("failed to build spec")
    );

    test_inside_container(&spec, &CreateOptions::default(), &|_| Ok(()))
}

pub fn get_process_test() -> TestGroup {
    let mut process_test_group = TestGroup::new("process");

    let test = Test::new("process_test", Box::new(process_test));
    let sigpipe_test = Test::new("process_sigpipe_test", Box::new(process_sigpipe_test));
    process_test_group.add(vec![Box::new(test), Box::new(sigpipe_test)]);

    process_test_group
}

test_framework::register_test_group!(get_process_test);
