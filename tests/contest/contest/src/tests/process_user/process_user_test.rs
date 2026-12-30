use anyhow::{Context, Ok, Result};
use oci_spec::runtime::{ProcessBuilder, Spec, SpecBuilder, UserBuilder};
use rand::RngExt;
use test_framework::{Test, TestGroup, TestResult, test_result};

use crate::utils::test_inside_container;
use crate::utils::test_utils::CreateOptions;

// Generates a Vec<u32> with a random number of elements (between 5 and 15),
// where each element is a random u32 value between 0 and 65535.
fn generate_unique_random_vec() -> Vec<u32> {
    let mut rng = rand::rng();
    let vec_size = rng.random_range(5..=10);
    let mut ret = Vec::new();
    while ret.len() < vec_size {
        let rand = rng.random_range(100..=200);
        if !ret.contains(&rand) {
            ret.push(rand);
        }
    }
    ret
}

fn create_spec(gids: Option<Vec<u32>>) -> Result<Spec> {
    let umask = 0o002;
    let mut user = UserBuilder::default()
        .uid(10u32)
        .gid(10u32)
        .umask(umask as u32);
    if let Some(gids) = gids {
        user = user.additional_gids(gids);
    }
    let user = user.build()?;

    let spec = SpecBuilder::default()
        .process(
            ProcessBuilder::default()
                .args(vec!["runtimetest".to_string(), "process_user".to_string()])
                .user(user)
                .build()
                .expect("error in creating process config"),
        )
        .build()
        .context("failed to build spec")?;
    Ok(spec)
}

fn process_user_test_unique_gids() -> TestResult {
    let gids = generate_unique_random_vec();
    let spec = test_result!(create_spec(Some(gids)));
    test_inside_container(&spec, &CreateOptions::default(), &|_| Ok(()))
}

fn process_user_test_duplicate_gids() -> TestResult {
    let mut gids = generate_unique_random_vec();
    let duplicate = gids[0];
    gids.push(duplicate);
    let spec = test_result!(create_spec(Some(gids)));
    test_inside_container(&spec, &CreateOptions::default(), &|_| Ok(()))
}

// This test and the next one only catch leaked groups if contest itself has
// supplementary groups. Under sudo it normally has at least GID 0.
fn process_user_empty_gids_test() -> TestResult {
    let spec = test_result!(create_spec(Some(vec![])));
    test_inside_container(&spec, &CreateOptions::default(), &|_| Ok(()))
}

fn process_user_no_gids_test() -> TestResult {
    let spec = test_result!(create_spec(None));
    test_inside_container(&spec, &CreateOptions::default(), &|_| Ok(()))
}

pub fn get_process_user_test() -> TestGroup {
    let mut process_user_test_group = TestGroup::new("process_user");

    let test1 = Test::new(
        "process_user_unique_gids_test",
        Box::new(process_user_test_unique_gids),
    );
    let test2 = Test::new(
        "process_user_duplicate_gids_test",
        Box::new(process_user_test_duplicate_gids),
    );
    let test3 = Test::new(
        "process_user_empty_gids_test",
        Box::new(process_user_empty_gids_test),
    );
    let test4 = Test::new(
        "process_user_no_gids_test",
        Box::new(process_user_no_gids_test),
    );
    process_user_test_group.add(vec![
        Box::new(test1),
        Box::new(test2),
        Box::new(test3),
        Box::new(test4),
    ]);

    process_user_test_group
}

test_framework::register_test_group!(get_process_user_test);
