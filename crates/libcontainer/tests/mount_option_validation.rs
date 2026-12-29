use libcontainer::error::ErrInvalidSpec;
use libcontainer::validator::Validator;
use oci_spec::runtime::{MountBuilder, Spec};

fn spec_with_option(opt: &str) -> Spec {
    let mount = MountBuilder::default()
        .destination("/sys/fs/cgroup")
        .typ("cgroup2")
        .source("cgroup2")
        .options(vec!["noexec".to_string(), opt.to_string()])
        .build()
        .unwrap();
    let mut spec = Spec::default();
    spec.set_mounts(Some(vec![mount]));
    spec
}

#[test]
fn mount_option_with_null_byte_is_rejected() {
    Validator::validate_spec(&spec_with_option("nosuid"), false).unwrap();
    let err = Validator::validate_spec(&spec_with_option("nosuid\0"), false).unwrap_err();
    assert!(matches!(err, ErrInvalidSpec::MountOptionNullByte(_)));
}
