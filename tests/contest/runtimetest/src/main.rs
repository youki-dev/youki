mod tests;
mod utils;

use std::env;
use std::path::PathBuf;

use oci_spec::runtime::IOPriorityClass::{IoprioClassBe, IoprioClassIdle, IoprioClassRt};
use oci_spec::runtime::Spec;

const SPEC_PATH: &str = "/config.json";

fn get_spec() -> Spec {
    let path = PathBuf::from(SPEC_PATH);
    match Spec::load(path) {
        Ok(spec) => spec,
        Err(e) => {
            eprintln!("Error in loading spec, {e:?}");
            std::process::exit(66);
        }
    }
}

// #region example_runtimetest_main
fn main() {
    let spec = get_spec();
    let args: Vec<String> = env::args().collect();
    let execute_test = match args.get(1) {
        Some(execute_test) => execute_test.to_string(),
        None => return eprintln!("error due to execute test name not found"),
    };

    match &*execute_test {
        "hello_world" => tests::hello_world(&spec),
        // #endregion example_runtimetest_main
        "readonly_paths" => tests::validate_readonly_paths(&spec),
        "readonly_paths_mounts" => tests::validate_readonly_paths_mounts(&spec),
        "masked_paths" => tests::validate_masked_paths(&spec),
        "masked_paths_symlink" => tests::validate_masked_paths_symlink(&spec),
        "set_host_name" => tests::validate_hostname(&spec),
        "mounts_recursive" => tests::validate_mounts_recursive(&spec),
        "mounts_recursive_rbind_ro" => tests::validate_mounts_recursive_rbind_ro(),
        "domainname_test" => tests::validate_domainname(&spec),
        "seccomp" => tests::validate_seccomp(&spec),
        "seccomp_enforced" => tests::validate_seccomp_enforced(&spec),
        "sysctl" => tests::validate_sysctl(&spec),
        "scheduler_policy_other" => tests::validate_scheduler_policy(&spec),
        "scheduler_policy_batch" => tests::validate_scheduler_policy(&spec),
        "io_priority_class_rt" => tests::test_io_priority_class(&spec, IoprioClassRt),
        "io_priority_class_be" => tests::test_io_priority_class(&spec, IoprioClassBe),
        "io_priority_class_idle" => tests::test_io_priority_class(&spec, IoprioClassIdle),
        "memory_policy" => tests::validate_memory_policy(&spec),
        "devices" => tests::validate_devices(&spec),
        "device_missing_parent_dirs" => tests::validate_device_missing_parent_dirs(&spec),
        "device_cgroup" => tests::validate_device_cgroup(&spec),
        "root_readonly" => tests::test_validate_root_readonly(&spec),
        "process_capabilities_bounding_unset" => {
            tests::validate_process_capabilities_bounding_unset(&spec)
        }
        "process_capabilities" => tests::validate_process_capabilities(&spec),
        "process" => tests::validate_process(&spec),
        "process_user" => tests::validate_process_user(&spec),
        "process_rlimits" => tests::validate_process_rlimits(&spec),
        "no_pivot" => tests::validate_rootfs(),
        "process_oom_score_adj" => tests::validate_process_oom_score_adj(&spec),
        "fd_control" => tests::validate_fd_control(&spec),
        "rootfs_propagation" => tests::validate_rootfs_propagation(&spec),
        "mount_propagation" => tests::validate_mount_propagation(&spec),
        "uid_mappings" => tests::validate_uid_mappings(&spec),
        "net_devices" => tests::validate_net_devices(&spec),
        "time_offsets" => tests::validate_time_offsets(&spec),
        "default_symlinks" => tests::validate_default_symlinks(&spec),
        "tmpcopyup" => tests::validate_tmpcopyup(&spec),
        "tmpfs" => tests::validate_tmpfs(&spec),
        "tmpfs_readonly" => tests::validate_tmpfs_readonly(&spec),
        "mount_label" => tests::validate_mount_label(&spec),
        "cgroup_mount_label" => tests::validate_cgroup_mount_label(&spec),
        _ => eprintln!("error due to unexpected execute test name: {execute_test}"),
    }
}
