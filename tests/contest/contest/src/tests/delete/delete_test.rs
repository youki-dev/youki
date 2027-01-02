use std::path::Path;
use std::time::Duration;

use anyhow::{Result, anyhow};
use oci_spec::runtime::{
    LinuxBuilder, LinuxIdMappingBuilder, LinuxNamespaceBuilder, LinuxNamespaceType, ProcessBuilder,
    Spec, SpecBuilder, get_default_namespaces,
};
use test_framework::{ConditionalTest, Test, TestGroup, TestResult};

use crate::tests::lifecycle::ContainerLifecycle;
use crate::utils::is_cgroup_v2;

// Default timeout for state transitions
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(75);

fn create_userns_spec() -> Result<Spec> {
    let mut namespaces = get_default_namespaces();
    namespaces.push(
        LinuxNamespaceBuilder::default()
            .typ(LinuxNamespaceType::User)
            .build()?,
    );

    let uid_mapping = LinuxIdMappingBuilder::default()
        .host_id(100000_u32)
        .container_id(0_u32)
        .size(65534_u32)
        .build()?;
    let gid_mapping = LinuxIdMappingBuilder::default()
        .host_id(200000_u32)
        .container_id(0_u32)
        .size(65534_u32)
        .build()?;

    let spec = SpecBuilder::default()
        .process(
            ProcessBuilder::default()
                // long enough to still be running at `delete --force`, so the kill-all path runs
                .args(vec!["sleep".to_string(), "1000".to_string()])
                .build()?,
        )
        .linux(
            LinuxBuilder::default()
                .namespaces(namespaces)
                .uid_mappings(vec![uid_mapping])
                .gid_mappings(vec![gid_mapping])
                .build()?,
        )
        .build()?;

    Ok(spec)
}

/// Test deleting a non-existent container
fn delete_non_existed_container() -> TestResult {
    let container = ContainerLifecycle::new();

    match container.delete() {
        TestResult::Failed(_) => TestResult::Passed,
        TestResult::Passed => TestResult::Failed(anyhow!(
            "Expected deleting a non-existent container to fail, but it succeeded"
        )),
        _ => TestResult::Failed(anyhow!("Unexpected test result")),
    }
}

/// Test deleting a container in "created" state
fn delete_created_container_test() -> TestResult {
    let container = ContainerLifecycle::new();

    // Create the container
    match container.create() {
        TestResult::Passed => {}
        _ => return TestResult::Failed(anyhow!("Failed to create container")),
    }

    // Wait for the container to be in created state
    match container.wait_for_state("created", DEFAULT_TIMEOUT) {
        TestResult::Passed => {}
        result => return result,
    }

    // Delete the container in "created" state
    match container.delete() {
        TestResult::Passed => TestResult::Passed,
        TestResult::Failed(err) => TestResult::Failed(anyhow!(
            "Failed to delete container in 'created' state: {}",
            err
        )),
        _ => TestResult::Failed(anyhow!("Unexpected test result")),
    }
}

/// Test deleting a container in "running" state
fn delete_running_container_test() -> TestResult {
    let container = ContainerLifecycle::new();

    // Create the container
    match container.create() {
        TestResult::Passed => {}
        _ => return TestResult::Failed(anyhow!("Failed to create container")),
    }

    // Start the container
    match container.start() {
        TestResult::Passed => {}
        _ => {
            // Clean up and return error
            let _ = container.kill();
            let _ = container.wait_for_state("stopped", DEFAULT_TIMEOUT);
            let _ = container.delete();
            return TestResult::Failed(anyhow!("Failed to start container"));
        }
    }

    // Wait for running state
    match container.wait_for_state("running", DEFAULT_TIMEOUT) {
        TestResult::Passed => {}
        result => {
            // Clean up and return error
            let _ = container.kill();
            let _ = container.wait_for_state("stopped", DEFAULT_TIMEOUT);
            let _ = container.delete();
            return result;
        }
    }

    // Try to delete the running container (should fail per OCI spec)
    let delete_result = match container.delete() {
        TestResult::Failed(_) => TestResult::Passed,
        TestResult::Passed => TestResult::Failed(anyhow!(
            "Expected deleting a running container to fail, but it succeeded"
        )),
        _ => TestResult::Failed(anyhow!("Unexpected test result")),
    };

    // Clean up
    let _ = container.kill();
    let _ = container.wait_for_state("stopped", DEFAULT_TIMEOUT);
    let cleanup_result = container.delete();

    // Return test result
    match delete_result {
        TestResult::Passed => cleanup_result,
        _ => delete_result,
    }
}

/// Test deleting a container in "stopped" state
fn delete_stopped_container_test() -> TestResult {
    let container = ContainerLifecycle::new();

    // Create the container
    match container.create() {
        TestResult::Passed => {}
        _ => return TestResult::Failed(anyhow!("Failed to create container")),
    }

    // Start the container
    match container.start() {
        TestResult::Passed => {}
        _ => {
            // Clean up and return error
            let _ = container.kill();
            let _ = container.wait_for_state("stopped", DEFAULT_TIMEOUT);
            let _ = container.delete();
            return TestResult::Failed(anyhow!("Failed to start container"));
        }
    }

    // Stop the container
    match container.kill() {
        TestResult::Passed => {}
        _ => {
            // Clean up and return error
            let _ = container.delete();
            return TestResult::Failed(anyhow!("Failed to kill container"));
        }
    }

    // Wait for stopped state
    match container.wait_for_state("stopped", DEFAULT_TIMEOUT) {
        TestResult::Passed => {}
        result => return result,
    }

    // Delete the stopped container
    match container.delete() {
        TestResult::Passed => TestResult::Passed,
        TestResult::Failed(err) => TestResult::Failed(anyhow!(
            "Expected deleting a stopped container to succeed, but it failed: {}",
            err
        )),
        _ => TestResult::Failed(anyhow!("Unexpected test result")),
    }
}

/// Test force-deleting a running container with a new user namespace.
///
/// A new user namespace forces the systemd cgroup manager, and the state has to
/// record that. Otherwise `delete --force` rebuilds a cgroupfs manager, fails to
/// remove the cgroup and leaves the container running with its state behind.
fn delete_force_running_userns_container_test() -> TestResult {
    let spec = match create_userns_spec() {
        Ok(spec) => spec,
        Err(err) => return TestResult::Failed(err),
    };
    let container = ContainerLifecycle::new();

    match container.create_with_spec(spec) {
        TestResult::Passed => {}
        _ => return TestResult::Failed(anyhow!("Failed to create container")),
    }

    match container.start() {
        TestResult::Passed => {}
        _ => {
            let _ = container.delete_force();
            return TestResult::Failed(anyhow!("Failed to start container"));
        }
    }

    match container.wait_for_state("running", DEFAULT_TIMEOUT) {
        TestResult::Passed => {}
        result => {
            let _ = container.delete_force();
            return result;
        }
    }

    match container.delete_force() {
        TestResult::Passed => {}
        TestResult::Failed(err) => {
            let _ = container.kill();
            let _ = container.delete();
            return TestResult::Failed(anyhow!(
                "Failed to force-delete running container with a user namespace: {}",
                err
            ));
        }
        _ => return TestResult::Failed(anyhow!("Unexpected test result")),
    }

    let container_dir = container
        .get_project_path()
        .join("runtime")
        .join(container.get_id());
    if container_dir.exists() {
        return TestResult::Failed(anyhow!(
            "Container directory still exists after delete --force"
        ));
    }

    TestResult::Passed
}

// This case owns a normal contest lifecycle bundle. Only its command wait and
// cgroup ownership checks are local: the shared waits can block inside state.
mod delete_resources_case {
    use std::fs;
    use std::io::Read;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::fs::MetadataExt;
    use std::path::{Path, PathBuf};
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    use anyhow::{Context, Result, bail, ensure};
    use nix::libc;
    use oci_spec::runtime::Spec;

    use crate::tests::lifecycle::ContainerLifecycle;
    use crate::utils::set_config;
    use crate::utils::test_utils::{LifecycleStatus, State, runtime_command};

    fn identity(path: &Path) -> Result<(u64, u64)> {
        let m = fs::symlink_metadata(path)?;
        ensure!(m.is_dir(), "not a directory: {path:?}");
        Ok((m.dev(), m.ino()))
    }
    fn absent(path: &Path) -> Result<()> {
        match fs::symlink_metadata(path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            result => bail!("expected absent {path:?}: {result:?}"),
        }
    }
    fn same(path: &Path, token: Option<(u64, u64)>) -> Result<()> {
        ensure!(
            Some(identity(path)?) == token,
            "directory identity changed: {path:?}"
        );
        Ok(())
    }
    fn empty(path: &Path) -> Result<()> {
        ensure!(
            fs::read_to_string(path.join("cgroup.procs"))?
                .trim()
                .is_empty(),
            "populated cgroup: {path:?}"
        );
        Ok(())
    }
    fn remove(path: &Path, token: &mut Option<(u64, u64)>) -> Result<()> {
        same(path, *token)?;
        empty(path)?;
        fs::remove_dir(path)?;
        *token = None;
        Ok(())
    }
    fn wait(timeout: Duration, mut ready: impl FnMut() -> Result<bool>) -> Result<()> {
        let end = Instant::now() + timeout;
        while !ready()? {
            ensure!(
                Instant::now() < end,
                "condition/exit not confirmed before deadline"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        Ok(())
    }
    fn caught<T>(action: impl FnOnce() -> Result<T>) -> Result<T> {
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(action)).unwrap_or_else(|p| {
            let text = p
                .downcast_ref::<String>()
                .map(String::as_str)
                .or_else(|| p.downcast_ref::<&str>().copied())
                .unwrap_or("non-string panic");
            Err(anyhow::anyhow!("operation unwound: {text}"))
        })
    }
    struct Process {
        pid: i32,
        fd: OwnedFd,
    }
    impl Process {
        fn open(pid: i32) -> Result<Self> {
            let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
            ensure!(fd >= 0, "pidfd_open: {}", std::io::Error::last_os_error());
            Ok(Self {
                pid,
                fd: unsafe { OwnedFd::from_raw_fd(fd as i32) },
            })
        }
        fn ready(&self) -> Result<bool> {
            let mut p = libc::pollfd {
                fd: self.fd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            let n = unsafe { libc::poll(&mut p, 1, 0) };
            ensure!(
                n >= 0 && p.revents & (libc::POLLERR | libc::POLLNVAL) == 0,
                "invalid pidfd poll: {}",
                std::io::Error::last_os_error()
            );
            Ok(p.revents & libc::POLLIN != 0)
        }
        fn signal(&self, signal: i32) -> Result<()> {
            let n = unsafe {
                libc::syscall(
                    libc::SYS_pidfd_send_signal,
                    self.fd.as_raw_fd(),
                    signal,
                    std::ptr::null::<libc::siginfo_t>(),
                    0,
                )
            };
            ensure!(n == 0, "pidfd signal: {}", std::io::Error::last_os_error());
            Ok(())
        }
        fn stop(&self) -> Result<()> {
            if !self.ready()? {
                self.signal(libc::SIGKILL)?;
            }
            wait(Duration::from_secs(3), || self.ready())
        }
    }
    struct Case {
        container: Option<ContainerLifecycle>,
        root: PathBuf,
        bundle: PathBuf,
        id: String,
        owned: PathBuf,
        external: PathBuf,
        owned_id: Option<(u64, u64)>,
        external_id: Option<(u64, u64)>,
        state_id: Option<(u64, u64)>,
        process: Option<Process>,
        external_created: bool,
        created: bool,
        deleted: bool,
        uncertain: bool,
        sequence: usize,
    }
    impl Case {
        fn state_dir(&self) -> PathBuf {
            self.root.join("runtime").join(&self.id)
        }
        fn quiet(&self) -> Result<()> {
            ensure!(
                !self.uncertain,
                "command exit unconfirmed; retain bundle and stop cleanup"
            );
            Ok(())
        }
        // Files, rather than helper-owned pipes, preserve create's inherited
        // init output after its CLI exits. No reader thread or pipe EOF wait.
        fn command(&mut self, op: &str) -> Result<String> {
            self.quiet()?;
            self.sequence += 1;
            let out = self.root.join(format!("command-{}.stdout", self.sequence));
            let err = self.root.join(format!("command-{}.stderr", self.sequence));
            let mut command = runtime_command(&self.root);
            command.arg(op);
            if op == "create" {
                command.arg("--bundle").arg(&self.bundle);
            }
            command
                .arg(&self.id)
                .stdin(Stdio::null())
                .stdout(fs::File::create(&out)?)
                .stderr(fs::File::create(&err)?);
            self.uncertain = true;
            let mut child = match command.spawn() {
                Ok(child) => child,
                Err(e) => {
                    self.uncertain = false;
                    return Err(e).context(format!("spawn {op}"));
                }
            };
            if op == "create" {
                self.created = true;
            }
            let mut status = None;
            let mut errors = Vec::new();
            for (attempt, seconds) in [5, 1].into_iter().enumerate() {
                if attempt == 1 {
                    errors.push(format!("kill: {:?}", child.kill()));
                }
                let end = Instant::now() + Duration::from_secs(seconds);
                loop {
                    match child.try_wait() {
                        Ok(Some(exit)) => {
                            status = Some(exit);
                            break;
                        }
                        Err(e) => {
                            errors.push(format!("wait attempt {attempt}: {e}"));
                            break;
                        }
                        Ok(None) if Instant::now() >= end => {
                            errors.push(format!("timeout attempt {attempt}"));
                            break;
                        }
                        Ok(None) => std::thread::sleep(Duration::from_millis(10)),
                    }
                }
                if status.is_some() {
                    break;
                }
            }
            self.uncertain = status.is_none();
            let mut text = String::new();
            let mut stdout = None;
            for (name, path) in [("stdout", &out), ("stderr", &err)] {
                let read = (|| -> Result<String> {
                    let mut bytes = Vec::new();
                    fs::File::open(path)?.take(65537).read_to_end(&mut bytes)?;
                    ensure!(
                        bytes.len() <= 65536,
                        "output exceeds 64 KiB: {}",
                        String::from_utf8_lossy(&bytes)
                    );
                    String::from_utf8(bytes).map_err(|e| {
                        anyhow::anyhow!(
                            "invalid UTF-8: {}; bytes={}",
                            e,
                            String::from_utf8_lossy(e.as_bytes())
                        )
                    })
                })();
                match read {
                    Ok(value) => {
                        text.push_str(&format!("{name}={value}\n"));
                        if name == "stdout" {
                            stdout = Some(value);
                        }
                    }
                    Err(e) => errors.push(format!("{name}: {e:#}")),
                }
            }
            ensure!(
                errors.is_empty() && status.is_some_and(|s| s.success()),
                "{op}: pid={}; status={status:?}; errors={errors:?}; {text}; files={out:?},{err:?}",
                child.id()
            );
            // Parse only stdout as strict JSON in state(); stderr remains diagnostics.
            stdout.context("missing captured stdout")
        }
        fn state(&mut self) -> Result<State> {
            self.quiet()?;
            let dir = self.state_dir();
            let token = *self.state_id.get_or_insert(identity(&dir)?);
            same(&dir, Some(token))?;
            let state: State = serde_json::from_str(&self.command("state")?)?;
            same(&dir, Some(token))?;
            let _: LifecycleStatus = serde_json::from_value(serde_json::json!(state.status))?;
            ensure!(
                state.id == self.id && state.bundle == self.bundle,
                "state identity mismatch"
            );
            ensure!(state.pid.is_none_or(|p| p >= 0), "negative PID");
            ensure!(
                state.status == "stopped" || state.pid.is_some_and(|p| p > 0),
                "live state has no PID"
            );
            if let (Some(p), Some(saved)) = (state.pid.filter(|p| *p > 0), &self.process) {
                ensure!(p == saved.pid, "state PID changed");
            }
            Ok(state)
        }
        fn member(path: &Path, pid: i32) -> Result<()> {
            ensure!(
                fs::read_to_string(path.join("cgroup.procs"))?
                    .lines()
                    .any(|p| p == pid.to_string()),
                "PID not in {path:?}"
            );
            Ok(())
        }
        fn pin(&mut self, state: &State) -> Result<()> {
            let pid = state.pid.filter(|p| *p > 0).context("no positive PID")?;
            let token = identity(&self.owned)?;
            Self::member(&self.owned, pid)?;
            let start = procfs::process::Process::new(pid)?.stat()?.starttime;
            let process = Process::open(pid)?;
            ensure!(
                start == procfs::process::Process::new(pid)?.stat()?.starttime,
                "PID replaced"
            );
            same(&self.owned, Some(token))?;
            Self::member(&self.owned, pid)?;
            self.process = Some(process);
            self.owned_id = Some(token);
            Ok(())
        }
        fn test(&mut self) -> Result<()> {
            absent(&self.owned)?;
            absent(&self.external)?;
            absent(&self.state_dir())?;
            let mut spec = Spec::load(self.bundle.join("config.json"))?;
            spec.process_mut()
                .as_mut()
                .context("default process")?
                .set_args(Some(vec!["/bin/true".into()]));
            spec.linux_mut()
                .as_mut()
                .context("default Linux")?
                .set_cgroups_path(Some(
                    PathBuf::from("/").join(self.owned.file_name().context("owned leaf")?),
                ));
            set_config(&self.root, &spec)?;
            fs::create_dir(&self.external)?;
            self.external_created = true;
            self.external_id = Some(identity(&self.external)?);
            self.command("create")?;
            let state = self.state()?;
            ensure!(state.status == "created", "expected created");
            self.pin(&state)?;
            let pid = self.process.as_ref().context("missing pinned PID")?.pid;
            same(&self.external, self.external_id)?;
            fs::write(self.external.join("cgroup.procs"), pid.to_string())?;
            Self::member(&self.external, pid)?;
            self.command("start")?;
            wait(super::DEFAULT_TIMEOUT, || {
                Ok(self.state()?.status == "stopped"
                    && self.process.as_ref().context("no process")?.ready()?)
            })?;
            same(&self.owned, self.owned_id)?;
            empty(&self.owned)?;
            empty(&self.external)?;
            self.command("delete")?;
            // All three must precede compensating cleanup.
            absent(&self.state_dir())?;
            absent(&self.owned)?;
            same(&self.external, self.external_id)?;
            self.deleted = true;
            Ok(())
        }
        fn cleanup(&mut self) -> Result<()> {
            self.quiet()?;
            if self.created {
                if self.process.is_none() {
                    let state = self.state()?;
                    self.pin(&state)?;
                }
                self.process.as_ref().context("no pinned process")?.stop()?;
                if !self.deleted {
                    if absent(&self.owned).is_err() {
                        same(&self.owned, self.owned_id)?;
                        empty(&self.owned)?;
                    }
                    if absent(&self.state_dir()).is_err() {
                        self.state()?;
                        self.command("delete")?;
                    }
                    if absent(&self.owned).is_err() {
                        remove(&self.owned, &mut self.owned_id)?;
                    }
                    absent(&self.state_dir())?;
                }
            }
            if self.external_created {
                remove(&self.external, &mut self.external_id)?;
                self.external_created = false;
            }
            Ok(())
        }
        fn finish(&mut self, primary: Result<()>) -> Result<()> {
            let cleanup = caught(|| self.cleanup());
            let errors: Vec<_> = [("test", primary), ("cleanup", cleanup)]
                .into_iter()
                .filter_map(|(label, result)| result.err().map(|e| format!("{label}: {e:#}")))
                .collect();
            let container = self.container.take(); // disarm before either drop or retain
            if !errors.is_empty() {
                if let Some(container) = container {
                    std::mem::forget(container);
                }
                bail!(
                    "{}; retained bundle/diagnostics at {:?}",
                    errors.join("; "),
                    self.root
                );
            }
            drop(container);
            Ok(())
        }
    }
    impl Drop for Case {
        fn drop(&mut self) {
            if self.container.is_some()
                && let Err(e) = self.finish(Err(anyhow::anyhow!("unwind before finish")))
            {
                tracing::error!("delete resources cleanup: {e:#}");
            }
        }
    }
    pub(super) fn run() -> test_framework::TestResult {
        (|| -> Result<()> {
            // Preflight before creating any test resource.
            Process::open(unsafe { libc::getpid() })?.signal(0)?;
            let container = ContainerLifecycle::new();
            let root = fs::canonicalize(container.get_project_path())?;
            let bundle = fs::canonicalize(root.join("bundle"))?;
            let id = container.get_id().to_owned();
            let mut case = Case {
                container: Some(container),
                bundle,
                root,
                owned: PathBuf::from(format!("/sys/fs/cgroup/youki-delete-owned-{id}")),
                external: PathBuf::from(format!("/sys/fs/cgroup/youki-delete-external-{id}")),
                id,
                owned_id: None,
                external_id: None,
                state_id: None,
                process: None,
                external_created: false,
                created: false,
                deleted: false,
                uncertain: false,
                sequence: 0,
            };
            let primary = caught(|| case.test());
            case.finish(primary)
        })()
        .into()
    }
}

fn delete_only_create_resources() -> TestResult {
    delete_resources_case::run()
}

/// Create and return the delete_container test group
pub fn get_delete_test() -> TestGroup {
    let mut test_group = TestGroup::new("delete");

    let delete_non_existed_container = Test::new(
        "delete_non_existed_container",
        Box::new(delete_non_existed_container),
    );
    let delete_created_container_test = Test::new(
        "delete_created_container_test",
        Box::new(delete_created_container_test),
    );
    let delete_running_container_test = Test::new(
        "delete_running_container_test",
        Box::new(delete_running_container_test),
    );
    let delete_stopped_container_test = Test::new(
        "delete_stopped_container_test",
        Box::new(delete_stopped_container_test),
    );
    // The user namespace makes the runtime pick the systemd cgroup manager, so the test
    // needs what that manager needs (same gate as the cgroups systemd group).
    let delete_force_running_userns_container_test = ConditionalTest::new(
        "delete_force_running_userns_container_test",
        Box::new(|| {
            nix::unistd::geteuid().is_root()
                && is_cgroup_v2()
                && Path::new("/run/systemd/system").is_dir()
        }),
        Box::new(delete_force_running_userns_container_test),
    );

    test_group.add(vec![
        Box::new(delete_non_existed_container),
        Box::new(delete_created_container_test),
        Box::new(delete_running_container_test),
        Box::new(delete_stopped_container_test),
    ]);
    test_group.add(vec![Box::new(delete_force_running_userns_container_test)]);
    test_group.add(vec![Box::new(ConditionalTest::new(
        "delete_only_create_resources",
        Box::new(is_cgroup_v2),
        Box::new(delete_only_create_resources),
    ))]);

    test_group
}

test_framework::register_test_group!(get_delete_test);
