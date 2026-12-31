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

// Helpers are private to this single resource-lifecycle case.
mod delete_resources_case {
    use std::fs;
    use std::io::{self, Read};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::fs::MetadataExt;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    use anyhow::{Context, Result, bail, ensure};
    use nix::libc;
    use oci_spec::runtime::Spec;
    use serde_json::Value;
    use test_framework::TestResult;

    use crate::utils::test_utils::runtime_command;
    use crate::utils::{generate_uuid, prepare_bundle, set_config};

    // BEGIN LOCAL SIMULATION HELPERS
    #[derive(Clone, Copy, Debug, PartialEq)]
    struct Directory(u64, u64);

    impl Directory {
        fn read(path: &Path) -> io::Result<Self> {
            let meta = fs::symlink_metadata(path)?;
            if !meta.is_dir() {
                return Err(io::Error::other("expected a directory, not a symlink"));
            }
            Ok(Self(meta.dev(), meta.ino()))
        }

        fn check(self, path: &Path) -> io::Result<()> {
            if Self::read(path)? != self {
                return Err(io::Error::other(
                    "directory identity changed; refusing cleanup",
                ));
            }
            Ok(())
        }
    }

    // Missing/replaced paths are errors, not permission to delete a new object.
    // Clear the token only after removal; successful cleanup cannot run twice.
    fn remove_leaf(path: &Path, token: &mut Option<Directory>) -> io::Result<()> {
        let identity = token.ok_or_else(|| io::Error::other("no directory ownership token"))?;
        identity.check(path)?;
        if !fs::read_to_string(path.join("cgroup.procs"))?
            .trim()
            .is_empty()
        {
            return Err(io::Error::other("refusing to remove a populated cgroup"));
        }
        remove_directory(path, token)
    }

    fn remove_directory(path: &Path, token: &mut Option<Directory>) -> io::Result<()> {
        token
            .ok_or_else(|| io::Error::other("no directory ownership token"))?
            .check(path)?;
        fs::remove_dir(path)?;
        *token = None;
        Ok(())
    }

    fn require_absent(path: &Path) -> io::Result<()> {
        match fs::symlink_metadata(path) {
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(err),
            Ok(_) => Err(io::Error::other(format!("resource still exists: {path:?}"))),
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq)]
    enum CommandActivity {
        Quiet,
        InFlight,
        Unconfirmed,
    }
    impl CommandActivity {
        fn require_quiet(self) -> io::Result<()> {
            if self != Self::Quiet {
                return Err(io::Error::other(
                    "command exit unconfirmed: prohibit runtime commands and resource cleanup; retain bundle",
                ));
            }
            Ok(())
        }
        fn begin(&mut self) -> io::Result<()> {
            self.require_quiet()?;
            *self = Self::InFlight;
            Ok(())
        }
        fn settle(&mut self, confirmed: bool) {
            *self = if confirmed {
                Self::Quiet
            } else {
                Self::Unconfirmed
            };
        }
    }
    #[derive(Debug)]
    struct CommandFailure {
        confirmed: bool,
        message: String,
    }
    impl std::fmt::Display for CommandFailure {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "{}; exit_confirmed={}", self.message, self.confirmed)
        }
    }
    impl std::error::Error for CommandFailure {}

    // This private seam only injects child observations in the external harness.
    trait CommandChild {
        fn observe(&mut self) -> io::Result<Option<std::process::ExitStatus>>;
        fn terminate(&mut self) -> io::Result<()>;
    }
    impl CommandChild for std::process::Child {
        fn observe(&mut self) -> io::Result<Option<std::process::ExitStatus>> {
            self.try_wait()
        }
        fn terminate(&mut self) -> io::Result<()> {
            self.kill()
        }
    }
    struct Observation {
        status: Option<std::process::ExitStatus>,
        notes: Vec<String>,
    }
    fn observe_command(
        child: &mut impl CommandChild,
        timeout: Duration,
        reap_budget: Duration,
    ) -> Observation {
        let deadline = Instant::now() + timeout;
        let original = loop {
            match child.observe() {
                Ok(Some(status)) => {
                    return Observation {
                        status: Some(status),
                        notes: Vec::new(),
                    };
                }
                Ok(None) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(10))
                }
                Ok(None) => break "original timeout".to_string(),
                Err(err) => break format!("original wait error: {err}"),
            }
        };
        let mut notes = vec![original];
        notes.push(format!("kill result: {:?}", child.terminate()));
        let end = Instant::now() + reap_budget;
        loop {
            match child.observe() {
                Ok(Some(status)) => {
                    notes.push(format!("reaped=Some({status})"));
                    return Observation {
                        status: Some(status),
                        notes,
                    };
                }
                Err(err) => {
                    notes.push(format!("secondary wait error: {err}; exit unconfirmed"));
                    break;
                }
                Ok(None) if Instant::now() < end => std::thread::sleep(Duration::from_millis(10)),
                Ok(None) => {
                    notes.push("reaped=None; exit unconfirmed".to_string());
                    break;
                }
            }
        }
        Observation {
            status: None,
            notes,
        }
    }
    fn collect_command(
        observation: Observation,
        stdout: &Path,
        stderr: &Path,
    ) -> Result<String, CommandFailure> {
        let confirmed = observation.status.is_some();
        let mut notes = observation.notes;
        if let Some(status) = observation.status {
            notes.push(format!("status={status}"));
        }
        let read = |path: &Path| -> io::Result<Vec<u8>> {
            let mut bytes = Vec::new();
            fs::File::open(path)?.take(65537).read_to_end(&mut bytes)?;
            Ok(bytes)
        };
        let out = read(stdout);
        let err = read(stderr);
        let mut failures = !confirmed
            || notes.iter().any(|n| !n.starts_with("status="))
            || observation.status.is_some_and(|s| !s.success());
        let mut strict_stdout = None;
        for (name, data) in [("stdout", out), ("stderr", err)] {
            match data {
                Err(error) => {
                    failures = true;
                    notes.push(format!("{name} read error: {error}"));
                }
                Ok(mut bytes) => {
                    if bytes.len() > 65536 {
                        failures = true;
                        notes.push(format!("{name} truncated: output exceeds 64 KiB"));
                        bytes.truncate(65536);
                    }
                    notes.push(format!("{name}={}", String::from_utf8_lossy(&bytes)));
                    match String::from_utf8(bytes) {
                        Ok(text) if name == "stdout" => strict_stdout = Some(text),
                        Ok(_) => {}
                        Err(error) => {
                            failures = true;
                            notes.push(format!("{name} UTF-8 error: {error}"));
                        }
                    }
                }
            }
        }
        if failures {
            return Err(CommandFailure {
                confirmed,
                message: notes.join("; "),
            });
        }
        strict_stdout.ok_or_else(|| CommandFailure {
            confirmed,
            message: notes.join("; "),
        })
    }
    fn bounded_command(
        command: &mut Command,
        stdout: &Path,
        stderr: &Path,
        timeout: Duration,
    ) -> Result<String, CommandFailure> {
        let before_spawn = |error: io::Error| CommandFailure {
            confirmed: true,
            message: format!("before spawn: {error}"),
        };
        let out = fs::File::create(stdout).map_err(before_spawn)?;
        let err = fs::File::create(stderr).map_err(before_spawn)?;
        let mut child = command
            .stdin(Stdio::null())
            .stdout(out)
            .stderr(err)
            .spawn()
            .map_err(before_spawn)?;
        let mut observation = observe_command(&mut child, timeout, Duration::from_secs(1));
        if observation.status.is_none()
            || !observation.notes.is_empty()
            || observation.status.is_some_and(|s| !s.success())
        {
            observation
                .notes
                .push(format!("command pid={}", child.id()));
        }
        collect_command(observation, stdout, stderr)
    }
    // END LOCAL SIMULATION HELPERS

    // BEGIN STATE SIMULATION HELPER
    fn validate_state(
        value: &serde_json::Value,
        id: &str,
        bundle: &Path,
        saved_pid: Option<i32>,
    ) -> io::Result<()> {
        let reject = |message| io::Error::other(message);
        if value["id"].as_str() != Some(id) {
            return Err(reject("state id mismatch"));
        }
        if value["bundle"].as_str().map(Path::new) != Some(bundle) {
            return Err(reject("state canonical bundle mismatch"));
        }
        let status = value["status"]
            .as_str()
            .ok_or_else(|| reject("invalid status type"))?;
        if !["creating", "created", "running", "stopped"].contains(&status) {
            return Err(reject("invalid status value"));
        }
        let pid = match value.get("pid") {
            None | Some(serde_json::Value::Null) => None,
            Some(serde_json::Value::Number(n)) => Some(
                n.as_i64()
                    .filter(|p| *p >= 0 && *p <= i64::from(i32::MAX))
                    .ok_or_else(|| reject("invalid PID number"))? as i32,
            ),
            Some(_) => return Err(reject("invalid PID type")),
        };
        match pid {
            Some(pid) if pid > 0 => {
                if saved_pid.is_some_and(|saved| pid != saved) {
                    return Err(reject("state PID changed"));
                }
            }
            _ if status == "stopped" => {}
            _ => return Err(reject("live state has no positive PID")),
        }
        Ok(())
    }
    // END STATE SIMULATION HELPER

    // BEGIN CASE SUPPORT
    fn caught<T>(action: impl FnOnce() -> Result<T>) -> Result<T> {
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(action)).unwrap_or_else(|payload| {
            let message = payload
                .downcast_ref::<String>()
                .map(String::as_str)
                .or_else(|| payload.downcast_ref::<&str>().copied())
                .unwrap_or("non-string panic");
            Err(anyhow::anyhow!("test operation unwound: {message}"))
        })
    }

    struct PinnedProcess(OwnedFd);
    impl PinnedProcess {
        fn open(pid: i32) -> Result<Self> {
            let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
            ensure!(fd >= 0, "pidfd_open: {}", io::Error::last_os_error());
            Ok(Self(unsafe { OwnedFd::from_raw_fd(fd as i32) }))
        }
        fn signal(&self, signal: i32) -> Result<()> {
            let result = unsafe {
                libc::syscall(
                    libc::SYS_pidfd_send_signal,
                    self.0.as_raw_fd(),
                    signal,
                    std::ptr::null::<libc::siginfo_t>(),
                    0,
                )
            };
            ensure!(result == 0, "pidfd signal: {}", io::Error::last_os_error());
            Ok(())
        }
        fn ready(&self) -> Result<bool> {
            let mut poll = libc::pollfd {
                fd: self.0.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            let result = unsafe { libc::poll(&mut poll, 1, 0) };
            ensure!(result >= 0, "pidfd poll: {}", io::Error::last_os_error());
            ensure!(
                poll.revents & (libc::POLLNVAL | libc::POLLERR) == 0,
                "invalid pidfd poll result"
            );
            Ok(poll.revents & libc::POLLIN != 0)
        }
        fn stop(&self) -> Result<()> {
            if !self.ready()? {
                self.signal(libc::SIGKILL)?;
            }
            let deadline = Instant::now() + Duration::from_secs(3);
            while !self.ready()? {
                ensure!(Instant::now() < deadline, "pinned process exit unconfirmed");
                std::thread::sleep(Duration::from_millis(10));
            }
            Ok(())
        }
    }
    // END CASE SUPPORT

    struct Case {
        bundle: Option<tempfile::TempDir>,
        root: PathBuf,
        bundle_path: PathBuf,
        activity: CommandActivity,
        id: String,
        owned: PathBuf,
        external: PathBuf,
        owned_identity: Option<Directory>,
        external_identity: Option<Directory>,
        external_created: bool,
        state_identity: Option<Directory>,
        process: Option<PinnedProcess>,
        pid: Option<i32>,
        attempted_create: bool,
        deleted: bool,
        armed: bool,
        sequence: usize,
    }

    impl Case {
        fn bundle(&self) -> Result<&Path> {
            ensure!(self.bundle.is_some(), "bundle unavailable");
            Ok(&self.root)
        }

        fn command(&mut self, args: &[&str]) -> Result<String> {
            self.activity.require_quiet()?;
            self.sequence += 1;
            let base = self.bundle()?;
            let stdout = base.join(format!("command-{}.stdout", self.sequence));
            let stderr = base.join(format!("command-{}.stderr", self.sequence));
            let mut command = runtime_command(base);
            command.args(args).arg(&self.id);
            self.activity.begin()?;
            let result = bounded_command(&mut command, &stdout, &stderr, Duration::from_secs(5));
            self.activity
                .settle(result.as_ref().map_or_else(|err| err.confirmed, |_| true));
            result
                .with_context(|| format!("runtime {args:?}; stdout={stdout:?}; stderr={stderr:?}"))
        }

        fn state(&mut self) -> Result<Value> {
            self.activity.require_quiet()?;
            let state_dir = self.bundle()?.join("runtime").join(&self.id);
            if let Some(identity) = self.state_identity {
                identity.check(&state_dir)?;
            } else {
                self.state_identity = Some(Directory::read(&state_dir)?);
            }
            let value: Value = serde_json::from_str(&self.command(&["state"])?)?;
            self.state_identity
                .context("missing state identity")?
                .check(&state_dir)?;
            validate_state(&value, &self.id, &self.bundle_path, self.pid)?;
            Ok(value)
        }

        fn member(path: &Path, pid: i32) -> Result<()> {
            ensure!(
                fs::read_to_string(path.join("cgroup.procs"))?
                    .lines()
                    .any(|line| line == pid.to_string()),
                "PID {pid} not observed in {path:?}"
            );
            Ok(())
        }

        fn pin_process(&mut self, state: &Value) -> Result<()> {
            let pid = state["pid"].as_i64().context("no positive PID")? as i32;
            ensure!(pid > 0, "no positive PID");
            let directory = Directory::read(&self.owned)?;
            Self::member(&self.owned, pid)?;
            let before = procfs::process::Process::new(pid)?.stat()?.starttime;
            let process = PinnedProcess::open(pid)?;
            ensure!(
                before == procfs::process::Process::new(pid)?.stat()?.starttime,
                "PID identity changed while opening pidfd"
            );
            directory.check(&self.owned)?;
            Self::member(&self.owned, pid)?;
            self.owned_identity = Some(directory);
            self.pid = Some(pid);
            self.process = Some(process);
            Ok(())
        }

        fn exited(&self) -> Result<bool> {
            self.process.as_ref().context("no pinned process")?.ready()
        }

        fn execute(&mut self) -> Result<()> {
            require_absent(&self.owned).context("owned cgroup existed before create")?;
            require_absent(&self.bundle()?.join("runtime").join(&self.id))?;
            let mut spec = Spec::load(self.root.join("bundle/config.json"))?;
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
            set_config(self.bundle()?, &spec)?;
            fs::create_dir(&self.external)?;
            self.external_created = true;
            self.external_identity = Some(Directory::read(&self.external)?);
            self.attempted_create = true;
            let bundle_arg = self.bundle_path.clone();
            self.command(&[
                "create",
                "--bundle",
                bundle_arg.to_str().context("non UTF-8 bundle")?,
            ])?;
            let state = self.state()?;
            ensure!(state["status"] == "created", "expected created state");
            self.pin_process(&state)?;
            // Protect the process before even attempting migration: a write error
            // does not prove the kernel left membership unchanged.
            let pid = self.pid.context("missing pinned PID")?;
            self.external_identity
                .context("missing external identity")?
                .check(&self.external)?;
            fs::write(self.external.join("cgroup.procs"), pid.to_string())?;
            Self::member(&self.external, pid)?;
            self.command(&["start"])?;
            let deadline = Instant::now() + super::DEFAULT_TIMEOUT;
            loop {
                let state = self.state()?;
                if state["status"] == "stopped" && self.exited()? {
                    break;
                }
                ensure!(
                    Instant::now() < deadline,
                    "timed out waiting for stopped and process exit"
                );
                std::thread::sleep(Duration::from_millis(100));
            }
            Self::empty(&self.external)?;
            self.owned_identity
                .context("missing owned identity")?
                .check(&self.owned)?;
            Self::empty(&self.owned)?;
            self.command(&["delete"])?;
            // These three observations MUST precede every compensating cleanup.
            require_absent(&self.bundle()?.join("runtime").join(&self.id))
                .context("state remains after first delete")?;
            require_absent(&self.owned)
                .context("runtime-created owned cgroup remains after first delete")?;
            self.external_identity
                .context("external identity unavailable")?
                .check(&self.external)?;
            self.deleted = true;
            self.owned_identity = None;
            Ok(())
        }

        fn cleanup(&mut self) -> Result<()> {
            self.activity.require_quiet()?;
            let mut errors = Vec::new();
            if self.attempted_create && !self.deleted && self.process.is_none() {
                let recovery = self.state().and_then(|state| self.pin_process(&state));
                if let Err(gate) = self.activity.require_quiet() {
                    bail!("{gate}; recovery: {recovery:?}");
                }
                if let Err(err) = recovery {
                    errors.push(format!("identity recovery: {err:#}"));
                }
            }
            if self.attempted_create {
                // No directory or runtime action until the pinned process is dead.
                let termination = self
                    .process
                    .as_ref()
                    .context("no pinned process")
                    .and_then(PinnedProcess::stop);
                if let Err(err) = termination {
                    bail!("process cleanup unconfirmed: {err:#}; prior errors: {errors:?}");
                }
            }
            if self.attempted_create && !self.deleted {
                let deletion = (|| -> Result<()> {
                    if require_absent(&self.owned).is_err() {
                        self.owned_identity
                            .context("no owned identity")?
                            .check(&self.owned)?;
                        Self::empty(&self.owned)?;
                    }
                    self.state()?;
                    self.command(&["delete"])?;
                    Ok(())
                })();
                if let Err(gate) = self.activity.require_quiet() {
                    bail!("{gate}; prior errors: {errors:?}; deletion: {deletion:?}");
                }
                if let Err(err) = deletion {
                    errors.push(format!("runtime cleanup: {err:#}"));
                }
                if self.owned_identity.is_some()
                    && require_absent(&self.owned).is_err()
                    && let Err(err) = remove_leaf(&self.owned, &mut self.owned_identity)
                {
                    errors.push(format!("owned cleanup: {err}"));
                }
                if let Err(err) = require_absent(&self.root.join("runtime").join(&self.id)) {
                    errors.push(format!("state cleanup: {err}"));
                }
            }
            if self.external_created && self.external_identity.is_none() {
                errors.push("external identity unavailable; retained".to_string());
            }
            if self.external_identity.is_some()
                && let Err(err) = remove_leaf(&self.external, &mut self.external_identity)
            {
                errors.push(format!("external cleanup: {err}"));
            }
            ensure!(errors.is_empty(), "{}", errors.join("; "));
            Ok(())
        }

        fn finish(&mut self) -> Result<()> {
            self.armed = false;
            let result = caught(|| self.cleanup()).with_context(|| {
                format!(
                    "cleanup; activity={:?}; exit may be unconfirmed",
                    self.activity
                )
            });
            if result.is_err() {
                let path = self.retain();
                return result.with_context(|| format!("retained diagnostics/state at {path:?}"));
            }
            result
        }

        fn retain(&mut self) -> Option<PathBuf> {
            self.bundle.take().map(tempfile::TempDir::keep)
        }

        fn empty(path: &Path) -> Result<()> {
            ensure!(
                fs::read_to_string(path.join("cgroup.procs"))?
                    .trim()
                    .is_empty(),
                "cgroup still populated: {path:?}"
            );
            Ok(())
        }
    }

    impl Drop for Case {
        fn drop(&mut self) {
            if self.armed
                && let Err(err) = self.finish()
            {
                tracing::error!("delete_only_create_resources unwind cleanup: {err:#}");
            }
        }
    }

    pub(super) fn run() -> TestResult {
        let result = (|| -> Result<()> {
            let preflight = PinnedProcess::open(unsafe { libc::getpid() })?;
            preflight.signal(0)?;
            drop(preflight);
            let bundle = prepare_bundle()?;
            let root = fs::canonicalize(bundle.path())?;
            let bundle_path = fs::canonicalize(root.join("bundle"))?;
            let id = generate_uuid().to_string();
            let mut case = Case {
                bundle: Some(bundle),
                root,
                bundle_path,
                activity: CommandActivity::Quiet,
                id: id.clone(),
                owned: PathBuf::from(format!("/sys/fs/cgroup/youki-delete-owned-{id}")),
                external: PathBuf::from(format!("/sys/fs/cgroup/youki-delete-external-{id}")),
                owned_identity: None,
                external_identity: None,
                external_created: false,
                state_identity: None,
                process: None,
                pid: None,
                attempted_create: false,
                deleted: false,
                armed: true,
                sequence: 0,
            };
            let primary = caught(|| case.execute());
            let cleanup = case.finish();
            match (primary, cleanup) {
                (Ok(()), Ok(())) => Ok(()),
                (Err(err), Ok(())) => {
                    let path = case.retain();
                    Err(err.context(format!(
                        "resources reclaimed; retained diagnostics at {path:?}"
                    )))
                }
                (Ok(()), Err(err)) => Err(err.context("test observations passed, cleanup failed")),
                (Err(primary), Err(cleanup)) => {
                    bail!("test error: {primary:#}; cleanup error: {cleanup:#}")
                }
            }
        })();
        result.into()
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
