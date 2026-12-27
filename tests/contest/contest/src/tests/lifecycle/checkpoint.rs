use std::io::Read;
use std::os::fd::AsRawFd;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};

use anyhow::{Result, anyhow};
use oci_spec::runtime::{MountBuilder, Spec};
use procfs::process::ProcState;
use test_framework::TestResult;

use super::{create, get_result_from_output, start};
use crate::utils::{
    State, delete_container, generate_uuid, get_runtime_path, kill_container, prepare_bundle,
    set_config, wait_container_running,
};

// Simple function to figure out the PID of the first container process
fn get_container_pid(project_path: &Path, id: &str) -> Result<i32, TestResult> {
    let res_state = match Command::new(get_runtime_path())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .arg("--root")
        .arg(project_path.join("runtime"))
        .arg("state")
        .arg(id)
        .spawn()
        .expect("failed to execute state command")
        .wait_with_output()
    {
        Ok(o) => o,
        Err(e) => {
            return Err(TestResult::Failed(anyhow!(
                "error getting container state {}",
                e
            )));
        }
    };
    let stdout = match String::from_utf8(res_state.stdout) {
        Ok(s) => s,
        Err(e) => {
            return Err(TestResult::Failed(anyhow!(
                "failed to parse container stdout {}",
                e
            )));
        }
    };
    let state: State = match serde_json::from_str(&stdout) {
        Ok(v) => v,
        Err(e) => {
            return Err(TestResult::Failed(anyhow!(
                "error in parsing state of container: stdout : {}, parse error : {}",
                stdout,
                e
            )));
        }
    };

    Ok(state.pid.unwrap_or(-1))
}

fn bring_up_loopback(project_path: &Path, id: &str) -> Result<(), TestResult> {
    let pid = get_container_pid(project_path, id)?;

    // Brings `lo` up so the container can talk to itself over 127.0.0.1. Only
    // tests that actually use the loopback need this; the CRIU dump itself does
    // not require `lo` to be up. The container cannot bring it up itself because
    // the default contest spec grants no NET_ADMIN, hence entering the netns
    // from the host.
    let output = match Command::new("nsenter")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .arg("-t")
        .arg(format!("{pid}"))
        .arg("-a")
        .args(vec!["/bin/ip", "link", "set", "up", "dev", "lo"])
        .spawn()
        .expect("failed to exec ip")
        .wait_with_output()
    {
        Ok(o) => o,
        Err(e) => {
            return Err(TestResult::Failed(anyhow!(
                "error setting up network namespace {}",
                e
            )));
        }
    };

    if !output.status.success() {
        return Err(TestResult::Failed(anyhow!(
            "failed to bring up loopback in network namespace: {}",
            String::from_utf8_lossy(&output.stderr)
        )));
    }

    Ok(())
}

fn is_process_running(pid: i32) -> Result<bool> {
    if pid <= 0 {
        return Ok(false);
    }
    // A /proc entry outlives the process until its parent reaps it, so the
    // state has to be read, not the entry's existence; the Zombie and Dead
    // mapping mirrors Container::refresh_status. A read that comes back
    // NotFound means the process was reaped along the way, which is an
    // answer, not an error.
    let process = match procfs::process::Process::new(pid) {
        Ok(process) => process,
        Err(procfs::ProcError::NotFound(_)) => return Ok(false),
        Err(err) => return Err(err.into()),
    };
    let state = match process.stat().and_then(|s| s.state()) {
        Ok(state) => state,
        Err(procfs::ProcError::NotFound(_)) => return Ok(false),
        Err(err) => return Err(err.into()),
    };
    Ok(!matches!(state, ProcState::Zombie | ProcState::Dead))
}

fn checkpoint(
    project_path: &Path,
    id: &str,
    image_path: &Path,
    args: Vec<&str>,
    work_path: Option<&str>,
) -> TestResult {
    let pid_before = match get_container_pid(project_path, id) {
        Ok(p) => p,
        Err(e) => return e,
    };

    let leave_running = args.contains(&"--leave-running");

    let additional_args = match work_path {
        Some(wp) => vec!["--work-path", wp],
        _ => Vec::new(),
    };

    let runtime_path = get_runtime_path();

    let mut cmd = Command::new(runtime_path);
    cmd.stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .arg("--root")
        .arg(project_path.join("runtime"))
        .arg(match runtime_path {
            _ if runtime_path.ends_with("youki") => "checkpointt",
            _ => "checkpoint",
        })
        .arg("--image-path")
        .arg(image_path);
    let checkpoint = cmd
        .args(additional_args)
        .args(args)
        .arg(id)
        .spawn()
        .expect("failed to execute checkpoint command")
        .wait_with_output();

    if let Err(e) = get_result_from_output(checkpoint) {
        return TestResult::Failed(anyhow::anyhow!("failed to execute checkpoint command: {e}"));
    }

    // Check for complete checkpoint
    if !image_path.join("inventory.img").exists() {
        return TestResult::Failed(anyhow::anyhow!(
            "resulting checkpoint does not seem to be complete. {:?}/inventory.img is missing",
            image_path,
        ));
    }

    if !image_path.join("descriptors.json").exists() {
        return TestResult::Failed(anyhow::anyhow!(
            "resulting checkpoint does not seem to be complete. {:?}/descriptors.json is missing",
            image_path,
        ));
    }

    let dump_log = match work_path {
        Some(wp) => Path::new(wp).join("dump.log"),
        _ => image_path.join("dump.log"),
    };

    if !dump_log.exists() {
        return TestResult::Failed(anyhow::anyhow!(
            "resulting checkpoint log file {:?} not found.",
            dump_log,
        ));
    }

    // Verify process state based on --leave-running flag
    if leave_running {
        match is_process_running(pid_before) {
            Ok(false) => {
                return TestResult::Failed(anyhow::anyhow!(
                    "process (pid {}) should still be running after checkpoint with \
                     --leave-running, but it is gone",
                    pid_before,
                ));
            }
            Ok(true) => {}
            Err(err) => {
                return TestResult::Failed(anyhow::anyhow!(
                    "could not determine whether process (pid {}) is running: {err}",
                    pid_before,
                ));
            }
        }
    } else {
        match is_process_running(pid_before) {
            Ok(true) => {
                return TestResult::Failed(anyhow::anyhow!(
                    "process (pid {}) should have stopped after checkpoint without \
                     --leave-running, but it is still running",
                    pid_before,
                ));
            }
            Ok(false) => {}
            Err(err) => {
                return TestResult::Failed(anyhow::anyhow!(
                    "could not determine whether process (pid {}) is running: {err}",
                    pid_before,
                ));
            }
        }

        // Without --leave-running the runtime must fully remove the container
        // from its state (matching runc's behavior), so `state <id>` must fail.
        let state_output = Command::new(get_runtime_path())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .arg("--root")
            .arg(project_path.join("runtime"))
            .arg("state")
            .arg(id)
            .spawn()
            .expect("failed to execute state command")
            .wait_with_output()
            .expect("failed to wait for state command");

        if state_output.status.success() {
            return TestResult::Failed(anyhow::anyhow!(
                "container {} should have been removed from runtime state after checkpoint \
                 without --leave-running, but `state` command still succeeded",
                id,
            ));
        }
    }

    TestResult::Passed
}

fn create_checkpoint_image_dir() -> Result<(tempfile::TempDir, std::path::PathBuf), TestResult> {
    let temp_dir = tempfile::tempdir().map_err(|e| {
        TestResult::Failed(anyhow::anyhow!(
            "failed creating temporary directory {:?}",
            e
        ))
    })?;
    let image_path = temp_dir.path().join("checkpoint");
    std::fs::create_dir(&image_path).map_err(|e| {
        TestResult::Failed(anyhow::anyhow!(
            "failed creating checkpoint directory ({:?}): {}",
            image_path,
            e
        ))
    })?;
    Ok((temp_dir, image_path))
}

pub fn checkpoint_leave_running_work_path_tmp(project_path: &Path, id: &str) -> TestResult {
    let (_temp_dir, image_path) = match create_checkpoint_image_dir() {
        Ok(v) => v,
        Err(e) => return e,
    };

    checkpoint(
        project_path,
        id,
        &image_path,
        vec!["--leave-running"],
        Some("/tmp/"),
    )
}

pub fn checkpoint_leave_running(project_path: &Path, id: &str) -> TestResult {
    let (_temp_dir, image_path) = match create_checkpoint_image_dir() {
        Ok(v) => v,
        Err(e) => return e,
    };

    checkpoint(project_path, id, &image_path, vec!["--leave-running"], None)
}

pub fn checkpoint_manage_cgroups_mode_ignore(project_path: &Path, id: &str) -> TestResult {
    let (_temp_dir, image_path) = match create_checkpoint_image_dir() {
        Ok(v) => v,
        Err(e) => return e,
    };

    let result = checkpoint(
        project_path,
        id,
        &image_path,
        vec!["--leave-running", "--manage-cgroups-mode", "ignore"],
        None,
    );
    if let TestResult::Failed(_) = &result {
        return result;
    }

    let cgroup_img = image_path.join("cgroup.img");
    let content = match std::fs::read(&cgroup_img) {
        Ok(c) => c,
        Err(e) => {
            return TestResult::Failed(anyhow::anyhow!(
                "failed to read cgroup.img at {:?}: {}",
                cgroup_img,
                e
            ));
        }
    };

    if content
        .windows(b"cgroup.subtree_control".len())
        .any(|w| w == b"cgroup.subtree_control")
    {
        return TestResult::Failed(anyhow::anyhow!(
            "cgroup.img should not contain cgroup properties with --manage-cgroups-mode ignore, \
             but found 'cgroup.subtree_control'",
        ));
    }

    TestResult::Passed
}

pub fn checkpoint_manage_cgroups_mode_soft(project_path: &Path, id: &str) -> TestResult {
    let (_temp_dir, image_path) = match create_checkpoint_image_dir() {
        Ok(v) => v,
        Err(e) => return e,
    };

    let result = checkpoint(
        project_path,
        id,
        &image_path,
        vec!["--leave-running", "--manage-cgroups-mode", "soft"],
        None,
    );
    if let TestResult::Failed(_) = &result {
        return result;
    }

    let cgroup_img = image_path.join("cgroup.img");
    let content = match std::fs::read(&cgroup_img) {
        Ok(c) => c,
        Err(e) => {
            return TestResult::Failed(anyhow::anyhow!(
                "failed to read cgroup.img at {:?}: {}",
                cgroup_img,
                e
            ));
        }
    };

    if !content
        .windows(b"cgroup.subtree_control".len())
        .any(|w| w == b"cgroup.subtree_control")
    {
        return TestResult::Failed(anyhow::anyhow!(
            "cgroup.img should contain cgroup properties with --manage-cgroups-mode soft, \
             but 'cgroup.subtree_control' not found",
        ));
    }

    TestResult::Passed
}

// Builds a spec whose init holds an "invisible file" (open-but-unlinked with a
// surviving hard link), which CRIU can only dump with `--link-remap`.
// See https://criu.org/Invisible_files.
fn link_remap_spec() -> Result<Spec, TestResult> {
    let mut spec = Spec::default();

    let mut process = spec.process().clone().unwrap_or_default();
    process.set_args(Some(vec![
        "sh".to_string(),
        "-c".to_string(),
        "echo -n link-remap-marker > /work/data; ln /work/data /work/keep; \
         exec 3< /work/data; unlink /work/data; while true; do sleep 1; done"
            .to_string(),
    ]));
    spec.set_process(Some(process));

    let tmpfs = MountBuilder::default()
        .typ("tmpfs".to_string())
        .source("tmpfs")
        .destination(std::path::PathBuf::from("/work"))
        .options(vec!["rw".to_string(), "nosuid".to_string()])
        .build()
        .map_err(|e| TestResult::Failed(anyhow!("failed to build tmpfs mount: {e}")))?;
    let mut mounts = spec.mounts().clone().unwrap_or_default();
    mounts.push(tmpfs);
    spec.set_mounts(Some(mounts));

    Ok(spec)
}

pub fn checkpoint_link_remap() -> TestResult {
    let bundle = match prepare_bundle() {
        Ok(b) => b,
        Err(e) => return TestResult::Failed(anyhow!("failed to prepare bundle: {e}")),
    };
    let id = generate_uuid().to_string();

    let spec = match link_remap_spec() {
        Ok(s) => s,
        Err(e) => return e,
    };
    if let Err(e) = set_config(&bundle, &spec) {
        return TestResult::Failed(anyhow!("failed to write config.json: {e}"));
    }

    let bundle_path = bundle.path();

    let cleanup = || {
        if let Ok(mut child) = kill_container(&id, bundle_path) {
            let _ = child.wait();
        }
        if let Ok(mut child) = delete_container(&id, bundle_path) {
            let _ = child.wait();
        }
    };

    if let Err(e) = create::create(bundle_path, &id) {
        cleanup();
        return TestResult::Failed(anyhow!("create container failed: {e}"));
    }

    if let Err(e) = start::start(bundle_path, &id) {
        cleanup();
        return TestResult::Failed(anyhow!("start container failed: {e}"));
    }

    if let Err(e) = wait_container_running(&id, bundle_path) {
        cleanup();
        return TestResult::Failed(anyhow!("container did not reach running state: {e}"));
    }

    let (_image_temp_dir, image_path) = match create_checkpoint_image_dir() {
        Ok(v) => v,
        Err(e) => {
            cleanup();
            return e;
        }
    };

    let result = checkpoint(bundle_path, &id, &image_path, vec!["--link-remap"], None);
    if let TestResult::Failed(_) = &result {
        cleanup();
        return result;
    }

    // youki cannot restore, so instead verify CRIU recorded the link-remap into
    // the image: dumping the open-but-unlinked file with --link-remap creates
    // remap-fpath.img (a remap entry with the `linked` flag set).
    let remap_img = image_path.join("remap-fpath.img");
    let result = if remap_img.exists() {
        TestResult::Passed
    } else {
        TestResult::Failed(anyhow!(
            "expected remap-fpath.img to be created in the checkpoint image with --link-remap, \
             but it is missing at {remap_img:?}"
        ))
    };

    cleanup();
    result
}

// Polls until the listen socket on `port` has a queued, unaccepted connection,
// which is the in-flight state.
//
// Requires lo to be up
fn wait_in_flight(
    project_path: &Path,
    id: &str,
    port: u16,
    timeout: std::time::Duration,
) -> Result<(), TestResult> {
    let pid = get_container_pid(project_path, id)?;
    let deadline = std::time::Instant::now() + timeout;

    loop {
        let output = Command::new("nsenter")
            .args(["-t", &pid.to_string(), "-n"])
            .args(["ss", "-Htl", &format!("sport = :{port}")])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .map_err(|e| TestResult::Failed(anyhow!("failed to exec ss via nsenter: {e}")))?;

        // second column of `ss` is Recv-Q which is the accepted accept backlog depth.
        if String::from_utf8_lossy(&output.stdout).lines().any(|line| {
            line.split_whitespace()
                .nth(1)
                .and_then(|recv_q| recv_q.parse::<u32>().ok())
                .is_some_and(|recv_q| recv_q > 0)
        }) {
            return Ok(());
        }

        if std::time::Instant::now() >= deadline {
            return Err(TestResult::Failed(anyhow!(
                "timed out waiting for an in-flight connection on port {port}"
            )));
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
}

struct ContainerCleanup<'a> {
    id: &'a str,
    bundle_path: &'a Path,
}

impl Drop for ContainerCleanup<'_> {
    fn drop(&mut self) {
        if let Ok(mut child) = kill_container(self.id, self.bundle_path) {
            let _ = child.wait();
        }
        if let Ok(mut child) = delete_container(self.id, self.bundle_path) {
            let _ = child.wait();
        }
    }
}

pub fn checkpoint_tcp_skip_in_flight() -> TestResult {
    const PORT: u16 = 11111;

    let bundle = match prepare_bundle() {
        Ok(b) => b,
        Err(e) => return TestResult::Failed(anyhow!("failed to prepare bundle: {e}")),
    };
    let id = generate_uuid().to_string();

    let mut spec = Spec::default();
    let mut process = spec.process().clone().unwrap_or_default();
    // We need an unaccepted connection sitting in the listen socket's accept queue at
    // dump time, because that is the only state `--tcp-skip-in-flight` acts on.
    // `-c` caps the number of simultaneously accepted connections, so `tcpsvd -c 0`
    // never calls accept(). The kernel still completes the handshake for the `nc`
    // connect, leaving it ESTABLISHED but unaccepted in the accept queue: in-flight.
    process.set_args(Some(vec![
        "sh".to_string(),
        "-c".to_string(),
        format!(
            "until ip addr show lo | grep -q 127.0.0.1; do sleep 0.1; done; \
             tcpsvd -c 0 0.0.0.0 {PORT} sleep 100000 & \
             until netstat -ltn | grep -q ':{PORT} '; do sleep 0.1; done; \
             sleep 100000 | nc 127.0.0.1 {PORT} & \
             while true; do sleep 1; done"
        ),
    ]));
    spec.set_process(Some(process));

    if let Err(e) = set_config(&bundle, &spec) {
        return TestResult::Failed(anyhow!("failed to write config.json: {e}"));
    }

    let bundle_path = bundle.path();

    let _cleanup = ContainerCleanup {
        id: &id,
        bundle_path,
    };

    if let Err(e) = create::create(bundle_path, &id) {
        return TestResult::Failed(anyhow!("create container failed: {e}"));
    }

    if let Err(e) = start::start(bundle_path, &id) {
        return TestResult::Failed(anyhow!("start container failed: {e}"));
    }

    if let Err(e) = wait_container_running(&id, bundle_path) {
        return TestResult::Failed(anyhow!("container did not reach running state: {e}"));
    }

    if let Err(e) = bring_up_loopback(bundle_path, &id) {
        return e;
    }

    // The container only starts `tcpsvd` and `nc` once lo is up, so we have to
    // wait for the connection to reach the accept queue before dumping.
    if let Err(e) = wait_in_flight(bundle_path, &id, PORT, std::time::Duration::from_secs(10)) {
        return e;
    }

    let (_image_temp_dir, image_path) = match create_checkpoint_image_dir() {
        Ok(v) => v,
        Err(e) => return e,
    };

    let result = checkpoint(
        bundle_path,
        &id,
        &image_path,
        vec!["--tcp-established", "--tcp-skip-in-flight"],
        None,
    );
    if let TestResult::Failed(_) = &result {
        return result;
    }

    let has_tcp_stream_img = match std::fs::read_dir(&image_path) {
        Ok(entries) => entries
            .flatten()
            .any(|e| e.file_name().to_string_lossy().starts_with("tcp-stream-")),
        Err(e) => {
            return TestResult::Failed(anyhow!("failed to read image dir {image_path:?}: {e}"));
        }
    };
    if has_tcp_stream_img {
        TestResult::Passed
    } else {
        TestResult::Failed(anyhow!(
            "checkpoint with --tcp-skip-in-flight succeeded but no tcp-stream-*.img \
             was written to {image_path:?}; the TCP connection state was not dumped"
        ))
    }
}

struct PageServer {
    child: std::process::Child,
}

impl PageServer {
    // `criu page-server --status-fd` writes \0 to the fd once it is listening.
    // nix::unistd::pipe() does not set O_CLOEXEC, so criu inherits `ready_w`.
    fn start(images_dir: &Path, port: u16) -> Result<Self, TestResult> {
        let (ready_r, ready_w) = nix::unistd::pipe()
            .map_err(|e| TestResult::Failed(anyhow!("failed to create pipe: {e}")))?;
        let child = Command::new("criu")
            .arg("page-server")
            .arg("--images-dir")
            .arg(images_dir)
            .args(["--address", "127.0.0.1", "--port", &port.to_string()])
            .args(["--status-fd", &ready_w.as_raw_fd().to_string()])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| TestResult::Failed(anyhow!("failed to spawn criu page-server: {e}")))?;
        // Close our copy of the write end so that the read below gets EOF when
        // criu exits without reporting readiness.
        drop(ready_w);
        let page_server = Self { child };

        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut buf = [0u8; 1];
            let _ = tx.send(std::fs::File::from(ready_r).read(&mut buf));
        });
        match rx.recv_timeout(std::time::Duration::from_secs(10)) {
            Ok(Ok(1)) => Ok(page_server),
            Ok(Ok(_)) => Err(TestResult::Failed(anyhow!(
                "criu page-server exited before it became ready"
            ))),
            Ok(Err(e)) => Err(TestResult::Failed(anyhow!(
                "failed to read the status fd of criu page-server: {e}"
            ))),
            Err(_) => Err(TestResult::Failed(anyhow!(
                "timed out waiting for criu page-server to become ready"
            ))),
        }
    }

    // The page server writes the received pages to its images dir and exits once
    // the dump closes the connection, so the images are complete only after exit.
    fn wait_exit(&mut self, timeout: std::time::Duration) -> Result<(), TestResult> {
        let status = wait_child_exit(&mut self.child, "criu page-server", timeout)?;
        if !status.success() {
            return Err(TestResult::Failed(anyhow!(
                "criu page-server exited with failure: {status}"
            )));
        }
        Ok(())
    }
}

impl Drop for PageServer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn wait_child_exit(
    child: &mut std::process::Child,
    name: &str,
    timeout: std::time::Duration,
) -> Result<std::process::ExitStatus, TestResult> {
    let deadline = std::time::Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Ok(status),
            Ok(None) => {}
            Err(e) => {
                return Err(TestResult::Failed(anyhow!(
                    "failed to wait for {name}: {e}"
                )));
            }
        }
        if std::time::Instant::now() >= deadline {
            return Err(TestResult::Failed(anyhow!(
                "timed out waiting for {name} to exit"
            )));
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
}

// Binding to port 0 lets the kernel choose an unused port, which is released
// right away for CRIU to listen on. A fixed port such as runc's 27277 fails with
// "Address already in use" while a page server leaked by an earlier failed run
// is still listening on it.
fn pick_unused_port() -> Result<u16, TestResult> {
    std::net::TcpListener::bind("127.0.0.1:0")
        .and_then(|l| l.local_addr())
        .map(|addr| addr.port())
        .map_err(|e| TestResult::Failed(anyhow!("failed to pick an unused port: {e}")))
}

/// Checkpoint a container with `--page-server` and verify that the memory pages
/// were sent to the page server instead of being written to the image path.
pub fn checkpoint_page_server(project_path: &Path, id: &str) -> TestResult {
    let (_temp_dir, image_path) = match create_checkpoint_image_dir() {
        Ok(v) => v,
        Err(e) => return e,
    };
    let (_page_server_temp_dir, page_server_path) = match create_checkpoint_image_dir() {
        Ok(v) => v,
        Err(e) => return e,
    };

    let port = match pick_unused_port() {
        Ok(port) => port,
        Err(e) => return e,
    };
    let mut page_server = match PageServer::start(&page_server_path, port) {
        Ok(ps) => ps,
        Err(e) => return e,
    };

    let page_server_addr = format!("127.0.0.1:{port}");
    let result = checkpoint(
        project_path,
        id,
        &image_path,
        vec!["--leave-running", "--page-server", &page_server_addr],
        None,
    );
    if !matches!(result, TestResult::Passed) {
        return result;
    }

    if let Err(e) = page_server.wait_exit(std::time::Duration::from_secs(10)) {
        return e;
    }

    // pages-<id>.img holds the memory contents of the dumped processes
    let page_server_has_pages = match std::fs::read_dir(&page_server_path) {
        Ok(entries) => entries.flatten().any(|entry| {
            let name = entry.file_name().to_string_lossy().into_owned();
            name.starts_with("pages-") && name.ends_with(".img")
        }),
        Err(e) => {
            return TestResult::Failed(anyhow!("failed to read {page_server_path:?}: {e}"));
        }
    };
    if !page_server_has_pages {
        return TestResult::Failed(anyhow!(
            "no pages-*.img was written to the page server dir {page_server_path:?}"
        ));
    }

    let image_path_has_pages = match std::fs::read_dir(&image_path) {
        Ok(entries) => entries.flatten().any(|entry| {
            let name = entry.file_name().to_string_lossy().into_owned();
            name.starts_with("pages-") && name.ends_with(".img")
        }),
        Err(e) => return TestResult::Failed(anyhow!("failed to read {image_path:?}: {e}")),
    };
    if image_path_has_pages {
        return TestResult::Failed(anyhow!(
            "pages-*.img was written to the image path {image_path:?} although \
             the pages must be sent to the page server"
        ));
    }

    TestResult::Passed
}

fn is_tcp_listening(port: u16) -> Result<bool, TestResult> {
    let entries = procfs::net::tcp()
        .map_err(|e| TestResult::Failed(anyhow!("failed to read /proc/net/tcp: {e}")))?;
    Ok(entries.iter().any(|entry| {
        entry.state == procfs::net::TcpState::Listen && entry.local_address.port() == port
    }))
}

fn read_stderr(child: &mut std::process::Child) -> String {
    let mut stderr = String::new();
    if let Some(mut pipe) = child.stderr.take() {
        let _ = pipe.read_to_string(&mut stderr);
    }
    stderr
}

// With --lazy-pages the dump does not finish until a client fetches the pages
// from the page server that CRIU starts, so the checkpoint runs in the background.
struct LazyPagesCheckpoint {
    child: std::process::Child,
    port: u16,
}

impl LazyPagesCheckpoint {
    fn wait_listening(&mut self, timeout: std::time::Duration) -> Result<(), TestResult> {
        let deadline = std::time::Instant::now() + timeout;
        loop {
            if is_tcp_listening(self.port)? {
                return Ok(());
            }
            match self.child.try_wait() {
                Ok(Some(status)) => {
                    return Err(TestResult::Failed(anyhow!(
                        "checkpoint exited with {status} before CRIU started listening on \
                         port {}: {}",
                        self.port,
                        read_stderr(&mut self.child)
                    )));
                }
                Ok(None) => {}
                Err(e) => {
                    return Err(TestResult::Failed(anyhow!(
                        "failed to wait for checkpoint: {e}"
                    )));
                }
            }
            if std::time::Instant::now() >= deadline {
                return Err(TestResult::Failed(anyhow!(
                    "timed out waiting for CRIU to listen on port {}",
                    self.port
                )));
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
    }

    // A client that closes the connection without requesting any page ends the
    // lazy transfer successfully, which lets the dump complete without a restore.
    fn finish(&mut self, timeout: std::time::Duration) -> Result<(), TestResult> {
        std::net::TcpStream::connect(("127.0.0.1", self.port)).map_err(|e| {
            TestResult::Failed(anyhow!(
                "failed to connect to the lazy page server on port {}: {e}",
                self.port
            ))
        })?;
        let status = wait_child_exit(&mut self.child, "checkpoint", timeout)?;
        if !status.success() {
            return Err(TestResult::Failed(anyhow!(
                "checkpoint exited with {status}: {}",
                read_stderr(&mut self.child)
            )));
        }
        Ok(())
    }
}

impl Drop for LazyPagesCheckpoint {
    fn drop(&mut self) {
        if let Ok(None) = self.child.try_wait() {
            // Unblock CRIU from accept() first so that the checkpoint can end by itself.
            let _ = std::net::TcpStream::connect(("127.0.0.1", self.port));
            if wait_child_exit(
                &mut self.child,
                "checkpoint",
                std::time::Duration::from_secs(10),
            )
            .is_err()
            {
                // CRIU runs as a plain child of the runtime and outlives it when only
                // the runtime is killed, so kill the whole process group instead.
                let _ = nix::sys::signal::killpg(
                    nix::unistd::Pid::from_raw(self.child.id() as i32),
                    nix::sys::signal::Signal::SIGKILL,
                );
                let _ = self.child.wait();
            }
        }
    }
}

/// Checkpoint a container with `--lazy-pages` and verify that CRIU starts a page
/// server for the memory pages instead of finishing the dump right away.
pub fn checkpoint_lazy_pages(project_path: &Path, id: &str) -> TestResult {
    let pid_before = match get_container_pid(project_path, id) {
        Ok(p) => p,
        Err(e) => return e,
    };
    let (_temp_dir, image_path) = match create_checkpoint_image_dir() {
        Ok(v) => v,
        Err(e) => return e,
    };
    let port = match pick_unused_port() {
        Ok(port) => port,
        Err(e) => return e,
    };

    let page_server_addr = format!("127.0.0.1:{port}");
    let runtime_path = get_runtime_path();
    let child = match Command::new(runtime_path)
        .process_group(0)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .arg("--root")
        .arg(project_path.join("runtime"))
        .arg(match runtime_path {
            _ if runtime_path.ends_with("youki") => "checkpointt",
            _ => "checkpoint",
        })
        .arg("--image-path")
        .arg(&image_path)
        .args([
            "--leave-running",
            "--lazy-pages",
            "--page-server",
            &page_server_addr,
        ])
        .arg(id)
        .spawn()
    {
        Ok(child) => child,
        Err(e) => return TestResult::Failed(anyhow!("failed to execute checkpoint command: {e}")),
    };
    let mut checkpoint = LazyPagesCheckpoint { child, port };

    // Without --lazy-pages CRIU connects to --page-server as a client and never
    // listens on it, so listening proves that the dump went into the lazy mode.
    if let Err(e) = checkpoint.wait_listening(std::time::Duration::from_secs(10)) {
        return e;
    }

    // CRIU writes every image before it starts serving the pages lazily.
    if !image_path.join("inventory.img").exists() {
        return TestResult::Failed(anyhow!(
            "{image_path:?}/inventory.img is missing while CRIU serves the pages lazily"
        ));
    }

    if let Err(e) = checkpoint.finish(std::time::Duration::from_secs(10)) {
        return e;
    }

    match is_process_running(pid_before) {
        Ok(true) => TestResult::Passed,
        Ok(false) => TestResult::Failed(anyhow!(
            "process (pid {pid_before}) should still be running after checkpoint with \
             --leave-running, but it is gone"
        )),
        Err(err) => TestResult::Failed(anyhow!(
            "could not determine whether process (pid {pid_before}) is running: {err}"
        )),
    }
}

/// Check that a namespace was treated as external by CRIU.
/// Fails if `<img_prefix>-*.img` is absent or lacks `ext_key`.
/// CRIU img files embed protobuf strings as raw UTF-8, so a byte search suffices.
fn check_external_ns(
    checkpoint_dir: &Path,
    img_prefix: &str,
    ext_key: &[u8],
) -> Result<(), TestResult> {
    let ns_img = std::fs::read_dir(checkpoint_dir)
        .map_err(|e| TestResult::Failed(anyhow::anyhow!("failed to read dir: {}", e)))?
        .flatten()
        .find(|e| e.file_name().to_string_lossy().starts_with(img_prefix))
        .map(|e| e.path());

    let img = ns_img.ok_or_else(|| {
        TestResult::Failed(anyhow::anyhow!(
            "{}-*.img not found in {:?}: namespace image is missing",
            img_prefix,
            checkpoint_dir,
        ))
    })?;

    let bytes = std::fs::read(&img)
        .map_err(|e| TestResult::Failed(anyhow::anyhow!("failed to read {:?}: {}", img, e)))?;
    if !bytes.windows(ext_key.len()).any(|w| w == ext_key) {
        return Err(TestResult::Failed(anyhow::anyhow!(
            "{:?} does not contain ext_key={}: namespace was not treated as external",
            img,
            String::from_utf8_lossy(ext_key),
        )));
    }

    Ok(())
}

/// Check that the network namespace was treated as external by CRIU.
pub fn check_external_netns(checkpoint_dir: &Path) -> Result<(), TestResult> {
    check_external_ns(checkpoint_dir, "netns", b"extRootNetNS")
}

/// Check that the PID namespace was treated as external by CRIU.
pub fn check_external_pidns(checkpoint_dir: &Path) -> Result<(), TestResult> {
    check_external_ns(checkpoint_dir, "pidns", b"extRootPidNS")
}

/// Checkpoint a container started with external network and PID namespaces.
/// Verifies that CRIU recorded both namespaces as external.
pub fn checkpoint_with_external_namespaces(project_path: &Path, id: &str) -> TestResult {
    let (_temp_dir, image_path) = match create_checkpoint_image_dir() {
        Ok(v) => v,
        Err(e) => return e,
    };

    let result = checkpoint(project_path, id, &image_path, vec!["--leave-running"], None);
    if !matches!(result, TestResult::Passed) {
        return result;
    }

    if let Err(e) = check_external_netns(&image_path) {
        return e;
    }

    if let Err(e) = check_external_pidns(&image_path) {
        return e;
    }

    TestResult::Passed
}

/// Checkpoint a container and verify that the content of its network namespace
/// was not dumped.
pub fn checkpoint_empty_net_ns(project_path: &Path, id: &str) -> TestResult {
    let (_temp_dir, image_path) = match create_checkpoint_image_dir() {
        Ok(v) => v,
        Err(e) => return e,
    };

    let result = checkpoint(
        project_path,
        id,
        &image_path,
        vec!["--leave-running", "--empty-ns", "network"],
        None,
    );
    if !matches!(result, TestResult::Passed) {
        return result;
    }

    // netdev-<id>.img holds the network devices of a dumped namespace
    let netdev_img = match std::fs::read_dir(&image_path) {
        Ok(entries) => entries
            .flatten()
            .find(|entry| {
                let name = entry.file_name().to_string_lossy().into_owned();
                name.starts_with("netdev-") && name.ends_with(".img")
            })
            .map(|entry| entry.path()),
        Err(e) => {
            return TestResult::Failed(anyhow::anyhow!("failed to read {:?}: {}", image_path, e));
        }
    };

    if let Some(img) = netdev_img {
        return TestResult::Failed(anyhow::anyhow!(
            "{:?} was written: the network namespace was dumped although it must be emptied",
            img,
        ));
    }

    TestResult::Passed
}

#[cfg(test)]
mod is_process_running_tests {
    use std::process::{Child, Command, id};
    use std::time::{Duration, Instant};
    use std::{fs, thread};

    use super::is_process_running;

    // Child does not reap on drop, so a failed assert would leak a zombie;
    // this guard keeps every test path clean.
    struct ReapOnDrop(Child);

    impl Drop for ReapOnDrop {
        fn drop(&mut self) {
            let _ = self.0.wait();
        }
    }

    fn spawn_and_exit_child() -> ReapOnDrop {
        ReapOnDrop(Command::new("true").spawn().expect("failed to spawn child"))
    }

    // Independent of is_process_running: reads the state character from
    // /proc/<pid>/stat directly, so the zombie test waits for the state it
    // asserts on instead of assuming a fixed exit delay.
    fn proc_state_char(pid: u32) -> Option<char> {
        let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        // The state is the character after the pid in parentheses; comm may
        // contain spaces or parentheses, so the last ')' bounds it.
        let after_comm = stat.rsplit_once(')')?;
        after_comm.1.trim_start().chars().next()
    }

    fn wait_for_state(pid: u32, state: char) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if proc_state_char(pid) == Some(state) {
                return;
            }
            thread::sleep(Duration::from_millis(10));
        }
        panic!("child {pid} did not reach state {state} within 5s");
    }

    #[test]
    fn live_process_is_running() {
        assert!(is_process_running(id() as i32).expect("state of the test process"));
    }

    #[test]
    fn reaped_process_is_not_running() {
        let mut child = spawn_and_exit_child();
        wait_for_state(child.0.id(), 'Z');
        let _ = child.0.wait();
        assert!(!is_process_running(child.0.id() as i32).expect("state of the reaped child"));
    }

    #[test]
    fn zombie_process_is_not_running() {
        let child = spawn_and_exit_child();
        // The pid keeps its /proc entry as a zombie until wait() reaps it.
        wait_for_state(child.0.id(), 'Z');
        assert!(!is_process_running(child.0.id() as i32).expect("state of the zombie child"));
    }
}
