use std::collections::HashMap;
use std::ffi::CString;
use std::fs::File;
use std::io::{ErrorKind, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::{thread, time};

use nix::fcntl::{OFlag, open};
use nix::sys::signal;
use nix::sys::stat::Mode;
use nix::unistd::{Pid, pipe2};
use oci_spec::runtime::{Hook, State as OciState};

use crate::container::{State, StateConversionError};
use crate::utils;

#[derive(Debug, thiserror::Error)]
pub enum HookError {
    #[error("failed to execute hook command")]
    CommandExecute(#[source] std::io::Error),
    #[error("failed to encode container state")]
    EncodeContainerState(#[source] serde_json::Error),
    #[error("hook command exited with non-zero exit code: {0}")]
    NonZeroExitCode(i32),
    #[error("hook command was killed by a signal")]
    Killed,
    #[error("failed to execute hook command due to a timeout")]
    Timeout,
    #[error("container state is required to run hook")]
    MissingContainerState,
    #[error("failed to write container state to stdin")]
    WriteContainerState(#[source] std::io::Error),
    #[error("failed to convert state to OCI format")]
    StateConversion(#[from] StateConversionError),
}

type Result<T> = std::result::Result<T, HookError>;

fn candidate_hook_executables(path: &Path, envs: &HashMap<String, String>) -> Result<Vec<CString>> {
    if path.as_os_str().as_bytes().contains(&b'/') {
        return Ok(vec![to_cstring(path.as_os_str().as_bytes())?]);
    }
    let search_path = envs
        .get("PATH")
        .map(String::as_str)
        .unwrap_or("/bin:/usr/bin");
    let mut candidates = Vec::new();
    for dir in search_path.split(':') {
        let candidate = if dir.is_empty() {
            // POSIX execvp treats an empty PATH component as the current directory.
            path.to_path_buf()
        } else {
            Path::new(dir).join(path)
        };
        candidates.push(to_cstring(candidate.as_os_str().as_bytes())?);
    }
    Ok(candidates)
}

fn waitpid_retry(pid: libc::pid_t, status: &mut libc::c_int, options: libc::c_int) -> libc::pid_t {
    loop {
        let waited = unsafe { libc::waitpid(pid, status, options) };
        if waited < 0 && std::io::Error::last_os_error().kind() == ErrorKind::Interrupted {
            continue;
        }
        return waited;
    }
}

fn to_cstring(bytes: &[u8]) -> Result<CString> {
    CString::new(bytes).map_err(|_| {
        HookError::CommandExecute(std::io::Error::new(
            ErrorKind::InvalidInput,
            "interior nul byte in hook argument or environment",
        ))
    })
}

fn spawn_hook_without_env_lock(
    hook: &Hook,
    cwd: Option<&Path>,
    envs: &HashMap<String, String>,
) -> Result<(Pid, File)> {
    let candidate_cstrs = candidate_hook_executables(hook.path(), envs)?;
    let candidate_ptrs: Vec<*const libc::c_char> =
        candidate_cstrs.iter().map(|s| s.as_ptr()).collect();

    let mut argv_cstrs = Vec::new();
    if let Some((arg0, args)) = hook.args().as_ref().and_then(|a| a.split_first()) {
        tracing::debug!("run_hooks arg0: {:?}, args: {:?}", arg0, args);
        argv_cstrs.push(to_cstring(arg0.as_bytes())?);
        for arg in args {
            argv_cstrs.push(to_cstring(arg.as_bytes())?);
        }
    } else {
        argv_cstrs.push(to_cstring(hook.path().as_os_str().as_bytes())?);
    }
    let mut argv_ptrs: Vec<*const libc::c_char> = argv_cstrs.iter().map(|s| s.as_ptr()).collect();
    argv_ptrs.push(std::ptr::null());

    let mut env_cstrs = Vec::with_capacity(envs.len());
    for (k, v) in envs {
        env_cstrs.push(to_cstring(format!("{k}={v}").as_bytes())?);
    }
    let mut envp_ptrs: Vec<*const libc::c_char> = env_cstrs.iter().map(|s| s.as_ptr()).collect();
    envp_ptrs.push(std::ptr::null());

    let cwd_cstr = match cwd {
        Some(dir) => Some(to_cstring(dir.as_os_str().as_bytes())?),
        None => None,
    };

    let (stdin_r, stdin_w) =
        pipe2(OFlag::O_CLOEXEC).map_err(|e| HookError::CommandExecute(e.into()))?;
    let (err_r, err_w) =
        pipe2(OFlag::O_CLOEXEC).map_err(|e| HookError::CommandExecute(e.into()))?;
    let devnull: OwnedFd = open(
        "/dev/null",
        OFlag::O_WRONLY | OFlag::O_CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| HookError::CommandExecute(e.into()))?;

    // Prepare /bin/sh fallback arguments before cloning to match glibc execvp
    // ENOEXEC handling without allocating in the child process.
    let sh_path = to_cstring(b"/bin/sh")?;
    let mut sh_argv_ptrs: Vec<*const libc::c_char> = Vec::with_capacity(argv_ptrs.len() + 1);
    sh_argv_ptrs.push(sh_path.as_ptr());
    sh_argv_ptrs.push(std::ptr::null());
    sh_argv_ptrs.extend_from_slice(&argv_ptrs[1..]);

    let stdin_r_fd = stdin_r.as_raw_fd();
    let err_w_fd = err_w.as_raw_fd();
    let devnull_fd = devnull.as_raw_fd();
    let cwd_ptr = cwd_cstr.as_ref().map(|dir| dir.as_ptr());

    // Use container_clone instead of libc::fork so inherited pthread_atfork
    // handlers cannot deadlock on mutexes held by vanished threads.
    let pid = crate::process::fork::container_clone(Box::new(|| unsafe {
        let write_err_and_exit = |err: i32| -> ! {
            let _ = libc::write(
                err_w_fd,
                err.to_ne_bytes().as_ptr().cast(),
                std::mem::size_of::<i32>(),
            );
            libc::_exit(127);
        };
        if libc::dup2(stdin_r_fd, libc::STDIN_FILENO) < 0 {
            write_err_and_exit(*libc::__errno_location());
        }
        // If stdin_r_fd was already fd 0, dup2(0, 0) preserves O_CLOEXEC.
        if stdin_r_fd == libc::STDIN_FILENO && libc::fcntl(libc::STDIN_FILENO, libc::F_SETFD, 0) < 0
        {
            write_err_and_exit(*libc::__errno_location());
        }
        if libc::dup2(devnull_fd, libc::STDOUT_FILENO) < 0 {
            write_err_and_exit(*libc::__errno_location());
        }
        if devnull_fd == libc::STDOUT_FILENO
            && libc::fcntl(libc::STDOUT_FILENO, libc::F_SETFD, 0) < 0
        {
            write_err_and_exit(*libc::__errno_location());
        }
        if let Some(dir_ptr) = cwd_ptr {
            if libc::chdir(dir_ptr) != 0 {
                write_err_and_exit(*libc::__errno_location());
            }
        }
        // Restore SIGPIPE to SIG_DFL to match std::process::Command::spawn.
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = libc::SIG_DFL;
        libc::sigemptyset(&mut sa.sa_mask);
        libc::sigaction(libc::SIGPIPE, &sa, std::ptr::null_mut());

        let mut seen_eacces = false;
        let mut last_err = libc::ENOENT;
        for &exe_ptr in &candidate_ptrs {
            libc::execve(exe_ptr, argv_ptrs.as_ptr(), envp_ptrs.as_ptr());
            let err = *libc::__errno_location();
            last_err = err;
            match err {
                libc::ENOEXEC => {
                    sh_argv_ptrs[1] = exe_ptr;
                    libc::execve(sh_path.as_ptr(), sh_argv_ptrs.as_ptr(), envp_ptrs.as_ptr());
                    write_err_and_exit(*libc::__errno_location());
                }
                libc::EACCES => seen_eacces = true,
                libc::ENOENT | libc::ENOTDIR | libc::ESTALE | libc::EPERM => {}
                _ => write_err_and_exit(err),
            }
        }
        write_err_and_exit(if seen_eacces { libc::EACCES } else { last_err });
    }))
    .map_err(|e| HookError::CommandExecute(std::io::Error::other(e)))?;

    drop(stdin_r);
    drop(err_w);
    drop(devnull);

    let mut err_buf = [0u8; std::mem::size_of::<i32>()];
    let mut err_file = unsafe { File::from_raw_fd(err_r.as_raw_fd()) };
    std::mem::forget(err_r);
    let mut read_total = 0;
    while read_total < err_buf.len() {
        match err_file.read(&mut err_buf[read_total..]) {
            Ok(0) => break,
            Ok(n) => read_total += n,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(HookError::CommandExecute(e)),
        }
    }
    if read_total == err_buf.len() {
        let mut status = 0;
        waitpid_retry(pid.as_raw(), &mut status, 0);
        let errno = i32::from_ne_bytes(err_buf);
        return Err(HookError::CommandExecute(
            std::io::Error::from_raw_os_error(errno),
        ));
    }

    let stdin_file = unsafe { File::from_raw_fd(stdin_w.as_raw_fd()) };
    std::mem::forget(stdin_w);
    Ok((pid, stdin_file))
}

fn wait_for_hook(pid: Pid, timeout_sec: Option<i64>) -> Result<()> {
    let mut status = 0;
    if let Some(secs) = timeout_sec {
        let deadline = time::Instant::now() + time::Duration::from_secs(secs.max(0) as u64);
        loop {
            let waited = unsafe { libc::waitpid(pid.as_raw(), &mut status, libc::WNOHANG) };
            if waited == pid.as_raw() {
                break;
            }
            if waited < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == ErrorKind::Interrupted {
                    continue;
                }
                return Err(HookError::CommandExecute(err));
            }
            if time::Instant::now() >= deadline {
                let _ = signal::kill(pid, signal::Signal::SIGKILL);
                waitpid_retry(pid.as_raw(), &mut status, 0);
                return Err(HookError::Timeout);
            }
            thread::sleep(time::Duration::from_millis(1));
        }
    } else {
        loop {
            let waited = unsafe { libc::waitpid(pid.as_raw(), &mut status, 0) };
            if waited == pid.as_raw() {
                break;
            }
            if waited < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == ErrorKind::Interrupted {
                    continue;
                }
                return Err(HookError::CommandExecute(err));
            }
        }
    }

    if libc::WIFEXITED(status) {
        match libc::WEXITSTATUS(status) {
            0 => Ok(()),
            code => Err(HookError::NonZeroExitCode(code)),
        }
    } else {
        Err(HookError::Killed)
    }
}

pub fn run_hooks(
    hooks: Option<&Vec<Hook>>,
    state: Option<&State>,
    // TODO: Remove the following parameters. To comply with the OCI State, hooks should only depend on structures defined in oci-spec-rs. Cleaning these up ensures proper functional isolation.
    cwd: Option<&Path>,
    pid: Option<Pid>,
    default_env: Option<&HashMap<String, String>>,
) -> Result<()> {
    let base_state = state.ok_or(HookError::MissingContainerState)?;

    // High-level container runtimes use OCI state to pass the container state to the hooks.
    // So we need to convert the container state to OCI state.
    // Ref: https://github.com/containerd/containerd/blob/v2.2.1/cmd/containerd/command/oci-hook.go#L82
    let mut oci_state = OciState::try_from(base_state)?;

    // The `pid` parameter allows overriding the PID in the state. This is needed because
    // high-level container runtimes like containerd set the PID separately for certain hooks.
    // Ref: https://github.com/containerd/containerd/blob/main/cmd/containerd/command/oci-hook.go#L90
    if let Some(override_pid) = pid {
        oci_state.set_pid(Some(override_pid.as_raw()));
    }

    if let Some(hooks) = hooks {
        for hook in hooks {
            let envs: HashMap<String, String> = if let Some(env) = hook.env() {
                utils::parse_env(env)
            } else if let Some(default) = default_env {
                default.clone()
            } else {
                HashMap::new()
            };
            tracing::debug!("run_hooks envs: {:?}", envs);

            let (hook_process_pid, mut stdin) = spawn_hook_without_env_lock(hook, cwd, &envs)?;

            // Based on the OCI spec, we need to pipe the container state into
            // the hook command through stdin.
            let encoded_state =
                serde_json::to_string(&oci_state).map_err(HookError::EncodeContainerState)?;
            if let Err(e) = stdin.write_all(encoded_state.as_bytes()) {
                if e.kind() != ErrorKind::BrokenPipe {
                    let _ = signal::kill(hook_process_pid, signal::Signal::SIGKILL);
                    let mut status = 0;
                    waitpid_retry(hook_process_pid.as_raw(), &mut status, 0);
                    return Err(HookError::WriteContainerState(e));
                }
            }
            drop(stdin);

            wait_for_hook(hook_process_pid, hook.timeout())?;
        }
    }

    Ok(())
}

#[cfg(test)]
mod test {
    use std::{env, fs};

    use anyhow::{Context, Result, bail};
    use oci_spec::runtime::HookBuilder;
    use serial_test::serial;

    use super::*;
    use crate::container::Container;

    fn is_command_in_path(program: &str) -> bool {
        if let Ok(path) = env::var("PATH") {
            for p in path.split(':') {
                let p_str = format!("{p}/{program}");
                if fs::metadata(p_str).is_ok() {
                    return true;
                }
            }
        }
        false
    }

    // Note: the run_hook will require the use of pipe to write the container
    // state into stdin of the hook command. When cargo test runs these tests in
    // parallel with other tests, the pipe becomes flaky and often we will get
    // broken pipe or bad file descriptors. There is not much we can do and we
    // decide not to retry in the test. The most sensible way to test this is
    // ask cargo test to run these tests in serial.

    #[test]
    #[serial]
    fn test_run_hook() -> Result<()> {
        {
            let default_container: Container = Default::default();
            run_hooks(None, Some(&default_container.state), None, None, None)
                .context("Failed simple test")?;
        }

        {
            assert!(is_command_in_path("true"), "The true was not found.");
            let default_container: Container = Default::default();

            let hook = HookBuilder::default().path("true").build()?;
            let hooks = Some(vec![hook]);
            run_hooks(
                hooks.as_ref(),
                Some(&default_container.state),
                None,
                None,
                None,
            )
            .context("Failed true")?;
        }

        {
            assert!(
                is_command_in_path("printenv"),
                "The printenv was not found."
            );
            // Use `printenv` to make sure the environment is set correctly.
            let default_container: Container = Default::default();
            let hook = HookBuilder::default()
                .path("bash")
                .args(vec![
                    String::from("bash"),
                    String::from("-c"),
                    String::from("printenv key > /dev/null"),
                ])
                .env(vec![String::from("key=value")])
                .build()?;
            let hooks = Some(vec![hook]);
            run_hooks(
                hooks.as_ref(),
                Some(&default_container.state),
                None,
                None,
                None,
            )
            .context("Failed printenv test")?;
        }

        {
            assert!(is_command_in_path("pwd"), "The pwd was not found.");

            let tmp = tempfile::tempdir()?;

            let default_container: Container = Default::default();
            let hook = HookBuilder::default()
                .path("bash")
                .args(vec![
                    String::from("bash"),
                    String::from("-c"),
                    format!("test $(pwd) = {:?}", tmp.path()),
                ])
                .build()?;
            let hooks = Some(vec![hook]);
            run_hooks(
                hooks.as_ref(),
                Some(&default_container.state),
                Some(tmp.path()),
                None,
                None,
            )
            .context("Failed pwd test")?;
        }

        {
            let default_container: Container = Default::default();
            let expected_pid = Pid::from_raw(1000);

            let hook = HookBuilder::default()
                .path("bash")
                .args(vec![
                    String::from("bash"),
                    String::from("-c"),
                    format!("cat | grep '\"pid\":{}'", expected_pid),
                ])
                .build()?;
            let hooks = Some(vec![hook]);
            run_hooks(
                hooks.as_ref(),
                Some(&default_container.state),
                None,
                Some(expected_pid),
                None,
            )
            .context("Failed pid test")?;
        }

        Ok(())
    }

    #[test]
    #[serial]
    // This will test executing hook with a timeout. Since the timeout is set in
    // secs, minimally, the test will run for 1 second to trigger the timeout.
    fn test_run_hook_timeout() -> Result<()> {
        let default_container: Container = Default::default();
        // We use `tail -f /dev/null` here to simulate a hook command that hangs.
        let hook = HookBuilder::default()
            .path("tail")
            .args(vec![
                String::from("tail"),
                String::from("-f"),
                String::from("/dev/null"),
            ])
            .timeout(1)
            .build()?;
        let hooks = Some(vec![hook]);
        match run_hooks(
            hooks.as_ref(),
            Some(&default_container.state),
            None,
            None,
            None,
        ) {
            Ok(_) => {
                bail!(
                    "The test expects the hook to error out with timeout. Should not execute cleanly"
                );
            }
            Err(HookError::Timeout) => {}
            Err(err) => {
                bail!(
                    "The test expects the hook to error out with timeout. Got error: {}",
                    err
                );
            }
        };

        Ok(())
    }

    #[test]
    #[serial]
    fn test_run_hook_default_env() -> Result<()> {
        // Test: hook without explicit env uses default_env
        {
            let default_container: Container = Default::default();
            let hook = HookBuilder::default()
                .path("sh")
                .args(vec![
                    String::from("sh"),
                    String::from("-c"),
                    String::from("test \"$TEST_ENV\" = 'default_value'"),
                ])
                .build()?;
            let hooks = Some(vec![hook]);
            let mut default_env = HashMap::new();
            default_env.insert("TEST_ENV".to_string(), "default_value".to_string());
            run_hooks(
                hooks.as_ref(),
                Some(&default_container.state),
                None,
                None,
                Some(&default_env),
            )
            .context("Failed: hook without explicit env should use default_env")?;
        }

        // Test: hook with explicit env takes priority over default_env
        {
            let default_container: Container = Default::default();
            let hook = HookBuilder::default()
                .path("sh")
                .args(vec![
                    String::from("sh"),
                    String::from("-c"),
                    String::from("test \"$TEST_ENV\" = 'explicit_value'"),
                ])
                .env(vec![String::from("TEST_ENV=explicit_value")])
                .build()?;
            let hooks = Some(vec![hook]);
            let mut default_env = HashMap::new();
            default_env.insert("TEST_ENV".to_string(), "default_value".to_string());
            run_hooks(
                hooks.as_ref(),
                Some(&default_container.state),
                None,
                None,
                Some(&default_env),
            )
            .context("Failed: hook with explicit env should ignore default_env")?;
        }

        // Test: hook without explicit env and no default_env gets empty environment
        {
            let default_container: Container = Default::default();
            let hook = HookBuilder::default()
                .path("sh")
                .args(vec![
                    String::from("sh"),
                    String::from("-c"),
                    // Verify that the environment is empty (no TEST_ENV, etc.)
                    String::from("test -z \"$TEST_ENV\""),
                ])
                .build()?;
            let hooks = Some(vec![hook]);
            run_hooks(
                hooks.as_ref(),
                Some(&default_container.state),
                None,
                None,
                None,
            )
            .context("Failed: hook without env and without default_env should have empty env")?;
        }

        Ok(())
    }

    #[test]
    #[serial]
    #[allow(clippy::disallowed_methods)]
    fn test_run_hooks_does_not_deadlock_after_fork() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::time::{Duration, Instant};

        const HOST_ENV: &str = "YOUKI_TEST_HOOK_HOST_ENV";
        unsafe { env::set_var(HOST_ENV, "host") };

        let stop = Arc::new(AtomicBool::new(false));
        let threads: Vec<_> = (0..8)
            .map(|i| {
                let stop = stop.clone();
                thread::spawn(move || {
                    if i % 2 == 0 {
                        while !stop.load(Ordering::Relaxed) {
                            std::hint::black_box(env::vars().count());
                        }
                    } else {
                        let value = "x".repeat(1 << 16);
                        while !stop.load(Ordering::Relaxed) {
                            unsafe { env::set_var(HOST_ENV, &value) };
                        }
                    }
                })
            })
            .collect();

        let container: Container = Default::default();
        let hook = HookBuilder::default()
            .path("/bin/true")
            .build()
            .expect("build hook");
        let hooks = Some(vec![hook]);

        let mut hung = 0;
        let mut failed = 0;
        for _ in 0..20 {
            let pid = unsafe { libc::fork() };
            if pid == 0 {
                let ok =
                    run_hooks(hooks.as_ref(), Some(&container.state), None, None, None).is_ok();
                unsafe { libc::_exit(if ok { 0 } else { 1 }) };
            }
            assert!(pid > 0, "fork failed");

            let deadline = Instant::now() + Duration::from_secs(2);
            let mut status = 0;
            loop {
                if unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) } == pid {
                    if !(libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0) {
                        failed += 1;
                    }
                    break;
                }
                if Instant::now() >= deadline {
                    unsafe {
                        libc::kill(pid, libc::SIGKILL);
                        libc::waitpid(pid, &mut status, 0);
                    }
                    hung += 1;
                    break;
                }
                thread::sleep(Duration::from_millis(1));
            }
        }

        stop.store(true, Ordering::Relaxed);
        for t in threads {
            t.join().unwrap();
        }
        unsafe { env::remove_var(HOST_ENV) };
        assert_eq!(failed, 0, "run_hooks failed in {failed}/20 forked children");
        assert_eq!(
            hung, 0,
            "run_hooks deadlocked on std::env lock in {hung}/20 forked children"
        );
    }

    #[test]
    fn test_candidate_hook_executables_unset_path_uses_glibc_default() -> Result<()> {
        let envs = HashMap::new();
        let candidates = candidate_hook_executables(Path::new("myhook"), &envs)?;
        let as_strs: Vec<&str> = candidates.iter().map(|c| c.to_str().unwrap()).collect();
        assert_eq!(as_strs, vec!["/bin/myhook", "/usr/bin/myhook"]);
        Ok(())
    }

    #[test]
    fn test_run_hooks_path_enoexec_runs_via_sh() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir()?;
        let script = dir.path().join("no_shebang_hook");
        fs::write(&script, "exit 0\n")?;
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755))?;

        let container: Container = Default::default();
        let hook = HookBuilder::default()
            .path("no_shebang_hook")
            .env(vec![format!("PATH={}", dir.path().display())])
            .build()?;
        let hooks = Some(vec![hook]);

        run_hooks(hooks.as_ref(), Some(&container.state), None, None, None)?;
        Ok(())
    }

    #[test]
    #[serial]
    fn test_run_hooks_bypasses_pthread_atfork_handlers() -> Result<()> {
        use std::sync::atomic::{AtomicBool, Ordering};

        static ATFORK_CALLED: AtomicBool = AtomicBool::new(false);
        extern "C" fn prepare() {
            ATFORK_CALLED.store(true, Ordering::SeqCst);
        }

        let rc = unsafe { libc::pthread_atfork(Some(prepare), None, None) };
        assert_eq!(rc, 0, "pthread_atfork registration failed");
        ATFORK_CALLED.store(false, Ordering::SeqCst);

        let container: Container = Default::default();
        let hook = HookBuilder::default().path("/bin/true").build()?;
        let hooks = Some(vec![hook]);
        run_hooks(hooks.as_ref(), Some(&container.state), None, None, None)?;

        assert!(
            !ATFORK_CALLED.load(Ordering::SeqCst),
            "hook spawning invoked pthread_atfork handler"
        );
        Ok(())
    }

    #[test]
    fn test_run_hooks_path_skips_non_executable_and_directory() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;

        let dir1 = tempfile::tempdir()?;
        let dir2 = tempfile::tempdir()?;
        let dir3 = tempfile::tempdir()?;

        // Non-executable file in dir1 and directory in dir2 should not mask dir3.
        let non_exec = dir1.path().join("myhook");
        fs::write(&non_exec, "#!/bin/sh\nexit 42\n")?;
        fs::set_permissions(&non_exec, fs::Permissions::from_mode(0o644))?;

        let sub_dir = dir2.path().join("myhook");
        fs::create_dir(&sub_dir)?;

        let real_exec = dir3.path().join("myhook");
        fs::write(&real_exec, "#!/bin/sh\nexit 0\n")?;
        fs::set_permissions(&real_exec, fs::Permissions::from_mode(0o755))?;

        let path_val = format!(
            "{}:{}:{}",
            dir1.path().display(),
            dir2.path().display(),
            dir3.path().display()
        );
        let hook = HookBuilder::default()
            .path("myhook")
            .env(vec![format!("PATH={path_val}")])
            .build()
            .unwrap();
        let state = Container::default().state;

        run_hooks(Some(&vec![hook]), Some(&state), None, None, None)
            .context("expected later executable in PATH to run")?;
        Ok(())
    }

    #[test]
    fn test_run_hooks_path_exhaustion_does_not_run_cwd_helper() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;

        let trusted = tempfile::tempdir()?;
        let workdir = tempfile::tempdir()?;

        let cwd_helper = workdir.path().join("missing-helper");
        fs::write(&cwd_helper, "#!/bin/sh\nexit 0\n")?;
        fs::set_permissions(&cwd_helper, fs::Permissions::from_mode(0o755))?;

        let hook = HookBuilder::default()
            .path("missing-helper")
            .env(vec![format!("PATH={}", trusted.path().display())])
            .build()
            .unwrap();
        let state = Container::default().state;

        let res = run_hooks(
            Some(&vec![hook]),
            Some(&state),
            Some(workdir.path()),
            None,
            None,
        );
        assert!(
            matches!(res, Err(HookError::CommandExecute(_))),
            "expected CommandExecute error when PATH does not contain cwd, got {res:?}"
        );
        Ok(())
    }

    #[test]
    fn test_run_hooks_empty_path_component_uses_cwd() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;

        let trusted = tempfile::tempdir()?;
        let workdir = tempfile::tempdir()?;

        let cwd_helper = workdir.path().join("cwd-helper");
        fs::write(&cwd_helper, "#!/bin/sh\nexit 0\n")?;
        fs::set_permissions(&cwd_helper, fs::Permissions::from_mode(0o755))?;

        // Leading ':' means empty PATH component (cwd) is searched first.
        let hook = HookBuilder::default()
            .path("cwd-helper")
            .env(vec![format!("PATH=:{}", trusted.path().display())])
            .build()
            .unwrap();
        let state = Container::default().state;

        run_hooks(
            Some(&vec![hook]),
            Some(&state),
            Some(workdir.path()),
            None,
            None,
        )
        .context("expected empty PATH component to resolve against hook cwd")?;
        Ok(())
    }

    #[test]
    fn test_run_hooks_restores_sigpipe_default() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir()?;
        let script = dir.path().join("check_sigpipe.sh");
        // Verify SIGPIPE is not ignored (SigIgn bit for signal 13 is 0x1000).
        fs::write(
            &script,
            "#!/bin/sh\nline=$(grep ^SigIgn: /proc/self/status)\nhex=${line#SigIgn:}\nhex=$(echo $hex)\n[ $((0x$hex & 0x1000)) -eq 0 ]\n",
        )?;
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755))?;

        let hook = HookBuilder::default()
            .path(&script)
            .env(vec!["PATH=/usr/bin:/bin".to_string()])
            .build()
            .unwrap();
        let state = Container::default().state;

        run_hooks(Some(&vec![hook]), Some(&state), None, None, None)
            .context("expected SIGPIPE to be restored to SIG_DFL for hook process")?;
        Ok(())
    }
}
