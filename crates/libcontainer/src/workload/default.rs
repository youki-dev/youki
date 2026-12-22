use std::ffi::CString;
use std::fs::Metadata;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use caps::{CapSet, Capability};
use nix::errno::Errno;
use nix::fcntl::{AT_FDCWD, AtFlags};
use nix::sys::signal::{SigHandler, Signal, signal};
use nix::unistd::{self, AccessFlags, Gid};
use oci_spec::runtime::Spec;

use super::{Executor, ExecutorError, ExecutorValidationError};

#[derive(Clone)]
pub struct DefaultExecutor {}

impl Executor for DefaultExecutor {
    fn exec(&self, spec: &Spec) -> Result<(), ExecutorError> {
        tracing::debug!("executing workload with default handler");
        let args = spec
            .process()
            .as_ref()
            .and_then(|p| p.args().as_ref())
            .ok_or_else(|| {
                tracing::error!("no arguments provided to execute");
                ExecutorError::InvalidArg
            })?;

        let executable = args[0].as_str();
        let cstring_path = CString::new(executable.as_bytes()).map_err(|err| {
            tracing::error!("failed to convert path {executable:?} to cstring: {}", err,);
            ExecutorError::InvalidArg
        })?;
        let a: Vec<CString> = args
            .iter()
            .map(|s| CString::new(s.as_bytes()).unwrap_or_default())
            .collect();

        // The Rust runtime ignores SIGPIPE, and an ignored signal stays ignored
        // across execve(2). Restore the default action, as
        // std::process::Command does, so that the payload does not inherit it.
        // SAFETY: SIG_DFL does not install a handler function.
        if let Err(err) = unsafe { signal(Signal::SIGPIPE, SigHandler::SigDfl) } {
            tracing::warn!(?err, "failed to restore the default action of SIGPIPE");
        }

        unistd::execvp(&cstring_path, &a).map_err(|err| {
            tracing::error!(?err, filename = ?cstring_path, args = ?a, "failed to execvp");
            ExecutorError::Execution(
                format!(
                    "error '{}' executing '{:?}' with args '{:?}'",
                    err, cstring_path, a
                )
                .into(),
            )
        })?;

        // After execvp is called, the process is replaced with the container
        // payload through execvp, so it should never reach here.
        unreachable!();
    }

    fn validate(&self, spec: &Spec) -> Result<(), ExecutorValidationError> {
        let proc = spec
            .process()
            .as_ref()
            .ok_or(ExecutorValidationError::ArgValidationError(
                "spec did not contain process".into(),
            ))?;

        if let Some(args) = proc.args() {
            let envs: Vec<String> = proc.env().as_ref().unwrap_or(&vec![]).clone();
            let path_vars: Vec<&String> = envs.iter().filter(|&e| e.starts_with("PATH=")).collect();
            if path_vars.is_empty() {
                tracing::error!("PATH environment variable is not set");
                Err(ExecutorValidationError::ArgValidationError(
                    "PATH environment variable is not set".into(),
                ))?;
            }
            let path_var = path_vars[0].trim_start_matches("PATH=");
            match get_executable_path(&args[0], path_var) {
                None => {
                    tracing::error!(
                        executable = ?args[0],
                        "executable for container process not found in PATH",
                    );
                    Err(ExecutorValidationError::ArgValidationError(format!(
                        "executable '{}' not found in $PATH",
                        args[0]
                    )))?;
                }
                Some(path) => match is_executable(&path) {
                    Ok(true) => {
                        tracing::debug!(executable = ?path, "found executable in executor");
                    }
                    Ok(false) => {
                        tracing::error!(
                            executable = ?path,
                            "executable does not have the correct permission set",
                        );
                        Err(ExecutorValidationError::ArgValidationError(format!(
                            "executable '{}' at path '{:?}' does not have correct permissions",
                            args[0], path
                        )))?;
                    }
                    Err(err) => {
                        tracing::error!(
                            executable = ?path,
                            ?err,
                            "failed to check permissions for executable",
                        );
                        Err(ExecutorValidationError::ArgValidationError(format!(
                            "failed to check permissions for executable '{}' at path '{:?}' : {}",
                            args[0], path, err
                        )))?;
                    }
                },
            }
        }

        Ok(())
    }
}

pub fn get_executor() -> Box<dyn Executor> {
    Box::new(DefaultExecutor {})
}

fn get_executable_path(name: &str, path_var: &str) -> Option<PathBuf> {
    // if path has / in it, we have to assume absolute path, as per runc impl
    if name.contains('/') && PathBuf::from(name).exists() {
        return Some(PathBuf::from(name));
    }
    for path in path_var.split(':') {
        let potential_path = PathBuf::from(path).join(name);
        // Skip candidates we cannot run, as execvp and runc's exec.LookPath do.
        if is_executable(&potential_path).unwrap_or(false) {
            return Some(potential_path);
        }
    }
    None
}

fn is_executable(path: &Path) -> std::result::Result<bool, std::io::Error> {
    let metadata = path.metadata()?;
    // Directories have the execute bit too, so only regular files count.
    if !metadata.is_file() {
        return Ok(false);
    }
    // Ask the kernel like runc's exec.LookPath does, so that noexec mounts and
    // other checks that the mode bits cannot show also count.
    match unistd::faccessat(AT_FDCWD, path, AccessFlags::X_OK, AtFlags::AT_EACCESS) {
        Ok(()) => Ok(true),
        Err(Errno::EACCES) => Ok(false),
        // faccessat2 is missing, or blocked by an old seccomp profile.
        Err(Errno::ENOSYS | Errno::EPERM) => Ok(is_executable_by_mode(&metadata)),
        Err(err) => Err(err.into()),
    }
}

// Same check as Go's Faccessat fallback, which runc uses.
// https://github.com/golang/go/blob/go1.26.10/src/syscall/syscall_linux.go#L192-L240
fn is_executable_by_mode(metadata: &Metadata) -> bool {
    let mode = metadata.mode();
    let euid = unistd::geteuid();
    // Go treats a failed capget or getgroups as false, so do the same.
    let dac_override =
        caps::has_cap(None, CapSet::Effective, Capability::CAP_DAC_OVERRIDE).unwrap_or(false);
    if euid.is_root() || dac_override {
        return mode & 0o111 != 0;
    }
    let file_gid = Gid::from_raw(metadata.gid());
    let bit = if metadata.uid() == euid.as_raw() {
        0o100
    } else if file_gid == unistd::getegid()
        || unistd::getgroups().is_ok_and(|groups| groups.contains(&file_gid))
    {
        0o010
    } else {
        0o001
    };
    mode & bit != 0
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};
    use std::{env, thread};

    use serial_test::serial;

    use super::*;

    #[test]
    fn test_get_executable_path() {
        let non_existing_abs_path = "/some/non/existent/absolute/path";
        let existing_abs_path = "/usr/bin/sh";
        let existing_binary = "sh";
        let non_existing_binary = "non-existent";
        let path_value = "/usr/bin:/bin";

        assert_eq!(
            get_executable_path(existing_abs_path, path_value),
            Some(PathBuf::from(existing_abs_path))
        );
        assert_eq!(get_executable_path(non_existing_abs_path, path_value), None);

        assert_eq!(
            get_executable_path(existing_binary, path_value),
            Some(PathBuf::from("/usr/bin/sh"))
        );

        assert_eq!(get_executable_path(non_existing_binary, path_value), None);
    }

    #[test]
    fn test_get_executable_path_skips_non_executable() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().expect("create temp directory for test");
        for (dir, mode) in [("a", 0o644), ("b", 0o755)] {
            let path = tmp.path().join(dir).join("cmd");
            std::fs::create_dir(path.parent().unwrap()).unwrap();
            std::fs::File::create(&path).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        }
        let path_var = format!(
            "{}:{}",
            tmp.path().join("a").display(),
            tmp.path().join("b").display()
        );
        assert_eq!(
            get_executable_path("cmd", &path_var),
            Some(tmp.path().join("b").join("cmd"))
        );
    }

    #[test]
    fn test_is_executable() {
        let tmp = tempfile::tempdir().expect("create temp directory for test");
        let executable_path = PathBuf::from("/bin/sh");
        let directory_path = tmp.path();
        let non_executable_path = directory_path.join("non_executable_file");
        let non_existent_path = PathBuf::from("/some/non/existent/path");

        std::fs::File::create(non_executable_path.as_path()).unwrap();

        assert!(is_executable(&non_existent_path).is_err());
        assert!(is_executable(&executable_path).unwrap());
        assert!(!is_executable(&non_executable_path).unwrap());
        assert!(!is_executable(directory_path).unwrap());
    }

    #[test]
    fn test_is_executable_mode_bits() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().expect("create temp directory for test");
        let path = tmp.path().join("file");
        std::fs::File::create(&path).unwrap();
        // The test owns the file. Root runs any file with an execute bit,
        // while a non-root owner needs the owner bit.
        let root = unistd::geteuid().is_root();
        for (mode, want) in [
            (0o700, true),
            (0o750, true),
            (0o754, true),
            (0o644, false),
            (0o070, root),
            (0o007, root),
        ] {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
            assert_eq!(is_executable(&path).unwrap(), want, "mode {mode:o}");
            // The fallback runs only when faccessat2 is blocked, so call it directly.
            let metadata = path.metadata().unwrap();
            assert_eq!(
                is_executable_by_mode(&metadata),
                want,
                "fallback, mode {mode:o}"
            );
        }
    }

    #[test]
    #[serial]
    #[allow(clippy::disallowed_methods)]
    fn test_executor_set_envs() {
        // Store original environment variables to restore later
        let original_envs: HashMap<String, String> = env::vars().collect();

        // Test setting environment variables
        {
            let executor = get_executor();
            let envs = HashMap::from([
                ("FOO".to_owned(), "hoge".to_owned()),
                ("BAR".to_owned(), "fuga".to_owned()),
                ("BAZ".to_owned(), "piyo".to_owned()),
            ]);
            assert!(executor.setup_envs(envs).is_ok());

            // Check if the environment variables are set correctly
            let current_envs = std::env::vars().collect::<HashMap<String, String>>();
            assert_eq!(current_envs.get("FOO").unwrap(), "hoge");
            assert_eq!(current_envs.get("BAR").unwrap(), "fuga");
            assert_eq!(current_envs.get("BAZ").unwrap(), "piyo");
            // No other environment variables should be set
            assert_eq!(current_envs.len(), 3);
        }

        // Restore original environment variables
        original_envs.iter().for_each(|(key, value)| {
            unsafe { env::set_var(key, value) };
        });
    }

    // `setup_envs` runs in a forked child, where only the forking thread
    // survives. It must not wait on a lock that another thread of the parent
    // process held when the fork happened, such as the ones `std::env` and
    // libc take while reading or modifying the environment.
    #[test]
    #[serial]
    #[allow(clippy::disallowed_methods)]
    fn test_executor_set_envs_does_not_deadlock_after_fork() {
        const HOST_ENV: &str = "YOUKI_TEST_HOST_ENV";
        unsafe { env::set_var(HOST_ENV, "host") };

        // Half of the threads keep reading the environment, the other half
        // keep overwriting a variable. The value is long so that glibc spends
        // most of `setenv` holding its own lock.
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

        let executor = get_executor();
        let mut hung = 0;
        let mut failed = 0;
        for _ in 0..20 {
            let envs = HashMap::from([("FOO".to_owned(), "bar".to_owned())]);
            let pid = unsafe { libc::fork() };
            if pid == 0 {
                let ok = executor.setup_envs(envs).is_ok()
                    && unsafe { !libc::getenv(c"FOO".as_ptr()).is_null() }
                    && unsafe { libc::getenv(c"YOUKI_TEST_HOST_ENV".as_ptr()).is_null() };
                unsafe { libc::_exit(if ok { 0 } else { 1 }) };
            }
            assert!(pid > 0, "fork failed");

            let deadline = Instant::now() + Duration::from_secs(5);
            let mut status = 0;
            loop {
                if unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) } == pid {
                    if !(libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0) {
                        failed += 1;
                    }
                    break;
                }
                if Instant::now() > deadline {
                    hung += 1;
                    unsafe {
                        libc::kill(pid, libc::SIGKILL);
                        libc::waitpid(pid, &mut status, 0);
                    }
                    break;
                }
                thread::sleep(Duration::from_millis(5));
            }
        }

        stop.store(true, Ordering::Relaxed);
        for handle in threads {
            handle.join().unwrap();
        }
        unsafe { env::remove_var(HOST_ENV) };

        assert_eq!(hung, 0, "setup_envs blocked in the forked child");
        assert_eq!(failed, 0, "setup_envs did not reset the environment");
    }

    #[test]
    #[serial]
    fn test_executor_set_envs_rejects_invalid_envs() {
        let executor = get_executor();
        let original_envs: HashMap<String, String> = env::vars().collect();

        // Invalid entries are rejected before the environment is touched.
        for (key, value) in [
            ("KEY\0NAME", "bar"),
            ("KEY", "va\0lue"),
            ("", "bar"),
            ("KEY=NAME", "bar"),
        ] {
            let envs = HashMap::from([
                ("VALID".to_owned(), "yes".to_owned()),
                (key.to_owned(), value.to_owned()),
            ]);
            assert!(executor.setup_envs(envs).is_err(), "{key:?}={value:?}");
            assert_eq!(env::vars().collect::<HashMap<_, _>>(), original_envs);
        }
    }
}
