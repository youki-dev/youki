use std::ffi::CString;
use std::fs::Metadata;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use caps::{CapSet, Capability};
use nix::errno::Errno;
use nix::fcntl::{AT_FDCWD, AtFlags};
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
            let name = args.first().ok_or_else(|| {
                ExecutorValidationError::ArgValidationError("process args cannot be empty".into())
            })?;
            let env = proc.env().as_deref().unwrap_or_default();
            let path = get_executable_path(name, env)?;
            tracing::debug!(executable = ?path, "found executable in executor");
        }

        Ok(())
    }
}

pub fn get_executor() -> Box<dyn Executor> {
    Box::new(DefaultExecutor {})
}

fn get_executable_path(name: &str, env: &[String]) -> Result<PathBuf, ExecutorValidationError> {
    // Docker matches runc's error text to distinguish a missing command (127)
    // from one that cannot be executed (126).
    let exec_error = |reason: &str| {
        ExecutorValidationError::ArgValidationError(format!("exec: {name:?}: {reason}"))
    };
    if name.contains('/') {
        let path = PathBuf::from(name);
        return match is_executable(&path) {
            Ok(true) => Ok(path),
            Ok(false) => Err(exec_error("permission denied")),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                Err(exec_error("no such file or directory"))
            }
            Err(err) => Err(exec_error(&err.to_string())),
        };
    }

    // If PATH is set more than once, the container gets the last one.
    let last_path = env.iter().rev().find_map(|var| var.strip_prefix("PATH="));
    let Some(path_var) = last_path else {
        tracing::error!("PATH environment variable is not set");
        return Err(ExecutorValidationError::ArgValidationError(
            "PATH environment variable is not set".into(),
        ));
    };
    for path in path_var.split(':') {
        let potential_path = PathBuf::from(path).join(name);
        // Skip candidates we cannot run, as execvp and runc's exec.LookPath do.
        if is_executable(&potential_path).unwrap_or(false) {
            return Ok(potential_path);
        }
    }
    Err(exec_error("executable file not found in $PATH"))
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

    use oci_spec::runtime::{ProcessBuilder, SpecBuilder};
    use serial_test::serial;

    use super::*;
    use crate::test_utils::test_in_child_process;
    use crate::workload::sort_environ;

    #[test]
    fn test_validate_without_path() {
        let executor = get_executor();
        let validate = |args| {
            let mut spec = Spec::default();
            let process = spec.process_mut().as_mut().unwrap();
            process.set_args(Some(args)).set_env(None);
            executor.validate(&spec)
        };

        validate(vec!["/bin/sh".into()]).unwrap();
        let err = validate(vec!["sh".into()]).unwrap_err();
        assert_eq!(err.to_string(), "PATH environment variable is not set");
        assert!(validate(vec![]).is_err());
    }

    #[test]
    fn test_get_executable_path() {
        for name in ["/usr/bin/sh", "sh"] {
            assert_eq!(
                get_executable_path(name, &["PATH=/usr/bin:/bin".into()]).unwrap(),
                Path::new("/usr/bin/sh")
            );
        }
    }

    #[test]
    fn test_docker_exec_errors() {
        let tmp = tempfile::tempdir().unwrap();
        let env = [format!("PATH={}", tmp.path().display())];
        let missing = tmp.path().join("missing");
        let denied = tmp.path().join("denied");
        std::fs::File::create(&denied).unwrap();

        for (name, expected) in [
            ("missing", "executable file not found in $PATH"),
            (missing.to_str().unwrap(), "no such file or directory"),
            (denied.to_str().unwrap(), "permission denied"),
        ] {
            let err = get_executable_path(name, &env).unwrap_err().to_string();
            assert!(err.contains(expected), "{err}");
        }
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
        let env = [format!(
            "PATH={}:{}",
            tmp.path().join("a").display(),
            tmp.path().join("b").display()
        )];
        assert_eq!(
            get_executable_path("cmd", &env).unwrap(),
            tmp.path().join("b").join("cmd")
        );
        let err = get_executable_path("./cmd", &env).unwrap_err();
        assert!(
            err.to_string().contains("no such file or directory"),
            "{err}"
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
    fn test_validate_uses_last_path() {
        let validate = |env: &[&str]| {
            let process = ProcessBuilder::default()
                .args(vec!["sh".to_owned()])
                .env(env.iter().map(|e| e.to_string()).collect::<Vec<_>>())
                .build()
                .unwrap();
            let spec = SpecBuilder::default().process(process).build().unwrap();
            get_executor().validate(&spec)
        };

        assert!(validate(&["PATH=/non-existent", "PATH=/usr/bin:/bin"]).is_ok());
        assert!(validate(&["PATH=/usr/bin:/bin", "PATH=/non-existent"]).is_err());
        assert!(validate(&["FOO=bar"]).is_err());
    }

    #[test]
    #[serial]
    fn test_sort_environ() -> anyhow::Result<()> {
        let env = |key: &str, value: &str| (key.to_owned(), value.to_owned());
        let envs = [
            env("TERM", "vt100"),
            env("NEW_LINE", "\n"),
            env("PATH", "/usr/bin:/bin"),
            env("TERM", "xterm"),
            env("EMPTY", ""),
            env("A", "x=y"),
            env("HOME", "/root"),
        ];
        let mut unsorted: HashMap<_, _> = envs.iter().cloned().collect();
        unsorted.extend([env("NOT_IN_SPEC", "1")]);
        let expected = [
            env("NEW_LINE", "\n"),
            env("PATH", "/usr/bin:/bin"),
            env("TERM", "xterm"),
            env("EMPTY", ""),
            env("A", "x=y"),
            env("HOME", "/root"),
            env("NOT_IN_SPEC", "1"),
        ];

        // Tests that aren't serial may read the environment at the same time,
        // so change it in a child process, which has only one thread.
        test_in_child_process(|| {
            // The order of a HashMap differs between instances, so repeat this.
            for _ in 0..10 {
                get_executor()
                    .setup_envs(unsorted.iter().map(|(k, v)| env(k, v)).collect())
                    .map_err(|err| err.to_string())?;
                unsafe { sort_environ(&envs) };

                let actual: Vec<_> = env::vars().collect();
                if actual != expected {
                    return Err(format!("unexpected environment: {actual:?}").into());
                }
            }
            Ok(())
        })?;

        Ok(())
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
