//! Keeps the environment youki was started with away from the container.
//!
//! The kernel shows that environment in `/proc/<pid>/environ` until the process executes
//! something else, and reads it from the initial stack, whatever `environ` points to. The init
//! process does not execute anything before the payload, and code of the container can read the
//! init process before that, so the strings have to be gone before init is created.

use std::ffi::CStr;

use procfs::process::Process;
use procfs::{ProcError, ProcResult};

/// The host environment, copied off the initial stack.
///
/// Only the strings this copy allocated may be erased. A string that an embedder put into
/// `environ` itself is left alone.
pub struct MovedEnv {
    copies: Vec<*mut libc::c_char>,
}

/// Copies the environment off the initial stack. `environ` still has every variable, so later
/// code (the cgroup manager reads `DBUS_SESSION_BUS_ADDRESS`, `PATH` and `XDG_RUNTIME_DIR`) keeps
/// working, but `/proc/<pid>/environ` is empty.
///
/// # Safety
///
/// The process has to be single threaded and must not share its memory with another one.
pub unsafe fn move_to_heap() -> ProcResult<MovedEnv> {
    // The libc crate only declares `environ` for glibc.
    unsafe extern "C" {
        static mut environ: *mut *mut libc::c_char;
    }

    let stat = Process::myself()?.stat()?;
    let (Some(start), Some(end)) = (stat.env_start, stat.env_end) else {
        return Err(ProcError::Other(
            "no env range in /proc/self/stat (kernel older than 3.5)".into(),
        ));
    };
    if start == 0 || end < start {
        return Err(ProcError::Other(
            "invalid env range in /proc/self/stat".into(),
        ));
    }

    unsafe {
        let mut copies = Vec::new();
        let mut entry = environ;
        while !entry.is_null() && !(*entry).is_null() {
            // `environ` has to stay valid for the rest of the process's life, so the copies and
            // the array are leaked on purpose.
            copies.push(CStr::from_ptr(*entry).to_owned().into_raw());
            entry = entry.add(1);
        }
        let new_environ: Vec<*mut libc::c_char> = copies
            .iter()
            .copied()
            .chain(std::iter::once(std::ptr::null_mut()))
            .collect();
        environ = new_environ.leak().as_mut_ptr();
        libc::explicit_bzero(start as *mut libc::c_void, (end - start) as usize);
        Ok(MovedEnv { copies })
    }
}

impl MovedEnv {
    /// Erases every copied variable except `LISTEN_FDS`, which the init process reads later.
    ///
    /// Call this after the last reader of the host environment and before entering a namespace
    /// of the container or creating the init process. The init process then does not inherit
    /// these copies, so a `createContainer` hook cannot read them from its memory. Values that
    /// were copied elsewhere before, e.g. by an embedder, are not erased.
    ///
    /// # Safety
    ///
    /// The process has to be single threaded, and nothing else may use the copied strings.
    pub unsafe fn erase_unneeded(self) {
        unsafe extern "C" {
            static mut environ: *mut *mut libc::c_char;
        }

        unsafe {
            let mut kept = Vec::new();
            for copy in &self.copies {
                let var = CStr::from_ptr(*copy);
                if var.to_bytes().starts_with(b"LISTEN_FDS=") {
                    kept.push(*copy);
                } else {
                    libc::explicit_bzero((*copy).cast(), var.to_bytes().len());
                }
            }
            kept.push(std::ptr::null_mut());
            environ = kept.leak().as_mut_ptr();
        }
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::CStr;

    use super::*;
    use crate::test_utils::test_in_child_process;

    #[test]
    #[allow(clippy::disallowed_methods)]
    fn test_host_env_is_erased_before_init_would_see_it() {
        test_in_child_process(|| {
            let read_environ = || std::fs::read("/proc/self/environ").unwrap();
            assert!(read_environ().iter().any(|b| *b != 0));

            // Added on the heap, like a variable set before youki forks. It has to survive.
            unsafe { std::env::set_var("LISTEN_FDS", "1") };
            let before = std::env::vars().count();
            assert!(std::env::var_os("PATH").is_some());

            let moved = unsafe { move_to_heap().unwrap() };
            // The kernel's file is the stack, so it is empty even though `environ` still works.
            assert!(read_environ().iter().all(|b| *b == 0));
            assert_eq!(std::env::vars().count(), before);
            assert!(std::env::var_os("PATH").is_some());

            let path_copy = moved
                .copies
                .iter()
                .copied()
                .find(|p| unsafe { CStr::from_ptr(*p).to_bytes().starts_with(b"PATH=") })
                .expect("PATH was in the environment");
            let path_len = unsafe { CStr::from_ptr(path_copy).to_bytes().len() };

            unsafe { moved.erase_unneeded() };

            assert!(read_environ().iter().all(|b| *b == 0));
            let left: Vec<String> = std::env::vars().map(|(key, _)| key).collect();
            assert!(
                left == ["LISTEN_FDS".to_string()],
                "expected only LISTEN_FDS, found {} variables",
                left.len()
            );
            assert_eq!(std::env::var("LISTEN_FDS").as_deref(), Ok("1"));
            // The heap copy is what a reader of init's memory would find. Every byte of it has
            // to be gone, not only the first or only the stack.
            let path_copy = unsafe { std::slice::from_raw_parts(path_copy, path_len) };
            assert!(
                path_copy.iter().all(|b| *b == 0),
                "PATH copy was still readable"
            );
            Ok(())
        })
        .unwrap();
    }
}
