//! Remove the inherited environment in the intermediate process.

use pathrs::flags::OpenFlags;
use pathrs::procfs::{ProcfsBase, ProcfsHandle};
use procfs::process::Stat;
use procfs::{FromRead, ProcError};

use super::container_intermediate_process::IntermediateProcessError;

/// Detach libc's environment and wipe the original strings that Linux exposes
/// through /proc/<pid>/environ. The two can differ after setenv or putenv.
/// Storage supplied by an embedder outside the initial range is not ours to wipe.
///
/// # Safety
///
/// The caller must be a single-threaded child with its own address space. The
/// initial environment range must still be writable and no longer in use.
pub(super) unsafe fn erase() -> Result<(), IntermediateProcessError> {
    // The range is written to below, so it has to come from the real procfs.
    let stat = Stat::from_read(ProcfsHandle::new()?.open(
        ProcfsBase::ProcSelf,
        "stat",
        OpenFlags::O_RDONLY | OpenFlags::O_CLOEXEC,
    )?)?;
    let (Some(start), Some(end)) = (stat.env_start, stat.env_end) else {
        return Err(ProcError::Other(
            "no env range in /proc/self/stat (kernel older than 3.5)".into(),
        )
        .into());
    };
    if start == 0 || end < start {
        return Err(ProcError::Other("invalid env range in /proc/self/stat".into()).into());
    }

    // Like Executor::setup_envs, replace environ directly. clearenv can
    // acquire a lock held by another thread in the parent at clone time.
    unsafe extern "C" {
        static mut environ: *mut *mut libc::c_char;
    }
    // SAFETY: the caller has exclusive access and the range is from procfs.
    unsafe {
        environ = std::ptr::null_mut();
        libc::explicit_bzero(start as *mut libc::c_void, (end - start) as usize);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use nix::mount::{MsFlags, mount};
    use nix::sched::{CloneFlags, unshare};
    use nix::unistd::{getegid, geteuid};

    use super::*;
    use crate::test_utils::test_in_child_process;

    #[test]
    #[allow(clippy::disallowed_methods)]
    fn test_erase_host_env() {
        test_in_child_process(|| {
            let read_environ = || std::fs::read("/proc/self/environ").unwrap();
            let before = read_environ();
            assert!(before.iter().any(|b| *b != 0));

            // A variable added after exec is visible to libc but outside the
            // kernel's initial range. Neither source should supply variables.
            unsafe { std::env::set_var("YOUKI_TEST_HOST_ENV", "added") };
            assert!(std::env::var_os("YOUKI_TEST_HOST_ENV").is_some());
            unsafe { erase().unwrap() };

            let after = read_environ();
            assert_eq!(after.len(), before.len());
            assert!(after.iter().all(|&byte| byte == 0));
            assert_eq!(std::env::vars_os().count(), 0);
            Ok(())
        })
        .unwrap();
    }

    /// The range from `/proc/self/stat` is written to, so it must not come from a fake `/proc`.
    #[test]
    fn test_fake_proc_cannot_choose_what_is_erased() {
        test_in_child_process(|| {
            // Everything but the range is real: env_start and env_end are fields 50 and 51, and
            // the fields after the name start with the third.
            let canary = [1u8; 64];
            let stat = std::fs::read_to_string("/proc/self/stat").unwrap();
            let (name, fields) = stat.rsplit_once(") ").unwrap();
            let mut fields: Vec<String> = fields.split_whitespace().map(String::from).collect();
            fields[47] = (canary.as_ptr() as usize).to_string();
            fields[48] = (canary.as_ptr() as usize + canary.len()).to_string();

            let (uid, gid) = (geteuid(), getegid());
            unshare(CloneFlags::CLONE_NEWUSER | CloneFlags::CLONE_NEWNS).unwrap();
            std::fs::write("/proc/self/setgroups", "deny").unwrap();
            std::fs::write("/proc/self/uid_map", format!("0 {uid} 1")).unwrap();
            std::fs::write("/proc/self/gid_map", format!("0 {gid} 1")).unwrap();
            mount(
                None::<&str>,
                "/proc",
                Some("tmpfs"),
                MsFlags::empty(),
                None::<&str>,
            )
            .unwrap();
            std::fs::create_dir("/proc/1").unwrap();
            std::os::unix::fs::symlink("1", "/proc/self").unwrap();
            std::fs::write("/proc/self/stat", format!("{name}) {}", fields.join(" "))).unwrap();

            // Failing is fine, and so is finding the real range.
            let _ = unsafe { erase() };
            assert!(
                std::hint::black_box(&canary).iter().all(|b| *b == 1),
                "erased the range of the fake /proc"
            );
            Ok(())
        })
        .unwrap();
    }
}
