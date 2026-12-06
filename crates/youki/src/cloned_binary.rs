//! Protection of the youki binary against CVE-2019-5736.
//!
//! A process in the container can open `/proc/<pid>/exe` of a youki process
//! that joins the container and overwrite youki's binary on the host. To
//! prevent it, youki re-executes itself from a copy of the binary that can't be
//! written, before it starts any process in the container:
//!
//! 1. A read-only bind mount of `/proc/self/exe`, made with `open_tree(2)` and
//!    `mount_setattr(2)`. Nothing is copied. The mount is never attached to a
//!    mount namespace, and the kernel detaches it from its anonymous namespace
//!    when the last fd to it is closed, here by `O_CLOEXEC` at the execve.
//!    From then on no one can make it writable again: `mount_setattr(2)`,
//!    remounting, cloning or moving it fail with EINVAL. The fd must therefore
//!    never outlive the execve.
//! 2. When that fails (the kernel is older than 5.12, or youki has no
//!    CAP_SYS_ADMIN, as in rootless mode), a sealed memfd copy of the binary.
//!
//! crun does the same, see src/libcrun/cloned_binary.c.
//!
//! Ref: https://github.com/opencontainers/runc/commit/0a8e4117e7f715d5fbeef398405813ce8e88558b
//! Ref: https://github.com/lxc/lxc/commit/6400238d08cdf1ca20d49bafb85f4e224348bf9d

use std::ffi::{CString, OsString};
use std::fs::File;
use std::os::fd::{AsFd, AsRawFd};
use std::os::unix::ffi::OsStringExt;
use std::path::Path;

use anyhow::{Context, Result};
use libcontainer::syscall::linux::{AT_EMPTY_PATH, MOUNT_ATTR_RDONLY, MountAttr};
use libcontainer::syscall::syscall::create_syscall;
use liboci_cli::{CommonCmd, StandardCmd};
use nix::fcntl::AtFlags;
use nix::libc;
use nix::sys::statvfs::{FsFlags, fstatvfs};
use nix::unistd::execveat;

use crate::YoukiSubCommand;

const SELF_EXE: &str = "/proc/self/exe";

/// Whether the subcommand starts a process inside the container. Only those
/// processes can be reached from the container, so the other subcommands
/// don't pay for the re-execution.
pub fn is_needed(subcmd: Option<&YoukiSubCommand>) -> bool {
    match subcmd {
        Some(YoukiSubCommand::Standard(cmd)) => matches!(**cmd, StandardCmd::Create(_)),
        Some(YoukiSubCommand::Common(cmd)) => {
            matches!(**cmd, CommonCmd::Run(_) | CommonCmd::Exec(_))
        }
        _ => false,
    }
}

/// Re-executes youki from a binary that can't be written, unless it already
/// runs from one. Returns only when youki runs from such a binary.
pub fn ensure() -> Result<()> {
    let exe = File::open(SELF_EXE).with_context(|| format!("failed to open {SELF_EXE}"))?;
    if is_read_only(&exe) || pentacle::is_sealed() {
        return Ok(());
    }
    drop(exe);

    // Returns only on failure: fall back to the memfd copy.
    let _ = reexec_from_read_only_mount();
    pentacle::ensure_sealed().context("failed to seal /proc/self/exe")
}

/// Whether the file is on a read-only mount: the bind mount made by
/// [`reexec_from_read_only_mount`], or a read-only filesystem.
fn is_read_only(file: &impl AsFd) -> bool {
    fstatvfs(file).is_ok_and(|stat| stat.flags().contains(FsFlags::ST_RDONLY))
}

fn reexec_from_read_only_mount() -> Result<()> {
    let syscall = create_syscall();
    let mount = syscall.open_tree(
        libc::AT_FDCWD,
        Some(SELF_EXE),
        libc::OPEN_TREE_CLONE | libc::OPEN_TREE_CLOEXEC,
    )?;
    let attr = MountAttr {
        attr_set: MOUNT_ATTR_RDONLY,
        attr_clr: 0,
        propagation: libc::MS_PRIVATE,
        userns_fd: 0,
    };
    syscall.mount_setattr(
        mount.as_fd(),
        Path::new(""),
        AT_EMPTY_PATH,
        &attr,
        std::mem::size_of::<MountAttr>(),
    )?;
    // The re-executed youki checks the same mount, so it would exec again
    // forever if the mount didn't look read-only.
    anyhow::ensure!(
        is_read_only(&mount),
        "bind mount of {SELF_EXE} (fd {}) is not read-only",
        mount.as_raw_fd()
    );

    let args = std::env::args_os()
        .map(to_cstring)
        .collect::<Result<Vec<_>>>()?;
    let env = std::env::vars_os()
        .map(|(key, value)| {
            let mut pair = key;
            pair.push("=");
            pair.push(value);
            to_cstring(pair)
        })
        .collect::<Result<Vec<_>>>()?;
    match execveat(&mount, c"", &args, &env, AtFlags::AT_EMPTY_PATH)? {}
}

fn to_cstring(s: OsString) -> Result<CString> {
    Ok(CString::new(s.into_vec())?)
}

#[cfg(test)]
mod tests {
    use clap::Parser;

    use super::*;
    use crate::Opts;

    fn needed(args: &[&str]) -> bool {
        let opts = Opts::try_parse_from(args).unwrap();
        is_needed(opts.subcmd.as_ref())
    }

    #[test]
    fn test_is_needed() {
        assert!(needed(&["youki", "create", "-b", "bundle", "id"]));
        assert!(needed(&["youki", "run", "-b", "bundle", "id"]));
        assert!(needed(&["youki", "exec", "id", "sh"]));

        assert!(!needed(&["youki", "start", "id"]));
        assert!(!needed(&["youki", "delete", "-f", "id"]));
        assert!(!needed(&["youki", "state", "id"]));
        assert!(!needed(&["youki", "kill", "id", "KILL"]));
        assert!(!needed(&["youki", "ps", "id"]));
        assert!(!needed(&["youki", "features"]));
        assert!(!needed(&["youki"]));
    }

    #[test]
    fn test_is_read_only() -> Result<()> {
        assert!(!is_read_only(&tempfile::tempfile()?));
        // sysfs is mounted read-only in most containers and CI runners, but
        // not everywhere, so only check that procfs isn't.
        assert!(!is_read_only(&File::open("/proc/self/status")?));
        Ok(())
    }
}
