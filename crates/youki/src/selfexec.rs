//! Keeps a container from writing to the youki binary through `/proc/<pid>/exe`.
//!
//! A process that youki starts inside a container runs youki's own code until
//! it executes the container's command. During that time `/proc/<pid>/exe`
//! gives the container a handle to the binary (CVE-2019-5736). youki
//! therefore re-executes itself from a view of the binary that cannot be
//! written to before it does any container work.

use std::fs::File;
use std::mem::size_of;
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::Command;

use anyhow::{Context, Result};
use libcontainer::syscall::Syscall;
use libcontainer::syscall::linux::{AT_EMPTY_PATH, LinuxSyscall, MOUNT_ATTR_RDONLY, MountAttr};
use nix::libc;
use nix::sys::statvfs::{FsFlags, fstatvfs};

/// Makes sure the running binary cannot be written to through
/// `/proc/<pid>/exe`, re-executing youki if it has to.
///
/// The cheap way is a read-only clone of the mount that holds the binary. The
/// clone is never attached to a mount namespace, so it costs two system calls
/// and no copy. crun protects itself the same way. Where the clone cannot be
/// made (a kernel before 5.12, or rootless), this copies the binary into a
/// sealed memfd.
pub fn ensure_protected() -> Result<()> {
    let exe = File::open("/proc/self/exe").context("failed to open /proc/self/exe")?;
    if is_protected(&exe) {
        return Ok(());
    }

    if let Ok(clone) = readonly_clone(&exe) {
        // The descriptor is close-on-exec, and the new process keeps the
        // detached mount alive through its executable. `exec` returns only
        // when it fails, and the memfd copy below then takes over.
        let mut args = std::env::args_os();
        let mut command = Command::new(format!("/proc/self/fd/{}", clone.as_raw_fd()));
        if let Some(arg0) = args.next() {
            command.arg0(arg0);
        }
        let _ = command.args(args).exec();
    }

    pentacle::ensure_sealed().context("failed to seal /proc/self/exe")
}

/// A sealed memfd cannot be modified, and a file reached through a read-only
/// mount cannot be opened for writing.
fn is_protected(exe: &File) -> bool {
    pentacle::SealOptions::new().executable(true).is_sealed(exe)
        || fstatvfs(exe).is_ok_and(|stat| stat.flags().contains(FsFlags::ST_RDONLY))
}

fn readonly_clone(exe: &File) -> Result<OwnedFd> {
    let clone = LinuxSyscall.open_tree(
        exe.as_raw_fd(),
        None,
        libc::OPEN_TREE_CLONE | libc::OPEN_TREE_CLOEXEC | AT_EMPTY_PATH,
    )?;
    LinuxSyscall.mount_setattr(
        clone.as_fd(),
        Path::new(""),
        AT_EMPTY_PATH,
        &MountAttr {
            attr_set: MOUNT_ATTR_RDONLY,
            attr_clr: 0,
            propagation: libc::MS_PRIVATE,
            userns_fd: 0,
        },
        size_of::<MountAttr>(),
    )?;
    Ok(clone)
}
