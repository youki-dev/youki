//! Utility functionality

use std::collections::HashMap;
use std::fs::{self, DirBuilder, File};
use std::os::fd::OwnedFd;
use std::os::linux::fs::MetadataExt;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use nix::sys::stat::{Mode, fstat};
use nix::sys::statfs::{Statfs, fstatfs};
use nix::unistd::{Uid, User};
use pathrs::flags::OpenFlags;
use pathrs::procfs::{ProcfsBase, ProcfsHandle};
use procfs::{FromRead, ProcessCGroups};

use crate::syscall::syscall::Syscall;

#[derive(Debug, thiserror::Error)]
pub enum PathBufExtError {
    #[error("relative path cannot be converted to the path in the container")]
    RelativePath,
    #[error("failed to strip prefix from {path:?}")]
    StripPrefix {
        path: PathBuf,
        source: std::path::StripPrefixError,
    },
    #[error("failed to canonicalize path {path:?}")]
    Canonicalize {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("failed to get current directory")]
    CurrentDir { source: std::io::Error },
}

pub trait PathBufExt {
    fn as_relative(&self) -> Result<&Path, PathBufExtError>;
    fn join_safely<P: AsRef<Path>>(&self, p: P) -> Result<PathBuf, PathBufExtError>;
    fn canonicalize_safely(&self) -> Result<PathBuf, PathBufExtError>;
    fn normalize(&self) -> PathBuf;
}

impl PathBufExt for Path {
    fn as_relative(&self) -> Result<&Path, PathBufExtError> {
        match self.is_relative() {
            true => Err(PathBufExtError::RelativePath),
            false => Ok(self
                .strip_prefix("/")
                .map_err(|e| PathBufExtError::StripPrefix {
                    path: self.to_path_buf(),
                    source: e,
                })?),
        }
    }

    fn join_safely<P: AsRef<Path>>(&self, path: P) -> Result<PathBuf, PathBufExtError> {
        let path = path.as_ref();
        if path.is_relative() {
            return Ok(self.join(path));
        }

        let stripped = path
            .strip_prefix("/")
            .map_err(|e| PathBufExtError::StripPrefix {
                path: self.to_path_buf(),
                source: e,
            })?;
        Ok(self.join(stripped))
    }

    /// Canonicalizes existing and not existing paths
    fn canonicalize_safely(&self) -> Result<PathBuf, PathBufExtError> {
        if self.exists() {
            self.canonicalize()
                .map_err(|e| PathBufExtError::Canonicalize {
                    path: self.to_path_buf(),
                    source: e,
                })
        } else {
            if self.is_relative() {
                let p = std::env::current_dir()
                    .map_err(|e| PathBufExtError::CurrentDir { source: e })?
                    .join(self);
                return Ok(p.normalize());
            }

            Ok(self.normalize())
        }
    }

    /// Normalizes a path. In contrast to canonicalize the path does not need to exist.
    // adapted from https://github.com/rust-lang/cargo/blob/fede83ccf973457de319ba6fa0e36ead454d2e20/src/cargo/util/paths.rs#L61
    fn normalize(&self) -> PathBuf {
        let mut components = self.components().peekable();
        let mut ret = if let Some(c @ Component::Prefix(..)) = components.peek().cloned() {
            components.next();
            PathBuf::from(c.as_os_str())
        } else {
            PathBuf::new()
        };

        for component in components {
            match component {
                Component::Prefix(..) => unreachable!(),
                Component::RootDir => {
                    ret.push(component.as_os_str());
                }
                Component::CurDir => {}
                Component::ParentDir => {
                    ret.pop();
                }
                Component::Normal(c) => {
                    ret.push(c);
                }
            }
        }
        ret
    }
}

pub fn parse_env(envs: &[String]) -> HashMap<String, String> {
    parse_env_list(envs).into_iter().collect()
}

/// Like [`parse_env`], but keeps the order of the variables and the ones that
/// are set more than once.
pub(crate) fn parse_env_list(envs: &[String]) -> Vec<(String, String)> {
    envs.iter()
        .map(|e| {
            let (key, value) = e.split_once('=').unwrap_or((e, ""));
            (key.to_owned(), value.to_owned())
        })
        .collect()
}

/// Get a nix::unistd::User via UID. Potential errors will be ignored.
pub fn get_unix_user(uid: Uid) -> Option<User> {
    User::from_uid(uid).unwrap_or_default()
}

/// Get home path of a User via UID.
pub fn get_user_home(uid: u32) -> Option<PathBuf> {
    match get_unix_user(Uid::from_raw(uid)) {
        Some(user) => Some(user.dir),
        None => None,
    }
}

/// Resolves the cgroup path using systemd semantics when `cgroups_path` is not specified.
pub fn get_cgroup_path(cgroups_path: &Option<PathBuf>, container_id: &str) -> PathBuf {
    resolve_cgroup_path(cgroups_path, container_id, true, None)
}

#[derive(Debug, thiserror::Error)]
pub enum CgroupPathError {
    #[error("failed to open /proc/self/cgroup")]
    Procfs(#[from] pathrs::error::Error),
    #[error("failed to parse /proc/self/cgroup")]
    Parse(#[from] procfs::ProcError),
}

/// Resolves the cgroup path using the selected cgroup manager's semantics.
///
/// # Errors
///
/// Returns an error when cgroupfs needs the current process's cgroup to derive
/// a default path and `/proc/self/cgroup` cannot be read.
pub(crate) fn get_cgroup_path_for_manager(
    cgroups_path: &Option<PathBuf>,
    container_id: &str,
    systemd_cgroup: bool,
) -> Result<PathBuf, CgroupPathError> {
    if cgroups_path.is_some() || systemd_cgroup {
        return Ok(resolve_cgroup_path(
            cgroups_path,
            container_id,
            systemd_cgroup,
            None,
        ));
    }

    let current_cgroup = ProcessCGroups::from_read(ProcfsHandle::new()?.open(
        ProcfsBase::ProcSelf,
        "cgroup",
        OpenFlags::O_RDONLY | OpenFlags::O_CLOEXEC,
    )?)?
    .into_iter()
    // A hierarchy ID of zero identifies the unified cgroup v2 entry.
    .find(|cgroup| cgroup.hierarchy == 0)
    .map(|cgroup| PathBuf::from(cgroup.pathname));

    Ok(resolve_cgroup_path(
        cgroups_path,
        container_id,
        systemd_cgroup,
        current_cgroup.as_deref(),
    ))
}

fn resolve_cgroup_path(
    cgroups_path: &Option<PathBuf>,
    container_id: &str,
    systemd_cgroup: bool,
    current_cgroup: Option<&Path>,
) -> PathBuf {
    if let Some(cpath) = cgroups_path {
        if systemd_cgroup {
            return cpath.clone();
        }
        return cpath.normalize();
    }

    if systemd_cgroup {
        return PathBuf::from(format!(":youki:{container_id}"));
    }

    match current_cgroup {
        Some(current) => current
            .normalize()
            .parent()
            .unwrap_or_else(|| Path::new("/"))
            .join(container_id),
        // cgroup v1 has no unified hierarchy entry. Use a controller-root-relative
        // path so the v1 manager can resolve the container ID separately under each
        // mounted controller hierarchy.
        None => PathBuf::from(container_id),
    }
}

pub fn write_file<P: AsRef<Path>, C: AsRef<[u8]>>(
    path: P,
    contents: C,
) -> Result<(), std::io::Error> {
    fs::write(path.as_ref(), contents).map_err(|err| {
        tracing::error!(path = ?path.as_ref(), ?err, "failed to write file");
        err
    })?;

    Ok(())
}

pub fn create_dir_all<P: AsRef<Path>>(path: P) -> Result<(), std::io::Error> {
    fs::create_dir_all(path.as_ref()).map_err(|err| {
        tracing::error!(path = ?path.as_ref(), ?err, "failed to create directory");
        err
    })?;
    Ok(())
}

pub fn open<P: AsRef<Path>>(path: P) -> Result<File, std::io::Error> {
    File::open(path.as_ref()).map_err(|err| {
        tracing::error!(path = ?path.as_ref(), ?err, "failed to open file");
        err
    })
}

#[derive(Debug, thiserror::Error)]
pub enum MkdirWithModeError {
    #[error("IO error")]
    Io(#[from] std::io::Error),
    #[error("metadata doesn't match the expected attributes")]
    MetadataMismatch,
}

#[derive(Debug, thiserror::Error)]
pub enum VerifyInodeError {
    #[error("stat operation failed")]
    Stat(#[from] nix::Error),
    #[error("{0}")]
    Verification(String),
}

/// Verify file descriptor using stat and statfs, similar to runc's VerifyInode.
///
/// This is a helper function that gets stat/statfs for a file descriptor and
/// calls the provided verification function with the results.
///
/// # Arguments
/// * `fd` - The file descriptor to verify
/// * `verify` - A closure that receives stat and statfs results and performs verification
///
/// # Returns
/// Returns `Ok(())` if verification succeeds, or an error if stat/statfs fails
/// or the verification function returns an error.
///
/// Ref: <https://github.com/opencontainers/runc/blob/v1.4.0/libcontainer/system/linux.go>
pub fn verify_inode<F>(fd: &OwnedFd, verify: F) -> Result<(), VerifyInodeError>
where
    F: FnOnce(&libc::stat, &Statfs) -> Result<(), VerifyInodeError>,
{
    let stat = fstat(fd)?;
    let fs_stat = fstatfs(fd)?;
    verify(&stat, &fs_stat)
}

/// Creates the specified directory and all parent directories with the specified mode. Ensures
/// that the directory has been created with the correct mode and that the owner of the directory
/// is the owner that has been specified
/// # Example
/// ``` no_run
/// use libcontainer::utils::create_dir_all_with_mode;
/// use nix::sys::stat::Mode;
/// use std::path::Path;
///
/// let path = Path::new("/tmp/youki");
/// create_dir_all_with_mode(&path, 1000, Mode::S_IRWXU).unwrap();
/// assert!(path.exists())
/// ```
pub fn create_dir_all_with_mode<P: AsRef<Path>>(
    path: P,
    owner: u32,
    mode: Mode,
) -> Result<(), MkdirWithModeError> {
    let path = path.as_ref();
    if !path.exists() {
        DirBuilder::new()
            .recursive(true)
            .mode(mode.bits())
            .create(path)?;
    }

    let metadata = path.metadata()?;
    if metadata.is_dir()
        && metadata.st_uid() == owner
        && metadata.st_mode() & mode.bits() == mode.bits()
    {
        Ok(())
    } else {
        Err(MkdirWithModeError::MetadataMismatch)
    }
}

pub fn is_in_new_userns() -> Result<bool, std::io::Error> {
    let uid_map_path = "/proc/self/uid_map";
    let content = std::fs::read_to_string(uid_map_path)?;
    Ok(!content.contains("4294967295"))
}

/// Checks if rootless mode needs to be used
pub fn rootless_required(syscall: &dyn Syscall) -> Result<bool, std::io::Error> {
    if !syscall.get_euid().is_root() {
        return Ok(true);
    }
    is_in_new_userns()
}

// Generic retry function with delay and policy.
// Retries the operation `op` up to `attempts` times if it fails.
// Waits for `delay` duration between retries.
// Only retries if the error satisfies the `policy` function.
pub fn retry<F, T, E, P>(mut op: F, attempts: u32, delay: Duration, policy: P) -> Result<T, E>
where
    F: FnMut() -> Result<T, E>,
    P: Fn(&E) -> bool,
{
    if attempts == 0 {
        panic!("retry called with 0 attempts. Minimum attempts is 1.");
    }
    for attempt in 0..attempts {
        match op() {
            Ok(res) => return Ok(res),
            Err(err) => {
                if attempt + 1 < attempts && policy(&err) {
                    std::thread::sleep(delay);
                } else {
                    return Err(err);
                }
            }
        }
    }
    unreachable!("retry loop completed without returning a result.");
}

/// Converts a sysctl name to use `sep` (`.` or `/`) as its separator, the way
/// sysctl.d(5) reads names: if the first separator is not `sep`, dots and
/// slashes are swapped. `net.ipv4.conf.eth0/100.rp_filter` and
/// `net/ipv4/conf/eth0.100/rp_filter` name the same file.
pub fn normalize_sysctl_name(name: &str, sep: char) -> String {
    match name.find(['.', '/']) {
        Some(i) if !name[i..].starts_with(sep) => name
            .chars()
            .map(|c| match c {
                '.' => '/',
                '/' => '.',
                c => c,
            })
            .collect(),
        _ => name.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use anyhow::{Result, bail};

    use super::*;
    use crate::syscall::syscall::create_syscall;

    #[test]
    fn test_normalize_sysctl_name() {
        let cases = [
            ("kernel.shmmax", '.', "kernel.shmmax"),
            ("kernel/shmmax", '.', "kernel.shmmax"),
            ("kernel.shmmax", '/', "kernel/shmmax"),
            (
                "net.ipv4.conf.eth0/100.rp_filter",
                '/',
                "net/ipv4/conf/eth0.100/rp_filter",
            ),
            (
                "net/ipv4/conf/eth0.100/rp_filter",
                '/',
                "net/ipv4/conf/eth0.100/rp_filter",
            ),
            (
                "net/ipv4/conf/eth0.100/rp_filter",
                '.',
                "net.ipv4.conf.eth0/100.rp_filter",
            ),
            ("noseparator", '/', "noseparator"),
        ];
        for (name, sep, want) in cases {
            assert_eq!(
                normalize_sysctl_name(name, sep),
                want,
                "{name} with {sep:?}"
            );
        }
    }

    #[test]
    pub fn test_get_unix_user() {
        let user = get_unix_user(Uid::from_raw(0));
        assert_eq!(user.unwrap().name, "root");

        // for a non-exist UID
        let user = get_unix_user(Uid::from_raw(1000000000));
        assert!(user.is_none());
    }

    #[test]
    pub fn test_get_user_home() {
        let dir = get_user_home(0);
        assert_eq!(dir.unwrap().to_str().unwrap(), "/root");

        // for a non-exist UID
        let dir = get_user_home(1000000000);
        assert!(dir.is_none());
    }

    #[test]
    fn test_get_cgroup_path() {
        let cid = "sample_container_id";
        assert_eq!(
            get_cgroup_path(&None, cid),
            PathBuf::from(":youki:sample_container_id")
        );
        assert_eq!(
            get_cgroup_path(&Some(PathBuf::from("/youki")), cid),
            PathBuf::from("/youki")
        );
    }

    #[test]
    fn test_resolve_default_cgroupfs_path_from_parent_cgroup() {
        let current =
            Path::new("/user.slice/user-1000.slice/user@1000.service/user.slice/podman-123.scope");

        assert_eq!(
            resolve_cgroup_path(&None, "container-id", false, Some(current)),
            PathBuf::from("/user.slice/user-1000.slice/user@1000.service/user.slice/container-id")
        );
        assert_eq!(
            resolve_cgroup_path(&None, "container-id", false, Some(Path::new("/"))),
            PathBuf::from("/container-id")
        );
        assert_eq!(
            resolve_cgroup_path(&None, "container-id", false, None),
            PathBuf::from("container-id")
        );
    }

    #[test]
    fn test_resolve_explicit_cgroup_path() {
        assert_eq!(
            resolve_cgroup_path(&Some(PathBuf::from("/../xx/./ctr")), "id", false, None),
            PathBuf::from("/xx/ctr")
        );
        // systemd `slice:prefix:name` paths are kept as is.
        assert_eq!(
            resolve_cgroup_path(
                &Some(PathBuf::from("system.slice:youki:ctr/../x")),
                "id",
                true,
                None
            ),
            PathBuf::from("system.slice:youki:ctr/../x")
        );
    }

    #[test]
    fn test_resolve_default_cgroupfs_path_outside_cgroupns_root() {
        assert_eq!(
            resolve_cgroup_path(
                &None,
                "container-id",
                false,
                Some(Path::new("/../../../../xx/yy"))
            ),
            PathBuf::from("/xx/container-id")
        );
        assert_eq!(
            resolve_cgroup_path(&None, "container-id", false, Some(Path::new("/../.."))),
            PathBuf::from("/container-id")
        );
    }

    #[test]
    fn test_parse_env() -> Result<()> {
        let key = "key".into();
        let value = "value".into();
        let env_input = vec![format!("{key}={value}")];
        let env_output = parse_env(&env_input);
        assert_eq!(
            env_output.len(),
            1,
            "There should be exactly one entry inside"
        );
        assert_eq!(env_output.get_key_value(&key), Some((&key, &value)));

        Ok(())
    }

    #[test]
    fn test_parse_env_list() {
        let envs = ["B=1", "A=x=y", "B=2", "EMPTY=", "NO_VALUE"].map(String::from);

        let want = [
            ("B", "1"),
            ("A", "x=y"),
            ("B", "2"),
            ("EMPTY", ""),
            ("NO_VALUE", ""),
        ]
        .map(|(key, value)| (key.to_owned(), value.to_owned()));
        assert_eq!(parse_env_list(&envs), want);

        // The last value wins when the variables are collected into a map.
        assert_eq!(parse_env(&envs).get("B"), Some(&"2".to_owned()));
    }

    #[test]
    fn test_create_dir_all_with_mode() -> Result<()> {
        {
            let temdir = tempfile::tempdir()?;
            let path = temdir.path().join("test");
            let syscall = create_syscall();
            let uid = syscall.get_uid().as_raw();
            let mode = Mode::S_IRWXU;
            create_dir_all_with_mode(&path, uid, mode)?;
            let metadata = path.metadata()?;
            assert!(path.is_dir());
            assert_eq!(metadata.st_uid(), uid);
            assert_eq!(metadata.st_mode() & mode.bits(), mode.bits());
        }
        {
            let temdir = tempfile::tempdir()?;
            let path = temdir.path().join("test");
            let mode = Mode::S_IRWXU;
            std::fs::create_dir(&path)?;
            assert!(path.is_dir());
            match create_dir_all_with_mode(&path, 8899, mode) {
                Err(MkdirWithModeError::MetadataMismatch) => {}
                _ => bail!("should return MetadataMismatch"),
            }
        }
        Ok(())
    }

    #[test]
    fn test_io() -> Result<()> {
        {
            let tempdir = tempfile::tempdir()?;
            let path = tempdir.path().join("test");
            write_file(&path, "test".as_bytes())?;
            open(&path)?;
            assert!(create_dir_all(path).is_err());
        }
        {
            let tempdir = tempfile::tempdir()?;
            let path = tempdir.path().join("test");
            create_dir_all(&path)?;
            assert!(write_file(&path, "test".as_bytes()).is_err());
        }
        {
            let tempdir = tempfile::tempdir()?;
            let path = tempdir.path().join("test");
            assert!(open(&path).is_err());
            create_dir_all(&path)?;
            assert!(path.is_dir())
        }

        Ok(())
    }

    #[test]
    fn test_verify_inode_propagation() {
        // check if the closure is called and return Ok
        let file = tempfile::tempfile().unwrap();
        let fd = OwnedFd::from(file);
        let called = std::cell::Cell::new(false);

        let result = verify_inode(&fd, |stat, _| {
            called.set(true);
            assert_ne!(stat.st_ino, 0); // verify fd refers a proper inode
            Ok(())
        });
        assert!(result.is_ok());
        assert!(called.get());
    }

    #[test]
    fn test_verify_inode_verification_error() {
        let file = tempfile::tempfile().unwrap();
        let fd = OwnedFd::from(file);

        let result = verify_inode(&fd, |_, _| {
            Err(VerifyInodeError::Verification("error".into()))
        });
        assert!(
            matches!(result, Err(VerifyInodeError::Verification(error_message)) if error_message == "error")
        )
    }

    #[test]
    fn test_normalize_path() {
        // This test checks a path normalization method

        let cases = [
            // ordinary paths
            ("/a/b/c", "/a/b/c"),
            ("/a/./b", "/a/b"),
            ("/a/b/../c", "/a/c"),
            ("/asd/dfg/../gjoi", "/asd/gjoi"),
            // paths processed first by components()
            ("/a/b/", "/a/b"),
            ("/a//b", "/a/b"),
            // relative paths
            ("", ""),
            (".", ""),
            ("..", ""),
            ("../a", "a"),
            ("a/../../b", "b"),
            ("./a/b", "a/b"),
            ("a/b/../..", ""),
            // root escape check
            ("/..", "/"),
            ("/../..", "/"),
            ("/a/../../b", "/b"),
        ];
        for (input, answer) in cases {
            assert_eq!(Path::new(input).normalize(), Path::new(answer));
        }
    }
}
