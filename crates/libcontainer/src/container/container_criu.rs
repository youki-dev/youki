//! Common CRIU utilities for checkpoint and restore operations.
//!
//! This module provides shared functionality between container checkpoint and restore,
//! following the patterns established by runc's CRIU integration.

use std::collections::VecDeque;
use std::fs::{DirBuilder, File, OpenOptions};
use std::io::{BufRead, BufReader, ErrorKind, Read, Take};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};

use libcgroups::common::CgroupSetup::{Hybrid, Legacy};
use nix::sys::stat::fstat;
use oci_spec::runtime::{LinuxNamespaceType, Spec};
use rust_criu::{Criu, CriuError};

use crate::error::LibcontainerError;

/// Resolve a bind-mount destination path through symlinks within `rootfs`.
/// The kernel follows symlinks when placing a bind mount, so if any component of
/// the destination is a symlink (e.g. `/var/run -> /run`), the mount actually
/// appears at the resolved path. CRIU reads the actual mount table, so we must
/// register the resolved path as the external mount key (matching runc's
/// SecureJoin and crun's `chroot_realpath` logic).
///
/// The returned path is absolute inside the container, contains no `..`, and
/// never refers to anything outside `rootfs`. Components that do not exist are
/// kept as is.
pub fn resolve_mount_dest_in_rootfs(
    rootfs: &Path,
    dest: &str,
) -> Result<String, LibcontainerError> {
    let resolved = safe_path::scoped_resolve(rootfs, dest).map_err(|err| {
        tracing::error!(?rootfs, ?dest, ?err, "failed to resolve mount destination");
        LibcontainerError::OtherIO(err)
    })?;
    let resolved = resolved.to_str().ok_or_else(|| {
        tracing::error!(?dest, ?resolved, "mount destination is not valid UTF-8");
        LibcontainerError::Other(format!("mount destination {resolved:?} is not valid UTF-8"))
    })?;
    Ok(format!("/{resolved}"))
}

/// Register an external mount with CRIU after validating its key.
///
/// CRIU < 4.3.1 stores external mounts as the unescaped string `mnt[KEY]:VAL`
/// and looks them up by prefix, so a key containing `]:` shifts the key/value
/// boundary and can make restore bind-mount a host path that config.json never
/// named. An empty key produces `mnt[]`, which CRIU treats as a request to
/// autodetect external mounts. Keys are resolved through symlinks in the
/// container-controlled rootfs, so they must be checked before reaching CRIU.
///
/// runc resolves the destination with securejoin and strips the rootfs prefix,
/// so a destination resolving to the rootfs itself becomes an empty key.
/// `resolve_mount_dest_in_rootfs` returns `/` in that case, so keys consisting
/// only of `/` are rejected as empty as well.
///
/// Ref: runc addCriuExtMount() in criu_linux.go (GHSA-g2c3-j8g3-7gpw),
///      crun GHSA-2mxx-58qc-p466
pub(super) fn add_external_mount(
    criu: &mut Criu,
    key: String,
    val: String,
) -> Result<(), LibcontainerError> {
    if key.trim_start_matches('/').is_empty() || key.contains("]:") {
        tracing::error!(?key, "invalid external mount destination");
        return Err(LibcontainerError::Other(format!(
            "criu: invalid external mount destination {key:?}"
        )));
    }
    criu.set_external_mount(key, val);
    Ok(())
}

/// Minimum CRIU version required for checkpoint/restore functionality.
/// This matches crun's LIBCRIU_MIN_VERSION requirement (3.15.0).
/// Version format: MAJOR * 10000 + MINOR * 100 + PATCH
pub const CRIU_VERSION_MINIMUM: u32 = 31500; // 3.15.0

fn compare_criu_version(version: u32, min_version: u32) -> Result<(), LibcontainerError> {
    if version < min_version {
        return Err(LibcontainerError::Other(format!(
            "CRIU version {} is below minimum required version {}",
            version, min_version,
        )));
    }
    Ok(())
}

/// Check if CRIU version is greater than or equal to min_version.
pub fn check_criu_version(min_version: u32) -> Result<(), LibcontainerError> {
    let mut criu = Criu::new()
        .map_err(|e| LibcontainerError::Other(format!("failed to create CRIU instance: {}", e)))?;

    let version = criu
        .get_criu_version()
        .map_err(|e| LibcontainerError::Other(format!("CRIU version check failed: {}", e)))?;

    compare_criu_version(version, min_version)
}

fn ns_name(ns_type: LinuxNamespaceType) -> &'static str {
    match ns_type {
        LinuxNamespaceType::Network => "net",
        LinuxNamespaceType::Pid => "pid",
        LinuxNamespaceType::Mount => "mnt",
        LinuxNamespaceType::Ipc => "ipc",
        LinuxNamespaceType::Uts => "uts",
        LinuxNamespaceType::User => "user",
        LinuxNamespaceType::Cgroup => "cgroup",
        LinuxNamespaceType::Time => "time",
    }
}

/// Convert a namespace short name to a CRIU external key.
///
/// This follows runc's `criuNsToKey` function which constructs:
/// "extRoot" + capitalize(name) + "NS"
///
/// Result format: "extRootNetNS", "extRootPidNS", etc.
///
/// Ref: https://github.com/opencontainers/runc/blob/v1.4.0/libcontainer/criu_linux.go
fn criu_ns_to_key(name: &str) -> String {
    let mut chars = name.chars();
    let capitalized = match chars.next() {
        Some(c) => c.to_uppercase().chain(chars).collect::<String>(),
        None => String::new(),
    };
    format!("extRoot{}NS", capitalized)
}

fn get_namespace_path(spec: &Spec, ns_type: LinuxNamespaceType) -> Option<String> {
    let linux = spec.linux().as_ref()?;
    let namespaces = linux.namespaces().as_ref()?;
    namespaces
        .iter()
        .find_map(|ns: &oci_spec::runtime::LinuxNamespace| {
            if ns.typ() == ns_type {
                ns.path().as_ref().map(|p| p.to_string_lossy().to_string())
            } else {
                None
            }
        })
}

/// Handle checkpointing of external namespaces.
///
/// Only called for network and PID namespaces whose path is set in the spec,
/// meaning they were created externally by the container runtime. If the path
/// is absent the namespace is internal and CRIU handles it on its own.
///
/// CRIU expects the information about an external namespace like this:
/// `--external <TYPE>[<inode>]:<key>`
///
/// For example: `net[4026532008]:extRootNetNS`
///
/// Follows runc's `handleCheckpointingExternalNamespaces` and crun's
/// `libcrun_criu_add_external_namespaces`.
pub fn handle_checkpointing_external_namespaces(
    criu: &mut Criu,
    spec: &Spec,
    ns_type: LinuxNamespaceType,
) -> Result<(), LibcontainerError> {
    let ns_path = match get_namespace_path(spec, ns_type) {
        Some(path) => path,
        None => return Ok(()),
    };

    let ns_file = File::open(&ns_path).map_err(|err| {
        tracing::error!(?ns_path, ?err, "failed to open namespace for checkpoint");
        LibcontainerError::OtherIO(err)
    })?;

    let stat = fstat(&ns_file).map_err(|err| {
        tracing::error!(?ns_path, ?err, "failed to stat namespace");
        LibcontainerError::Other(format!("failed to stat namespace: {}", err))
    })?;

    let name = ns_name(ns_type);
    let external = format!("{}[{}]:{}", name, stat.st_ino, criu_ns_to_key(name));

    tracing::debug!(?external, "adding external namespace for checkpoint");
    criu.add_external(external);

    Ok(())
}

/// Handle restoring of external namespaces.
///
/// This follows runc's `handleRestoringExternalNamespaces` function.
/// CRIU wants the information about an existing namespace like this:
/// `--inherit-fd fd[<fd>]:<key>`
///
/// The <key> needs to be the same as during checkpointing.
/// We are always using 'extRoot<TYPE>NS' as the key.
///
/// Ref: https://github.com/opencontainers/runc/blob/v1.4.0/libcontainer/criu_linux.go
pub(super) fn handle_restoring_external_namespaces(
    criu: &mut Criu,
    spec: &Spec,
    ns_type: LinuxNamespaceType,
    extra_files: &mut Vec<File>,
) -> Result<(), LibcontainerError> {
    let ns_path = match get_namespace_path(spec, ns_type) {
        Some(path) => path,
        None => return Ok(()), // No external namespace configured
    };

    // Open the namespace file.
    // If a specific network namespace is defined it must exist.
    let ns_file = File::open(&ns_path).map_err(|err| {
        tracing::error!(?ns_path, ?err, "failed to open namespace for restore");
        LibcontainerError::OtherIO(err)
    })?;

    let key = criu_ns_to_key(ns_name(ns_type));

    let fd = ns_file.as_raw_fd();

    // The new rust-criu passes the original fd number in the inherit_fd protobuf
    // and relies on CRIU inheriting the fd via fork/exec rather than SCM_RIGHTS.
    // Rust's File::open() sets O_CLOEXEC by default, so we must clear FD_CLOEXEC
    // to ensure CRIU inherits this fd at the same number in its own process.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if flags < 0 {
        return Err(LibcontainerError::Other(format!(
            "failed to get fd flags for namespace fd {}: {}",
            fd,
            std::io::Error::last_os_error()
        )));
    }
    let ret = unsafe { libc::fcntl(fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) };
    if ret < 0 {
        return Err(LibcontainerError::Other(format!(
            "failed to clear FD_CLOEXEC on namespace fd {}: {}",
            fd,
            std::io::Error::last_os_error()
        )));
    }

    criu.add_inherit_fd(fd, key)
        .map_err(|e| LibcontainerError::Other(format!("failed to add inherit_fd: {}", e)))?;

    tracing::debug!(?ns_path, fd, "adding inherit_fd for namespace restore");
    extra_files.push(ns_file);

    Ok(())
}

/// Filename used to persist stdin/stdout/stderr symlink targets at checkpoint
/// so they can be inherited by the restored process.
pub(super) const DESCRIPTORS_JSON: &str = "descriptors.json";

/// Name of the directory under the container state directory that restore
/// bind-mounts the container rootfs onto while CRIU is running.
pub(super) const CRIU_ROOT_DIR: &str = "criu-root";

/// Open the CRIU image directory and return its `File`.
///
/// The `File` must stay alive until after `criu.dump()` / `criu.restore()` is
/// called, because CRIU uses the fd number that was registered via
/// `set_images_dir_fd`.
pub(super) fn open_image_dir(image_path: &Path) -> Result<File, LibcontainerError> {
    File::open(image_path).map_err(|err| {
        tracing::error!(path = ?image_path, ?err, "failed to open criu image directory");
        LibcontainerError::OtherIO(err)
    })
}

/// Create the CRIU work directory if it doesn't exist (mode 0o700 like runc and
/// crun), then open it and return its `File`.
///
/// As with [`open_image_dir`], the `File` must stay alive until CRIU has run.
pub(super) fn open_work_dir(work_path: &Path) -> Result<File, LibcontainerError> {
    if let Err(err) = DirBuilder::new().mode(0o700).create(work_path) {
        if err.kind() != ErrorKind::AlreadyExists {
            tracing::error!(path = ?work_path, ?err, "failed to create work directory");
            return Err(LibcontainerError::OtherIO(err));
        }
    }
    File::open(work_path).map_err(|err| {
        tracing::error!(path = ?work_path, ?err, "failed to open work directory");
        LibcontainerError::OtherIO(err)
    })
}

/// Return whether CRIU was started. Otherwise, a CRIU log can only be from an earlier run.
pub(super) fn criu_was_started(err: &CriuError) -> bool {
    !matches!(err, CriuError::SocketPair(_) | CriuError::Spawn { .. })
}

/// A CRIU log file. It is opened right after CRIU failed, so that its errors can still be
/// logged when the file has been removed.
pub(super) struct CriuLog {
    path: PathBuf,
    file: std::io::Result<Take<File>>,
}

impl CriuLog {
    pub(super) fn open(image_path: &Path, work_path: Option<&Path>, log_file: &str) -> Self {
        // CRIU writes the log to the work directory, or to the image directory without one.
        let path = work_path.unwrap_or(image_path).join(log_file);
        let file = Self::open_file(&path);
        Self { path, file }
    }

    fn open_file(path: &Path) -> std::io::Result<Take<File>> {
        // Opening a FIFO would block without O_NONBLOCK until there is a writer.
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(path)?;
        let metadata = file.metadata()?;
        if !metadata.is_file() {
            return Err(std::io::Error::new(
                ErrorKind::InvalidInput,
                "not a regular file",
            ));
        }
        // youki may log to the same file, so do not read the lines that it adds later.
        Ok(file.take(metadata.len()))
    }

    /// Log the errors in the file, so that the reason of a failure is visible without
    /// opening it.
    ///
    /// Ref: runc logCriuErrors() in criu_linux.go
    pub(super) fn log_errors(self) {
        let logfile = self.path;
        let mut found = false;
        let result = self.file.and_then(|file| {
            for_each_criu_error_line(BufReader::new(file), |line| {
                if !found {
                    tracing::error!(?logfile, "--- Quoting criu log");
                    found = true;
                }
                tracing::error!("{line}");
            })
        });
        if found {
            tracing::error!("---");
        }
        match result {
            Err(err) => tracing::error!(?logfile, ?err, "failed to read criu log"),
            Ok(()) if !found => tracing::error!(?logfile, "no errors found in criu log"),
            Ok(()) => {}
        }
    }
}

/// Call `f` for the lines of a CRIU log that contain "Error", each with up to five
/// preceding lines, prefixed with their line number. Gaps are marked with "...".
///
/// This is similar to the output of `grep -n -B5 Error`. Only the preceding lines are kept
/// in memory, because the container can make the log large.
fn for_each_criu_error_line(log: impl BufRead, mut f: impl FnMut(&str)) -> std::io::Result<()> {
    const CONTEXT_LINES: usize = 5;

    // Lines that were not passed to `f` yet, and may precede an error.
    let mut context: VecDeque<String> = VecDeque::new();
    let mut found = false;
    let mut skipped = false;
    for (i, line) in log.split(b'\n').enumerate() {
        // The log contains names from the container, which may not be valid UTF-8.
        let line = escape_non_printable(&String::from_utf8_lossy(&line?));
        let line = format!("{}:{line}", i + 1);
        if line.contains("Error") {
            if found && skipped {
                f("...");
            }
            for line in context.drain(..) {
                f(&line);
            }
            f(&line);
            found = true;
            skipped = false;
            continue;
        }
        context.push_back(line);
        if context.len() > CONTEXT_LINES {
            context.pop_front();
            skipped = true;
        }
    }
    Ok(())
}

/// Escape characters that are not printable, so that a name from the container cannot change
/// how the line is displayed, e.g. overwrite its start with a carriage return.
fn escape_non_printable(line: &str) -> String {
    let mut escaped = String::with_capacity(line.len());
    for c in line.chars() {
        match c {
            // CRIU indents with tabs. escape_debug() also escapes the others, although they
            // are printable.
            '\t' | '\\' | '\'' | '"' => escaped.push(c),
            _ => escaped.extend(c.escape_debug()),
        }
    }
    escaped
}

/// Return an error if the host is using cgroup v1 or hybrid mode.
///
/// CRIU requires cgroup v2 (unified) for checkpoint/restore.  Pass the
/// operation name ("checkpoint" or "restore") for a clear error message.
pub(super) fn check_cgroup_v1_unsupported(operation: &str) -> Result<(), LibcontainerError> {
    match libcgroups::common::get_cgroup_setup()? {
        Legacy | Hybrid => Err(LibcontainerError::OtherCgroup(format!(
            "cgroup v1 is not supported for {operation}"
        ))),
        _ => Ok(()),
    }
}

/// Apply the CRIU options that are identical for both checkpoint and restore.
///
/// Callers are responsible for setting operation-specific options (log file,
/// pid, root path, etc.) before or after this call.
///
/// TODO: read the `org.criu.config` OCI annotation and `/etc/criu/runc.conf`
/// global config, then pass the path to `criu.set_config_file()`.
/// Applies to both checkpoint and restore (runc: `handleCriuConfigurationFile`).
pub(super) fn configure_criu_common_options(
    criu: &mut Criu,
    ext_unix_sk: bool,
    shell_job: bool,
    tcp_established: bool,
    file_locks: bool,
    manage_cgroups_mode: rust_criu::CgMode,
) {
    criu.set_log_level(4);
    criu.set_ext_unix_sk(ext_unix_sk);
    criu.set_shell_job(shell_job);
    criu.set_tcp_established(tcp_established);
    criu.set_file_locks(file_locks);
    criu.set_orphan_pts_master(true);
    criu.set_manage_cgroups(true);
    criu.cgroups_mode(manage_cgroups_mode);
}

/// Handle restoring of all namespaces.
///
/// This follows runc's `handleRestoringNamespaces` function.
/// For NET and PID namespaces, use inherit_fd.
/// For other namespaces with paths, use join_ns (not yet implemented in rust_criu).
///
/// Ref: https://github.com/opencontainers/runc/blob/v1.4.0/libcontainer/criu_linux.go
pub(super) fn handle_restoring_namespaces(
    criu: &mut Criu,
    spec: &Spec,
    extra_files: &mut Vec<File>,
) -> Result<(), LibcontainerError> {
    if let Some(linux) = spec.linux() {
        if let Some(namespaces) = linux.namespaces() {
            for ns in namespaces {
                match ns.typ() {
                    LinuxNamespaceType::Network | LinuxNamespaceType::Pid => {
                        // For network and PID namespaces, use inherit_fd.
                        // CRIU_VERSION_MINIMUM (3.15.0) already satisfies the per-namespace
                        // version requirements (NET >= 3.11.0, PID >= 3.15.0).
                        handle_restoring_external_namespaces(criu, spec, ns.typ(), extra_files)?;
                    }
                    LinuxNamespaceType::Cgroup => {
                        if ns.path().is_some() {
                            // CRIU does not support restoring into an existing cgroup namespace.
                            // Ref: runc handleRestoringNamespaces()
                            return Err(LibcontainerError::Other(
                                "cannot restore into an existing cgroup namespace".to_string(),
                            ));
                        }
                    }
                    _ => {
                        // For other namespaces (IPC, UTS, User, Mount, Time) with a path,
                        // runc uses JoinNs protobuf to pass the namespace fd to CRIU.
                        // TODO: Implement JoinNs support once rust_criu exposes the API.
                        // Ref: runc handleRestoringNamespaces()
                        if ns.path().is_some() {
                            return Err(LibcontainerError::Other(format!(
                                "restoring into an existing {:?} namespace is not yet supported \
                                 (JoinNs is not implemented in rust_criu)",
                                ns.typ()
                            )));
                        }
                    }
                }
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use super::*;

    #[test]
    fn test_compare_criu_version_ok() {
        assert!(compare_criu_version(31500, 31500).is_ok());
        assert!(compare_criu_version(31600, 31500).is_ok());
        assert!(compare_criu_version(40000, 31500).is_ok());
    }

    #[test]
    fn test_compare_criu_version_too_low() {
        assert!(compare_criu_version(31499, 31500).is_err());
        assert!(compare_criu_version(30000, 31500).is_err());
    }

    // ── criu_ns_to_key ────────────────────────────────────────────────────────

    #[test]
    fn test_criu_ns_to_key() {
        assert_eq!(criu_ns_to_key("net"), "extRootNetNS");
        assert_eq!(criu_ns_to_key("pid"), "extRootPidNS");
        assert_eq!(criu_ns_to_key("mnt"), "extRootMntNS");
        assert_eq!(criu_ns_to_key("ipc"), "extRootIpcNS");
        assert_eq!(criu_ns_to_key("uts"), "extRootUtsNS");
        assert_eq!(criu_ns_to_key("user"), "extRootUserNS");
        assert_eq!(criu_ns_to_key("cgroup"), "extRootCgroupNS");
        assert_eq!(criu_ns_to_key("time"), "extRootTimeNS");
    }

    // ── CriuLog ───────────────────────────────────────────────────────────────

    fn read_criu_log(log: CriuLog) -> String {
        let mut content = String::new();
        log.file.unwrap().read_to_string(&mut content).unwrap();
        content
    }

    #[test]
    fn test_criu_log_open() {
        let image = tempfile::tempdir().unwrap();
        let work = tempfile::tempdir().unwrap();
        std::fs::write(image.path().join("dump.log"), "image").unwrap();
        std::fs::write(work.path().join("dump.log"), "work").unwrap();

        let log = CriuLog::open(image.path(), None, "dump.log");
        assert_eq!(read_criu_log(log), "image");
        let log = CriuLog::open(image.path(), Some(work.path()), "dump.log");
        assert_eq!(read_criu_log(log), "work");
    }

    #[test]
    fn test_criu_log_changed_after_open() {
        let image = tempfile::tempdir().unwrap();
        let path = image.path().join("restore.log");
        std::fs::write(&path, "Error 1\n").unwrap();

        let log = CriuLog::open(image.path(), None, "restore.log");
        // youki logs to the same file with --log, and the cleanup may remove it.
        let mut file = File::options().append(true).open(&path).unwrap();
        file.write_all(b"Error 2\n").unwrap();
        std::fs::remove_file(&path).unwrap();
        assert_eq!(read_criu_log(log), "Error 1\n");
    }

    #[test]
    fn test_criu_log_open_fifo() {
        let image = tempfile::tempdir().unwrap();
        let path = image.path().join("restore.log");
        nix::unistd::mkfifo(&path, nix::sys::stat::Mode::S_IRWXU).unwrap();

        let log = CriuLog::open(image.path(), None, "restore.log");
        assert_eq!(log.file.unwrap_err().kind(), ErrorKind::InvalidInput);
    }

    // ── criu_was_started ──────────────────────────────────────────────────────

    #[test]
    fn test_criu_was_started() {
        let not_found = || std::io::Error::from(ErrorKind::NotFound);
        assert!(!criu_was_started(&CriuError::SocketPair(not_found())));
        assert!(!criu_was_started(&CriuError::Spawn {
            path: "criu".to_string(),
            source: not_found(),
        }));
        assert!(criu_was_started(&CriuError::RpcFailed {
            resp_type: "RESTORE".to_string(),
            cr_errno: 0,
        }));
    }

    // ── for_each_criu_error_line ──────────────────────────────────────────────

    fn criu_error_lines(log: &[u8]) -> Vec<String> {
        let mut lines = Vec::new();
        for_each_criu_error_line(log, |line| lines.push(line.to_string())).unwrap();
        lines
    }

    #[test]
    fn test_criu_error_lines_without_error() {
        assert!(criu_error_lines(b"").is_empty());
        assert!(criu_error_lines(b"a\nWarn b\n").is_empty());
    }

    #[test]
    fn test_criu_error_lines_with_context() {
        // Lines 1, 2 and 10 are more than five lines before the next error.
        let log = "1\n2\n3\n4\n5\n6\n7\nError 8\nError 9\n10\n11\n12\n13\n14\n15\nError 16\n17\n";
        assert_eq!(
            criu_error_lines(log.as_bytes()),
            [
                "3:3",
                "4:4",
                "5:5",
                "6:6",
                "7:7",
                "8:Error 8",
                "9:Error 9",
                "...",
                "11:11",
                "12:12",
                "13:13",
                "14:14",
                "15:15",
                "16:Error 16",
            ]
        );
    }

    #[test]
    fn test_criu_error_lines_invalid_utf8() {
        assert_eq!(criu_error_lines(b"Error \xff"), ["1:Error \u{fffd}"]);
    }

    #[test]
    fn test_criu_error_lines_non_printable() {
        assert_eq!(
            criu_error_lines("Error\ta\rb\x1b[31m\u{202e}".as_bytes()),
            ["1:Error\ta\\rb\\u{1b}[31m\\u{202e}"]
        );
        let printable = r#"1:Error "a" 'b' \c あ"#;
        assert_eq!(criu_error_lines(&printable.as_bytes()[2..]), [printable]);
    }

    // ── resolve_mount_dest_in_rootfs ──────────────────────────────────────────

    #[test]
    fn test_resolve_mount_dest_no_symlink() {
        let tmp = tempfile::tempdir().unwrap();
        let rootfs = tmp.path();
        std::fs::create_dir_all(rootfs.join("data")).unwrap();

        assert_eq!(
            resolve_mount_dest_in_rootfs(rootfs, "/data").unwrap(),
            "/data"
        );
    }

    #[test]
    fn test_resolve_mount_dest_absolute_symlink() {
        let tmp = tempfile::tempdir().unwrap();
        let rootfs = tmp.path();
        std::fs::create_dir_all(rootfs.join("real/conf")).unwrap();
        // /conf -> /real/conf (absolute symlink, mirrors the OCI bind-mount test case)
        std::os::unix::fs::symlink("/real/conf", rootfs.join("conf")).unwrap();

        assert_eq!(
            resolve_mount_dest_in_rootfs(rootfs, "/conf").unwrap(),
            "/real/conf"
        );
    }

    #[test]
    fn test_resolve_mount_dest_relative_symlink() {
        let tmp = tempfile::tempdir().unwrap();
        let rootfs = tmp.path();
        std::fs::create_dir_all(rootfs.join("var/lib")).unwrap();
        // /data -> var/lib (relative symlink)
        std::os::unix::fs::symlink("var/lib", rootfs.join("data")).unwrap();

        assert_eq!(
            resolve_mount_dest_in_rootfs(rootfs, "/data").unwrap(),
            "/var/lib"
        );
    }

    // ── handle_restoring_namespaces ───────────────────────────────────────────

    fn make_spec_with_ns(
        ns_type: LinuxNamespaceType,
        path: Option<&str>,
    ) -> oci_spec::runtime::Spec {
        use oci_spec::runtime::{LinuxBuilder, LinuxNamespaceBuilder, SpecBuilder};
        let mut ns_builder = LinuxNamespaceBuilder::default().typ(ns_type);
        if let Some(p) = path {
            ns_builder = ns_builder.path(p);
        }
        let ns = ns_builder.build().unwrap();
        let linux = LinuxBuilder::default()
            .namespaces(vec![ns])
            .build()
            .unwrap();
        SpecBuilder::default().linux(linux).build().unwrap()
    }

    #[test]
    fn test_handle_restoring_namespaces_errors_for_ipc_with_path() {
        let mut criu = Criu::new().unwrap();
        let spec = make_spec_with_ns(LinuxNamespaceType::Ipc, Some("/proc/1/ns/ipc"));
        let mut extra = Vec::new();
        let err = handle_restoring_namespaces(&mut criu, &spec, &mut extra).unwrap_err();
        assert!(
            err.to_string().contains("not yet supported"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn test_handle_restoring_namespaces_errors_for_uts_with_path() {
        let mut criu = Criu::new().unwrap();
        let spec = make_spec_with_ns(LinuxNamespaceType::Uts, Some("/proc/1/ns/uts"));
        let mut extra = Vec::new();
        let err = handle_restoring_namespaces(&mut criu, &spec, &mut extra).unwrap_err();
        assert!(err.to_string().contains("not yet supported"));
    }

    #[test]
    fn test_handle_restoring_namespaces_ok_for_ipc_without_path() {
        // IPC ns without path means CRIU creates it internally — must not error.
        let mut criu = Criu::new().unwrap();
        let spec = make_spec_with_ns(LinuxNamespaceType::Ipc, None);
        let mut extra = Vec::new();
        assert!(handle_restoring_namespaces(&mut criu, &spec, &mut extra).is_ok());
    }

    #[test]
    fn test_handle_restoring_namespaces_errors_for_cgroup_with_path() {
        let mut criu = Criu::new().unwrap();
        let spec = make_spec_with_ns(LinuxNamespaceType::Cgroup, Some("/proc/1/ns/cgroup"));
        let mut extra = Vec::new();
        let err = handle_restoring_namespaces(&mut criu, &spec, &mut extra).unwrap_err();
        assert!(err.to_string().contains("cgroup namespace"));
    }

    #[test]
    fn test_handle_restoring_namespaces_ok_for_cgroup_without_path() {
        let mut criu = Criu::new().unwrap();
        let spec = make_spec_with_ns(LinuxNamespaceType::Cgroup, None);
        let mut extra = Vec::new();
        assert!(handle_restoring_namespaces(&mut criu, &spec, &mut extra).is_ok());
    }

    // ── resolve_mount_dest_in_rootfs ──────────────────────────────────────────

    #[test]
    fn test_resolve_mount_dest_symlink_chain() {
        let tmp = tempfile::tempdir().unwrap();
        let rootfs = tmp.path();
        std::fs::create_dir_all(rootfs.join("real/conf")).unwrap();
        // /intermediate -> /real/conf
        std::os::unix::fs::symlink("/real/conf", rootfs.join("intermediate")).unwrap();
        // /conf -> /intermediate  (2-level chain)
        std::os::unix::fs::symlink("/intermediate", rootfs.join("conf")).unwrap();

        assert_eq!(
            resolve_mount_dest_in_rootfs(rootfs, "/conf").unwrap(),
            "/real/conf"
        );
    }

    #[test]
    fn test_resolve_mount_dest_intermediate_symlink() {
        let tmp = tempfile::tempdir().unwrap();
        let rootfs = tmp.path();
        std::fs::create_dir_all(rootfs.join("run")).unwrap();
        std::fs::create_dir_all(rootfs.join("var")).unwrap();
        std::fs::create_dir_all(rootfs.join("real/data")).unwrap();
        std::os::unix::fs::symlink("../run", rootfs.join("var/run")).unwrap();
        std::os::unix::fs::symlink("/real", rootfs.join("alias")).unwrap();

        for (dest, expected) in [
            // the last component does not have to exist
            ("/var/run/secrets", "/run/secrets"),
            ("/alias/data", "/real/data"),
        ] {
            assert_eq!(
                resolve_mount_dest_in_rootfs(rootfs, dest).unwrap(),
                expected
            );
        }
    }

    #[test]
    fn test_resolve_mount_dest_parent_dir_stays_in_rootfs() {
        let tmp = tempfile::tempdir().unwrap();
        let rootfs = tmp.path();
        std::fs::create_dir_all(rootfs.join("proc")).unwrap();
        std::os::unix::fs::symlink("../../../../etc/passwd", rootfs.join("proc/keys")).unwrap();

        assert_eq!(
            resolve_mount_dest_in_rootfs(rootfs, "/proc/keys").unwrap(),
            "/etc/passwd"
        );
        assert_eq!(
            resolve_mount_dest_in_rootfs(rootfs, "/a/../../b").unwrap(),
            "/b"
        );
    }

    #[test]
    fn test_resolve_mount_dest_symlink_loop() {
        let tmp = tempfile::tempdir().unwrap();
        let rootfs = tmp.path();
        std::os::unix::fs::symlink("/loop", rootfs.join("loop")).unwrap();

        assert!(resolve_mount_dest_in_rootfs(rootfs, "/loop").is_err());
    }

    // ── open_work_dir ─────────────────────────────────────────────────────────

    #[test]
    fn test_open_work_dir_creates_missing_directory() {
        let tmp = tempfile::tempdir().unwrap();
        let work_path = tmp.path().join("work");

        // The second call covers an already existing directory.
        for _ in 0..2 {
            let dir = open_work_dir(&work_path).unwrap();
            assert!(dir.metadata().unwrap().is_dir());
        }
    }

    // ── add_external_mount ────────────────────────────────────────────────────

    #[test]
    fn test_add_external_mount_accepts_valid_key() {
        let mut criu = Criu::new().unwrap();
        assert!(add_external_mount(&mut criu, "/data".into(), "/host/data".into()).is_ok());
    }

    #[test]
    fn test_add_external_mount_rejects_invalid_keys() {
        let mut criu = Criu::new().unwrap();
        for key in ["", "/", "//", "/b/data]:/name", "]:"] {
            let err = add_external_mount(&mut criu, key.into(), "/host/data".into()).unwrap_err();
            assert!(
                err.to_string()
                    .contains("invalid external mount destination"),
                "unexpected error for {key:?}: {err}"
            );
        }
    }

    #[test]
    fn test_add_external_mount_rejects_symlink_to_invalid_key() {
        // Mirrors runc's "destination resolves to invalid CRIU key" test: the
        // container replaces the parent of a mount point with symlinks whose
        // targets produce an invalid key once resolved.
        let tmp = tempfile::tempdir().unwrap();
        let rootfs = tmp.path();
        std::fs::create_dir_all(rootfs.join("a")).unwrap();
        for target in ["/b/data]:/name", "/"] {
            let link = rootfs.join("a/data");
            let _ = std::fs::remove_file(&link);
            std::os::unix::fs::symlink(target, &link).unwrap();

            let key = resolve_mount_dest_in_rootfs(rootfs, "/a/data").unwrap();
            let mut criu = Criu::new().unwrap();
            assert!(
                add_external_mount(&mut criu, key.clone(), key).is_err(),
                "symlink to {target:?} must be rejected"
            );
        }
    }
}
