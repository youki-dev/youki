use std::collections::HashSet;
use std::fs::Permissions;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::io::OwnedFd;
use std::path::{Path, PathBuf};

use libc;
use nix::fcntl::{OFlag, open};
use nix::mount::MsFlags;
use nix::sys::stat::{FileStat, Mode, fstat, umask};
use nix::unistd::{Gid, Uid, close};
use oci_spec::runtime::LinuxDevice;
use pathrs::Root;

use super::utils::{mkdir_all, to_sflag};
use crate::syscall::Syscall;
use crate::syscall::syscall::create_syscall;
use crate::utils::PathBufExt;

#[derive(Debug, thiserror::Error)]
pub enum DeviceError {
    #[error("{0:?} is not a valid device path")]
    InvalidDevicePath(std::path::PathBuf),
    #[error("failed syscall to create device")]
    Syscall(#[from] crate::syscall::SyscallError),
    #[error(transparent)]
    Nix(#[from] nix::Error),
    #[error(transparent)]
    Pathrs(#[from] pathrs::error::Error),
    #[error(transparent)]
    Other(Box<dyn std::error::Error + Send + Sync>),
    #[error("{0}")]
    Custom(String),
}

type Result<T> = std::result::Result<T, DeviceError>;

pub(crate) fn open_device_fd(dev_path: &Path) -> nix::Result<(OwnedFd, FileStat)> {
    let owned = open(
        dev_path,
        OFlag::O_PATH | OFlag::O_CLOEXEC,
        Mode::from_bits_truncate(0o000),
    )?;
    let stat = fstat(&owned)?;
    Ok((owned, stat))
}

pub(crate) fn verify_dev_null(stat: &FileStat) -> Result<()> {
    if stat.st_mode & libc::S_IFMT != libc::S_IFCHR {
        return Err(DeviceError::Custom(
            "device is not a character device".to_string(),
        ));
    }

    let actual_major = libc::major(stat.st_rdev) as i64;
    let actual_minor = libc::minor(stat.st_rdev) as i64;
    if actual_major != 1 || actual_minor != 3 {
        return Err(DeviceError::Custom(format!(
            "device dev null major/minor mismatch: expected 1/3, actual {}/{}",
            actual_major, actual_minor
        )));
    }
    Ok(())
}

pub struct Device {
    syscall: Box<dyn Syscall>,
}

impl Default for Device {
    fn default() -> Self {
        Self::new()
    }
}

impl Device {
    pub fn new() -> Device {
        Device {
            syscall: create_syscall(),
        }
    }

    pub fn new_with_syscall(syscall: Box<dyn Syscall>) -> Device {
        Device { syscall }
    }

    pub fn create_devices<'a, I>(&self, rootfs: &Path, devices: I, bind: bool) -> Result<()>
    where
        I: IntoIterator<Item = &'a LinuxDevice>,
    {
        let old_mode = umask(Mode::from_bits_truncate(0o000));
        let mut seen_paths = HashSet::new();
        let result = devices
            .into_iter()
            .filter(|dev| seen_paths.insert(dev.path().as_path()))
            .map(|dev| {
                if !dev.path().is_absolute() {
                    tracing::error!("{:?} is not an absolute device path", dev.path());
                    return Err(DeviceError::InvalidDevicePath(dev.path().to_path_buf()));
                }

                if bind {
                    self.bind_dev(rootfs, dev)
                } else {
                    self.mknod_dev(rootfs, dev)
                }
            })
            .collect::<Result<Vec<_>>>();
        umask(old_mode);
        result.map(|_| ())
    }

    fn bind_dev(&self, rootfs: &Path, dev: &LinuxDevice) -> Result<()> {
        let full_container_path = create_container_dev_path(rootfs, dev)?;
        tracing::debug!(
            "bind_dev with full container path {:?}",
            full_container_path
        );

        let fd = open(
            &full_container_path,
            OFlag::O_RDWR | OFlag::O_CREAT,
            Mode::from_bits_truncate(0o644),
        )
        .inspect_err(|err| {
            tracing::error!("failed to open bind dev {:?}: {}", full_container_path, err);
        })?;
        close(fd)?;
        self.syscall
            .mount(
                Some(dev.path()),
                &full_container_path,
                Some("bind"),
                MsFlags::MS_BIND,
                None,
            )
            .map_err(|err| {
                tracing::error!(
                    ?err,
                    path = ?full_container_path,
                    "failed to mount bind dev",
                );
                err
            })?;

        Ok(())
    }

    fn mknod_dev(&self, rootfs: &Path, dev: &LinuxDevice) -> Result<()> {
        fn makedev(major: i64, minor: i64) -> u64 {
            ((minor & 0xff)
                | ((major & 0xfff) << 8)
                | ((minor & !0xff) << 12)
                | ((major & !0xfff) << 32)) as u64
        }

        let full_container_path = create_container_dev_path(rootfs, dev)?;

        self.syscall
            .mknod(
                &full_container_path,
                to_sflag(dev.typ()),
                Mode::from_bits_truncate(dev.file_mode().unwrap_or(0o666)),
                makedev(dev.major(), dev.minor()),
            )
            .map_err(|err| {
                tracing::error!(
                    ?err,
                    path = ?full_container_path,
                    major = ?dev.major(),
                    minor = ?dev.minor(),
                    "failed to mknod device"
                );

                err
            })?;
        self.syscall
            .chown(
                &full_container_path,
                dev.uid().map(Uid::from_raw),
                dev.gid().map(Gid::from_raw),
            )
            .map_err(|err| {
                tracing::error!(
                    path = ?full_container_path,
                    ?err,
                    uid = ?dev.uid(),
                    gid = ?dev.gid(),
                    "failed to chown device"
                );

                err
            })?;

        Ok(())
    }
}

fn create_container_dev_path(rootfs: &Path, dev: &LinuxDevice) -> Result<PathBuf> {
    let relative_dev_path = dev.path().as_relative().map_err(|err| {
        tracing::error!(
            "failed to convert {:?} to relative path: {}",
            dev.path(),
            err
        );
        DeviceError::Other(err.into())
    })?;
    let resolved_dev_path =
        safe_path::scoped_resolve(rootfs, relative_dev_path).map_err(|err| {
            tracing::error!("failed to resolve {:?} in {rootfs:?}: {err}", dev.path());
            DeviceError::Other(err.into())
        })?;
    let full_container_path = rootfs.join(&resolved_dev_path);

    // create_devices clears the umask so that device nodes get exactly the
    // requested mode. Create missing parent directories with an explicit 0755.
    if let Some(parent) = resolved_dev_path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        Root::open(rootfs)
            .and_then(|root| mkdir_all(&root, parent, &Permissions::from_mode(0o755)))
            .inspect_err(|err| {
                tracing::error!(
                    "failed to create parent dir of {:?}: {}",
                    full_container_path,
                    err
                );
            })?;
    }

    Ok(full_container_path)
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use anyhow::Result;
    use nix::errno::Errno;
    use nix::sys::stat::SFlag;
    use nix::unistd::{Gid, Uid};
    use oci_spec::runtime::{LinuxDeviceBuilder, LinuxDeviceType};

    use super::*;
    use crate::syscall::SyscallError;
    use crate::syscall::test::{ArgName, ChownArgs, MknodArgs, TestHelperSyscall};

    #[test]
    fn test_bind_dev() -> Result<()> {
        let tmp_dir = tempfile::tempdir()?;
        let device = Device::new_with_syscall(Box::<TestHelperSyscall>::default());
        assert!(
            device
                .bind_dev(
                    tmp_dir.path(),
                    &LinuxDeviceBuilder::default()
                        .path(PathBuf::from("/dev/null"))
                        .build()
                        .unwrap(),
                )
                .is_ok()
        );

        let helper = device
            .syscall
            .as_any()
            .downcast_ref::<TestHelperSyscall>()
            .unwrap();
        let mount_args = helper.get_mount_args();
        assert_eq!(1, mount_args.len());
        let got = &mount_args[0];
        assert_eq!(Some(PathBuf::from("/dev/null")), got.source);
        assert_eq!(tmp_dir.path().join("dev").join("null"), got.target);
        assert_eq!(MsFlags::MS_BIND, got.flags);
        assert!(got.data.is_none());
        Ok(())
    }

    #[test]
    fn test_mknod_dev() -> Result<()> {
        let tmp_dir = tempfile::tempdir()?;
        let device = Device::new_with_syscall(Box::<TestHelperSyscall>::default());
        assert!(
            device
                .mknod_dev(
                    tmp_dir.path(),
                    &LinuxDeviceBuilder::default()
                        .path(PathBuf::from("/null"))
                        .major(1)
                        .minor(3)
                        .typ(LinuxDeviceType::C)
                        .file_mode(0o644u32)
                        .uid(1000u32)
                        .gid(1000u32)
                        .build()
                        .unwrap(),
                )
                .is_ok()
        );

        let want_mknod = MknodArgs {
            path: tmp_dir.path().join("null"),
            kind: SFlag::S_IFCHR,
            perm: Mode::S_IRUSR | Mode::S_IWUSR | Mode::S_IRGRP | Mode::S_IROTH,
            dev: 259,
        };
        let got_mknod = &device
            .syscall
            .as_any()
            .downcast_ref::<TestHelperSyscall>()
            .unwrap()
            .get_mknod_args()[0];
        assert_eq!(want_mknod, *got_mknod);

        let want_chown = ChownArgs {
            path: tmp_dir.path().join("null"),
            owner: Some(Uid::from_raw(1000)),
            group: Some(Gid::from_raw(1000)),
        };
        let got_chown = &device
            .syscall
            .as_any()
            .downcast_ref::<TestHelperSyscall>()
            .unwrap()
            .get_chown_args()[0];
        assert_eq!(want_chown, *got_chown);

        Ok(())
    }

    #[test]
    fn test_create_devices() -> Result<()> {
        let tmp_dir = tempfile::tempdir()?;
        let device = Device::new_with_syscall(Box::<TestHelperSyscall>::default());

        let devices = vec![
            LinuxDeviceBuilder::default()
                .path(PathBuf::from("/dev/null"))
                .major(1)
                .minor(3)
                .typ(LinuxDeviceType::C)
                .file_mode(0o644u32)
                .uid(1000u32)
                .gid(1000u32)
                .build()
                .unwrap(),
        ];

        assert!(
            device
                .create_devices(tmp_dir.path(), &devices, true)
                .is_ok()
        );

        let mount_args = device
            .syscall
            .as_any()
            .downcast_ref::<TestHelperSyscall>()
            .unwrap()
            .get_mount_args();
        assert_eq!(1, mount_args.len());
        let bind = &mount_args[0];
        assert_eq!(Some(PathBuf::from("/dev/null")), bind.source);
        assert_eq!(tmp_dir.path().join("dev/null"), bind.target);
        assert_eq!(MsFlags::MS_BIND, bind.flags);
        assert!(bind.data.is_none());

        assert!(
            device
                .create_devices(tmp_dir.path(), &devices, false)
                .is_ok()
        );

        let want = MknodArgs {
            path: tmp_dir.path().join("dev/null"),
            kind: SFlag::S_IFCHR,
            perm: Mode::S_IRUSR | Mode::S_IWUSR | Mode::S_IRGRP | Mode::S_IROTH,
            dev: 259,
        };
        let got = &device
            .syscall
            .as_any()
            .downcast_ref::<TestHelperSyscall>()
            .unwrap()
            .get_mknod_args()[0];
        assert_eq!(want, *got);

        Ok(())
    }

    #[test]
    fn test_create_devices_outside_dev() -> Result<()> {
        let dev: LinuxDevice = serde_json::from_str(
            r#"{
                "path": "/data/custom-null",
                "type": "c",
                "major": 1,
                "minor": 3,
                "fileMode": 438,
                "uid": 0,
                "gid": 0
            }"#,
        )?;

        for bind in [false, true] {
            let tmp_dir = tempfile::tempdir()?;
            let device = Device::new_with_syscall(Box::<TestHelperSyscall>::default());
            device.create_devices(tmp_dir.path(), [&dev], bind)?;

            let helper = device
                .syscall
                .as_any()
                .downcast_ref::<TestHelperSyscall>()
                .unwrap();
            let target = tmp_dir.path().join("data/custom-null");
            assert!(target.parent().unwrap().is_dir());
            assert_eq!(
                std::fs::metadata(target.parent().unwrap())?
                    .permissions()
                    .mode()
                    & 0o7777,
                0o755
            );

            if bind {
                let mounts = helper.get_mount_args();
                assert_eq!(mounts.len(), 1);
                assert_eq!(mounts[0].source, Some(dev.path().clone()));
                assert_eq!(mounts[0].target, target);
                assert_eq!(mounts[0].flags, MsFlags::MS_BIND);
            } else {
                assert_eq!(
                    helper.get_mknod_args(),
                    vec![MknodArgs {
                        path: target.clone(),
                        kind: SFlag::S_IFCHR,
                        perm: Mode::from_bits_truncate(438),
                        dev: 259,
                    }]
                );
                assert_eq!(
                    helper.get_chown_args(),
                    vec![ChownArgs {
                        path: target,
                        owner: Some(Uid::from_raw(0)),
                        group: Some(Gid::from_raw(0)),
                    }]
                );
            }
        }

        Ok(())
    }

    #[test]
    fn test_create_devices_rejects_relative_path() -> Result<()> {
        let tmp_dir = tempfile::tempdir()?;
        let device = Device::new_with_syscall(Box::<TestHelperSyscall>::default());
        let dev = LinuxDeviceBuilder::default()
            .path(PathBuf::from("data/custom-null"))
            .major(1)
            .minor(3)
            .typ(LinuxDeviceType::C)
            .build()?;

        for bind in [false, true] {
            assert!(matches!(
                device.create_devices(tmp_dir.path(), [&dev], bind),
                Err(DeviceError::InvalidDevicePath(path)) if path == *dev.path()
            ));
        }

        let helper = device
            .syscall
            .as_any()
            .downcast_ref::<TestHelperSyscall>()
            .unwrap();
        assert!(helper.get_mount_args().is_empty());
        assert!(helper.get_mknod_args().is_empty());
        assert!(helper.get_chown_args().is_empty());
        Ok(())
    }

    #[test]
    fn test_create_devices_restores_umask_on_error() {
        crate::test_utils::test_in_child_process(|| {
            let expected_mode = Mode::from_bits_truncate(0o027);
            umask(expected_mode);
            let device = Device::new_with_syscall(Box::<TestHelperSyscall>::default());
            let dev = LinuxDeviceBuilder::default()
                .path(PathBuf::from("data/custom-null"))
                .major(1)
                .minor(3)
                .typ(LinuxDeviceType::C)
                .build()
                .unwrap();

            for bind in [false, true] {
                assert!(
                    device
                        .create_devices(Path::new("/rootfs"), [&dev], bind)
                        .is_err()
                );
                assert_eq!(umask(expected_mode), expected_mode);
            }
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn test_create_container_dev_path_follows_leaf_symlink() -> Result<()> {
        let tmp_dir = tempfile::tempdir()?;
        let rootfs = tmp_dir.path();
        std::fs::create_dir(rootfs.join("data"))?;
        std::os::unix::fs::symlink(
            "/backing/nested/custom-null",
            rootfs.join("data/custom-null"),
        )?;
        let dev = LinuxDeviceBuilder::default()
            .path(PathBuf::from("/data/custom-null"))
            .typ(LinuxDeviceType::C)
            .major(1)
            .minor(3)
            .build()?;

        let target = create_container_dev_path(rootfs, &dev)?;

        assert_eq!(target, rootfs.join("backing/nested/custom-null"));
        assert!(target.parent().unwrap().is_dir());
        Ok(())
    }

    #[test]
    fn test_create_container_dev_path_follows_dangling_parent_symlink() -> Result<()> {
        let tmp_dir = tempfile::tempdir()?;
        let rootfs = tmp_dir.path();
        std::os::unix::fs::symlink("/backing", rootfs.join("data"))?;
        let dev = LinuxDeviceBuilder::default()
            .path(PathBuf::from("/data/custom-null"))
            .typ(LinuxDeviceType::C)
            .major(1)
            .minor(3)
            .build()?;

        let target = create_container_dev_path(rootfs, &dev)?;

        assert_eq!(target, rootfs.join("backing/custom-null"));
        assert!(target.parent().unwrap().is_dir());
        Ok(())
    }

    #[test]
    fn test_create_devices_restores_umask_on_syscall_error() {
        crate::test_utils::test_in_child_process(|| {
            let expected_mode = Mode::from_bits_truncate(0o027);
            umask(expected_mode);
            let tmp_dir = tempfile::tempdir().unwrap();
            let dev = LinuxDeviceBuilder::default()
                .path(PathBuf::from("/data/custom-null"))
                .major(1)
                .minor(3)
                .typ(LinuxDeviceType::C)
                .build()
                .unwrap();

            for (bind, syscall) in [
                (false, ArgName::Mknod),
                (false, ArgName::Chown),
                (true, ArgName::Mount),
            ] {
                let helper = TestHelperSyscall::default();
                helper.set_ret_err(syscall, || Err(SyscallError::Nix(Errno::EPERM)));
                let device = Device::new_with_syscall(Box::new(helper));
                assert!(matches!(
                    device.create_devices(tmp_dir.path(), [&dev], bind),
                    Err(DeviceError::Syscall(SyscallError::Nix(Errno::EPERM)))
                ));
                assert_eq!(umask(expected_mode), expected_mode);
            }
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn test_create_devices_deduplicates_duplicate_paths() -> Result<()> {
        let tmp_dir = tempfile::tempdir()?;
        let device = Device::new_with_syscall(Box::<TestHelperSyscall>::default());

        let dev1 = LinuxDeviceBuilder::default()
            .path(PathBuf::from("/dev/null"))
            .major(1)
            .minor(3)
            .typ(LinuxDeviceType::C)
            .file_mode(0o666u32)
            .build()
            .unwrap();
        let dev2 = LinuxDeviceBuilder::default()
            .path(PathBuf::from("/dev/null"))
            .major(1)
            .minor(3)
            .typ(LinuxDeviceType::C)
            .file_mode(0o644u32)
            .build()
            .unwrap();

        device.create_devices(tmp_dir.path(), [&dev1, &dev2], false)?;

        let mknod_args = device
            .syscall
            .as_any()
            .downcast_ref::<TestHelperSyscall>()
            .unwrap()
            .get_mknod_args();
        assert_eq!(
            1,
            mknod_args.len(),
            "expected duplicate device path /dev/null to be mknod'd only once"
        );
        assert_eq!(
            Mode::from_bits_truncate(0o666),
            mknod_args[0].perm,
            "expected first-seen device entry mode (0o666) to be preserved"
        );

        let bind_device = Device::new_with_syscall(Box::<TestHelperSyscall>::default());
        bind_device.create_devices(tmp_dir.path(), [&dev1, &dev2], true)?;
        let mount_args = bind_device
            .syscall
            .as_any()
            .downcast_ref::<TestHelperSyscall>()
            .unwrap()
            .get_mount_args();
        assert_eq!(
            1,
            mount_args.len(),
            "expected duplicate device path /dev/null to be bind-mounted only once"
        );
        Ok(())
    }
}
