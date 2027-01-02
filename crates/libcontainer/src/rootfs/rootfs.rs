use std::collections::HashSet;
use std::mem;
use std::os::fd::{AsFd, OwnedFd};
use std::path::Path;

use nix::mount::MsFlags;
use oci_spec::runtime::{Linux, LinuxNamespaceType, Spec};

use super::device::Device;
use super::mount::{Mount, MountChannels, MountOptions};
use super::symlink::Symlink;
use super::utils::{default_devices, is_bind};
use super::{Result, RootfsError};
use crate::error::MissingSpecError;
use crate::syscall::syscall::create_syscall;
use crate::syscall::{Syscall, linux};

/// Mounts that were set up writable and still have to be made read-only.
///
/// A read-only tmpfs or /dev has to stay writable while the rootfs is set up, because devices,
/// symlinks and submounts are still created in it. `RootFS::prepare_rootfs()` hands these mounts
/// back, and the caller makes them read-only with `make_readonly()` once the setup is done.
#[must_use = "the mounts stay writable until make_readonly() is called"]
#[derive(Debug, Default)]
pub struct PendingReadonly(Vec<OwnedFd>);

impl PendingReadonly {
    pub fn make_readonly(self, syscall: &dyn Syscall) -> Result<()> {
        let mount_attr = linux::MountAttr {
            attr_set: linux::MOUNT_ATTR_RDONLY,
            attr_clr: 0,
            propagation: 0,
            userns_fd: 0,
        };
        for fd in self.0 {
            syscall
                .mount_setattr(
                    fd.as_fd(),
                    Path::new(""),
                    linux::AT_EMPTY_PATH,
                    &mount_attr,
                    mem::size_of::<linux::MountAttr>(),
                )
                .map_err(|err| {
                    tracing::error!(?err, "failed to make a mount read-only");
                    err
                })?;
        }
        Ok(())
    }
}

/// Holds information about rootfs
pub struct RootFS {
    syscall: Box<dyn Syscall>,
}

impl Default for RootFS {
    fn default() -> Self {
        Self::new()
    }
}

impl RootFS {
    pub fn new() -> RootFS {
        RootFS {
            syscall: create_syscall(),
        }
    }

    #[cfg(test)]
    pub fn new_with_syscall(syscall: Box<dyn Syscall>) -> RootFS {
        RootFS { syscall }
    }

    pub fn mount_to_rootfs(
        &self,
        linux: &Linux,
        spec: &Spec,
        rootfs: &Path,
        cgroup_ns: bool,
        mut mount_channels: Option<&mut MountChannels<'_>>,
    ) -> Result<PendingReadonly> {
        let has_mount_ns = linux.namespaces().as_ref().is_some_and(|namespaces| {
            namespaces
                .iter()
                .any(|ns| ns.typ() == LinuxNamespaceType::Mount)
        });
        let mounter = Mount::new();

        // Without a mount namespace, these are the host's mounts. Don't change them.
        if has_mount_ns {
            let flags = prepare_root_propagation(linux.rootfs_propagation().as_deref())?;

            self.syscall
                .mount(None, Path::new("/"), None, flags, None)
                .map_err(|err| {
                    tracing::error!(
                        ?err,
                        ?flags,
                        "failed to change the mount propagation type of the root"
                    );

                    err
                })?;

            mounter.make_parent_mount_private(rootfs)?;
        }

        tracing::debug!("mount root fs {:?}", rootfs);
        self.syscall
            .mount(
                Some(rootfs),
                rootfs,
                None,
                MsFlags::MS_BIND | MsFlags::MS_REC,
                None,
            )
            .map_err(|err| {
                tracing::error!(?rootfs, ?err, "failed to bind mount rootfs");
                err
            })?;

        // The host's mounts may be shared, so keep the container's mounts from
        // propagating to them.
        if !has_mount_ns {
            self.syscall
                .mount(
                    None,
                    rootfs,
                    None,
                    MsFlags::MS_SLAVE | MsFlags::MS_REC,
                    None,
                )
                .map_err(|err| {
                    tracing::error!(?rootfs, ?err, "failed to make rootfs a slave mount");
                    err
                })?;
        }

        let global_options = MountOptions {
            root: rootfs,
            label: linux.mount_label().as_deref(),
            cgroup_ns,
        };

        let mut pending_readonly = Vec::new();
        if let Some(mounts) = spec.mounts() {
            for mount in mounts {
                pending_readonly.extend(mounter.setup_mount(
                    mount,
                    &global_options,
                    mount_channels.as_deref_mut(),
                )?);
            }
        }
        Ok(PendingReadonly(pending_readonly))
    }

    pub fn prepare_rootfs(
        &self,
        spec: &Spec,
        rootfs: &Path,
        bind_devices: bool,
        cgroup_ns: bool,
        mount_channels: Option<&mut MountChannels<'_>>,
    ) -> Result<PendingReadonly> {
        tracing::debug!(?rootfs, "prepare rootfs");
        let linux = spec.linux().as_ref().ok_or(MissingSpecError::Linux)?;

        let pending_readonly =
            self.mount_to_rootfs(linux, spec, rootfs, cgroup_ns, mount_channels)?;

        // A bind-mounted /dev already supplies the devices. Leave the source untouched.
        if spec.mounts().as_ref().is_some_and(|mounts| {
            mounts
                .iter()
                .any(|m| m.destination() == Path::new("/dev") && is_bind(m))
        }) {
            return Ok(pending_readonly);
        }

        let symlinker = Symlink::new();
        symlinker.setup_kcore_symlink(rootfs)?;
        symlinker.setup_default_symlinks(rootfs)?;

        let devicer = Device::new();
        if let Some(added_devices) = linux.devices() {
            let mut path_set = HashSet::new();
            let devices = default_devices();
            added_devices.iter().for_each(|d| {
                path_set.insert(d.path());
            });
            let default = devices.iter().filter(|d| !path_set.contains(d.path()));
            devicer.create_devices(rootfs, added_devices.iter().chain(default), bind_devices)
        } else {
            devicer.create_devices(rootfs, &default_devices(), bind_devices)
        }?;

        symlinker.setup_ptmx(rootfs)?;
        Ok(pending_readonly)
    }

    /// Change propagation type of rootfs as specified in spec.
    pub fn adjust_root_mount_propagation(&self, linux: &Linux) -> Result<()> {
        let rootfs_propagation = linux.rootfs_propagation().as_deref();
        let flags = match rootfs_propagation {
            Some("shared") => Some(MsFlags::MS_SHARED),
            Some("rshared") => Some(MsFlags::MS_SHARED | MsFlags::MS_REC),
            Some("unbindable") => Some(MsFlags::MS_UNBINDABLE),
            Some("runbindable") => Some(MsFlags::MS_UNBINDABLE | MsFlags::MS_REC),
            _ => None,
        };

        if let Some(flags) = flags {
            self.syscall
                .mount(None, Path::new("/"), None, flags, None)
                .map_err(|err| {
                    tracing::error!(
                        ?err,
                        ?flags,
                        "failed to adjust the mount propagation type of the root"
                    );
                    err
                })?;
        }

        Ok(())
    }
}

/// The propagation "/" gets before the rootfs is mounted. The runtime spec names `shared`,
/// `slave`, `private` and `unbindable`; runc and crun also take the recursive spellings
/// (`rshared`, `rslave`, `rprivate`, `runbindable`), which Podman writes. This mount is
/// recursive either way.
fn prepare_root_propagation(rootfs_propagation: Option<&str>) -> Result<MsFlags> {
    let flags = match rootfs_propagation {
        Some("shared" | "rshared") => MsFlags::MS_SHARED,
        Some("private" | "rprivate") => MsFlags::MS_PRIVATE,
        Some("slave" | "rslave" | "unbindable" | "runbindable") | None => MsFlags::MS_SLAVE,
        Some(unknown) => {
            return Err(RootfsError::UnknownRootfsPropagation(unknown.to_string()));
        }
    };
    Ok(MsFlags::MS_REC | flags)
}

#[cfg(test)]
mod tests {

    use std::path::{Path, PathBuf};

    use anyhow::Result;
    use nix::mount::MsFlags;
    use oci_spec::runtime::{
        LinuxBuilder, LinuxNamespaceBuilder, LinuxNamespaceType, MountBuilder, SpecBuilder,
    };

    use crate::rootfs::RootFS;
    use crate::syscall::test::{MountArgs, TestHelperSyscall};

    #[test]
    fn test_prepare_rootfs_preserves_ptmx_only_for_bind_mounted_dev() -> Result<()> {
        for (dest, typ, preserve) in [
            ("/dev", "bind", true),
            ("/dev", "tmpfs", false),
            ("/dev/pts", "bind", false),
        ] {
            let root = tempfile::tempdir()?;
            let source = tempfile::tempdir()?;
            let mount = MountBuilder::default()
                .destination(dest)
                .typ(typ)
                .source(source.path())
                .build()?;
            let spec = SpecBuilder::default().mounts(vec![mount]).build()?;

            // Mount syscalls are mocked, so place the existing entry at the destination.
            std::fs::create_dir(root.path().join("dev"))?;
            let ptmx = root.path().join("dev/ptmx");
            std::fs::write(&ptmx, b"existing")?;

            let _pending_readonly =
                RootFS::new().prepare_rootfs(&spec, root.path(), false, false, None)?;
            assert_eq!(ptmx.is_file(), preserve, "{typ} on {dest}");
        }
        Ok(())
    }

    #[test]
    fn test_mount_to_rootfs_changes_root_propagation_only_with_mount_namespace() -> Result<()> {
        let root = tempfile::tempdir()?;
        let bind = MountArgs {
            source: Some(root.path().to_path_buf()),
            target: root.path().to_path_buf(),
            fstype: None,
            flags: MsFlags::MS_BIND | MsFlags::MS_REC,
            data: None,
        };
        let slave = |target: &Path| MountArgs {
            source: None,
            target: target.to_path_buf(),
            fstype: None,
            flags: MsFlags::MS_SLAVE | MsFlags::MS_REC,
            data: None,
        };
        let mount_ns = LinuxNamespaceBuilder::default()
            .typ(LinuxNamespaceType::Mount)
            .build()?;

        for (namespaces, want) in [
            (vec![mount_ns], vec![slave(Path::new("/")), bind.clone()]),
            (vec![], vec![bind.clone(), slave(root.path())]),
        ] {
            let linux = LinuxBuilder::default().namespaces(namespaces).build()?;
            let spec = SpecBuilder::default().mounts(vec![]).build()?;

            let rootfs = RootFS::new_with_syscall(Box::<TestHelperSyscall>::default());
            let _pending_readonly =
                rootfs.mount_to_rootfs(&linux, &spec, root.path(), false, None)?;

            let helper = rootfs
                .syscall
                .as_any()
                .downcast_ref::<TestHelperSyscall>()
                .expect("RootFS should contain TestHelperSyscall");
            assert_eq!(helper.get_mount_args(), want);
        }
        Ok(())
    }

    // helper function for adjust_root_mount_propagation unit tests
    fn assert_root_mount_propagation(
        propagation_option: Option<&str>,
        expected_flags: Option<MsFlags>,
    ) -> Result<()> {
        // Create OCI Spec with propagation option
        let mut linux_builder = LinuxBuilder::default();
        if let Some(propagation) = propagation_option {
            linux_builder = linux_builder.rootfs_propagation(propagation);
        }
        let linux_spec = linux_builder.build()?;

        // Build mock rootfs
        let rootfs = RootFS::new_with_syscall(Box::<TestHelperSyscall>::default());
        rootfs.adjust_root_mount_propagation(&linux_spec)?;

        // Get mount calls from mock
        let helper = rootfs
            .syscall
            .as_any()
            .downcast_ref::<TestHelperSyscall>()
            .expect("RootFS should contain TestHelperSyscall");
        let mount_args = helper.get_mount_args();

        if let Some(flag) = expected_flags {
            assert_eq!(
                mount_args,
                vec![MountArgs {
                    source: None,
                    target: PathBuf::from("/"),
                    fstype: None,
                    flags: flag,
                    data: None,
                }]
            );
        } else {
            assert!(
                mount_args.is_empty(),
                "expected no mount calls, but mount was called with {mount_args:?}"
            )
        }
        Ok(())
    }

    #[test]
    fn test_shared_root_mount_propagation() -> Result<()> {
        assert_root_mount_propagation(Some("shared"), Some(MsFlags::MS_SHARED))
    }

    #[test]
    fn test_unbindable_root_mount_propagation() -> Result<()> {
        assert_root_mount_propagation(Some("unbindable"), Some(MsFlags::MS_UNBINDABLE))
    }

    #[test]
    fn test_ignore_slave_root_mount_propagation() -> Result<()> {
        assert_root_mount_propagation(Some("slave"), None)
    }

    #[test]
    fn test_ignore_none_inputs_on_root_mount_propagation() -> Result<()> {
        assert_root_mount_propagation(None, None)
    }

    #[test]
    fn test_recursive_root_mount_propagation() -> Result<()> {
        assert_root_mount_propagation(Some("rshared"), Some(MsFlags::MS_SHARED | MsFlags::MS_REC))?;
        assert_root_mount_propagation(
            Some("runbindable"),
            Some(MsFlags::MS_UNBINDABLE | MsFlags::MS_REC),
        )?;
        assert_root_mount_propagation(Some("rslave"), None)?;
        assert_root_mount_propagation(Some("rprivate"), None)
    }

    #[test]
    fn test_pending_readonly_makes_mounts_readonly() -> Result<()> {
        use super::PendingReadonly;
        use crate::syscall::linux;

        let tmp = tempfile::tempdir()?;
        let fds = ["dev", "etc"]
            .iter()
            .map(|dir| {
                let path = tmp.path().join(dir);
                std::fs::create_dir(&path)?;
                Ok(std::fs::File::open(path)?.into())
            })
            .collect::<Result<Vec<_>>>()?;

        let syscall = TestHelperSyscall::default();
        PendingReadonly(fds).make_readonly(&syscall)?;

        let setattr = syscall.get_mount_setattr_args();
        assert_eq!(setattr.len(), 2);
        for args in setattr {
            assert_eq!(args.flags, linux::AT_EMPTY_PATH);
            assert_eq!(args.attr_set, linux::MOUNT_ATTR_RDONLY);
            assert_eq!(args.attr_clr, 0);
        }
        Ok(())
    }

    #[test]
    fn test_prepare_root_propagation() {
        use super::prepare_root_propagation;
        for (value, want) in [
            (None, MsFlags::MS_SLAVE),
            (Some("slave"), MsFlags::MS_SLAVE),
            (Some("rslave"), MsFlags::MS_SLAVE),
            (Some("unbindable"), MsFlags::MS_SLAVE),
            (Some("runbindable"), MsFlags::MS_SLAVE),
            (Some("shared"), MsFlags::MS_SHARED),
            (Some("rshared"), MsFlags::MS_SHARED),
            (Some("private"), MsFlags::MS_PRIVATE),
            (Some("rprivate"), MsFlags::MS_PRIVATE),
        ] {
            assert_eq!(
                prepare_root_propagation(value).unwrap(),
                MsFlags::MS_REC | want,
                "{value:?}"
            );
        }
        assert!(prepare_root_propagation(Some("rsomething")).is_err());
    }
}
