use std::fs::Permissions;
use std::io::{BufRead, BufReader, ErrorKind};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;
#[cfg(feature = "v1")]
use std::{borrow::Cow, collections::HashMap};
use std::{fs, mem};

use libcgroups::common::CgroupSetup::{Hybrid, Legacy, Unified};
#[cfg(feature = "v1")]
use libcgroups::common::DEFAULT_CGROUP_ROOT;
use nix::NixPath;
use nix::dir::Dir;
use nix::errno::Errno;
use nix::fcntl::{AtFlags, OFlag, open, openat, readlinkat};
use nix::mount::MsFlags;
use nix::sys::stat::{FchmodatFlags, Mode, SFlag, fchmodat, fstat, fstatat, mkdirat, mknodat};
use nix::sys::statfs::{PROC_SUPER_MAGIC, fstatfs};
use nix::unistd::{Gid, Uid, fchownat, symlinkat};
use oci_spec::runtime::{Mount as SpecMount, MountBuilder as SpecMountBuilder};
use pathrs::Root;
use pathrs::flags::OpenFlags;
use pathrs::procfs::{ProcfsBase, ProcfsHandle};
#[cfg(feature = "v1")]
use procfs::process::Process;
use procfs::process::{MountInfo, MountOptFields};
use procfs::{FromRead, ProcessCGroups};

#[cfg(feature = "v1")]
use super::symlink::Symlink;
use super::symlink::SymlinkError;
use super::utils::{MountOptionConfig, is_bind, is_recursive_bind, mkdir_all, parse_mount};
use crate::container::mount_validation::is_idmap_requested;
use crate::process::channel;
use crate::syscall::syscall::create_syscall;
use crate::syscall::{Syscall, SyscallError, linux};
use crate::utils::{PathBufExt, retry};

const MAX_EBUSY_MOUNT_ATTEMPTS: u32 = 3;
// runc has a retry interval of 100ms. We are following this.
// https://github.com/opencontainers/runc/blob/v1.3.0/libcontainer/rootfs_linux.go#L1235
#[cfg(not(test))]
const MOUNT_RETRY_DELAY_MS: u64 = 100;
// In tests, there is no need to delay, so set it to 0ms.
#[cfg(test)]
const MOUNT_RETRY_DELAY_MS: u64 = 0;

#[derive(Debug, thiserror::Error)]
pub enum MountError {
    #[error("no source in mount spec")]
    NoSource,
    #[error("io error")]
    Io(#[from] std::io::Error),
    #[error("syscall")]
    Syscall(#[from] crate::syscall::SyscallError),
    #[error("nix error")]
    Nix(#[from] nix::Error),
    #[error("failed to build oci spec")]
    SpecBuild(#[from] oci_spec::OciSpecError),
    #[error(transparent)]
    Other(Box<dyn std::error::Error + Send + Sync>),
    #[error("{0}")]
    Custom(String),
    #[error("symlink")]
    Symlink(#[from] SymlinkError),
    #[error("procfs failed")]
    Procfs(#[from] procfs::ProcError),
    #[error("unknown mount option: {0}")]
    UnsupportedMountOption(String),
    #[error(transparent)]
    Pathrs(#[from] pathrs::error::Error),
    #[error("failed to copy up {dest:?} into the tmpfs")]
    TmpCopyUp {
        dest: PathBuf,
        source: std::io::Error,
    },
}

type Result<T> = std::result::Result<T, MountError>;

pub struct MountChannels<'a> {
    pub main: &'a mut channel::MainSender,
    pub init: &'a mut channel::InitReceiver,
}

pub trait MountInfoProvider {
    fn mountinfo(&self) -> Result<Vec<MountInfo>>;
}

/// Default provider that reads mountinfo from /proc via procfs.
pub struct ProcMountInfoProvider;

impl ProcMountInfoProvider {
    pub fn new() -> Self {
        ProcMountInfoProvider
    }
}

impl MountInfoProvider for ProcMountInfoProvider {
    fn mountinfo(&self) -> Result<Vec<MountInfo>> {
        let reader = BufReader::new(ProcfsHandle::new()?.open(
            ProcfsBase::ProcSelf,
            "mountinfo",
            OpenFlags::O_RDONLY | OpenFlags::O_CLOEXEC,
        )?);

        let mount_infos: Vec<MountInfo> = reader
            .lines()
            .map(|lr| {
                lr.map_err(MountError::from)
                    .and_then(|s| MountInfo::from_line(&s).map_err(MountError::from))
            })
            .collect::<Result<_>>()?;
        Ok(mount_infos)
    }
}

#[derive(Debug)]
pub struct MountOptions<'a> {
    pub root: &'a Path,
    pub label: Option<&'a str>,
    #[allow(dead_code)]
    pub cgroup_ns: bool,
}

pub struct Mount {
    syscall: Box<dyn Syscall>,
    mountinfo_provider: Box<dyn MountInfoProvider>,
    selinux_enabled: bool,
}

impl Default for Mount {
    fn default() -> Self {
        Self::new()
    }
}

impl Mount {
    pub fn new() -> Mount {
        Mount {
            syscall: create_syscall(),
            mountinfo_provider: Box::new(ProcMountInfoProvider::new()),
            selinux_enabled: Path::new("/sys/fs/selinux").exists(),
        }
    }

    pub fn with_mountinfo_provider<P: MountInfoProvider + 'static>(mut self, provider: P) -> Self {
        self.mountinfo_provider = Box::new(provider);
        self
    }

    fn create_bind_mount_destination(
        root: &Root,
        container_dest: &Path,
        src_is_dir: bool,
    ) -> Result<()> {
        let dir_perm = Permissions::from_mode(0o755);

        if src_is_dir {
            mkdir_all(root, container_dest, &dir_perm)?;
        } else {
            let parent = container_dest
                .parent()
                .ok_or(MountError::Custom("destination has no parent".to_string()))?;
            mkdir_all(root, parent, &dir_perm)?;

            match root.create_file(
                container_dest,
                OpenFlags::O_EXCL
                    | OpenFlags::O_CREAT
                    | OpenFlags::O_NOFOLLOW
                    | OpenFlags::O_CLOEXEC,
                &Permissions::from_mode(0o644),
            ) {
                Ok(_) => Ok(()),
                // If we get here, the file is already present, so continue.
                Err(create_err) => root
                    .resolve(container_dest)
                    .map(|_| ())
                    .map_err(|_| create_err),
            }?;
        }

        Ok(())
    }

    fn check_mount_destination(
        &self,
        root: &Root,
        dest_fd: BorrowedFd<'_>,
        mount: &SpecMount,
        src_fd: Option<BorrowedFd<'_>>,
    ) -> Result<()> {
        let procfs = ProcfsHandle::new()?;
        let real_path = |fd: BorrowedFd<'_>| {
            procfs.readlink(ProcfsBase::ProcThreadSelf, format!("fd/{}", fd.as_raw_fd()))
        };
        let real_rootfs = real_path(root.as_fd())?;
        let real_dest = real_path(dest_fd)?;
        if !real_dest.starts_with(&real_rootfs) {
            return Err(MountError::Custom(format!(
                "mountpoint {real_dest:?} is outside of rootfs {real_rootfs:?}"
            )));
        }
        if real_dest == real_rootfs {
            return Err(MountError::Custom(format!(
                "mountpoint {real_dest:?} is on the top of rootfs {real_rootfs:?}"
            )));
        }
        self.check_proc_mount(&real_rootfs, &real_dest, mount, src_fd)
            .inspect_err(|err| {
                tracing::error!(
                    ?err,
                    destination = ?mount.destination(),
                    resolved = ?real_dest,
                    "proc-safety check failed"
                );
            })
    }

    fn mount_idmapped(
        &self,
        mount: &SpecMount,
        options: &MountOptions,
        mount_option_config: &MountOptionConfig,
        mount_channels: &mut MountChannels<'_>,
    ) -> Result<()> {
        let root = Root::open(options.root)?;
        let container_dest = mount.destination();
        mount_channels.main.request_mount_fd().map_err(|err| {
            tracing::error!("failed to request mount fd: {}", err);
            MountError::Other(err.into())
        })?;
        let mount_fd = match mount_channels.init.wait_for_mount_fd_reply() {
            Ok(fd) => fd,
            Err(channel::ChannelError::MountFdError(err)) => {
                return Err(MountError::Custom(err));
            }
            Err(err) => {
                tracing::error!("failed to receive mount fd: {}", err);
                return Err(MountError::Other(err.into()));
            }
        };

        let source_is_dir = fstat(&mount_fd)?.st_mode & libc::S_IFMT == libc::S_IFDIR;
        Self::create_bind_mount_destination(&root, container_dest, source_is_dir)?;
        let dest: OwnedFd = root.resolve(container_dest)?.into();
        let dest_fd = dest.as_fd();
        self.check_mount_destination(&root, dest_fd, mount, Some(mount_fd.as_fd()))?;

        let attr_set_from_flags = self.mount_flag_to_attr(&mount_option_config.flags);
        let mut mount_attr = linux::MountAttr {
            attr_set: attr_set_from_flags,
            attr_clr: 0,
            propagation: 0,
            userns_fd: 0,
        };
        self.apply_atime_from_msflags(
            &mut mount_attr,
            attr_set_from_flags,
            mount_option_config.flags,
        );
        self.syscall.mount_setattr(
            mount_fd.as_fd(),
            Path::new(""),
            linux::AT_EMPTY_PATH,
            &mount_attr,
            mem::size_of::<linux::MountAttr>(),
        )?;

        if let Some(rec_attr) = &mount_option_config.rec_attr {
            self.syscall.mount_setattr(
                mount_fd.as_fd(),
                Path::new(""),
                linux::AT_EMPTY_PATH | linux::AT_RECURSIVE,
                rec_attr,
                mem::size_of::<linux::MountAttr>(),
            )?;
        }

        self.syscall.move_mount(
            mount_fd.as_fd(),
            None,
            dest_fd,
            None,
            linux::MOVE_MOUNT_T_EMPTY_PATH | linux::MOVE_MOUNT_F_EMPTY_PATH,
        )?;

        self.apply_mount_propagation(
            options.root,
            container_dest,
            &mount_option_config.propagation_flags,
        )?;

        Ok(())
    }

    pub fn setup_mount(
        &self,
        mount: &SpecMount,
        options: &MountOptions,
        mut mount_channels: Option<&mut MountChannels<'_>>,
    ) -> Result<Option<OwnedFd>> {
        tracing::debug!("mounting {:?}", mount);
        let mut mount_option_config = parse_mount(mount)?;
        let mut deferred_ro_fd = None;

        // Spec validation rejects non-bind idmapped mounts, so returning here cannot
        // take a cgroup, proc or sysfs mount away from the type match below.
        if is_idmap_requested(mount) {
            let mount_channels = mount_channels.take().ok_or_else(|| {
                MountError::Custom("idmapped mount requires mount fd channel".to_string())
            })?;
            self.mount_idmapped(mount, options, &mount_option_config, mount_channels)?;
            return Ok(None);
        }

        match mount.typ().as_deref() {
            Some("cgroup") => {
                let cgroup_setup = libcgroups::common::get_cgroup_setup().map_err(|err| {
                    tracing::error!("failed to determine cgroup setup: {}", err);
                    MountError::Other(err.into())
                })?;
                match cgroup_setup {
                    Legacy | Hybrid => {
                        #[cfg(not(feature = "v1"))]
                        panic!(
                            "libcontainer can't run in a Legacy or Hybrid cgroup setup without the v1 feature"
                        );
                        #[cfg(feature = "v1")]
                        self.mount_cgroup_v1(mount, options).map_err(|err| {
                            tracing::error!("failed to mount cgroup v1: {}", err);
                            err
                        })?
                    }
                    Unified => {
                        #[cfg(not(feature = "v2"))]
                        panic!(
                            "libcontainer can't run in a Unified cgroup setup without the v2 feature"
                        );
                        #[cfg(feature = "v2")]
                        self.mount_cgroup_v2(mount, options, &mount_option_config)
                            .map_err(|err| {
                                tracing::error!("failed to mount cgroup v2: {}", err);
                                err
                            })?
                    }
                }
            }
            // procfs and sysfs are special because we need to ensure they are actually
            // mounted on a specific path in a container without any funny business.
            // Ref: https://github.com/opencontainers/runc/security/advisories/GHSA-fh74-hm69-rqjw
            Some(typ @ ("proc" | "sysfs")) => {
                let dest_path = options
                    .root
                    .join_safely(Path::new(mount.destination()).normalize())
                    .map_err(|err| {
                        tracing::error!(
                            "could not join rootfs path with mount destination {:?}: {}",
                            mount.destination(),
                            err
                        );
                        MountError::Other(err.into())
                    })?;

                match fs::symlink_metadata(&dest_path) {
                    Ok(m) if !m.is_dir() => {
                        return Err(MountError::Other(
                            format!("filesystem {} must be mounted on ordinary directory", typ)
                                .into(),
                        ));
                    }
                    Err(e) if e.kind() != ErrorKind::NotFound => {
                        return Err(MountError::Other(
                            format!("symlink_metadata failed for {}: {}", dest_path.display(), e)
                                .into(),
                        ));
                    }
                    _ => {}
                }

                self.mount_into_container(mount, options.root, &mount_option_config, options.label)
                    .map_err(|err| {
                        tracing::error!("failed to mount {:?}: {}", mount, err);
                        err
                    })?;
            }
            _ => {
                let defer_readonly = defers_readonly(mount, mount_option_config.flags);
                if defer_readonly {
                    // Made read-only by PendingReadonly once the rootfs is set up.
                    mount_option_config.flags.remove(MsFlags::MS_RDONLY);
                }
                self.mount_into_container(mount, options.root, &mount_option_config, options.label)
                    .map_err(|err| {
                        tracing::error!("failed to mount {:?}: {}", mount, err);
                        err
                    })?;
                if defer_readonly {
                    // Keep an fd to this mount so that PendingReadonly can make it read-only
                    // later. The path cannot be used for that: if another mount is stacked on
                    // the same destination, the path would resolve to that mount instead of
                    // this one.
                    //
                    // This differs from runc, which remounts by path: there the mount on top
                    // becomes read-only and this one stays writable.
                    let root = Root::open(options.root)?;
                    deferred_ro_fd = Some(root.resolve(mount.destination())?.into());
                }
            }
        }

        Ok(deferred_ro_fd)
    }

    #[cfg(feature = "v1")]
    fn mount_cgroup_v1(&self, cgroup_mount: &SpecMount, options: &MountOptions) -> Result<()> {
        tracing::debug!("mounting cgroup v1 filesystem");
        // create tmpfs into which the cgroup subsystems will be mounted
        let tmpfs = SpecMountBuilder::default()
            .source("tmpfs")
            .typ("tmpfs")
            .destination(cgroup_mount.destination())
            .options(
                ["noexec", "nosuid", "nodev", "mode=755"]
                    .iter()
                    .map(|o| o.to_string())
                    .collect::<Vec<String>>(),
            )
            .build()
            .map_err(|err| {
                tracing::error!("failed to build tmpfs for cgroup: {}", err);
                err
            })?;

        self.setup_mount(&tmpfs, options, None).map_err(|err| {
            tracing::error!("failed to mount tmpfs for cgroup: {}", err);
            err
        })?;

        // get all cgroup mounts on the host system
        let host_mounts: Vec<PathBuf> = libcgroups::v1::util::list_subsystem_mount_points()
            .map_err(|err| {
                tracing::error!("failed to get subsystem mount points: {}", err);
                MountError::Other(err.into())
            })?
            .into_iter()
            .filter(|p| p.as_path().starts_with(DEFAULT_CGROUP_ROOT))
            .collect();
        tracing::debug!("cgroup mounts: {:?}", host_mounts);

        // get process cgroups
        let ppid = std::os::unix::process::parent_id();
        // The non-zero ppid means that the PID Namespace is not separated.
        let ppid = if ppid == 0 { std::process::id() } else { ppid };
        let root_cgroups = Process::new(ppid as i32)?.cgroups()?.0;
        let process_cgroups: HashMap<String, String> =
            ProcessCGroups::from_read(ProcfsHandle::new()?.open(
                ProcfsBase::ProcSelf,
                "cgroup",
                OpenFlags::O_RDONLY | OpenFlags::O_CLOEXEC,
            )?)?
            .into_iter()
            .map(|c| {
                let hierarchy = c.hierarchy;
                // When youki itself is running inside a container, the cgroup path
                // will include the path of pid-1, which needs to be stripped before
                // mounting.
                let root_pathname = root_cgroups
                    .iter()
                    .find(|c| c.hierarchy == hierarchy)
                    .map(|c| c.pathname.as_ref())
                    .unwrap_or("");
                let path = c
                    .pathname
                    .strip_prefix(root_pathname)
                    .unwrap_or(&c.pathname);
                (c.controllers.join(","), path.to_owned())
            })
            .collect();
        tracing::debug!("Process cgroups: {:?}", process_cgroups);

        let cgroup_root = options
            .root
            .join_safely(cgroup_mount.destination())
            .map_err(|err| {
                tracing::error!(
                    "could not join rootfs path with cgroup mount destination: {}",
                    err
                );
                MountError::Other(err.into())
            })?;
        tracing::debug!("cgroup root: {:?}", cgroup_root);

        let symlink = Symlink::new();

        // setup cgroup mounts for container
        for host_mount in &host_mounts {
            if let Some(subsystem_name) = host_mount.file_name().and_then(|n| n.to_str()) {
                if options.cgroup_ns {
                    self.setup_namespaced_subsystem(
                        cgroup_mount,
                        options,
                        subsystem_name,
                        subsystem_name == "systemd",
                    )?;
                } else {
                    self.setup_emulated_subsystem(
                        cgroup_mount,
                        options,
                        subsystem_name,
                        subsystem_name == "systemd",
                        host_mount,
                        &process_cgroups,
                    )?;
                }

                symlink.setup_comount_symlinks(&cgroup_root, subsystem_name)?;
            } else {
                tracing::warn!("could not get subsystem name from {:?}", host_mount);
            }
        }

        Ok(())
    }

    // On some distros cgroup subsystems are comounted e.g. cpu,cpuacct or net_cls,net_prio. These systems
    // have to be comounted in the container as well as the kernel will reject trying to mount them separately.
    #[cfg(feature = "v1")]
    fn setup_namespaced_subsystem(
        &self,
        cgroup_mount: &SpecMount,
        options: &MountOptions,
        subsystem_name: &str,
        named: bool,
    ) -> Result<()> {
        tracing::debug!(
            "Mounting (namespaced) {:?} cgroup subsystem",
            subsystem_name
        );
        let subsystem_mount = SpecMountBuilder::default()
            .source("cgroup")
            .typ("cgroup")
            .destination(cgroup_mount.destination().join(subsystem_name))
            .options(
                ["noexec", "nosuid", "nodev"]
                    .iter()
                    .map(|o| o.to_string())
                    .collect::<Vec<String>>(),
            )
            .build()
            .map_err(|err| {
                tracing::error!("failed to build {subsystem_name} mount: {err}");
                err
            })?;

        let data: Cow<str> = if named {
            format!("name={subsystem_name}").into()
        } else {
            subsystem_name.into()
        };

        let mount_options_config = MountOptionConfig {
            flags: MsFlags::MS_NOEXEC | MsFlags::MS_NOSUID | MsFlags::MS_NODEV,
            data: vec![data.into_owned()],
            rec_attr: None,
            propagation_flags: vec![],
            tmpcopyup: false,
            apply_recursive_idmap: false,
        };

        self.mount_into_container(
            &subsystem_mount,
            options.root,
            &mount_options_config,
            options.label,
        )
        .map_err(|err| {
            tracing::error!("failed to mount {subsystem_mount:?}: {err}");
            err
        })
    }

    #[cfg(feature = "v1")]
    fn setup_emulated_subsystem(
        &self,
        cgroup_mount: &SpecMount,
        options: &MountOptions,
        subsystem_name: &str,
        named: bool,
        host_mount: &Path,
        process_cgroups: &HashMap<String, String>,
    ) -> Result<()> {
        tracing::debug!("Mounting (emulated) {:?} cgroup subsystem", subsystem_name);
        let named_hierarchy: Cow<str> = if named {
            format!("name={subsystem_name}").into()
        } else {
            subsystem_name.into()
        };

        if let Some(proc_path) = process_cgroups.get(named_hierarchy.as_ref()) {
            let emulated = SpecMountBuilder::default()
                .source(
                    host_mount
                        .join_safely(proc_path.as_str())
                        .map_err(|err| {
                            tracing::error!(
                                "failed to join mount source for {subsystem_name} subsystem: {}",
                                err
                            );
                            MountError::Other(err.into())
                        })?,
                )
                .destination(
                    cgroup_mount
                        .destination()
                        .join_safely(subsystem_name)
                        .map_err(|err| {
                            tracing::error!(
                                "failed to join mount destination for {subsystem_name} subsystem: {}",
                                err
                            );
                            MountError::Other(err.into())
                        })?,
                )
                .typ("bind")
                .options(
                    ["rw", "rbind"]
                        .iter()
                        .map(|o| o.to_string())
                        .collect::<Vec<String>>(),
                )
                .build()?;
            tracing::debug!("Mounting emulated cgroup subsystem: {:?}", emulated);

            self.setup_mount(&emulated, options, None).map_err(|err| {
                tracing::error!("failed to mount {subsystem_name} cgroup hierarchy: {}", err);
                err
            })?;
        } else {
            tracing::warn!("Could not mount {:?} cgroup subsystem", subsystem_name);
        }

        Ok(())
    }

    #[cfg(feature = "v2")]
    fn mount_cgroup_v2(
        &self,
        cgroup_mount: &SpecMount,
        options: &MountOptions,
        mount_option_config: &MountOptionConfig,
    ) -> Result<()> {
        tracing::debug!("Mounting cgroup v2 filesystem");

        let cgroup_mount = SpecMountBuilder::default()
            .typ("cgroup2")
            .source("cgroup")
            .destination(cgroup_mount.destination())
            .options(Vec::new())
            .build()?;
        tracing::debug!("{:?}", cgroup_mount);

        if self
            .mount_into_container(
                &cgroup_mount,
                options.root,
                mount_option_config,
                options.label,
            )
            .is_err()
        {
            let host_mount = libcgroups::v2::util::get_unified_mount_point().map_err(|err| {
                tracing::error!("failed to get unified mount point: {}", err);
                MountError::Other(err.into())
            })?;

            let process_cgroup = ProcessCGroups::from_read(ProcfsHandle::new()?.open(
                ProcfsBase::ProcSelf,
                "cgroup",
                OpenFlags::O_RDONLY | OpenFlags::O_CLOEXEC,
            )?)?
            .into_iter()
            .find(|c| c.hierarchy == 0)
            .map(|c| PathBuf::from(c.pathname).normalize())
            .ok_or_else(|| MountError::Custom("failed to find unified process cgroup".into()))?;

            let bind_mount = SpecMountBuilder::default()
                .typ("bind")
                .source(host_mount.join_safely(process_cgroup).map_err(|err| {
                    tracing::error!("failed to join host mount for cgroup hierarchy: {}", err);
                    MountError::Other(err.into())
                })?)
                .destination(cgroup_mount.destination())
                .options(Vec::new())
                .build()
                .map_err(|err| {
                    tracing::error!("failed to build cgroup bind mount: {}", err);
                    err
                })?;
            tracing::debug!("{:?}", bind_mount);

            let mut mount_option_config = (*mount_option_config).clone();
            mount_option_config.flags |= MsFlags::MS_BIND;
            self.mount_into_container(
                &bind_mount,
                options.root,
                &mount_option_config,
                options.label,
            )
            .map_err(|err| {
                tracing::error!("failed to bind mount cgroup hierarchy: {}", err);
                err
            })?;
        }

        Ok(())
    }

    /// Make parent mount of rootfs private if it was shared, which is required by pivot_root.
    /// It also makes sure following bind mount does not propagate in other namespaces.
    pub fn make_parent_mount_private(&self, rootfs: &Path) -> Result<MountInfo> {
        let mount_infos = self.mountinfo_provider.mountinfo()?;
        let parent_mount = find_parent_mount(rootfs, mount_infos)?;

        // check parent mount has 'shared' propagation type
        if parent_mount
            .opt_fields
            .iter()
            .any(|field| matches!(field, MountOptFields::Shared(_)))
        {
            self.syscall.mount(
                None,
                &parent_mount.mount_point,
                None,
                MsFlags::MS_PRIVATE,
                None,
            )?;
        }
        Ok(parent_mount)
    }

    fn mount_into_container(
        &self,
        m: &SpecMount,
        rootfs: &Path,
        mount_option_config: &MountOptionConfig,
        label: Option<&str>,
    ) -> Result<()> {
        let typ = m.typ().as_deref();
        let mut data_options = mount_option_config.data.clone();

        let mut xattr_label = None;
        if let Some(l) = label {
            if self.selinux_enabled {
                match mount_label_how(typ) {
                    MountLabelHow::None => {}
                    MountLabelHow::Context => data_options.push(format!("context={}", l)),
                    MountLabelHow::Xattr => xattr_label = Some(l),
                }
            } else {
                tracing::debug!("ignoring mount label because SELinux is disabled");
            }
        }

        let root = Root::open(rootfs)?;
        let container_dest = m.destination();

        // If the original target exists, copy its mode for the tmpfs mount.
        if typ == Some("tmpfs") && !data_options.iter().any(|o| o.starts_with("mode=")) {
            if let Some(mode) = existing_dest_mode(&root, container_dest)? {
                data_options.push(format!("mode={mode:04o}"));
            }
        }

        let source = m.source().as_ref().ok_or(MountError::NoSource)?;
        let dir_perm = Permissions::from_mode(0o755);
        let src_fd = if is_bind(m) {
            let src_fd = open(source, OFlag::O_PATH | OFlag::O_CLOEXEC, Mode::empty())
                .inspect_err(|err| {
                    tracing::error!("failed to open bind mount source {:?}: {}", source, err);
                })?;

            let src_is_dir = fstat(&src_fd)?.st_mode & libc::S_IFMT == libc::S_IFDIR;
            Self::create_bind_mount_destination(&root, container_dest, src_is_dir)?;

            Some(src_fd)
        } else {
            mkdir_all(&root, container_dest, &dir_perm)?;
            None
        };

        let dest: OwnedFd = root.resolve(container_dest)?.into();
        let dest_fd = dest.as_fd();

        self.check_mount_destination(&root, dest_fd, m, src_fd.as_ref().map(|fd| fd.as_fd()))?;

        // fd-based mount flow:
        // - bind: open_tree -> mount_setattr -> move_mount
        // - nonbind: fsopen -> fsconfig -> fsmount -> mount_setattr -> move_mount
        if let Some(src_fd) = src_fd {
            let mut open_tree_flags: libc::c_uint = (libc::OPEN_TREE_CLOEXEC as libc::c_uint)
                | (libc::OPEN_TREE_CLONE as libc::c_uint)
                | (libc::AT_EMPTY_PATH as libc::c_uint);
            if is_recursive_bind(m) {
                open_tree_flags |= libc::AT_RECURSIVE as libc::c_uint;
            };

            let mount_fd_owned =
                self.syscall
                    .open_tree(src_fd.as_raw_fd(), None, open_tree_flags)?;
            let mount_fd = mount_fd_owned.as_fd();

            // mount_setattr
            let attr_set_from_flags = self.mount_flag_to_attr(&mount_option_config.flags);
            let mut mount_attr = linux::MountAttr {
                attr_set: 0,
                attr_clr: 0,
                propagation: 0,
                userns_fd: 0,
            };
            mount_attr.attr_set |= attr_set_from_flags;

            self.apply_atime_from_msflags(
                &mut mount_attr,
                attr_set_from_flags,
                mount_option_config.flags,
            );

            self.syscall.mount_setattr(
                mount_fd,
                Path::new(""),
                linux::AT_EMPTY_PATH,
                &mount_attr,
                mem::size_of::<linux::MountAttr>(),
            )?;

            // rec_attr is applied recursively
            if let Some(rec_attr) = &mount_option_config.rec_attr {
                self.syscall.mount_setattr(
                    mount_fd,
                    Path::new(""),
                    linux::AT_EMPTY_PATH | linux::AT_RECURSIVE,
                    rec_attr,
                    mem::size_of::<linux::MountAttr>(),
                )?;
            }

            // move_mount
            self.syscall.move_mount(
                mount_fd,
                None,
                dest_fd,
                None,
                linux::MOVE_MOUNT_T_EMPTY_PATH | linux::MOVE_MOUNT_F_EMPTY_PATH,
            )?;
        } else {
            let mount_fn = || -> Result<()> {
                // fsopen
                let fsfd_owned = self.syscall.fsopen(typ, 0)?;
                let fsfd = fsfd_owned.as_fd();

                // fsconfig
                let src_str = source
                    .as_os_str()
                    .to_str()
                    .ok_or(SyscallError::Nix(Errno::EINVAL))?;
                let configure = || -> std::result::Result<(), SyscallError> {
                    self.syscall.fsconfig(
                        fsfd,
                        linux::FSCONFIG_SET_STRING as u32,
                        Some("source"),
                        Some(src_str),
                        0,
                    )?;

                    // These are superblock flags, so mount_setattr cannot apply them.
                    for (flag, option) in [
                        (MsFlags::MS_SYNCHRONOUS, "sync"),
                        (MsFlags::MS_DIRSYNC, "dirsync"),
                    ] {
                        if mount_option_config.flags.contains(flag) {
                            self.syscall.fsconfig(
                                fsfd,
                                linux::FSCONFIG_SET_FLAG as u32,
                                Some(option),
                                None,
                                0,
                            )?;
                        }
                    }

                    for opt in data_options.iter().filter(|s| !s.is_empty()) {
                        if let Some((k, v)) = opt.split_once('=') {
                            self.syscall.fsconfig(
                                fsfd,
                                linux::FSCONFIG_SET_STRING as u32,
                                Some(k),
                                Some(v),
                                0,
                            )?;
                        } else {
                            self.syscall.fsconfig(
                                fsfd,
                                linux::FSCONFIG_SET_FLAG as u32,
                                Some(opt),
                                None,
                                0,
                            )?;
                        };
                    }

                    self.syscall
                        .fsconfig(fsfd, linux::FSCONFIG_CMD_CREATE as u32, None, None, 0)
                };
                // fsconfig rejects some options mount(2) takes, e.g. a lowerdir over 255 bytes.
                if let Err(err) = configure() {
                    // The copy-up and the xattr label need the detached mount.
                    if mount_option_config.tmpcopyup || xattr_label.is_some() {
                        return Err(err.into());
                    }
                    tracing::debug!(?err, "fsconfig failed, falling back to mount(2)");
                    return self.legacy_mount(
                        m,
                        source,
                        &root,
                        dest_fd,
                        mount_option_config,
                        &data_options,
                    );
                }

                // fsmount
                let mount_fd_owned = self.syscall.fsmount(fsfd, 0, None)?;
                let mount_fd = mount_fd_owned.as_fd();

                // Copy up while the tmpfs is still writable, before a "ro" is applied.
                if mount_option_config.tmpcopyup {
                    copy_recursive_fd_to_fd(dest_fd, mount_fd).map_err(|source| {
                        MountError::TmpCopyUp {
                            dest: container_dest.to_path_buf(),
                            source,
                        }
                    })?;
                }

                // Before mount_setattr: setxattr on a read-only mount fails with EROFS.
                if let Some(l) = xattr_label {
                    set_root_label(self.syscall.as_ref(), mount_fd, l)?;
                }

                // mount_setattr
                let attr_set_from_flags = self.mount_flag_to_attr(&mount_option_config.flags);
                let mut mount_attr = linux::MountAttr {
                    attr_set: 0,
                    attr_clr: 0,
                    propagation: 0,
                    userns_fd: 0,
                };
                mount_attr.attr_set |= attr_set_from_flags;

                self.apply_atime_from_msflags(
                    &mut mount_attr,
                    attr_set_from_flags,
                    mount_option_config.flags,
                );

                self.syscall.mount_setattr(
                    mount_fd,
                    Path::new(""),
                    linux::AT_EMPTY_PATH,
                    &mount_attr,
                    mem::size_of::<linux::MountAttr>(),
                )?;

                // rec_attr is applied recursively
                if let Some(rec_attr) = &mount_option_config.rec_attr {
                    self.syscall.mount_setattr(
                        mount_fd,
                        Path::new(""),
                        linux::AT_EMPTY_PATH | linux::AT_RECURSIVE,
                        rec_attr,
                        mem::size_of::<linux::MountAttr>(),
                    )?;
                }

                // move_mount
                self.syscall.move_mount(
                    mount_fd,
                    None,
                    dest_fd,
                    None,
                    linux::MOVE_MOUNT_T_EMPTY_PATH | linux::MOVE_MOUNT_F_EMPTY_PATH,
                )?;
                Ok(())
            };

            match mount_fn() {
                Ok(()) => {}
                Err(MountError::Syscall(SyscallError::Nix(nix::Error::EINVAL))) => {
                    mount_fn()?;
                }
                Err(MountError::Syscall(SyscallError::Nix(nix::Error::EBUSY))) => {
                    let delay = Duration::from_millis(MOUNT_RETRY_DELAY_MS);
                    let retry_policy = |err: &MountError| {
                        matches!(err, MountError::Syscall(SyscallError::Nix(Errno::EBUSY)))
                    };
                    retry(mount_fn, MAX_EBUSY_MOUNT_ATTEMPTS - 1, delay, retry_policy)?;
                }
                Err(e) => return Err(e),
            }
        }

        self.apply_mount_propagation(
            rootfs,
            container_dest,
            &mount_option_config.propagation_flags,
        )?;

        Ok(())
    }

    fn legacy_mount(
        &self,
        m: &SpecMount,
        source: &Path,
        root: &Root,
        dest: BorrowedFd,
        mount_option_config: &MountOptionConfig,
        data_options: &[String],
    ) -> Result<()> {
        let data: Vec<&str> = data_options
            .iter()
            .map(String::as_str)
            .filter(|s| !s.is_empty())
            .collect();
        self.syscall.mount(
            Some(source),
            Path::new(&format!("/proc/self/fd/{}", dest.as_raw_fd())),
            m.typ().as_deref(),
            mount_option_config.flags,
            Some(&data.join(",")),
        )?;

        if let Some(rec_attr) = &mount_option_config.rec_attr {
            let mounted: OwnedFd = root.resolve(m.destination())?.into();
            self.syscall.mount_setattr(
                mounted.as_fd(),
                Path::new(""),
                linux::AT_EMPTY_PATH | linux::AT_RECURSIVE,
                rec_attr,
                mem::size_of::<linux::MountAttr>(),
            )?;
        }
        Ok(())
    }

    fn apply_mount_propagation(
        &self,
        rootfs: &Path,
        container_dest: &Path,
        propagation_flags: &[MsFlags],
    ) -> Result<()> {
        if propagation_flags.is_empty() {
            return Ok(());
        }

        let root = Root::open(rootfs)?;
        let dest: OwnedFd = root.resolve(container_dest)?.into();

        for flags in propagation_flags {
            let mut setattr_flags = linux::AT_EMPTY_PATH;
            if flags.contains(MsFlags::MS_REC) {
                setattr_flags |= linux::AT_RECURSIVE;
            }
            let mount_attr = linux::MountAttr {
                attr_set: 0,
                attr_clr: 0,
                propagation: (*flags & !MsFlags::MS_REC).bits(),
                userns_fd: 0,
            };
            self.syscall.mount_setattr(
                dest.as_fd(),
                Path::new(""),
                setattr_flags,
                &mount_attr,
                mem::size_of::<linux::MountAttr>(),
            )?;
        }

        Ok(())
    }

    // https://man7.org/linux/man-pages/man2/mount_setattr.2.html
    // To apply MsFlags via mount_setattr, we set the corresponding bits in attr_set
    fn mount_flag_to_attr(&self, flags: &MsFlags) -> u64 {
        const MAP_SET: &[(MsFlags, u64)] = &[
            (MsFlags::MS_RDONLY, linux::MOUNT_ATTR_RDONLY),
            (MsFlags::MS_NOSUID, linux::MOUNT_ATTR_NOSUID),
            (MsFlags::MS_NODEV, linux::MOUNT_ATTR_NODEV),
            (MsFlags::MS_NOEXEC, linux::MOUNT_ATTR_NOEXEC),
            (MsFlags::MS_NOATIME, linux::MOUNT_ATTR_NOATIME),
            (MsFlags::MS_NODIRATIME, linux::MOUNT_ATTR_NODIRATIME),
            (MsFlags::MS_RELATIME, linux::MOUNT_ATTR_RELATIME),
            (MsFlags::MS_STRICTATIME, linux::MOUNT_ATTR_STRICTATIME),
        ];

        let mut set = 0;
        for (ms, attr) in MAP_SET {
            if flags.intersects(*ms) {
                set |= *attr;
            }
        }
        set
    }

    // Apply atime-related configuration.
    // https://man7.org/linux/man-pages/man2/mount_setattr.2.html
    // ref: MOUNT_ATTR__ATIME
    fn apply_atime_from_msflags(
        &self,
        mount_attr: &mut linux::MountAttr,
        attr_set_from_flags: u64,
        msflags: MsFlags,
    ) {
        let atime_bits =
            linux::MOUNT_ATTR_NOATIME | linux::MOUNT_ATTR_STRICTATIME | linux::MOUNT_ATTR_RELATIME;

        let noatime = msflags.contains(MsFlags::MS_NOATIME);
        let strictatime = msflags.contains(MsFlags::MS_STRICTATIME);
        let relatime = msflags.contains(MsFlags::MS_RELATIME);

        let atime = if strictatime {
            linux::MOUNT_ATTR_STRICTATIME
        } else if noatime {
            linux::MOUNT_ATTR_NOATIME
        } else if relatime {
            linux::MOUNT_ATTR_RELATIME
        } else {
            0
        };

        let non_atime = attr_set_from_flags & !atime_bits;

        if atime != 0 {
            mount_attr.attr_clr |= linux::MOUNT_ATTR__ATIME;
            mount_attr.attr_set |= non_atime | atime;
        } else {
            mount_attr.attr_set |= non_atime;
        }
    }

    /// check_proc_mount checks to ensure that the mount destination is not over the top of /proc.
    /// dest_path is the host path of the mount destination under rootfs. It should have any
    /// symlinks resolved, otherwise a symlink in the rootfs can point the mount at /proc.
    /// src is the opened source of a bind mount. A bind mount on /proc is allowed only if
    /// src is on procfs.
    /// # Example  (a valid case where `/proc` is mounted with `proc` type.)
    ///
    /// ```
    /// use std::path::PathBuf;
    /// use oci_spec::runtime::MountBuilder as SpecMountBuilder;
    /// use libcontainer::rootfs::Mount;
    ///
    /// let mounter = Mount::new();
    ///
    /// let rootfs = PathBuf::from("/var/lib/my-runtime/containers/abcd1234/rootfs");
    /// let destination = PathBuf::from("/proc");
    /// let source = PathBuf::from("proc");
    /// let typ = "proc";
    ///
    /// let mount = SpecMountBuilder::default()
    ///     .destination(destination)
    ///     .typ(typ)
    ///     .source(source)
    ///     .build()
    ///     .expect("failed to build SpecMount");
    ///
    /// let dest_path = rootfs.join("proc");
    /// assert!(mounter.check_proc_mount(&rootfs, &dest_path, &mount, None).is_ok());
    /// ```
    /// # Example (bind mount to `/proc` that should fail)
    /// ```
    /// use std::path::PathBuf;
    /// use oci_spec::runtime::MountBuilder as SpecMountBuilder;
    /// use libcontainer::rootfs::Mount;
    ///
    /// let mounter = Mount::new();
    ///
    /// let rootfs = PathBuf::from("/var/lib/my-runtime/containers/abcd1234/rootfs");
    /// let destination = PathBuf::from("/proc");
    /// let source = PathBuf::from("/tmp");
    /// let typ = "bind";
    ///
    /// let mount = SpecMountBuilder::default()
    ///     .destination(destination)
    ///     .typ(typ)
    ///     .source(source)
    ///     .build()
    ///     .expect("failed to build SpecMount");
    ///
    /// let dest_path = rootfs.join("proc");
    /// assert!(mounter.check_proc_mount(&rootfs, &dest_path, &mount, None).is_err());
    /// ```
    pub fn check_proc_mount(
        &self,
        rootfs: &Path,
        dest_path: &Path,
        mount: &SpecMount,
        src: Option<BorrowedFd>,
    ) -> Result<()> {
        const PROC_ROOT_INO: u64 = 1;
        const VALID_PROC_MOUNTS: &[&str] = &[
            "/proc/cpuinfo",
            "/proc/diskstats",
            "/proc/meminfo",
            "/proc/stat",
            "/proc/swaps",
            "/proc/uptime",
            "/proc/loadavg",
            "/proc/slabinfo",
            "/proc/sys/kernel/ns_last_pid",
            "/proc/sys/crypto/fips_enabled",
        ];

        let dest = mount.destination();
        let container_proc_path = rootfs.join("proc");

        // If path is Ok, it means dest_path is under /proc.
        // - Ok(p) with p.is_empty(): mount target is exactly /proc.
        //   In this case, check if the mount source is procfs.
        // - Ok(p) with !p.is_empty(): mount target is under /proc.
        //   Only allow if it matches a specific whitelist of proc entries.
        // - Err: not under /proc, so no further checks are needed
        let path = dest_path.strip_prefix(&container_proc_path);

        match path {
            Err(_) => Ok(()),
            Ok(p) if p.as_os_str().is_empty() => {
                if mount.typ().as_deref() == Some("proc") {
                    return Ok(());
                }

                if is_bind(mount) {
                    if let Some(src) = src {
                        let stat = fstatfs(src).map_err(MountError::from)?;
                        if stat.filesystem_type() == PROC_SUPER_MAGIC {
                            let ino = fstat(src).map_err(MountError::from)?.st_ino;
                            // Follow the behavior of runc's checkProcMount function.
                            if ino != PROC_ROOT_INO {
                                tracing::warn!(
                                    "bind-mount {} (source {:?}) is of type procfs but not the root (inode {}). \
                                    Future versions may reject this.",
                                    dest.display(),
                                    mount.source(),
                                    ino
                                );
                            }
                            return Ok(());
                        }
                    }
                }

                Err(MountError::Custom(format!(
                    "{} cannot be mounted because it is not type proc",
                    dest.display()
                )))
            }
            Ok(_) => {
                // Here dest is definitely under /proc. Do not allow those,
                // except for a few specific entries emulated by lxcfs.
                let is_allowed = VALID_PROC_MOUNTS.iter().any(|allowed_path| {
                    let container_allowed_path = rootfs.join(allowed_path.trim_start_matches('/'));
                    dest_path == container_allowed_path
                });

                if is_allowed {
                    Ok(())
                } else {
                    Err(MountError::Other(
                        format!("{} is not a valid mount under /proc", dest.display()).into(),
                    ))
                }
            }
        }
    }
}
/// Copies what the directory `src` holds into the directory `dst`, keeping owners and modes:
/// regular files, directories, symlinks, and device nodes, fifos and sockets as nodes. Like crun's
/// copy_recursive_fd_to_fd(), it works on directory fds and never follows a symlink in `src`.
fn copy_recursive_fd_to_fd(src: BorrowedFd, dst: BorrowedFd) -> std::io::Result<()> {
    let dir_flags = OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC;
    for entry in Dir::openat(src, ".", dir_flags, Mode::empty())?.into_iter() {
        let entry = entry?;
        let name = entry.file_name();
        if name == c"." || name == c".." {
            continue;
        }
        let st = fstatat(src, name, AtFlags::AT_SYMLINK_NOFOLLOW)?;
        let kind = SFlag::from_bits_truncate(st.st_mode & SFlag::S_IFMT.bits());
        let mode = Mode::from_bits_truncate(st.st_mode);
        match kind {
            SFlag::S_IFDIR => {
                mkdirat(dst, name, Mode::S_IRWXU)?;
                copy_recursive_fd_to_fd(
                    openat(src, name, dir_flags, Mode::empty())?.as_fd(),
                    openat(dst, name, dir_flags, Mode::empty())?.as_fd(),
                )?;
            }
            SFlag::S_IFREG => {
                let mut from = fs::File::from(openat(
                    src,
                    name,
                    OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK | OFlag::O_CLOEXEC,
                    Mode::empty(),
                )?);
                let mut to = fs::File::from(openat(
                    dst,
                    name,
                    OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_EXCL | OFlag::O_CLOEXEC,
                    Mode::S_IRUSR | Mode::S_IWUSR,
                )?);
                std::io::copy(&mut from, &mut to)?;
            }
            SFlag::S_IFLNK => symlinkat(readlinkat(src, name)?.as_os_str(), dst, name)?,
            _ => mknodat(dst, name, kind, mode, st.st_rdev)?,
        }
        fchownat(
            dst,
            name,
            Some(Uid::from_raw(st.st_uid)),
            Some(Gid::from_raw(st.st_gid)),
            AtFlags::AT_SYMLINK_NOFOLLOW,
        )?;
        // After the chown, which clears setuid and setgid. `dst` is a tmpfs that is not attached
        // anywhere yet, so `name` is still what was just created.
        if kind != SFlag::S_IFLNK {
            fchmodat(dst, name, mode, FchmodatFlags::FollowSymlink)?;
        }
    }
    Ok(())
}

/// Returns the mode bits of dest inside root if it exists, or None if it does not.
fn existing_dest_mode(root: &Root, dest: &Path) -> Result<Option<u32>> {
    match root.resolve(dest) {
        Ok(handle) => {
            let fd: OwnedFd = handle.into();
            Ok(Some(fstat(&fd)?.st_mode & 0o7777))
        }
        Err(err) => match err.kind() {
            pathrs::error::ErrorKind::OsError(Some(libc::ENOENT)) => Ok(None),
            _ => Err(err.into()),
        },
    }
}

/// How a mount gets its SELinux mount label, as in crun's get_mount_label_how().
#[derive(Debug, PartialEq, Eq)]
enum MountLabelHow {
    /// proc, sysfs and cgroup2 keep the kernel's labels. The kernel refuses `context=` on
    /// cgroup2, and runc and crun mount it without a label.
    None,
    /// The `context=` mount option.
    Context,
    /// mqueue's superblock belongs to the IPC namespace, so the kernel refuses `context=`
    /// (EINVAL); its root inode is labelled with the security.selinux xattr instead.
    Xattr,
}

fn mount_label_how(typ: Option<&str>) -> MountLabelHow {
    match typ {
        Some("proc" | "sysfs" | "cgroup2") => MountLabelHow::None,
        Some("mqueue") => MountLabelHow::Xattr,
        _ => MountLabelHow::Context,
    }
}

/// Sets the SELinux label of a detached mount's root. The fsmount fd is O_PATH, so it is
/// reopened through the verified procfs for fsetxattr, as crun does.
fn set_root_label(
    syscall: &dyn Syscall,
    mount_fd: BorrowedFd,
    label: &str,
) -> std::result::Result<(), SyscallError> {
    let root = ProcfsHandle::new()?.open_follow(
        ProcfsBase::ProcSelf,
        format!("fd/{}", mount_fd.as_raw_fd()),
        OpenFlags::O_RDONLY | OpenFlags::O_CLOEXEC,
    )?;
    syscall
        .fsetxattr(root.as_fd(), "security.selinux", label.as_bytes())
        .inspect_err(|err| {
            tracing::error!(?err, label, "failed to set the SELinux label of the mount")
        })
}

/// Whether a read-only tmpfs or /dev mount should be remounted read-only
/// after rootfs setup, as in runc's `IsReadonlyDeferred()`.
///
/// Bind mounts are never deferred: device setup is skipped for a bind-mounted /dev, so nothing
/// has to be created in it.
fn defers_readonly(mount: &SpecMount, flags: MsFlags) -> bool {
    flags.contains(MsFlags::MS_RDONLY)
        && !is_bind(mount)
        && (mount.typ().as_deref() == Some("tmpfs") || mount.destination() == Path::new("/dev"))
}

/// Find parent mount of rootfs in given mount infos
pub fn find_parent_mount(
    rootfs: &Path,
    mount_infos: Vec<MountInfo>,
) -> std::result::Result<MountInfo, MountError> {
    // find the longest mount point
    let parent_mount_info = mount_infos
        .into_iter()
        .filter(|mi| rootfs.starts_with(&mi.mount_point))
        .max_by(|mi1, mi2| mi1.mount_point.len().cmp(&mi2.mount_point.len()))
        .ok_or_else(|| {
            MountError::Custom(format!("can't find the parent mount of {:?}", rootfs))
        })?;
    Ok(parent_mount_info)
}

#[cfg(test)]
mod tests {
    #[cfg(feature = "v1")]
    use std::fs;
    use std::fs::OpenOptions;
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::{MetadataExt, symlink};
    use std::os::unix::net::UnixListener;
    use std::str::FromStr;
    use std::thread;

    use anyhow::{Context, Ok, Result};

    use super::*;
    use crate::syscall::test::{ArgName, FsconfigArgs, FsopenArgs, MountArgs, TestHelperSyscall};

    fn helper_syscall(m: &Mount) -> &TestHelperSyscall {
        m.syscall
            .as_any()
            .downcast_ref::<TestHelperSyscall>()
            .unwrap()
    }

    fn setup_idmapped_mount_with_fd_reply(
        mounter: &Mount,
        mount: &SpecMount,
        options: &MountOptions<'_>,
    ) -> Result<()> {
        let source = mount
            .source()
            .as_ref()
            .context("mount source is required")?;
        let mount_fd = std::fs::File::open(source)?;
        let (mut main_sender, mut main_receiver) = channel::main_channel()?;
        let (mut init_sender, mut init_receiver) = channel::init_channel()?;
        let service = thread::spawn(move || -> Result<()> {
            main_receiver.wait_for_mount_fd_request()?;
            init_sender.send_mount_fd_reply(mount_fd.as_raw_fd())?;
            main_receiver.close()?;
            init_sender.close()?;
            Ok(())
        });
        let mut mount_channels = MountChannels {
            main: &mut main_sender,
            init: &mut init_receiver,
        };

        mounter.setup_mount(mount, options, Some(&mut mount_channels))?;
        main_sender.close()?;
        init_receiver.close()?;

        service
            .join()
            .map_err(|_| anyhow::anyhow!("mount fd service thread panicked"))?
    }

    // Helpers to build the expected fsconfig calls of the fd-based mount flow.
    fn fsc_str(key: &str, val: &str) -> FsconfigArgs {
        FsconfigArgs {
            cmd: linux::FSCONFIG_SET_STRING as u32,
            key: Some(key.to_string()),
            val: Some(val.to_string()),
            aux: 0,
        }
    }

    fn fsc_flag(key: &str) -> FsconfigArgs {
        FsconfigArgs {
            cmd: linux::FSCONFIG_SET_FLAG as u32,
            key: Some(key.to_string()),
            val: None,
            aux: 0,
        }
    }

    fn fsc_create() -> FsconfigArgs {
        FsconfigArgs {
            cmd: linux::FSCONFIG_CMD_CREATE as u32,
            key: None,
            val: None,
            aux: 0,
        }
    }

    #[test]
    fn test_copy_recursive_fd_to_fd() -> Result<()> {
        use std::os::unix::fs::{FileTypeExt, symlink};

        let (from, to) = (tempfile::tempdir()?, tempfile::tempdir()?);
        fs::create_dir(from.path().join("sub"))?;
        fs::set_permissions(from.path().join("sub"), Permissions::from_mode(0o700))?;
        fs::write(from.path().join("sub/file"), "content")?;
        fs::set_permissions(from.path().join("sub/file"), Permissions::from_mode(0o640))?;
        symlink("sub/file", from.path().join("link"))?;
        nix::unistd::mkfifo(
            &from.path().join("fifo"),
            nix::sys::stat::Mode::from_bits_truncate(0o600),
        )?;

        copy_recursive_fd_to_fd(
            fs::File::open(from.path())?.as_fd(),
            fs::File::open(to.path())?.as_fd(),
        )?;

        let mode = |p: &str| fs::symlink_metadata(to.path().join(p)).map(|m| m.mode() & 0o7777);
        assert_eq!(mode("sub")?, 0o700);
        assert_eq!(mode("sub/file")?, 0o640);
        assert_eq!(fs::read_to_string(to.path().join("sub/file"))?, "content");
        assert_eq!(
            fs::read_link(to.path().join("link"))?,
            PathBuf::from("sub/file")
        );
        assert!(
            fs::symlink_metadata(to.path().join("fifo"))?
                .file_type()
                .is_fifo()
        );
        assert_eq!(
            fs::metadata(to.path().join("sub/file"))?.uid(),
            fs::metadata(from.path().join("sub/file"))?.uid()
        );
        Ok(())
    }

    #[test]
    fn test_mount_into_container_sync_flags() -> Result<()> {
        for (options, superblock_options) in [
            (vec![], vec![]),
            (vec!["sync"], vec!["sync"]),
            (vec!["dirsync"], vec!["dirsync"]),
            (vec!["sync", "dirsync"], vec!["sync", "dirsync"]),
            (vec!["sync", "async"], vec![]),
            (vec!["async", "sync"], vec!["sync"]),
            (vec!["sync", "async", "dirsync"], vec!["dirsync"]),
        ] {
            let tmp_dir = tempfile::tempdir()?;
            let m = Mount::new();
            let mut options: Vec<String> = options.into_iter().map(String::from).collect();
            options.extend(
                [
                    "size=1m", "mode=777", "ro", "nosuid", "nodev", "noexec", "noatime",
                ]
                .into_iter()
                .map(String::from),
            );
            let mount = SpecMountBuilder::default()
                .destination(PathBuf::from("/stack"))
                .typ("tmpfs")
                .source(PathBuf::from("tmpfs"))
                .options(options)
                .build()?;
            let config = parse_mount(&mount)?;

            m.mount_into_container(&mount, tmp_dir.path(), &config, None)?;

            let syscall = helper_syscall(&m);
            let mut expected = vec![fsc_str("source", "tmpfs")];
            expected.extend(superblock_options.into_iter().map(fsc_flag));
            expected.extend([fsc_str("size", "1m"), fsc_str("mode", "777"), fsc_create()]);
            assert_eq!(syscall.get_fsconfig_args(), expected);
            let attrs = syscall.get_mount_setattr_args();
            assert_eq!(attrs.len(), 1);
            assert_eq!(
                attrs[0].attr_set,
                linux::MOUNT_ATTR_RDONLY
                    | linux::MOUNT_ATTR_NOSUID
                    | linux::MOUNT_ATTR_NODEV
                    | linux::MOUNT_ATTR_NOEXEC
                    | linux::MOUNT_ATTR_NOATIME,
            );
            assert_eq!(attrs[0].attr_clr, linux::MOUNT_ATTR__ATIME);
            assert!(syscall.get_mount_args().is_empty());
            assert_eq!(syscall.get_fsmount_args().len(), 1);
            assert_eq!(syscall.get_move_mount_args().len(), 1);
        }
        Ok(())
    }

    #[test]
    fn test_mount_into_container_sync_flags_fallback() -> Result<()> {
        for options in [vec!["sync"], vec!["dirsync"], vec!["sync", "dirsync"]] {
            let tmp_dir = tempfile::tempdir()?;
            let m = Mount::new();
            let mount = SpecMountBuilder::default()
                .destination(PathBuf::from("/stack"))
                .typ("tmpfs")
                .source(PathBuf::from("tmpfs"))
                .options(options.into_iter().map(String::from).collect::<Vec<_>>())
                .build()?;
            let config = parse_mount(&mount)?;
            let syscall = helper_syscall(&m);
            syscall.set_ret_err(ArgName::Fsconfig, || Err(SyscallError::Nix(Errno::EINVAL)));

            m.mount_into_container(&mount, tmp_dir.path(), &config, None)?;

            let calls = syscall.get_mount_args();
            assert_eq!(calls.len(), 1);
            assert_eq!(calls[0].flags, config.flags);
            assert!(syscall.get_fsmount_args().is_empty());
            assert!(syscall.get_move_mount_args().is_empty());
        }
        Ok(())
    }

    #[test]
    fn test_mount_into_container_sync_flags_fallback_error() -> Result<()> {
        for options in [vec!["sync"], vec!["dirsync"], vec!["sync", "dirsync"]] {
            let tmp_dir = tempfile::tempdir()?;
            let m = Mount::new();
            let mount = SpecMountBuilder::default()
                .destination(PathBuf::from("/stack"))
                .typ("tmpfs")
                .source(PathBuf::from("tmpfs"))
                .options(options.into_iter().map(String::from).collect::<Vec<_>>())
                .build()?;
            let config = parse_mount(&mount)?;
            let syscall = helper_syscall(&m);
            syscall.set_ret_err(ArgName::Fsconfig, || Err(SyscallError::Nix(Errno::EINVAL)));
            // A rejection by the legacy fallback must also fail container creation.
            syscall.set_ret_err(ArgName::Mount, || Err(SyscallError::Nix(Errno::EOPNOTSUPP)));

            assert!(matches!(
                m.mount_into_container(&mount, tmp_dir.path(), &config, None),
                Err(MountError::Syscall(SyscallError::Nix(Errno::EOPNOTSUPP)))
            ));
            assert!(syscall.get_fsmount_args().is_empty());
            assert!(syscall.get_move_mount_args().is_empty());
        }
        Ok(())
    }

    #[test]
    fn test_mount_into_container_overlay_long_lowerdir() -> Result<()> {
        let tmp_dir = tempfile::tempdir()?;
        // Podman's image volumes (--mount type=image) are overlay mounts with only lower
        // layers, whose paths together are longer than one fsconfig string may be.
        let lowerdir = format!(
            "lowerdir=/var/lib/containers/storage/overlay/{}/merged:\
             /var/lib/containers/storage/overlay-containers/{}/lower",
            "a".repeat(64),
            "b".repeat(96)
        );
        for fsconfig_fails in [false, true] {
            let m = Mount::new();
            let mount = &SpecMountBuilder::default()
                .destination(PathBuf::from("/guest"))
                .typ("overlay")
                .source(PathBuf::from("overlay"))
                .options(vec![
                    lowerdir.clone(),
                    "private".to_string(),
                    "userxattr".to_string(),
                ])
                .build()?;
            let mount_option_config = parse_mount(mount)?;
            let syscall = helper_syscall(&m);
            if fsconfig_fails {
                syscall.set_ret_err(ArgName::Fsconfig, || {
                    Err(crate::syscall::SyscallError::Nix(nix::errno::Errno::EINVAL))
                });
            }

            assert!(
                m.mount_into_container(mount, tmp_dir.path(), &mount_option_config, None)
                    .is_ok()
            );

            if fsconfig_fails {
                assert_eq!(
                    syscall.get_mount_args(),
                    vec![MountArgs {
                        source: Some(PathBuf::from("overlay")),
                        target: tmp_dir.path().join("guest"),
                        fstype: Some("overlay".to_string()),
                        flags: mount_option_config.flags,
                        data: Some(format!("{lowerdir},userxattr")),
                    }]
                );
                assert!(syscall.get_fsmount_args().is_empty());
                assert!(syscall.get_move_mount_args().is_empty());
            } else {
                let (key, val) = lowerdir.split_once('=').unwrap();
                assert_eq!(
                    syscall.get_fsconfig_args(),
                    vec![
                        fsc_str("source", "overlay"),
                        fsc_str(key, val),
                        fsc_flag("userxattr"),
                        fsc_create(),
                    ]
                );
                assert!(syscall.get_mount_args().is_empty());
            }
        }
        Ok(())
    }

    #[test]
    fn test_mount_label_how() {
        assert_eq!(mount_label_how(Some("proc")), MountLabelHow::None);
        assert_eq!(mount_label_how(Some("sysfs")), MountLabelHow::None);
        assert_eq!(mount_label_how(Some("cgroup2")), MountLabelHow::None);
        assert_eq!(mount_label_how(Some("mqueue")), MountLabelHow::Xattr);
        assert_eq!(mount_label_how(Some("tmpfs")), MountLabelHow::Context);
        assert_eq!(mount_label_how(Some("devpts")), MountLabelHow::Context);
        assert_eq!(mount_label_how(None), MountLabelHow::Context);
    }

    #[test]
    fn test_mount_into_container_mqueue_label_needs_fsmount() -> Result<()> {
        let tmp_dir = tempfile::tempdir()?;
        for (selinux, label) in [
            (false, Some("system_u:object_r:container_file_t:s0")),
            (true, None),
            (true, Some("system_u:object_r:container_file_t:s0")),
        ] {
            let mut m = Mount::new();
            m.selinux_enabled = selinux;
            let mount = &SpecMountBuilder::default()
                .destination(PathBuf::from("/dev/mqueue"))
                .typ("mqueue")
                .source(PathBuf::from("mqueue"))
                .options(vec!["nosuid".to_string(), "ro".to_string()])
                .build()?;
            let mount_option_config = parse_mount(mount)?;
            let syscall = helper_syscall(&m);
            syscall.set_ret_err(ArgName::Fsconfig, || {
                Err(crate::syscall::SyscallError::Nix(nix::errno::Errno::EINVAL))
            });
            // Every fsconfig fails: mount_into_container retries once on EINVAL.
            syscall.set_ret_err_times(ArgName::Fsconfig, usize::MAX);
            let result = m.mount_into_container(mount, tmp_dir.path(), &mount_option_config, label);
            // The legacy mount(2) is read-only at once, so the xattr label could not be set:
            // a labelled mqueue refuses the fallback instead of starting unlabelled.
            assert_eq!(
                result.is_err(),
                label.is_some() && selinux,
                "selinux {selinux} label {label:?}"
            );
            assert_eq!(
                syscall.get_mount_args().is_empty(),
                label.is_some() && selinux
            );
        }
        Ok(())
    }

    #[test]
    fn test_mount_into_container_mqueue_xattr_label() -> Result<()> {
        let tmp_dir = tempfile::tempdir()?;
        let label = "system_u:object_r:container_file_t:s0";
        let mount = &SpecMountBuilder::default()
            .destination(PathBuf::from("/dev/mqueue"))
            .typ("mqueue")
            .source(PathBuf::from("mqueue"))
            .options(vec!["nosuid".to_string(), "ro".to_string()])
            .build()?;
        let mount_option_config = parse_mount(mount)?;

        for selinux in [false, true] {
            let mut m = Mount::new();
            m.selinux_enabled = selinux;
            m.mount_into_container(mount, tmp_dir.path(), &mount_option_config, Some(label))?;
            let s = helper_syscall(&m);
            assert!(
                !s.get_fsconfig_args()
                    .iter()
                    .any(|a| a.key.as_deref() == Some("context")),
                "mqueue refuses context="
            );
            let xattrs = s.get_fsetxattr_args();
            if selinux {
                assert_eq!(xattrs.len(), 1);
                assert_eq!(xattrs[0].name, "security.selinux");
                assert_eq!(xattrs[0].value, label.as_bytes());
                // The mock fsmount fd is /dev/null; the label goes to its reopened fd.
                assert_eq!(xattrs[0].fd_path.as_deref(), Some(Path::new("/dev/null")));
            } else {
                assert!(xattrs.is_empty());
            }
            let setattr = s.get_mount_setattr_args();
            assert_eq!(setattr.len(), 1);
            assert_ne!(setattr[0].attr_set & linux::MOUNT_ATTR_RDONLY, 0);
        }

        // A failed label fails the mount before it is made read-only and attached.
        let mut m = Mount::new();
        m.selinux_enabled = true;
        let s = helper_syscall(&m);
        s.set_ret_err(ArgName::Fsetxattr, || {
            Err(crate::syscall::SyscallError::Nix(nix::errno::Errno::EROFS))
        });
        assert!(
            m.mount_into_container(mount, tmp_dir.path(), &mount_option_config, Some(label))
                .is_err()
        );
        assert!(s.get_mount_setattr_args().is_empty());
        assert!(s.get_move_mount_args().is_empty());

        // Other filesystems keep context=.
        let mut m = Mount::new();
        m.selinux_enabled = true;
        let tmpfs = &SpecMountBuilder::default()
            .destination(PathBuf::from("/dev/shm"))
            .typ("tmpfs")
            .source(PathBuf::from("shm"))
            .build()?;
        m.mount_into_container(tmpfs, tmp_dir.path(), &parse_mount(tmpfs)?, Some(label))?;
        let s = helper_syscall(&m);
        assert!(s.get_fsconfig_args().contains(&fsc_str("context", label)));
        assert!(s.get_fsetxattr_args().is_empty());
        Ok(())
    }

    #[test]
    fn test_mount_into_container() -> Result<()> {
        let tmp_dir = tempfile::tempdir()?;
        {
            // Non-bind mount (devpts) uses the fsopen/fsconfig/fsmount flow.
            let m = Mount::new();
            let mount = &SpecMountBuilder::default()
                .destination(PathBuf::from("/dev/pts"))
                .typ("devpts")
                .source(PathBuf::from("devpts"))
                .options(vec![
                    "nosuid".to_string(),
                    "noexec".to_string(),
                    "newinstance".to_string(),
                    "ptmxmode=0666".to_string(),
                    "mode=0620".to_string(),
                    "gid=5".to_string(),
                ])
                .build()?;
            let mount_option_config = parse_mount(mount)?;

            assert!(
                m.mount_into_container(
                    mount,
                    tmp_dir.path(),
                    &mount_option_config,
                    Some("defaults")
                )
                .is_ok()
            );

            let s = helper_syscall(&m);

            assert_eq!(
                s.get_fsopen_args(),
                vec![FsopenArgs {
                    fsname: Some("devpts".to_string()),
                    flags: 0,
                }]
            );

            // source, then each mount option, then the create command. The
            // SELinux mount label is only applied when SELinux is enabled.
            let mut want_fsconfig = vec![
                fsc_str("source", "devpts"),
                fsc_flag("newinstance"),
                fsc_str("ptmxmode", "0666"),
                fsc_str("mode", "0620"),
                fsc_str("gid", "5"),
            ];
            if Path::new("/sys/fs/selinux").exists() {
                want_fsconfig.push(fsc_str("context", "defaults"));
            }
            want_fsconfig.push(fsc_create());
            assert_eq!(s.get_fsconfig_args(), want_fsconfig);

            let setattr = s.get_mount_setattr_args();
            assert_eq!(setattr.len(), 1);
            assert_eq!(
                setattr[0].attr_set,
                linux::MOUNT_ATTR_NOSUID | linux::MOUNT_ATTR_NOEXEC
            );

            let mv = s.get_move_mount_args();
            assert_eq!(mv.len(), 1);
            assert_eq!(
                mv[0].to_dirfd_path.as_deref(),
                Some(tmp_dir.path().join("dev/pts").as_path())
            );
        }
        {
            // Read-only bind mount uses the open_tree flow; the read-only flag
            // is applied via mount_setattr (no separate remount).
            let m = Mount::new();
            let mount = &SpecMountBuilder::default()
                .destination(PathBuf::from("/dev/null"))
                .typ("bind")
                .source(tmp_dir.path().join("null"))
                .options(vec!["ro".to_string()])
                .build()?;
            let mount_option_config = parse_mount(mount)?;
            OpenOptions::new()
                .create(true)
                .truncate(true)
                .write(true)
                .open(tmp_dir.path().join("null"))?;

            assert!(
                m.mount_into_container(mount, tmp_dir.path(), &mount_option_config, None)
                    .is_ok()
            );

            let s = helper_syscall(&m);

            let open_tree = s.get_open_tree_args();
            assert_eq!(open_tree.len(), 1);
            assert_eq!(
                open_tree[0].dirfd_path.as_deref(),
                Some(tmp_dir.path().join("null").as_path())
            );
            assert_eq!(open_tree[0].flags & linux::AT_RECURSIVE, 0);

            let setattr = s.get_mount_setattr_args();
            assert_eq!(setattr.len(), 1);
            assert_eq!(setattr[0].attr_set, linux::MOUNT_ATTR_RDONLY);

            let mv = s.get_move_mount_args();
            assert_eq!(mv.len(), 1);
            assert_eq!(
                mv[0].to_dirfd_path.as_deref(),
                Some(tmp_dir.path().join("dev/null").as_path())
            );
        }
        {
            // Socket file bind-mount
            // https://github.com/youki-dev/youki/issues/3483
            let m = Mount::new();
            let mount = &SpecMountBuilder::default()
                .destination(PathBuf::from("/tmp.sock"))
                .typ("bind")
                .source(tmp_dir.path().join("tmp.sock"))
                .build()?;
            let mount_option_config = parse_mount(mount)?;
            UnixListener::bind(tmp_dir.path().join("tmp.sock"))?;

            assert!(
                m.mount_into_container(mount, tmp_dir.path(), &mount_option_config, None)
                    .is_ok()
            );

            let s = helper_syscall(&m);

            let open_tree = s.get_open_tree_args();
            assert_eq!(open_tree.len(), 1);
            assert_eq!(
                open_tree[0].dirfd_path.as_deref(),
                Some(tmp_dir.path().join("tmp.sock").as_path())
            );
            assert_eq!(open_tree[0].flags & linux::AT_RECURSIVE, 0);

            let setattr = s.get_mount_setattr_args();
            assert_eq!(setattr.len(), 1);
            assert_eq!(setattr[0].attr_set, 0);

            let mv = s.get_move_mount_args();
            assert_eq!(mv.len(), 1);
            assert_eq!(
                mv[0].to_dirfd_path.as_deref(),
                Some(tmp_dir.path().join("tmp.sock").as_path())
            );
        }
        {
            // EINVAL on the first attempt is retried once and then succeeds.
            let m = Mount::new();
            let mount = &SpecMountBuilder::default()
                .destination(PathBuf::from("/tmp/retry"))
                .typ("tmpfs")
                .source(PathBuf::from("tmpfs"))
                .build()?;
            let mount_option_config = parse_mount(mount)?;

            let syscall = helper_syscall(&m);
            syscall.set_ret_err(ArgName::Fsopen, || {
                Err(crate::syscall::SyscallError::Nix(nix::errno::Errno::EINVAL))
            });
            syscall.set_ret_err_times(ArgName::Fsopen, 1);

            assert!(
                m.mount_into_container(mount, tmp_dir.path(), &mount_option_config, None)
                    .is_ok()
            );
            // The failed first fsopen isn't recorded; only the retried one is.
            assert_eq!(syscall.get_fsopen_args().len(), 1);
        }
        {
            // EINVAL on both attempts gives up.
            let m = Mount::new();
            let mount = &SpecMountBuilder::default()
                .destination(PathBuf::from("/tmp/retry"))
                .typ("tmpfs")
                .source(PathBuf::from("tmpfs"))
                .build()?;
            let mount_option_config = parse_mount(mount)?;

            let syscall = helper_syscall(&m);
            syscall.set_ret_err(ArgName::Fsopen, || {
                Err(crate::syscall::SyscallError::Nix(nix::errno::Errno::EINVAL))
            });
            syscall.set_ret_err_times(ArgName::Fsopen, 2);

            assert!(
                m.mount_into_container(mount, tmp_dir.path(), &mount_option_config, None)
                    .is_err()
            );
            assert_eq!(syscall.get_fsopen_args().len(), 0);
        }
        {
            // EBUSY is retried up to MAX_EBUSY_MOUNT_ATTEMPTS times.
            let m = Mount::new();
            let mount = &SpecMountBuilder::default()
                .destination(PathBuf::from("/tmp/retry"))
                .typ("tmpfs")
                .source(PathBuf::from("tmpfs"))
                .build()?;
            let mount_option_config = parse_mount(mount)?;

            let syscall = helper_syscall(&m);
            syscall.set_ret_err(ArgName::Fsopen, || {
                Err(crate::syscall::SyscallError::Nix(nix::errno::Errno::EBUSY))
            });
            syscall.set_ret_err_times(ArgName::Fsopen, MAX_EBUSY_MOUNT_ATTEMPTS as usize - 1);

            assert!(
                m.mount_into_container(mount, tmp_dir.path(), &mount_option_config, None)
                    .is_ok()
            );
            assert_eq!(syscall.get_fsopen_args().len(), 1);
        }
        {
            // EBUSY beyond MAX_EBUSY_MOUNT_ATTEMPTS gives up.
            let m = Mount::new();
            let mount = &SpecMountBuilder::default()
                .destination(PathBuf::from("/tmp/retry"))
                .typ("tmpfs")
                .source(PathBuf::from("tmpfs"))
                .build()?;
            let mount_option_config = parse_mount(mount)?;

            let syscall = helper_syscall(&m);
            syscall.set_ret_err(ArgName::Fsopen, || {
                Err(crate::syscall::SyscallError::Nix(nix::errno::Errno::EBUSY))
            });
            syscall.set_ret_err_times(ArgName::Fsopen, MAX_EBUSY_MOUNT_ATTEMPTS as usize);

            assert!(
                m.mount_into_container(mount, tmp_dir.path(), &mount_option_config, None)
                    .is_err()
            );
            assert_eq!(syscall.get_fsopen_args().len(), 0);
        }

        Ok(())
    }

    #[test]
    fn test_mount_into_container_tmpfs_mode() -> Result<()> {
        let fsconfig_mode =
            |options: Vec<&str>, dest: &str, rootfs: &Path| -> Result<Option<String>> {
                let m = Mount::new();
                let mount = &SpecMountBuilder::default()
                    .destination(PathBuf::from(dest))
                    .typ("tmpfs")
                    .source(PathBuf::from("tmpfs"))
                    .options(options.into_iter().map(String::from).collect::<Vec<_>>())
                    .build()?;
                let mount_option_config = parse_mount(mount)?;
                m.mount_into_container(mount, rootfs, &mount_option_config, None)?;

                let mode = helper_syscall(&m)
                    .get_fsconfig_args()
                    .into_iter()
                    .find(|args| args.key.as_deref() == Some("mode"))
                    .map(|args| args.val.unwrap_or_default());
                Ok(mode)
            };

        let tmp_dir = tempfile::tempdir()?;
        fs::create_dir(tmp_dir.path().join("run"))?;
        fs::set_permissions(tmp_dir.path().join("run"), Permissions::from_mode(0o700))?;
        fs::create_dir(tmp_dir.path().join("shm"))?;
        fs::set_permissions(tmp_dir.path().join("shm"), Permissions::from_mode(0o1777))?;

        // An existing directory lends its mode to the tmpfs, including the sticky bit.
        assert_eq!(
            fsconfig_mode(vec!["nosuid"], "/run", tmp_dir.path())?,
            Some("0700".to_string())
        );
        assert_eq!(
            fsconfig_mode(vec!["nosuid"], "/shm", tmp_dir.path())?,
            Some("1777".to_string())
        );
        // An explicit mode= option wins.
        assert_eq!(
            fsconfig_mode(vec!["nosuid", "mode=755"], "/run", tmp_dir.path())?,
            Some("755".to_string())
        );
        // A destination that is created for the mount keeps the kernel default.
        assert_eq!(
            fsconfig_mode(vec!["nosuid"], "/missing/dir", tmp_dir.path())?,
            None
        );
        Ok(())
    }
    struct FakeMountInfo {
        entries: Vec<MountInfo>,
    }
    impl MountInfoProvider for FakeMountInfo {
        fn mountinfo(&self) -> std::result::Result<Vec<MountInfo>, MountError> {
            std::result::Result::Ok(self.entries.clone())
        }
    }

    #[test]
    fn test_make_parent_mount_private() -> Result<()> {
        let tmp_dir = PathBuf::from_str("/tmp/mydir")?;

        let parent = tmp_dir.as_path().parent().unwrap().to_path_buf();
        let fake = FakeMountInfo {
            entries: vec![MountInfo {
                mnt_id: 1,
                pid: 0,
                majmin: "".to_string(),
                root: "/".to_string(),
                mount_point: parent.clone(),
                mount_options: Default::default(),
                opt_fields: vec![MountOptFields::Shared(1)],
                fs_type: "tmpfs".to_string(),
                mount_source: None,
                super_options: Default::default(),
            }],
        };

        let m = Mount::new().with_mountinfo_provider(fake);
        m.make_parent_mount_private(tmp_dir.as_path())?;

        let set = m
            .syscall
            .as_any()
            .downcast_ref::<TestHelperSyscall>()
            .unwrap()
            .get_mount_args();

        assert_eq!(set.len(), 1);

        let got = &set[0];
        assert_eq!(got.source, None);
        assert_eq!(got.fstype, None);
        assert_eq!(got.flags, MsFlags::MS_PRIVATE);
        assert_eq!(got.data, None);

        assert_eq!(got.target, parent);

        Ok(())
    }

    #[test]
    fn test_not_make_parent_mount_private_if_already_private() -> Result<()> {
        let tmp_dir = PathBuf::from_str("/tmp/mydir")?;

        let parent = tmp_dir.as_path().parent().unwrap().to_path_buf();
        let fake = FakeMountInfo {
            entries: vec![MountInfo {
                mnt_id: 1,
                pid: 0,
                majmin: "".to_string(),
                root: "/".to_string(),
                mount_point: parent.clone(),
                mount_options: Default::default(),
                opt_fields: vec![],
                fs_type: "tmpfs".to_string(),
                mount_source: None,
                super_options: Default::default(),
            }],
        };

        let m = Mount::new().with_mountinfo_provider(fake);
        m.make_parent_mount_private(tmp_dir.as_path())?;

        let set = m
            .syscall
            .as_any()
            .downcast_ref::<TestHelperSyscall>()
            .unwrap()
            .get_mount_args();

        assert_eq!(set.len(), 0);

        Ok(())
    }

    #[test]
    #[cfg(feature = "v2")]
    fn test_mount_cgroup_v2() -> Result<()> {
        // arrange
        let tmp = tempfile::tempdir().unwrap();
        let container_cgroup = PathBuf::from("/sys/fs/cgroup");

        let spec_cgroup_mount = SpecMountBuilder::default()
            .destination(&container_cgroup)
            .source("cgroup")
            .typ("cgroup")
            .build()
            .context("failed to build cgroup mount")?;

        let mount_opts = MountOptions {
            root: tmp.path(),
            label: None,
            cgroup_ns: true,
        };

        let mounter = Mount::new();
        let flags = MsFlags::MS_NOEXEC | MsFlags::MS_NOSUID | MsFlags::MS_NODEV;

        // act
        let mount_option_config = MountOptionConfig {
            flags,
            data: vec![],
            rec_attr: None,
            propagation_flags: vec![],
            tmpcopyup: false,
            apply_recursive_idmap: false,
        };
        mounter
            .mount_cgroup_v2(&spec_cgroup_mount, &mount_opts, &mount_option_config)
            .context("failed to mount cgroup v2")?;

        // assert
        let s = helper_syscall(&mounter);

        // cgroup v2 is a non-bind mount (cgroup2 filesystem).
        assert_eq!(
            s.get_fsopen_args(),
            vec![FsopenArgs {
                fsname: Some("cgroup2".to_string()),
                flags: 0,
            }]
        );
        // No mount data, so only the source and the create command.
        assert_eq!(
            s.get_fsconfig_args(),
            vec![fsc_str("source", "cgroup"), fsc_create()]
        );

        let setattr = s.get_mount_setattr_args();
        assert_eq!(setattr.len(), 1);
        assert_eq!(
            setattr[0].attr_set,
            linux::MOUNT_ATTR_NOEXEC | linux::MOUNT_ATTR_NOSUID | linux::MOUNT_ATTR_NODEV
        );

        let mv = s.get_move_mount_args();
        assert_eq!(mv.len(), 1);
        assert_eq!(
            mv[0].to_dirfd_path.as_deref(),
            Some(tmp.path().join_safely(container_cgroup)?.as_path())
        );

        Ok(())
    }

    #[test]
    fn test_find_parent_mount() -> anyhow::Result<()> {
        let mount_infos = vec![
            MountInfo {
                mnt_id: 11,
                pid: 10,
                majmin: "".to_string(),
                root: "/".to_string(),
                mount_point: PathBuf::from("/"),
                mount_options: Default::default(),
                opt_fields: vec![],
                fs_type: "ext4".to_string(),
                mount_source: Some("/dev/sda1".to_string()),
                super_options: Default::default(),
            },
            MountInfo {
                mnt_id: 12,
                pid: 11,
                majmin: "".to_string(),
                root: "/".to_string(),
                mount_point: PathBuf::from("/proc"),
                mount_options: Default::default(),
                opt_fields: vec![],
                fs_type: "proc".to_string(),
                mount_source: Some("proc".to_string()),
                super_options: Default::default(),
            },
        ];

        let res = find_parent_mount(Path::new("/path/to/rootfs"), mount_infos)
            .context("failed to get parent mount")?;
        assert_eq!(res.mnt_id, 11);
        Ok(())
    }

    #[test]
    fn test_find_parent_mount_with_empty_mount_infos() {
        let mount_infos = vec![];
        let res = find_parent_mount(Path::new("/path/to/rootfs"), mount_infos);
        assert!(res.is_err());
    }

    #[test]
    fn test_check_proc_mount_proc_ok() -> Result<()> {
        let rootfs = tempfile::tempdir()?;
        let mounter = Mount::new();

        let mount = SpecMountBuilder::default()
            .destination(PathBuf::from("/proc"))
            .typ("proc".to_string())
            .source(PathBuf::from("proc"))
            .build()?;

        let dest_path = rootfs.path().join("proc");
        assert!(
            mounter
                .check_proc_mount(rootfs.path(), &dest_path, &mount, None)
                .is_ok()
        );
        Ok(())
    }

    #[test]
    fn test_check_proc_mount_bind_uses_source_fd() -> Result<()> {
        let rootfs = tempfile::tempdir()?;
        let mounter = Mount::new();

        let mount = SpecMountBuilder::default()
            .destination(PathBuf::from("/proc"))
            .typ("bind".to_string())
            .source(PathBuf::from("/proc"))
            .options(vec!["bind".to_string()])
            .build()?;
        let src_fd = open(
            rootfs.path(),
            OFlag::O_PATH | OFlag::O_CLOEXEC,
            Mode::empty(),
        )?;

        let dest_path = rootfs.path().join("proc");
        let err = mounter
            .check_proc_mount(rootfs.path(), &dest_path, &mount, Some(src_fd.as_fd()))
            .unwrap_err();
        assert!(
            err.to_string().contains("is not type proc"),
            "unexpected error: {err}"
        );
        Ok(())
    }

    #[test]
    fn test_check_proc_mount_allowed_subpath() -> Result<()> {
        let rootfs = tempfile::tempdir()?;
        let uptime = rootfs.path().join("proc/uptime");
        std::fs::create_dir_all(uptime.parent().unwrap())?;

        let mounter = Mount::new();
        let mount = SpecMountBuilder::default()
            .destination(PathBuf::from("/proc/uptime"))
            .typ("bind".to_string())
            .source(uptime.clone())
            .build()?;

        assert!(
            mounter
                .check_proc_mount(rootfs.path(), &uptime, &mount, None)
                .is_ok()
        );
        Ok(())
    }

    #[test]
    fn test_check_proc_mount_denied_subpath() -> Result<()> {
        let rootfs = tempfile::tempdir()?;
        let custom = rootfs.path().join("proc/custom");
        std::fs::create_dir_all(custom.parent().unwrap())?;

        let mounter = Mount::new();
        let mount = SpecMountBuilder::default()
            .destination(PathBuf::from("/proc/custom"))
            .typ("bind".to_string())
            .source(custom.clone())
            .build()?;

        assert!(
            mounter
                .check_proc_mount(rootfs.path(), &custom, &mount, None)
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn setup_idmapped_mount_requires_mount_channels() -> Result<()> {
        let rootfs = tempfile::tempdir()?;
        let mount = SpecMountBuilder::default()
            .destination(PathBuf::from("/mnt"))
            .typ("bind")
            .source(PathBuf::from("/src"))
            .options(vec!["bind".to_string(), "idmap".to_string()])
            .build()?;
        let options = MountOptions {
            root: rootfs.path(),
            label: None,
            cgroup_ns: true,
        };

        let err = Mount::new()
            .setup_mount(&mount, &options, None)
            .unwrap_err();

        assert!(matches!(
            err,
            MountError::Custom(msg) if msg == "idmapped mount requires mount fd channel"
        ));
        Ok(())
    }

    #[test]
    fn setup_idmapped_mount_rejects_non_proc_source_over_proc() -> Result<()> {
        let rootfs = tempfile::tempdir()?;
        let source = tempfile::tempdir()?;
        let mount = SpecMountBuilder::default()
            .destination(PathBuf::from("/proc"))
            .typ("bind")
            .source(source.path().to_path_buf())
            .options(vec!["bind".to_string(), "idmap".to_string()])
            .build()?;
        let options = MountOptions {
            root: rootfs.path(),
            label: None,
            cgroup_ns: true,
        };
        let mount_fd = std::fs::File::open(source.path())?;
        let (mut main_sender, mut main_receiver) = channel::main_channel()?;
        let (mut init_sender, mut init_receiver) = channel::init_channel()?;
        let service = thread::spawn(move || -> Result<()> {
            main_receiver.wait_for_mount_fd_request()?;
            init_sender.send_mount_fd_reply(mount_fd.as_raw_fd())?;
            main_receiver.close()?;
            init_sender.close()?;
            Ok(())
        });
        let mut mount_channels = MountChannels {
            main: &mut main_sender,
            init: &mut init_receiver,
        };

        let err = Mount::new()
            .setup_mount(&mount, &options, Some(&mut mount_channels))
            .unwrap_err();
        service
            .join()
            .map_err(|_| anyhow::anyhow!("mount fd service thread panicked"))??;

        assert!(
            err.to_string().contains("is not type proc"),
            "unexpected error: {err}"
        );
        Ok(())
    }

    #[test]
    fn setup_idmapped_mount_creates_destinations_inside_rootfs() -> Result<()> {
        let rootfs = tempfile::tempdir()?;
        let source_dir = tempfile::tempdir()?;
        let source_file_dir = tempfile::tempdir()?;
        let source_file = source_file_dir.path().join("source");
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&source_file)?;
        let options = MountOptions {
            root: rootfs.path(),
            label: None,
            cgroup_ns: true,
        };
        let cases = [
            (source_dir.path(), Path::new("/dir/dest"), true),
            (source_file.as_path(), Path::new("/file/dest"), false),
        ];

        for (source, destination, is_dir) in cases {
            let mount = SpecMountBuilder::default()
                .destination(destination.to_path_buf())
                .typ("bind")
                .source(source.to_path_buf())
                .options(vec!["bind".to_string(), "idmap".to_string()])
                .build()?;
            let mounter = Mount::new();

            setup_idmapped_mount_with_fd_reply(&mounter, &mount, &options)?;

            let created = rootfs.path().join(destination.strip_prefix("/")?);
            assert_eq!(created.is_dir(), is_dir);
            assert_eq!(created.is_file(), !is_dir);
            let moves = helper_syscall(&mounter).get_move_mount_args();
            assert_eq!(moves.len(), 1);
            assert_eq!(moves[0].to_path, None);
            assert_eq!(moves[0].to_dirfd_path.as_deref(), Some(created.as_path()));
            assert_eq!(
                moves[0].flags,
                linux::MOVE_MOUNT_T_EMPTY_PATH | linux::MOVE_MOUNT_F_EMPTY_PATH
            );
            let attrs = helper_syscall(&mounter).get_mount_setattr_args();
            assert_eq!(attrs.len(), 1);
            assert_eq!(attrs[0].dirfd, moves[0].from_dirfd);
        }
        Ok(())
    }

    #[test]
    fn setup_idmapped_mount_preserves_readonly_for_bind_mounted_dev() -> Result<()> {
        let root = tempfile::tempdir()?;
        let source = tempfile::tempdir()?;
        let mount = SpecMountBuilder::default()
            .destination("/dev")
            .typ("bind")
            .source(source.path())
            .options(vec![
                "rbind".to_string(),
                "ro".to_string(),
                "idmap".to_string(),
            ])
            .build()?;
        let options = MountOptions {
            root: root.path(),
            label: None,
            cgroup_ns: false,
        };

        let mounter = Mount::new();
        setup_idmapped_mount_with_fd_reply(&mounter, &mount, &options)?;
        let attrs = helper_syscall(&mounter).get_mount_setattr_args();
        assert_ne!(attrs[0].attr_set & linux::MOUNT_ATTR_RDONLY, 0);
        Ok(())
    }

    #[test]
    fn setup_mount_preserves_readonly_for_bind_mounted_dev() -> Result<()> {
        let root = tempfile::tempdir()?;
        let source = tempfile::tempdir()?;
        let mount = SpecMountBuilder::default()
            .destination("/dev")
            .typ("bind")
            .source(source.path())
            .options(vec!["rbind".to_string(), "ro".to_string()])
            .build()?;
        let options = MountOptions {
            root: root.path(),
            label: None,
            cgroup_ns: false,
        };

        let mounter = Mount::new();
        mounter.setup_mount(&mount, &options, None)?;
        let attrs = helper_syscall(&mounter).get_mount_setattr_args();
        assert_ne!(attrs[0].attr_set & linux::MOUNT_ATTR_RDONLY, 0);
        Ok(())
    }

    #[test]
    fn setup_mount_proc_fails_if_destination_is_symlink() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let rootfs = tmp.path();

        let symlink_path = rootfs.join("symlink");
        fs::create_dir_all(&symlink_path)?;
        let proc_path = rootfs.join("proc");

        symlink(&symlink_path, &proc_path)?;

        let mount = SpecMountBuilder::default()
            .destination(PathBuf::from("/proc"))
            .typ("proc")
            .source(proc_path)
            .build()?;

        let options = MountOptions {
            root: rootfs,
            label: None,
            cgroup_ns: true,
        };

        let m = Mount::new();

        let res = m.setup_mount(&mount, &options, None);

        // proc destination symlink should be rejected
        assert!(res.is_err());
        let err = format!("{:?}", res.err().unwrap());
        assert!(err.contains("must be mounted on ordinary directory"));

        Ok(())
    }

    #[test]
    fn setup_mount_sys_fails_if_destination_is_symlink() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let rootfs = tmp.path();

        let symlink_path = rootfs.join("symlink");
        fs::create_dir_all(&symlink_path)?;
        let sys_path = rootfs.join("sys");

        symlink(&symlink_path, &sys_path)?;

        let mount = SpecMountBuilder::default()
            .destination(PathBuf::from("/sys"))
            .typ("sysfs")
            .source(sys_path)
            .build()?;

        let options = MountOptions {
            root: rootfs,
            label: None,
            cgroup_ns: true,
        };

        let m = Mount::new();

        let res = m.setup_mount(&mount, &options, None);

        // sys destination symlink should be rejected
        assert!(res.is_err());
        let err = format!("{:?}", res.err().unwrap());
        assert!(err.contains("must be mounted on ordinary directory"));

        Ok(())
    }

    #[test]
    fn setup_mount_bind_fails_if_destination_resolves_to_proc() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let rootfs = tmp.path();
        let src = tempfile::tempdir()?;

        fs::create_dir_all(rootfs.join("proc"))?;
        symlink("proc", rootfs.join("data"))?;

        let mount = SpecMountBuilder::default()
            .destination(PathBuf::from("/data"))
            .typ("bind")
            .source(src.path())
            .options(vec!["bind".to_string()])
            .build()?;

        let options = MountOptions {
            root: rootfs,
            label: None,
            cgroup_ns: true,
        };

        let m = Mount::new();
        let res = m.setup_mount(&mount, &options, None);

        // /data resolves to /proc, so it must be checked like a mount on /proc
        assert!(res.is_err());
        let err = format!("{:?}", res.err().unwrap());
        assert!(err.contains("cannot be mounted because it is not type proc"));
        assert!(helper_syscall(&m).get_move_mount_args().is_empty());

        Ok(())
    }

    #[test]
    fn setup_mount_bind_fails_if_destination_resolves_under_proc() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let rootfs = tmp.path();
        let src = tempfile::tempdir()?;

        fs::create_dir_all(rootfs.join("proc/sys"))?;
        symlink("proc/sys", rootfs.join("data"))?;

        let mount = SpecMountBuilder::default()
            .destination(PathBuf::from("/data"))
            .typ("bind")
            .source(src.path())
            .options(vec!["bind".to_string()])
            .build()?;

        let options = MountOptions {
            root: rootfs,
            label: None,
            cgroup_ns: true,
        };

        let m = Mount::new();
        let res = m.setup_mount(&mount, &options, None);

        assert!(res.is_err());
        let err = format!("{:?}", res.err().unwrap());
        assert!(err.contains("is not a valid mount under /proc"));
        assert!(helper_syscall(&m).get_move_mount_args().is_empty());

        Ok(())
    }

    #[test]
    fn setup_mount_bind_to_symlink_outside_proc_is_allowed() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let rootfs = tmp.path();
        let src = tempfile::tempdir()?;

        fs::create_dir_all(rootfs.join("real"))?;
        symlink("real", rootfs.join("data"))?;

        let mount = SpecMountBuilder::default()
            .destination(PathBuf::from("/data"))
            .typ("bind")
            .source(src.path())
            .options(vec!["bind".to_string()])
            .build()?;

        let options = MountOptions {
            root: rootfs,
            label: None,
            cgroup_ns: true,
        };

        let m = Mount::new();
        m.setup_mount(&mount, &options, None)?;

        let mv = helper_syscall(&m).get_move_mount_args();
        assert_eq!(mv.len(), 1);
        assert_eq!(
            mv[0].to_dirfd_path.as_deref(),
            Some(fs::canonicalize(rootfs.join("real"))?.as_path())
        );

        Ok(())
    }

    #[test]
    fn setup_mount_bind_fails_if_destination_resolves_to_rootfs() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let rootfs = tmp.path();
        let src = tempfile::tempdir()?;

        symlink("/", rootfs.join("data"))?;

        let mount = SpecMountBuilder::default()
            .destination(PathBuf::from("/data"))
            .typ("bind")
            .source(src.path())
            .options(vec!["bind".to_string()])
            .build()?;

        let options = MountOptions {
            root: rootfs,
            label: None,
            cgroup_ns: true,
        };

        let m = Mount::new();
        let res = m.setup_mount(&mount, &options, None);

        assert!(res.is_err());
        let err = format!("{:?}", res.err().unwrap());
        assert!(err.contains("is on the top of rootfs"));
        assert!(helper_syscall(&m).get_move_mount_args().is_empty());

        Ok(())
    }

    #[test]
    fn test_defers_readonly() -> Result<()> {
        for (typ, dest, opts, want) in [
            ("tmpfs", "/etc", &["ro"][..], true),
            ("tmpfs", "/etc", &["rw"][..], false),
            ("tmpfs", "/dev", &["ro"][..], true),
            ("bind", "/dev", &["rbind", "ro"][..], false),
            ("bind", "/dev/", &["rbind", "ro"][..], false),
            ("bind", "/dev/shm", &["rbind", "ro"][..], false),
            ("bind", "/etc", &["rbind", "ro"][..], false),
            ("mqueue", "/dev/mqueue", &["ro"][..], false),
        ] {
            let mount = SpecMountBuilder::default()
                .destination(PathBuf::from(dest))
                .typ(typ)
                .source(typ)
                .options(opts.iter().map(|o| o.to_string()).collect::<Vec<_>>())
                .build()?;
            let flags = parse_mount(&mount)?.flags;
            assert_eq!(
                defers_readonly(&mount, flags),
                want,
                "{typ} {dest} {opts:?}"
            );
        }
        Ok(())
    }

    #[test]
    fn setup_mount_ro_tmpfs_is_mounted_rw() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let options = MountOptions {
            root: tmp.path(),
            label: None,
            cgroup_ns: true,
        };
        let mount = SpecMountBuilder::default()
            .destination(PathBuf::from("/etc"))
            .typ("tmpfs")
            .source("tmpfs")
            .options(vec!["ro".to_string(), "nosuid".to_string()])
            .build()?;

        let m = Mount::new();
        let deferred_ro_fd = m.setup_mount(&mount, &options, None)?;
        assert!(deferred_ro_fd.is_some());

        let setattr = helper_syscall(&m).get_mount_setattr_args();
        assert_eq!(setattr.len(), 1);
        assert_eq!(setattr[0].attr_set, linux::MOUNT_ATTR_NOSUID);
        Ok(())
    }

    #[test]
    fn setup_mount_rw_tmpfs_is_not_deferred() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let options = MountOptions {
            root: tmp.path(),
            label: None,
            cgroup_ns: true,
        };
        let mount = SpecMountBuilder::default()
            .destination(PathBuf::from("/run"))
            .typ("tmpfs")
            .source("tmpfs")
            .options(vec!["rw".to_string()])
            .build()?;

        assert!(Mount::new().setup_mount(&mount, &options, None)?.is_none());
        Ok(())
    }
}
