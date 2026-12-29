use std::fs;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use oci_spec::runtime::Spec;
use scopeguard::ScopeGuard;
use user_ns::UserNamespaceConfig;

use super::builder::ContainerBuilder;
use super::builder_impl::ContainerBuilderImpl;
use super::{Container, ContainerStatus};
use crate::config::YoukiConfig;
use crate::error::{ErrInvalidSpec, LibcontainerError, MissingSpecError};
use crate::notify_socket::NOTIFY_FILE;
use crate::process::args::ContainerType;
use crate::process::container_intermediate_process::cgroup_permission_fallback;
use crate::rootfs::utils::is_bind;
use crate::syscall::syscall::create_syscall;
use crate::utils::PathBufExt;
use crate::validator::Validator;
use crate::{apparmor, tty, user_ns, utils};

// Builder that can be used to configure the properties of a new container
pub struct InitContainerBuilder {
    base: ContainerBuilder,
    bundle: PathBuf,
    use_systemd: bool,
    detached: bool,
    no_pivot: bool,
    as_sibling: bool,
}

impl InitContainerBuilder {
    /// Generates the base configuration for a new container from which
    /// configuration methods can be chained
    pub(super) fn new(builder: ContainerBuilder, bundle: PathBuf) -> Self {
        Self {
            base: builder,
            bundle,
            use_systemd: true,
            detached: true,
            no_pivot: false,
            as_sibling: false,
        }
    }

    /// Sets if systemd should be used for managing cgroups
    pub fn with_systemd(mut self, should_use: bool) -> Self {
        self.use_systemd = should_use;
        self
    }

    /// Sets if the init process should be run as a child or a sibling of
    /// the calling process
    pub fn as_sibling(mut self, as_sibling: bool) -> Self {
        self.as_sibling = as_sibling;
        self
    }

    pub fn with_detach(mut self, detached: bool) -> Self {
        self.detached = detached;
        self
    }

    /// Sets the console socket path. For restore this is required for
    /// terminal containers, as the PTY master can only be delivered through
    /// the console socket (see build_for_restore).
    pub fn with_console_socket<P: Into<PathBuf>>(mut self, path: Option<P>) -> Self {
        self.base = self.base.with_console_socket(path);
        self
    }

    pub fn with_no_pivot(mut self, no_pivot: bool) -> Self {
        self.no_pivot = no_pivot;
        self
    }

    /// Overrides the OCI bundle path for the container
    ///                                                                                                                                                                             
    /// Replaces the bundle set by [`ContainerBuilder::as_init`].  
    pub fn with_bundle<P: Into<PathBuf>>(mut self, bundle: P) -> Self {
        self.bundle = bundle.into();
        self
    }

    /// Creates a new container
    pub fn build(self) -> Result<(Container, Option<OwnedFd>), LibcontainerError> {
        let spec = self.load_spec()?;
        // validate terminal field against console socket presence before any side effects
        // (mirrors runc's checkTerminal called at the top of runner.run())
        self.base.check_terminal(&spec, self.detached)?;

        let user_ns_config = UserNamespaceConfig::new(&spec)?;
        let use_systemd = self.cgroup_uses_systemd(user_ns_config.as_ref());

        let container_dir = self.create_container_dir()?;

        let mut container = self.create_container_state(&container_dir, use_systemd)?;
        container.set_annotations(spec.annotations().clone());

        let notify_path = container_dir.join(NOTIFY_FILE);
        // convert path of root file system of the container to absolute path
        let rootfs = fs::canonicalize(spec.root().as_ref().ok_or(MissingSpecError::Root)?.path())
            .map_err(LibcontainerError::OtherIO)?;

        // if socket file path is given in commandline options,
        // get file descriptors of console socket
        let csocketfd = if let Some(console_socket) = &self.base.console_socket {
            Some(tty::setup_console_socket(
                &container_dir,
                console_socket,
                "console-socket",
            )?)
        } else {
            None
        };

        let mut config =
            YoukiConfig::from_spec_with_cgroup_manager(&spec, container.id(), use_systemd)?;
        // only the cgroupfs v2 manager takes the fallback, see
        // AnyCgroupManager::with_permission_fallback
        config.cgroup_permission_fallback = !use_systemd && {
            let linux = spec.linux().as_ref().ok_or(MissingSpecError::Linux)?;
            let rootless =
                utils::rootless_required(&*self.base.syscall.create_syscall()).unwrap_or(false);
            cgroup_permission_fallback(
                rootless,
                linux.cgroups_path().is_some(),
                linux.resources().as_ref(),
            ) && matches!(
                libcgroups::common::get_cgroup_setup()?,
                libcgroups::common::CgroupSetup::Unified
            )
        };
        config.save(&container_dir).map_err(|err| {
            tracing::error!(?container_dir, "failed to save config: {}", err);
            err
        })?;

        let mut builder_impl = ContainerBuilderImpl {
            container_type: ContainerType::InitContainer,
            syscall: self.base.syscall,
            container_id: self.base.container_id,
            pid_file: self.base.pid_file,
            console_socket: csocketfd,
            use_systemd,
            spec: Rc::new(spec),
            rootfs,
            user_ns_config,
            notify_path,
            container: Some(container.clone()),
            preserve_fds: self.base.preserve_fds,
            detached: self.detached,
            executor: self.base.executor,
            no_pivot: self.no_pivot,
            stdin: self.base.stdin,
            stdout: self.base.stdout,
            stderr: self.base.stderr,
            as_sibling: self.as_sibling,
            cgroup_path: config.cgroup_path.clone(),
            sub_cgroup_path: None,
        };

        let (_, foreground_pty_fd) = builder_impl.create()?;

        container.refresh_state()?;

        Ok((container, foreground_pty_fd))
    }

    /// Creates a container for restore without starting the init process.
    /// This follows the runc pattern where createContainer only sets up the
    /// container configuration, and the actual process is restored by CRIU.
    pub fn build_for_restore(self) -> Result<Container, LibcontainerError> {
        // For restore, we load the spec without canonicalizing rootfs
        // because the rootfs may not be mounted yet (podman unmounts it after checkpoint)
        let spec = self.load_spec_for_restore()?;
        // Validate terminal/console-socket before any state is created on disk,
        // mirroring build(). For restore the PTY master of the restored process
        // can only be delivered through the console socket (CRIU's
        // orphan-pts-master notification), so a terminal container always
        // requires one, regardless of detach. The console socket is passed to
        // the builder by the restore command for exactly this check.
        //
        // TODO: attached restore of a terminal container is not supported yet.
        // runc creates a private socketpair and relays the PTY between the
        // restored process and the caller (setupIO in utils_linux.go); until
        // that plumbing exists, attaching to a restored terminal container
        // cannot forward its stdio. Ref: runc criu_linux.go / utils_linux.go
        self.base.check_terminal(&spec, true)?;

        let user_ns_config = UserNamespaceConfig::new(&spec)?;
        let use_systemd = self.cgroup_uses_systemd(user_ns_config.as_ref());

        self.create_container_for_restore(&spec, use_systemd)
    }

    /// Creates the container directory and saves the initial state for restore.
    /// Nothing is left on disk if this fails.
    fn create_container_for_restore(
        &self,
        spec: &Spec,
        use_systemd: bool,
    ) -> Result<Container, LibcontainerError> {
        // Container::restore() cleans up after its own failures, but it is never
        // reached when one of the steps below fails, so remove the directory here.
        // Otherwise a retry would fail because the container already exists.
        let container_dir = scopeguard::guard(self.create_container_dir()?, |dir| {
            if let Err(err) = fs::remove_dir_all(&dir) {
                tracing::error!(?dir, ?err, "failed to clean up container directory");
            }
        });

        let mut container = self.create_container_state(&container_dir, use_systemd)?;
        container.set_annotations(spec.annotations().clone());

        // Save the YoukiConfig for later use
        let config = YoukiConfig::from_spec_with_cgroup_manager(spec, container.id(), use_systemd)?;
        config.save(&*container_dir).map_err(|err| {
            tracing::error!(container_dir = ?*container_dir, "failed to save config: {}", err);
            err
        })?;

        // Save the container state
        container.save()?;

        ScopeGuard::into_inner(container_dir);

        Ok(container)
    }

    /// Load spec for restore without canonicalizing rootfs.
    /// This is needed because the rootfs may not be mounted yet when restoring.
    fn load_spec_for_restore(&self) -> Result<Spec, LibcontainerError> {
        let source_spec_path = self.bundle.join("config.json");
        let mut spec = Spec::load(source_spec_path)?;
        Self::validate_spec(&spec)?;

        // The rootfs is recorded in YoukiConfig and shown by `youki list`, so make it
        // absolute like load_spec() does, but without requiring it to exist.
        if let Some(root) = spec.root_mut() {
            let bundle = fs::canonicalize(&self.bundle).map_err(|err| {
                tracing::error!(bundle = ?self.bundle, "failed to canonicalize bundle: {}", err);
                LibcontainerError::OtherIO(err)
            })?;
            let path = bundle.join(root.path()).normalize();
            root.set_path(path);
        }

        Ok(spec)
    }

    fn create_container_dir(&self) -> Result<PathBuf, LibcontainerError> {
        let container_dir = self.base.root_path.join(&self.base.container_id);
        tracing::debug!("container directory will be {:?}", container_dir);

        if container_dir.exists() {
            tracing::error!(id = self.base.container_id, dir = ?container_dir, "container already exists");
            return Err(LibcontainerError::Exist);
        }

        std::fs::create_dir_all(&container_dir).map_err(|err| {
            tracing::error!(
                ?container_dir,
                "failed to create container directory: {}",
                err
            );
            LibcontainerError::OtherIO(err)
        })?;

        Ok(container_dir)
    }

    fn load_spec(&self) -> Result<Spec, LibcontainerError> {
        let source_spec_path = self.bundle.join("config.json");
        let mut spec = Spec::load(source_spec_path)?;
        Self::validate_spec(&spec)?;

        spec.canonicalize_rootfs(&self.bundle).map_err(|err| {
            tracing::error!(bundle = ?self.bundle, "failed to canonicalize rootfs: {}", err);
            err
        })?;
        Self::resolve_relative_bind_sources(&self.bundle, &mut spec)?;

        Ok(spec)
    }

    /// Resolve relative bind mount sources against the bundle directory.
    ///
    /// See: https://github.com/opencontainers/runc/blob/c17aefd6c669df803b7dada41a9dc1737b54f78c/libcontainer/specconv/spec_linux.go#L653
    pub(super) fn resolve_relative_bind_sources(
        bundle: &Path,
        spec: &mut Spec,
    ) -> Result<(), LibcontainerError> {
        let Some(mounts) = spec.mounts_mut() else {
            return Ok(());
        };
        let bundle = fs::canonicalize(bundle).map_err(|err| {
            tracing::error!(?bundle, "failed to canonicalize bundle: {}", err);
            LibcontainerError::OtherIO(err)
        })?;

        for mount in mounts.iter_mut() {
            if !is_bind(mount) {
                continue;
            }
            let Some(source) = mount.source().as_ref().filter(|src| src.is_relative()) else {
                continue;
            };
            let resolved = bundle.join(source).normalize();
            tracing::debug!(
                ?source,
                ?resolved,
                "resolved relative bind mount source against the bundle"
            );
            mount.set_source(Some(resolved));
        }

        Ok(())
    }

    fn validate_spec(spec: &Spec) -> Result<(), LibcontainerError> {
        let version = spec.version();
        if !version.starts_with("1.") {
            tracing::error!(
                "runtime spec has incompatible version '{}'. Only 1.X.Y is supported",
                spec.version()
            );
            Err(ErrInvalidSpec::UnsupportedVersion)?;
        }

        let syscall = create_syscall();
        let is_rootless =
            utils::rootless_required(&*syscall).map_err(LibcontainerError::OtherIO)?;

        Validator::validate_spec(spec, is_rootless)?;

        if let Some(process) = spec.process() {
            if let Some(profile) = process.apparmor_profile() {
                let apparmor_is_enabled = apparmor::is_enabled().map_err(|err| {
                    tracing::error!(?err, "failed to check if apparmor is enabled");
                    LibcontainerError::OtherIO(err)
                })?;
                if !apparmor_is_enabled {
                    tracing::error!(
                        ?profile,
                        "apparmor profile exists in the spec, but apparmor is not activated on this system"
                    );
                    Err(ErrInvalidSpec::AppArmorNotEnabled)?;
                }
            }
        }

        Ok(())
    }

    /// A new user namespace currently enables systemd cgroup management.
    /// Persist this choice so later commands can reconstruct the cgroup manager.
    ///
    /// TODO(#3144): Revisit the implicit systemd selection for rootless
    /// containers on hosts where systemd is unavailable.
    fn cgroup_uses_systemd(&self, user_ns_config: Option<&UserNamespaceConfig>) -> bool {
        self.use_systemd || user_ns_config.is_some()
    }

    fn create_container_state(
        &self,
        container_dir: &Path,
        use_systemd: bool,
    ) -> Result<Container, LibcontainerError> {
        let mut container = Container::new(
            &self.base.container_id,
            ContainerStatus::Creating,
            None,
            &self.bundle,
            container_dir,
        )?;
        container.set_systemd(use_systemd);
        container.save()?;
        Ok(container)
    }
}

#[cfg(test)]
mod tests {
    use oci_spec::runtime::{LinuxBuilder, MountBuilder, SpecBuilder};

    use super::*;
    use crate::container::builder::ContainerBuilder;
    use crate::syscall::syscall::SyscallType;

    #[test]
    fn test_with_bundle() {
        let builder = ContainerBuilder::new("test-id".to_owned(), SyscallType::default())
            .as_init("/original/bundle")
            .with_bundle("/new/bundle");

        assert_eq!(builder.bundle, PathBuf::from("/new/bundle"));
    }

    #[test]
    fn test_user_namespace_records_systemd() {
        let builder = ContainerBuilder::new("test-id".to_owned(), SyscallType::default())
            .as_init("/bundle")
            .with_systemd(false);
        let user_ns_config = UserNamespaceConfig::default();

        assert!(!builder.cgroup_uses_systemd(None));
        assert!(builder.cgroup_uses_systemd(Some(&user_ns_config)));

        let builder = builder.with_systemd(true);
        assert!(builder.cgroup_uses_systemd(None));
    }

    #[test]
    fn test_create_container_state_saves_systemd() {
        let root = tempfile::tempdir().unwrap();
        let builder = ContainerBuilder::new("test-id".to_owned(), SyscallType::default())
            .as_init(root.path())
            .with_systemd(false);

        for use_systemd in [true, false] {
            let container_dir = root.path().join(use_systemd.to_string());
            fs::create_dir(&container_dir).unwrap();
            builder
                .create_container_state(&container_dir, use_systemd)
                .unwrap();

            let loaded = Container::load(container_dir).unwrap();
            assert_eq!(loaded.systemd(), use_systemd);
        }
    }

    #[test]
    fn test_create_container_for_restore_cleans_up_on_failure() {
        let tmp = tempfile::tempdir().unwrap();
        let bundle = tmp.path().join("bundle");
        fs::create_dir_all(&bundle).unwrap();
        let builder = ContainerBuilder::new("test-id".to_owned(), SyscallType::default())
            .with_root_path(tmp.path())
            .unwrap()
            .as_init(&bundle);
        let container_dir = tmp.path().join("test-id");

        // Creating YoukiConfig fails without the linux section, after the
        // container directory has been created.
        let mut spec = SpecBuilder::default().build().unwrap();
        spec.set_linux(None);
        assert!(matches!(
            builder.create_container_for_restore(&spec, true),
            Err(LibcontainerError::Config(_))
        ));
        assert!(!container_dir.exists());

        // A retry with a valid spec succeeds and keeps the directory.
        spec.set_linux(Some(LinuxBuilder::default().build().unwrap()));
        builder.create_container_for_restore(&spec, true).unwrap();
        assert!(container_dir.exists());
    }

    #[test]
    fn test_resolve_relative_bind_sources() {
        let bundle_dir = tempfile::tempdir().unwrap();
        let bundle = fs::canonicalize(bundle_dir.path()).unwrap();

        let mount = |source: &str, typ: &str, options: Vec<&str>| {
            MountBuilder::default()
                .destination(PathBuf::from("/dest"))
                .source(PathBuf::from(source))
                .typ(typ.to_owned())
                .options(options.into_iter().map(str::to_owned).collect::<Vec<_>>())
                .build()
                .unwrap()
        };

        let mut spec = SpecBuilder::default()
            .mounts(vec![
                // relative bind sources become bundle-relative
                mount("rel/src", "none", vec!["bind"]),
                mount("./deep/../rel", "none", vec!["rbind"]),
                // absolute bind sources are left alone
                mount("/abs/src", "none", vec!["bind"]),
                // non-bind sources are left alone, they are not paths
                mount("tmpfs", "tmpfs", vec!["nosuid"]),
            ])
            .build()
            .unwrap();

        InitContainerBuilder::resolve_relative_bind_sources(&bundle, &mut spec).unwrap();

        let sources: Vec<&PathBuf> = spec
            .mounts()
            .as_ref()
            .unwrap()
            .iter()
            .map(|m| m.source().as_ref().unwrap())
            .collect();
        assert_eq!(
            sources,
            vec![
                &bundle.join("rel/src"),
                &bundle.join("rel"),
                &PathBuf::from("/abs/src"),
                &PathBuf::from("tmpfs"),
            ]
        );
    }
}
