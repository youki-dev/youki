use std::fs::{self};
use std::os::unix::fs::PermissionsExt;
use std::path::Component::RootDir;
use std::path::{Path, PathBuf};
use std::time::Duration;

use nix::errno::Errno;
use nix::unistd::Pid;

use super::controller::Controller;
use super::controller_type::{
    CONTROLLER_TYPES, ControllerType, PSEUDO_CONTROLLER_TYPES, PseudoControllerType,
};
use super::cpu::{Cpu, V2CpuControllerError, V2CpuStatsError};
use super::cpuset::CpuSet;
#[cfg(feature = "cgroupsv2_devices")]
use super::devices::Devices;
use super::freezer::{Freezer, V2FreezerError};
use super::hugetlb::{HugeTlb, V2HugeTlbControllerError, V2HugeTlbStatsError};
use super::io::{CGROUP_IO_PSI, Io, V2IoControllerError, V2IoStatsError};
use super::memory::{MEMORY_PSI, Memory, V2MemoryControllerError, V2MemoryStatsError};
use super::pids::Pids;
use super::unified::{Unified, V2UnifiedError};
use super::util::{self, CGROUP_SUBTREE_CONTROL, V2UtilError};
use crate::common::{
    self, AnyCgroupManager, CGROUP_PROCS, CgroupManager, ControllerOpt, FreezerState,
    JoinSafelyError, PathBufExt, WrapIoResult, WrappedIoError,
};
use crate::stats::{PidStatsError, Stats, StatsProvider, psi_stats};

pub const CGROUP_KILL: &str = "cgroup.kill";

#[derive(thiserror::Error, Debug)]
pub enum V2ManagerError {
    #[error("io error: {0}")]
    WrappedIo(#[from] WrappedIoError),
    #[error("while joining paths: {0}")]
    JoinSafely(#[from] JoinSafelyError),
    #[error(transparent)]
    Util(#[from] V2UtilError),

    #[error(transparent)]
    CpuController(#[from] V2CpuControllerError),
    #[error(transparent)]
    CpuSetController(WrappedIoError),
    #[error(transparent)]
    HugeTlbController(#[from] V2HugeTlbControllerError),
    #[error(transparent)]
    IoController(#[from] V2IoControllerError),
    #[error(transparent)]
    MemoryController(#[from] V2MemoryControllerError),
    #[error(transparent)]
    PidsController(WrappedIoError),
    #[error(transparent)]
    UnifiedController(#[from] V2UnifiedError),
    #[error(transparent)]
    FreezerController(#[from] V2FreezerError),
    #[cfg(feature = "cgroupsv2_devices")]
    #[error(transparent)]
    DevicesController(#[from] super::devices::controller::DevicesControllerError),

    #[error(transparent)]
    CpuStats(#[from] V2CpuStatsError),
    #[error(transparent)]
    HugeTlbStats(#[from] V2HugeTlbStatsError),
    #[error(transparent)]
    PidsStats(PidStatsError),
    #[error(transparent)]
    MemoryStats(#[from] V2MemoryStatsError),
    #[error(transparent)]
    IoStats(#[from] V2IoStatsError),
}

/// Represents a management interface for a cgroup located at `{root_path}/{cgroup_path}`
///
/// This struct does not have ownership of the cgroup
pub struct Manager {
    root_path: PathBuf,
    cgroup_path: PathBuf,
    full_path: PathBuf,
    /// Whether the manager operates in a rootless environment
    #[cfg_attr(not(feature = "cgroupsv2_devices"), allow(dead_code))]
    rootless: bool,
    /// Whether a permission error while creating the cgroup is tolerated
    permission_fallback: bool,
}

impl Manager {
    /// Constructs a new cgroup manager with root path being the mount point
    /// of a cgroup v2 fs and cgroup path being a relative path from the root.
    /// For rootless environments call .with_rootless(true).
    pub fn new(root_path: PathBuf, cgroup_path: PathBuf) -> Result<Self, V2ManagerError> {
        let cgroup_path = common::clean_cgroup_path(&cgroup_path);
        let full_path = root_path.join_safely(&cgroup_path)?;

        Ok(Self {
            root_path,
            cgroup_path,
            full_path,
            rootless: false,
            permission_fallback: false,
        })
    }

    /// Marks the manager as operating in a rootless environment.
    ///
    /// By default, [libcontainer] assumes full ownership of cgroups.
    /// In rootless setups such as container-in-container, the cgroup
    /// hierarchy is often read-only, so a permission error while creating
    /// the cgroup is non-fatal and leaves the process in its parent cgroup.
    /// Failing to join a cgroup that exists is still an error, as in runc.
    ///
    /// Device rules are best effort in a rootless environment, as in runc:
    /// loading the eBPF device filter is not permitted there.
    ///
    /// This also sets the permission fallback; call
    /// [`with_permission_fallback`](Self::with_permission_fallback) after it
    /// to decide the two separately.
    pub fn with_rootless(mut self, rootless: bool) -> Self {
        self.rootless = rootless;
        self.permission_fallback = rootless;
        self
    }

    /// Sets whether a permission error while creating the cgroup is tolerated,
    /// leaving the process in its parent cgroup.
    ///
    /// Unlike [`with_rootless`](Self::with_rootless), this leaves the rootless
    /// state as it is.
    pub fn with_permission_fallback(mut self, tolerate: bool) -> Self {
        self.permission_fallback = tolerate;
        self
    }

    // Utility to check for expected errors in rootless cgroup environments
    fn is_permission_error(err: &WrappedIoError) -> bool {
        matches!(
            err.inner().raw_os_error().map(Errno::from_raw),
            Some(Errno::EROFS) | Some(Errno::EACCES)
        )
    }

    /// Creates a unified cgroup at `self.full_path` and attaches a process to it
    fn create_unified_cgroup(&self, pid: Pid) -> Result<(), V2ManagerError> {
        let controllers: Vec<String> = util::get_available_controllers(&self.root_path)?
            .iter()
            .map(|c| format!("+{c}"))
            .collect();

        Self::enable_controllers(&self.root_path, &controllers);

        let mut current_path = self.root_path.clone();
        let mut components = self
            .cgroup_path
            .components()
            .filter(|c| c.ne(&RootDir))
            .peekable();
        while let Some(component) = components.next() {
            current_path = current_path.join(component);
            // an existing directory is success, including one another container has just
            // created; checking exists() before create_dir would race with that container
            match fs::create_dir(&current_path).wrap_create_dir(&current_path) {
                Ok(()) => {
                    fs::metadata(&current_path)
                        .wrap_other(&current_path)?
                        .permissions()
                        .set_mode(0o755);
                }

                Err(err) if err.inner().kind() == std::io::ErrorKind::AlreadyExists => {}

                // in container-in-container environments these paths are often read-only
                // we do not error here—rather we continue in a best effort
                Err(err) if self.permission_fallback && Self::is_permission_error(&err) => {
                    tracing::debug!(
                        "rootless cgroup: cannot create {current_path:?}: {err}; \
                         leaving process in its parent cgroup"
                    );
                    return Ok(());
                }
                Err(err) => return Err(err.into()),
            }

            // last component cannot have subtree_control enabled due to internal process constraint
            // if this were set, writing to the cgroups.procs file will fail with Erno 16 (device or resource busy)
            if components.peek().is_some() {
                Self::enable_controllers(&current_path, &controllers);
            }
        }

        self.attach_pid(pid)
    }

    fn attach_pid(&self, pid: Pid) -> Result<(), V2ManagerError> {
        // unlike a cgroup that cannot be created, one that exists but cannot
        // be joined is an error even when rootless: the container would run
        // outside the cgroup that kill, ps and delete read
        common::write_cgroup_file(self.full_path.join(CGROUP_PROCS), pid)?;
        Ok(())
    }

    // best-effort enabling of `controllers` in `{path}/cgroup.subtree_control`.
    // Writing an already-enabled controller is idempotent in cgroup v2, so we
    // simply attempt to write each one and ignore errors.
    // See https://github.com/youki-dev/youki/issues/3597#issuecomment-4749947856
    pub(crate) fn enable_controllers(path: &Path, controllers: &[String]) {
        for controller in controllers {
            if let Err(err) =
                common::write_cgroup_file_str(path.join(CGROUP_SUBTREE_CONTROL), controller)
            {
                tracing::debug!(
                    "could not enable {controller} in {path:?}/{CGROUP_SUBTREE_CONTROL}: {err}; \
                     a limit requiring it will fail when applied"
                );
            }
        }
    }

    /// Whether any controller would write a limit for this request. Device
    /// rules do not count: the devices controller applies its defaults either way.
    pub fn needs_to_handle(controller_opt: &ControllerOpt) -> bool {
        Cpu::needs_to_handle(controller_opt).is_some()
            || CpuSet::needs_to_handle(controller_opt).is_some()
            || HugeTlb::needs_to_handle(controller_opt).is_some()
            || Io::needs_to_handle(controller_opt).is_some()
            || Memory::needs_to_handle(controller_opt).is_some()
            || Pids::needs_to_handle(controller_opt).is_some()
            || Unified::needs_to_handle(controller_opt).is_some()
    }

    pub fn any(self) -> AnyCgroupManager {
        AnyCgroupManager::V2(self)
    }
}

impl CgroupManager for Manager {
    type Error = V2ManagerError;

    fn add_task(&self, pid: Pid) -> Result<(), Self::Error> {
        if self.full_path.exists() {
            return self.attach_pid(pid);
        }
        self.create_unified_cgroup(pid)?;
        Ok(())
    }

    fn apply(&self, controller_opt: &ControllerOpt) -> Result<(), Self::Error> {
        for controller in CONTROLLER_TYPES {
            match controller {
                ControllerType::Cpu => Cpu::apply(controller_opt, &self.full_path)?,
                ControllerType::CpuSet => CpuSet::apply(controller_opt, &self.full_path)?,
                ControllerType::HugeTlb => HugeTlb::apply(controller_opt, &self.full_path)?,
                ControllerType::Io => Io::apply(controller_opt, &self.full_path)?,
                ControllerType::Memory => Memory::apply(controller_opt, &self.full_path)?,
                ControllerType::Pids => Pids::apply(controller_opt, &self.full_path)?,
            }
        }

        #[cfg(feature = "cgroupsv2_devices")]
        match Devices::apply(controller_opt, &self.full_path) {
            Ok(()) => {}
            // Like runc, treat device rules as best effort in rootless mode instead of
            // failing the container.
            Err(err) if self.rootless => {
                tracing::warn!(
                    "rootless cgroup: cannot apply device rules to {:?}: {err}; \
                     skipping device cgroup",
                    self.full_path
                );
            }
            Err(err) => return Err(err.into()),
        }

        for pseudoctlr in PSEUDO_CONTROLLER_TYPES {
            if let PseudoControllerType::Unified = pseudoctlr {
                Unified::apply(
                    controller_opt,
                    &self.full_path,
                    util::get_available_controllers(&self.root_path)?,
                )?;
            }
        }

        Ok(())
    }

    fn remove(&self) -> Result<(), Self::Error> {
        if self.full_path.exists() {
            tracing::debug!("remove cgroup {:?}", self.full_path);
            let kill_file = self.full_path.join(CGROUP_KILL);
            if kill_file.exists() {
                fs::write(&kill_file, "1").wrap_write(&kill_file, "1")?;
            } else {
                let procs_path = self.full_path.join(CGROUP_PROCS);
                let procs = fs::read_to_string(&procs_path).wrap_read(&procs_path)?;

                for line in procs.lines() {
                    let pid: i32 = line
                        .parse()
                        .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidData, err))
                        .wrap_other(&procs_path)?;
                    let _ = nix::sys::signal::kill(Pid::from_raw(pid), nix::sys::signal::SIGKILL);
                }
            }

            common::delete_with_retry(&self.full_path, 4, Duration::from_millis(100))?;
        }

        Ok(())
    }

    fn freeze(&self, state: FreezerState) -> Result<(), Self::Error> {
        let controller_opt = ControllerOpt {
            resources: &Default::default(),
            freezer_state: Some(state),
            oom_score_adj: None,
            disable_oom_killer: false,
        };
        Ok(Freezer::apply(&controller_opt, &self.full_path)?)
    }

    fn stats(&self) -> Result<Stats, Self::Error> {
        let mut stats = Stats::default();

        // a controller's files exist only where it is enabled, so skip the ones missing from
        // cgroup.controllers; cpu.stat and the pressure files are core files and exist either way
        let enabled = common::read_cgroup_file(self.full_path.join(util::CGROUP_CONTROLLERS))?;
        let enabled: Vec<&str> = enabled.split_whitespace().collect();

        for subsystem in CONTROLLER_TYPES {
            if *subsystem != ControllerType::Cpu
                && !enabled.contains(&subsystem.to_string().as_str())
            {
                match subsystem {
                    ControllerType::Memory => {
                        stats.memory.psi = psi_stats(&self.full_path.join(MEMORY_PSI))?
                    }
                    ControllerType::Io => {
                        stats.blkio.psi = psi_stats(&self.full_path.join(CGROUP_IO_PSI))?
                    }
                    _ => {}
                }
                continue;
            }

            match subsystem {
                ControllerType::Cpu => stats.cpu = Cpu::stats(&self.full_path)?,
                ControllerType::HugeTlb => stats.hugetlb = HugeTlb::stats(&self.full_path)?,
                ControllerType::Pids => {
                    stats.pids = Pids::stats(&self.full_path).map_err(V2ManagerError::PidsStats)?
                }
                ControllerType::Memory => stats.memory = Memory::stats(&self.full_path)?,
                ControllerType::Io => stats.blkio = Io::stats(&self.full_path)?,
                _ => continue,
            }
        }

        Ok(stats)
    }

    fn get_all_pids(&self) -> Result<Vec<Pid>, Self::Error> {
        Ok(common::get_all_pids(&self.full_path)?)
    }
}

#[cfg(test)]
mod tests {
    use oci_spec::runtime::LinuxResources;
    #[cfg(feature = "cgroupsv2_devices")]
    use serial_test::serial;

    use super::*;
    use crate::test::set_fixture;

    fn opt(resources: &LinuxResources) -> ControllerOpt<'_> {
        ControllerOpt {
            resources,
            freezer_state: None,
            oom_score_adj: None,
            disable_oom_killer: false,
        }
    }

    #[test]
    fn needs_to_handle_counts_only_v2_writes() -> Result<(), Box<dyn std::error::Error>> {
        use oci_spec::runtime::{
            LinuxBlockIoBuilder, LinuxCpuBuilder, LinuxDeviceCgroupBuilder, LinuxMemoryBuilder,
            LinuxNetworkBuilder, LinuxPidsBuilder, LinuxResourcesBuilder,
        };

        assert!(!Manager::needs_to_handle(&opt(&LinuxResources::default())));

        let devices_only = LinuxResourcesBuilder::default()
            .devices(vec![
                LinuxDeviceCgroupBuilder::default()
                    .allow(false)
                    .access("rwm".to_string())
                    .build()?,
            ])
            .build()?;
        assert!(!Manager::needs_to_handle(&opt(&devices_only)));

        let empty_controllers = LinuxResourcesBuilder::default()
            .memory(LinuxMemoryBuilder::default().build()?)
            .cpu(LinuxCpuBuilder::default().build()?)
            .block_io(LinuxBlockIoBuilder::default().build()?)
            .network(LinuxNetworkBuilder::default().class_id(1u32).build()?)
            .build()?;
        assert!(!Manager::needs_to_handle(&opt(&empty_controllers)));

        let memory = LinuxResourcesBuilder::default()
            .memory(LinuxMemoryBuilder::default().limit(1 << 20).build()?)
            .build()?;
        assert!(Manager::needs_to_handle(&opt(&memory)));

        let pids = LinuxResourcesBuilder::default()
            .pids(LinuxPidsBuilder::default().limit(5).build()?)
            .build()?;
        assert!(Manager::needs_to_handle(&opt(&pids)));

        let pids_unlimited = LinuxResourcesBuilder::default()
            .pids(LinuxPidsBuilder::default().limit(-1).build()?)
            .build()?;
        assert!(Manager::needs_to_handle(&opt(&pids_unlimited)));

        // zero means unset, as in runc
        let zeros = LinuxResourcesBuilder::default()
            .memory(LinuxMemoryBuilder::default().limit(0).build()?)
            .cpu(
                LinuxCpuBuilder::default()
                    .shares(0u64)
                    .quota(0)
                    .period(0u64)
                    .build()?,
            )
            .block_io(LinuxBlockIoBuilder::default().weight(0u16).build()?)
            .build()?;
        assert!(!Manager::needs_to_handle(&opt(&zeros)));

        let unified = LinuxResourcesBuilder::default()
            .unified(std::collections::HashMap::from([(
                "memory.high".to_string(),
                "1024".to_string(),
            )]))
            .build()?;
        assert!(Manager::needs_to_handle(&opt(&unified)));
        Ok(())
    }

    #[test]
    fn test_new_keeps_cgroup_path_under_root() -> Result<(), V2ManagerError> {
        let manager = Manager::new(
            PathBuf::from("/sys/fs/cgroup"),
            PathBuf::from("/../../../xx/yy"),
        )?;

        assert_eq!(manager.cgroup_path, PathBuf::from("/xx/yy"));
        assert_eq!(manager.full_path, PathBuf::from("/sys/fs/cgroup/xx/yy"));
        Ok(())
    }

    #[test]
    fn test_add_task_with_existing_parent() {
        // A temp dir is not a cgroupfs, so add_task fails at the missing cgroup.procs
        // after creating the directories. Finding the parent already there, as when
        // another container created it, must not fail the create.
        let tmp = tempfile::tempdir().expect("create temp directory for test");
        set_fixture(tmp.path(), util::CGROUP_CONTROLLERS, "").expect("set cgroup.controllers");
        fs::create_dir(tmp.path().join("parent")).expect("create parent");

        let manager = Manager::new(tmp.path().to_path_buf(), PathBuf::from("/parent/child"))
            .expect("create manager");
        let result = manager.add_task(Pid::from_raw(1));

        assert!(
            !matches!(
                result,
                Err(V2ManagerError::WrappedIo(WrappedIoError::CreateDir { .. }))
            ),
            "{result:?}"
        );
        assert!(tmp.path().join("parent/child").is_dir());
    }

    #[test]
    fn test_rootless_add_task_tolerates_cgroup_it_cannot_create() {
        // root ignores the directory mode
        if nix::unistd::geteuid().is_root() {
            return;
        }
        let tmp = tempfile::tempdir().expect("create temp directory for test");
        set_fixture(tmp.path(), util::CGROUP_CONTROLLERS, "").expect("set cgroup.controllers");
        fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o555)).expect("chmod root");

        let manager = Manager::new(tmp.path().to_path_buf(), PathBuf::from("/child"))
            .expect("create manager")
            .with_rootless(true);
        let result = manager.add_task(Pid::from_raw(1));

        fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o755)).expect("chmod root");
        assert!(result.is_ok(), "{result:?}");
        assert!(!tmp.path().join("child").exists());
    }

    #[test]
    fn test_rootless_add_task_fails_on_cgroup_it_cannot_join() {
        // root ignores the file mode
        if nix::unistd::geteuid().is_root() {
            return;
        }
        let tmp = tempfile::tempdir().expect("create temp directory for test");
        fs::create_dir(tmp.path().join("child")).expect("create child");
        let procs =
            set_fixture(&tmp.path().join("child"), CGROUP_PROCS, "").expect("set cgroup.procs");
        fs::set_permissions(&procs, fs::Permissions::from_mode(0o444)).expect("chmod procs");

        let manager = Manager::new(tmp.path().to_path_buf(), PathBuf::from("/child"))
            .expect("create manager")
            .with_rootless(true);
        let result = manager.add_task(Pid::from_raw(1));

        assert!(result.is_err(), "{result:?}");
    }

    #[test]
    fn test_rootless_add_task_fails_on_cgroup_it_cannot_create_without_fallback() {
        // root ignores the directory mode
        if nix::unistd::geteuid().is_root() {
            return;
        }
        let tmp = tempfile::tempdir().expect("create temp directory for test");
        set_fixture(tmp.path(), util::CGROUP_CONTROLLERS, "").expect("set cgroup.controllers");
        fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o555)).expect("chmod root");

        let manager = Manager::new(tmp.path().to_path_buf(), PathBuf::from("/child"))
            .expect("create manager")
            .with_rootless(true)
            .with_permission_fallback(false);
        let result = manager.add_task(Pid::from_raw(1));

        fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o755)).expect("chmod root");
        assert!(
            matches!(
                result,
                Err(V2ManagerError::WrappedIo(WrappedIoError::CreateDir { .. }))
            ),
            "{result:?}"
        );
    }

    // Applies the default resources while the kernel refuses to load the device program,
    // as it does for a rootless container.
    #[cfg(feature = "cgroupsv2_devices")]
    fn apply_without_bpf_permission<M: CgroupManager>(manager: &M) -> Result<(), M::Error> {
        use crate::v2::devices::bpf::{BpfError, mock_prog};

        let bump_memlock_rlimit = mock_prog::bump_memlock_rlimit_context();
        let load = mock_prog::load_context();
        bump_memlock_rlimit.expect().once().returning(|| Ok(()));
        load.expect()
            .once()
            .returning(|_, _| Err(BpfError::Errno(errno::Errno(libc::EPERM))));

        manager.apply(&opt(&LinuxResources::default()))
    }

    #[test]
    #[cfg(feature = "cgroupsv2_devices")]
    #[serial(bpf)] // mock contexts are shared
    fn test_apply_fails_on_device_rules_it_cannot_apply() {
        let tmp = tempfile::tempdir().expect("create temp directory for test");
        set_fixture(tmp.path(), util::CGROUP_CONTROLLERS, "").expect("set cgroup.controllers");

        let manager =
            Manager::new(tmp.path().to_path_buf(), PathBuf::from("/")).expect("create manager");
        let result = apply_without_bpf_permission(&manager);

        assert!(
            matches!(result, Err(V2ManagerError::DevicesController(_))),
            "{result:?}"
        );
    }

    #[test]
    #[cfg(feature = "cgroupsv2_devices")]
    #[serial(bpf)] // mock contexts are shared
    fn test_rootless_apply_tolerates_device_rules_it_cannot_apply() {
        let tmp = tempfile::tempdir().expect("create temp directory for test");
        set_fixture(tmp.path(), util::CGROUP_CONTROLLERS, "").expect("set cgroup.controllers");

        let manager = Manager::new(tmp.path().to_path_buf(), PathBuf::from("/"))
            .expect("create manager")
            .with_rootless(true);
        let result = apply_without_bpf_permission(&manager);

        assert!(result.is_ok(), "{result:?}");
    }

    #[test]
    #[cfg(feature = "cgroupsv2_devices")]
    #[serial(bpf)] // mock contexts are shared
    fn test_rootless_apply_tolerates_device_rules_without_permission_fallback() {
        // libcontainer turns the permission fallback off for a rootless container whose
        // spec names a cgroup, as podman's does; the device rules stay best effort
        let tmp = tempfile::tempdir().expect("create temp directory for test");
        set_fixture(tmp.path(), util::CGROUP_CONTROLLERS, "").expect("set cgroup.controllers");

        let manager = Manager::new(tmp.path().to_path_buf(), PathBuf::from("/"))
            .expect("create manager")
            .any()
            .with_rootless(true)
            .with_permission_fallback(false);
        let result = apply_without_bpf_permission(&manager);

        assert!(result.is_ok(), "{result:?}");
    }

    #[test]
    fn test_stats_reads_only_enabled_controllers() -> Result<(), V2ManagerError> {
        // pids is listed and cpu is not; the hugetlb, io and memory files are absent, as in a
        // delegated cgroup where those controllers are not enabled.
        let tmp = tempfile::tempdir().expect("create temp directory for test");
        set_fixture(tmp.path(), util::CGROUP_CONTROLLERS, "pids").expect("set cgroup.controllers");
        set_fixture(
            tmp.path(),
            "cpu.stat",
            "usage_usec 10\nuser_usec 6\nsystem_usec 4\n",
        )
        .expect("set cpu.stat");
        set_fixture(tmp.path(), "cpu.pressure", "").expect("set cpu.pressure");
        set_fixture(tmp.path(), "pids.current", "3\n").expect("set pids.current");
        set_fixture(tmp.path(), "pids.max", "20\n").expect("set pids.max");

        let stats = Manager::new(tmp.path().to_path_buf(), PathBuf::from("/"))?.stats()?;

        assert_eq!(stats.cpu.usage.usage_total, 10_000);
        assert_eq!(stats.pids.current, 3);
        assert_eq!(stats.pids.limit, 20);
        Ok(())
    }

    #[test]
    fn test_stats_reads_pressure_of_disabled_controllers() -> Result<(), V2ManagerError> {
        // memory and io are not listed, so memory.stat and io.stat are absent, but their
        // pressure files are core files and still report pressure.
        let tmp = tempfile::tempdir().expect("create temp directory for test");
        set_fixture(tmp.path(), util::CGROUP_CONTROLLERS, "pids").expect("set cgroup.controllers");
        set_fixture(
            tmp.path(),
            "cpu.stat",
            "usage_usec 10\nuser_usec 6\nsystem_usec 4\n",
        )
        .expect("set cpu.stat");
        set_fixture(tmp.path(), "cpu.pressure", "").expect("set cpu.pressure");
        set_fixture(tmp.path(), "pids.current", "3\n").expect("set pids.current");
        set_fixture(tmp.path(), "pids.max", "20\n").expect("set pids.max");
        set_fixture(
            tmp.path(),
            MEMORY_PSI,
            "some avg10=1.50 avg60=0.50 avg300=0.10 total=100\n\
             full avg10=1.00 avg60=0.25 avg300=0.05 total=50\n",
        )
        .expect("set memory.pressure");
        set_fixture(
            tmp.path(),
            CGROUP_IO_PSI,
            "some avg10=21.34 avg60=8.00 avg300=2.00 total=3000\n\
             full avg10=20.00 avg60=7.50 avg300=1.75 total=2900\n",
        )
        .expect("set io.pressure");

        let stats = Manager::new(tmp.path().to_path_buf(), PathBuf::from("/"))?.stats()?;

        assert_eq!(stats.memory.psi.some.avg10, 1.5);
        assert_eq!(stats.memory.psi.full.avg60, 0.25);
        assert_eq!(stats.blkio.psi.some.avg10, 21.34);
        assert_eq!(stats.blkio.psi.full.avg300, 1.75);
        Ok(())
    }

    #[test]
    fn test_stats_fails_when_enabled_controller_file_is_missing() -> Result<(), V2ManagerError> {
        let tmp = tempfile::tempdir().expect("create temp directory for test");
        set_fixture(tmp.path(), util::CGROUP_CONTROLLERS, "cpu memory")
            .expect("set cgroup.controllers");
        set_fixture(
            tmp.path(),
            "cpu.stat",
            "usage_usec 10\nuser_usec 6\nsystem_usec 4\n",
        )
        .expect("set cpu.stat");
        set_fixture(tmp.path(), "cpu.pressure", "").expect("set cpu.pressure");

        let result = Manager::new(tmp.path().to_path_buf(), PathBuf::from("/"))?.stats();

        assert!(
            matches!(
                &result,
                Err(V2ManagerError::MemoryStats(V2MemoryStatsError::WrappedIo(
                    WrappedIoError::Read { path, .. }
                ))) if path.ends_with("memory.current")
            ),
            "{result:?}"
        );
        Ok(())
    }
}
