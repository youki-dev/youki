use std::path::{Path, PathBuf};
use std::process::Command;
use std::{env, fs};

use nix::unistd::Pid;
use oci_spec::runtime::{Linux, LinuxIdMapping, LinuxNamespace, LinuxNamespaceType, Mount, Spec};

use crate::error::MissingSpecError;
use crate::namespaces::{NamespaceError, Namespaces};
use crate::syscall::syscall::{Syscall, create_syscall};
use crate::utils;
// Wrap the uid/gid path function into a struct for dependency injection. This
// allows us to mock the id mapping logic in unit tests by using a different
// base path other than `/proc`.
#[derive(Debug, Clone)]
pub struct UserNamespaceIDMapper {
    base_path: PathBuf,
}

impl Default for UserNamespaceIDMapper {
    fn default() -> Self {
        Self {
            // By default, the `uid_map` and `gid_map` files are located in the
            // `/proc` directory. In the production code, we can use the
            // default.
            base_path: PathBuf::from("/proc"),
        }
    }
}

impl UserNamespaceIDMapper {
    // In production code, we can direct use the `new` function without the
    // need to worry about the default.
    pub fn new() -> Self {
        Default::default()
    }

    pub fn get_uid_path(&self, pid: &Pid) -> PathBuf {
        self.base_path.join(pid.to_string()).join("uid_map")
    }
    pub fn get_gid_path(&self, pid: &Pid) -> PathBuf {
        self.base_path.join(pid.to_string()).join("gid_map")
    }

    #[cfg(test)]
    pub fn ensure_uid_path(&self, pid: &Pid) -> std::result::Result<(), std::io::Error> {
        std::fs::create_dir_all(self.get_uid_path(pid).parent().unwrap())?;

        Ok(())
    }

    #[cfg(test)]
    pub fn ensure_gid_path(&self, pid: &Pid) -> std::result::Result<(), std::io::Error> {
        std::fs::create_dir_all(self.get_gid_path(pid).parent().unwrap())?;

        Ok(())
    }

    #[cfg(test)]
    // In test, we need to fake the base path to a temporary directory.
    pub fn new_test(path: PathBuf) -> Self {
        Self { base_path: path }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum UserNamespaceError {
    #[error(transparent)]
    MissingSpec(#[from] crate::error::MissingSpecError),
    #[error("user namespace definition is invalid")]
    NoUserNamespace,
    #[error("invalid spec for new user namespace container")]
    InvalidSpec(#[from] ValidateSpecError),
    #[error("failed to read unprivileged userns clone")]
    ReadUnprivilegedUsernsClone(#[source] std::io::Error),
    #[error("failed to parse unprivileged userns clone")]
    ParseUnprivilegedUsernsClone(#[source] std::num::ParseIntError),
    #[error("unknown userns clone value")]
    UnknownUnprivilegedUsernsClone(u8),
    #[error(transparent)]
    IDMapping(#[from] MappingError),
    #[error(transparent)]
    OtherIO(#[from] std::io::Error),
}

type Result<T> = std::result::Result<T, UserNamespaceError>;

#[derive(Debug, thiserror::Error)]
pub enum ValidateSpecError {
    #[error(transparent)]
    MissingSpec(#[from] crate::error::MissingSpecError),
    #[error("new user namespace requires valid uid mappings")]
    NoUIDMappings,
    #[error("new user namespace requires valid gid mappings")]
    NoGIDMapping,
    #[error("no mount in spec")]
    NoMountSpec,
    #[error("unprivileged user can't set supplementary groups")]
    UnprivilegedUser,
    #[error("supplementary group needs to be mapped in the gid mappings")]
    GidNotMapped(u32),
    #[error("failed to parse ID")]
    ParseID(#[source] std::num::ParseIntError),
    #[error("mount options require mapping valid uid inside the container with new user namespace")]
    MountGidMapping(u32),
    #[error("mount options require mapping valid gid inside the container with new user namespace")]
    MountUidMapping(u32),
    #[error(transparent)]
    Namespaces(#[from] NamespaceError),
    #[error(transparent)]
    OtherIO(#[from] std::io::Error),
}

#[derive(Debug, thiserror::Error)]
pub enum MappingError {
    #[error("newuidmap/newgidmap binaries could not be found in path")]
    BinaryNotFound,
    #[error("could not find PATH")]
    NoPathEnv,
    #[error("failed to execute newuidmap/newgidmap")]
    Execute(#[source] std::io::Error),
    #[error("{binary:?} failed: {stderr}")]
    MapBinaryFailed { binary: PathBuf, stderr: String },
    #[error("at least one id mapping needs to be defined")]
    NoIDMapping,
    #[error("failed to write id mapping")]
    WriteIDMapping(#[source] std::io::Error),
}

#[derive(Debug, Clone, Default)]
pub struct UserNamespaceConfig {
    /// Location of the newuidmap binary
    pub newuidmap: Option<PathBuf>,
    /// Location of the newgidmap binary
    pub newgidmap: Option<PathBuf>,
    /// Mappings for user ids
    pub(crate) uid_mappings: Option<Vec<LinuxIdMapping>>,
    /// Mappings for group ids
    pub(crate) gid_mappings: Option<Vec<LinuxIdMapping>>,
    /// Info on the user namespaces
    pub user_namespace: Option<LinuxNamespace>,
    /// Whether setgroups may remain enabled in the child user namespace
    pub allow_setgroups: bool,
    /// Path to the id mappings
    pub id_mapper: UserNamespaceIDMapper,
}

impl UserNamespaceConfig {
    pub fn new(spec: &Spec) -> Result<Option<Self>> {
        let syscall = create_syscall();
        let allow_setgroups = utils::can_use_setgroups(&*syscall)?;
        Self::from_spec(spec, &*syscall, allow_setgroups)
    }

    fn from_spec(
        spec: &Spec,
        syscall: &dyn Syscall,
        allow_setgroups: bool,
    ) -> Result<Option<Self>> {
        let linux = spec.linux().as_ref().ok_or(MissingSpecError::Linux)?;
        let namespaces = Namespaces::try_from(linux.namespaces().as_ref())
            .map_err(ValidateSpecError::Namespaces)?;
        let user_namespace = namespaces
            .get(LinuxNamespaceType::User)
            .map_err(ValidateSpecError::Namespaces)?;

        if user_namespace.is_some() && user_namespace.unwrap().path().is_none() {
            tracing::debug!("container with new user namespace should be created");

            validate_spec_for_new_user_ns_with_setgroups(spec, syscall, allow_setgroups).map_err(
                |err| {
                    tracing::error!("failed to validate spec for new user namespace: {}", err);
                    err
                },
            )?;
            let mut user_ns_config = UserNamespaceConfig {
                newuidmap: None,
                newgidmap: None,
                uid_mappings: linux.uid_mappings().to_owned(),
                gid_mappings: linux.gid_mappings().to_owned(),
                user_namespace: user_namespace.cloned(),
                allow_setgroups,
                id_mapper: UserNamespaceIDMapper::new(),
            };
            // A runtime with root in its user namespace writes every range itself;
            // newuidmap/newgidmap are for an unprivileged one.
            if !syscall.get_euid().is_root() {
                if let Some((uid_binary, gid_binary)) = lookup_map_binaries(linux)? {
                    user_ns_config.newuidmap = Some(uid_binary);
                    user_ns_config.newgidmap = Some(gid_binary);
                }
            }

            Ok(Some(user_ns_config))
        } else {
            tracing::debug!("this container does NOT create a new user namespace");
            Ok(None)
        }
    }

    pub fn write_uid_mapping(&self, target_pid: Pid) -> Result<()> {
        tracing::debug!("write UID mapping for {:?}", target_pid);
        if let Some(uid_mappings) = self.uid_mappings.as_ref() {
            write_id_mapping(
                target_pid,
                self.id_mapper.get_uid_path(&target_pid).as_path(),
                uid_mappings,
                self.newuidmap.as_deref(),
            )?;
        }
        Ok(())
    }

    pub fn write_gid_mapping(&self, target_pid: Pid) -> Result<()> {
        tracing::debug!("write GID mapping for {:?}", target_pid);
        if let Some(gid_mappings) = self.gid_mappings.as_ref() {
            write_id_mapping(
                target_pid,
                self.id_mapper.get_gid_path(&target_pid).as_path(),
                gid_mappings,
                self.newgidmap.as_deref(),
            )?;
        }
        Ok(())
    }

    pub fn with_id_mapper(&mut self, mapper: UserNamespaceIDMapper) {
        self.id_mapper = mapper
    }
}

impl TryFrom<&Linux> for UserNamespaceConfig {
    type Error = UserNamespaceError;

    fn try_from(linux: &Linux) -> Result<Self> {
        let namespaces = Namespaces::try_from(linux.namespaces().as_ref())
            .map_err(ValidateSpecError::Namespaces)?;
        let user_namespace = namespaces
            .get(LinuxNamespaceType::User)
            .map_err(ValidateSpecError::Namespaces)?;
        let syscall = create_syscall();
        Ok(Self {
            newuidmap: None,
            newgidmap: None,
            uid_mappings: linux.uid_mappings().to_owned(),
            gid_mappings: linux.gid_mappings().to_owned(),
            user_namespace: user_namespace.cloned(),
            allow_setgroups: utils::can_use_setgroups(&*syscall)?,
            id_mapper: UserNamespaceIDMapper::new(),
        })
    }
}

pub fn unprivileged_user_ns_enabled() -> Result<bool> {
    let user_ns_sysctl = Path::new("/proc/sys/kernel/unprivileged_userns_clone");
    if !user_ns_sysctl.exists() {
        return Ok(true);
    }

    let content = fs::read_to_string(user_ns_sysctl)
        .map_err(UserNamespaceError::ReadUnprivilegedUsernsClone)?;

    match content
        .trim()
        .parse::<u8>()
        .map_err(UserNamespaceError::ParseUnprivilegedUsernsClone)?
    {
        0 => Ok(false),
        1 => Ok(true),
        v => Err(UserNamespaceError::UnknownUnprivilegedUsernsClone(v)),
    }
}

/// Validates that the spec contains the required information for
/// creating a new user namespace
#[cfg(test)]
fn validate_spec_for_new_user_ns(
    spec: &Spec,
    syscall: &dyn Syscall,
) -> std::result::Result<(), ValidateSpecError> {
    validate_spec_for_new_user_ns_with_setgroups(spec, syscall, utils::can_use_setgroups(syscall)?)
}

fn validate_spec_for_new_user_ns_with_setgroups(
    spec: &Spec,
    syscall: &dyn Syscall,
    allow_setgroups: bool,
) -> std::result::Result<(), ValidateSpecError> {
    tracing::debug!(
        ?spec,
        "validating spec for container with new user namespace"
    );
    let linux = spec.linux().as_ref().ok_or(MissingSpecError::Linux)?;

    let gid_mappings = linux
        .gid_mappings()
        .as_ref()
        .ok_or(ValidateSpecError::NoGIDMapping)?;
    let uid_mappings = linux
        .uid_mappings()
        .as_ref()
        .ok_or(ValidateSpecError::NoUIDMappings)?;

    if uid_mappings.is_empty() {
        return Err(ValidateSpecError::NoUIDMappings);
    }
    if gid_mappings.is_empty() {
        return Err(ValidateSpecError::NoGIDMapping);
    }

    validate_mounts_for_new_user_ns(
        spec.mounts()
            .as_ref()
            .ok_or(ValidateSpecError::NoMountSpec)?,
        uid_mappings,
        gid_mappings,
    )?;

    if let Some(additional_gids) = spec
        .process()
        .as_ref()
        .and_then(|process| process.user().additional_gids().as_ref())
    {
        match (allow_setgroups, additional_gids.is_empty()) {
            (true, false) => {
                for gid in additional_gids {
                    if !is_id_mapped(*gid, gid_mappings) {
                        tracing::error!(
                            ?gid,
                            "gid is specified as supplementary group, but is not mapped in the user namespace"
                        );
                        return Err(ValidateSpecError::GidNotMapped(*gid));
                    }
                }
            }
            (false, false) => {
                tracing::error!(
                    user = ?syscall.get_euid(),
                    "user is unprivileged. Supplementary groups cannot be set in \
                        a rootless container for this user due to CVE-2014-8989",
                );
                return Err(ValidateSpecError::UnprivilegedUser);
            }
            _ => {}
        }
    }

    Ok(())
}

fn validate_mounts_for_new_user_ns(
    mounts: &[Mount],
    uid_mappings: &[LinuxIdMapping],
    gid_mappings: &[LinuxIdMapping],
) -> std::result::Result<(), ValidateSpecError> {
    for mount in mounts {
        if let Some(options) = mount.options() {
            for opt in options {
                if opt.starts_with("uid=")
                    && !is_id_mapped(
                        opt[4..].parse().map_err(ValidateSpecError::ParseID)?,
                        uid_mappings,
                    )
                {
                    tracing::error!(
                        ?mount,
                        ?opt,
                        "mount specifies option which is not mapped inside the container with new user namespace"
                    );
                    return Err(ValidateSpecError::MountUidMapping(
                        opt[4..].parse().map_err(ValidateSpecError::ParseID)?,
                    ));
                }

                if opt.starts_with("gid=")
                    && !is_id_mapped(
                        opt[4..].parse().map_err(ValidateSpecError::ParseID)?,
                        gid_mappings,
                    )
                {
                    tracing::error!(
                        ?mount,
                        ?opt,
                        "mount specifies option which is not mapped inside the container with new user namespace"
                    );
                    return Err(ValidateSpecError::MountGidMapping(
                        opt[4..].parse().map_err(ValidateSpecError::ParseID)?,
                    ));
                }
            }
        }
    }

    Ok(())
}

fn is_id_mapped(id: u32, mappings: &[LinuxIdMapping]) -> bool {
    mappings
        .iter()
        .any(|m| id >= m.container_id() && id <= m.container_id() + m.size())
}

/// Looks up the location of the newuidmap and newgidmap binaries which
/// are required to write multiple user/group mappings
pub fn lookup_map_binaries(
    spec: &Linux,
) -> std::result::Result<Option<(PathBuf, PathBuf)>, MappingError> {
    let uid_mappings_len = spec.uid_mappings().as_ref().map_or(0, |m| m.len());
    let gid_mappings_len = spec.gid_mappings().as_ref().map_or(0, |m| m.len());

    // The newuidmap/newgidmap helper binaries are only required to write more
    // than one mapping. A single mapping (or none) for both uid and gid can be
    // written directly to /proc/<pid>/{uid,gid}_map without them.
    if uid_mappings_len <= 1 && gid_mappings_len <= 1 {
        return Ok(None);
    }

    let uidmap = lookup_map_binary("newuidmap")?;
    let gidmap = lookup_map_binary("newgidmap")?;

    match (uidmap, gidmap) {
        (Some(newuidmap), Some(newgidmap)) => Ok(Some((newuidmap, newgidmap))),
        _ => Err(MappingError::BinaryNotFound),
    }
}

fn lookup_map_binary(binary: &str) -> std::result::Result<Option<PathBuf>, MappingError> {
    let paths = env::var("PATH").map_err(|_| MappingError::NoPathEnv)?;
    Ok(paths
        .split_terminator(':')
        .map(|p| Path::new(p).join(binary))
        .find(|p| p.exists()))
}

fn write_id_mapping(
    pid: Pid,
    map_file: &Path,
    mappings: &[LinuxIdMapping],
    map_binary: Option<&Path>,
) -> std::result::Result<(), MappingError> {
    tracing::debug!("Write ID mapping: {:?}", mappings);

    match (mappings.len(), map_binary) {
        (0, _) => return Err(MappingError::NoIDMapping),
        // One range, or a privileged writer: the map file takes all ranges in one write.
        (1, _) | (_, None) => {
            let mapping = mappings
                .iter()
                .map(|m| format!("{} {} {}", m.container_id(), m.host_id(), m.size()))
                .collect::<Vec<_>>()
                .join("\n");
            std::fs::write(map_file, &mapping).map_err(|err| {
                tracing::error!(?err, ?map_file, ?mapping, "failed to write uid/gid mapping");
                MappingError::WriteIDMapping(err)
            })?;
        }
        (_, Some(map_binary)) => {
            let args: Vec<String> = mappings
                .iter()
                .flat_map(|m| {
                    [
                        m.container_id().to_string(),
                        m.host_id().to_string(),
                        m.size().to_string(),
                    ]
                })
                .collect();

            let output = Command::new(map_binary)
                .arg(pid.to_string())
                .args(args)
                .output()
                .map_err(|err| {
                    tracing::error!(?err, ?map_binary, "failed to execute newuidmap/newgidmap");
                    MappingError::Execute(err)
                })?;
            if !output.status.success() {
                let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
                tracing::error!(?map_binary, %stderr, "newuidmap/newgidmap failed");
                return Err(MappingError::MapBinaryFailed {
                    binary: map_binary.to_path_buf(),
                    stderr,
                });
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fs;

    use anyhow::Result;
    use nix::unistd::getpid;
    use oci_spec::runtime::{
        LinuxBuilder, LinuxIdMappingBuilder, LinuxNamespaceBuilder, SpecBuilder,
    };
    use rand::RngExt;
    use serial_test::serial;

    use super::*;

    fn gen_u32() -> u32 {
        rand::rng().random()
    }

    #[test]
    fn test_lookup_map_binaries_single_mappings() -> Result<()> {
        // A single uid mapping and a single gid mapping can both be written
        // directly to /proc/<pid>/{uid,gid}_map, so no helper binary is needed.
        let linux = LinuxBuilder::default()
            .uid_mappings(vec![
                LinuxIdMappingBuilder::default()
                    .host_id(1000_u32)
                    .container_id(0_u32)
                    .size(1_u32)
                    .build()?,
            ])
            .gid_mappings(vec![
                LinuxIdMappingBuilder::default()
                    .host_id(1000_u32)
                    .container_id(0_u32)
                    .size(1_u32)
                    .build()?,
            ])
            .build()?;

        assert!(lookup_map_binaries(&linux)?.is_none());
        Ok(())
    }

    #[test]
    fn test_lookup_map_binaries_multiple_gid_mappings() -> Result<()> {
        // Regression test: a single uid mapping together with multiple gid
        // mappings still needs newgidmap to be written. Previously
        // lookup_map_binaries only looked at uid_mappings and wrongly reported
        // that no helper binary was required for this case.
        let linux = LinuxBuilder::default()
            .uid_mappings(vec![
                LinuxIdMappingBuilder::default()
                    .host_id(1000_u32)
                    .container_id(0_u32)
                    .size(1_u32)
                    .build()?,
            ])
            .gid_mappings(vec![
                LinuxIdMappingBuilder::default()
                    .host_id(1000_u32)
                    .container_id(0_u32)
                    .size(1_u32)
                    .build()?,
                LinuxIdMappingBuilder::default()
                    .host_id(2000_u32)
                    .container_id(10_u32)
                    .size(5_u32)
                    .build()?,
            ])
            .build()?;

        // Whether newuidmap/newgidmap are installed is environment dependent,
        // so this is either Ok(Some(..)) or Err(BinaryNotFound). The point of
        // the regression test is that it must never be Ok(None).
        assert!(!matches!(lookup_map_binaries(&linux), Ok(None)));
        Ok(())
    }

    #[test]
    fn test_validate_ok() -> Result<()> {
        let syscall = create_syscall();
        let userns = LinuxNamespaceBuilder::default()
            .typ(LinuxNamespaceType::User)
            .build()?;
        let uid_mappings = vec![
            LinuxIdMappingBuilder::default()
                .host_id(gen_u32())
                .container_id(0_u32)
                .size(10_u32)
                .build()?,
        ];
        let gid_mappings = vec![
            LinuxIdMappingBuilder::default()
                .host_id(gen_u32())
                .container_id(0_u32)
                .size(10_u32)
                .build()?,
        ];
        let linux = LinuxBuilder::default()
            .namespaces(vec![userns])
            .uid_mappings(uid_mappings)
            .gid_mappings(gid_mappings)
            .build()?;
        let spec = SpecBuilder::default().linux(linux).build()?;
        assert!(validate_spec_for_new_user_ns(&spec, &*syscall).is_ok());
        Ok(())
    }

    #[test]
    fn test_validate_err() -> Result<()> {
        let syscall = create_syscall();
        let userns = LinuxNamespaceBuilder::default()
            .typ(LinuxNamespaceType::User)
            .build()?;
        let uid_mappings = vec![
            LinuxIdMappingBuilder::default()
                .host_id(gen_u32())
                .container_id(0_u32)
                .size(10_u32)
                .build()?,
        ];
        let gid_mappings = vec![
            LinuxIdMappingBuilder::default()
                .host_id(gen_u32())
                .container_id(0_u32)
                .size(10_u32)
                .build()?,
        ];

        let linux_uid_empty = LinuxBuilder::default()
            .namespaces(vec![userns.clone()])
            .uid_mappings(vec![])
            .gid_mappings(gid_mappings.clone())
            .build()?;
        assert!(
            validate_spec_for_new_user_ns(
                &SpecBuilder::default()
                    .linux(linux_uid_empty)
                    .build()
                    .unwrap(),
                &*syscall
            )
            .is_err()
        );

        let linux_gid_empty = LinuxBuilder::default()
            .namespaces(vec![userns.clone()])
            .uid_mappings(uid_mappings.clone())
            .gid_mappings(vec![])
            .build()?;
        assert!(
            validate_spec_for_new_user_ns(
                &SpecBuilder::default()
                    .linux(linux_gid_empty)
                    .build()
                    .unwrap(),
                &*syscall
            )
            .is_err()
        );

        let linux_uid_none = LinuxBuilder::default()
            .namespaces(vec![userns.clone()])
            .gid_mappings(gid_mappings)
            .build()?;
        assert!(
            validate_spec_for_new_user_ns(
                &SpecBuilder::default()
                    .linux(linux_uid_none)
                    .build()
                    .unwrap(),
                &*syscall
            )
            .is_err()
        );

        let linux_gid_none = LinuxBuilder::default()
            .namespaces(vec![userns])
            .uid_mappings(uid_mappings)
            .build()?;
        assert!(
            validate_spec_for_new_user_ns(
                &SpecBuilder::default()
                    .linux(linux_gid_none)
                    .build()
                    .unwrap(),
                &*syscall
            )
            .is_err()
        );

        Ok(())
    }

    fn keep_id_mappings() -> Vec<LinuxIdMapping> {
        // The layout of Podman's --userns=keep-id for uid 1000.
        [(0_u32, 1_u32, 1000_u32), (1000, 0, 1), (1001, 1001, 64536)]
            .into_iter()
            .map(|(container_id, host_id, size)| {
                LinuxIdMappingBuilder::default()
                    .container_id(container_id)
                    .host_id(host_id)
                    .size(size)
                    .build()
                    .unwrap()
            })
            .collect()
    }

    #[test]
    fn test_write_id_mapping_several_ranges_without_binary() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let map_file = tmp.path().join("uid_map");
        write_id_mapping(getpid(), &map_file, &keep_id_mappings(), None)?;
        assert_eq!(
            fs::read_to_string(&map_file)?,
            "0 1 1000\n1000 0 1\n1001 1001 64536"
        );
        Ok(())
    }

    #[test]
    fn test_write_id_mapping_binary_failure_is_an_error() {
        let tmp = tempfile::tempdir().unwrap();
        let map_file = tmp.path().join("uid_map");
        let result = write_id_mapping(
            getpid(),
            &map_file,
            &keep_id_mappings(),
            Some(Path::new("false")),
        );
        assert!(matches!(result, Err(MappingError::MapBinaryFailed { .. })));
    }

    #[test]
    #[serial]
    fn test_write_uid_mapping() -> Result<()> {
        let userns = LinuxNamespaceBuilder::default()
            .typ(LinuxNamespaceType::User)
            .build()?;
        let host_uid = gen_u32();
        let host_gid = gen_u32();
        let container_id = 0_u32;
        let size = 10_u32;
        let uid_mappings = vec![
            LinuxIdMappingBuilder::default()
                .host_id(host_uid)
                .container_id(container_id)
                .size(size)
                .build()?,
        ];
        let gid_mappings = vec![
            LinuxIdMappingBuilder::default()
                .host_id(host_gid)
                .container_id(container_id)
                .size(size)
                .build()?,
        ];
        let linux = LinuxBuilder::default()
            .namespaces(vec![userns])
            .uid_mappings(uid_mappings)
            .gid_mappings(gid_mappings)
            .build()?;
        let spec = SpecBuilder::default().linux(linux).build()?;

        let pid = getpid();
        let tmp = tempfile::tempdir()?;
        let id_mapper = UserNamespaceIDMapper {
            base_path: tmp.path().to_path_buf(),
        };
        id_mapper.ensure_uid_path(&pid)?;

        let mut config = UserNamespaceConfig::new(&spec)?.unwrap();
        config.with_id_mapper(id_mapper.clone());
        config.write_uid_mapping(pid)?;
        assert_eq!(
            format!("{container_id} {host_uid} {size}"),
            fs::read_to_string(id_mapper.get_uid_path(&pid))?
        );
        config.write_gid_mapping(pid)?;
        Ok(())
    }

    #[test]
    #[serial]
    fn test_write_gid_mapping() -> Result<()> {
        let userns = LinuxNamespaceBuilder::default()
            .typ(LinuxNamespaceType::User)
            .build()?;
        let host_uid = gen_u32();
        let host_gid = gen_u32();
        let container_id = 0_u32;
        let size = 10_u32;
        let uid_mappings = vec![
            LinuxIdMappingBuilder::default()
                .host_id(host_uid)
                .container_id(container_id)
                .size(size)
                .build()?,
        ];
        let gid_mappings = vec![
            LinuxIdMappingBuilder::default()
                .host_id(host_gid)
                .container_id(container_id)
                .size(size)
                .build()?,
        ];
        let linux = LinuxBuilder::default()
            .namespaces(vec![userns])
            .uid_mappings(uid_mappings)
            .gid_mappings(gid_mappings)
            .build()?;
        let spec = SpecBuilder::default().linux(linux).build()?;

        let pid = getpid();
        let tmp = tempfile::tempdir()?;
        let id_mapper = UserNamespaceIDMapper {
            base_path: tmp.path().to_path_buf(),
        };
        id_mapper.ensure_gid_path(&pid)?;

        let mut config = UserNamespaceConfig::new(&spec)?.unwrap();
        config.with_id_mapper(id_mapper.clone());
        config.write_gid_mapping(pid)?;
        assert_eq!(
            format!("{container_id} {host_gid} {size}"),
            fs::read_to_string(id_mapper.get_gid_path(&pid))?
        );
        Ok(())
    }

    fn build_keep_id_spec(additional_gids: Option<Vec<u32>>) -> Result<Spec> {
        let userns = LinuxNamespaceBuilder::default()
            .typ(LinuxNamespaceType::User)
            .build()?;
        let linux = LinuxBuilder::default()
            .namespaces(vec![userns])
            .uid_mappings(keep_id_mappings())
            .gid_mappings(keep_id_mappings())
            .build()?;
        let mut user = oci_spec::runtime::UserBuilder::default()
            .uid(1000_u32)
            .gid(1000_u32);
        if let Some(gids) = additional_gids {
            user = user.additional_gids(gids);
        }
        let process = oci_spec::runtime::ProcessBuilder::default()
            .user(user.build()?)
            .build()?;
        Ok(SpecBuilder::default()
            .linux(linux)
            .process(process)
            .mounts(vec![])
            .build()?)
    }

    #[test]
    fn test_keep_id_in_nested_user_ns() -> Result<()> {
        use nix::unistd::{Gid, Uid};

        use crate::process::init::process::set_supplementary_gids_with_setgroups;
        use crate::syscall::test::TestHelperSyscall;

        // Podman --userns=keep-id runs the runtime as root of an outer user
        // namespace with setgroups "allow", and passes a 3-range mapping with
        // additionalGids: [1000].
        let syscall = create_syscall();
        syscall.set_id(Uid::from_raw(0), Gid::from_raw(0))?;

        let spec = build_keep_id_spec(Some(vec![1000]))?;
        let mut config = UserNamespaceConfig::from_spec(&spec, &*syscall, true)?.unwrap();
        assert!(config.allow_setgroups);
        assert!(config.newuidmap.is_none());
        assert!(config.newgidmap.is_none());

        let pid = getpid();
        let tmp = tempfile::tempdir()?;
        let id_mapper = UserNamespaceIDMapper::new_test(tmp.path().to_path_buf());
        id_mapper.ensure_uid_path(&pid)?;
        id_mapper.ensure_gid_path(&pid)?;
        config.with_id_mapper(id_mapper.clone());

        config.write_uid_mapping(pid)?;
        config.write_gid_mapping(pid)?;
        let expected_map = "0 1 1000\n1000 0 1\n1001 1001 64536";
        assert_eq!(
            fs::read_to_string(id_mapper.get_uid_path(&pid))?,
            expected_map
        );
        assert_eq!(
            fs::read_to_string(id_mapper.get_gid_path(&pid))?,
            expected_map
        );

        let user = spec.process().as_ref().unwrap().user();
        set_supplementary_gids_with_setgroups(user, "allow\n", syscall.as_ref())?;
        let calls = syscall
            .as_any()
            .downcast_ref::<TestHelperSyscall>()
            .unwrap()
            .get_groups_calls();
        assert_eq!(calls, vec![vec![Gid::from_raw(1000)]]);
        Ok(())
    }

    #[test]
    fn test_nested_user_ns_without_additional_gids() -> Result<()> {
        use nix::unistd::{Gid, Uid};

        use crate::process::init::error::InitProcessError;
        use crate::process::init::process::set_supplementary_gids_with_setgroups;
        use crate::syscall::test::TestHelperSyscall;

        let expected_map = "0 1 1000\n1000 0 1\n1001 1001 64536";

        // Outer user namespace with euid 0, setgroups "allow", and no additionalGids:
        // mappings are written directly and init does not call setgroups.
        {
            let syscall = create_syscall();
            syscall.set_id(Uid::from_raw(0), Gid::from_raw(0))?;

            let spec = build_keep_id_spec(None)?;
            let mut config = UserNamespaceConfig::from_spec(&spec, &*syscall, true)?.unwrap();
            assert!(config.allow_setgroups);
            assert!(config.newuidmap.is_none());
            assert!(config.newgidmap.is_none());

            let pid = getpid();
            let tmp = tempfile::tempdir()?;
            let id_mapper = UserNamespaceIDMapper::new_test(tmp.path().to_path_buf());
            id_mapper.ensure_uid_path(&pid)?;
            id_mapper.ensure_gid_path(&pid)?;
            config.with_id_mapper(id_mapper.clone());

            config.write_uid_mapping(pid)?;
            config.write_gid_mapping(pid)?;
            assert_eq!(
                fs::read_to_string(id_mapper.get_uid_path(&pid))?,
                expected_map
            );
            assert_eq!(
                fs::read_to_string(id_mapper.get_gid_path(&pid))?,
                expected_map
            );

            let user = spec.process().as_ref().unwrap().user();
            set_supplementary_gids_with_setgroups(user, "allow\n", syscall.as_ref())?;
            let calls = syscall
                .as_any()
                .downcast_ref::<TestHelperSyscall>()
                .unwrap()
                .get_groups_calls();
            assert!(calls.is_empty());
        }

        // Outer user namespace with euid 0 and setgroups "deny":
        // mappings are still written directly without newuidmap/newgidmap,
        // allow_setgroups is false so setup_mapping denies setgroups in the
        // child, and init skips setgroups when additionalGids is empty.
        {
            let syscall = create_syscall();
            syscall.set_id(Uid::from_raw(0), Gid::from_raw(0))?;

            let spec_with_gids = build_keep_id_spec(Some(vec![1000]))?;
            assert!(matches!(
                UserNamespaceConfig::from_spec(&spec_with_gids, &*syscall, false),
                Err(UserNamespaceError::InvalidSpec(
                    ValidateSpecError::UnprivilegedUser
                ))
            ));

            let spec = build_keep_id_spec(None)?;
            let mut config = UserNamespaceConfig::from_spec(&spec, &*syscall, false)?.unwrap();
            assert!(!config.allow_setgroups);
            assert!(config.newuidmap.is_none());
            assert!(config.newgidmap.is_none());

            let pid = getpid();
            let tmp = tempfile::tempdir()?;
            let id_mapper = UserNamespaceIDMapper::new_test(tmp.path().to_path_buf());
            id_mapper.ensure_uid_path(&pid)?;
            id_mapper.ensure_gid_path(&pid)?;
            config.with_id_mapper(id_mapper.clone());

            config.write_uid_mapping(pid)?;
            config.write_gid_mapping(pid)?;
            assert_eq!(
                fs::read_to_string(id_mapper.get_uid_path(&pid))?,
                expected_map
            );
            assert_eq!(
                fs::read_to_string(id_mapper.get_gid_path(&pid))?,
                expected_map
            );

            let user = spec.process().as_ref().unwrap().user();
            set_supplementary_gids_with_setgroups(user, "deny\n", syscall.as_ref())?;
            let calls = syscall
                .as_any()
                .downcast_ref::<TestHelperSyscall>()
                .unwrap()
                .get_groups_calls();
            assert!(calls.is_empty());

            let user_with_gids = spec_with_gids.process().as_ref().unwrap().user();
            assert!(matches!(
                set_supplementary_gids_with_setgroups(user_with_gids, "deny\n", syscall.as_ref()),
                Err(InitProcessError::SetGroupDisabled)
            ));
        }
        Ok(())
    }
}
