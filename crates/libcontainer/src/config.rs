use std::fs;
use std::io::{BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};

use oci_spec::runtime::{Hooks, LinuxNamespaceType, Spec};
use serde::{Deserialize, Serialize};

use crate::utils;

pub enum PersonalityDomain {
    Linux = 0x0000,
    Linux32 = 0x0008,
}

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("failed to save config")]
    SaveIO {
        source: std::io::Error,
        path: PathBuf,
    },
    #[error("failed to save config")]
    SaveEncode {
        source: serde_json::Error,
        path: PathBuf,
    },
    #[error("failed to parse config")]
    LoadIO {
        source: std::io::Error,
        path: PathBuf,
    },
    #[error("failed to parse config")]
    LoadParse {
        source: serde_json::Error,
        path: PathBuf,
    },
    #[error("missing linux in spec")]
    MissingLinux,
    #[error("failed to determine the default cgroup path")]
    CgroupPath(#[from] utils::CgroupPathError),
}

type Result<T> = std::result::Result<T, ConfigError>;

const YOUKI_CONFIG_NAME: &str = "youki_config.json";

/// A configuration for passing information obtained during container creation to other commands.
/// Keeping the information to a minimum improves performance.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[non_exhaustive]
pub struct YoukiConfig {
    pub hooks: Option<Hooks>,
    pub cgroup_path: PathBuf,
    /// Creation-time rootfs path, absent in configurations written by older versions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rootfs: Option<PathBuf>,
    /// Whether the container has no PID namespace of its own, either because
    /// the spec omits it or joins an existing one by path. False in
    /// configurations written by older versions.
    #[serde(default)]
    pub shared_pid_ns: bool,
    /// Whether creation was allowed to leave the container in its parent
    /// cgroup on a permission error. False in configurations written by
    /// older versions.
    #[serde(default)]
    pub cgroup_permission_fallback: bool,
}

impl YoukiConfig {
    /// Creates a config using systemd cgroup semantics for backward compatibility.
    pub fn from_spec(spec: &Spec, container_id: &str) -> Result<Self> {
        Self::from_spec_with_cgroup_manager(spec, container_id, true)
    }

    /// Creates a config using the selected cgroup manager's path semantics.
    ///
    /// When cgroupfs is selected and the OCI spec does not provide a cgroup path,
    /// the default is derived from the current process's cgroup.
    pub(crate) fn from_spec_with_cgroup_manager(
        spec: &Spec,
        container_id: &str,
        systemd_cgroup: bool,
    ) -> Result<Self> {
        let linux = spec.linux().as_ref().ok_or(ConfigError::MissingLinux)?;
        let private_pid_ns = linux.namespaces().as_ref().is_some_and(|namespaces| {
            namespaces
                .iter()
                .any(|ns| ns.typ() == LinuxNamespaceType::Pid && ns.path().is_none())
        });
        Ok(YoukiConfig {
            hooks: spec.hooks().clone(),
            rootfs: spec.root().as_ref().map(|root| root.path().to_owned()),
            cgroup_path: utils::get_cgroup_path_for_manager(
                linux.cgroups_path(),
                container_id,
                systemd_cgroup,
            )?,
            shared_pid_ns: !private_pid_ns,
            cgroup_permission_fallback: false,
        })
    }

    pub fn save<P: AsRef<Path>>(&self, path: P) -> Result<()> {
        let file = fs::File::create(path.as_ref().join(YOUKI_CONFIG_NAME)).map_err(|err| {
            ConfigError::SaveIO {
                source: err,
                path: path.as_ref().to_owned(),
            }
        })?;
        let mut writer = BufWriter::new(file);
        serde_json::to_writer(&mut writer, self).map_err(|err| ConfigError::SaveEncode {
            source: err,
            path: path.as_ref().to_owned(),
        })?;
        writer.flush().map_err(|err| ConfigError::SaveIO {
            source: err,
            path: path.as_ref().to_owned(),
        })?;

        Ok(())
    }

    pub fn load<P: AsRef<Path>>(path: P) -> Result<Self> {
        let path = path.as_ref();
        let file =
            fs::File::open(path.join(YOUKI_CONFIG_NAME)).map_err(|err| ConfigError::LoadIO {
                source: err,
                path: path.to_owned(),
            })?;
        let reader = BufReader::new(file);
        let config = serde_json::from_reader(reader).map_err(|err| ConfigError::LoadParse {
            source: err,
            path: path.to_owned(),
        })?;
        Ok(config)
    }
}

#[cfg(test)]
mod tests {
    use anyhow::Result;
    use oci_spec::runtime::{LinuxNamespace, LinuxNamespaceBuilder};

    use super::*;

    #[test]
    fn test_config_from_spec() -> Result<()> {
        let container_id = "sample";
        let spec = Spec::default();
        let config = YoukiConfig::from_spec(&spec, container_id)?;
        assert_eq!(&config.hooks, spec.hooks());
        dbg!(&config.cgroup_path);
        assert_eq!(
            config.cgroup_path,
            PathBuf::from(format!(":youki:{container_id}"))
        );
        Ok(())
    }

    #[test]
    fn test_config_save_and_load() -> Result<()> {
        let container_id = "sample";
        let tmp = tempfile::tempdir().expect("create temp dir");
        let spec = Spec::default();
        let config = YoukiConfig::from_spec(&spec, container_id)?;
        config.save(&tmp)?;
        let act = YoukiConfig::load(&tmp)?;
        assert_eq!(act, config);
        Ok(())
    }

    #[test]
    fn test_config_save_failed_to_create_config_file() -> Result<()> {
        let container_id = "sample";
        let spec = Spec::default();
        let tmp = tempfile::tempdir().expect("create temp dir");
        let config = YoukiConfig::from_spec(&spec, container_id)?;

        let invalid_dir = tmp.path().join("invalid");
        let result = config.save(&invalid_dir);
        assert!(matches!(result, Err(ConfigError::SaveIO { .. })));
        Ok(())
    }

    #[test]
    fn test_config_load_failed_to_open() -> Result<()> {
        let tmp = tempfile::tempdir().expect("create temp dir");
        let invalid_dir = tmp.path().join("invalid");
        let result = YoukiConfig::load(&invalid_dir);
        assert!(matches!(result, Err(ConfigError::LoadIO { .. })));
        Ok(())
    }

    #[test]
    fn test_load_config_without_rootfs() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        fs::write(
            tmp.path().join(YOUKI_CONFIG_NAME),
            r#"{"hooks":null,"cgroup_path":"/legacy"}"#,
        )?;
        let config = YoukiConfig::load(tmp.path())?;
        assert_eq!(config.cgroup_path, PathBuf::from("/legacy"));
        assert!(config.rootfs.is_none());
        assert!(!config.shared_pid_ns);
        Ok(())
    }

    fn spec_with_pid_ns(pid_ns: Option<LinuxNamespace>) -> Spec {
        let mut spec = Spec::default();
        let mut linux = spec.linux().clone().unwrap();
        let mut namespaces: Vec<LinuxNamespace> = linux
            .namespaces()
            .clone()
            .unwrap()
            .into_iter()
            .filter(|ns| ns.typ() != LinuxNamespaceType::Pid)
            .collect();
        namespaces.extend(pid_ns);
        linux.set_namespaces(Some(namespaces));
        spec.set_linux(Some(linux));
        spec
    }

    #[test]
    fn test_config_shared_pid_ns() -> Result<()> {
        let private = LinuxNamespaceBuilder::default()
            .typ(LinuxNamespaceType::Pid)
            .build()?;
        let joined = LinuxNamespaceBuilder::default()
            .typ(LinuxNamespaceType::Pid)
            .path("/proc/1/ns/pid")
            .build()?;

        for (pid_ns, shared) in [(Some(private), false), (Some(joined), true), (None, true)] {
            let spec = spec_with_pid_ns(pid_ns);
            let config = YoukiConfig::from_spec(&spec, "sample")?;
            assert_eq!(config.shared_pid_ns, shared);
        }
        Ok(())
    }
}
