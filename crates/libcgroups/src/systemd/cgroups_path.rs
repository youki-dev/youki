use std::path::{Path, PathBuf};

/// A systemd cgroups path as specified in the runtime spec.
/// It should be of the form [slice]:[scope_prefix]:[name].
/// The slice is the "parent" and should be expanded properly.
#[derive(Debug)]
pub struct CgroupsPath {
    /// Parent slice, e.g. `system.slice`. May be empty when unspecified.
    pub parent: String,
    /// Scope prefix, e.g. `docker`.
    pub(crate) prefix: String,
    /// Unit base name, possibly with a sub-cgroup suffix, e.g. `<id>/sub/init`.
    pub(crate) name: String,
}

#[derive(thiserror::Error, Debug)]
pub enum CgroupsPathError {
    #[error("no cgroups path has been provided")]
    NoPath,
    #[error("cgroups path does not contain valid utf8")]
    InvalidUtf8(PathBuf),
    #[error("cgroups path is malformed: {0}")]
    MalformedPath(PathBuf),
}

impl TryFrom<&Path> for CgroupsPath {
    type Error = CgroupsPathError;

    fn try_from(cgroups_path: &Path) -> Result<Self, Self::Error> {
        // If cgroups_path was provided, it should be of the form [slice]:[prefix]:[name],
        // for example: "system.slice:docker:1234".
        if cgroups_path.as_os_str().is_empty() {
            return Err(CgroupsPathError::NoPath);
        }

        if cgroups_path.is_absolute() {
            return Err(CgroupsPathError::MalformedPath(cgroups_path.to_path_buf()));
        }

        let parts = cgroups_path
            .to_str()
            .ok_or_else(|| CgroupsPathError::InvalidUtf8(cgroups_path.to_path_buf()))?
            .split(':')
            .collect::<Vec<&str>>();

        let destructured_path = match parts.len() {
            2 => CgroupsPath {
                parent: "".to_owned(),
                prefix: parts[0].to_owned(),
                name: parts[1].to_owned(),
            },
            3 => CgroupsPath {
                parent: parts[0].to_owned(),
                prefix: parts[1].to_owned(),
                name: parts[2].to_owned(),
            },
            _ => {
                return Err(CgroupsPathError::MalformedPath(cgroups_path.to_path_buf()));
            }
        };

        Ok(destructured_path)
    }
}

/// Splits the unit `name` into the base unit name and the sub-cgroup suffix.
/// Example: "{id}/sub/init" becomes:
///   - base name: "{id}"
///   - sub-cgroup: "/sub/init"
fn split_sub_cgroup(name: &str) -> (&str, &str) {
    match name.find('/') {
        Some(i) => name.split_at(i),
        None => (name, ""),
    }
}

impl CgroupsPath {
    /// Returns the sub-cgroup suffix, e.g. "/sub/init" for name "<id>/sub/init".
    pub fn sub_cgroup(&self) -> &str {
        split_sub_cgroup(&self.name).1
    }

    /// Returns the unit (scope) name from the path provided by the user.
    /// e.g. `foo:docker:bar` returns `docker-bar.scope`.
    pub fn unit_name(&self) -> String {
        let (base_name, _) = split_sub_cgroup(&self.name);
        if base_name.ends_with(".slice") {
            return base_name.to_owned();
        }
        format!("{}-{base_name}.scope", self.prefix)
    }

    /// infer_sub_cgroup returns the trailing sub-cgroup after the landlord tail.
    pub fn infer_sub_cgroup(&self, init_cgroup_pathname: &str) -> Option<String> {
        if split_sub_cgroup(&self.name).0.is_empty() {
            return None;
        }

        let unit = self.unit_name();
        let parsed_sub_cgroup = self.sub_cgroup().trim_matches('/');
        let needle = if parsed_sub_cgroup.is_empty() {
            format!("/{unit}")
        } else {
            format!("/{unit}/{parsed_sub_cgroup}")
        };

        let after = init_cgroup_pathname
            .match_indices(&needle)
            .map(|(pos, _)| &init_cgroup_pathname[pos + needle.len()..])
            .find(|after| after.is_empty() || after.starts_with('/'))?;

        let remainder = after.trim_start_matches('/');
        (!remainder.is_empty()).then(|| remainder.to_owned())
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;

    #[test]
    fn test_systemd_cgroups_path_roundtrip() {
        let path = Path::new("system.slice:docker:abc123");
        let parsed = CgroupsPath::try_from(path).unwrap();
        assert_eq!(parsed.parent, "system.slice");
        assert_eq!(parsed.unit_name(), "docker-abc123.scope");
    }

    #[test]
    fn test_systemd_cgroups_path_two_parts() {
        let parsed = CgroupsPath::try_from(Path::new("docker:abc123")).unwrap();
        assert_eq!(parsed.unit_name(), "docker-abc123.scope");
    }

    #[test]
    fn test_systemd_cgroups_path_slice_passthrough() {
        let parsed = CgroupsPath::try_from(Path::new("system.slice:foo:my.slice")).unwrap();
        assert_eq!(parsed.unit_name(), "my.slice");
    }

    #[test]
    fn test_systemd_cgroups_path_malformed() {
        assert!(CgroupsPath::try_from(Path::new("")).is_err());
        // Single segment without any ':' separator.
        assert!(CgroupsPath::try_from(Path::new("foo")).is_err());
        // Too many ':'-separated parts.
        assert!(CgroupsPath::try_from(Path::new("a:b:c:d")).is_err());
    }

    #[test]
    fn test_systemd_cgroups_path_rejects_absolute_path() {
        for raw in ["/", "/foo/bar", "/foo:bar", "/foo:bar:baz"] {
            let path = Path::new(raw);
            assert!(
                matches!(
                    CgroupsPath::try_from(path),
                    Err(CgroupsPathError::MalformedPath(ref p)) if p == path
                ),
                "expected MalformedPath for {raw:?}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn test_systemd_cgroups_path_invalid_utf8() {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt;

        // 0xff is never valid UTF-8.
        let raw = vec![0xff, 0xfe, b':', b'a'];
        let path = PathBuf::from(OsString::from_vec(raw));
        assert!(matches!(
            CgroupsPath::try_from(path.as_path()),
            Err(CgroupsPathError::InvalidUtf8(_))
        ));
    }

    #[test]
    fn test_sub_cgroup_and_unit_name() {
        let parsed =
            CgroupsPath::try_from(Path::new("system.slice:docker:abc123/sub/init")).unwrap();
        assert_eq!(parsed.sub_cgroup(), "/sub/init");
        assert_eq!(parsed.unit_name(), "docker-abc123.scope");

        let parsed = CgroupsPath::try_from(Path::new("system.slice:docker:abc123")).unwrap();
        assert_eq!(parsed.sub_cgroup(), "");
        assert_eq!(parsed.unit_name(), "docker-abc123.scope");

        let parsed = CgroupsPath::try_from(Path::new("system.slice:docker:abc123/")).unwrap();
        assert_eq!(parsed.sub_cgroup(), "/");
        assert_eq!(parsed.unit_name(), "docker-abc123.scope");
    }

    #[test]
    fn test_infer_sub_cgroup() {
        let parsed = CgroupsPath::try_from(Path::new("system.slice:docker:id")).unwrap();
        assert_eq!(
            parsed
                .infer_sub_cgroup("/system.slice/docker-id.scope/init")
                .as_deref(),
            Some("init")
        );
        assert_eq!(
            parsed.infer_sub_cgroup("/system.slice/docker-id.scope"),
            None
        );
        assert_eq!(
            parsed.infer_sub_cgroup("/system.slice/docker-id-extra.scope/init"),
            None
        );
        assert_eq!(
            parsed.infer_sub_cgroup("/system.slice/docker-id.scope-extra/init"),
            None
        );
        assert_eq!(
            parsed
                .infer_sub_cgroup("/system.slice/docker-id.scope/sub/docker-id.scope/nested")
                .as_deref(),
            Some("sub/docker-id.scope/nested")
        );

        let parsed = CgroupsPath::try_from(Path::new("system.slice:docker:id/init")).unwrap();
        assert_eq!(
            parsed.infer_sub_cgroup("/system.slice/docker-id.scope/init"),
            None
        );
        assert_eq!(
            parsed
                .infer_sub_cgroup("/system.slice/docker-id.scope/init/nested")
                .as_deref(),
            Some("nested")
        );

        let parsed = CgroupsPath::try_from(Path::new("system.slice:docker:/sub")).unwrap();
        assert_eq!(parsed.infer_sub_cgroup("/docker-.scope/sub/nested"), None);

        let parsed = CgroupsPath::try_from(Path::new("system.slice:foo:my.slice/sub")).unwrap();
        assert_eq!(
            parsed.infer_sub_cgroup("/my.slice/sub/nested").as_deref(),
            Some("nested")
        );

        let parsed = CgroupsPath::try_from(Path::new("system.slice:docker:id")).unwrap();
        assert_eq!(parsed.infer_sub_cgroup(""), None);
        assert_eq!(
            parsed.infer_sub_cgroup("/system.slice/docker-id.scope/"),
            None
        );
        assert_eq!(
            parsed
                .infer_sub_cgroup("/system.slice/docker-id.scope-extra/docker-id.scope/init")
                .as_deref(),
            Some("init")
        );
    }
}
