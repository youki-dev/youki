use std::collections::HashMap;
use std::fs::{self, create_dir};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::io::{Seek, SeekFrom, Write};
use std::process::Command;

use anyhow::{Context, Result, bail};
use libcontainer::container::builder::ContainerBuilder;
use libcontainer::syscall::syscall::SyscallType;
use libcontainer::workload::{
    Executor, ExecutorError, ExecutorSetEnvsError, ExecutorValidationError,
};
use nix::sched::{CloneFlags, unshare};
use nix::sys::signal::{Signal, kill};
use nix::unistd::{getegid, geteuid};
use oci_spec::runtime::{HookBuilder, Hooks, LinuxNamespaceType, RootBuilder, Spec};
use tempfile::tempdir;

// A createContainer hook scans the memory of init, its parent, for the value of
// `CARGO_PKG_NAME`, which the runtime was started with on its initial stack. The full
// "CARGO_PKG_NAME=libcontainer" string appears nowhere else: the hook builds it from pieces, so
// the spec does not hold it, and this test never builds it.
//
// The copies this fix erases live on the heap, which glibc may back with anonymous mmap arenas
// as well as brk, so every anonymous region plus stack and heap is scanned.
//
// The observation is checked: regions are read in 64 KiB chunks, chunks with unmapped holes are
// skipped (they hold no data to miss), and if nothing could be read at all the hook exits
// non-zero, so the test cannot mistake an unreadable init for a clean one. The hook gets its
// output path in `HOOK_OUT`, its only environment variable.
const HOOK: &str = r#"read -r s </proc/self/stat
s=${s##*) }
set -- $s
P=$2
for t in /usr/bin/dd /usr/bin/grep /usr/bin/wc /usr/bin/tail; do
 [ -x "$t" ] || { echo "missing $t" >"$HOOK_OUT"; exit 1; }
done
v=CARGO_PKG_; v=${v}NAME=libcon; v=${v}tainer
TMP=$HOOK_OUT.tmp
readok=0
found=0
while read -r r p rest; do
 case $p in r*) ;; *) continue;; esac
 case $rest in *vvar*|*vdso*|*/*) continue;; esac
 a=$((0x${r%-*})); b=$((0x${r#*-}))
 o=$a
 : >"$TMP.prev" || exit 1
 while [ $o -lt $b ]; do
  c=$((b-o)); [ $c -gt 65536 ] && c=65536
  /usr/bin/dd iflag=skip_bytes,count_bytes if=/proc/$P/mem of="$TMP.cur" bs=65536 skip=$o count=$c 2>>"$HOOK_OUT.err"
  sz=$(/usr/bin/wc -c <"$TMP.cur") || exit 1
  if [ "$sz" -gt 0 ]; then
   readok=1
   /usr/bin/dd if="$TMP.cur" bs=65536 status=none >>"$TMP.prev" || exit 1
   /usr/bin/grep -aF "$v" "$TMP.prev" >/dev/null
   case $? in
    0) found=1 ;;
    1) ;;
    *) echo "marker check failed" >"$HOOK_OUT"; exit 1 ;;
   esac
  fi
  # Keep only a possible prefix of the marker across consecutive full chunks.
  if [ "$sz" -eq "$c" ]; then
   /usr/bin/tail -c "$((${#v}-1))" "$TMP.cur" >"$TMP.prev" || exit 1
  else
   : >"$TMP.prev" || exit 1
  fi
  o=$((o+65536))
 done
done </proc/$P/maps
[ "$readok" -eq 1 ] || { echo "nothing readable" >"$HOOK_OUT"; exit 1; }
echo "$found" >"$HOOK_OUT"
"#;

#[test]
fn hook_detects_marker_across_chunk_boundary() -> Result<()> {
    let root = tempdir()?;
    // Use ordinary files so the marker's position doesn't depend on the allocator.
    fs::write(root.path().join("maps"), "0-20000 rw-p 0 00:00 0\n")?;
    let mut input = fs::File::create(root.path().join("mem"))?;
    input.set_len(2 * 65536)?;
    input.seek(SeekFrom::Start(65536 - 8))?;
    // Only assemble the full marker on disk, outside the other test's address space.
    input.write_all(b"CARGO_PKG_NAME=")?;
    input.write_all(b"libcontainer")?;

    let output = root.path().join("hook output");
    let status = Command::new("/bin/sh")
        .current_dir(root.path())
        .env_clear()
        .env("HOOK_OUT", &output)
        .arg("-c")
        .arg(HOOK.replace("/proc/$P/", "./"))
        .status()?;
    assert!(status.success(), "fixture hook failed: {status}");
    assert_eq!(fs::read_to_string(output)?.trim(), "1");
    Ok(())
}

fn hash(v: impl Hash) -> u64 {
    let mut hasher = DefaultHasher::default();
    v.hash(&mut hasher);
    hasher.finish()
}

#[derive(Clone)]
struct NoopExecutor;

impl Executor for NoopExecutor {
    fn setup_envs(&self, _: HashMap<String, String>) -> Result<(), ExecutorSetEnvsError> {
        Ok(())
    }

    fn validate(&self, _: &Spec) -> Result<(), ExecutorValidationError> {
        Ok(())
    }

    fn exec(&self, _: &Spec) -> Result<(), ExecutorError> {
        Ok(())
    }
}

/// The host environment has to be gone before init exists, not only from `/proc/<pid>/environ`.
/// A `createContainer` hook runs inside init before `setup_envs`, so it sees everything init's
/// memory still holds. It must not find a host variable there.
#[test]
fn create_container_hook_cannot_read_host_env() -> Result<()> {
    assert_eq!(
        std::env::var("CARGO_PKG_NAME").as_deref(),
        Ok("libcontainer"),
        "the test requires Cargo to set the package name"
    );

    libcontainer::test_utils::test_in_child_process(|| {
        let result: anyhow::Result<()> = (|| {
            let uid = geteuid().as_raw();
            let gid = getegid().as_raw();

            // Init has to be dumpable for the hook to read its memory, which means no user
            // namespace in the spec. Create one around this process instead: the whole container
            // runs inside it, as it does under rootless podman.
            unshare(CloneFlags::CLONE_NEWUSER)?;
            fs::write("/proc/self/setgroups", "deny")?;
            fs::write("/proc/self/uid_map", format!("0 {uid} 1"))?;
            fs::write("/proc/self/gid_map", format!("0 {gid} 1"))?;

            let root = tempdir()?;
            create_dir(root.path().join("rootfs"))?;

            let mut spec = Spec::rootless(uid, gid);
            spec.set_root(
                RootBuilder::default()
                    .path("rootfs")
                    .readonly(false)
                    .build()
                    .ok(),
            );
            let linux = spec.linux_mut().as_mut().expect("rootless spec has linux");
            linux.set_namespaces(Some(
                linux
                    .namespaces()
                    .clone()
                    .unwrap_or_default()
                    .into_iter()
                    .filter(|ns| ns.typ() != LinuxNamespaceType::User)
                    .collect(),
            ));
            linux.set_uid_mappings(None);
            linux.set_gid_mappings(None);

            let out_file = root.path().join("hook output");
            let hook = HookBuilder::default()
                .path("/bin/sh")
                .args(vec!["sh".into(), "-c".into(), HOOK.to_string()])
                .env(vec![format!(
                    "HOOK_OUT={}",
                    out_file.to_str().expect("tempdir is UTF-8")
                )])
                .build()
                .map_err(|e| anyhow::Error::msg(e.to_string()))?;
            let mut hooks = Hooks::default();
            hooks.set_create_container(Some(vec![hook]));
            spec.set_hooks(Some(hooks));
            spec.save(root.path().join("config.json"))?;

            let id = format!("test-container-{:x}", hash(root.path()));
            let (container, _foreground_pty_fd) =
                match ContainerBuilder::new(id, SyscallType::Linux)
                    .with_executor(NoopExecutor)
                    .with_root_path(root.path())?
                    .as_init(root.path())
                    // The D-Bus login needs the real uid, and in the user namespace the
                    // stand-in for busctl in the cross image (hack/busctl.sh) reports 0.
                    .with_systemd(false)
                    .build()
                {
                    Ok(built) => built,
                    Err(e) => {
                        let hook_out = fs::read_to_string(&out_file).unwrap_or_default();
                        let hook_err = fs::read_to_string(format!("{}.err", out_file.display()))
                            .unwrap_or_default();
                        bail!(
                            "container failed: {e:#}\nhook.out: {hook_out}\nhook.err: {hook_err}"
                        );
                    }
                };
            let _container = scopeguard::guard(container, |mut container| {
                // `delete` kills through the cgroup, which init is not in when the cgroup
                // mount is read-only, as in the cross container.
                if let Some(pid) = container.pid() {
                    let _ = kill(pid, Signal::SIGKILL);
                }
                let _ = container.delete(true);
            });

            let result = fs::read_to_string(&out_file)
                .with_context(|| "createContainer hook did not report a result")?;
            match result.trim() {
                "0" => {}
                "1" => bail!("createContainer hook found the host environment in init's memory"),
                other => bail!("unexpected createContainer hook result: {other:?}"),
            }
            Ok(())
        })();
        result.map_err(|e| libcontainer::test_utils::TestCallbackError::Custom(format!("{e:#}")))
    })
    .map_err(anyhow::Error::from)?;

    Ok(())
}
