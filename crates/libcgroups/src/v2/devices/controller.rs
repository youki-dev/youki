use std::ffi::CStr;
use std::os::fd::AsFd;
use std::path::Path;

#[cfg(test)]
use bpf::mock_prog as bpf_prog;
#[cfg(not(test))]
use bpf::prog as bpf_prog;
use nix::fcntl::OFlag;
use nix::sys::stat::Mode;
use oci_spec::runtime::LinuxDeviceCgroup;

use super::bpf::BpfError;
use super::program::ProgramError;
use super::*;
use crate::common::ControllerOpt;
use crate::v2::controller::Controller;

const LICENSE: &CStr = c"Apache";

pub struct Devices {}

#[derive(thiserror::Error, Debug)]
pub enum DevicesControllerError {
    #[error("bpf error: {0}")]
    Bpf(#[from] BpfError),
    #[error("nix error: {0}")]
    Nix(#[from] nix::Error),
    #[error("program error: {0}")]
    Program(#[from] ProgramError),
}

impl Controller for Devices {
    type Error = DevicesControllerError;
    type Resource = Vec<LinuxDeviceCgroup>;

    fn needs_to_handle<'a>(controller_opt: &'a ControllerOpt) -> Option<&'a Self::Resource> {
        controller_opt.resources.devices().as_ref()
    }

    fn apply(
        controller_opt: &ControllerOpt,
        cgroup_root: &Path,
    ) -> Result<(), DevicesControllerError> {
        #[cfg(not(feature = "cgroupsv2_devices"))]
        return Ok(());

        #[cfg(feature = "cgroupsv2_devices")]
        return Self::apply_devices(cgroup_root, controller_opt.resources.devices());
    }
}

impl Devices {
    pub fn apply_devices(
        cgroup_root: &Path,
        linux_devices: &Option<Vec<LinuxDeviceCgroup>>,
    ) -> Result<(), DevicesControllerError> {
        tracing::debug!("Apply Devices cgroup config");

        let emulator = emulator::Emulator::from_spec(linux_devices.as_deref().unwrap_or_default());

        let prog = program::Program::from_rules(&emulator.rules, emulator.default_allow)?;

        // Increase `ulimit -l` limit to avoid BPF_PROG_LOAD error (#2167) on kernels
        // before 5.11. Newer kernels charge BPF memory to the memory cgroup instead,
        // so a process without CAP_SYS_RESOURCE can still load the program.
        // This limit is not inherited into the container.
        if let Err(err) = bpf_prog::bump_memlock_rlimit() {
            tracing::debug!(
                ?err,
                "could not raise RLIMIT_MEMLOCK, loading the program anyway"
            );
        }
        let prog_fd = bpf_prog::load(LICENSE, prog.bytecodes())?;

        // FIXME: simple way to attach BPF program
        //  1. get list of existing attached programs
        //  2. attach this program (not use BPF_F_REPLACE, see below)
        //  3. detach all programs of 1
        //
        // runc will use BPF_F_REPLACE to replace currently attached program if:
        //   1. BPF_F_REPLACE is supported by kernel
        //   2. there is exactly one attached program
        // https://github.com/opencontainers/runc/blob/8e6871a3b14bb74e0ef358aca3b9f8f9cb80f041/libcontainer/cgroups/ebpf/ebpf_linux.go#L165
        //
        // IMHO, this is too complicated, and in most cases, we just attach program once without
        // already attached programs.

        // get the fd of the cgroup root
        let fd = nix::dir::Dir::open(
            cgroup_root.as_os_str(),
            OFlag::O_RDONLY | OFlag::O_DIRECTORY,
            Mode::from_bits(0o600).unwrap(),
        )?;

        // collect the programs attached to this cgroup
        let old_progs = bpf_prog::query(fd.as_fd())?;
        // attach our new program
        bpf_prog::attach(prog_fd.as_fd(), fd.as_fd())?;
        // detach all previous programs
        for old_prog in &old_progs {
            bpf_prog::detach2(old_prog.fd.as_fd(), fd.as_fd())?;
        }
        // `prog_fd` and the fds of `old_progs` are closed here and on every early return; the
        // attached program stays attached to the cgroup.

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::fs::File;
    use std::os::fd::{AsRawFd, OwnedFd};

    use bpf::mock_prog;
    use oci_spec::runtime::{LinuxDeviceCgroupBuilder, LinuxDeviceType};
    use serial_test::serial;

    use super::*;
    use crate::test::setup;

    /// A real file descriptor to stand for a bpf one, so dropping it closes nothing else.
    fn any_fd() -> OwnedFd {
        File::open("/dev/null").expect("open /dev/null").into()
    }

    #[test]
    #[serial(bpf)] // mock contexts are shared
    fn test_apply_devices() {
        // arrange
        let (tmp, _) = setup("some.value");
        let a_type = LinuxDeviceCgroupBuilder::default()
            .typ(LinuxDeviceType::A)
            .build()
            .unwrap();
        let prog_fd = any_fd();
        let prog_raw = prog_fd.as_raw_fd();
        let mut prog_fd = Some(prog_fd);

        // expect
        let bump_memlock_rlimit = mock_prog::bump_memlock_rlimit_context();
        let load = mock_prog::load_context();
        let query = mock_prog::query_context();
        let attach = mock_prog::attach_context();
        let detach2 = mock_prog::detach2_context();
        bump_memlock_rlimit.expect().once().returning(|| Ok(()));
        load.expect()
            .once()
            .withf(|license, _| license == LICENSE)
            .returning(move |_, _| Ok(prog_fd.take().unwrap()));
        query.expect().once().returning(|_| Ok(vec![]));
        attach
            .expect()
            .once()
            .withf(move |prog, _| prog.as_raw_fd() == prog_raw)
            .returning(|_, _| Ok(()));
        detach2.expect().never();

        // act
        Devices::apply_devices(tmp.path(), &Some(vec![a_type])).expect("Could not apply devices");
    }

    #[test]
    #[serial(bpf)] // mock contexts are shared
    fn test_apply_devices_without_memlock_bump() {
        // arrange
        let (tmp, _) = setup("some.value");
        let a_type = LinuxDeviceCgroupBuilder::default()
            .typ(LinuxDeviceType::A)
            .build()
            .unwrap();
        let prog_fd = any_fd();
        let prog_raw = prog_fd.as_raw_fd();
        let mut prog_fd = Some(prog_fd);

        // expect: the limit cannot be raised, and the program is still loaded and attached
        let bump_memlock_rlimit = mock_prog::bump_memlock_rlimit_context();
        let load = mock_prog::load_context();
        let query = mock_prog::query_context();
        let attach = mock_prog::attach_context();
        bump_memlock_rlimit
            .expect()
            .once()
            .returning(|| Err(BpfError::FailedToIncreaseRLimit));
        load.expect()
            .once()
            .withf(|license, _| license == LICENSE)
            .returning(move |_, _| Ok(prog_fd.take().unwrap()));
        query.expect().once().returning(|_| Ok(vec![]));
        attach
            .expect()
            .once()
            .withf(move |prog, _| prog.as_raw_fd() == prog_raw)
            .returning(|_, _| Ok(()));

        // act
        Devices::apply_devices(tmp.path(), &Some(vec![a_type])).expect("Could not apply devices");
    }

    #[test]
    #[serial(bpf)] // mock contexts are shared
    fn test_existing_programs() {
        // arrange
        let (tmp, _) = setup("some.value");
        let a_type = LinuxDeviceCgroupBuilder::default()
            .typ(LinuxDeviceType::A)
            .build()
            .unwrap();
        let prog_fd = any_fd();
        let prog_raw = prog_fd.as_raw_fd();
        let mut prog_fd = Some(prog_fd);
        let existing_program_1 = bpf::ProgramInfo {
            id: 1,
            fd: any_fd(),
        };
        let existing_raw = existing_program_1.fd.as_raw_fd();
        let mut existing_program_1 = Some(existing_program_1);

        // expect
        let bump_memlock_rlimit = mock_prog::bump_memlock_rlimit_context();
        let load = mock_prog::load_context();
        let query = mock_prog::query_context();
        let attach = mock_prog::attach_context();
        let detach2 = mock_prog::detach2_context();
        bump_memlock_rlimit.expect().once().returning(|| Ok(()));
        load.expect()
            .once()
            .withf(|license, _| license == LICENSE)
            .returning(move |_, _| Ok(prog_fd.take().unwrap()));
        query
            .expect()
            .once()
            .returning(move |_| Ok(vec![existing_program_1.take().unwrap()]));
        attach
            .expect()
            .once()
            .withf(move |prog, _| prog.as_raw_fd() == prog_raw)
            .returning(|_, _| Ok(()));
        detach2
            .expect()
            .once()
            .withf(move |prog, _| prog.as_raw_fd() == existing_raw)
            .returning(|_, _| Ok(()));

        // act
        Devices::apply_devices(tmp.path(), &Some(vec![a_type])).expect("Could not apply devices");
    }
}
