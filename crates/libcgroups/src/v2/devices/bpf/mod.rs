// Compiled in tests too (the raw syscall is swappable there); this module's tests use the mocks.
#[cfg_attr(test, allow(dead_code))]
mod sys;
pub(super) mod uapi;

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub mod mocks;

pub struct ProgramInfo {
    pub id: u32,
    pub fd: std::os::fd::OwnedFd,
}

#[derive(thiserror::Error, Debug)]
pub enum BpfError {
    #[error(transparent)]
    Errno(#[from] errno::Errno),
    #[error("Failed to increase rlimit")]
    FailedToIncreaseRLimit,
}

#[cfg_attr(test, automock)]
pub mod prog {
    use std::ffi::CStr;
    use std::os::fd::{BorrowedFd, OwnedFd};

    #[cfg(not(test))]
    use libc::setrlimit;
    use libc::{ENOSPC, RLIMIT_MEMLOCK, rlimit};

    use super::ProgramInfo;
    // mocks
    // TODO: consider use of #[mockall_double]
    #[cfg(test)]
    use crate::v2::devices::bpf::mocks::mock_bpf_sys::{
        bpf_prog_attach, bpf_prog_detach2, bpf_prog_get_fd_by_id, bpf_prog_load, bpf_prog_query,
    };
    #[cfg(test)]
    use crate::v2::devices::bpf::mocks::mock_libc::setrlimit;
    #[cfg(not(test))]
    use crate::v2::devices::bpf::sys::{
        bpf_prog_attach, bpf_prog_detach2, bpf_prog_get_fd_by_id, bpf_prog_load, bpf_prog_query,
    };
    use crate::v2::devices::bpf::uapi::{
        BPF_CGROUP_DEVICE, BPF_F_ALLOW_MULTI, BPF_PROG_TYPE_CGROUP_DEVICE, BpfInsn,
    };

    /// Loads a cgroup device program and returns its file descriptor.
    ///
    /// `insns` is the program's bytecode, as returned by `Program::bytecodes`: consecutive 8-byte
    /// `struct bpf_insn` values in the kernel's native layout. Its length must be a multiple of 8;
    /// any trailing bytes are ignored. The instructions are not validated here: the kernel's
    /// verifier rejects an invalid program.
    pub fn load(license: &CStr, insns: &[u8]) -> Result<OwnedFd, super::BpfError> {
        let insns: Vec<BpfInsn> = insns
            .chunks_exact(std::mem::size_of::<BpfInsn>())
            .map(|b| BpfInsn {
                code: b[0],
                regs: b[1],
                off: i16::from_ne_bytes([b[2], b[3]]),
                imm: i32::from_ne_bytes([b[4], b[5], b[6], b[7]]),
            })
            .collect();
        Ok(bpf_prog_load(BPF_PROG_TYPE_CGROUP_DEVICE, license, &insns)?)
    }

    /// Given a fd for a cgroup, collect the programs associated with it
    pub fn query<'a>(cgroup_fd: BorrowedFd<'a>) -> Result<Vec<ProgramInfo>, super::BpfError> {
        let mut prog_ids: Vec<u32> = vec![0_u32; 64];
        for _ in 0..10 {
            // collect ids for bpf programs
            match bpf_prog_query(cgroup_fd, BPF_CGROUP_DEVICE, 0, &mut prog_ids) {
                Ok((prog_cnt, _attach_flags)) => {
                    prog_ids.truncate(prog_cnt as usize);
                    break;
                }
                Err((err, prog_cnt)) if err.0 == ENOSPC => {
                    assert!(prog_cnt as usize > prog_ids.len());
                    // allocate more space and try again
                    prog_ids.resize(prog_cnt as usize, 0);
                }
                Err((err, _)) => return Err(err.into()),
            }
        }

        let mut prog_fds = Vec::with_capacity(prog_ids.len());
        for prog_id in &prog_ids {
            // collect fds for programs by getting their ids
            match bpf_prog_get_fd_by_id(*prog_id) {
                Ok(fd) => prog_fds.push(ProgramInfo { id: *prog_id, fd }),
                Err(err) => tracing::debug!("bpf_prog_get_fd_by_id failed: {}", err),
            }
        }
        Ok(prog_fds)
    }

    pub fn detach2<'a>(
        prog_fd: BorrowedFd<'a>,
        cgroup_fd: BorrowedFd<'a>,
    ) -> Result<(), super::BpfError> {
        Ok(bpf_prog_detach2(prog_fd, cgroup_fd, BPF_CGROUP_DEVICE)?)
    }

    pub fn attach<'a>(
        prog_fd: BorrowedFd<'a>,
        cgroup_fd: BorrowedFd<'a>,
    ) -> Result<(), super::BpfError> {
        Ok(bpf_prog_attach(
            prog_fd,
            cgroup_fd,
            BPF_CGROUP_DEVICE,
            BPF_F_ALLOW_MULTI,
        )?)
    }

    pub fn bump_memlock_rlimit() -> Result<(), super::BpfError> {
        let rlimit = rlimit {
            rlim_cur: 128 << 20,
            rlim_max: 128 << 20,
        };

        #[allow(unused_unsafe)]
        if unsafe { setrlimit(RLIMIT_MEMLOCK, &rlimit) } != 0 {
            return Err(super::BpfError::FailedToIncreaseRLimit);
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::fs::File;
    use std::os::fd::{AsFd, AsRawFd, OwnedFd};

    use errno::Errno;
    use libc::{ENOSPC, ENOSYS};
    use serial_test::serial;

    use super::prog;
    use crate::v2::devices::bpf::mocks::{mock_bpf_sys, mock_libc};
    use crate::v2::devices::bpf::uapi::{
        BPF_CGROUP_DEVICE, BPF_F_ALLOW_MULTI, BPF_PROG_TYPE_CGROUP_DEVICE, BpfInsn,
    };

    /// A real file descriptor to stand for a bpf or cgroup one, so dropping it closes nothing else.
    fn any_fd() -> OwnedFd {
        File::open("/dev/null").expect("open /dev/null").into()
    }

    #[test]
    #[serial(bpf_sys)] // mock contexts are shared
    fn test_bpf_load() {
        // arrange: two 8-byte instructions
        let instructions: Vec<u8> =
            [[0x95, 0, 0, 0, 0, 0, 0, 0], [0xb7, 0x01, 2, 0, 3, 0, 0, 0]].concat();
        let load = mock_bpf_sys::bpf_prog_load_context();
        let fd = any_fd();
        let raw = fd.as_raw_fd();
        let mut fd = Some(fd);

        // expect
        load.expect()
            .once()
            .withf(|prog_type, license, insns| {
                *prog_type == BPF_PROG_TYPE_CGROUP_DEVICE
                    && license == c"Apache"
                    && insns
                        == [
                            BpfInsn {
                                code: 0x95,
                                ..BpfInsn::default()
                            },
                            BpfInsn {
                                code: 0xb7,
                                regs: 0x01,
                                off: i16::from_ne_bytes([2, 0]),
                                imm: i32::from_ne_bytes([3, 0, 0, 0]),
                            },
                        ]
            })
            .returning(move |_, _, _| Ok(fd.take().unwrap()));

        // act
        let fd = prog::load(c"Apache", &instructions).expect("successfully calls load");

        // assert
        assert_eq!(fd.as_raw_fd(), raw);
    }

    #[test]
    #[serial(bpf_sys)] // mock contexts are shared
    fn test_bpf_load_error() {
        // arrange
        let load = mock_bpf_sys::bpf_prog_load_context();

        // expect
        load.expect()
            .once()
            .returning(|_, _, _| Err(Errno(libc::EPERM)));

        // act
        let error_result = prog::load(c"Apache", &[0; 8]);

        // assert
        assert!(matches!(
            error_result,
            Err(super::BpfError::Errno(Errno(libc::EPERM)))
        ));
    }

    #[test]
    #[serial(bpf_sys)] // mock contexts are shared
    fn test_bpf_attach() {
        // arrange
        let attach = mock_bpf_sys::bpf_prog_attach_context();
        let (prog_fd, cgroup_fd) = (any_fd(), any_fd());
        let (prog_raw, cgroup_raw) = (prog_fd.as_raw_fd(), cgroup_fd.as_raw_fd());

        // expect
        attach
            .expect()
            .once()
            .withf(move |prog, cgroup, attach_type, flags| {
                prog.as_raw_fd() == prog_raw
                    && cgroup.as_raw_fd() == cgroup_raw
                    && *attach_type == BPF_CGROUP_DEVICE
                    && *flags == BPF_F_ALLOW_MULTI
            })
            .returning(|_, _, _, _| Ok(()));

        // act
        let r = prog::attach(prog_fd.as_fd(), cgroup_fd.as_fd());

        // assert
        assert!(r.is_ok());
    }

    #[test]
    #[serial(bpf_sys)] // mock contexts are shared
    fn test_bpf_attach_error() {
        // arrange
        let attach = mock_bpf_sys::bpf_prog_attach_context();
        let (prog_fd, cgroup_fd) = (any_fd(), any_fd());

        // expect
        attach
            .expect()
            .once()
            .returning(|_, _, _, _| Err(Errno(libc::EPERM)));

        // act
        let r = prog::attach(prog_fd.as_fd(), cgroup_fd.as_fd());

        // assert
        assert!(matches!(r, Err(super::BpfError::Errno(Errno(libc::EPERM)))));
    }

    #[test]
    #[serial(bpf_sys)] // mock contexts are shared
    fn test_bpf_query() {
        // arrange
        let query = mock_bpf_sys::bpf_prog_query_context();
        let get_fd_by_id = mock_bpf_sys::bpf_prog_get_fd_by_id_context();
        let cgroup_fd = any_fd();
        let cgroup_raw = cgroup_fd.as_raw_fd();

        // expect
        query
            .expect()
            .once()
            .withf(move |cgroup, attach_type, query_flags, prog_ids| {
                cgroup.as_raw_fd() == cgroup_raw
                    && *attach_type == BPF_CGROUP_DEVICE
                    && *query_flags == 0
                    && prog_ids.len() == 64
            })
            .returning(|_, _, _, prog_ids| {
                prog_ids[..4].copy_from_slice(&[1, 2, 3, 4]);
                Ok((4, 0))
            });
        get_fd_by_id
            .expect()
            .times(4)
            .withf(|id| (1..=4).contains(id))
            .returning(|_| Ok(any_fd()));

        // act
        let info = prog::query(cgroup_fd.as_fd()).expect("Able to successfully query");

        // assert
        let ids: Vec<u32> = info.iter().map(|p| p.id).collect();
        assert_eq!(ids, [1, 2, 3, 4]);
    }

    #[test]
    #[serial(bpf_sys)] // mock contexts are shared
    fn test_bpf_query_skips_vanished_programs() {
        // arrange
        let query = mock_bpf_sys::bpf_prog_query_context();
        let get_fd_by_id = mock_bpf_sys::bpf_prog_get_fd_by_id_context();
        let cgroup_fd = any_fd();

        // expect: program 2 is gone by the time its fd is asked for
        query.expect().once().returning(|_, _, _, prog_ids| {
            prog_ids[..3].copy_from_slice(&[1, 2, 3]);
            Ok((3, 0))
        });
        get_fd_by_id.expect().times(3).returning(|id| {
            if id == 2 {
                Err(Errno(libc::ENOENT))
            } else {
                Ok(any_fd())
            }
        });

        // act
        let info = prog::query(cgroup_fd.as_fd()).expect("Able to successfully query");

        // assert
        let ids: Vec<u32> = info.iter().map(|p| p.id).collect();
        assert_eq!(ids, [1, 3]);
    }

    #[test]
    #[serial(bpf_sys)] // mock contexts are shared
    fn test_bpf_query_recoverable_error() {
        // arrange
        let query = mock_bpf_sys::bpf_prog_query_context();
        let get_fd_by_id = mock_bpf_sys::bpf_prog_get_fd_by_id_context();
        let cgroup_fd = any_fd();

        // expect: 64 IDs are too few, the second call has room for 128
        query
            .expect()
            .once()
            .withf(|_, _, _, prog_ids| prog_ids.len() == 64)
            .returning(|_, _, _, _| Err((Errno(ENOSPC), 128)));
        query
            .expect()
            .once()
            .withf(|_, _, _, prog_ids| prog_ids.len() == 128)
            .returning(|_, _, _, prog_ids| {
                for (i, item) in prog_ids.iter_mut().enumerate() {
                    *item = (i + 1) as u32;
                }
                Ok((128, 0))
            });
        get_fd_by_id.expect().times(128).returning(|_| Ok(any_fd()));

        // act
        let info = prog::query(cgroup_fd.as_fd()).expect("Able to successfully query");

        // assert
        assert_eq!(info.first().unwrap().id, 1);
        assert_eq!(info.len(), 128);
    }

    #[test]
    #[serial(bpf_sys)] // mock contexts are shared
    fn test_bpf_query_other_error() {
        // arrange
        let query = mock_bpf_sys::bpf_prog_query_context();
        let get_fd_by_id = mock_bpf_sys::bpf_prog_get_fd_by_id_context();
        let cgroup_fd = any_fd();

        // expect
        query
            .expect()
            .times(1)
            .returning(|_, _, _, _| Err((Errno(ENOSYS), 0)));
        get_fd_by_id.expect().never();

        // act
        let error = prog::query(cgroup_fd.as_fd());

        // assert
        assert!(matches!(error, Err(super::BpfError::Errno(Errno(ENOSYS)))));
    }

    #[test]
    #[serial(bpf_sys)] // mock contexts are shared
    fn test_bpf_detach2() {
        // arrange
        let detach2 = mock_bpf_sys::bpf_prog_detach2_context();
        let (prog_fd, cgroup_fd) = (any_fd(), any_fd());
        let (prog_raw, cgroup_raw) = (prog_fd.as_raw_fd(), cgroup_fd.as_raw_fd());

        // expect
        detach2
            .expect()
            .once()
            .withf(move |prog, cgroup, attach_type| {
                prog.as_raw_fd() == prog_raw
                    && cgroup.as_raw_fd() == cgroup_raw
                    && *attach_type == BPF_CGROUP_DEVICE
            })
            .returning(|_, _, _| Ok(()));

        // act
        let r = prog::detach2(prog_fd.as_fd(), cgroup_fd.as_fd());

        // assert
        assert!(r.is_ok());
    }

    #[test]
    #[serial(bpf_sys)] // mock contexts are shared
    fn test_bpf_detach2_error() {
        // arrange
        let detach2 = mock_bpf_sys::bpf_prog_detach2_context();
        let (prog_fd, cgroup_fd) = (any_fd(), any_fd());

        // expect
        detach2
            .expect()
            .once()
            .returning(|_, _, _| Err(Errno(libc::ENOENT)));

        // act
        let r = prog::detach2(prog_fd.as_fd(), cgroup_fd.as_fd());

        // assert
        assert!(r.is_err());
    }

    #[test]
    #[serial(libc)] // mock contexts are shared
    fn test_bump_memlock_rlimit() {
        // arrange
        let setrlimit = mock_libc::setrlimit_context();

        // expect
        setrlimit.expect().once().returning(|_, _| 0);

        // act
        let r = prog::bump_memlock_rlimit();

        // assert
        assert!(r.is_ok());
    }

    #[test]
    #[serial(libc)] // mock contexts are shared
    fn test_bump_memlock_rlimit_error() {
        // arrange
        let setrlimit = mock_libc::setrlimit_context();

        // expect
        setrlimit.expect().once().returning(|_, _| 1);

        // act
        let r = prog::bump_memlock_rlimit();

        // assert
        assert!(r.is_err());
    }
}
