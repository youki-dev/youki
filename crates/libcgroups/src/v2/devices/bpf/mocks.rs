// Here we duplicate the signatures of external functions and apply
// the mockall::automock macro to generate mock modules for use
// in tests, allowing us to exercise code paths without eg making syscalls

#[cfg_attr(test, automock())]
pub mod libc {
    #[cfg(target_env = "musl")]
    #[allow(non_camel_case_types)]
    pub type __rlimit_resource_t = libc::c_int;

    #[cfg(not(target_env = "musl"))]
    #[allow(non_camel_case_types)]
    pub type __rlimit_resource_t = libc::__rlimit_resource_t;

    pub fn setrlimit(_resource: __rlimit_resource_t, _rlim: *const libc::rlimit) -> libc::c_int {
        unimplemented!();
    }
}

#[cfg_attr(test, automock())]
pub mod bpf_sys {
    use std::ffi::CStr;
    use std::os::fd::{BorrowedFd, OwnedFd};

    use errno::Errno;

    use crate::v2::devices::bpf::uapi::{AttachType, BpfInsn, ProgType};

    pub fn bpf_prog_load(
        _prog_type: ProgType,
        _license: &CStr,
        _insns: &[BpfInsn],
    ) -> Result<OwnedFd, Errno> {
        unimplemented!();
    }

    pub fn bpf_prog_query<'a>(
        _target_fd: BorrowedFd<'a>,
        _attach_type: AttachType,
        _query_flags: u32,
        _prog_ids: &mut [u32],
    ) -> Result<(u32, u32), (Errno, u32)> {
        unimplemented!();
    }

    pub fn bpf_prog_get_fd_by_id(_id: u32) -> Result<OwnedFd, Errno> {
        unimplemented!();
    }

    pub fn bpf_prog_detach2<'a>(
        _prog_fd: BorrowedFd<'a>,
        _attachable_fd: BorrowedFd<'a>,
        _attach_type: AttachType,
    ) -> Result<(), Errno> {
        unimplemented!();
    }

    pub fn bpf_prog_attach<'a>(
        _prog_fd: BorrowedFd<'a>,
        _attachable_fd: BorrowedFd<'a>,
        _attach_type: AttachType,
        _flags: u32,
    ) -> Result<(), Errno> {
        unimplemented!();
    }
}
