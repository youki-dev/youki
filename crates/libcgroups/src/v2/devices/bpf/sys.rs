//! The `bpf(2)` commands the device controller uses, issued directly with `libc::syscall`.
//!
//! The kernel ABI types are declared in `uapi`, so no C library (libbpf) is built or linked.
//! Each function issues the same command as the libbpf function of the same name, but returns a
//! `Result`, with the new file descriptors as `OwnedFd`.

use std::ffi::CStr;
use std::mem;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::os::raw::c_int;

use errno::{Errno, errno};

use super::uapi::{
    AttachType, BPF_PROG_ATTACH, BPF_PROG_DETACH, BPF_PROG_GET_FD_BY_ID, BPF_PROG_LOAD,
    BPF_PROG_QUERY, BpfInsn, ProgAttachAttr, ProgGetFdByIdAttr, ProgLoadAttr, ProgQueryAttr,
    ProgType,
};

/// Attempts at `BPF_PROG_LOAD` while the verifier answers `EAGAIN` (a signal was pending), as in
/// libbpf.
const PROG_LOAD_ATTEMPTS: usize = 5;

/// What the kernel is asked: the command and the attribute bytes, `size_of` the attr struct.
#[cfg(test)]
type SyscallHook = Box<dyn FnMut(u32, &mut [u8]) -> c_int>;

#[cfg(test)]
thread_local! {
    /// Replaces the raw syscall in test builds, per thread.
    static SYSCALL_HOOK: std::cell::RefCell<Option<SyscallHook>> =
        std::cell::RefCell::new(None);
}

/// # Safety
/// `attr` must be valid for the command, including every pointer stored in it, for the duration
/// of the call.
#[cfg(not(test))]
unsafe fn raw_bpf(cmd: u32, attr: *mut u8, size: usize) -> c_int {
    // SAFETY: the caller guarantees `attr` and the pointers inside it.
    let ret = unsafe { libc::syscall(libc::SYS_bpf, cmd as c_int, attr, size) };
    // The command results used here (0 or a file descriptor) fit in a c_int.
    ret as c_int
}

#[cfg(test)]
unsafe fn raw_bpf(cmd: u32, attr: *mut u8, size: usize) -> c_int {
    // SAFETY: `attr` points to a live attr struct of `size` bytes.
    let bytes = unsafe { std::slice::from_raw_parts_mut(attr, size) };
    SYSCALL_HOOK.with(|hook| {
        let mut hook = hook.borrow_mut();
        let hook = hook.as_mut().expect("no syscall hook installed");
        hook(cmd, bytes)
    })
}

/// Issues `cmd` with `attr` as the attribute, sized `size_of::<T>()`, so the kernel reads it and
/// writes its results straight into `attr`.
///
/// # Safety
/// `T` must be the `uapi` attr struct for `cmd`: a `repr(C)` struct of plain integers with no
/// implicit padding (the kernel reads every byte), covering every field the kernel writes back for
/// the command. Every pointer stored in `attr` must be valid for the command for the duration of
/// the call.
unsafe fn sys_bpf<T: Copy>(cmd: u32, attr: &mut T) -> c_int {
    // SAFETY: the caller guarantees `T` and the pointers inside it.
    unsafe {
        raw_bpf(
            cmd,
            std::ptr::from_mut(attr).cast::<u8>(),
            mem::size_of::<T>(),
        )
    }
}

/// The result of a command that returns 0 on success.
fn check(ret: c_int) -> Result<(), Errno> {
    if ret < 0 { Err(errno()) } else { Ok(()) }
}

/// The result of a command that returns a new file descriptor on success.
fn new_fd(ret: c_int) -> Result<OwnedFd, Errno> {
    if ret < 0 {
        return Err(errno());
    }
    // SAFETY: the kernel returned a new file descriptor, which nothing else owns.
    Ok(unsafe { OwnedFd::from_raw_fd(ret) })
}

/// Loads a program of `prog_type` from `insns`.
///
/// Unlike libbpf's `bpf_prog_load`, this:
/// - takes no `bpf_prog_load_opts`: the other attr fields stay zero, so there is no verifier log;
/// - doesn't raise `RLIMIT_MEMLOCK` (the caller does);
/// - doesn't move the returned file descriptor above 2 (libbpf's `ensure_good_fd`).
pub fn bpf_prog_load(
    prog_type: ProgType,
    license: &CStr,
    insns: &[BpfInsn],
) -> Result<OwnedFd, Errno> {
    let insn_cnt = u32::try_from(insns.len()).map_err(|_| Errno(libc::E2BIG))?;
    let mut attr = ProgLoadAttr {
        prog_type,
        insn_cnt,
        insns: insns.as_ptr() as u64,
        license: license.as_ptr() as u64,
    };
    for _ in 1..PROG_LOAD_ATTEMPTS {
        // SAFETY: `insns` and `license` are borrowed for the duration of the call.
        let ret = unsafe { sys_bpf(BPF_PROG_LOAD, &mut attr) };
        if ret >= 0 || errno().0 != libc::EAGAIN {
            return new_fd(ret);
        }
    }
    // SAFETY: as above.
    new_fd(unsafe { sys_bpf(BPF_PROG_LOAD, &mut attr) })
}

/// Lists the IDs of the programs of `attach_type` attached to `target_fd` into `prog_ids`.
///
/// Returns the number of attached programs and the attach flags. The error carries the number of
/// attached programs too: with `ENOSPC` it is how many IDs `prog_ids` must hold.
pub fn bpf_prog_query(
    target_fd: BorrowedFd<'_>,
    attach_type: AttachType,
    query_flags: u32,
    prog_ids: &mut [u32],
) -> Result<(u32, u32), (Errno, u32)> {
    let mut attr = ProgQueryAttr {
        target_fd: target_fd.as_raw_fd() as u32,
        attach_type,
        query_flags,
        // The kernel writes at most this many IDs.
        prog_cnt: u32::try_from(prog_ids.len()).unwrap_or(u32::MAX),
        prog_ids: prog_ids.as_mut_ptr() as u64,
        ..ProgQueryAttr::default()
    };
    // SAFETY: `prog_ids` is mutably borrowed for the call and holds at least `prog_cnt` IDs.
    let ret = unsafe { sys_bpf(BPF_PROG_QUERY, &mut attr) };
    if ret < 0 {
        return Err((errno(), attr.prog_cnt));
    }
    Ok((attr.prog_cnt, attr.attach_flags))
}

/// Opens a new file descriptor for the program with ID `id`.
pub fn bpf_prog_get_fd_by_id(id: u32) -> Result<OwnedFd, Errno> {
    let mut attr = ProgGetFdByIdAttr {
        prog_id: id,
        ..ProgGetFdByIdAttr::default()
    };
    // SAFETY: the command reads only the program ID.
    new_fd(unsafe { sys_bpf(BPF_PROG_GET_FD_BY_ID, &mut attr) })
}

fn prog_attach_attr(
    prog_fd: BorrowedFd<'_>,
    attachable_fd: BorrowedFd<'_>,
    attach_type: AttachType,
    flags: u32,
) -> ProgAttachAttr {
    ProgAttachAttr {
        target_fd: attachable_fd.as_raw_fd() as u32,
        attach_bpf_fd: prog_fd.as_raw_fd() as u32,
        attach_type,
        attach_flags: flags,
        replace_bpf_fd: 0,
    }
}

/// Detaches program `prog_fd` of `attach_type` from `attachable_fd`.
pub fn bpf_prog_detach2(
    prog_fd: BorrowedFd<'_>,
    attachable_fd: BorrowedFd<'_>,
    attach_type: AttachType,
) -> Result<(), Errno> {
    let mut attr = prog_attach_attr(prog_fd, attachable_fd, attach_type, 0);
    // SAFETY: the command reads only file descriptors and integers.
    check(unsafe { sys_bpf(BPF_PROG_DETACH, &mut attr) })
}

/// Attaches program `prog_fd` to `attachable_fd` as `attach_type`, with `flags`.
///
/// The attachment is not tied to a file descriptor of this process (unlike a BPF link), so it
/// stays after the runtime exits and after `prog_fd` is closed, as the device filter of a
/// container must.
pub fn bpf_prog_attach(
    prog_fd: BorrowedFd<'_>,
    attachable_fd: BorrowedFd<'_>,
    attach_type: AttachType,
    flags: u32,
) -> Result<(), Errno> {
    let mut attr = prog_attach_attr(prog_fd, attachable_fd, attach_type, flags);
    // SAFETY: the command reads only file descriptors and integers.
    check(unsafe { sys_bpf(BPF_PROG_ATTACH, &mut attr) })
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};
    use std::fs::File;
    use std::os::fd::{AsFd, IntoRawFd};
    use std::ptr;
    use std::rc::Rc;

    use super::*;
    use crate::v2::devices::bpf::uapi::{
        BPF_CGROUP_DEVICE, BPF_F_ALLOW_MULTI, BPF_PROG_TYPE_CGROUP_DEVICE,
    };

    fn install(hook: impl FnMut(u32, &mut [u8]) -> c_int + 'static) {
        SYSCALL_HOOK.with(|h| *h.borrow_mut() = Some(Box::new(hook)));
    }

    fn fail(errno_value: c_int) -> c_int {
        errno::set_errno(Errno(errno_value));
        -1
    }

    /// A real file descriptor to stand for a bpf or cgroup one.
    fn any_file() -> File {
        File::open("/dev/null").expect("open /dev/null")
    }

    /// A new raw file descriptor for the fake kernel to return; the caller's `OwnedFd` closes it.
    fn new_raw_fd() -> c_int {
        any_file().into_raw_fd()
    }

    /// Reads the attr bytes back as the struct the command was sent with.
    fn decode<T: Copy>(bytes: &[u8]) -> T {
        assert_eq!(
            bytes.len(),
            mem::size_of::<T>(),
            "the kernel is given the struct's size"
        );
        // SAFETY: the length was checked; the structs are plain integers.
        unsafe { ptr::read_unaligned(bytes.as_ptr().cast::<T>()) }
    }

    fn encode<T: Copy>(value: &T, bytes: &mut [u8]) {
        assert!(bytes.len() >= mem::size_of::<T>());
        // SAFETY: the length was checked; the structs are plain integers.
        unsafe { ptr::write_unaligned(bytes.as_mut_ptr().cast::<T>(), *value) }
    }

    #[test]
    fn prog_load_encodes_the_attr() {
        let insns = [BpfInsn::default(); 3];
        let license = c"GPL";
        let seen = Rc::new(RefCell::new(None));
        let sink = seen.clone();
        install(move |cmd, bytes| {
            let raw = new_raw_fd();
            *sink.borrow_mut() = Some((cmd, decode::<ProgLoadAttr>(bytes), raw));
            raw
        });

        let fd = bpf_prog_load(BPF_PROG_TYPE_CGROUP_DEVICE, license, &insns).expect("load");

        let (cmd, attr, raw) = seen.borrow().unwrap();
        assert_eq!(fd.as_raw_fd(), raw);
        assert_eq!(cmd, BPF_PROG_LOAD);
        assert_eq!(attr.prog_type, BPF_PROG_TYPE_CGROUP_DEVICE);
        assert_eq!(attr.insn_cnt, 3);
        assert_eq!(attr.insns, insns.as_ptr() as u64);
        assert_eq!(attr.license, license.as_ptr() as u64);
    }

    #[test]
    fn prog_load_succeeds_after_eagain() {
        let calls = Rc::new(Cell::new(0));
        let counter = calls.clone();
        install(move |_, _| {
            counter.set(counter.get() + 1);
            if counter.get() < 3 {
                fail(libc::EAGAIN)
            } else {
                new_raw_fd()
            }
        });

        let fd = bpf_prog_load(BPF_PROG_TYPE_CGROUP_DEVICE, c"GPL", &[]);

        assert!(fd.is_ok());
        assert_eq!(calls.get(), 3);
    }

    #[test]
    fn prog_load_returns_other_errors_at_once() {
        let calls = Rc::new(Cell::new(0));
        let counter = calls.clone();
        install(move |_, _| {
            counter.set(counter.get() + 1);
            fail(libc::EPERM)
        });

        let err = bpf_prog_load(BPF_PROG_TYPE_CGROUP_DEVICE, c"GPL", &[]).unwrap_err();

        assert_eq!(err.0, libc::EPERM);
        assert_eq!(calls.get(), 1);
    }

    #[test]
    fn prog_load_gives_up_after_five_eagain() {
        let calls = Rc::new(Cell::new(0));
        let counter = calls.clone();
        install(move |_, _| {
            counter.set(counter.get() + 1);
            fail(libc::EAGAIN)
        });

        let err = bpf_prog_load(BPF_PROG_TYPE_CGROUP_DEVICE, c"GPL", &[]).unwrap_err();

        assert_eq!(err.0, libc::EAGAIN);
        assert_eq!(calls.get(), PROG_LOAD_ATTEMPTS);
    }

    #[test]
    fn attach_and_detach_encode_the_attr() {
        let seen = Rc::new(RefCell::new(Vec::new()));
        let sink = seen.clone();
        install(move |cmd, bytes| {
            sink.borrow_mut()
                .push((cmd, decode::<ProgAttachAttr>(bytes)));
            0
        });
        let (prog, cgroup) = (any_file(), any_file());
        let (prog_raw, cgroup_raw) = (prog.as_raw_fd() as u32, cgroup.as_raw_fd() as u32);

        bpf_prog_attach(
            prog.as_fd(),
            cgroup.as_fd(),
            BPF_CGROUP_DEVICE,
            BPF_F_ALLOW_MULTI,
        )
        .expect("attach");
        bpf_prog_detach2(prog.as_fd(), cgroup.as_fd(), BPF_CGROUP_DEVICE).expect("detach");

        let seen = seen.borrow();
        let (cmd, attach) = seen[0];
        assert_eq!(cmd, BPF_PROG_ATTACH);
        assert_eq!(attach.target_fd, cgroup_raw);
        assert_eq!(attach.attach_bpf_fd, prog_raw);
        assert_eq!(attach.attach_type, BPF_CGROUP_DEVICE);
        assert_eq!(attach.attach_flags, BPF_F_ALLOW_MULTI);
        assert_eq!(attach.replace_bpf_fd, 0);
        let (cmd, detach) = seen[1];
        assert_eq!(cmd, BPF_PROG_DETACH);
        assert_eq!(detach.target_fd, cgroup_raw);
        assert_eq!(detach.attach_bpf_fd, prog_raw);
        assert_eq!(detach.attach_type, BPF_CGROUP_DEVICE);
        assert_eq!(detach.attach_flags, 0);
    }

    #[test]
    fn attach_and_detach_return_the_errno() {
        install(|_, _| fail(libc::EPERM));
        let (prog, cgroup) = (any_file(), any_file());

        let err = bpf_prog_attach(prog.as_fd(), cgroup.as_fd(), BPF_CGROUP_DEVICE, 0);
        assert_eq!(err.unwrap_err().0, libc::EPERM);
        let err = bpf_prog_detach2(prog.as_fd(), cgroup.as_fd(), BPF_CGROUP_DEVICE);
        assert_eq!(err.unwrap_err().0, libc::EPERM);
    }

    #[test]
    fn get_fd_by_id_encodes_the_attr() {
        let seen = Rc::new(RefCell::new(None));
        let sink = seen.clone();
        install(move |cmd, bytes| {
            let raw = new_raw_fd();
            *sink.borrow_mut() = Some((cmd, decode::<ProgGetFdByIdAttr>(bytes), raw));
            raw
        });

        let fd = bpf_prog_get_fd_by_id(42).expect("get fd");

        let (cmd, attr, raw) = seen.borrow().unwrap();
        assert_eq!(fd.as_raw_fd(), raw);
        assert_eq!(cmd, BPF_PROG_GET_FD_BY_ID);
        assert_eq!(attr.prog_id, 42);
        assert_eq!(attr.next_id, 0);
        assert_eq!(attr.open_flags, 0);
    }

    #[test]
    fn get_fd_by_id_returns_the_errno() {
        install(|_, _| fail(libc::ENOENT));

        assert_eq!(bpf_prog_get_fd_by_id(42).unwrap_err().0, libc::ENOENT);
    }

    #[test]
    fn query_encodes_the_attr_and_writes_back_results() {
        let seen = Rc::new(RefCell::new(None));
        let sink = seen.clone();
        install(move |cmd, bytes| {
            let mut attr = decode::<ProgQueryAttr>(bytes);
            *sink.borrow_mut() = Some((cmd, attr));
            // SAFETY: the caller's `prog_ids` holds `prog_cnt` IDs.
            let ids = unsafe {
                std::slice::from_raw_parts_mut(attr.prog_ids as *mut u32, attr.prog_cnt as usize)
            };
            ids[..2].copy_from_slice(&[7, 8]);
            attr.prog_cnt = 2;
            attr.attach_flags = BPF_F_ALLOW_MULTI;
            // Recent kernels also write back `revision`, which the struct must cover.
            attr.revision = 7;
            encode(&attr, bytes);
            0
        });
        let cgroup = any_file();
        let mut ids = [0_u32; 4];

        let ret = bpf_prog_query(cgroup.as_fd(), BPF_CGROUP_DEVICE, 0, &mut ids);

        assert_eq!(ret, Ok((2, BPF_F_ALLOW_MULTI)));
        assert_eq!(ids, [7, 8, 0, 0]);
        let (cmd, attr) = seen.borrow().unwrap();
        assert_eq!(cmd, BPF_PROG_QUERY);
        assert_eq!(attr.target_fd, cgroup.as_raw_fd() as u32);
        assert_eq!(attr.attach_type, BPF_CGROUP_DEVICE);
        assert_eq!(attr.query_flags, 0);
        assert_eq!(attr.prog_cnt, 4);
        assert_eq!(attr.prog_ids, ids.as_ptr() as u64);
    }

    #[test]
    fn query_reports_the_needed_count_on_enospc() {
        install(|_, bytes| {
            let mut attr = decode::<ProgQueryAttr>(bytes);
            attr.prog_cnt = 70;
            attr.attach_flags = BPF_F_ALLOW_MULTI;
            attr.revision = 7;
            encode(&attr, bytes);
            fail(libc::ENOSPC)
        });
        let cgroup = any_file();
        let mut ids = [0_u32; 1];

        let ret = bpf_prog_query(cgroup.as_fd(), BPF_CGROUP_DEVICE, 0, &mut ids);

        assert_eq!(ret, Err((Errno(libc::ENOSPC), 70)));
    }

    #[test]
    fn kernel_writes_land_in_the_attr() {
        // The fake kernel fills everything it is given: exactly the struct, which it can write.
        install(|_, bytes| {
            assert_eq!(bytes.len(), mem::size_of::<ProgQueryAttr>());
            bytes.fill(0xFF);
            0
        });
        let mut attr = ProgQueryAttr::default();

        let ret = unsafe { sys_bpf(BPF_PROG_QUERY, &mut attr) };

        assert_eq!(ret, 0);
        assert_eq!(attr.prog_cnt, u32::MAX);
        assert_eq!(attr.revision, u64::MAX);
    }
}
