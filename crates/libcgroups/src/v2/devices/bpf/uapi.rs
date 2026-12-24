//! The part of the kernel's `bpf(2)` ABI that the device controller uses.
//!
//! Values and layouts are copied from `include/uapi/linux/bpf.h` as of libbpf v1.7.0 (the libbpf
//! that `libbpf-sys` bundled before this module replaced it), and the `const` assertions pin every
//! field to its kernel offset.
//!
//! Each struct is the leading part of one command's member of `union bpf_attr`. It holds the fields
//! this crate sets or reads, and any earlier fields needed to reach them. A few are never set and
//! stay zero: `replace_bpf_fd`, `next_id` and `open_flags`, and the fields of `ProgQueryAttr` after
//! `prog_cnt`. `ProgQueryAttr` still declares those, so that it ends at
//! `offsetofend(union bpf_attr, query)` and covers `revision`, which the kernel writes back.
//!
//! `sys` passes each struct to the kernel as it is, with its own size as the attr size, as
//! libbpf passes `offsetofend(union bpf_attr, <last field>)`. The kernel reads every byte, so the
//! structs have no implicit padding, and it writes results back only within the size it is given
//! (`BPF_PROG_LOAD` writes `log_true_size` only if the size covers it).
//!
//! Defining these here keeps the crate free of a bindings dependency (the generated ones need a
//! newer Rust than libcgroups supports).

use std::mem::{offset_of, size_of};

// `enum bpf_cmd`
pub const BPF_PROG_LOAD: u32 = 5;
pub const BPF_PROG_ATTACH: u32 = 8;
pub const BPF_PROG_DETACH: u32 = 9;
pub const BPF_PROG_GET_FD_BY_ID: u32 = 13;
pub const BPF_PROG_QUERY: u32 = 16;

/// A value of `enum bpf_prog_type`.
///
/// A newtype rather than a Rust enum, because the kernel accepts any value and keeps adding new
/// ones.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ProgType(pub u32);

pub const BPF_PROG_TYPE_CGROUP_DEVICE: ProgType = ProgType(15);

/// A value of `enum bpf_attach_type` (a newtype for the same reason as `ProgType`).
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AttachType(pub u32);

pub const BPF_CGROUP_DEVICE: AttachType = AttachType(6);

/// Allows several programs on one cgroup (`BPF_F_ALLOW_MULTI`).
pub const BPF_F_ALLOW_MULTI: u32 = 1 << 1;

// Device types and access bits of `struct bpf_cgroup_dev_ctx` (`BPF_DEVCG_*`).
pub const BPF_DEVCG_ACC_MKNOD: u32 = 1 << 0;
pub const BPF_DEVCG_ACC_READ: u32 = 1 << 1;
pub const BPF_DEVCG_ACC_WRITE: u32 = 1 << 2;
pub const BPF_DEVCG_DEV_BLOCK: u32 = 1 << 0;
pub const BPF_DEVCG_DEV_CHAR: u32 = 1 << 1;

/// `struct bpf_insn`. The kernel declares `dst_reg:4, src_reg:4` as bitfields sharing `regs`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BpfInsn {
    pub code: u8,
    pub regs: u8,
    pub off: i16,
    pub imm: i32,
}

/// The `BPF_PROG_LOAD` member of `union bpf_attr`, up to `license`.
#[repr(C, align(8))]
#[derive(Clone, Copy, Debug, Default)]
pub struct ProgLoadAttr {
    pub prog_type: ProgType,
    pub insn_cnt: u32,
    /// `__aligned_u64 insns`
    pub insns: u64,
    /// `__aligned_u64 license`
    pub license: u64,
}

/// The `BPF_PROG_ATTACH` / `BPF_PROG_DETACH` member of `union bpf_attr`, up to `replace_bpf_fd`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct ProgAttachAttr {
    pub target_fd: u32,
    pub attach_bpf_fd: u32,
    pub attach_type: AttachType,
    pub attach_flags: u32,
    pub replace_bpf_fd: u32,
}

/// The `BPF_PROG_QUERY` member of `union bpf_attr`, up to `revision`.
#[repr(C, align(8))]
#[derive(Clone, Copy, Debug, Default)]
pub struct ProgQueryAttr {
    pub target_fd: u32,
    pub attach_type: AttachType,
    pub query_flags: u32,
    pub attach_flags: u32,
    /// `__aligned_u64 prog_ids`
    pub prog_ids: u64,
    pub prog_cnt: u32,
    /// The kernel's unnamed `__u32 :32` before `prog_attach_flags`.
    pub _pad: u32,
    /// `__aligned_u64 prog_attach_flags`; kept zero so the kernel never dereferences it.
    pub prog_attach_flags: u64,
    /// `__aligned_u64 link_ids`; kept zero.
    pub link_ids: u64,
    /// `__aligned_u64 link_attach_flags`; kept zero.
    pub link_attach_flags: u64,
    /// `__u64 revision`, written back by the kernel for cgroup queries since Linux 6.17.
    pub revision: u64,
}

/// The `BPF_PROG_GET_FD_BY_ID` member of `union bpf_attr`, up to `open_flags`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct ProgGetFdByIdAttr {
    pub prog_id: u32,
    pub next_id: u32,
    pub open_flags: u32,
}

const _: () = {
    assert!(size_of::<ProgType>() == 4);
    assert!(size_of::<AttachType>() == 4);

    assert!(size_of::<BpfInsn>() == 8);
    assert!(offset_of!(BpfInsn, code) == 0);
    assert!(offset_of!(BpfInsn, regs) == 1);
    assert!(offset_of!(BpfInsn, off) == 2);
    assert!(offset_of!(BpfInsn, imm) == 4);

    assert!(size_of::<ProgLoadAttr>() == 24);
    assert!(offset_of!(ProgLoadAttr, prog_type) == 0);
    assert!(offset_of!(ProgLoadAttr, insn_cnt) == 4);
    assert!(offset_of!(ProgLoadAttr, insns) == 8);
    assert!(offset_of!(ProgLoadAttr, license) == 16);

    assert!(size_of::<ProgAttachAttr>() == 20);
    assert!(offset_of!(ProgAttachAttr, target_fd) == 0);
    assert!(offset_of!(ProgAttachAttr, attach_bpf_fd) == 4);
    assert!(offset_of!(ProgAttachAttr, attach_type) == 8);
    assert!(offset_of!(ProgAttachAttr, attach_flags) == 12);
    assert!(offset_of!(ProgAttachAttr, replace_bpf_fd) == 16);

    assert!(size_of::<ProgQueryAttr>() == 64);
    assert!(offset_of!(ProgQueryAttr, target_fd) == 0);
    assert!(offset_of!(ProgQueryAttr, attach_type) == 4);
    assert!(offset_of!(ProgQueryAttr, query_flags) == 8);
    assert!(offset_of!(ProgQueryAttr, attach_flags) == 12);
    assert!(offset_of!(ProgQueryAttr, prog_ids) == 16);
    assert!(offset_of!(ProgQueryAttr, prog_cnt) == 24);
    assert!(offset_of!(ProgQueryAttr, prog_attach_flags) == 32);
    assert!(offset_of!(ProgQueryAttr, link_ids) == 40);
    assert!(offset_of!(ProgQueryAttr, link_attach_flags) == 48);
    assert!(offset_of!(ProgQueryAttr, revision) == 56);

    assert!(size_of::<ProgGetFdByIdAttr>() == 12);
    assert!(offset_of!(ProgGetFdByIdAttr, prog_id) == 0);
    assert!(offset_of!(ProgGetFdByIdAttr, next_id) == 4);
    assert!(offset_of!(ProgGetFdByIdAttr, open_flags) == 8);
};
