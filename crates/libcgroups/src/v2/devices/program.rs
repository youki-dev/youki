use oci_spec::runtime::*;
use rbpf::disassembler::disassemble;
use rbpf::insn_builder::{Arch as RbpfArch, *};

// allow access check: AND, JNE
const ALLOW_CHECK_INSNS: i16 = 2;
// deny access check: MOV, AND, JEQ
const DENY_CHECK_INSNS: i16 = 3;
// return the verdict: MOV, EXIT
const RETURN_INSNS: i16 = 2;

pub struct Program {
    prog: BpfCode,
}

#[derive(thiserror::Error, Debug)]
pub enum ProgramError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid access: {0}")]
    InvalidAccess(char),
    #[error("{0} device not supported")]
    DeviceNotSupported(&'static str),
    #[error("wildcard device type should be removed when cleaning rules")]
    WildcardDevice,
}

impl Program {
    pub fn from_rules(
        rules: &[LinuxDeviceCgroup],
        default_allow: bool,
    ) -> Result<Self, ProgramError> {
        let mut prog = Program {
            prog: BpfCode::new(),
        };
        prog.init();

        for rule in rules.iter().rev() {
            prog.add_rule(rule)?;
        }
        prog.finalize(default_allow);
        Ok(prog)
    }

    pub fn bytecodes(&self) -> &[u8] {
        self.prog.into_bytes()
    }

    fn finalize(&mut self, default_allow: bool) {
        self.prog
            .mov(Source::Imm, RbpfArch::X32)
            .set_dst(0)
            .set_imm(default_allow as i32)
            .push();

        self.prog.exit().push();
    }

    // struct bpf_cgroup_dev_ctx: https://elixir.bootlin.com/linux/v5.3.6/source/include/uapi/linux/bpf.h#L3423
    /*
    u32 access_type
    u32 major
    u32 minor
    */
    // R2 <- type (lower 16 bit of u32 access_type at R1[0])
    // R3 <- access (upper 16 bit of u32 access_type at R1[0]); add_rule clears the decided bits
    // R4 <- major (u32 major at R1[4])
    // R5 <- minor (u32 minor at R1[8])
    fn init(&mut self) {
        self.prog
            .load_x(MemSize::Word)
            .set_src(1)
            .set_off(0)
            .set_dst(2)
            .push();

        self.prog
            .bit_and(Source::Imm, RbpfArch::X32)
            .set_dst(2)
            .set_imm(0xFFFF)
            .push();

        self.prog
            .load_x(MemSize::Word)
            .set_src(1)
            .set_off(0)
            .set_dst(3)
            .push();

        self.prog
            .right_shift(Source::Imm, RbpfArch::X32)
            .set_imm(16)
            .set_dst(3)
            .push();

        self.prog
            .load_x(MemSize::Word)
            .set_src(1)
            .set_off(4)
            .set_dst(4)
            .push();

        self.prog
            .load_x(MemSize::Word)
            .set_src(1)
            .set_off(8)
            .set_dst(5)
            .push();
    }

    fn add_rule(&mut self, rule: &LinuxDeviceCgroup) -> Result<(), ProgramError> {
        let dev_type = bpf_dev_type(rule.typ().unwrap_or_default())?;
        let access = bpf_access(rule.access().clone().unwrap_or_default())?;
        let has_access = access
            != (libbpf_sys::BPF_DEVCG_ACC_READ
                | libbpf_sys::BPF_DEVCG_ACC_WRITE
                | libbpf_sys::BPF_DEVCG_ACC_MKNOD);

        let has_major = rule.major().is_some() && rule.major().unwrap() >= 0;
        let has_minor = rule.minor().is_some() && rule.minor().unwrap() >= 0;

        // count of instructions of this rule
        let mut instruction_count = 1; // execute dev_type
        if has_major {
            instruction_count += 1;
        }
        if has_minor {
            instruction_count += 1;
        }
        if has_access {
            instruction_count += if rule.allow() {
                ALLOW_CHECK_INSNS
            } else {
                DENY_CHECK_INSNS
            };
        }
        instruction_count += RETURN_INSNS;

        // if (R2 != dev_type) goto next rule
        let mut next_rule_offset = instruction_count - 1;
        self.prog
            .jump_conditional(Cond::NotEquals, Source::Imm)
            .set_dst(2)
            .set_imm(dev_type as i32)
            .set_off(next_rule_offset)
            .push();

        if has_major {
            next_rule_offset -= 1;
            // if (R4 != major) goto next rule
            self.prog
                .jump_conditional(Cond::NotEquals, Source::Imm)
                .set_dst(4)
                .set_imm(rule.major().unwrap() as i32)
                .set_off(next_rule_offset)
                .push();
        }

        if has_minor {
            next_rule_offset -= 1;
            // if (R5 != minor) goto next rule
            self.prog
                .jump_conditional(Cond::NotEquals, Source::Imm)
                .set_dst(5)
                .set_imm(rule.minor().unwrap() as i32)
                .set_off(next_rule_offset)
                .push();
        }

        if has_access {
            if rule.allow() {
                // an allow clears the bits it covers and allows once none are left
                // R3 &= !access (keep only the bits the rule does not cover)
                self.prog
                    .bit_and(Source::Imm, RbpfArch::X32)
                    .set_dst(3)
                    .set_imm((!access & 0x7) as i32)
                    .push();

                // if (R3 != 0) goto next rule
                self.prog
                    .jump_conditional(Cond::NotEquals, Source::Imm)
                    .set_dst(3)
                    .set_imm(0)
                    .set_off(RETURN_INSNS)
                    .push();
            } else {
                // a deny refuses if it covers a bit still undecided
                // R1 = R3 & access (use R1 as a temp var)
                self.prog
                    .mov(Source::Reg, RbpfArch::X32)
                    .set_dst(1)
                    .set_src(3)
                    .push();

                self.prog
                    .bit_and(Source::Imm, RbpfArch::X32)
                    .set_dst(1)
                    .set_imm(access as i32)
                    .push();

                // if (R1 == 0) goto next rule
                self.prog
                    .jump_conditional(Cond::Equals, Source::Imm)
                    .set_dst(1)
                    .set_imm(0)
                    .set_off(RETURN_INSNS)
                    .push();
            }
        }

        // matched, return rule.allow
        self.prog
            .mov(Source::Imm, RbpfArch::X32)
            .set_dst(0)
            .set_imm(rule.allow() as i32)
            .push();
        self.prog.exit().push();

        Ok(())
    }

    pub fn dump(&self) {
        disassemble(self.prog.into_bytes());
    }

    pub fn execute(
        &self,
        typ: LinuxDeviceType,
        major: u32,
        minor: u32,
        access: String,
    ) -> Result<u64, ProgramError> {
        let mut mem = bpf_cgroup_dev_ctx(typ, major, minor, access)?;
        let vm = rbpf::EbpfVmRaw::new(Some(self.prog.into_bytes()))?;
        let result = vm.execute_program(&mut mem[..])?;
        Ok(result)
    }
}

fn bpf_dev_type(typ: LinuxDeviceType) -> Result<u32, ProgramError> {
    let dev_type: u32 = match typ {
        LinuxDeviceType::C => libbpf_sys::BPF_DEVCG_DEV_CHAR,
        LinuxDeviceType::U => return Err(ProgramError::DeviceNotSupported("unbuffered char")),
        LinuxDeviceType::B => libbpf_sys::BPF_DEVCG_DEV_BLOCK,
        LinuxDeviceType::P => return Err(ProgramError::DeviceNotSupported("pipe device")),
        LinuxDeviceType::A => return Err(ProgramError::WildcardDevice),
    };
    Ok(dev_type)
}

fn bpf_access(access: String) -> Result<u32, ProgramError> {
    let mut v = 0_u32;
    for c in access.chars() {
        let cur_access = match c {
            'r' => libbpf_sys::BPF_DEVCG_ACC_READ,
            'w' => libbpf_sys::BPF_DEVCG_ACC_WRITE,
            'm' => libbpf_sys::BPF_DEVCG_ACC_MKNOD,
            _ => return Err(ProgramError::InvalidAccess(c)),
        };
        v |= cur_access;
    }
    Ok(v)
}

fn bpf_cgroup_dev_ctx(
    typ: LinuxDeviceType,
    major: u32,
    minor: u32,
    access: String,
) -> Result<Vec<u8>, ProgramError> {
    let mut mem = Vec::with_capacity(12);

    let mut type_access = 0_u32;
    if let Ok(t) = bpf_dev_type(typ) {
        type_access = t & 0xFFFF;
    }

    type_access |= bpf_access(access)? << 16;

    mem.extend_from_slice(&type_access.to_ne_bytes());
    mem.extend_from_slice(&major.to_ne_bytes());
    mem.extend_from_slice(&minor.to_ne_bytes());

    Ok(mem)
}

#[cfg(test)]
mod tests {
    use anyhow::Result;
    use oci_spec::runtime::LinuxDeviceCgroupBuilder;

    use super::*;

    fn build_bpf_program(rules: &Option<Vec<LinuxDeviceCgroup>>) -> Result<Program> {
        let mut em = crate::v2::devices::emulator::Emulator::with_default_allow(false);
        if let Some(rules) = rules {
            em.add_rules(rules);
        }

        Ok(Program::from_rules(&em.rules, em.default_allow)?)
    }

    #[test]
    fn test_devices_allow_single() {
        let rules = vec![
            LinuxDeviceCgroupBuilder::default()
                .allow(true)
                .typ(LinuxDeviceType::C)
                .major(10)
                .minor(20)
                .access("r")
                .build()
                .unwrap(),
        ];

        let prog = build_bpf_program(&Some(rules)).unwrap();
        let ty_list = vec![
            LinuxDeviceType::C,
            LinuxDeviceType::U,
            LinuxDeviceType::P,
            LinuxDeviceType::B,
        ];
        let major_list = vec![10_u32, 99_u32];
        let minor_list = vec![20_u32, 00_u32];
        let access_list = vec!["r", "w", "m"];
        for ty in &ty_list {
            for major in &major_list {
                for minor in &minor_list {
                    for access in &access_list {
                        let ret = prog.execute(*ty, *major, *minor, access.to_string());
                        assert!(ret.is_ok());

                        println!("execute {ty:?} {major} {minor} {access} -> {ret:?}");
                        if *ty == LinuxDeviceType::C  // only this is allowed
                            && *major == 10
                                && *minor == 20
                                && access.eq(&"r")
                        {
                            assert_eq!(ret.unwrap(), 1);
                        } else {
                            assert_eq!(ret.unwrap(), 0);
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn test_devices_deny_all() {
        let rules = vec![];

        let prog = build_bpf_program(&Some(rules)).unwrap();
        let ty_list = vec![
            LinuxDeviceType::C,
            LinuxDeviceType::U,
            LinuxDeviceType::P,
            LinuxDeviceType::B,
        ];
        let major_list = vec![10_u32, 99_u32];
        let minor_list = vec![20_u32, 00_u32];
        let access_list = vec!["r", "w", "m"];
        for ty in &ty_list {
            for major in &major_list {
                for minor in &minor_list {
                    for access in &access_list {
                        let ret = prog.execute(*ty, *major, *minor, access.to_string());
                        assert!(ret.is_ok());
                        assert_eq!(ret.unwrap(), 0);
                    }
                }
            }
        }
    }

    #[test]
    fn test_devices_allow_all() {
        let rules = vec![
            LinuxDeviceCgroupBuilder::default()
                .allow(true)
                .typ(LinuxDeviceType::A)
                .build()
                .unwrap(),
        ];

        let prog = build_bpf_program(&Some(rules)).unwrap();
        let ty_list = vec![
            LinuxDeviceType::C,
            LinuxDeviceType::U,
            LinuxDeviceType::P,
            LinuxDeviceType::B,
        ];
        let major_list = vec![10_u32, 99_u32];
        let minor_list = vec![20_u32, 00_u32];
        let access_list = vec!["r", "w", "m"];
        for ty in &ty_list {
            for major in &major_list {
                for minor in &minor_list {
                    for access in &access_list {
                        let ret = prog.execute(*ty, *major, *minor, access.to_string());
                        assert!(ret.is_ok());

                        println!("execute {ty:?} {major} {minor} {access} -> {ret:?}");
                        assert_eq!(ret.unwrap(), 1);
                    }
                }
            }
        }
    }

    #[test]
    fn test_devices_allow_wildcard() {
        let rules = vec![
            LinuxDeviceCgroupBuilder::default()
                .allow(true)
                .typ(LinuxDeviceType::C)
                .minor(20)
                .access("r")
                .build()
                .unwrap(),
        ];

        let prog = build_bpf_program(&Some(rules)).unwrap();
        let ty_list = vec![
            LinuxDeviceType::C,
            LinuxDeviceType::U,
            LinuxDeviceType::P,
            LinuxDeviceType::B,
        ];
        let major_list = vec![10_u32, 99_u32];
        let minor_list = vec![20_u32, 00_u32];
        let access_list = vec!["r", "w", "m"];
        for ty in &ty_list {
            for major in &major_list {
                for minor in &minor_list {
                    for access in &access_list {
                        let ret = prog.execute(*ty, *major, *minor, access.to_string());
                        assert!(ret.is_ok());

                        println!("execute {ty:?} {major} {minor} {access} -> {ret:?}");
                        if *ty == LinuxDeviceType::C && *minor == 20 && access.eq(&"r") {
                            assert_eq!(ret.unwrap(), 1);
                        } else {
                            assert_eq!(ret.unwrap(), 0);
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn test_devices_deny_access_overlap() {
        // deny rules match any request that overlaps their access, so a write
        // deny after a broader allow stops a read plus write request
        let rules = vec![
            LinuxDeviceCgroupBuilder::default()
                .allow(true)
                .typ(LinuxDeviceType::C)
                .major(10)
                .minor(229)
                .access("rwm")
                .build()
                .unwrap(),
            LinuxDeviceCgroupBuilder::default()
                .allow(false)
                .typ(LinuxDeviceType::C)
                .major(10)
                .minor(229)
                .access("w")
                .build()
                .unwrap(),
        ];

        let prog = build_bpf_program(&Some(rules)).unwrap();
        for (access, expected) in [("r", 1), ("m", 1), ("w", 0), ("rw", 0)] {
            let ret = prog
                .execute(LinuxDeviceType::C, 10, 229, access.to_string())
                .unwrap();
            assert_eq!(ret, expected, "request {access}");
        }
    }

    #[test]
    fn test_devices_deny_access_overlap_on_allow_all() {
        // a type 'a' rule clears earlier rules and switches to allow all, so
        // it must come before the deny rule
        let rules = vec![
            LinuxDeviceCgroupBuilder::default()
                .allow(true)
                .typ(LinuxDeviceType::A)
                .build()
                .unwrap(),
            LinuxDeviceCgroupBuilder::default()
                .allow(false)
                .typ(LinuxDeviceType::C)
                .major(10)
                .minor(229)
                .access("w")
                .build()
                .unwrap(),
        ];

        let prog = build_bpf_program(&Some(rules)).unwrap();
        for (access, expected) in [("rw", 0), ("r", 1)] {
            let ret = prog
                .execute(LinuxDeviceType::C, 10, 229, access.to_string())
                .unwrap();
            assert_eq!(ret, expected, "request {access}");
        }
    }

    #[test]
    fn test_devices_allow_access_subset() {
        // allow rules only match requests covered entirely by their access
        let rules = vec![
            LinuxDeviceCgroupBuilder::default()
                .allow(true)
                .typ(LinuxDeviceType::C)
                .major(10)
                .minor(229)
                .access("r")
                .build()
                .unwrap(),
        ];

        let prog = build_bpf_program(&Some(rules)).unwrap();
        let ret = prog
            .execute(LinuxDeviceType::C, 10, 229, "rw".to_string())
            .unwrap();
        assert_eq!(ret, 0, "request rw");

        let rules = vec![
            LinuxDeviceCgroupBuilder::default()
                .allow(true)
                .typ(LinuxDeviceType::C)
                .major(10)
                .minor(229)
                .access("rw")
                .build()
                .unwrap(),
        ];

        let prog = build_bpf_program(&Some(rules)).unwrap();
        let ret = prog
            .execute(LinuxDeviceType::C, 10, 229, "rw".to_string())
            .unwrap();
        assert_eq!(ret, 1, "request rw");
    }

    #[test]
    fn test_devices_allow_and_deny() {
        let rules = vec![
            LinuxDeviceCgroupBuilder::default()
                .allow(true)
                .typ(LinuxDeviceType::C)
                .minor(20)
                .access("rw")
                .build()
                .unwrap(),
            LinuxDeviceCgroupBuilder::default()
                .allow(false)
                .typ(LinuxDeviceType::C)
                .major(10)
                .access("r")
                .build()
                .unwrap(),
        ];

        let prog = build_bpf_program(&Some(rules)).unwrap();
        let ty_list = vec![
            LinuxDeviceType::C,
            LinuxDeviceType::U,
            LinuxDeviceType::P,
            LinuxDeviceType::B,
        ];
        let major_list = vec![10_u32, 99_u32];
        let minor_list = vec![20_u32, 00_u32];
        let access_list = vec!["r", "w", "m"];
        for ty in &ty_list {
            for major in &major_list {
                for minor in &minor_list {
                    for access in &access_list {
                        let ret = prog.execute(*ty, *major, *minor, access.to_string());
                        assert!(ret.is_ok());

                        println!("execute {ty:?} {major} {minor} {access} -> {ret:?}");
                        if *ty == LinuxDeviceType::C && *major == 10 && access.eq(&"r") {
                            assert_eq!(ret.unwrap(), 0);
                        } else if *ty == LinuxDeviceType::C
                            && *minor == 20
                            && (access.eq(&"r") || access.eq(&"w"))
                        {
                            assert_eq!(ret.unwrap(), 1);
                        } else {
                            assert_eq!(ret.unwrap(), 0);
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn test_devices_allow_deny_allow_same_access() {
        // a later allow of the same access overrides an earlier deny of it
        let rules = vec![
            LinuxDeviceCgroupBuilder::default()
                .allow(true)
                .typ(LinuxDeviceType::B)
                .major(8)
                .minor(0)
                .access("rw")
                .build()
                .unwrap(),
            LinuxDeviceCgroupBuilder::default()
                .allow(false)
                .typ(LinuxDeviceType::B)
                .major(8)
                .minor(0)
                .access("w")
                .build()
                .unwrap(),
            LinuxDeviceCgroupBuilder::default()
                .allow(true)
                .typ(LinuxDeviceType::B)
                .major(8)
                .minor(0)
                .access("w")
                .build()
                .unwrap(),
        ];

        let prog = build_bpf_program(&Some(rules)).unwrap();
        for (access, expected) in [("r", 1), ("w", 1), ("rw", 1), ("m", 0)] {
            let ret = prog
                .execute(LinuxDeviceType::B, 8, 0, access.to_string())
                .unwrap();
            assert_eq!(ret, expected, "request {access}");
        }
        let ret = prog
            .execute(LinuxDeviceType::B, 8, 1, "rw".to_string())
            .unwrap();
        assert_eq!(ret, 0, "request rw on b 8:1");
    }

    #[test]
    fn test_devices_split_allow() {
        // read and write granted by two separate allow rules together allow rw
        let rules = vec![
            LinuxDeviceCgroupBuilder::default()
                .allow(true)
                .typ(LinuxDeviceType::B)
                .major(8)
                .minor(0)
                .access("r")
                .build()
                .unwrap(),
            LinuxDeviceCgroupBuilder::default()
                .allow(true)
                .typ(LinuxDeviceType::B)
                .major(8)
                .minor(0)
                .access("w")
                .build()
                .unwrap(),
        ];

        let prog = build_bpf_program(&Some(rules)).unwrap();
        for (access, expected) in [("r", 1), ("w", 1), ("rw", 1), ("m", 0)] {
            let ret = prog
                .execute(LinuxDeviceType::B, 8, 0, access.to_string())
                .unwrap();
            assert_eq!(ret, expected, "request {access}");
        }
        let ret = prog
            .execute(LinuxDeviceType::B, 8, 1, "rw".to_string())
            .unwrap();
        assert_eq!(ret, 0, "request rw on b 8:1");
    }

    #[test]
    fn test_devices_empty_access() {
        // the kernel sends empty access requests, for example access(2) with F_OK
        let rules = vec![
            LinuxDeviceCgroupBuilder::default()
                .allow(true)
                .typ(LinuxDeviceType::B)
                .major(8)
                .minor(0)
                .access("r")
                .build()
                .unwrap(),
        ];
        let prog = build_bpf_program(&Some(rules)).unwrap();
        let ret = prog
            .execute(LinuxDeviceType::B, 8, 0, "".to_string())
            .unwrap();
        assert_eq!(ret, 1, "allow r decides an empty request");

        let allow_all = LinuxDeviceCgroupBuilder::default()
            .allow(true)
            .typ(LinuxDeviceType::A)
            .build()
            .unwrap();
        let deny_w = LinuxDeviceCgroupBuilder::default()
            .allow(false)
            .typ(LinuxDeviceType::B)
            .major(8)
            .minor(0)
            .access("w")
            .build()
            .unwrap();
        let prog = build_bpf_program(&Some(vec![allow_all.clone(), deny_w])).unwrap();
        let ret = prog
            .execute(LinuxDeviceType::B, 8, 0, "".to_string())
            .unwrap();
        assert_eq!(ret, 1, "a partial deny never matches an empty request");

        let deny_rwm = LinuxDeviceCgroupBuilder::default()
            .allow(false)
            .typ(LinuxDeviceType::B)
            .major(8)
            .minor(0)
            .access("rwm")
            .build()
            .unwrap();
        let prog = build_bpf_program(&Some(vec![allow_all, deny_rwm])).unwrap();
        let ret = prog
            .execute(LinuxDeviceType::B, 8, 0, "".to_string())
            .unwrap();
        assert_eq!(ret, 0, "a full rwm deny decides an empty request");

        let rules = vec![
            LinuxDeviceCgroupBuilder::default()
                .allow(true)
                .typ(LinuxDeviceType::B)
                .major(8)
                .minor(1)
                .access("rw")
                .build()
                .unwrap(),
        ];
        let prog = build_bpf_program(&Some(rules)).unwrap();
        let ret = prog
            .execute(LinuxDeviceType::B, 8, 0, "".to_string())
            .unwrap();
        assert_eq!(ret, 0, "a device mismatch falls through to the default");
    }

    fn device_rule(
        typ: LinuxDeviceType,
        major: Option<i64>,
        minor: Option<i64>,
        access: &str,
        allow: bool,
    ) -> LinuxDeviceCgroup {
        let mut builder = LinuxDeviceCgroupBuilder::default()
            .allow(allow)
            .typ(typ)
            .access(access);
        if let Some(major) = major {
            builder = builder.major(major);
        }
        if let Some(minor) = minor {
            builder = builder.minor(minor);
        }
        builder.build().unwrap()
    }

    // Checks reads and writes on char devices against a leading deny-all followed by `rules`.
    // mknod is left out: in a container its result also depends on the default rules, which
    // build_bpf_program does not add.
    fn assert_char_read_write(rules: [LinuxDeviceCgroup; 2], expected: [(u32, u32, u64); 2]) {
        let mut all_rules = vec![device_rule(LinuxDeviceType::A, None, None, "rwm", false)];
        all_rules.extend(rules);

        let prog = build_bpf_program(&Some(all_rules)).unwrap();
        for (major, minor, expected) in expected {
            for access in ["r", "w", "rw"] {
                let ret = prog
                    .execute(LinuxDeviceType::C, major, minor, access.to_string())
                    .unwrap();
                assert_eq!(ret, expected, "request {access} on c {major}:{minor}");
            }
        }
    }

    #[test]
    fn test_devices_deny_after_wildcard_allow() {
        // runc rejects this list, see the comment on Emulator
        assert_char_read_write(
            [
                device_rule(LinuxDeviceType::C, None, None, "rwm", true),
                device_rule(LinuxDeviceType::C, Some(10), Some(229), "rwm", false),
            ],
            [(10, 229, 0), (3, 0, 1)],
        );
    }

    #[test]
    fn test_devices_wildcard_deny_after_allow() {
        // runc still allows c 10:229 here, see the comment on Emulator
        assert_char_read_write(
            [
                device_rule(LinuxDeviceType::C, Some(10), Some(229), "rwm", true),
                device_rule(LinuxDeviceType::C, None, None, "rwm", false),
            ],
            [(10, 229, 0), (3, 0, 0)],
        );
    }

    #[test]
    fn test_devices_allow_after_wildcard_deny() {
        // the same two rules the other way round: the later allow wins
        assert_char_read_write(
            [
                device_rule(LinuxDeviceType::C, None, None, "rwm", false),
                device_rule(LinuxDeviceType::C, Some(10), Some(229), "rwm", true),
            ],
            [(10, 229, 1), (3, 0, 0)],
        );
    }

    // Reference implementation of the per-access-bit semantics, without BPF:
    // each requested bit is decided by the last rule that covers it, bits no
    // rule covers get the default. An empty request is decided by the last
    // device-matching rule that is an allow or a deny with full rwm access.
    fn reference_allows(
        rules: &[LinuxDeviceCgroup],
        default_allow: bool,
        typ: LinuxDeviceType,
        major: u32,
        minor: u32,
        access: &str,
    ) -> bool {
        let matches_device = |rule: &LinuxDeviceCgroup| {
            rule.typ().unwrap_or_default() == typ
                && rule.major().is_none_or(|m| m < 0 || m == major as i64)
                && rule.minor().is_none_or(|m| m < 0 || m == minor as i64)
        };
        let covers = |rule: &LinuxDeviceCgroup, bit: char| {
            rule.access().as_deref().is_some_and(|a| a.contains(bit))
        };
        if access.is_empty() {
            for rule in rules.iter().rev() {
                if matches_device(rule)
                    && (rule.allow()
                        || (covers(rule, 'r') && covers(rule, 'w') && covers(rule, 'm')))
                {
                    return rule.allow();
                }
            }
            return default_allow;
        }
        for bit in ['r', 'w', 'm'] {
            if !access.contains(bit) {
                continue;
            }
            let mut allowed = default_allow;
            for rule in rules.iter().rev() {
                if matches_device(rule) && covers(rule, bit) {
                    allowed = rule.allow();
                    break;
                }
            }
            if !allowed {
                return false;
            }
        }
        true
    }

    #[test]
    fn test_devices_per_access_bit_matches_reference() {
        let accesses = ["r", "w", "m", "rw", "rm", "wm", "rwm"];
        let mut universe = Vec::new();
        for major in [Some(8_i64), None] {
            for minor in [Some(0_i64), None] {
                for access in accesses {
                    for allow in [true, false] {
                        universe.push(device_rule(LinuxDeviceType::B, major, minor, access, allow));
                    }
                }
            }
        }
        assert_eq!(universe.len(), 56);

        let requests = [
            (LinuxDeviceType::B, 8_u32, 0_u32),
            (LinuxDeviceType::B, 8, 1),
            (LinuxDeviceType::B, 9, 0),
            (LinuxDeviceType::C, 8, 0),
        ];
        let request_accesses = ["", "r", "w", "m", "rw", "rm", "wm", "rwm"];

        let check = |rules: &[LinuxDeviceCgroup], default_allow: bool| {
            let prog = Program::from_rules(rules, default_allow).unwrap();
            for (typ, major, minor) in requests {
                for access in request_accesses {
                    let expected =
                        reference_allows(rules, default_allow, typ, major, minor, access);
                    let actual = prog.execute(typ, major, minor, access.to_string()).unwrap();
                    assert_eq!(
                        actual, expected as u64,
                        "rules {rules:?}, default_allow {default_allow}, \
                         request {typ:?} {major}:{minor} {access:?}"
                    );
                }
            }
        };

        for default_allow in [true, false] {
            check(&[], default_allow);
        }
        for rule in &universe {
            for default_allow in [true, false] {
                check(std::slice::from_ref(rule), default_allow);
            }
        }
        for first in &universe {
            for second in &universe {
                for default_allow in [true, false] {
                    check(&[first.clone(), second.clone()], default_allow);
                }
            }
        }

        // 3000 random lists of length 3 to 8 over the universe extended with type c
        let mut extended = universe.clone();
        for major in [Some(8_i64), None] {
            for minor in [Some(0_i64), None] {
                for access in accesses {
                    for allow in [true, false] {
                        extended.push(device_rule(LinuxDeviceType::C, major, minor, access, allow));
                    }
                }
            }
        }
        let mut state = 0x243f_6a88_85a3_08d3_u64; // fixed xorshift64 seed
        let mut next_rand = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for _ in 0..3000 {
            let len = 3 + (next_rand() % 6) as usize;
            let rules: Vec<_> = (0..len)
                .map(|_| extended[(next_rand() % extended.len() as u64) as usize].clone())
                .collect();
            for default_allow in [true, false] {
                check(&rules, default_allow);
            }
        }
    }
}
