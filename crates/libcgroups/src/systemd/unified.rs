use std::collections::HashMap;
use std::num::ParseIntError;

use super::controller::Controller;
use super::cpuset::{self, BitmaskError, to_bitmask};
use super::dbus_native::serialize::Variant;
use super::{cpu, io, memory, pids};
use crate::common::ControllerOpt;

// The systemd version each property first appeared in, as in runc.
const CPU_WEIGHT_IDLE_MIN_VERSION: u32 = 252;
const MEMORY_ZSWAP_MAX_MIN_VERSION: u32 = 253;
const MEMORY_ZSWAP_WRITEBACK_MIN_VERSION: u32 = 256;
const OOM_POLICY_MIN_VERSION: u32 = 253;

pub const MEMORY_OOM_GROUP: &str = "memory.oom.group";
pub const OOM_POLICY: &str = "OOMPolicy";

#[derive(thiserror::Error, Debug)]
pub enum SystemdUnifiedError {
    #[error("failed to parse cpu weight {value}: {err}")]
    CpuWeight { err: ParseIntError, value: String },
    #[error("invalid format for cpu.max: {0}")]
    CpuMax(String),
    #[error("failed to to parse cpu quota {value}: {err}")]
    CpuQuota { err: ParseIntError, value: String },
    #[error("failed to to parse cpu period {value}: {err}")]
    CpuPeriod { err: ParseIntError, value: String },
    #[error("cpu period must not be 0: {0}")]
    CpuPeriodZero(String),
    #[error("setting {0} requires systemd version greater than 243")]
    OldSystemd(String),
    #[error("invalid value for cpuset.cpus {0}")]
    CpuSetCpu(BitmaskError),
    #[error("failed to parse {name} {value}: {err}")]
    Memory {
        err: ParseIntError,
        name: String,
        value: String,
    },
    #[error("invalid value for memory.zswap.writeback, expected 0 or 1: {0}")]
    MemoryZswapWriteback(String),
    #[error("invalid value for memory.oom.group, expected 0 or 1: {0}")]
    MemoryOomGroup(String),
    #[error("failed to to parse pids.max {value}: {err}")]
    PidsMax { err: ParseIntError, value: String },
    #[error("unified resource {filename} must be a file name (no slashes)")]
    InvalidFilename { filename: String },
    #[error("unified resource {filename} must be in the form CONTROLLER.PARAMETER")]
    InvalidFormat { filename: String },
}

pub struct Unified {}

impl Controller for Unified {
    type Error = SystemdUnifiedError;

    fn apply(
        options: &ControllerOpt,
        systemd_version: u32,
        properties: &mut HashMap<&str, Variant>,
    ) -> Result<(), Self::Error> {
        if let Some(unified) = options.resources.unified() {
            tracing::debug!("applying unified resource restrictions");
            Self::apply(unified, systemd_version, properties)?;
        }

        Ok(())
    }
}

impl Unified {
    fn apply(
        unified: &HashMap<String, String>,
        systemd_version: u32,
        properties: &mut HashMap<&str, Variant>,
    ) -> Result<(), SystemdUnifiedError> {
        // systemd has no property for cpu.idle itself; a CPUWeight of 0 makes it set cpu.idle
        // to 1. There is no value that sets it to 0, so only 1 is sent.
        let cpu_idle = systemd_version >= CPU_WEIGHT_IDLE_MIN_VERSION
            && unified
                .get("cpu.idle")
                .is_some_and(|idle| idle.trim() == "1");

        // io.bfq.weight and io.weight both map to IOWeight. Which of them sets it is decided
        // here, because the order of the keys in the map is random.
        let bfq_io_weight = unified
            .get("io.bfq.weight")
            .and_then(|weight| Self::bfq_io_weight(weight, systemd_version));

        for (key, value) in unified {
            if key.contains('/') {
                return Err(SystemdUnifiedError::InvalidFilename {
                    filename: key.into(),
                });
            }
            if !key.contains('.') || key.starts_with('.') {
                return Err(SystemdUnifiedError::InvalidFormat {
                    filename: key.into(),
                });
            }
            match key.as_str() {
                "cpu.idle" => {
                    if cpu_idle {
                        properties.insert(cpu::CPU_WEIGHT, Variant::U64(0));
                    }
                }
                "cpu.weight" => {
                    if cpu_idle {
                        // both keys map to CPUWeight, and cpu.idle takes it
                        tracing::warn!(
                            "cannot apply both cpu.weight and cpu.idle to systemd, ignoring cpu.weight"
                        );
                        continue;
                    }

                    // already a cgroup v2 weight, unlike the cgroup v1 shares in resources.cpu
                    let weight =
                        value
                            .parse::<u64>()
                            .map_err(|err| SystemdUnifiedError::CpuWeight {
                                err,
                                value: value.into(),
                            })?;
                    properties.insert(cpu::CPU_WEIGHT, Variant::U64(weight));
                }
                "cpu.max" => {
                    let parts: Vec<&str> = value.split_whitespace().collect();
                    if parts.is_empty() || parts.len() > 2 {
                        return Err(SystemdUnifiedError::CpuMax(value.into()));
                    }

                    let mut period = 100_000;
                    if parts.len() == 2 {
                        period = parts[1].parse::<u64>().map_err(|err| {
                            SystemdUnifiedError::CpuPeriod {
                                err,
                                value: parts[1].into(),
                            }
                        })?;
                        if period == 0 {
                            return Err(SystemdUnifiedError::CpuPeriodZero(value.into()));
                        }
                        properties.insert(cpu::CPU_PERIOD, Variant::U64(period));
                    }

                    // systemd takes the quota as microseconds per second of cpu time
                    let quota = match parts[0] {
                        "max" => u64::MAX,
                        quota => {
                            quota
                                .parse::<u64>()
                                .map_err(|err| SystemdUnifiedError::CpuQuota {
                                    err,
                                    value: quota.into(),
                                })?
                                .saturating_mul(cpu::MICROSECS_PER_SEC)
                                / period
                        }
                    };
                    properties.insert(cpu::CPU_QUOTA, Variant::U64(quota));
                }
                cpuset @ ("cpuset.cpus" | "cpuset.mems") => {
                    if systemd_version <= 243 {
                        return Err(SystemdUnifiedError::OldSystemd(cpuset.into()));
                    }

                    let bitmask: Vec<u64> = to_bitmask(value)
                        .map_err(SystemdUnifiedError::CpuSetCpu)?
                        .into_iter()
                        .map(|v| v as u64)
                        .collect();

                    let systemd_cpuset = match cpuset {
                        "cpuset.cpus" => cpuset::ALLOWED_CPUS,
                        "cpuset.mems" => cpuset::ALLOWED_NODES,
                        file_name => unreachable!("{} was not matched", file_name),
                    };

                    properties.insert(systemd_cpuset, Variant::ArrayU64(bitmask));
                }
                memory @ ("memory.min" | "memory.low" | "memory.high" | "memory.max"
                | "memory.swap.max" | "memory.zswap.max") => {
                    // A value systemd cannot hold as a property is rejected rather than only
                    // written to cgroupfs, where systemd would reset it the next time it
                    // applies the unit's properties. The kernel allows whitespace around it.
                    let value = match value.trim() {
                        "max" => u64::MAX,
                        value => {
                            value
                                .parse::<u64>()
                                .map_err(|err| SystemdUnifiedError::Memory {
                                    err,
                                    name: memory.into(),
                                    value: value.into(),
                                })?
                        }
                    };
                    let systemd_memory = match memory {
                        "memory.min" => memory::MEMORY_MIN,
                        "memory.low" => memory::MEMORY_LOW,
                        "memory.high" => memory::MEMORY_HIGH,
                        "memory.max" => memory::MEMORY_MAX,
                        "memory.swap.max" => memory::MEMORY_SWAP,
                        "memory.zswap.max" => memory::MEMORY_ZSWAP_MAX,
                        file_name => unreachable!("{} was not matched", file_name),
                    };
                    if memory == "memory.zswap.max"
                        && systemd_version < MEMORY_ZSWAP_MAX_MIN_VERSION
                    {
                        tracing::debug!(
                            "systemd {systemd_version} does not support {systemd_memory}"
                        );
                        continue;
                    }
                    properties.insert(systemd_memory, Variant::U64(value));
                }
                "memory.zswap.writeback" => {
                    let writeback = match value.trim() {
                        "0" => false,
                        "1" => true,
                        _ => return Err(SystemdUnifiedError::MemoryZswapWriteback(value.into())),
                    };
                    if systemd_version < MEMORY_ZSWAP_WRITEBACK_MIN_VERSION {
                        tracing::debug!(
                            "systemd {systemd_version} does not support {}",
                            memory::MEMORY_ZSWAP_WRITEBACK
                        );
                        continue;
                    }
                    properties.insert(memory::MEMORY_ZSWAP_WRITEBACK, Variant::Bool(writeback));
                }
                "pids.max" => {
                    let pids =
                        match value.trim() {
                            "max" => u64::MAX,
                            value => value.parse::<i64>().map_err(|err| {
                                SystemdUnifiedError::PidsMax {
                                    err,
                                    value: value.into(),
                                }
                            })? as u64,
                        };
                    properties.insert(pids::TASKS_MAX, Variant::U64(pids));
                }
                "io.bfq.weight" => {
                    if let Some(io_weight) = bfq_io_weight {
                        properties.insert(io::IO_WEIGHT, Variant::U64(io_weight));
                    }
                }
                "io.weight" => {
                    if bfq_io_weight.is_some() {
                        tracing::warn!(
                            "cannot apply both io.weight and io.bfq.weight to systemd, ignoring io.weight"
                        );
                        continue;
                    }

                    // Already in the scale of IOWeight, unlike io.bfq.weight, and systemd writes
                    // it to io.weight unchanged. It also derives io.bfq.weight from it.
                    match Self::default_io_weight(value) {
                        Some(weight) => {
                            properties.insert(io::IO_WEIGHT, Variant::U64(weight));
                        }
                        None => tracing::debug!(
                            "io.weight value {value:?} has no default weight in [1, 10000], \
                             only writing it to cgroupfs"
                        ),
                    }
                }
                // sent as OOMPolicy when the unit was created, systemd refuses it here
                MEMORY_OOM_GROUP => {}

                // the systemd manager writes every unified key to cgroupfs after setting the
                // properties, so a key with no property still takes effect
                unknown => tracing::debug!("no systemd property for {}", unknown),
            }
        }

        Ok(())
    }

    /// Returns the IOWeight that stands for a unified io.bfq.weight value.
    ///
    /// A plain BFQ weight maps to IOWeight, so systemd writes io.bfq.weight itself and the
    /// value survives the next time systemd applies the unit. The other forms of the file
    /// ("default N", per-device lines) have no pre-image here and are left to the cgroupfs
    /// write of the manager.
    fn bfq_io_weight(value: &str, systemd_version: u32) -> Option<u64> {
        let weight = match value.trim().parse::<u16>() {
            Ok(weight) if (1..=1000).contains(&weight) => weight,
            _ => {
                tracing::debug!(
                    "io.bfq.weight value {value:?} is not a plain weight in [1, 1000], \
                     only writing it to cgroupfs"
                );
                return None;
            }
        };

        let io_weight = io::bfq_weight_to_io_weight(weight, systemd_version);
        if io_weight.is_none() {
            tracing::debug!(
                "systemd {systemd_version} predates 243, before systemd derives io.bfq.weight from {}; \
                 leaving io.bfq.weight to the cgroupfs write",
                io::IO_WEIGHT
            );
        }
        io_weight
    }

    /// Returns the default weight that a unified io.weight value sets, if any.
    ///
    /// The kernel takes it as "N" or "default N", and a value can also have per-device lines
    /// ("MAJ:MIN N"). Those are left to the cgroupfs write of the manager; systemd only
    /// writes the default weight, so it does not reset them. Each line is written on its own,
    /// so the last default weight is the one that stays.
    fn default_io_weight(value: &str) -> Option<u64> {
        value
            .lines()
            .filter_map(|line| {
                let line = line.trim();
                line.strip_prefix("default")
                    .unwrap_or(line)
                    .trim_start()
                    .parse::<u64>()
                    .ok()
            })
            .rfind(|weight| (1..=10000).contains(weight))
    }

    /// Returns the OOMPolicy that stands for a unified memory.oom.group value, as in runc.
    ///
    /// systemd does not allow changing OOMPolicy on a running unit, so this cannot be one
    /// of the properties `apply` sets. The manager sends it when it creates the unit.
    pub(super) fn oom_policy(
        oom_group: &str,
        systemd_version: u32,
    ) -> Result<Option<&'static str>, SystemdUnifiedError> {
        let policy = match oom_group.trim().parse::<u64>() {
            Ok(0) => "continue",
            Ok(1) => "kill",
            _ => return Err(SystemdUnifiedError::MemoryOomGroup(oom_group.into())),
        };
        if systemd_version < OOM_POLICY_MIN_VERSION {
            tracing::debug!("systemd {systemd_version} does not support {OOM_POLICY} for scopes");
            return Ok(None);
        }

        Ok(Some(policy))
    }
}

#[cfg(test)]
mod tests {
    use anyhow::{Context, Result};

    use super::super::dbus_native::serialize::DbusSerialize;
    use super::*;
    use crate::recast;

    #[test]
    fn test_oom_policy() -> Result<()> {
        for (value, systemd_version, expected) in [
            ("0", 253, Some("continue")),
            ("1", 253, Some("kill")),
            ("1\n", 262, Some("kill")),
            ("01", 262, Some("kill")),
            // OOMPolicy is only accepted for scopes since systemd 253
            ("0", 252, None),
            ("1", 252, None),
        ] {
            assert_eq!(
                Unified::oom_policy(value, systemd_version)?,
                expected,
                "memory.oom.group {value:?} with systemd {systemd_version}"
            );
        }

        Ok(())
    }

    #[test]
    fn test_oom_policy_rejects_invalid_values() {
        // checked before the systemd version, as for the other memory keys
        for (value, systemd_version) in [("2", 253), ("", 253), ("kill", 253), ("2", 252)] {
            assert!(
                matches!(
                    Unified::oom_policy(value, systemd_version),
                    Err(SystemdUnifiedError::MemoryOomGroup(_))
                ),
                "memory.oom.group {value:?} with systemd {systemd_version}"
            );
        }
    }

    #[test]
    fn test_set() -> Result<()> {
        // arrange
        let unified: HashMap<String, String> = [
            ("cpu.weight", "42"),
            ("cpuset.cpus", "0-3"),
            ("cpuset.mems", "0-3"),
            ("memory.min", "100000"),
            ("memory.low", "200000"),
            ("memory.high", "300000"),
            ("memory.max", "400000"),
            ("pids.max", "100"),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect();

        let mut expected: HashMap<&str, Variant> = HashMap::new();
        expected.insert(cpu::CPU_WEIGHT, Variant::U64(42));
        expected.insert(cpuset::ALLOWED_CPUS, Variant::ArrayU64(vec![15u64]));
        expected.insert(cpuset::ALLOWED_NODES, Variant::ArrayU64(vec![15u64]));
        expected.insert(memory::MEMORY_MIN, Variant::U64(100000u64));
        expected.insert(memory::MEMORY_LOW, Variant::U64(200000u64));
        expected.insert(memory::MEMORY_HIGH, Variant::U64(300000u64));
        expected.insert(memory::MEMORY_MAX, Variant::U64(400000u64));
        expected.insert(pids::TASKS_MAX, Variant::U64(100u64));

        // act
        let mut actual: HashMap<&str, Variant> = HashMap::new();
        Unified::apply(&unified, 245, &mut actual).context("apply unified")?;

        // assert
        for (setting, value) in expected {
            assert!(actual.contains_key(setting));
            let mut value_buf = Vec::new();
            let mut actual_buf = Vec::new();
            value.serialize(&mut value_buf);
            actual[setting].serialize(&mut actual_buf);
            assert_eq!(value_buf, actual_buf, "{setting}");
        }

        Ok(())
    }

    #[test]
    fn test_cpu_max_quota_and_period() -> Result<()> {
        // arrange
        let unified: HashMap<String, String> = [("cpu.max", "500000 250000")]
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
            .collect();
        let mut actual: HashMap<&str, Variant> = HashMap::new();

        // act
        Unified::apply(&unified, 245, &mut actual).context("apply unified")?;

        // assert
        assert!(actual.contains_key(cpu::CPU_PERIOD));
        assert!(actual.contains_key(cpu::CPU_QUOTA));

        let cpu_period = &actual[cpu::CPU_PERIOD];
        let cpu_quota = &actual[cpu::CPU_QUOTA];
        assert_eq!(recast!(cpu_period, Variant)?, Variant::U64(250000));
        assert_eq!(recast!(cpu_quota, Variant)?, Variant::U64(2_000_000));

        Ok(())
    }

    #[test]
    fn test_cpu_max_quota_only() -> Result<()> {
        // arrange
        let unified: HashMap<String, String> = [("cpu.max", "500000")]
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
            .collect();
        let mut actual: HashMap<&str, Variant> = HashMap::new();

        // act
        Unified::apply(&unified, 245, &mut actual).context("apply unified")?;

        // assert
        assert!(!actual.contains_key(cpu::CPU_PERIOD));
        assert!(actual.contains_key(cpu::CPU_QUOTA));

        let cpu_quota = &actual[cpu::CPU_QUOTA];
        assert_eq!(recast!(cpu_quota, Variant)?, Variant::U64(5_000_000));

        Ok(())
    }

    #[test]
    fn test_max_values() -> Result<()> {
        // arrange
        let unified: HashMap<String, String> = [
            ("cpu.max", "max 100000"),
            ("memory.min", "max"),
            ("memory.low", "max"),
            ("memory.high", "max"),
            ("memory.max", "max"),
            ("pids.max", "max"),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect();
        let mut actual: HashMap<&str, Variant> = HashMap::new();

        // act
        Unified::apply(&unified, 245, &mut actual).context("apply unified")?;

        // assert
        for setting in [
            cpu::CPU_QUOTA,
            memory::MEMORY_MIN,
            memory::MEMORY_LOW,
            memory::MEMORY_HIGH,
            memory::MEMORY_MAX,
            pids::TASKS_MAX,
        ] {
            let value = &actual[setting];
            assert_eq!(
                recast!(value, Variant)?,
                Variant::U64(u64::MAX),
                "{setting}"
            );
        }
        let cpu_period = &actual[cpu::CPU_PERIOD];
        assert_eq!(recast!(cpu_period, Variant)?, Variant::U64(100_000));

        Ok(())
    }

    #[test]
    fn test_cpu_max_zero_period_returns_error() {
        // arrange
        let unified: HashMap<String, String> = [("cpu.max", "50000 0")]
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
            .collect();
        let mut actual: HashMap<&str, Variant> = HashMap::new();

        // act
        let result = Unified::apply(&unified, 245, &mut actual);

        // assert
        assert!(matches!(result, Err(SystemdUnifiedError::CpuPeriodZero(_))));
    }

    fn unified_map(values: &[(&str, &str)]) -> HashMap<String, String> {
        values
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn test_memory_swap_max() -> Result<()> {
        for (value, expected) in [("104857600", 104_857_600), ("max", u64::MAX)] {
            // arrange
            let unified = unified_map(&[("memory.swap.max", value)]);
            let mut actual: HashMap<&str, Variant> = HashMap::new();

            // act
            Unified::apply(&unified, 245, &mut actual).context("apply unified")?;

            // assert
            let swap = &actual[memory::MEMORY_SWAP];
            assert_eq!(recast!(swap, Variant)?, Variant::U64(expected), "{value}");
        }

        Ok(())
    }

    #[test]
    fn test_memory_values_with_whitespace() -> Result<()> {
        // arrange: as read from a cgroup file, with the trailing newline
        let unified = unified_map(&[
            ("memory.max", "104857600\n"),
            ("memory.swap.max", " 104857600\n"),
            ("memory.zswap.max", "max\n"),
            ("memory.zswap.writeback", "0\n"),
        ]);
        let mut actual: HashMap<&str, Variant> = HashMap::new();

        // act
        Unified::apply(&unified, MEMORY_ZSWAP_WRITEBACK_MIN_VERSION, &mut actual)
            .context("apply unified")?;

        // assert
        for (setting, expected) in [
            (memory::MEMORY_MAX, Variant::U64(104_857_600)),
            (memory::MEMORY_SWAP, Variant::U64(104_857_600)),
            (memory::MEMORY_ZSWAP_MAX, Variant::U64(u64::MAX)),
            (memory::MEMORY_ZSWAP_WRITEBACK, Variant::Bool(false)),
        ] {
            let value = &actual[setting];
            assert_eq!(recast!(value, Variant)?, expected, "{setting}");
        }

        Ok(())
    }

    #[test]
    fn test_memory_values_without_property_return_error() {
        // the kernel takes these, but systemd would reset a value it holds no property for;
        // they fail on a systemd too old for the property as well
        for (key, value) in [
            ("memory.swap.max", "100M"),
            ("memory.zswap.max", "0x3200000"),
            ("memory.zswap.writeback", "01"),
        ] {
            for systemd_version in [
                MEMORY_ZSWAP_MAX_MIN_VERSION - 1,
                MEMORY_ZSWAP_WRITEBACK_MIN_VERSION,
            ] {
                // arrange
                let unified = unified_map(&[(key, value)]);
                let mut actual: HashMap<&str, Variant> = HashMap::new();

                // act
                let result = Unified::apply(&unified, systemd_version, &mut actual);

                // assert
                assert!(
                    matches!(
                        result,
                        Err(SystemdUnifiedError::Memory { .. }
                            | SystemdUnifiedError::MemoryZswapWriteback(_))
                    ),
                    "{key}={value} on systemd {systemd_version}: {result:?}"
                );
            }
        }
    }

    #[test]
    fn test_memory_zswap_max() -> Result<()> {
        for (value, expected) in [("52428800", 52_428_800), ("max", u64::MAX)] {
            // arrange
            let unified = unified_map(&[("memory.zswap.max", value)]);
            let mut actual: HashMap<&str, Variant> = HashMap::new();

            // act
            Unified::apply(&unified, MEMORY_ZSWAP_MAX_MIN_VERSION, &mut actual)
                .context("apply unified")?;

            // assert
            let zswap = &actual[memory::MEMORY_ZSWAP_MAX];
            assert_eq!(recast!(zswap, Variant)?, Variant::U64(expected), "{value}");
        }

        Ok(())
    }

    #[test]
    fn test_memory_zswap_max_needs_systemd_253() -> Result<()> {
        // arrange
        let unified = unified_map(&[("memory.zswap.max", "52428800")]);
        let mut actual: HashMap<&str, Variant> = HashMap::new();

        // act
        Unified::apply(&unified, MEMORY_ZSWAP_MAX_MIN_VERSION - 1, &mut actual)
            .context("apply unified")?;

        // assert
        assert!(actual.is_empty());
        Ok(())
    }

    #[test]
    fn test_memory_zswap_writeback() -> Result<()> {
        for (value, expected) in [("0", false), ("1", true)] {
            // arrange
            let unified = unified_map(&[("memory.zswap.writeback", value)]);
            let mut actual: HashMap<&str, Variant> = HashMap::new();

            // act
            Unified::apply(&unified, MEMORY_ZSWAP_WRITEBACK_MIN_VERSION, &mut actual)
                .context("apply unified")?;

            // assert
            let writeback = &actual[memory::MEMORY_ZSWAP_WRITEBACK];
            assert_eq!(
                recast!(writeback, Variant)?,
                Variant::Bool(expected),
                "{value}"
            );
        }

        Ok(())
    }

    #[test]
    fn test_memory_zswap_writeback_needs_systemd_256() -> Result<()> {
        // arrange
        let unified = unified_map(&[("memory.zswap.writeback", "0")]);
        let mut actual: HashMap<&str, Variant> = HashMap::new();

        // act
        Unified::apply(
            &unified,
            MEMORY_ZSWAP_WRITEBACK_MIN_VERSION - 1,
            &mut actual,
        )
        .context("apply unified")?;

        // assert
        assert!(actual.is_empty());
        Ok(())
    }

    #[test]
    fn test_cpu_idle_sets_cpu_weight_to_zero() -> Result<()> {
        // arrange: with or without cpu.weight, which maps to the same property
        for unified in [
            unified_map(&[("cpu.idle", "1")]),
            unified_map(&[("cpu.idle", "1"), ("cpu.weight", "42")]),
        ] {
            let mut actual: HashMap<&str, Variant> = HashMap::new();

            // act
            Unified::apply(&unified, CPU_WEIGHT_IDLE_MIN_VERSION, &mut actual)
                .context("apply unified")?;

            // assert
            let weight = &actual[cpu::CPU_WEIGHT];
            assert_eq!(recast!(weight, Variant)?, Variant::U64(0), "{unified:?}");
        }

        Ok(())
    }

    #[test]
    fn test_cpu_idle_without_property_keeps_cpu_weight() -> Result<()> {
        // arrange: cpu.idle 0 has no property, and neither has cpu.idle 1 before systemd 252
        for (idle, systemd_version) in [
            ("0", CPU_WEIGHT_IDLE_MIN_VERSION),
            ("1", CPU_WEIGHT_IDLE_MIN_VERSION - 1),
        ] {
            let unified = unified_map(&[("cpu.idle", idle), ("cpu.weight", "42")]);
            let mut actual: HashMap<&str, Variant> = HashMap::new();

            // act
            Unified::apply(&unified, systemd_version, &mut actual).context("apply unified")?;

            // assert
            let weight = &actual[cpu::CPU_WEIGHT];
            assert_eq!(
                recast!(weight, Variant)?,
                Variant::U64(42),
                "cpu.idle {idle} on systemd {systemd_version}"
            );
        }

        Ok(())
    }

    #[test]
    fn test_key_without_property_is_skipped() -> Result<()> {
        // arrange: these are written to cgroupfs by the manager, not set as properties
        let unified: HashMap<String, String> = [
            ("io.max", "259:0 riops=333 wiops=444"),
            ("memory.oom.group", "1"),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect();
        let mut actual: HashMap<&str, Variant> = HashMap::new();

        // act
        Unified::apply(&unified, 245, &mut actual).context("apply unified")?;

        // assert
        assert!(actual.is_empty());
        Ok(())
    }

    #[test]
    fn test_io_bfq_weight_maps_to_io_weight() -> Result<()> {
        // the value is a BFQ weight, so it is sent as the version-specific pre-image of
        // systemd's scaling
        for (version, value, expected) in [
            (250u32, "1", 1u64),
            (250, "100", 100),
            (250, "101", 111),
            (250, "500", 4500),
            (250, "1000", 10000),
            (248, "500", 4500),
            (245, "500", 500),
        ] {
            // arrange
            let unified = unified_map(&[("io.bfq.weight", value)]);
            let mut actual: HashMap<&str, Variant> = HashMap::new();

            // act
            Unified::apply(&unified, version, &mut actual).context("apply unified")?;

            // assert
            let io_weight = &actual[io::IO_WEIGHT];
            assert_eq!(
                recast!(io_weight, Variant)?,
                Variant::U64(expected),
                "{value} on systemd {version}"
            );
        }

        Ok(())
    }

    #[test]
    fn test_io_bfq_weight_not_a_plain_weight_is_left_to_cgroupfs() -> Result<()> {
        // "default N" and per-device forms have no pre-image, and neither do values outside
        // the range of the file; the manager still writes them to cgroupfs
        for value in [
            "default 500",
            "8:0 200",
            "default 100 8:0 200",
            "0",
            "1001",
            "x",
        ] {
            // arrange
            let unified = unified_map(&[("io.bfq.weight", value)]);
            let mut actual: HashMap<&str, Variant> = HashMap::new();

            // act
            Unified::apply(&unified, 245, &mut actual).context("apply unified")?;

            // assert
            assert!(actual.is_empty(), "{value}");
        }

        Ok(())
    }

    #[test]
    fn test_io_weight_is_not_converted() -> Result<()> {
        // io.weight and IOWeight have the same scale, on every systemd version
        for (version, value, expected) in [
            (242u32, "500", 500u64),
            (245, "500", 500),
            (250, "1", 1),
            (250, "100", 100),
            (250, "500", 500),
            (250, "10000", 10000),
            (250, "500\n", 500),
            // the form the kernel prints
            (250, "default 500", 500),
            (250, "default 500\n", 500),
            // only the default weight maps to IOWeight, wherever it is
            (250, "default 500\n8:0 200", 500),
            (250, "8:0 200\ndefault 500\n", 500),
            // each line is a write of its own, so the last one stays
            (250, "default 200\ndefault 500", 500),
        ] {
            // arrange
            let unified = unified_map(&[("io.weight", value)]);
            let mut actual: HashMap<&str, Variant> = HashMap::new();

            // act
            Unified::apply(&unified, version, &mut actual).context("apply unified")?;

            // assert
            assert_eq!(
                actual.get(io::IO_WEIGHT),
                Some(&Variant::U64(expected)),
                "{value:?} on systemd {version}"
            );
        }

        Ok(())
    }

    #[test]
    fn test_io_weight_without_default_weight_is_left_to_cgroupfs() -> Result<()> {
        // the kernel rejects all of these but the per-device weight, and the cgroupfs write
        // of the manager returns that error
        for value in ["8:0 200", "0", "10001", "default 0", "default", "x"] {
            // arrange
            let unified = unified_map(&[("io.weight", value)]);
            let mut actual: HashMap<&str, Variant> = HashMap::new();

            // act
            Unified::apply(&unified, 250, &mut actual).context("apply unified")?;

            // assert
            assert!(actual.is_empty(), "{value:?}");
        }

        Ok(())
    }

    #[test]
    fn test_io_weight_replaces_block_io_weight() -> Result<()> {
        // arrange: the io controller runs first and has set IOWeight from blockIO.weight 500
        let unified = unified_map(&[("io.weight", "200")]);
        let mut actual: HashMap<&str, Variant> =
            HashMap::from([(io::IO_WEIGHT, Variant::U64(4500))]);

        // act
        Unified::apply(&unified, 250, &mut actual).context("apply unified")?;

        // assert
        assert_eq!(actual.get(io::IO_WEIGHT), Some(&Variant::U64(200)));
        Ok(())
    }

    #[test]
    fn test_io_bfq_weight_takes_precedence_over_io_weight() -> Result<()> {
        for (version, bfq_weight, expected) in [
            (250u32, "500", 4500u64),
            // these io.bfq.weight values send no IOWeight, which leaves it to io.weight
            (250, "default 500", 200),
            (250, "8:0 500", 200),
            (242, "500", 200),
        ] {
            // the order of the keys differs between two maps, and must not matter
            for _ in 0..32 {
                // arrange
                let unified = unified_map(&[("io.weight", "200"), ("io.bfq.weight", bfq_weight)]);
                let mut actual: HashMap<&str, Variant> = HashMap::new();

                // act
                Unified::apply(&unified, version, &mut actual).context("apply unified")?;

                // assert
                assert_eq!(
                    actual.get(io::IO_WEIGHT),
                    Some(&Variant::U64(expected)),
                    "io.bfq.weight {bfq_weight:?} on systemd {version}"
                );
            }
        }

        Ok(())
    }

    #[test]
    fn test_key_with_slash_returns_error() {
        let unified: HashMap<String, String> = [("/memory/max", "100000")]
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
            .collect();
        let mut actual: HashMap<&str, Variant> = HashMap::new();

        let result = Unified::apply(&unified, 245, &mut actual);

        assert!(matches!(
            result,
            Err(SystemdUnifiedError::InvalidFilename { .. })
        ));
        assert!(actual.is_empty());
    }

    #[test]
    fn test_key_without_dot_returns_error() {
        // arrange
        let unified: HashMap<String, String> = [("foo", "100000")]
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
            .collect();
        let mut actual: HashMap<&str, Variant> = HashMap::new();

        // act
        let result = Unified::apply(&unified, 245, &mut actual);

        // assert
        assert!(matches!(
            result,
            Err(SystemdUnifiedError::InvalidFormat { .. })
        ));
        assert!(actual.is_empty());
    }

    #[test]
    fn test_key_starting_with_dot_returns_error() {
        // arrange
        let unified: HashMap<String, String> = [(".max", "100000")]
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
            .collect();
        let mut actual: HashMap<&str, Variant> = HashMap::new();

        // act
        let result = Unified::apply(&unified, 245, &mut actual);

        // assert
        assert!(matches!(
            result,
            Err(SystemdUnifiedError::InvalidFormat { .. })
        ));
        assert!(actual.is_empty());
    }
}
