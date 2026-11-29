//! Deterministic cgroup-v2 and per-process resource-limit plan.
//!
//! This module maps validated policy to kernel control values. It performs no
//! filesystem writes, process creation, privilege changes, or enforcement.

use crate::{ResourceLimits, SandboxProfile, SandboxProfileError};
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CgroupV2Control {
    MemoryMax,
    CpuMax,
    PidsMax,
}

impl CgroupV2Control {
    pub const fn filename(self) -> &'static str {
        match self {
            Self::MemoryMax => "memory.max",
            Self::CpuMax => "cpu.max",
            Self::PidsMax => "pids.max",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CgroupV2Setting {
    pub control: CgroupV2Control,
    /// Exact ASCII value expected by the cgroup-v2 interface.
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessResourceLimits {
    /// Value for RLIMIT_NOFILE; not a cgroup-v2 controller.
    pub open_file_descriptors: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CgroupV2Plan {
    /// Required controllers must be delegated and enabled before applying.
    pub required_controllers: [&'static str; 3],
    /// Settings are emitted in deterministic order.
    pub settings: [CgroupV2Setting; 3],
    pub process_limits: ProcessResourceLimits,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CgroupV2PlanError {
    InvalidSandboxProfile(SandboxProfileError),
    InvalidControlValue,
}

impl fmt::Display for CgroupV2PlanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSandboxProfile(error) => write!(f, "sandbox profile rejected: {error}"),
            Self::InvalidControlValue => write!(f, "resource limit cannot be represented safely"),
        }
    }
}
impl std::error::Error for CgroupV2PlanError {}

impl CgroupV2Plan {
    /// Build a deterministic plan from a policy that passes existing validation.
    /// The returned plan is data only and is not evidence that controls were set.
    pub fn from_profile(profile: &SandboxProfile) -> Result<Self, CgroupV2PlanError> {
        profile
            .validate()
            .map_err(CgroupV2PlanError::InvalidSandboxProfile)?;
        let ResourceLimits {
            memory_bytes,
            cpu_quota_micros,
            cpu_period_micros,
            process_count,
            open_file_descriptors,
        } = &profile.limits;

        let memory = memory_bytes.to_string();
        let cpu = format!("{cpu_quota_micros} {cpu_period_micros}");
        let pids = process_count.to_string();

        if !is_decimal(&memory) || !is_cpu_max(&cpu) || !is_decimal(&pids) {
            return Err(CgroupV2PlanError::InvalidControlValue);
        }

        Ok(Self {
            required_controllers: ["cpu", "memory", "pids"],
            settings: [
                CgroupV2Setting {
                    control: CgroupV2Control::MemoryMax,
                    value: memory,
                },
                CgroupV2Setting {
                    control: CgroupV2Control::CpuMax,
                    value: cpu,
                },
                CgroupV2Setting {
                    control: CgroupV2Control::PidsMax,
                    value: pids,
                },
            ],
            process_limits: ProcessResourceLimits {
                open_file_descriptors: *open_file_descriptors,
            },
        })
    }

    pub const fn grants_execution_authorization(&self) -> bool {
        false
    }
}

fn is_decimal(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit())
}

fn is_cpu_max(value: &str) -> bool {
    let mut parts = value.split(' ');
    let quota = parts.next().unwrap_or_default();
    let period = parts.next().unwrap_or_default();
    parts.next().is_none() && is_decimal(quota) && is_decimal(period)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{FilesystemAccess, HostEnvironmentMode, NetworkMode, SANDBOX_POLICY_VERSION};

    fn profile() -> SandboxProfile {
        SandboxProfile {
            version: SANDBOX_POLICY_VERSION,
            network: NetworkMode::None,
            environment: HostEnvironmentMode::EmptyAllowlist,
            filesystem: vec![
                FilesystemAccess::PrivateAppData,
                FilesystemAccess::ReadOnlyRuntime,
            ],
            limits: ResourceLimits {
                memory_bytes: 536_870_912,
                cpu_quota_micros: 50_000,
                cpu_period_micros: 100_000,
                process_count: 48,
                open_file_descriptors: 512,
            },
            app_data_directory: "/var/lib/nexa/apps/test".into(),
            runtime_directory: "/usr/lib/nexa/runtime/wine".into(),
        }
    }

    #[test]
    fn maps_profile_to_exact_cgroup_v2_controls() {
        let plan = CgroupV2Plan::from_profile(&profile()).unwrap();
        assert_eq!(plan.required_controllers, ["cpu", "memory", "pids"]);
        assert_eq!(plan.settings[0].control.filename(), "memory.max");
        assert_eq!(plan.settings[0].value, "536870912");
        assert_eq!(plan.settings[1].control.filename(), "cpu.max");
        assert_eq!(plan.settings[1].value, "50000 100000");
        assert_eq!(plan.settings[2].control.filename(), "pids.max");
        assert_eq!(plan.settings[2].value, "48");
        assert_eq!(plan.process_limits.open_file_descriptors, 512);
    }

    #[test]
    fn rejects_invalid_profiles_before_emitting_kernel_values() {
        let mut invalid = profile();
        invalid.limits.memory_bytes = 0;
        assert!(matches!(
            CgroupV2Plan::from_profile(&invalid),
            Err(CgroupV2PlanError::InvalidSandboxProfile(
                SandboxProfileError::InvalidResourceLimit("memory_bytes")
            ))
        ));
    }

    #[test]
    fn plan_never_authorizes_execution() {
        assert!(!CgroupV2Plan::from_profile(&profile())
            .unwrap()
            .grants_execution_authorization());
    }

    #[test]
    fn rejects_non_decimal_control_values() {
        assert!(!is_decimal(""));
        assert!(!is_decimal("12\n"));
        assert!(!is_decimal("-1"));
        assert!(!is_cpu_max("1000"));
        assert!(!is_cpu_max("1 2 3"));
        assert!(is_cpu_max("50000 100000"));
    }
}
