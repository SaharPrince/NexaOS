//! Aggregate resource admission for concurrent compatibility applications.
//!
//! This is an in-memory admission model. It does not reserve kernel resources
//! or enforce limits; the supervisor must apply cgroup and per-process controls.

use crate::broker_policy::AppId;
use crate::sandbox_policy::{ResourceLimits, SandboxProfile, SandboxProfileError};
use std::collections::BTreeMap;
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResourceBudgetLimits {
    pub memory_bytes: u64,
    pub cpu_milli_cores: u64,
    pub process_count: u64,
    pub open_file_descriptors: u64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ResourceBudgetUsage {
    pub memory_bytes: u64,
    pub cpu_milli_cores: u64,
    pub process_count: u64,
    pub open_file_descriptors: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResourceReservation {
    pub memory_bytes: u64,
    /// Rounded upward so fractional CPU reservations are never undercounted.
    pub cpu_milli_cores: u64,
    pub process_count: u64,
    pub open_file_descriptors: u64,
}

impl ResourceReservation {
    pub fn from_profile(profile: &SandboxProfile) -> Result<Self, ResourceBudgetError> {
        profile
            .validate()
            .map_err(ResourceBudgetError::InvalidProfile)?;
        let limits: &ResourceLimits = &profile.limits;
        let scaled = u128::from(limits.cpu_quota_micros) * 1_000;
        let period = u128::from(limits.cpu_period_micros);
        let cpu_milli_cores = scaled
            .checked_add(period - 1)
            .ok_or(ResourceBudgetError::ArithmeticOverflow)?
            / period;
        let cpu_milli_cores =
            u64::try_from(cpu_milli_cores).map_err(|_| ResourceBudgetError::ArithmeticOverflow)?;
        Ok(Self {
            memory_bytes: limits.memory_bytes,
            cpu_milli_cores,
            process_count: u64::from(limits.process_count),
            open_file_descriptors: u64::from(limits.open_file_descriptors),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResourceDimension {
    Memory,
    Cpu,
    Processes,
    FileDescriptors,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResourceBudgetError {
    InvalidProfile(SandboxProfileError),
    ArithmeticOverflow,
    BudgetExceeded(ResourceDimension),
}
impl fmt::Display for ResourceBudgetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidProfile(error) => write!(f, "resource profile rejected: {error}"),
            Self::ArithmeticOverflow => f.write_str("aggregate resource accounting overflowed"),
            Self::BudgetExceeded(dimension) => {
                write!(f, "aggregate resource budget exceeded: {dimension:?}")
            }
        }
    }
}
impl std::error::Error for ResourceBudgetError {}

#[derive(Debug, Clone)]
pub struct ResourceBudget {
    limits: ResourceBudgetLimits,
    reservations: BTreeMap<AppId, ResourceReservation>,
    usage: ResourceBudgetUsage,
}

impl ResourceBudget {
    pub fn new(limits: ResourceBudgetLimits) -> Self {
        Self {
            limits,
            reservations: BTreeMap::new(),
            usage: ResourceBudgetUsage::default(),
        }
    }
    pub fn limits(&self) -> ResourceBudgetLimits {
        self.limits
    }
    pub fn usage(&self) -> ResourceBudgetUsage {
        self.usage
    }
    pub fn reservation_for(&self, app: &AppId) -> Option<ResourceReservation> {
        self.reservations.get(app).copied()
    }

    /// Replace one app's reservation only after the candidate aggregate passes.
    /// A rejected update leaves both the old reservation and usage unchanged.
    pub fn reserve(
        &mut self,
        app: AppId,
        profile: &SandboxProfile,
    ) -> Result<ResourceBudgetUsage, ResourceBudgetError> {
        let reservation = ResourceReservation::from_profile(profile)?;
        let mut candidate = self.reservations.clone();
        candidate.insert(app, reservation);
        let usage = aggregate(&candidate)?;
        if usage.memory_bytes > self.limits.memory_bytes {
            return Err(ResourceBudgetError::BudgetExceeded(
                ResourceDimension::Memory,
            ));
        }
        if usage.cpu_milli_cores > self.limits.cpu_milli_cores {
            return Err(ResourceBudgetError::BudgetExceeded(ResourceDimension::Cpu));
        }
        if usage.process_count > self.limits.process_count {
            return Err(ResourceBudgetError::BudgetExceeded(
                ResourceDimension::Processes,
            ));
        }
        if usage.open_file_descriptors > self.limits.open_file_descriptors {
            return Err(ResourceBudgetError::BudgetExceeded(
                ResourceDimension::FileDescriptors,
            ));
        }
        self.reservations = candidate;
        self.usage = usage;
        Ok(usage)
    }

    pub fn release(&mut self, app: &AppId) -> bool {
        if self.reservations.remove(app).is_none() {
            return false;
        }
        self.usage = aggregate(&self.reservations)
            .expect("previously accepted reservations cannot overflow when reduced");
        true
    }
    pub fn application_count(&self) -> usize {
        self.reservations.len()
    }
}

fn aggregate(
    reservations: &BTreeMap<AppId, ResourceReservation>,
) -> Result<ResourceBudgetUsage, ResourceBudgetError> {
    let mut usage = ResourceBudgetUsage::default();
    for item in reservations.values() {
        usage.memory_bytes = usage
            .memory_bytes
            .checked_add(item.memory_bytes)
            .ok_or(ResourceBudgetError::ArithmeticOverflow)?;
        usage.cpu_milli_cores = usage
            .cpu_milli_cores
            .checked_add(item.cpu_milli_cores)
            .ok_or(ResourceBudgetError::ArithmeticOverflow)?;
        usage.process_count = usage
            .process_count
            .checked_add(item.process_count)
            .ok_or(ResourceBudgetError::ArithmeticOverflow)?;
        usage.open_file_descriptors = usage
            .open_file_descriptors
            .checked_add(item.open_file_descriptors)
            .ok_or(ResourceBudgetError::ArithmeticOverflow)?;
    }
    Ok(usage)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sandbox_policy::{
        FilesystemAccess, HostEnvironmentMode, NetworkMode, SANDBOX_POLICY_VERSION,
    };

    fn profile(memory: u64, quota: u64, processes: u32, fds: u32) -> SandboxProfile {
        SandboxProfile {
            version: SANDBOX_POLICY_VERSION,
            network: NetworkMode::None,
            environment: HostEnvironmentMode::EmptyAllowlist,
            filesystem: vec![
                FilesystemAccess::PrivateAppData,
                FilesystemAccess::ReadOnlyRuntime,
            ],
            limits: ResourceLimits {
                memory_bytes: memory,
                cpu_quota_micros: quota,
                cpu_period_micros: 100_000,
                process_count: processes,
                open_file_descriptors: fds,
            },
            app_data_directory: "/var/lib/nexa/apps/app".into(),
            runtime_directory: "/usr/lib/nexa/runtime/wine".into(),
        }
    }
    fn app(value: &str) -> AppId {
        AppId::new(value).unwrap()
    }
    fn limits() -> ResourceBudgetLimits {
        ResourceBudgetLimits {
            memory_bytes: 1024,
            cpu_milli_cores: 1000,
            process_count: 100,
            open_file_descriptors: 1024,
        }
    }

    #[test]
    fn reservations_accumulate_all_resource_dimensions() {
        let mut budget = ResourceBudget::new(limits());
        budget
            .reserve(app("publisher.one"), &profile(400, 25_000, 20, 200))
            .unwrap();
        let usage = budget
            .reserve(app("publisher.two"), &profile(500, 50_000, 30, 300))
            .unwrap();
        assert_eq!(usage.memory_bytes, 900);
        assert_eq!(usage.cpu_milli_cores, 750);
        assert_eq!(usage.process_count, 50);
        assert_eq!(usage.open_file_descriptors, 500);
    }

    #[test]
    fn rejected_reservation_preserves_previous_usage_and_entry() {
        let mut budget = ResourceBudget::new(limits());
        budget
            .reserve(app("publisher.one"), &profile(800, 25_000, 20, 200))
            .unwrap();
        let before = budget.usage();
        assert_eq!(
            budget.reserve(app("publisher.two"), &profile(300, 25_000, 20, 200)),
            Err(ResourceBudgetError::BudgetExceeded(
                ResourceDimension::Memory
            ))
        );
        assert_eq!(budget.usage(), before);
        assert_eq!(budget.application_count(), 1);
    }

    #[test]
    fn replacing_one_apps_reservation_does_not_double_count_it() {
        let mut budget = ResourceBudget::new(limits());
        budget
            .reserve(app("publisher.one"), &profile(400, 25_000, 20, 200))
            .unwrap();
        budget
            .reserve(app("publisher.one"), &profile(600, 50_000, 30, 300))
            .unwrap();
        assert_eq!(budget.usage().memory_bytes, 600);
        assert_eq!(budget.application_count(), 1);
    }

    #[test]
    fn release_reclaims_all_accounted_resources() {
        let mut budget = ResourceBudget::new(limits());
        budget
            .reserve(app("publisher.one"), &profile(400, 25_000, 20, 200))
            .unwrap();
        assert!(budget.release(&app("publisher.one")));
        assert_eq!(budget.usage(), ResourceBudgetUsage::default());
        assert!(!budget.release(&app("publisher.one")));
    }

    #[test]
    fn fractional_cpu_is_rounded_up_not_underreported() {
        let reservation = ResourceReservation::from_profile(&profile(100, 1, 1, 3)).unwrap();
        assert_eq!(reservation.cpu_milli_cores, 1);
    }
}
