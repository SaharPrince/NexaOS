//! Transactional admission of a validated sandbox plan against host budgets.
//!
//! This coordinates policy compilation and in-memory resource accounting. It
//! does not create a process, reserve kernel resources, or claim runtime health.

use crate::broker_policy::{AppId, BrokerPolicy};
use crate::resource_budget::{ResourceBudget, ResourceBudgetError, ResourceBudgetUsage};
use crate::sandbox_plan::{compile_sandbox_plan, SandboxPlan, SandboxPlanError};
use crate::sandbox_policy::SandboxProfile;
use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeAdmission {
    pub plan: SandboxPlan,
    pub aggregate_usage: ResourceBudgetUsage,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuntimeAdmissionError {
    SandboxPlan(SandboxPlanError),
    ResourceBudget(ResourceBudgetError),
}
impl fmt::Display for RuntimeAdmissionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SandboxPlan(error) => write!(f, "sandbox admission rejected: {error}"),
            Self::ResourceBudget(error) => write!(f, "resource admission rejected: {error}"),
        }
    }
}
impl std::error::Error for RuntimeAdmissionError {}

/// Coordinates one app's sandbox and resource admission as a single decision.
/// The sandbox plan is built first; the resource reservation is changed only
/// after every policy and backend-plan validation succeeds.
#[derive(Debug, Clone)]
pub struct RuntimeAdmissionController {
    budget: ResourceBudget,
}

impl RuntimeAdmissionController {
    pub fn new(budget: ResourceBudget) -> Self {
        Self { budget }
    }

    pub fn budget(&self) -> &ResourceBudget {
        &self.budget
    }

    pub fn admit(
        &mut self,
        app: &AppId,
        profile: &SandboxProfile,
        broker: &BrokerPolicy,
    ) -> Result<RuntimeAdmission, RuntimeAdmissionError> {
        let plan = compile_sandbox_plan(app, profile, broker)
            .map_err(RuntimeAdmissionError::SandboxPlan)?;
        let aggregate_usage = self
            .budget
            .reserve(app.clone(), profile)
            .map_err(RuntimeAdmissionError::ResourceBudget)?;
        Ok(RuntimeAdmission {
            plan,
            aggregate_usage,
        })
    }

    /// Release accounting only after the supervisor has confirmed that the
    /// corresponding process tree is stopped and no longer consumes resources.
    pub fn release_after_confirmed_exit(&mut self, app: &AppId) -> bool {
        self.budget.release(app)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::broker_policy::Capability;
    use crate::resource_budget::ResourceBudgetLimits;
    use crate::sandbox_policy::{
        FilesystemAccess, HostEnvironmentMode, NetworkMode, ResourceLimits, SANDBOX_POLICY_VERSION,
    };

    fn app() -> AppId {
        AppId::new("publisher.product").unwrap()
    }

    fn profile(memory: u64) -> SandboxProfile {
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
                cpu_quota_micros: 25_000,
                cpu_period_micros: 100_000,
                process_count: 16,
                open_file_descriptors: 128,
            },
            app_data_directory: "/var/lib/nexa/apps/product".into(),
            runtime_directory: "/usr/lib/nexa/runtime/wine".into(),
        }
    }

    fn controller() -> RuntimeAdmissionController {
        RuntimeAdmissionController::new(ResourceBudget::new(ResourceBudgetLimits {
            memory_bytes: 1024,
            cpu_milli_cores: 1000,
            process_count: 64,
            open_file_descriptors: 1024,
        }))
    }

    #[test]
    fn admission_compiles_plan_and_reserves_resources_together() {
        let mut broker = BrokerPolicy::default();
        broker.register_application(app());
        broker.grant_capability(&app(), Capability::ReadAppData);
        let mut controller = controller();
        let result = controller.admit(&app(), &profile(512), &broker).unwrap();
        assert_eq!(result.aggregate_usage.memory_bytes, 512);
        assert_eq!(result.plan.app, app());
        assert!(!result.plan.grants_execution_authorization());
    }

    #[test]
    fn failed_policy_validation_does_not_consume_resource_budget() {
        let broker = BrokerPolicy::default();
        let mut controller = controller();
        let mut restricted = profile(512);
        restricted
            .filesystem
            .push(FilesystemAccess::UserGrantedDownloads);
        assert!(matches!(
            controller.admit(&app(), &restricted, &broker),
            Err(RuntimeAdmissionError::SandboxPlan(_))
        ));
        assert_eq!(controller.budget().usage(), ResourceBudgetUsage::default());
    }

    #[test]
    fn failed_capacity_admission_does_not_replace_existing_reservation() {
        let mut broker = BrokerPolicy::default();
        broker.register_application(app());
        let mut controller = controller();
        controller.admit(&app(), &profile(800), &broker).unwrap();
        let usage_before = controller.budget().usage();
        let result = controller.admit(&app(), &profile(1200), &broker);
        assert!(matches!(
            result,
            Err(RuntimeAdmissionError::ResourceBudget(_))
        ));
        assert_eq!(controller.budget().usage(), usage_before);
    }

    #[test]
    fn release_requires_explicit_confirmed_exit_call() {
        let mut broker = BrokerPolicy::default();
        broker.register_application(app());
        let mut controller = controller();
        controller.admit(&app(), &profile(512), &broker).unwrap();
        assert!(controller.release_after_confirmed_exit(&app()));
        assert_eq!(controller.budget().usage(), ResourceBudgetUsage::default());
    }
}
