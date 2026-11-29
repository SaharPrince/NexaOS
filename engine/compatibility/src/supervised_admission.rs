//! Couples resource admission to the supervisor's ordered lifecycle.
//! ProcessExited is an assertion from a future trusted adapter, not proof.

use crate::broker_policy::{AppId, BrokerPolicy};
use crate::resource_budget::{ResourceBudget, ResourceBudgetLimits, ResourceBudgetUsage};
use crate::runtime_admission::{
    RuntimeAdmission, RuntimeAdmissionController, RuntimeAdmissionError,
};
use crate::sandbox_policy::SandboxProfile;
use crate::{
    SupervisorEvent, SupervisorEventLog, SupervisorLifecycle, SupervisorPhase,
    SupervisorRecordedTransitionError, MAX_SUPERVISOR_EVENT_LOG_CAPACITY,
};
use std::collections::BTreeSet;
use std::fmt;

#[derive(Debug, PartialEq, Eq)]
pub enum SupervisedAdmissionError {
    Admission(RuntimeAdmissionError),
    AlreadyActive,
}
impl fmt::Display for SupervisedAdmissionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Admission(error) => write!(f, "supervised admission rejected: {error}"),
            Self::AlreadyActive => {
                f.write_str("application already has an active supervised admission")
            }
        }
    }
}
impl std::error::Error for SupervisedAdmissionError {}

#[derive(Debug, PartialEq, Eq)]
pub enum SupervisedAdmissionEventError {
    Transition(SupervisorRecordedTransitionError),
    SessionAlreadyComplete,
    ReservationMissing,
}
impl fmt::Display for SupervisedAdmissionEventError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Transition(error) => write!(f, "supervisor event rejected: {error}"),
            Self::SessionAlreadyComplete => f.write_str("supervised admission is already complete"),
            Self::ReservationMissing => {
                f.write_str("active supervisor session has no resource reservation")
            }
        }
    }
}
impl std::error::Error for SupervisedAdmissionEventError {}

#[derive(Debug)]
pub struct SupervisedAdmissionController {
    admission: RuntimeAdmissionController,
    active_applications: BTreeSet<AppId>,
}
impl SupervisedAdmissionController {
    pub fn new(limits: ResourceBudgetLimits) -> Self {
        Self {
            admission: RuntimeAdmissionController::new(ResourceBudget::new(limits)),
            active_applications: BTreeSet::new(),
        }
    }
    pub fn usage(&self) -> ResourceBudgetUsage {
        self.admission.budget().usage()
    }
    pub fn active_application_count(&self) -> usize {
        self.active_applications.len()
    }

    pub fn admit(
        &mut self,
        app: &AppId,
        profile: &SandboxProfile,
        broker: &BrokerPolicy,
    ) -> Result<SupervisedRuntimeAdmission, SupervisedAdmissionError> {
        if self.active_applications.contains(app) {
            return Err(SupervisedAdmissionError::AlreadyActive);
        }
        let admission = self
            .admission
            .admit(app, profile, broker)
            .map_err(SupervisedAdmissionError::Admission)?;
        let event_log = SupervisorEventLog::new(MAX_SUPERVISOR_EVENT_LOG_CAPACITY)
            .expect("the compile-time supervisor log capacity is valid");
        self.active_applications.insert(app.clone());
        Ok(SupervisedRuntimeAdmission {
            app: app.clone(),
            admission,
            lifecycle: SupervisorLifecycle::new(),
            event_log,
            reservation_released: false,
        })
    }

    /// Release only after the trusted adapter has reaped the complete process tree.
    /// This pure model cannot independently authenticate or prove that assertion.
    pub fn apply_event(
        &mut self,
        session: &mut SupervisedRuntimeAdmission,
        event: SupervisorEvent,
    ) -> Result<SupervisorPhase, SupervisedAdmissionEventError> {
        if session.reservation_released {
            return Err(SupervisedAdmissionEventError::SessionAlreadyComplete);
        }
        if !self.active_applications.contains(&session.app) {
            return Err(SupervisedAdmissionEventError::ReservationMissing);
        }
        let phase = session
            .lifecycle
            .apply_recorded(event, &mut session.event_log)
            .map_err(SupervisedAdmissionEventError::Transition)?;
        if matches!(phase, SupervisorPhase::Exited | SupervisorPhase::Failed) {
            if !self.admission.release_after_confirmed_exit(&session.app) {
                return Err(SupervisedAdmissionEventError::ReservationMissing);
            }
            self.active_applications.remove(&session.app);
            session.reservation_released = true;
        }
        Ok(phase)
    }
}

#[derive(Debug)]
pub struct SupervisedRuntimeAdmission {
    app: AppId,
    admission: RuntimeAdmission,
    lifecycle: SupervisorLifecycle,
    event_log: SupervisorEventLog,
    reservation_released: bool,
}
impl SupervisedRuntimeAdmission {
    pub fn admission(&self) -> &RuntimeAdmission {
        &self.admission
    }
    pub fn phase(&self) -> SupervisorPhase {
        self.lifecycle.phase()
    }
    pub fn is_complete(&self) -> bool {
        self.reservation_released
    }
    pub fn event_records(&self) -> &std::collections::VecDeque<crate::SupervisorEventRecord> {
        self.event_log.records()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::broker_policy::Capability;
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
    fn controller() -> SupervisedAdmissionController {
        SupervisedAdmissionController::new(ResourceBudgetLimits {
            memory_bytes: 1024,
            cpu_milli_cores: 1000,
            process_count: 64,
            open_file_descriptors: 1024,
        })
    }
    fn broker() -> BrokerPolicy {
        let mut policy = BrokerPolicy::default();
        policy.register_application(app());
        policy.grant_capability(&app(), Capability::ReadAppData);
        policy
    }
    fn reach_running(
        controller: &mut SupervisedAdmissionController,
        session: &mut SupervisedRuntimeAdmission,
    ) {
        for event in [
            SupervisorEvent::BindProcessIdentity,
            SupervisorEvent::IsolationEstablished,
            SupervisorEvent::RuntimeAuthenticated,
            SupervisorEvent::AuthorizeLaunch,
            SupervisorEvent::ProcessStarted,
        ] {
            controller.apply_event(session, event).unwrap();
        }
    }

    #[test]
    fn stop_and_termination_requests_keep_reservation() {
        let mut controller = controller();
        let mut session = controller.admit(&app(), &profile(512), &broker()).unwrap();
        reach_running(&mut controller, &mut session);
        controller
            .apply_event(&mut session, SupervisorEvent::StopRequested)
            .unwrap();
        controller
            .apply_event(&mut session, SupervisorEvent::TerminationRequested)
            .unwrap();
        assert_eq!(controller.usage().memory_bytes, 512);
        assert!(!session.is_complete());
    }
    #[test]
    fn reservation_released_after_terminal_exit_event() {
        let mut controller = controller();
        let mut session = controller.admit(&app(), &profile(512), &broker()).unwrap();
        reach_running(&mut controller, &mut session);
        controller
            .apply_event(&mut session, SupervisorEvent::TerminationRequested)
            .unwrap();
        assert_eq!(
            controller.apply_event(&mut session, SupervisorEvent::ProcessExited),
            Ok(SupervisorPhase::Exited)
        );
        assert_eq!(controller.usage(), ResourceBudgetUsage::default());
        assert_eq!(controller.active_application_count(), 0);
        assert!(session.is_complete());
    }
    #[test]
    fn failure_keeps_reservation_until_reap_event() {
        let mut controller = controller();
        let mut session = controller.admit(&app(), &profile(512), &broker()).unwrap();
        reach_running(&mut controller, &mut session);
        assert_eq!(
            controller.apply_event(&mut session, SupervisorEvent::Fail),
            Ok(SupervisorPhase::Terminating)
        );
        assert_eq!(controller.usage().memory_bytes, 512);
        assert_eq!(
            controller.apply_event(&mut session, SupervisorEvent::ProcessExited),
            Ok(SupervisorPhase::Failed)
        );
        assert_eq!(controller.usage(), ResourceBudgetUsage::default());
    }
    #[test]
    fn duplicate_active_app_cannot_replace_reservation() {
        let mut controller = controller();
        let _first = controller.admit(&app(), &profile(512), &broker()).unwrap();
        assert_eq!(
            controller.admit(&app(), &profile(256), &broker()).err(),
            Some(SupervisedAdmissionError::AlreadyActive)
        );
        assert_eq!(controller.usage().memory_bytes, 512);
    }
    #[test]
    fn invalid_event_does_not_release_or_log() {
        let mut controller = controller();
        let mut session = controller.admit(&app(), &profile(512), &broker()).unwrap();
        assert!(controller
            .apply_event(&mut session, SupervisorEvent::ProcessExited)
            .is_err());
        assert_eq!(controller.usage().memory_bytes, 512);
        assert!(!session.is_complete());
        assert!(session.event_records().is_empty());
    }
    #[test]
    fn completed_session_cannot_transition_twice() {
        let mut controller = controller();
        let mut session = controller.admit(&app(), &profile(512), &broker()).unwrap();
        reach_running(&mut controller, &mut session);
        controller
            .apply_event(&mut session, SupervisorEvent::ProcessExited)
            .unwrap();
        assert_eq!(
            controller.apply_event(&mut session, SupervisorEvent::Fail),
            Err(SupervisedAdmissionEventError::SessionAlreadyComplete)
        );
    }
    #[test]
    fn failed_admission_does_not_register_session() {
        let mut controller = controller();
        assert!(controller.admit(&app(), &profile(2048), &broker()).is_err());
        assert_eq!(controller.active_application_count(), 0);
        assert_eq!(controller.usage(), ResourceBudgetUsage::default());
    }
}
