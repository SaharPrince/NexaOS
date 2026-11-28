//! Data-only lifecycle model for a future NCE process supervisor.
//!
//! This module does not create, authenticate, signal, or reap operating-system
//! processes. Events are assertions from a future trusted adapter, not proof.
//! In particular, a failed running process is not considered terminal until
//! the adapter confirms that the child has exited and been reaped.

use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SupervisorPhase {
    Prepared,
    IdentityBound,
    IsolationEstablished,
    RuntimeAuthenticated,
    Ready,
    Running,
    Stopping,
    Terminating,
    Exited,
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SupervisorEvent {
    BindProcessIdentity,
    IsolationEstablished,
    RuntimeAuthenticated,
    AuthorizeLaunch,
    ProcessStarted,
    StopRequested,
    TerminationRequested,
    ProcessExited,
    Fail,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SupervisorTransitionError {
    pub phase: SupervisorPhase,
    pub event: SupervisorEvent,
}

impl fmt::Display for SupervisorTransitionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "supervisor event {:?} is not valid while in phase {:?}",
            self.event, self.phase
        )
    }
}

impl std::error::Error for SupervisorTransitionError {}

/// Monotonic, fail-closed lifecycle state. This is a pure state model only.
///
/// `ProcessExited` means the trusted adapter has observed termination and
/// completed the platform-specific wait/reap operation. A termination request
/// is never treated as proof that the process is gone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SupervisorLifecycle {
    phase: SupervisorPhase,
    failure_pending: bool,
}

impl SupervisorLifecycle {
    pub const fn new() -> Self {
        Self {
            phase: SupervisorPhase::Prepared,
            failure_pending: false,
        }
    }

    pub const fn phase(&self) -> SupervisorPhase {
        self.phase
    }

    pub const fn is_terminal(&self) -> bool {
        matches!(self.phase, SupervisorPhase::Exited | SupervisorPhase::Failed)
    }

    pub const fn failure_pending(&self) -> bool {
        self.failure_pending
    }

    pub fn apply(
        &mut self,
        event: SupervisorEvent,
    ) -> Result<SupervisorPhase, SupervisorTransitionError> {
        use SupervisorEvent as E;
        use SupervisorPhase as P;

        let next = match (self.phase, event) {
            (P::Prepared, E::BindProcessIdentity) => P::IdentityBound,
            (P::IdentityBound, E::IsolationEstablished) => P::IsolationEstablished,
            (P::IsolationEstablished, E::RuntimeAuthenticated) => P::RuntimeAuthenticated,
            (P::RuntimeAuthenticated, E::AuthorizeLaunch) => P::Ready,
            (P::Ready, E::ProcessStarted) => P::Running,
            (P::Running, E::StopRequested) => P::Stopping,
            (P::Running | P::Stopping, E::TerminationRequested) => P::Terminating,
            (P::Running | P::Stopping, E::ProcessExited) => P::Exited,
            (P::Terminating, E::ProcessExited) => {
                if self.failure_pending { P::Failed } else { P::Exited }
            }
            (P::Terminating, E::Fail) => {
                self.failure_pending = true;
                P::Terminating
            }
            (phase, E::Fail)
                if !matches!(phase, P::Exited | P::Failed | P::Terminating) =>
            {
                if matches!(phase, P::Running | P::Stopping) {
                    self.failure_pending = true;
                    P::Terminating
                } else {
                    P::Failed
                }
            }
            _ => {
                return Err(SupervisorTransitionError {
                    phase: self.phase,
                    event,
                });
            }
        };

        self.phase = next;
        Ok(next)
    }
}

impl Default for SupervisorLifecycle {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reach_running() -> SupervisorLifecycle {
        let mut lifecycle = SupervisorLifecycle::new();
        for event in [
            SupervisorEvent::BindProcessIdentity,
            SupervisorEvent::IsolationEstablished,
            SupervisorEvent::RuntimeAuthenticated,
            SupervisorEvent::AuthorizeLaunch,
            SupervisorEvent::ProcessStarted,
        ] {
            lifecycle.apply(event).unwrap();
        }
        lifecycle
    }

    #[test]
    fn accepts_only_the_ordered_supervisor_lifecycle() {
        let mut lifecycle = SupervisorLifecycle::new();
        let expected = [
            (SupervisorEvent::BindProcessIdentity, SupervisorPhase::IdentityBound),
            (SupervisorEvent::IsolationEstablished, SupervisorPhase::IsolationEstablished),
            (SupervisorEvent::RuntimeAuthenticated, SupervisorPhase::RuntimeAuthenticated),
            (SupervisorEvent::AuthorizeLaunch, SupervisorPhase::Ready),
            (SupervisorEvent::ProcessStarted, SupervisorPhase::Running),
            (SupervisorEvent::StopRequested, SupervisorPhase::Stopping),
            (SupervisorEvent::ProcessExited, SupervisorPhase::Exited),
        ];
        for (event, phase) in expected {
            assert_eq!(lifecycle.apply(event), Ok(phase));
        }
        assert!(lifecycle.is_terminal());
    }

    #[test]
    fn rejects_start_before_all_preparation_stages() {
        let mut lifecycle = SupervisorLifecycle::new();
        assert_eq!(
            lifecycle.apply(SupervisorEvent::ProcessStarted),
            Err(SupervisorTransitionError {
                phase: SupervisorPhase::Prepared,
                event: SupervisorEvent::ProcessStarted,
            })
        );
        assert_eq!(lifecycle.phase(), SupervisorPhase::Prepared);
    }

    #[test]
    fn preparation_failure_is_terminal_before_a_child_exists() {
        let mut lifecycle = SupervisorLifecycle::new();
        assert_eq!(lifecycle.apply(SupervisorEvent::Fail), Ok(SupervisorPhase::Failed));
        assert!(lifecycle.is_terminal());
        assert!(lifecycle.apply(SupervisorEvent::BindProcessIdentity).is_err());
    }

    #[test]
    fn running_failure_requires_termination_and_reap_before_terminal_state() {
        let mut lifecycle = reach_running();
        assert_eq!(lifecycle.apply(SupervisorEvent::Fail), Ok(SupervisorPhase::Terminating));
        assert!(lifecycle.failure_pending());
        assert!(!lifecycle.is_terminal());
        assert!(lifecycle.apply(SupervisorEvent::ProcessStarted).is_err());

        assert_eq!(lifecycle.apply(SupervisorEvent::ProcessExited), Ok(SupervisorPhase::Failed));
        assert!(lifecycle.is_terminal());
    }

    #[test]
    fn termination_request_is_not_proof_of_process_exit() {
        let mut lifecycle = reach_running();
        assert_eq!(
            lifecycle.apply(SupervisorEvent::TerminationRequested),
            Ok(SupervisorPhase::Terminating)
        );
        assert!(!lifecycle.is_terminal());
        assert_eq!(
            lifecycle.apply(SupervisorEvent::ProcessExited),
            Ok(SupervisorPhase::Exited)
        );
        assert!(lifecycle.is_terminal());
    }

    #[test]
    fn failure_during_termination_is_retained_until_reap() {
        let mut lifecycle = reach_running();
        lifecycle.apply(SupervisorEvent::TerminationRequested).unwrap();
        assert_eq!(lifecycle.apply(SupervisorEvent::Fail), Ok(SupervisorPhase::Terminating));
        assert!(lifecycle.failure_pending());
        assert!(!lifecycle.is_terminal());
        assert_eq!(lifecycle.apply(SupervisorEvent::ProcessExited), Ok(SupervisorPhase::Failed));
    }

    #[test]
    fn process_cannot_be_marked_exited_from_preparation_or_ready() {
        for phase_event in [
            (SupervisorLifecycle::new(), SupervisorEvent::ProcessExited),
        ] {
            let mut lifecycle = phase_event.0;
            assert!(lifecycle.apply(phase_event.1).is_err());
        }
        let mut ready = reach_running();
        ready.phase = SupervisorPhase::Ready;
        assert!(ready.apply(SupervisorEvent::ProcessExited).is_err());
    }

    #[test]
    fn exited_state_cannot_be_restarted_or_failed_again() {
        let mut lifecycle = reach_running();
        lifecycle.apply(SupervisorEvent::StopRequested).unwrap();
        lifecycle.apply(SupervisorEvent::ProcessExited).unwrap();
        assert!(lifecycle.apply(SupervisorEvent::ProcessStarted).is_err());
        assert!(lifecycle.apply(SupervisorEvent::Fail).is_err());
    }
}
