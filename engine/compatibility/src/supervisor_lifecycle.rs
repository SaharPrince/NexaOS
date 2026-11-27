//! Data-only lifecycle model for a future NCE process supervisor.
//!
//! This module does not create, authenticate, signal, or reap operating-system
//! processes. Events are assertions from a future trusted adapter, not proof.
//! It must not be used as a substitute for kernel-enforced isolation or launch
//! authorization.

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
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SupervisorLifecycle {
    phase: SupervisorPhase,
}

impl SupervisorLifecycle {
    pub const fn new() -> Self {
        Self { phase: SupervisorPhase::Prepared }
    }

    pub const fn phase(&self) -> SupervisorPhase {
        self.phase
    }

    pub const fn is_terminal(&self) -> bool {
        matches!(self.phase, SupervisorPhase::Exited | SupervisorPhase::Failed)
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
            (P::Stopping, E::ProcessExited) => P::Exited,
            (phase, E::Fail) if !matches!(phase, P::Exited | P::Failed) => P::Failed,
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
    fn failure_is_terminal_from_every_nonterminal_phase() {
        let mut lifecycle = SupervisorLifecycle::new();
        assert_eq!(lifecycle.apply(SupervisorEvent::Fail), Ok(SupervisorPhase::Failed));
        assert!(lifecycle.is_terminal());
        assert!(lifecycle.apply(SupervisorEvent::BindProcessIdentity).is_err());

        let mut running = reach_running();
        assert_eq!(running.apply(SupervisorEvent::Fail), Ok(SupervisorPhase::Failed));
        assert!(running.apply(SupervisorEvent::ProcessExited).is_err());
    }

    #[test]
    fn process_cannot_be_marked_exited_without_stop_request() {
        let mut lifecycle = reach_running();
        assert!(lifecycle.apply(SupervisorEvent::ProcessExited).is_err());
        assert_eq!(lifecycle.phase(), SupervisorPhase::Running);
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
