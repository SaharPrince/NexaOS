//! Pure update-transaction state machine for the future privileged updater.
//!
//! This module models legal state transitions only. It performs no downloads,
//! signature verification, filesystem writes, boot-slot changes, or recovery.
//! The production updater must persist transitions transactionally and bind
//! every event to authenticated release metadata.

use serde::{Deserialize, Serialize};
use std::fmt;

pub const UPDATE_TRANSACTION_SCHEMA_VERSION: u32 = 1;
pub const MAX_BOOT_ATTEMPTS: u8 = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdatePhase {
    Created,
    MetadataAuthenticated,
    PayloadsVerified,
    Staged,
    AwaitingReboot,
    BootingCandidate,
    HealthAccepted,
    RolledBack,
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpdateEvent {
    AuthenticateMetadata,
    VerifyAllPayloads,
    StageInactiveSlot,
    RequestReboot,
    BeginCandidateBoot,
    AcceptHealthCheck,
    RejectHealthCheck,
    RecordBootFailure,
    Abort,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateTransitionError {
    InvalidTransition {
        phase: UpdatePhase,
        event: UpdateEvent,
    },
    BootAttemptLimitReached,
    InvalidSlotIdentity,
    TerminalState,
}

impl fmt::Display for UpdateTransitionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidTransition { phase, event } => write!(
                f,
                "event {event:?} is invalid during update phase {phase:?}"
            ),
            Self::BootAttemptLimitReached => write!(f, "candidate boot attempt limit reached"),
            Self::InvalidSlotIdentity => write!(f, "update slot identity is invalid"),
            Self::TerminalState => write!(f, "update transaction is already in a terminal state"),
        }
    }
}
impl std::error::Error for UpdateTransitionError {}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateTransaction {
    pub schema_version: u32,
    pub release_sequence: u64,
    pub security_epoch: u64,
    pub previous_slot_id: String,
    pub candidate_slot_id: String,
    pub phase: UpdatePhase,
    pub boot_attempts: u8,
}

impl UpdateTransaction {
    pub fn new(
        release_sequence: u64,
        security_epoch: u64,
        previous_slot_id: String,
        candidate_slot_id: String,
    ) -> Result<Self, UpdateTransitionError> {
        if !valid_slot_id(&previous_slot_id) || !valid_slot_id(&candidate_slot_id) {
            return Err(UpdateTransitionError::InvalidSlotIdentity);
        }
        if release_sequence == 0 || security_epoch == 0 || previous_slot_id == candidate_slot_id {
            return Err(UpdateTransitionError::InvalidTransition {
                phase: UpdatePhase::Created,
                event: UpdateEvent::AuthenticateMetadata,
            });
        }
        Ok(Self {
            schema_version: UPDATE_TRANSACTION_SCHEMA_VERSION,
            release_sequence,
            security_epoch,
            previous_slot_id,
            candidate_slot_id,
            phase: UpdatePhase::Created,
            boot_attempts: 0,
        })
    }

    /// Apply one event. Invalid events never mutate the transaction.
    pub fn apply(&mut self, event: UpdateEvent) -> Result<(), UpdateTransitionError> {
        use UpdateEvent as E;
        use UpdatePhase as P;

        if matches!(self.phase, P::HealthAccepted | P::RolledBack | P::Failed) {
            return Err(UpdateTransitionError::TerminalState);
        }

        let next = match (self.phase, event) {
            (P::Created, E::AuthenticateMetadata) => P::MetadataAuthenticated,
            (P::MetadataAuthenticated, E::VerifyAllPayloads) => P::PayloadsVerified,
            (P::PayloadsVerified, E::StageInactiveSlot) => P::Staged,
            (P::Staged, E::RequestReboot) => P::AwaitingReboot,
            (P::AwaitingReboot, E::BeginCandidateBoot) => {
                if self.boot_attempts >= MAX_BOOT_ATTEMPTS {
                    return Err(UpdateTransitionError::BootAttemptLimitReached);
                }
                self.boot_attempts += 1;
                P::BootingCandidate
            }
            (P::BootingCandidate, E::AcceptHealthCheck) => P::HealthAccepted,
            (P::BootingCandidate, E::RejectHealthCheck | E::RecordBootFailure) => {
                if self.boot_attempts >= MAX_BOOT_ATTEMPTS {
                    P::RolledBack
                } else {
                    P::AwaitingReboot
                }
            }
            (
                P::Created
                | P::MetadataAuthenticated
                | P::PayloadsVerified
                | P::Staged
                | P::AwaitingReboot,
                E::Abort,
            ) => P::Failed,
            (phase, event) => {
                return Err(UpdateTransitionError::InvalidTransition { phase, event })
            }
        };
        self.phase = next;
        Ok(())
    }

    pub fn previous_slot_must_remain_bootable(&self) -> bool {
        !matches!(self.phase, UpdatePhase::HealthAccepted)
    }

    pub fn candidate_is_eligible_for_default_boot(&self) -> bool {
        matches!(self.phase, UpdatePhase::HealthAccepted)
    }
}

/// Validate a slot identifier as a single bounded ASCII inventory key.
/// This deliberately excludes separators and path syntax; adapters must still
/// resolve the key against their trusted slot inventory.
pub(crate) fn valid_slot_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= crate::MAX_SLOT_ID_BYTES
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn transaction() -> UpdateTransaction {
        UpdateTransaction::new(12, 4, "slot-a".into(), "slot-b".into()).unwrap()
    }

    fn prepare_to_boot(tx: &mut UpdateTransaction) {
        for event in [
            UpdateEvent::AuthenticateMetadata,
            UpdateEvent::VerifyAllPayloads,
            UpdateEvent::StageInactiveSlot,
            UpdateEvent::RequestReboot,
        ] {
            tx.apply(event).unwrap();
        }
    }

    #[test]
    fn enforces_ordered_update_before_candidate_boot() {
        let mut tx = transaction();
        assert!(matches!(
            tx.apply(UpdateEvent::StageInactiveSlot),
            Err(UpdateTransitionError::InvalidTransition { .. })
        ));
        assert_eq!(tx.phase, UpdatePhase::Created);
        prepare_to_boot(&mut tx);
        assert_eq!(tx.phase, UpdatePhase::AwaitingReboot);
        assert!(tx.previous_slot_must_remain_bootable());
        tx.apply(UpdateEvent::BeginCandidateBoot).unwrap();
        tx.apply(UpdateEvent::AcceptHealthCheck).unwrap();
        assert_eq!(tx.phase, UpdatePhase::HealthAccepted);
        assert!(tx.candidate_is_eligible_for_default_boot());
    }

    #[test]
    fn rolls_back_after_bounded_failed_boot_attempts() {
        let mut tx = transaction();
        prepare_to_boot(&mut tx);
        for attempt in 0..MAX_BOOT_ATTEMPTS {
            tx.apply(UpdateEvent::BeginCandidateBoot).unwrap();
            tx.apply(UpdateEvent::RecordBootFailure).unwrap();
            if attempt + 1 < MAX_BOOT_ATTEMPTS {
                assert_eq!(tx.phase, UpdatePhase::AwaitingReboot);
            }
        }
        assert_eq!(tx.phase, UpdatePhase::RolledBack);
        assert!(tx.previous_slot_must_remain_bootable());
        assert!(!tx.candidate_is_eligible_for_default_boot());
        assert_eq!(
            tx.apply(UpdateEvent::BeginCandidateBoot),
            Err(UpdateTransitionError::TerminalState)
        );
    }

    #[test]
    fn cannot_accept_health_before_candidate_boot() {
        let mut tx = transaction();
        prepare_to_boot(&mut tx);
        assert!(matches!(
            tx.apply(UpdateEvent::AcceptHealthCheck),
            Err(UpdateTransitionError::InvalidTransition { .. })
        ));
        assert_eq!(tx.phase, UpdatePhase::AwaitingReboot);
    }

    #[test]
    fn rejects_invalid_slot_identity() {
        assert!(UpdateTransaction::new(1, 1, "same".into(), "same".into()).is_err());
        assert!(UpdateTransaction::new(0, 1, "a".into(), "b".into()).is_err());
    }

    #[test]
    fn rejects_slot_ids_that_are_paths_or_exceed_the_limit() {
        let too_long = "x".repeat(crate::MAX_SLOT_ID_BYTES + 1);
        for invalid in [
            "../slot",
            "slot/a",
            "/dev/sda",
            r"slot\b",
            "",
            too_long.as_str(),
        ] {
            assert_eq!(
                UpdateTransaction::new(1, 1, "slot-a".into(), invalid.into()),
                Err(UpdateTransitionError::InvalidSlotIdentity),
            );
        }
    }

    #[test]
    fn can_abort_before_candidate_boot_without_invalidating_previous_slot() {
        let mut tx = transaction();
        prepare_to_boot(&mut tx);
        tx.apply(UpdateEvent::Abort).unwrap();
        assert_eq!(tx.phase, UpdatePhase::Failed);
        assert!(tx.previous_slot_must_remain_bootable());
        assert!(!tx.candidate_is_eligible_for_default_boot());
    }

    #[test]
    fn terminal_success_cannot_be_rolled_back_by_late_event() {
        let mut tx = transaction();
        prepare_to_boot(&mut tx);
        tx.apply(UpdateEvent::BeginCandidateBoot).unwrap();
        tx.apply(UpdateEvent::AcceptHealthCheck).unwrap();
        assert_eq!(
            tx.apply(UpdateEvent::Abort),
            Err(UpdateTransitionError::TerminalState)
        );
    }
}
