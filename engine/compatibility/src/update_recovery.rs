//! Crash-recovery planning for the inactive-slot update transaction.
//!
//! This module computes a conservative next boot target from a validated
//! journal snapshot. The coordinator commits each recovery decision with
//! compare-and-swap before asking a platform boot-control adapter to select a
//! slot. The actual protected storage and boot-control implementations remain
//! platform responsibilities.

use crate::{
    encode_update_journal_json, UpdateEvent, UpdateJournalError, UpdateJournalSnapshot, UpdatePhase,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpdateRecoveryReason {
    NoActiveTransaction,
    ContinueCandidateAttempt,
    InterruptedCandidateBoot,
    CandidateHealthAccepted,
    PreviousSlotRetained,
    PreviousSlotAfterFailure,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateRecoveryPlan {
    /// None means the platform's existing boot policy remains authoritative.
    pub boot_slot_id: Option<String>,
    /// Must be durably committed before selecting a candidate boot target.
    pub updated_snapshot: Option<UpdateJournalSnapshot>,
    pub reason: UpdateRecoveryReason,
}

/// Plan recovery after validating the entire snapshot and its rollback floors.
/// Candidate boot is selected only from AwaitingReboot, after the attempt count
/// is incremented in a replacement snapshot that the caller must persist first.
pub fn plan_update_recovery(
    snapshot: &UpdateJournalSnapshot,
) -> Result<UpdateRecoveryPlan, UpdateJournalError> {
    // Reuse the strict journal codec's full schema, phase, slot, and floor checks.
    encode_update_journal_json(snapshot)?;
    let Some(transaction) = snapshot.transaction.as_ref() else {
        return Ok(UpdateRecoveryPlan {
            boot_slot_id: None,
            updated_snapshot: None,
            reason: UpdateRecoveryReason::NoActiveTransaction,
        });
    };

    let mut replacement = snapshot.clone();
    let (boot_slot_id, reason, changed) = match transaction.phase {
        UpdatePhase::AwaitingReboot => {
            replacement
                .transaction
                .as_mut()
                .ok_or(UpdateJournalError::InvalidTransactionState)?
                .apply(UpdateEvent::BeginCandidateBoot)
                .map_err(|_| UpdateJournalError::InvalidTransactionState)?;
            (
                transaction.candidate_slot_id.clone(),
                UpdateRecoveryReason::ContinueCandidateAttempt,
                true,
            )
        }
        UpdatePhase::BootingCandidate => {
            replacement
                .transaction
                .as_mut()
                .ok_or(UpdateJournalError::InvalidTransactionState)?
                .apply(UpdateEvent::RecordBootFailure)
                .map_err(|_| UpdateJournalError::InvalidTransactionState)?;
            (
                transaction.previous_slot_id.clone(),
                UpdateRecoveryReason::InterruptedCandidateBoot,
                true,
            )
        }
        UpdatePhase::HealthAccepted => (
            transaction.candidate_slot_id.clone(),
            UpdateRecoveryReason::CandidateHealthAccepted,
            false,
        ),
        UpdatePhase::RolledBack | UpdatePhase::Failed => (
            transaction.previous_slot_id.clone(),
            UpdateRecoveryReason::PreviousSlotAfterFailure,
            false,
        ),
        UpdatePhase::Created
        | UpdatePhase::MetadataAuthenticated
        | UpdatePhase::PayloadsVerified
        | UpdatePhase::Staged => (
            transaction.previous_slot_id.clone(),
            UpdateRecoveryReason::PreviousSlotRetained,
            false,
        ),
    };

    let updated_snapshot = if changed {
        replacement.revision = snapshot
            .revision
            .checked_add(1)
            .ok_or(UpdateJournalError::RevisionOverflow)?;
        encode_update_journal_json(&replacement)?;
        Some(replacement)
    } else {
        None
    };

    Ok(UpdateRecoveryPlan {
        boot_slot_id: Some(boot_slot_id),
        updated_snapshot,
        reason,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{UpdateTransaction, UPDATE_JOURNAL_SCHEMA_VERSION};

    fn snapshot(phase: UpdatePhase, attempts: u8) -> UpdateJournalSnapshot {
        UpdateJournalSnapshot {
            schema_version: UPDATE_JOURNAL_SCHEMA_VERSION,
            revision: 7,
            minimum_release_sequence: 12,
            minimum_security_epoch: 4,
            transaction: Some(UpdateTransaction {
                schema_version: crate::UPDATE_TRANSACTION_SCHEMA_VERSION,
                release_sequence: 12,
                security_epoch: 4,
                previous_slot_id: "slot-a".into(),
                candidate_slot_id: "slot-b".into(),
                phase,
                boot_attempts: attempts,
            }),
        }
    }

    #[derive(Default)]
    struct MemoryBackend(Option<UpdateJournalSnapshot>);
    impl crate::UpdateJournalBackend for MemoryBackend {
        fn load(&mut self) -> Result<Option<UpdateJournalSnapshot>, UpdateJournalError> {
            Ok(self.0.clone())
        }
        fn compare_and_swap(
            &mut self,
            expected: Option<u64>,
            replacement: &UpdateJournalSnapshot,
        ) -> Result<(), UpdateJournalError> {
            if self.0.as_ref().map(|value| value.revision) != expected {
                return Err(UpdateJournalError::RevisionConflict);
            }
            self.0 = Some(replacement.clone());
            Ok(())
        }
    }
    #[derive(Default)]
    struct RecordingBootControl {
        selected: Option<String>,
        fail: bool,
    }
    impl UpdateBootControl for RecordingBootControl {
        fn select_recovery_boot_slot(&mut self, slot_id: &str) -> Result<(), &'static str> {
            if self.fail {
                return Err("simulated boot-control failure");
            }
            self.selected = Some(slot_id.to_owned());
            Ok(())
        }
    }

    #[test]
    fn coordinator_commits_attempt_before_selecting_candidate_slot() {
        let mut backend = MemoryBackend(Some(snapshot(UpdatePhase::AwaitingReboot, 1)));
        let mut boot = RecordingBootControl::default();
        let plan = apply_update_recovery(&mut backend, &mut boot)
            .unwrap()
            .unwrap();
        assert_eq!(backend.0.as_ref().unwrap().revision, 8);
        assert_eq!(
            backend
                .0
                .as_ref()
                .unwrap()
                .transaction
                .as_ref()
                .unwrap()
                .phase,
            UpdatePhase::BootingCandidate
        );
        assert_eq!(boot.selected.as_deref(), Some("slot-b"));
        assert_eq!(plan.reason, UpdateRecoveryReason::ContinueCandidateAttempt);
    }

    #[test]
    fn empty_journal_does_not_change_boot_policy() {
        let mut backend = MemoryBackend::default();
        let mut boot = RecordingBootControl::default();
        assert!(apply_update_recovery(&mut backend, &mut boot)
            .unwrap()
            .is_none());
        assert!(boot.selected.is_none());
    }
    #[test]
    fn awaiting_reboot_increments_attempt_before_candidate_selection() {
        let plan = plan_update_recovery(&snapshot(UpdatePhase::AwaitingReboot, 1)).unwrap();
        assert_eq!(plan.boot_slot_id.as_deref(), Some("slot-b"));
        let updated = plan.updated_snapshot.unwrap();
        assert_eq!(updated.revision, 8);
        let tx = updated.transaction.unwrap();
        assert_eq!(tx.phase, UpdatePhase::BootingCandidate);
        assert_eq!(tx.boot_attempts, 2);
    }

    #[test]
    fn interrupted_candidate_boot_records_failure_and_selects_previous_slot() {
        let plan = plan_update_recovery(&snapshot(UpdatePhase::BootingCandidate, 2)).unwrap();
        assert_eq!(plan.boot_slot_id.as_deref(), Some("slot-a"));
        let updated = plan.updated_snapshot.unwrap();
        let tx = updated.transaction.unwrap();
        assert_eq!(tx.phase, UpdatePhase::AwaitingReboot);
        assert_eq!(tx.boot_attempts, 2);
    }

    #[test]
    fn exhausted_candidate_attempts_transition_to_rollback() {
        let plan = plan_update_recovery(&snapshot(
            UpdatePhase::BootingCandidate,
            crate::MAX_BOOT_ATTEMPTS,
        ))
        .unwrap();
        assert_eq!(plan.boot_slot_id.as_deref(), Some("slot-a"));
        let tx = plan.updated_snapshot.unwrap().transaction.unwrap();
        assert_eq!(tx.phase, UpdatePhase::RolledBack);
        assert_eq!(tx.boot_attempts, crate::MAX_BOOT_ATTEMPTS);
    }

    #[test]
    fn health_accepted_is_the_only_phase_that_selects_candidate_without_new_attempt() {
        let plan = plan_update_recovery(&snapshot(UpdatePhase::HealthAccepted, 1)).unwrap();
        assert_eq!(plan.boot_slot_id.as_deref(), Some("slot-b"));
        assert!(plan.updated_snapshot.is_none());
        assert_eq!(snapshot(UpdatePhase::HealthAccepted, 1).revision, 7);
    }

    #[test]
    fn preboot_phases_keep_previous_slot_without_rewriting_unchanged_journal() {
        for phase in [
            UpdatePhase::Created,
            UpdatePhase::MetadataAuthenticated,
            UpdatePhase::PayloadsVerified,
            UpdatePhase::Staged,
        ] {
            let plan = plan_update_recovery(&snapshot(phase, 0)).unwrap();
            assert_eq!(plan.boot_slot_id.as_deref(), Some("slot-a"));
            assert!(plan.updated_snapshot.is_none());
        }
    }

    #[test]
    fn stable_terminal_and_health_accepted_phases_do_not_churn_journal_revisions() {
        for (phase, attempts, expected_slot) in [
            (UpdatePhase::HealthAccepted, 1, "slot-b"),
            (UpdatePhase::RolledBack, crate::MAX_BOOT_ATTEMPTS, "slot-a"),
            (UpdatePhase::Failed, 0, "slot-a"),
        ] {
            let plan = plan_update_recovery(&snapshot(phase, attempts)).unwrap();
            assert_eq!(plan.boot_slot_id.as_deref(), Some(expected_slot));
            assert!(plan.updated_snapshot.is_none());
        }
    }
    struct RejectingJournalBackend(Option<UpdateJournalSnapshot>);
    impl crate::UpdateJournalBackend for RejectingJournalBackend {
        fn load(&mut self) -> Result<Option<UpdateJournalSnapshot>, UpdateJournalError> {
            Ok(self.0.clone())
        }
        fn compare_and_swap(
            &mut self,
            _expected: Option<u64>,
            _replacement: &UpdateJournalSnapshot,
        ) -> Result<(), UpdateJournalError> {
            Err(UpdateJournalError::RevisionConflict)
        }
    }

    #[test]
    fn journal_commit_conflict_prevents_boot_slot_selection() {
        let mut backend = RejectingJournalBackend(Some(snapshot(UpdatePhase::AwaitingReboot, 1)));
        let mut boot = RecordingBootControl::default();

        assert_eq!(
            apply_update_recovery(&mut backend, &mut boot),
            Err(UpdateRecoveryApplyError::Journal(
                UpdateJournalError::RevisionConflict
            ))
        );
        assert!(boot.selected.is_none());
        assert_eq!(
            backend
                .0
                .as_ref()
                .unwrap()
                .transaction
                .as_ref()
                .unwrap()
                .phase,
            UpdatePhase::AwaitingReboot
        );
    }

    #[test]
    fn boot_control_failure_does_not_undo_the_durable_attempt_record() {
        let mut backend = MemoryBackend(Some(snapshot(UpdatePhase::AwaitingReboot, 1)));
        let mut boot = RecordingBootControl {
            selected: None,
            fail: true,
        };
        assert_eq!(
            apply_update_recovery(&mut backend, &mut boot),
            Err(UpdateRecoveryApplyError::BootControl(
                "simulated boot-control failure"
            ))
        );
        let persisted = backend.0.as_ref().unwrap();
        assert_eq!(persisted.revision, 8);
        assert_eq!(
            persisted.transaction.as_ref().unwrap().phase,
            UpdatePhase::BootingCandidate
        );
        assert!(boot.selected.is_none());
    }
}

/// Boot-control adapter used by the recovery coordinator. Implementations must
/// validate the slot identifier against the trusted slot inventory and make
/// the selection durable before returning success.
pub trait UpdateBootControl {
    fn select_recovery_boot_slot(&mut self, slot_id: &str) -> Result<(), &'static str>;
}

#[derive(Debug, PartialEq, Eq)]
pub enum UpdateRecoveryApplyError {
    Journal(UpdateJournalError),
    BootControl(&'static str),
}
impl std::fmt::Display for UpdateRecoveryApplyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Journal(error) => write!(f, "update recovery journal failure: {error}"),
            Self::BootControl(error) => write!(f, "update recovery boot-control failure: {error}"),
        }
    }
}
impl std::error::Error for UpdateRecoveryApplyError {}

/// Apply recovery in order: read and plan, durably commit the new journal
/// revision with compare-and-swap, then select the validated boot slot.
/// An empty journal leaves the platform boot policy unchanged.
pub fn apply_update_recovery<B: crate::UpdateJournalBackend, C: UpdateBootControl>(
    backend: &mut B,
    boot_control: &mut C,
) -> Result<Option<UpdateRecoveryPlan>, UpdateRecoveryApplyError> {
    let snapshot = backend.load().map_err(UpdateRecoveryApplyError::Journal)?;
    let Some(snapshot) = snapshot else {
        return Ok(None);
    };
    let plan = plan_update_recovery(&snapshot).map_err(UpdateRecoveryApplyError::Journal)?;
    if let Some(replacement) = plan.updated_snapshot.clone() {
        crate::commit_update_journal(backend, replacement)
            .map_err(UpdateRecoveryApplyError::Journal)?;
    }
    if let Some(slot_id) = plan.boot_slot_id.as_deref() {
        boot_control
            .select_recovery_boot_slot(slot_id)
            .map_err(UpdateRecoveryApplyError::BootControl)?;
    }
    Ok(Some(plan))
}
