//! Crash-recovery planning for the inactive-slot update transaction.
//!
//! This module computes a conservative next boot target from a validated
//! journal snapshot. It does not write the journal or change bootloader state.
//! The caller MUST durably commit `updated_snapshot` before honoring a
//! candidate boot target; otherwise a power loss can replay an attempt.

use crate::{encode_update_journal_json, UpdateJournalError, UpdateJournalSnapshot, UpdatePhase, UpdateEvent};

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
            replacement.transaction.as_mut().ok_or(UpdateJournalError::InvalidTransactionState)?.apply(UpdateEvent::BeginCandidateBoot)
                .map_err(|_| UpdateJournalError::InvalidTransactionState)?;
            (transaction.candidate_slot_id.clone(), UpdateRecoveryReason::ContinueCandidateAttempt, true)
        }
        UpdatePhase::BootingCandidate => {
            replacement.transaction.as_mut().ok_or(UpdateJournalError::InvalidTransactionState)?.apply(UpdateEvent::RecordBootFailure)
                .map_err(|_| UpdateJournalError::InvalidTransactionState)?;
            (transaction.previous_slot_id.clone(), UpdateRecoveryReason::InterruptedCandidateBoot, true)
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
        UpdatePhase::Created | UpdatePhase::MetadataAuthenticated | UpdatePhase::PayloadsVerified | UpdatePhase::Staged => (
            transaction.previous_slot_id.clone(),
            UpdateRecoveryReason::PreviousSlotRetained,
            false,
        ),
    };

    let updated_snapshot = if changed {
        replacement.revision = snapshot.revision.checked_add(1)
            .ok_or(UpdateJournalError::RevisionOverflow)?;
        encode_update_journal_json(&replacement)?;
        Some(replacement)
    } else {
        None
    };

    Ok(UpdateRecoveryPlan { boot_slot_id: Some(boot_slot_id), updated_snapshot, reason })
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
        let plan = plan_update_recovery(&snapshot(UpdatePhase::BootingCandidate, crate::MAX_BOOT_ATTEMPTS)).unwrap();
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
    }

    #[test]
    fn preboot_phases_keep_previous_slot_and_do_not_change_journal() {
        for phase in [UpdatePhase::Created, UpdatePhase::MetadataAuthenticated, UpdatePhase::PayloadsVerified, UpdatePhase::Staged] {
            let plan = plan_update_recovery(&snapshot(phase, 0)).unwrap();
            assert_eq!(plan.boot_slot_id.as_deref(), Some("slot-a"));
            assert!(plan.updated_snapshot.is_none());
        }
    }
}