//! Bounded in-memory audit history for committed broker policy revisions.
//! Diagnostic history only: volatile, unauthenticated, and not tamper-evident.
use crate::broker_policy::BrokerPolicyChange;
use std::collections::VecDeque;
use std::fmt;

pub const MAX_POLICY_AUDIT_RECORDS: usize = 1024;
pub const MAX_POLICY_AUDIT_CHANGES_PER_RECORD: usize = 8192;
pub const MAX_POLICY_AUDIT_RETAINED_CHANGES: usize = 8192;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyAuditRecord {
    pub sequence: u64,
    pub policy_revision: u64,
    pub changes: Vec<BrokerPolicyChange>,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyAuditError {
    InvalidCapacity,
    TooManyChanges,
    SequenceExhausted,
    RevisionConflict,
}
impl fmt::Display for PolicyAuditError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidCapacity => {
                f.write_str("policy audit capacity is outside the supported range")
            }
            Self::TooManyChanges => {
                f.write_str("policy audit change set exceeds its bounded limit")
            }
            Self::SequenceExhausted => f.write_str("policy audit sequence is exhausted"),
            Self::RevisionConflict => {
                f.write_str("policy audit revision is not the next expected revision")
            }
        }
    }
}
impl std::error::Error for PolicyAuditError {}

#[derive(Debug, Clone)]
pub struct PolicyAuditLog {
    records: VecDeque<PolicyAuditRecord>,
    capacity: usize,
    retained_changes: usize,
    next_sequence: u64,
    last_revision: Option<u64>,
    evicted_records: u64,
    evicted_changes: u64,
}
impl PolicyAuditLog {
    pub fn new(capacity: usize) -> Result<Self, PolicyAuditError> {
        Self::with_baseline_revision(capacity, None)
    }

    /// Start a fresh in-memory log after loading a trusted persisted policy.
    /// The first new audit record must be exactly baseline_revision + 1.
    /// This does not restore historical audit entries or authenticate the baseline.
    pub fn with_baseline_revision(
        capacity: usize,
        baseline_revision: Option<u64>,
    ) -> Result<Self, PolicyAuditError> {
        if capacity == 0 || capacity > MAX_POLICY_AUDIT_RECORDS {
            return Err(PolicyAuditError::InvalidCapacity);
        }
        if baseline_revision == Some(0) {
            return Err(PolicyAuditError::RevisionConflict);
        }
        Ok(Self {
            records: VecDeque::with_capacity(capacity),
            capacity,
            retained_changes: 0,
            next_sequence: 1,
            last_revision: baseline_revision,
            evicted_records: 0,
            evicted_changes: 0,
        })
    }
    pub fn records(&self) -> &VecDeque<PolicyAuditRecord> {
        &self.records
    }
    pub fn evicted_records(&self) -> u64 {
        self.evicted_records
    }
    pub fn evicted_changes(&self) -> u64 {
        self.evicted_changes
    }
    pub fn retained_changes(&self) -> usize {
        self.retained_changes
    }

    pub(crate) fn preflight(
        &self,
        policy_revision: u64,
        changes: &[BrokerPolicyChange],
    ) -> Result<(), PolicyAuditError> {
        if changes.len() > MAX_POLICY_AUDIT_CHANGES_PER_RECORD {
            return Err(PolicyAuditError::TooManyChanges);
        }
        self.next_sequence
            .checked_add(1)
            .ok_or(PolicyAuditError::SequenceExhausted)?;
        let expected_revision = match self.last_revision {
            Some(revision) => revision
                .checked_add(1)
                .ok_or(PolicyAuditError::RevisionConflict)?,
            None => 1,
        };
        if policy_revision != expected_revision {
            return Err(PolicyAuditError::RevisionConflict);
        }
        Ok(())
    }
    pub(crate) fn record_committed(
        &mut self,
        policy_revision: u64,
        changes: Vec<BrokerPolicyChange>,
    ) -> Result<(), PolicyAuditError> {
        self.preflight(policy_revision, &changes)?;
        while self.records.len() >= self.capacity
            || self.retained_changes.saturating_add(changes.len())
                > MAX_POLICY_AUDIT_RETAINED_CHANGES
        {
            let Some(oldest) = self.records.pop_front() else {
                break;
            };
            self.retained_changes -= oldest.changes.len();
            self.evicted_records = self.evicted_records.saturating_add(1);
            self.evicted_changes = self
                .evicted_changes
                .saturating_add(oldest.changes.len() as u64);
        }
        let sequence = self.next_sequence;
        self.next_sequence = sequence
            .checked_add(1)
            .ok_or(PolicyAuditError::SequenceExhausted)?;
        self.retained_changes += changes.len();
        self.last_revision = Some(policy_revision);
        self.records.push_back(PolicyAuditRecord {
            sequence,
            policy_revision,
            changes,
        });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::broker_policy::{AppId, BrokerPolicyChangeKind};
    fn change() -> BrokerPolicyChange {
        BrokerPolicyChange {
            app: AppId::new("publisher.product").unwrap(),
            kind: BrokerPolicyChangeKind::ApplicationRegistered,
        }
    }
    #[test]
    fn rejects_invalid_capacity() {
        assert_eq!(
            PolicyAuditLog::new(0).err(),
            Some(PolicyAuditError::InvalidCapacity)
        );
        assert_eq!(
            PolicyAuditLog::new(MAX_POLICY_AUDIT_RECORDS + 1).err(),
            Some(PolicyAuditError::InvalidCapacity)
        );
    }
    #[test]
    fn committed_record_revalidates_its_revision_before_mutating_history() {
        let mut log = PolicyAuditLog::new(4).unwrap();
        log.record_committed(1, vec![change()]).unwrap();
        assert_eq!(
            log.record_committed(3, vec![change()]),
            Err(PolicyAuditError::RevisionConflict)
        );
        assert_eq!(log.records().len(), 1);
        assert_eq!(log.records()[0].policy_revision, 1);
    }

    #[test]
    fn records_exact_changes_against_revision_in_sequence_order() {
        let mut log = PolicyAuditLog::with_baseline_revision(4, Some(1)).unwrap();
        log.record_committed(2, vec![change()]).unwrap();
        log.record_committed(3, Vec::new()).unwrap();
        assert_eq!(log.records()[0].sequence, 1);
        assert_eq!(log.records()[0].policy_revision, 2);
        assert_eq!(log.records()[0].changes, vec![change()]);
        assert_eq!(log.records()[1].sequence, 2);
        assert_eq!(log.records()[1].policy_revision, 3);
    }
    #[test]
    fn eviction_tracks_retained_and_removed_change_counts() {
        let mut log = PolicyAuditLog::new(2).unwrap();
        log.record_committed(1, vec![change()]).unwrap();
        log.record_committed(2, vec![change(), change()]).unwrap();
        log.record_committed(3, vec![change()]).unwrap();
        assert_eq!(log.records().len(), 2);
        assert_eq!(log.records()[0].policy_revision, 2);
        assert_eq!(log.retained_changes(), 3);
        assert_eq!(log.evicted_records(), 1);
        assert_eq!(log.evicted_changes(), 1);
    }
    #[test]
    fn oversized_record_is_rejected_without_mutation() {
        let mut log = PolicyAuditLog::new(2).unwrap();
        let changes = vec![change(); MAX_POLICY_AUDIT_CHANGES_PER_RECORD + 1];
        assert_eq!(
            log.record_committed(1, changes),
            Err(PolicyAuditError::TooManyChanges)
        );
        assert!(log.records().is_empty());
        assert_eq!(log.retained_changes(), 0);
    }
    #[test]
    fn rejects_revision_gaps_duplicates_and_rollback_without_mutation() {
        let mut log = PolicyAuditLog::new(4).unwrap();
        assert_eq!(
            log.record_committed(2, vec![change()]),
            Err(PolicyAuditError::RevisionConflict)
        );
        assert!(log.records().is_empty());
        log.record_committed(1, vec![change()]).unwrap();
        assert_eq!(
            log.record_committed(1, vec![change()]),
            Err(PolicyAuditError::RevisionConflict)
        );
        assert_eq!(
            log.record_committed(3, vec![change()]),
            Err(PolicyAuditError::RevisionConflict)
        );
        assert_eq!(log.records().len(), 1);
        assert_eq!(log.record_committed(2, vec![change()]), Ok(()));
    }

    #[test]
    fn can_continue_after_a_trusted_existing_policy_revision() {
        let mut log = PolicyAuditLog::with_baseline_revision(4, Some(17)).unwrap();
        assert_eq!(
            log.record_committed(17, vec![change()]),
            Err(PolicyAuditError::RevisionConflict)
        );
        log.record_committed(18, vec![change()]).unwrap();
        assert_eq!(log.records()[0].policy_revision, 18);
    }

    #[test]
    fn rejects_zero_baseline_revision() {
        assert_eq!(
            PolicyAuditLog::with_baseline_revision(4, Some(0)).err(),
            Some(PolicyAuditError::RevisionConflict)
        );
    }
}
