//! Versioned update journal and monotonic-state persistence contract.
//!
//! The journal codec and transition checks are implemented here. A production
//! backend must provide crash-safe, durable compare-and-swap semantics backed
//! by storage that an unprivileged application cannot rewrite. The in-memory
//! test backend is not suitable for production or anti-rollback protection.

use crate::update_transaction::{
    valid_slot_id, UpdatePhase, UpdateTransaction, UPDATE_TRANSACTION_SCHEMA_VERSION,
};
use serde::{Deserialize, Serialize};
use std::fmt;

pub const UPDATE_JOURNAL_SCHEMA_VERSION: u32 = 1;
pub const MAX_UPDATE_JOURNAL_BYTES: usize = 16 * 1024;
pub const MAX_SLOT_ID_BYTES: usize = 96;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateJournalSnapshot {
    pub schema_version: u32,
    pub revision: u64,
    pub minimum_release_sequence: u64,
    pub minimum_security_epoch: u64,
    pub transaction: Option<UpdateTransaction>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateJournalError {
    InputTooLarge,
    InvalidEncoding,
    UnsupportedSchema(u32),
    InvalidRevision,
    InvalidFloor,
    InvalidSlotIdentity,
    InvalidTransactionState,
    RollbackAttempt(&'static str),
    RevisionConflict,
    RevisionOverflow,
    Backend(&'static str),
}

impl fmt::Display for UpdateJournalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InputTooLarge => f.write_str("update journal exceeds its size limit"),
            Self::InvalidEncoding => f.write_str("update journal encoding is invalid"),
            Self::UnsupportedSchema(v) => write!(f, "unsupported update journal schema: {v}"),
            Self::InvalidRevision => f.write_str("update journal revision must be non-zero"),
            Self::InvalidFloor => f.write_str("trusted rollback floors must be non-zero"),
            Self::InvalidSlotIdentity => {
                f.write_str("update journal contains an invalid slot identity")
            }
            Self::InvalidTransactionState => f.write_str(
                "update journal contains an impossible phase and boot-attempt combination",
            ),
            Self::RollbackAttempt(field) => {
                write!(f, "update journal attempted to decrease trusted {field}")
            }
            Self::RevisionConflict => f.write_str("update journal changed concurrently"),
            Self::RevisionOverflow => f.write_str("update journal revision overflow"),
            Self::Backend(message) => write!(f, "update journal backend failure: {message}"),
        }
    }
}
impl std::error::Error for UpdateJournalError {}

/// Storage adapter contract. compare_and_swap MUST atomically compare the
/// current revision with expected_revision, durably replace the complete
/// snapshot, and make the replacement survive a successful return. None
/// means the store must still be empty. Implementations must reject writes from
/// untrusted callers and must not silently fall back to ordinary user storage.
///
/// This trait is an interface, not an implementation of protected persistence.
pub trait UpdateJournalBackend {
    fn load(&mut self) -> Result<Option<UpdateJournalSnapshot>, UpdateJournalError>;

    fn compare_and_swap(
        &mut self,
        expected_revision: Option<u64>,
        replacement: &UpdateJournalSnapshot,
    ) -> Result<(), UpdateJournalError>;
}

pub fn parse_update_journal_json(input: &str) -> Result<UpdateJournalSnapshot, UpdateJournalError> {
    if input.len() > MAX_UPDATE_JOURNAL_BYTES {
        return Err(UpdateJournalError::InputTooLarge);
    }
    let snapshot: UpdateJournalSnapshot =
        serde_json::from_str(input).map_err(|_| UpdateJournalError::InvalidEncoding)?;
    validate_snapshot(&snapshot)?;
    Ok(snapshot)
}

pub fn encode_update_journal_json(
    snapshot: &UpdateJournalSnapshot,
) -> Result<String, UpdateJournalError> {
    validate_snapshot(snapshot)?;
    let encoded =
        serde_json::to_string(snapshot).map_err(|_| UpdateJournalError::InvalidEncoding)?;
    if encoded.len() > MAX_UPDATE_JOURNAL_BYTES {
        return Err(UpdateJournalError::InputTooLarge);
    }
    Ok(encoded)
}

/// Commit a complete journal snapshot without allowing concurrent writers or
/// a decrease in either trusted rollback floor. Backend durability and
/// access-control guarantees remain mandatory for production use.
pub fn commit_update_journal<B: UpdateJournalBackend>(
    backend: &mut B,
    replacement: UpdateJournalSnapshot,
) -> Result<(), UpdateJournalError> {
    validate_snapshot(&replacement)?;
    let current = backend.load()?;
    let expected_revision = match current.as_ref() {
        Some(snapshot) => {
            validate_snapshot(snapshot)?;
            if replacement.minimum_release_sequence < snapshot.minimum_release_sequence {
                return Err(UpdateJournalError::RollbackAttempt("release sequence"));
            }
            if replacement.minimum_security_epoch < snapshot.minimum_security_epoch {
                return Err(UpdateJournalError::RollbackAttempt("security epoch"));
            }
            Some(snapshot.revision)
        }
        None => None,
    };

    let expected_next = match expected_revision {
        Some(revision) => revision
            .checked_add(1)
            .ok_or(UpdateJournalError::RevisionOverflow)?,
        None => 1,
    };
    if replacement.revision != expected_next {
        return Err(UpdateJournalError::RevisionConflict);
    }

    backend.compare_and_swap(expected_revision, &replacement)
}

fn validate_snapshot(snapshot: &UpdateJournalSnapshot) -> Result<(), UpdateJournalError> {
    if snapshot.schema_version != UPDATE_JOURNAL_SCHEMA_VERSION {
        return Err(UpdateJournalError::UnsupportedSchema(
            snapshot.schema_version,
        ));
    }
    if snapshot.revision == 0 {
        return Err(UpdateJournalError::InvalidRevision);
    }
    if snapshot.minimum_release_sequence == 0 || snapshot.minimum_security_epoch == 0 {
        return Err(UpdateJournalError::InvalidFloor);
    }
    if let Some(transaction) = &snapshot.transaction {
        if transaction.schema_version != UPDATE_TRANSACTION_SCHEMA_VERSION
            || transaction.release_sequence == 0
            || transaction.security_epoch == 0
            || transaction.boot_attempts > crate::update_transaction::MAX_BOOT_ATTEMPTS
        {
            return Err(UpdateJournalError::InvalidTransactionState);
        }
        if !valid_slot_id(&transaction.previous_slot_id)
            || !valid_slot_id(&transaction.candidate_slot_id)
            || transaction.previous_slot_id == transaction.candidate_slot_id
        {
            return Err(UpdateJournalError::InvalidSlotIdentity);
        }
        let attempts_valid = match transaction.phase {
            UpdatePhase::Created
            | UpdatePhase::MetadataAuthenticated
            | UpdatePhase::PayloadsVerified
            | UpdatePhase::Staged => transaction.boot_attempts == 0,
            UpdatePhase::AwaitingReboot => {
                transaction.boot_attempts < crate::update_transaction::MAX_BOOT_ATTEMPTS
            }
            UpdatePhase::BootingCandidate | UpdatePhase::HealthAccepted => {
                transaction.boot_attempts > 0
                    && transaction.boot_attempts <= crate::update_transaction::MAX_BOOT_ATTEMPTS
            }
            UpdatePhase::RolledBack => {
                transaction.boot_attempts == crate::update_transaction::MAX_BOOT_ATTEMPTS
            }
            UpdatePhase::Failed => {
                transaction.boot_attempts <= crate::update_transaction::MAX_BOOT_ATTEMPTS
            }
        };
        if !attempts_valid {
            return Err(UpdateJournalError::InvalidTransactionState);
        }
        if transaction.release_sequence < snapshot.minimum_release_sequence
            || transaction.security_epoch < snapshot.minimum_security_epoch
        {
            return Err(UpdateJournalError::RollbackAttempt(
                "transaction below trusted floor",
            ));
        }
        if transaction.phase == UpdatePhase::HealthAccepted
            && (snapshot.minimum_release_sequence < transaction.release_sequence
                || snapshot.minimum_security_epoch < transaction.security_epoch)
        {
            return Err(UpdateJournalError::RollbackAttempt(
                "accepted transaction floor",
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct MemoryBackend(Option<UpdateJournalSnapshot>);

    impl UpdateJournalBackend for MemoryBackend {
        fn load(&mut self) -> Result<Option<UpdateJournalSnapshot>, UpdateJournalError> {
            Ok(self.0.clone())
        }

        fn compare_and_swap(
            &mut self,
            expected_revision: Option<u64>,
            replacement: &UpdateJournalSnapshot,
        ) -> Result<(), UpdateJournalError> {
            let actual = self.0.as_ref().map(|snapshot| snapshot.revision);
            if actual != expected_revision {
                return Err(UpdateJournalError::RevisionConflict);
            }
            self.0 = Some(replacement.clone());
            Ok(())
        }
    }

    fn snapshot(revision: u64, release: u64, epoch: u64) -> UpdateJournalSnapshot {
        UpdateJournalSnapshot {
            schema_version: UPDATE_JOURNAL_SCHEMA_VERSION,
            revision,
            minimum_release_sequence: release,
            minimum_security_epoch: epoch,
            transaction: Some(
                UpdateTransaction::new(release, epoch, "slot-a".into(), "slot-b".into()).unwrap(),
            ),
        }
    }

    #[test]
    fn distinguishes_invalid_slot_identity_from_invalid_transaction_state() {
        let mut invalid_slot = snapshot(1, 10, 3);
        invalid_slot.transaction.as_mut().unwrap().candidate_slot_id = "../slot".into();
        assert_eq!(
            encode_update_journal_json(&invalid_slot),
            Err(UpdateJournalError::InvalidSlotIdentity)
        );

        let mut invalid_state = snapshot(1, 10, 3);
        invalid_state.transaction.as_mut().unwrap().boot_attempts =
            crate::update_transaction::MAX_BOOT_ATTEMPTS + 1;
        assert_eq!(
            encode_update_journal_json(&invalid_state),
            Err(UpdateJournalError::InvalidTransactionState)
        );
    }

    #[test]
    fn journal_round_trips_with_strict_schema() {
        let expected = snapshot(1, 10, 3);
        let encoded = encode_update_journal_json(&expected).unwrap();
        assert_eq!(parse_update_journal_json(&encoded).unwrap(), expected);
        assert!(parse_update_journal_json(
            &encoded.replace("\"revision\":1", "\"revision\":1,\"unknown\":true")
        )
        .is_err());
    }

    #[test]
    fn commits_initial_and_monotonic_revisions() {
        let mut backend = MemoryBackend::default();
        commit_update_journal(&mut backend, snapshot(1, 10, 3)).unwrap();
        commit_update_journal(&mut backend, snapshot(2, 11, 3)).unwrap();
        assert_eq!(backend.0.unwrap().revision, 2);
    }

    #[test]
    fn rejects_release_sequence_and_security_epoch_downgrades() {
        let mut backend = MemoryBackend::default();
        commit_update_journal(&mut backend, snapshot(1, 10, 3)).unwrap();
        assert_eq!(
            commit_update_journal(&mut backend, snapshot(2, 9, 3)),
            Err(UpdateJournalError::RollbackAttempt("release sequence"))
        );
        assert_eq!(
            commit_update_journal(&mut backend, snapshot(2, 10, 2)),
            Err(UpdateJournalError::RollbackAttempt("security epoch"))
        );
    }

    #[test]
    fn rejects_skipped_or_replayed_revisions() {
        let mut backend = MemoryBackend::default();
        assert_eq!(
            commit_update_journal(&mut backend, snapshot(2, 10, 3)),
            Err(UpdateJournalError::RevisionConflict)
        );
        commit_update_journal(&mut backend, snapshot(1, 10, 3)).unwrap();
        assert_eq!(
            commit_update_journal(&mut backend, snapshot(1, 10, 3)),
            Err(UpdateJournalError::RevisionConflict)
        );
    }

    #[test]
    fn accepted_transaction_must_be_reflected_in_trusted_floors() {
        let mut candidate = snapshot(1, 10, 3);
        candidate.transaction.as_mut().unwrap().phase = UpdatePhase::HealthAccepted;
        candidate.transaction.as_mut().unwrap().boot_attempts = 1;
        candidate.minimum_release_sequence = 9;
        let mut backend = MemoryBackend::default();
        assert_eq!(
            commit_update_journal(&mut backend, candidate),
            Err(UpdateJournalError::RollbackAttempt(
                "accepted transaction floor"
            ))
        );
    }

    #[test]
    fn pending_transaction_cannot_be_older_than_trusted_floors() {
        let mut candidate = snapshot(1, 9, 2);
        candidate.minimum_release_sequence = 10;
        candidate.minimum_security_epoch = 3;
        let mut backend = MemoryBackend::default();
        assert_eq!(
            commit_update_journal(&mut backend, candidate),
            Err(UpdateJournalError::RollbackAttempt(
                "transaction below trusted floor"
            ))
        );
    }

    #[test]
    fn rejects_impossible_phase_and_boot_attempt_combinations() {
        let mut before_boot = snapshot(1, 10, 3);
        before_boot.transaction.as_mut().unwrap().boot_attempts = 1;
        let mut backend = MemoryBackend::default();
        assert_eq!(
            commit_update_journal(&mut backend, before_boot),
            Err(UpdateJournalError::InvalidTransactionState)
        );

        let mut booting_without_attempt = snapshot(1, 10, 3);
        booting_without_attempt.transaction.as_mut().unwrap().phase = UpdatePhase::BootingCandidate;
        assert_eq!(
            commit_update_journal(&mut backend, booting_without_attempt),
            Err(UpdateJournalError::InvalidTransactionState)
        );

        let mut exhausted_but_pending = snapshot(1, 10, 3);
        exhausted_but_pending.transaction.as_mut().unwrap().phase = UpdatePhase::AwaitingReboot;
        exhausted_but_pending
            .transaction
            .as_mut()
            .unwrap()
            .boot_attempts = crate::update_transaction::MAX_BOOT_ATTEMPTS;
        assert_eq!(
            commit_update_journal(&mut backend, exhausted_but_pending),
            Err(UpdateJournalError::InvalidTransactionState)
        );
    }

    #[test]
    fn accepts_valid_in_progress_and_terminal_attempt_counts() {
        let mut backend = MemoryBackend::default();
        let mut booting = snapshot(1, 10, 3);
        booting.transaction.as_mut().unwrap().phase = UpdatePhase::BootingCandidate;
        booting.transaction.as_mut().unwrap().boot_attempts = 1;
        commit_update_journal(&mut backend, booting).unwrap();

        let mut terminal = snapshot(2, 10, 3);
        terminal.transaction.as_mut().unwrap().phase = UpdatePhase::RolledBack;
        terminal.transaction.as_mut().unwrap().boot_attempts =
            crate::update_transaction::MAX_BOOT_ATTEMPTS;
        commit_update_journal(&mut backend, terminal).unwrap();
    }

    #[test]
    fn rejects_untrusted_slot_path_syntax() {
        let mut invalid = snapshot(1, 10, 3);
        invalid.transaction.as_mut().unwrap().candidate_slot_id = "../root".into();
        let mut backend = MemoryBackend::default();
        assert_eq!(
            commit_update_journal(&mut backend, invalid),
            Err(UpdateJournalError::InvalidSlotIdentity)
        );
    }
}
