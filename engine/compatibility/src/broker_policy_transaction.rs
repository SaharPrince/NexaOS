//! Reviewable, revision-bound broker permission transactions.
//!
//! Changes are staged on a private policy copy and can be previewed before
//! persistence. Commit uses the existing backend compare-and-swap contract;
//! stale transactions fail rather than overwriting newer user consent.

use crate::broker_policy::{
    AppId, BrokerPolicy, BrokerPolicyChange, BrokerPolicySnapshotError, Capability, NetworkEndpoint,
};
use crate::broker_policy_audit::{PolicyAuditError, PolicyAuditLog};
use crate::broker_policy_store::{
    commit_broker_policy, BrokerPolicyBackend, BrokerPolicyStoreError, VersionedBrokerPolicy,
    BROKER_POLICY_SCHEMA_VERSION,
};
use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BrokerPolicyTransactionError {
    InvalidBaseRevision,
    RevisionOverflow,
    InvalidPolicy(BrokerPolicySnapshotError),
    Persistence(BrokerPolicyStoreError),
    ReviewRequired,
    NoChanges,
    PreviewMismatch,
    Audit(PolicyAuditError),
}
impl fmt::Display for BrokerPolicyTransactionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidBaseRevision => {
                f.write_str("broker policy transaction requires a valid base revision")
            }
            Self::RevisionOverflow => f.write_str("broker policy transaction revision overflow"),
            Self::InvalidPolicy(error) => write!(
                f,
                "broker policy transaction contains invalid grants: {error}"
            ),
            Self::Persistence(error) => {
                write!(f, "broker policy transaction could not commit: {error}")
            }
            Self::ReviewRequired => {
                f.write_str("broker policy transaction requires confirmation of its exact preview")
            }
            Self::NoChanges => f.write_str("broker policy transaction contains no policy changes"),
            Self::PreviewMismatch => {
                f.write_str("confirmed broker policy preview does not match the current changes")
            }
            Self::Audit(error) => write!(f, "broker policy audit could not record commit: {error}"),
        }
    }
}
impl std::error::Error for BrokerPolicyTransactionError {}

#[derive(Debug, Clone)]
pub struct BrokerPolicyTransaction {
    base_revision: u64,
    base: BrokerPolicy,
    candidate: BrokerPolicy,
    reviewed: bool,
}

impl BrokerPolicyTransaction {
    pub fn begin(snapshot: VersionedBrokerPolicy) -> Result<Self, BrokerPolicyTransactionError> {
        if snapshot.schema_version != BROKER_POLICY_SCHEMA_VERSION || snapshot.revision == 0 {
            return Err(BrokerPolicyTransactionError::InvalidBaseRevision);
        }
        snapshot
            .policy
            .validate_snapshot()
            .map_err(BrokerPolicyTransactionError::InvalidPolicy)?;
        Ok(Self {
            base_revision: snapshot.revision,
            base: snapshot.policy.clone(),
            candidate: snapshot.policy,
            reviewed: false,
        })
    }

    pub fn register_application(&mut self, app: AppId) {
        self.reviewed = false;
        self.candidate.register_application(app);
    }
    pub fn revoke_application(&mut self, app: &AppId) -> bool {
        self.reviewed = false;
        self.candidate.revoke_application(app)
    }
    pub fn grant_capability(&mut self, app: &AppId, capability: Capability) -> bool {
        self.reviewed = false;
        self.candidate.grant_capability(app, capability)
    }
    pub fn revoke_capability(&mut self, app: &AppId, capability: Capability) -> bool {
        self.reviewed = false;
        self.candidate.revoke_capability(app, capability)
    }
    pub fn grant_network_endpoint(&mut self, app: &AppId, endpoint: NetworkEndpoint) -> bool {
        self.reviewed = false;
        self.candidate.grant_network_endpoint(app, endpoint)
    }
    pub fn revoke_network_endpoint(&mut self, app: &AppId, endpoint: &NetworkEndpoint) -> bool {
        self.reviewed = false;
        self.candidate.revoke_network_endpoint(app, endpoint)
    }
    pub fn grant_download_path(&mut self, app: &AppId, relative_root: impl Into<String>) -> bool {
        self.reviewed = false;
        self.candidate.grant_download_path(app, relative_root)
    }
    pub fn revoke_download_path(&mut self, app: &AppId, relative_root: &str) -> bool {
        self.reviewed = false;
        self.candidate.revoke_download_path(app, relative_root)
    }

    pub fn preview(&self) -> Vec<BrokerPolicyChange> {
        self.base.changes_to(&self.candidate)
    }

    pub fn candidate(&self) -> &BrokerPolicy {
        &self.candidate
    }

    pub fn has_changes(&self) -> bool {
        !self.preview().is_empty()
    }

    /// Confirm only the exact change list that the caller displayed for review.
    /// This is a UI-flow guard, not proof of user identity or cryptographic consent.
    pub fn confirm_preview(
        &mut self,
        displayed_changes: &[BrokerPolicyChange],
    ) -> Result<(), BrokerPolicyTransactionError> {
        if self.preview() != displayed_changes {
            self.reviewed = false;
            return Err(BrokerPolicyTransactionError::PreviewMismatch);
        }
        self.reviewed = true;
        Ok(())
    }

    /// Commit a reviewed change and correlate it with the resulting policy revision.
    /// Audit capacity is checked before the policy CAS.
    pub fn commit_with_audit<B: BrokerPolicyBackend>(
        self,
        backend: &mut B,
        audit: &mut PolicyAuditLog,
    ) -> Result<VersionedBrokerPolicy, BrokerPolicyTransactionError> {
        if !self.reviewed {
            return Err(BrokerPolicyTransactionError::ReviewRequired);
        }
        let changes = self.preview();
        if changes.is_empty() {
            return Err(BrokerPolicyTransactionError::NoChanges);
        }
        let expected_revision = self
            .base_revision
            .checked_add(1)
            .ok_or(BrokerPolicyTransactionError::RevisionOverflow)?;
        audit
            .preflight(expected_revision, &changes)
            .map_err(BrokerPolicyTransactionError::Audit)?;
        let saved = self.commit(backend)?;
        audit
            .record_committed(saved.revision, changes)
            .map_err(BrokerPolicyTransactionError::Audit)?;
        Ok(saved)
    }

    /// Persist exactly base_revision + 1. The backend's atomic CAS rejects a
    /// stale transaction if another writer has already changed the policy.
    pub fn commit<B: BrokerPolicyBackend>(
        self,
        backend: &mut B,
    ) -> Result<VersionedBrokerPolicy, BrokerPolicyTransactionError> {
        if !self.reviewed {
            return Err(BrokerPolicyTransactionError::ReviewRequired);
        }
        if self.preview().is_empty() {
            return Err(BrokerPolicyTransactionError::NoChanges);
        }
        let revision = self
            .base_revision
            .checked_add(1)
            .ok_or(BrokerPolicyTransactionError::RevisionOverflow)?;
        let replacement = VersionedBrokerPolicy {
            schema_version: BROKER_POLICY_SCHEMA_VERSION,
            revision,
            policy: self.candidate,
        };
        commit_broker_policy(backend, replacement.clone())
            .map_err(BrokerPolicyTransactionError::Persistence)?;
        Ok(replacement)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::broker_policy::BrokerPolicyChangeKind;

    #[derive(Default)]
    struct MemoryBackend(Option<VersionedBrokerPolicy>);
    impl BrokerPolicyBackend for MemoryBackend {
        fn load(&mut self) -> Result<Option<VersionedBrokerPolicy>, BrokerPolicyStoreError> {
            Ok(self.0.clone())
        }
        fn compare_and_swap(
            &mut self,
            expected_revision: Option<u64>,
            replacement: &VersionedBrokerPolicy,
        ) -> Result<(), BrokerPolicyStoreError> {
            if self.0.as_ref().map(|item| item.revision) != expected_revision {
                return Err(BrokerPolicyStoreError::RevisionConflict);
            }
            self.0 = Some(replacement.clone());
            Ok(())
        }
    }

    fn app() -> AppId {
        AppId::new("publisher.product").unwrap()
    }
    fn snapshot(revision: u64) -> VersionedBrokerPolicy {
        let mut policy = BrokerPolicy::default();
        policy.register_application(app());
        VersionedBrokerPolicy {
            schema_version: BROKER_POLICY_SCHEMA_VERSION,
            revision,
            policy,
        }
    }

    #[test]
    fn preview_lists_exact_grants_before_commit() {
        let mut tx = BrokerPolicyTransaction::begin(snapshot(4)).unwrap();
        tx.grant_capability(&app(), Capability::ReadDownloads);
        tx.grant_download_path(&app(), "School");
        let changes = tx.preview();
        assert!(changes.contains(&BrokerPolicyChange {
            app: app(),
            kind: BrokerPolicyChangeKind::CapabilityGranted(Capability::ReadDownloads),
        }));
        assert!(changes.contains(&BrokerPolicyChange {
            app: app(),
            kind: BrokerPolicyChangeKind::DownloadsPathGranted("School".into()),
        }));
    }

    #[test]
    fn commit_persists_next_revision_after_explicit_review() {
        let base = snapshot(1);
        let mut backend = MemoryBackend(Some(base.clone()));
        let mut tx = BrokerPolicyTransaction::begin(base).unwrap();
        tx.grant_capability(&app(), Capability::ReadAppData);
        assert_eq!(tx.preview().len(), 1);
        let displayed = tx.preview();
        tx.confirm_preview(&displayed).unwrap();
        let saved = tx.commit(&mut backend).unwrap();
        assert_eq!(saved.revision, 2);
        assert_eq!(backend.0, Some(saved));
    }

    #[test]
    fn stale_transaction_cannot_overwrite_a_newer_policy() {
        let base = snapshot(1);
        let mut backend = MemoryBackend(Some(snapshot(2)));
        let mut tx = BrokerPolicyTransaction::begin(base).unwrap();
        tx.grant_capability(&app(), Capability::ReadAppData);
        let displayed = tx.preview();
        tx.confirm_preview(&displayed).unwrap();
        assert!(matches!(
            tx.commit(&mut backend),
            Err(BrokerPolicyTransactionError::Persistence(
                BrokerPolicyStoreError::RevisionConflict
            ))
        ));
        assert_eq!(backend.0.unwrap().revision, 2);
    }

    #[test]
    fn commit_requires_exact_preview_confirmation() {
        let mut tx = BrokerPolicyTransaction::begin(snapshot(1)).unwrap();
        tx.grant_capability(&app(), Capability::ReadDownloads);
        let unreviewed = tx.clone();
        assert_eq!(
            unreviewed
                .commit(&mut MemoryBackend(Some(snapshot(1))))
                .err(),
            Some(BrokerPolicyTransactionError::ReviewRequired)
        );
        let incorrect = Vec::new();
        assert_eq!(
            tx.confirm_preview(&incorrect),
            Err(BrokerPolicyTransactionError::PreviewMismatch)
        );
        let displayed = tx.preview();
        tx.confirm_preview(&displayed).unwrap();
        tx.grant_capability(&app(), Capability::WriteAppData);
        assert_eq!(
            tx.commit(&mut MemoryBackend(Some(snapshot(1)))).err(),
            Some(BrokerPolicyTransactionError::ReviewRequired)
        );
    }

    #[test]
    fn reviewed_commit_is_correlated_with_policy_audit_revision() {
        let base = snapshot(1);
        let mut backend = MemoryBackend(Some(base.clone()));
        let mut audit = PolicyAuditLog::with_baseline_revision(4, Some(1)).unwrap();
        let mut tx = BrokerPolicyTransaction::begin(base).unwrap();
        tx.grant_capability(&app(), Capability::ReadAppData);
        let displayed = tx.preview();
        tx.confirm_preview(&displayed).unwrap();
        let saved = tx.commit_with_audit(&mut backend, &mut audit).unwrap();
        assert_eq!(saved.revision, 2);
        assert_eq!(audit.records().len(), 1);
        assert_eq!(audit.records()[0].policy_revision, saved.revision);
        assert_eq!(audit.records()[0].changes, displayed);
    }
    #[test]
    fn failed_policy_commit_does_not_create_audit_record() {
        let base = snapshot(1);
        let mut backend = MemoryBackend(Some(snapshot(2)));
        let mut audit = PolicyAuditLog::new(4).unwrap();
        let mut tx = BrokerPolicyTransaction::begin(base).unwrap();
        let displayed = tx.preview();
        tx.confirm_preview(&displayed).unwrap();
        assert!(tx.commit_with_audit(&mut backend, &mut audit).is_err());
        assert!(audit.records().is_empty());
    }

    #[test]
    fn no_op_transaction_cannot_advance_revision_or_create_audit_entry() {
        let base = snapshot(1);
        let mut backend = MemoryBackend(Some(base.clone()));
        let mut audit = PolicyAuditLog::new(4).unwrap();
        let mut tx = BrokerPolicyTransaction::begin(base.clone()).unwrap();
        assert!(!tx.has_changes());
        let displayed = tx.preview();
        tx.confirm_preview(&displayed).unwrap();
        assert_eq!(
            tx.commit_with_audit(&mut backend, &mut audit).err(),
            Some(BrokerPolicyTransactionError::NoChanges)
        );
        assert_eq!(backend.0, Some(base));
        assert!(audit.records().is_empty());
    }

    #[test]
    fn idempotent_mutation_does_not_create_a_false_change() {
        let mut base = snapshot(1);
        let app = app();
        base.policy.grant_capability(&app, Capability::ReadAppData);
        let mut tx = BrokerPolicyTransaction::begin(base).unwrap();
        assert!(!tx.grant_capability(&app, Capability::ReadAppData));
        assert!(!tx.has_changes());
    }
}
