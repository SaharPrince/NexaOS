//! Reviewable, revision-bound broker permission transactions.
//!
//! Changes are staged on a private policy copy and can be previewed before
//! persistence. Commit uses the existing backend compare-and-swap contract;
//! stale transactions fail rather than overwriting newer user consent.

use crate::broker_policy::{
    AppId, BrokerPolicy, BrokerPolicyChange, Capability, NetworkEndpoint,
};
use crate::broker_policy_store::{
    commit_broker_policy, BrokerPolicyBackend, BrokerPolicyStoreError,
    VersionedBrokerPolicy, BROKER_POLICY_SCHEMA_VERSION,
};
use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BrokerPolicyTransactionError {
    InvalidBaseRevision,
    RevisionOverflow,
    InvalidPolicy(BrokerPolicySnapshotError),
    Persistence(BrokerPolicyStoreError),
}
impl fmt::Display for BrokerPolicyTransactionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidBaseRevision => f.write_str("broker policy transaction requires a valid base revision"),
            Self::RevisionOverflow => f.write_str("broker policy transaction revision overflow"),
            Self::InvalidPolicy(error) => write!(f, "broker policy transaction contains invalid grants: {error}"),
            Self::Persistence(error) => write!(f, "broker policy transaction could not commit: {error}"),
        }
    }
}
impl std::error::Error for BrokerPolicyTransactionError {}

#[derive(Debug, Clone)]
pub struct BrokerPolicyTransaction {
    base_revision: u64,
    base: BrokerPolicy,
    candidate: BrokerPolicy,
}

impl BrokerPolicyTransaction {
    pub fn begin(snapshot: VersionedBrokerPolicy) -> Result<Self, BrokerPolicyTransactionError> {
        if snapshot.schema_version != BROKER_POLICY_SCHEMA_VERSION || snapshot.revision == 0 {
            return Err(BrokerPolicyTransactionError::InvalidBaseRevision);
        }
        snapshot.policy.validate_snapshot()
            .map_err(BrokerPolicyTransactionError::InvalidPolicy)?;
        Ok(Self {
            base_revision: snapshot.revision,
            base: snapshot.policy.clone(),
            candidate: snapshot.policy,
        })
    }

    pub fn register_application(&mut self, app: AppId) {
        self.candidate.register_application(app);
    }
    pub fn revoke_application(&mut self, app: &AppId) -> bool {
        self.candidate.revoke_application(app)
    }
    pub fn grant_capability(&mut self, app: &AppId, capability: Capability) -> bool {
        self.candidate.grant_capability(app, capability)
    }
    pub fn revoke_capability(&mut self, app: &AppId, capability: Capability) -> bool {
        self.candidate.revoke_capability(app, capability)
    }
    pub fn grant_network_endpoint(&mut self, app: &AppId, endpoint: NetworkEndpoint) -> bool {
        self.candidate.grant_network_endpoint(app, endpoint)
    }
    pub fn revoke_network_endpoint(&mut self, app: &AppId, endpoint: &NetworkEndpoint) -> bool {
        self.candidate.revoke_network_endpoint(app, endpoint)
    }
    pub fn grant_download_path(
        &mut self,
        app: &AppId,
        relative_root: impl Into<String>,
    ) -> bool {
        self.candidate.grant_download_path(app, relative_root)
    }
    pub fn revoke_download_path(&mut self, app: &AppId, relative_root: &str) -> bool {
        self.candidate.revoke_download_path(app, relative_root)
    }

    pub fn preview(&self) -> Vec<BrokerPolicyChange> {
        self.base.changes_to(&self.candidate)
    }

    pub fn candidate(&self) -> &BrokerPolicy { &self.candidate }

    /// Persist exactly base_revision + 1. The backend's atomic CAS rejects a
    /// stale transaction if another writer has already changed the policy.
    pub fn commit<B: BrokerPolicyBackend>(
        self,
        backend: &mut B,
    ) -> Result<VersionedBrokerPolicy, BrokerPolicyTransactionError> {
        let revision = self.base_revision.checked_add(1)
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

    fn app() -> AppId { AppId::new("publisher.product").unwrap() }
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
        let saved = tx.commit(&mut backend).unwrap();
        assert_eq!(saved.revision, 2);
        assert_eq!(backend.0, Some(saved));
    }

    #[test]
    fn stale_transaction_cannot_overwrite_a_newer_policy() {
        let base = snapshot(1);
        let mut backend = MemoryBackend(Some(snapshot(2)));
        let tx = BrokerPolicyTransaction::begin(base).unwrap();
        assert!(matches!(
            tx.commit(&mut backend),
            Err(BrokerPolicyTransactionError::Persistence(
                BrokerPolicyStoreError::RevisionConflict
            ))
        ));
        assert_eq!(backend.0.unwrap().revision, 2);
    }

}
