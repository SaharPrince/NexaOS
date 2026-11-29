//! Versioned broker permission snapshot and atomic persistence contract.
//!
//! This module does not provide protected storage. Production implementations
//! must enforce privileged ownership, durable atomic compare-and-swap, and
//! protection against untrusted modification and replay.

use crate::broker_policy::{BrokerPolicy, BrokerPolicySnapshotError, MAX_BROKER_POLICY_BYTES};
use serde::{Deserialize, Serialize};
use std::fmt;

pub const BROKER_POLICY_SCHEMA_VERSION: u32 = 1;
pub const MAX_VERSIONED_BROKER_POLICY_BYTES: usize = MAX_BROKER_POLICY_BYTES + 128;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VersionedBrokerPolicy {
    pub schema_version: u32,
    pub revision: u64,
    pub policy: BrokerPolicy,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BrokerPolicyStoreError {
    InputTooLarge,
    InvalidEncoding,
    UnsupportedSchema(u32),
    InvalidRevision,
    RevisionConflict,
    RevisionOverflow,
    Backend(&'static str),
    Policy(BrokerPolicySnapshotError),
}
impl fmt::Display for BrokerPolicyStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InputTooLarge => f.write_str("versioned broker policy exceeds its size limit"),
            Self::InvalidEncoding => f.write_str("versioned broker policy encoding is invalid"),
            Self::UnsupportedSchema(version) => {
                write!(f, "unsupported broker policy schema: {version}")
            }
            Self::InvalidRevision => f.write_str("broker policy revision must be non-zero"),
            Self::RevisionConflict => f.write_str("broker policy changed concurrently"),
            Self::RevisionOverflow => f.write_str("broker policy revision overflow"),
            Self::Backend(message) => write!(f, "broker policy backend failure: {message}"),
            Self::Policy(error) => write!(f, "broker policy is invalid: {error}"),
        }
    }
}
impl std::error::Error for BrokerPolicyStoreError {}
impl From<BrokerPolicySnapshotError> for BrokerPolicyStoreError {
    fn from(error: BrokerPolicySnapshotError) -> Self {
        Self::Policy(error)
    }
}

/// The backend must atomically compare the expected revision, durably replace
/// the complete snapshot, and restrict writes to a trusted broker identity.
/// The implementation must also serialize concurrent writers across processes,
/// fsync the replacement and containing directory before reporting success, and
/// reject rollback using a protected monotonic anchor (not just the replaceable file).
/// None means the store must still be empty. This interface alone provides no
/// confidentiality, authenticity, anti-rollback, or filesystem enforcement.
pub trait BrokerPolicyBackend {
    fn load(&mut self) -> Result<Option<VersionedBrokerPolicy>, BrokerPolicyStoreError>;
    fn compare_and_swap(
        &mut self,
        expected_revision: Option<u64>,
        replacement: &VersionedBrokerPolicy,
    ) -> Result<(), BrokerPolicyStoreError>;
}

pub fn parse_versioned_broker_policy(
    input: &str,
) -> Result<VersionedBrokerPolicy, BrokerPolicyStoreError> {
    if input.len() > MAX_VERSIONED_BROKER_POLICY_BYTES {
        return Err(BrokerPolicyStoreError::InputTooLarge);
    }
    let snapshot: VersionedBrokerPolicy =
        serde_json::from_str(input).map_err(|_| BrokerPolicyStoreError::InvalidEncoding)?;
    validate(&snapshot)?;
    Ok(snapshot)
}

pub fn encode_versioned_broker_policy(
    snapshot: &VersionedBrokerPolicy,
) -> Result<String, BrokerPolicyStoreError> {
    validate(snapshot)?;
    let encoded =
        serde_json::to_string(snapshot).map_err(|_| BrokerPolicyStoreError::InvalidEncoding)?;
    if encoded.len() > MAX_VERSIONED_BROKER_POLICY_BYTES {
        return Err(BrokerPolicyStoreError::InputTooLarge);
    }
    Ok(encoded)
}

/// Load and validate a complete policy snapshot from the backend.
///
/// Backends are not trusted to return valid data merely because they implement
/// this trait. Callers receive no policy if decoding, schema, revision, or grant
/// validation fails; they must fail closed rather than fall back to stale grants.
pub fn load_broker_policy<B: BrokerPolicyBackend>(
    backend: &mut B,
) -> Result<Option<VersionedBrokerPolicy>, BrokerPolicyStoreError> {
    let snapshot = backend.load()?;
    if let Some(snapshot) = snapshot.as_ref() {
        validate(snapshot)?;
    }
    Ok(snapshot)
}

/// Commit exactly the next revision; concurrent writers and revision rollback
/// are rejected before the backend's atomic compare-and-swap is attempted.
pub fn commit_broker_policy<B: BrokerPolicyBackend>(
    backend: &mut B,
    replacement: VersionedBrokerPolicy,
) -> Result<(), BrokerPolicyStoreError> {
    validate(&replacement)?;
    let current = backend.load()?;
    let expected_revision = match current.as_ref() {
        Some(snapshot) => {
            validate(snapshot)?;
            Some(snapshot.revision)
        }
        None => None,
    };
    let expected_next = match expected_revision {
        Some(revision) => revision
            .checked_add(1)
            .ok_or(BrokerPolicyStoreError::RevisionOverflow)?,
        None => 1,
    };
    if replacement.revision != expected_next {
        return Err(BrokerPolicyStoreError::RevisionConflict);
    }
    backend.compare_and_swap(expected_revision, &replacement)
}

fn validate(snapshot: &VersionedBrokerPolicy) -> Result<(), BrokerPolicyStoreError> {
    if snapshot.schema_version != BROKER_POLICY_SCHEMA_VERSION {
        return Err(BrokerPolicyStoreError::UnsupportedSchema(
            snapshot.schema_version,
        ));
    }
    if snapshot.revision == 0 {
        return Err(BrokerPolicyStoreError::InvalidRevision);
    }
    snapshot.policy.validate_snapshot()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::broker_policy::{AppId, BrokerDecision, BrokerOperation, Capability, DenyReason};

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
            if self.0.as_ref().map(|value| value.revision) != expected_revision {
                return Err(BrokerPolicyStoreError::RevisionConflict);
            }
            self.0 = Some(replacement.clone());
            Ok(())
        }
    }

    fn snapshot(revision: u64) -> VersionedBrokerPolicy {
        let mut policy = BrokerPolicy::default();
        let app = AppId::new("publisher.product").unwrap();
        policy.register_application(app.clone());
        policy.grant_capability(&app, Capability::ReadAppData);
        VersionedBrokerPolicy {
            schema_version: BROKER_POLICY_SCHEMA_VERSION,
            revision,
            policy,
        }
    }

    #[test]
    fn versioned_snapshot_round_trips_and_keeps_policy_deny_by_default() {
        let encoded = encode_versioned_broker_policy(&snapshot(1)).unwrap();
        let decoded = parse_versioned_broker_policy(&encoded).unwrap();
        let app = AppId::new("publisher.product").unwrap();
        assert_eq!(
            decoded.policy.authorize(
                &app,
                &BrokerOperation::ReadAppData {
                    relative_path: "settings.json".into()
                }
            ),
            BrokerDecision::Allow(Capability::ReadAppData)
        );
        assert_eq!(
            decoded.policy.authorize(
                &app,
                &BrokerOperation::WriteAppData {
                    relative_path: "settings.json".into()
                }
            ),
            BrokerDecision::Deny(DenyReason::CapabilityNotGranted)
        );
    }

    #[test]
    fn commit_requires_first_revision_then_exactly_next_revision() {
        let mut backend = MemoryBackend::default();
        assert!(commit_broker_policy(&mut backend, snapshot(1)).is_ok());
        assert!(commit_broker_policy(&mut backend, snapshot(3)).is_err());
        assert!(commit_broker_policy(&mut backend, snapshot(2)).is_ok());
        assert_eq!(backend.0.unwrap().revision, 2);
    }

    #[test]
    fn stale_or_zero_revisions_are_rejected() {
        let mut backend = MemoryBackend(Some(snapshot(4)));
        assert_eq!(
            commit_broker_policy(&mut backend, snapshot(4)),
            Err(BrokerPolicyStoreError::RevisionConflict)
        );
        assert_eq!(
            encode_versioned_broker_policy(&snapshot(0)),
            Err(BrokerPolicyStoreError::InvalidRevision)
        );
    }

    #[test]
    fn parser_rejects_unknown_fields_and_unsupported_versions() {
        assert_eq!(
            parse_versioned_broker_policy(
                r#"{"schema_version":1,"revision":1,"policy":{"applications":{}},"extra":1}"#
            ),
            Err(BrokerPolicyStoreError::InvalidEncoding)
        );
        let unsupported = VersionedBrokerPolicy {
            schema_version: 2,
            revision: 1,
            policy: BrokerPolicy::default(),
        };
        assert_eq!(
            encode_versioned_broker_policy(&unsupported),
            Err(BrokerPolicyStoreError::UnsupportedSchema(2))
        );
    }
    #[test]
    fn load_validates_backend_snapshot_before_exposing_policy() {
        let valid = snapshot(7);
        let loaded = load_broker_policy(&mut MemoryBackend(Some(valid.clone()))).unwrap();
        assert_eq!(loaded, Some(valid));

        let invalid_revision = VersionedBrokerPolicy {
            revision: 0,
            ..snapshot(1)
        };
        assert_eq!(
            load_broker_policy(&mut MemoryBackend(Some(invalid_revision))),
            Err(BrokerPolicyStoreError::InvalidRevision)
        );

        let unsupported = VersionedBrokerPolicy {
            schema_version: 9,
            ..snapshot(1)
        };
        assert_eq!(
            load_broker_policy(&mut MemoryBackend(Some(unsupported))),
            Err(BrokerPolicyStoreError::UnsupportedSchema(9))
        );
    }

    #[test]
    fn missing_policy_is_distinct_from_invalid_policy() {
        assert_eq!(load_broker_policy(&mut MemoryBackend(None)).unwrap(), None);
    }
}
