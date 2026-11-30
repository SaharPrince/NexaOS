//! Strict, bounded metadata model for future authenticated OS updates.
//!
//! This module validates structure and release policy fields only. It does
//! NOT verify signatures, authenticate keys, hash payloads, install packages,
//! or enforce anti-rollback in trusted persistent storage.

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fmt;

pub const RELEASE_MANIFEST_SCHEMA_VERSION: u32 = 1;
pub const MAX_RELEASE_MANIFEST_BYTES: usize = 1024 * 1024;
pub const MAX_RELEASE_PACKAGES: usize = 512;
pub const MAX_RELEASE_DEPENDENCIES: usize = 32;
pub const MAX_RELEASE_TEXT_BYTES: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReleaseChannel {
    Stable,
    Beta,
    Development,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReleaseArchitecture {
    Amd64,
    Arm64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseSignatureEnvelope {
    pub algorithm: String,
    pub key_id: String,
    /// Encoded signature bytes; cryptographic verification is performed by a
    /// separate trust-store implementation and is not present in this crate.
    pub signature: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleasePackage {
    pub id: String,
    pub version: String,
    pub architecture: ReleaseArchitecture,
    pub size_bytes: u64,
    pub sha256: String,
    pub dependencies: Vec<String>,
    pub sbom_ref: String,
    pub provenance_ref: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseManifest {
    pub schema_version: u32,
    pub product: String,
    pub channel: ReleaseChannel,
    pub architecture: ReleaseArchitecture,
    pub release_sequence: u64,
    pub security_epoch: u64,
    pub minimum_updater_version: String,
    pub packages: Vec<ReleasePackage>,
    pub signature: ReleaseSignatureEnvelope,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReleaseManifestError {
    InputTooLarge,
    InvalidJson,
    UnsupportedSchemaVersion(u32),
    InvalidIdentity(&'static str),
    InvalidSequence,
    InvalidPackageCount,
    DuplicatePackage(String),
    InvalidPackage(String),
    MissingDependency { package: String, dependency: String },
    DependencyCycle,
    InvalidSignatureEnvelope,
    PolicyMismatch(&'static str),
    UpdaterTooOld,
    RollbackDetected(&'static str),
    InvalidVersion(&'static str),
    PayloadSizeMismatch { expected: u64, observed: u64 },
    PayloadDigestMismatch,
    InvalidObservedDigest,
}

impl fmt::Display for ReleaseManifestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InputTooLarge => write!(f, "release manifest exceeds the size limit"),
            Self::InvalidJson => write!(f, "invalid release manifest JSON"),
            Self::UnsupportedSchemaVersion(v) => {
                write!(f, "unsupported release manifest schema: {v}")
            }
            Self::InvalidIdentity(field) => write!(f, "invalid release identity field: {field}"),
            Self::InvalidSequence => {
                write!(f, "release sequence and security epoch must be non-zero")
            }
            Self::InvalidPackageCount => {
                write!(f, "release package count is outside the supported range")
            }
            Self::DuplicatePackage(id) => write!(f, "duplicate release package identity: {id}"),
            Self::InvalidPackage(id) => write!(f, "invalid release package metadata: {id}"),
            Self::MissingDependency {
                package,
                dependency,
            } => write!(
                f,
                "package {package} references missing dependency {dependency}"
            ),
            Self::DependencyCycle => write!(f, "release package dependency graph contains a cycle"),
            Self::InvalidSignatureEnvelope => {
                write!(f, "invalid release signature envelope metadata")
            }
            Self::PolicyMismatch(field) => {
                write!(f, "release does not match the requested {field}")
            }
            Self::UpdaterTooOld => write!(f, "installed updater is older than the release minimum"),
            Self::RollbackDetected(field) => {
                write!(f, "release would roll back the trusted {field} floor")
            }
            Self::InvalidVersion(field) => write!(f, "invalid numeric version in {field}"),
            Self::PayloadSizeMismatch { expected, observed } => write!(
                f,
                "payload size mismatch: expected {expected} bytes, observed {observed}"
            ),
            Self::PayloadDigestMismatch => write!(
                f,
                "payload SHA-256 digest does not match authenticated metadata"
            ),
            Self::InvalidObservedDigest => write!(
                f,
                "observed SHA-256 digest must be 64 lowercase hexadecimal characters"
            ),
        }
    }
}
impl std::error::Error for ReleaseManifestError {}

pub fn parse_release_manifest_json(input: &str) -> Result<ReleaseManifest, ReleaseManifestError> {
    if input.len() > MAX_RELEASE_MANIFEST_BYTES {
        return Err(ReleaseManifestError::InputTooLarge);
    }
    let manifest: ReleaseManifest =
        serde_json::from_str(input).map_err(|_| ReleaseManifestError::InvalidJson)?;
    manifest.validate()?;
    Ok(manifest)
}

/// Caller-supplied release constraints. The sequence and security-epoch floors
/// must come from authenticated, durable anti-rollback state—not user-writable
/// preferences or values copied from the candidate manifest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReleasePolicy<'a> {
    pub product: &'a str,
    pub channel: ReleaseChannel,
    pub architecture: ReleaseArchitecture,
    pub updater_version: &'a str,
    pub minimum_release_sequence: u64,
    pub minimum_security_epoch: u64,
}

/// Compare strict dotted numeric versions (for example, "1.2.10") without
/// lexicographic mistakes. Prerelease/build suffixes are intentionally rejected.
fn numeric_version_at_least(current: &str, minimum: &str) -> Result<bool, ReleaseManifestError> {
    fn parts(value: &str, field: &'static str) -> Result<Vec<u32>, ReleaseManifestError> {
        if value.is_empty() || value.len() > MAX_RELEASE_TEXT_BYTES {
            return Err(ReleaseManifestError::InvalidVersion(field));
        }
        let parsed = value
            .split('.')
            .map(|part| {
                if part.is_empty() || !part.bytes().all(|byte| byte.is_ascii_digit()) {
                    return Err(ReleaseManifestError::InvalidVersion(field));
                }
                part.parse::<u32>()
                    .map_err(|_| ReleaseManifestError::InvalidVersion(field))
            })
            .collect::<Result<Vec<_>, _>>()?;
        if parsed.len() > 8 {
            return Err(ReleaseManifestError::InvalidVersion(field));
        }
        Ok(parsed)
    }

    let mut current = parts(current, "updater_version")?;
    let mut minimum = parts(minimum, "minimum_updater_version")?;
    while current.last() == Some(&0) {
        current.pop();
    }
    while minimum.last() == Some(&0) {
        minimum.pop();
    }
    let width = current.len().max(minimum.len());
    current.resize(width, 0);
    minimum.resize(width, 0);
    Ok(current >= minimum)
}

impl ReleasePackage {
    /// Compare measurements produced by a trusted streaming SHA-256 reader
    /// over the exact staged payload bytes. This method does not hash data;
    /// callers must not pass a digest copied from the manifest or URL metadata.
    /// A match is only one installation gate, not proof of TUF authorization.
    pub fn validate_payload_measurements(
        &self,
        observed_size_bytes: u64,
        observed_sha256: &str,
    ) -> Result<(), ReleaseManifestError> {
        if observed_sha256.len() != 64
            || !observed_sha256
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
        {
            return Err(ReleaseManifestError::InvalidObservedDigest);
        }
        if observed_size_bytes != self.size_bytes {
            return Err(ReleaseManifestError::PayloadSizeMismatch {
                expected: self.size_bytes,
                observed: observed_size_bytes,
            });
        }
        if observed_sha256 != self.sha256 {
            return Err(ReleaseManifestError::PayloadDigestMismatch);
        }
        Ok(())
    }
}

impl ReleaseManifest {
    /// Apply product/channel/architecture, updater-minimum and anti-rollback
    /// policy after a maintained TUF client has authenticated this manifest.
    ///
    /// This method is only a policy check: it does not authenticate TUF metadata,
    /// verify payload digests, or persist/update the supplied rollback floors.
    pub fn validate_for_policy(
        &self,
        policy: &ReleasePolicy<'_>,
    ) -> Result<(), ReleaseManifestError> {
        self.validate()?;
        if self.product != policy.product {
            return Err(ReleaseManifestError::PolicyMismatch("product"));
        }
        if self.channel != policy.channel {
            return Err(ReleaseManifestError::PolicyMismatch("channel"));
        }
        if self.architecture != policy.architecture {
            return Err(ReleaseManifestError::PolicyMismatch("architecture"));
        }
        if self.release_sequence < policy.minimum_release_sequence {
            return Err(ReleaseManifestError::RollbackDetected("release sequence"));
        }
        if self.security_epoch < policy.minimum_security_epoch {
            return Err(ReleaseManifestError::RollbackDetected("security epoch"));
        }
        if !numeric_version_at_least(policy.updater_version, &self.minimum_updater_version)? {
            return Err(ReleaseManifestError::UpdaterTooOld);
        }
        Ok(())
    }

    pub fn validate(&self) -> Result<(), ReleaseManifestError> {
        if self.schema_version != RELEASE_MANIFEST_SCHEMA_VERSION {
            return Err(ReleaseManifestError::UnsupportedSchemaVersion(
                self.schema_version,
            ));
        }
        if !valid_token(&self.product, 64)
            || !valid_text(&self.minimum_updater_version, MAX_RELEASE_TEXT_BYTES)
        {
            return Err(ReleaseManifestError::InvalidIdentity(
                "product/minimum_updater_version",
            ));
        }
        if self.release_sequence == 0 || self.security_epoch == 0 {
            return Err(ReleaseManifestError::InvalidSequence);
        }
        if self.packages.is_empty() || self.packages.len() > MAX_RELEASE_PACKAGES {
            return Err(ReleaseManifestError::InvalidPackageCount);
        }
        if self.signature.algorithm != "ed25519"
            || !valid_token(&self.signature.key_id, 96)
            || !valid_signature_text(&self.signature.signature)
        {
            return Err(ReleaseManifestError::InvalidSignatureEnvelope);
        }

        let mut ids = BTreeSet::new();
        for package in &self.packages {
            if !ids.insert(package.id.as_str()) {
                return Err(ReleaseManifestError::DuplicatePackage(package.id.clone()));
            }
            if package.architecture != self.architecture
                || !valid_token(&package.id, 96)
                || !valid_text(&package.version, MAX_RELEASE_TEXT_BYTES)
                || package.size_bytes == 0
                || package.sha256.len() != 64
                || !package
                    .sha256
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
                || package.dependencies.len() > MAX_RELEASE_DEPENDENCIES
                || !valid_text(&package.sbom_ref, MAX_RELEASE_TEXT_BYTES)
                || !valid_text(&package.provenance_ref, MAX_RELEASE_TEXT_BYTES)
            {
                return Err(ReleaseManifestError::InvalidPackage(package.id.clone()));
            }
            let mut dependencies = BTreeSet::new();
            for dependency in &package.dependencies {
                if !valid_token(dependency, 96) || !dependencies.insert(dependency.as_str()) {
                    return Err(ReleaseManifestError::InvalidPackage(package.id.clone()));
                }
            }
        }

        let graph = self
            .packages
            .iter()
            .map(|package| (package.id.as_str(), package))
            .collect::<std::collections::BTreeMap<_, _>>();
        for package in &self.packages {
            for dependency in &package.dependencies {
                if !graph.contains_key(dependency.as_str()) {
                    return Err(ReleaseManifestError::MissingDependency {
                        package: package.id.clone(),
                        dependency: dependency.clone(),
                    });
                }
            }
        }
        let mut visiting = BTreeSet::new();
        let mut visited = BTreeSet::new();
        for package in &self.packages {
            if has_cycle(package.id.as_str(), &graph, &mut visiting, &mut visited) {
                return Err(ReleaseManifestError::DependencyCycle);
            }
        }
        Ok(())
    }

    /// Return a deterministic dependency-first installation order.
    ///
    /// This only plans package ordering. It does not authenticate metadata,
    /// verify payload bytes, install files, or authorize execution.
    pub fn installation_order(&self) -> Result<Vec<&ReleasePackage>, ReleaseManifestError> {
        self.validate()?;

        let packages = self
            .packages
            .iter()
            .map(|package| (package.id.as_str(), package))
            .collect::<std::collections::BTreeMap<_, _>>();
        let mut remaining_dependencies = self
            .packages
            .iter()
            .map(|package| (package.id.as_str(), package.dependencies.len()))
            .collect::<std::collections::BTreeMap<_, _>>();
        let mut dependents = std::collections::BTreeMap::<&str, Vec<&str>>::new();

        for package in &self.packages {
            for dependency in &package.dependencies {
                dependents
                    .entry(dependency.as_str())
                    .or_default()
                    .push(package.id.as_str());
            }
        }
        for children in dependents.values_mut() {
            children.sort_unstable();
        }

        // A sorted ready set makes the result independent of manifest order.
        let mut ready = remaining_dependencies
            .iter()
            .filter_map(|(id, count)| (*count == 0).then_some(*id))
            .collect::<BTreeSet<_>>();
        let mut ordered = Vec::with_capacity(self.packages.len());

        while let Some(id) = ready.pop_first() {
            let Some(package) = packages.get(id) else {
                return Err(ReleaseManifestError::InvalidPackage(id.to_owned()));
            };
            ordered.push(*package);

            if let Some(children) = dependents.get(id) {
                for child in children {
                    let Some(count) = remaining_dependencies.get_mut(child) else {
                        return Err(ReleaseManifestError::InvalidPackage((*child).to_owned()));
                    };
                    let Some(next_count) = count.checked_sub(1) else {
                        return Err(ReleaseManifestError::InvalidPackage((*child).to_owned()));
                    };
                    *count = next_count;
                    if next_count == 0 {
                        ready.insert(*child);
                    }
                }
            }
        }

        if ordered.len() != self.packages.len() {
            return Err(ReleaseManifestError::DependencyCycle);
        }
        Ok(ordered)
    }
}

fn has_cycle<'a>(
    id: &'a str,
    graph: &std::collections::BTreeMap<&'a str, &'a ReleasePackage>,
    visiting: &mut BTreeSet<&'a str>,
    visited: &mut BTreeSet<&'a str>,
) -> bool {
    if visited.contains(id) {
        return false;
    }
    if !visiting.insert(id) {
        return true;
    }
    if let Some(package) = graph.get(id) {
        for dependency in &package.dependencies {
            if has_cycle(dependency.as_str(), graph, visiting, visited) {
                return true;
            }
        }
    }
    visiting.remove(id);
    visited.insert(id);
    false
}

fn valid_token(value: &str, limit: usize) -> bool {
    !value.is_empty()
        && value.len() <= limit
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

fn valid_text(value: &str, limit: usize) -> bool {
    !value.is_empty() && value.len() <= limit && !value.chars().any(char::is_control)
}

/// Check canonical RFC 4648 base64 encoding for a 64-byte Ed25519
/// signature. This is syntax validation only; it does not verify the signature.
fn valid_signature_text(value: &str) -> bool {
    if value.len() != 88 || !value.is_ascii() || !value.ends_with("==") {
        return false;
    }
    let encoded = &value.as_bytes()[..86];
    if !encoded
        .iter()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(*byte, b'+' | b'/'))
    {
        return false;
    }

    // A 64-byte value leaves one byte in the final base64 quantum, so the
    // low four padding bits in the final data sextet must be zero.
    let final_sextet = match encoded[85] {
        b'A'..=b'Z' => encoded[85] - b'A',
        b'a'..=b'z' => encoded[85] - b'a' + 26,
        b'0'..=b'9' => encoded[85] - b'0' + 52,
        b'+' => 62,
        b'/' => 63,
        _ => return false,
    };
    final_sextet & 0b1111 == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manifest() -> ReleaseManifest {
        ReleaseManifest {
            schema_version: 1,
            product: "nexaos".into(),
            channel: ReleaseChannel::Stable,
            architecture: ReleaseArchitecture::Amd64,
            release_sequence: 12,
            security_epoch: 4,
            minimum_updater_version: "0.4.10".into(),
            packages: vec![
                ReleasePackage {
                    id: "base-system".into(),
                    version: "13.0.2".into(),
                    architecture: ReleaseArchitecture::Amd64,
                    size_bytes: 1024,
                    sha256: "a".repeat(64),
                    dependencies: vec![],
                    sbom_ref: "sbom:base-system".into(),
                    provenance_ref: "build:123".into(),
                },
                ReleasePackage {
                    id: "nce-runtime".into(),
                    version: "0.1.0".into(),
                    architecture: ReleaseArchitecture::Amd64,
                    size_bytes: 2048,
                    sha256: "b".repeat(64),
                    dependencies: vec!["base-system".into()],
                    sbom_ref: "sbom:nce-runtime".into(),
                    provenance_ref: "build:124".into(),
                },
            ],
            signature: ReleaseSignatureEnvelope {
                algorithm: "ed25519".into(),
                key_id: "release-2026".into(),
                signature: format!("{}==", "A".repeat(86)),
            },
        }
    }

    #[test]
    fn signature_envelope_requires_canonical_64_byte_base64_encoding() {
        let mut value = manifest();
        assert!(value.validate().is_ok());

        value.signature.signature = format!("{}=A", "A".repeat(86));
        assert_eq!(
            value.validate(),
            Err(ReleaseManifestError::InvalidSignatureEnvelope)
        );

        value.signature.signature = format!("{}==", "A".repeat(85)) + "B";
        assert_eq!(
            value.validate(),
            Err(ReleaseManifestError::InvalidSignatureEnvelope)
        );

        value.signature.signature = format!("{}==", "A".repeat(84)) + "!!";
        assert_eq!(
            value.validate(),
            Err(ReleaseManifestError::InvalidSignatureEnvelope)
        );

        value.signature.signature = "A".repeat(87);
        assert_eq!(
            value.validate(),
            Err(ReleaseManifestError::InvalidSignatureEnvelope)
        );
    }

    #[test]
    fn parser_rejects_duplicate_json_struct_fields() {
        let input = r#"{
            "schema_version":1,
            "product":"nexaos",
            "product":"attacker-product",
            "channel":"stable",
            "architecture":"amd64",
            "release_sequence":12,
            "security_epoch":4,
            "minimum_updater_version":"0.4.0",
            "packages":[{
                "id":"runtime",
                "version":"1.0.0",
                "architecture":"amd64",
                "size_bytes":1,
                "sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "dependencies":[],
                "sbom_ref":"sbom.json",
                "provenance_ref":"provenance.json"
            }],
            "signature":{"algorithm":"ed25519","key_id":"test-key","signature":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="}
        }"#;
        assert_eq!(
            parse_release_manifest_json(input),
            Err(ReleaseManifestError::InvalidJson)
        );
    }

    #[test]
    fn parser_rejects_unknown_fields_in_release_and_package_objects() {
        let mut input = serde_json::to_value(manifest()).unwrap();
        input["unexpected"] = serde_json::json!("must not be ignored");
        assert_eq!(
            parse_release_manifest_json(&input.to_string()),
            Err(ReleaseManifestError::InvalidJson)
        );

        let mut input = serde_json::to_value(manifest()).unwrap();
        input["packages"][0]["unexpected"] = serde_json::json!(true);
        assert_eq!(
            parse_release_manifest_json(&input.to_string()),
            Err(ReleaseManifestError::InvalidJson)
        );
    }

    #[test]
    fn payload_measurements_require_exact_size_and_digest_match() {
        let release = manifest();
        let package = &release.packages[0];
        assert!(package
            .validate_payload_measurements(package.size_bytes, &package.sha256)
            .is_ok());
        assert_eq!(
            package.validate_payload_measurements(package.size_bytes - 1, &package.sha256),
            Err(ReleaseManifestError::PayloadSizeMismatch {
                expected: package.size_bytes,
                observed: package.size_bytes - 1,
            })
        );
        assert_eq!(
            package.validate_payload_measurements(package.size_bytes, &"0".repeat(64)),
            Err(ReleaseManifestError::PayloadDigestMismatch)
        );
    }

    #[test]
    fn payload_measurements_reject_malformed_digest_text() {
        let package = &manifest().packages[0];
        assert_eq!(
            package.validate_payload_measurements(package.size_bytes, "not-a-digest"),
            Err(ReleaseManifestError::InvalidObservedDigest)
        );
        assert_eq!(
            package.validate_payload_measurements(package.size_bytes, &"A".repeat(64)),
            Err(ReleaseManifestError::InvalidObservedDigest)
        );
    }

    #[test]
    fn release_policy_accepts_matching_release_and_equal_rollback_floors() {
        let policy = ReleasePolicy {
            product: "nexaos",
            channel: ReleaseChannel::Stable,
            architecture: ReleaseArchitecture::Amd64,
            updater_version: "0.4.10",
            minimum_release_sequence: 12,
            minimum_security_epoch: 4,
        };
        assert!(manifest().validate_for_policy(&policy).is_ok());
    }

    #[test]
    fn release_policy_rejects_wrong_product_channel_and_architecture() {
        let mut policy = ReleasePolicy {
            product: "other",
            channel: ReleaseChannel::Stable,
            architecture: ReleaseArchitecture::Amd64,
            updater_version: "0.4.0",
            minimum_release_sequence: 1,
            minimum_security_epoch: 1,
        };
        assert!(matches!(
            manifest().validate_for_policy(&policy),
            Err(ReleaseManifestError::PolicyMismatch("product"))
        ));
        policy.product = "nexaos";
        policy.channel = ReleaseChannel::Beta;
        assert!(matches!(
            manifest().validate_for_policy(&policy),
            Err(ReleaseManifestError::PolicyMismatch("channel"))
        ));
        policy.channel = ReleaseChannel::Stable;
        policy.architecture = ReleaseArchitecture::Arm64;
        assert!(matches!(
            manifest().validate_for_policy(&policy),
            Err(ReleaseManifestError::PolicyMismatch("architecture"))
        ));
    }

    #[test]
    fn release_policy_rejects_sequence_and_security_epoch_rollback() {
        let mut policy = ReleasePolicy {
            product: "nexaos",
            channel: ReleaseChannel::Stable,
            architecture: ReleaseArchitecture::Amd64,
            updater_version: "0.4.0",
            minimum_release_sequence: 13,
            minimum_security_epoch: 4,
        };
        assert!(matches!(
            manifest().validate_for_policy(&policy),
            Err(ReleaseManifestError::RollbackDetected("release sequence"))
        ));
        policy.minimum_release_sequence = 12;
        policy.minimum_security_epoch = 5;
        assert!(matches!(
            manifest().validate_for_policy(&policy),
            Err(ReleaseManifestError::RollbackDetected("security epoch"))
        ));
    }

    #[test]
    fn release_policy_compares_numeric_versions_and_rejects_invalid_versions() {
        let mut policy = ReleasePolicy {
            product: "nexaos",
            channel: ReleaseChannel::Stable,
            architecture: ReleaseArchitecture::Amd64,
            updater_version: "0.4.9",
            minimum_release_sequence: 1,
            minimum_security_epoch: 1,
        };
        assert_eq!(
            manifest().validate_for_policy(&policy),
            Err(ReleaseManifestError::UpdaterTooOld)
        );
        policy.updater_version = "0.4.10";
        let mut value = manifest();
        value.minimum_updater_version = "0.4.x".into();
        assert_eq!(
            value.validate_for_policy(&policy),
            Err(ReleaseManifestError::InvalidVersion(
                "minimum_updater_version"
            ))
        );
    }

    #[test]
    fn accepts_well_formed_release_metadata_without_claiming_signature_verification() {
        assert!(manifest().validate().is_ok());
    }

    #[test]
    fn rejects_duplicate_packages_and_missing_dependencies() {
        let mut value = manifest();
        value.packages.push(value.packages[0].clone());
        assert!(matches!(
            value.validate(),
            Err(ReleaseManifestError::DuplicatePackage(_))
        ));
        let mut value = manifest();
        value.packages[1].dependencies = vec!["missing".into()];
        assert!(matches!(
            value.validate(),
            Err(ReleaseManifestError::MissingDependency { .. })
        ));
    }

    #[test]
    fn rejects_dependency_cycles() {
        let mut value = manifest();
        value.packages[0].dependencies = vec!["nce-runtime".into()];
        assert_eq!(value.validate(), Err(ReleaseManifestError::DependencyCycle));
    }

    #[test]
    fn installation_order_places_dependencies_first_and_ignores_manifest_order() {
        let mut value = manifest();
        value.packages.reverse();

        let ordered = value.installation_order().unwrap();
        let ids = ordered
            .iter()
            .map(|package| package.id.as_str())
            .collect::<Vec<_>>();

        assert_eq!(ids, vec!["base-system", "nce-runtime"]);
    }

    #[test]
    fn installation_order_rejects_cycles_even_after_validation_changes() {
        let mut value = manifest();
        value.packages[0].dependencies = vec!["nce-runtime".into()];

        assert_eq!(
            value.installation_order(),
            Err(ReleaseManifestError::DependencyCycle)
        );
    }

    #[test]
    fn rejects_package_architecture_mismatch() {
        let mut value = manifest();
        value.packages[0].architecture = ReleaseArchitecture::Arm64;
        assert!(matches!(
            value.validate(),
            Err(ReleaseManifestError::InvalidPackage(_))
        ));
    }

    #[test]
    fn rejects_invalid_digests_and_signature_envelopes() {
        let mut value = manifest();
        value.packages[0].sha256 = "not-a-digest".into();
        assert!(matches!(
            value.validate(),
            Err(ReleaseManifestError::InvalidPackage(_))
        ));
        let mut value = manifest();
        value.signature.algorithm = "unknown".into();
        assert_eq!(
            value.validate(),
            Err(ReleaseManifestError::InvalidSignatureEnvelope)
        );
    }

    #[test]
    fn parser_rejects_unknown_fields_and_oversized_input() {
        assert_eq!(
            parse_release_manifest_json(&" ".repeat(MAX_RELEASE_MANIFEST_BYTES + 1)),
            Err(ReleaseManifestError::InputTooLarge)
        );
        let mut value = serde_json::to_value(manifest()).unwrap();
        value
            .as_object_mut()
            .unwrap()
            .insert("unreviewed".into(), serde_json::Value::Bool(true));
        assert_eq!(
            parse_release_manifest_json(&value.to_string()),
            Err(ReleaseManifestError::InvalidJson)
        );
    }
}
