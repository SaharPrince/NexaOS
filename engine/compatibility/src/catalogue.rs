//! Versioned, evidence-backed application compatibility catalogue.
//!
//! Catalogue records are claims about exact app/runtime/host combinations, not
//! reputation scores or permission to bypass security policy. Parsing is
//! bounded and validation rejects ambiguous or unsupported claims.

use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fmt;

pub const CATALOGUE_SCHEMA_VERSION: u32 = 1;
pub const MAX_CATALOGUE_BYTES: usize = 1024 * 1024;
pub const MAX_CATALOGUE_RECORDS: usize = 10_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeArchitecture {
    X86,
    Amd64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionMode {
    Offline,
    OnlineSinglePlayer,
    OnlineMultiplayer,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompatibilityStatus {
    Untested,
    Partial,
    Supported,
    Blocked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TestDimension {
    Installation,
    Launch,
    CoreWorkflow,
    Rendering,
    Input,
    Audio,
    Networking,
    Updates,
    Stability,
    AntiCheatAuthorization,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TestOutcome {
    Passed,
    Failed,
    Blocked,
    NotTested,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TestResult {
    pub dimension: TestDimension,
    pub outcome: TestOutcome,
    /// Stable identifier for the test report; never a secret or local path.
    pub evidence_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppCompatibilityRecord {
    /// Stable, lowercase catalogue identifier, e.g. "vendor.product".
    pub app_id: String,
    /// Exact upstream application version/build, never a wildcard.
    pub app_version: String,
    pub architecture: RuntimeArchitecture,
    /// Exact NCE backend identifier and version.
    pub runtime_backend: String,
    /// Exact NexaOS release and kernel baseline used for the test.
    pub tested_host: String,
    /// Exact GPU/driver combination where graphics was tested.
    pub graphics_driver: Option<String>,
    pub execution_mode: ExecutionMode,
    pub status: CompatibilityStatus,
    /// True only when the tested anti-cheat path was documented and approved
    /// by the provider and publisher. It is not inferred from a successful run.
    pub publisher_approved_anti_cheat: bool,
    pub tests: Vec<TestResult>,
    /// Opaque report identifiers that can be resolved by the local test system.
    pub evidence: Vec<String>,
    pub limitations: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompatibilityCatalogue {
    pub schema_version: u32,
    pub records: Vec<AppCompatibilityRecord>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CatalogueError {
    InputTooLarge,
    TooManyRecords,
    InvalidJson(String),
    UnsupportedSchemaVersion(u32),
    InvalidField(&'static str),
    DuplicateAppRecord(String),
    DuplicateTestDimension(String),
    UnsupportedClaim(&'static str),
}

impl fmt::Display for CatalogueError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InputTooLarge => write!(f, "compatibility catalogue exceeds the size limit"),
            Self::TooManyRecords => write!(f, "compatibility catalogue exceeds the record limit"),
            Self::InvalidJson(error) => write!(f, "invalid compatibility catalogue JSON: {error}"),
            Self::UnsupportedSchemaVersion(version) => {
                write!(
                    f,
                    "unsupported compatibility catalogue schema version: {version}"
                )
            }
            Self::InvalidField(field) => {
                write!(f, "invalid compatibility catalogue field: {field}")
            }
            Self::DuplicateAppRecord(id) => write!(f, "duplicate app/version/backend record: {id}"),
            Self::DuplicateTestDimension(id) => {
                write!(f, "duplicate test dimension in app record: {id}")
            }
            Self::UnsupportedClaim(message) => {
                write!(f, "unsupported compatibility claim: {message}")
            }
        }
    }
}

impl std::error::Error for CatalogueError {}

/// Parse and validate untrusted catalogue JSON with a strict input-size bound.
pub fn parse_catalogue_json(input: &str) -> Result<CompatibilityCatalogue, CatalogueError> {
    if input.len() > MAX_CATALOGUE_BYTES {
        return Err(CatalogueError::InputTooLarge);
    }

    let catalogue: CompatibilityCatalogue = serde_json::from_str(input)
        .map_err(|error| CatalogueError::InvalidJson(error.to_string()))?;
    catalogue.validate()?;
    Ok(catalogue)
}

impl CompatibilityCatalogue {
    /// Return any exact record so callers can distinguish partial, blocked,
    /// and untested results from the absence of evidence.
    #[allow(clippy::too_many_arguments)]
    pub fn find_exact_record(
        &self,
        app_id: &str,
        app_version: &str,
        architecture: RuntimeArchitecture,
        runtime_backend: &str,
        tested_host: &str,
        execution_mode: ExecutionMode,
        graphics_driver: Option<&str>,
    ) -> Result<Option<&AppCompatibilityRecord>, CatalogueError> {
        self.validate()?;
        Ok(self.records.iter().find(|record| {
            record.app_id == app_id
                && record.app_version == app_version
                && record.architecture == architecture
                && record.runtime_backend == runtime_backend
                && record.tested_host == tested_host
                && record.execution_mode == execution_mode
                && record.graphics_driver.as_deref() == graphics_driver
        }))
    }

    /// Return a supported result only when every tested environment dimension
    /// matches exactly. A nearby version or different host/driver is not a hit.
    #[allow(clippy::too_many_arguments)]
    pub fn find_exact_supported_claim(
        &self,
        app_id: &str,
        app_version: &str,
        architecture: RuntimeArchitecture,
        runtime_backend: &str,
        tested_host: &str,
        execution_mode: ExecutionMode,
        graphics_driver: Option<&str>,
    ) -> Result<Option<&AppCompatibilityRecord>, CatalogueError> {
        Ok(self
            .find_exact_record(
                app_id,
                app_version,
                architecture,
                runtime_backend,
                tested_host,
                execution_mode,
                graphics_driver,
            )?
            .filter(|record| record.status == CompatibilityStatus::Supported))
    }

    /// Validate schema and every compatibility claim before records are used.
    pub fn validate(&self) -> Result<(), CatalogueError> {
        if self.schema_version != CATALOGUE_SCHEMA_VERSION {
            return Err(CatalogueError::UnsupportedSchemaVersion(
                self.schema_version,
            ));
        }
        if self.records.len() > MAX_CATALOGUE_RECORDS {
            return Err(CatalogueError::TooManyRecords);
        }

        let mut record_keys = HashSet::new();
        for record in &self.records {
            validate_record(record)?;
            let key = format!(
                "{}\u{0}{}\u{0}{}\u{0}{:?}\u{0}{}\u{0}{:?}\u{0}{}",
                record.app_id,
                record.app_version,
                record.runtime_backend,
                record.architecture,
                record.tested_host,
                record.execution_mode,
                record.graphics_driver.as_deref().unwrap_or("")
            );
            if !record_keys.insert(key.clone()) {
                return Err(CatalogueError::DuplicateAppRecord(key));
            }
        }
        Ok(())
    }
}

fn validate_record(record: &AppCompatibilityRecord) -> Result<(), CatalogueError> {
    if record.app_id.is_empty()
        || record.app_id.len() > 128
        || !record.app_id.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || b".-_".contains(&byte)
        })
    {
        return Err(CatalogueError::InvalidField("app_id"));
    }
    if !bounded_exact(&record.app_version, 128) {
        return Err(CatalogueError::InvalidField("app_version"));
    }
    if !bounded_exact(&record.runtime_backend, 128) {
        return Err(CatalogueError::InvalidField("runtime_backend"));
    }
    if !bounded_exact(&record.tested_host, 128) {
        return Err(CatalogueError::InvalidField("tested_host"));
    }
    if record
        .graphics_driver
        .as_ref()
        .is_some_and(|value| !bounded_exact(value, 256))
    {
        return Err(CatalogueError::InvalidField("graphics_driver"));
    }
    if record.tests.len() > 32 || record.evidence.len() > 128 || record.limitations.len() > 128 {
        return Err(CatalogueError::InvalidField("record collection limit"));
    }

    let mut dimensions = HashSet::new();
    for test in &record.tests {
        if !bounded_nonempty(&test.evidence_id, 128) {
            return Err(CatalogueError::InvalidField("test evidence_id"));
        }
        if !dimensions.insert(test.dimension) {
            return Err(CatalogueError::DuplicateTestDimension(
                record.app_id.clone(),
            ));
        }
    }
    if record
        .evidence
        .iter()
        .any(|value| !bounded_nonempty(value, 128))
    {
        return Err(CatalogueError::InvalidField("evidence"));
    }
    if record
        .limitations
        .iter()
        .any(|value| !bounded_nonempty(value, 512))
    {
        return Err(CatalogueError::InvalidField("limitations"));
    }

    if record.status == CompatibilityStatus::Supported {
        for required in [
            TestDimension::Installation,
            TestDimension::Launch,
            TestDimension::CoreWorkflow,
            TestDimension::Stability,
        ] {
            if !has_passed(record, required) {
                return Err(CatalogueError::UnsupportedClaim(
                    "supported status requires passing installation, launch, core workflow, and stability tests",
                ));
            }
        }
        if record.evidence.is_empty() {
            return Err(CatalogueError::UnsupportedClaim(
                "supported status requires at least one evidence reference",
            ));
        }
        if record.execution_mode == ExecutionMode::OnlineMultiplayer
            && (!record.publisher_approved_anti_cheat
                || !has_passed(record, TestDimension::AntiCheatAuthorization))
        {
            return Err(CatalogueError::UnsupportedClaim(
                "online multiplayer support requires a passed, publisher-approved anti-cheat test",
            ));
        }
    }

    if record.publisher_approved_anti_cheat
        && !has_passed(record, TestDimension::AntiCheatAuthorization)
    {
        return Err(CatalogueError::UnsupportedClaim(
            "anti-cheat approval requires a passed anti-cheat authorization test",
        ));
    }

    Ok(())
}

fn has_passed(record: &AppCompatibilityRecord, dimension: TestDimension) -> bool {
    record
        .tests
        .iter()
        .any(|test| test.dimension == dimension && test.outcome == TestOutcome::Passed)
}

fn bounded_nonempty(value: &str, maximum: usize) -> bool {
    !value.trim().is_empty() && value.len() <= maximum && !value.chars().any(char::is_control)
}

/// Compatibility evidence is exact-match data; wildcard identities are never valid.
fn bounded_exact(value: &str, maximum: usize) -> bool {
    bounded_nonempty(value, maximum) && !value.contains('*') && !value.contains('?')
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record() -> AppCompatibilityRecord {
        AppCompatibilityRecord {
            app_id: "example.editor".into(),
            app_version: "4.2.1+build7".into(),
            architecture: RuntimeArchitecture::Amd64,
            runtime_backend: "fixture-backend/1.0.0".into(),
            tested_host: "fixture-host/1.0.0".into(),
            graphics_driver: None,
            execution_mode: ExecutionMode::Offline,
            status: CompatibilityStatus::Supported,
            publisher_approved_anti_cheat: false,
            tests: vec![
                TestResult {
                    dimension: TestDimension::Installation,
                    outcome: TestOutcome::Passed,
                    evidence_id: "test-001".into(),
                },
                TestResult {
                    dimension: TestDimension::Launch,
                    outcome: TestOutcome::Passed,
                    evidence_id: "test-002".into(),
                },
                TestResult {
                    dimension: TestDimension::CoreWorkflow,
                    outcome: TestOutcome::Passed,
                    evidence_id: "test-003".into(),
                },
                TestResult {
                    dimension: TestDimension::Stability,
                    outcome: TestOutcome::Passed,
                    evidence_id: "test-004".into(),
                },
            ],
            evidence: vec!["report-001".into()],
            limitations: Vec::new(),
        }
    }

    #[test]
    fn accepts_evidence_backed_offline_support_record() {
        let catalogue = CompatibilityCatalogue {
            schema_version: CATALOGUE_SCHEMA_VERSION,
            records: vec![record()],
        };
        assert!(catalogue.validate().is_ok());
    }

    #[test]
    fn rejects_supported_record_without_required_test_evidence() {
        let mut item = record();
        item.tests
            .retain(|test| test.dimension != TestDimension::Stability);
        let catalogue = CompatibilityCatalogue {
            schema_version: CATALOGUE_SCHEMA_VERSION,
            records: vec![item],
        };
        assert!(matches!(
            catalogue.validate(),
            Err(CatalogueError::UnsupportedClaim(_))
        ));
    }

    #[test]
    fn rejects_online_multiplayer_without_publisher_approved_anti_cheat() {
        let mut item = record();
        item.execution_mode = ExecutionMode::OnlineMultiplayer;
        let catalogue = CompatibilityCatalogue {
            schema_version: CATALOGUE_SCHEMA_VERSION,
            records: vec![item],
        };
        assert!(matches!(
            catalogue.validate(),
            Err(CatalogueError::UnsupportedClaim(_))
        ));
    }

    #[test]
    fn rejects_duplicate_test_dimensions() {
        let mut item = record();
        item.tests.push(item.tests[0].clone());
        let catalogue = CompatibilityCatalogue {
            schema_version: CATALOGUE_SCHEMA_VERSION,
            records: vec![item],
        };
        assert!(matches!(
            catalogue.validate(),
            Err(CatalogueError::DuplicateTestDimension(_))
        ));
    }

    #[test]
    fn permits_distinct_host_records_for_the_same_app_and_runtime() {
        let first = record();
        let mut second = record();
        second.tested_host = "fixture-host/2.0.0".into();
        let catalogue = CompatibilityCatalogue {
            schema_version: CATALOGUE_SCHEMA_VERSION,
            records: vec![first, second],
        };
        assert!(catalogue.validate().is_ok());
    }

    #[test]
    fn rejects_duplicate_app_runtime_records() {
        let item = record();
        let catalogue = CompatibilityCatalogue {
            schema_version: CATALOGUE_SCHEMA_VERSION,
            records: vec![item.clone(), item],
        };
        assert!(matches!(
            catalogue.validate(),
            Err(CatalogueError::DuplicateAppRecord(_))
        ));
    }

    #[test]
    fn rejects_wildcard_application_runtime_host_and_driver_identities() {
        let mut item = record();
        item.app_version = "4.*".into();
        assert!(matches!(
            (CompatibilityCatalogue {
                schema_version: 1,
                records: vec![item.clone()]
            })
            .validate(),
            Err(CatalogueError::InvalidField("app_version"))
        ));

        item = record();
        item.runtime_backend = "wine/*".into();
        assert!(matches!(
            (CompatibilityCatalogue {
                schema_version: 1,
                records: vec![item.clone()]
            })
            .validate(),
            Err(CatalogueError::InvalidField("runtime_backend"))
        ));

        item = record();
        item.tested_host = "nexa-*".into();
        assert!(matches!(
            (CompatibilityCatalogue {
                schema_version: 1,
                records: vec![item.clone()]
            })
            .validate(),
            Err(CatalogueError::InvalidField("tested_host"))
        ));

        item = record();
        item.graphics_driver = Some("mesa-?".into());
        assert!(matches!(
            (CompatibilityCatalogue {
                schema_version: 1,
                records: vec![item]
            })
            .validate(),
            Err(CatalogueError::InvalidField("graphics_driver"))
        ));
    }

    #[test]
    fn rejects_unknown_schema_versions() {
        let catalogue = CompatibilityCatalogue {
            schema_version: 2,
            records: Vec::new(),
        };
        assert!(matches!(
            catalogue.validate(),
            Err(CatalogueError::UnsupportedSchemaVersion(2))
        ));
    }

    #[test]
    fn exact_lookup_requires_every_environment_dimension_to_match() {
        let item = record();
        let catalogue = CompatibilityCatalogue {
            schema_version: CATALOGUE_SCHEMA_VERSION,
            records: vec![item],
        };
        assert!(catalogue
            .find_exact_supported_claim(
                "example.editor",
                "4.2.1+build7",
                RuntimeArchitecture::Amd64,
                "fixture-backend/1.0.0",
                "fixture-host/1.0.0",
                ExecutionMode::Offline,
                None,
            )
            .unwrap()
            .is_some());
        assert!(catalogue
            .find_exact_supported_claim(
                "example.editor",
                "4.2.1+build7",
                RuntimeArchitecture::Amd64,
                "fixture-backend/1.0.0",
                "different-host/1.0.0",
                ExecutionMode::Offline,
                None,
            )
            .unwrap()
            .is_none());
    }

    #[test]
    fn exact_lookup_never_promotes_partial_results_to_supported() {
        let mut item = record();
        item.status = CompatibilityStatus::Partial;
        let catalogue = CompatibilityCatalogue {
            schema_version: CATALOGUE_SCHEMA_VERSION,
            records: vec![item],
        };
        assert!(catalogue
            .find_exact_supported_claim(
                "example.editor",
                "4.2.1+build7",
                RuntimeArchitecture::Amd64,
                "fixture-backend/1.0.0",
                "fixture-host/1.0.0",
                ExecutionMode::Offline,
                None,
            )
            .unwrap()
            .is_none());
    }

    #[test]
    fn exact_record_lookup_preserves_partial_and_blocked_status() {
        let mut partial = record();
        partial.status = CompatibilityStatus::Partial;
        let catalogue = CompatibilityCatalogue {
            schema_version: CATALOGUE_SCHEMA_VERSION,
            records: vec![partial],
        };
        let found = catalogue
            .find_exact_record(
                "example.editor",
                "4.2.1+build7",
                RuntimeArchitecture::Amd64,
                "fixture-backend/1.0.0",
                "fixture-host/1.0.0",
                ExecutionMode::Offline,
                None,
            )
            .unwrap();
        assert_eq!(
            found.map(|item| item.status),
            Some(CompatibilityStatus::Partial)
        );
        assert!(catalogue
            .find_exact_supported_claim(
                "example.editor",
                "4.2.1+build7",
                RuntimeArchitecture::Amd64,
                "fixture-backend/1.0.0",
                "fixture-host/1.0.0",
                ExecutionMode::Offline,
                None,
            )
            .unwrap()
            .is_none());
    }

    #[test]
    fn exact_record_lookup_does_not_match_different_graphics_driver() {
        let mut item = record();
        item.graphics_driver = Some("mesa/24.0".into());
        let catalogue = CompatibilityCatalogue {
            schema_version: CATALOGUE_SCHEMA_VERSION,
            records: vec![item],
        };
        assert!(catalogue
            .find_exact_record(
                "example.editor",
                "4.2.1+build7",
                RuntimeArchitecture::Amd64,
                "fixture-backend/1.0.0",
                "fixture-host/1.0.0",
                ExecutionMode::Offline,
                Some("mesa/25.0"),
            )
            .unwrap()
            .is_none());
    }

    #[test]
    fn parser_rejects_invalid_json() {
        assert!(matches!(
            parse_catalogue_json("{"),
            Err(CatalogueError::InvalidJson(_))
        ));
    }

    #[test]
    fn parser_rejects_unknown_record_fields() {
        let input = r#"{"schema_version":1,"records":[{"unexpected":true}]}"#;
        assert!(matches!(
            parse_catalogue_json(input),
            Err(CatalogueError::InvalidJson(_))
        ));
    }

    #[test]
    fn parser_rejects_oversized_input_before_deserialization() {
        let input = " ".repeat(MAX_CATALOGUE_BYTES + 1);
        assert_eq!(
            parse_catalogue_json(&input),
            Err(CatalogueError::InputTooLarge)
        );
    }

    #[test]
    fn rejects_invalid_application_identifiers() {
        let mut item = record();
        item.app_id = "Example/../editor".into();
        let catalogue = CompatibilityCatalogue {
            schema_version: CATALOGUE_SCHEMA_VERSION,
            records: vec![item],
        };
        assert!(matches!(
            catalogue.validate(),
            Err(CatalogueError::InvalidField("app_id"))
        ));
    }

    #[test]
    fn parser_accepts_empty_versioned_catalogue() {
        let catalogue = parse_catalogue_json(r#"{"schema_version":1,"records":[]}"#).unwrap();
        assert!(catalogue.records.is_empty());
    }
}
