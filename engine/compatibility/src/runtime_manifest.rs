//! Runtime component inventory and redistribution-policy validation.
//!
//! This module does not download, install, load, or execute runtime components.
//! It validates the metadata required before a component can be considered for
//! packaging. The signed-update system must independently authenticate the
//! manifest and verify every payload digest before installation.

use crate::RuntimeArchitecture;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fmt;

pub const RUNTIME_MANIFEST_SCHEMA_VERSION: u32 = 1;
pub const MAX_RUNTIME_MANIFEST_BYTES: usize = 1024 * 1024;
pub const MAX_RUNTIME_COMPONENTS: usize = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeComponentKind {
    Wine,
    Proton,
    Dxvk,
    Vkd3dProton,
    VulkanLoader,
    AudioBridge,
    InputBridge,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RedistributionDecision {
    ReviewRequired,
    Approved,
    Prohibited,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeComponent {
    pub id: String,
    pub version: String,
    pub kind: RuntimeComponentKind,
    pub architecture: RuntimeArchitecture,
    pub upstream_url: String,
    pub source_revision: String,
    pub payload_sha256: String,
    pub license_spdx: String,
    pub redistribution: RedistributionDecision,
    pub license_review_ref: Option<String>,
    pub notices_included: bool,
    pub build_provenance_ref: String,
    pub patch_refs: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeManifest {
    pub schema_version: u32,
    pub components: Vec<RuntimeComponent>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuntimeManifestError {
    InputTooLarge,
    TooManyComponents,
    InvalidJson(String),
    UnsupportedSchemaVersion(u32),
    InvalidField(&'static str),
    DuplicateComponent(String),
    ApprovedWithoutReview(String),
}

impl fmt::Display for RuntimeManifestError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InputTooLarge => {
                write!(formatter, "runtime manifest exceeds the size limit")
            }
            Self::TooManyComponents => {
                write!(formatter, "runtime manifest exceeds the component limit")
            }
            Self::InvalidJson(error) => {
                write!(formatter, "invalid runtime manifest JSON: {error}")
            }
            Self::UnsupportedSchemaVersion(version) => {
                write!(
                    formatter,
                    "unsupported runtime manifest schema version: {version}"
                )
            }
            Self::InvalidField(field) => {
                write!(formatter, "invalid runtime manifest field: {field}")
            }
            Self::DuplicateComponent(id) => {
                write!(formatter, "duplicate runtime component: {id}")
            }
            Self::ApprovedWithoutReview(id) => {
                write!(
                    formatter,
                    "component marked approved without complete redistribution evidence: {id}"
                )
            }
        }
    }
}

impl std::error::Error for RuntimeManifestError {}

/// Parse and validate untrusted runtime-manifest JSON with strict size bounds.
pub fn parse_runtime_manifest_json(input: &str) -> Result<RuntimeManifest, RuntimeManifestError> {
    if input.len() > MAX_RUNTIME_MANIFEST_BYTES {
        return Err(RuntimeManifestError::InputTooLarge);
    }
    let manifest: RuntimeManifest = serde_json::from_str(input)
        .map_err(|error| RuntimeManifestError::InvalidJson(error.to_string()))?;
    manifest.validate()?;
    Ok(manifest)
}

impl RuntimeManifest {
    /// Validate schema, component identity, provenance, and redistribution metadata.
    pub fn validate(&self) -> Result<(), RuntimeManifestError> {
        if self.schema_version != RUNTIME_MANIFEST_SCHEMA_VERSION {
            return Err(RuntimeManifestError::UnsupportedSchemaVersion(
                self.schema_version,
            ));
        }
        if self.components.len() > MAX_RUNTIME_COMPONENTS {
            return Err(RuntimeManifestError::TooManyComponents);
        }

        let mut identities = HashSet::new();
        for component in &self.components {
            validate_component(component)?;
            let identity = format!(
                "{}\u{0}{}\u{0}{:?}",
                component.id, component.version, component.architecture
            );
            if !identities.insert(identity.clone()) {
                return Err(RuntimeManifestError::DuplicateComponent(identity));
            }
        }
        Ok(())
    }

    /// Return metadata-approved packaging candidates only.
    ///
    /// This is not a signature check or a substitute for legal review. Callers
    /// must authenticate the manifest, resolve each review reference, verify
    /// payload hashes, and enforce the signed-update policy independently.
    pub fn packaging_candidates(&self) -> Result<Vec<&RuntimeComponent>, RuntimeManifestError> {
        self.validate()?;
        Ok(self
            .components
            .iter()
            .filter(|component| component.redistribution == RedistributionDecision::Approved)
            .collect())
    }
}

fn validate_component(component: &RuntimeComponent) -> Result<(), RuntimeManifestError> {
    if !valid_identifier(&component.id, 128) {
        return Err(RuntimeManifestError::InvalidField("id"));
    }
    if !bounded_nonempty(&component.version, 128)
        || component.version.chars().any(char::is_whitespace)
        || component.version.contains('*')
    {
        return Err(RuntimeManifestError::InvalidField("version"));
    }
    if !component.upstream_url.starts_with("https://")
        || component.upstream_url.len() > 2048
        || component.upstream_url.len() == "https://".len()
        || component.upstream_url.chars().any(char::is_whitespace)
    {
        return Err(RuntimeManifestError::InvalidField("upstream_url"));
    }
    if !is_hex_digest(&component.source_revision, &[40, 64]) {
        return Err(RuntimeManifestError::InvalidField("source_revision"));
    }
    if !is_hex_digest(&component.payload_sha256, &[64]) {
        return Err(RuntimeManifestError::InvalidField("payload_sha256"));
    }
    if !valid_spdx_expression(&component.license_spdx) {
        return Err(RuntimeManifestError::InvalidField("license_spdx"));
    }
    if !bounded_nonempty(&component.build_provenance_ref, 256) {
        return Err(RuntimeManifestError::InvalidField("build_provenance_ref"));
    }
    if component.patch_refs.len() > 128
        || component
            .patch_refs
            .iter()
            .any(|value| !bounded_nonempty(value, 256))
    {
        return Err(RuntimeManifestError::InvalidField("patch_refs"));
    }

    if component.redistribution == RedistributionDecision::Approved
        && (component
            .license_review_ref
            .as_ref()
            .is_none_or(|value| !bounded_nonempty(value, 256))
            || !component.notices_included)
    {
        return Err(RuntimeManifestError::ApprovedWithoutReview(
            component.id.clone(),
        ));
    }
    if component
        .license_review_ref
        .as_ref()
        .is_some_and(|value| !bounded_nonempty(value, 256))
    {
        return Err(RuntimeManifestError::InvalidField("license_review_ref"));
    }
    Ok(())
}

fn valid_identifier(value: &str, maximum: usize) -> bool {
    !value.is_empty()
        && value.len() <= maximum
        && value.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || b".-_".contains(&byte)
        })
}

fn bounded_nonempty(value: &str, maximum: usize) -> bool {
    !value.trim().is_empty() && value.len() <= maximum && !value.chars().any(char::is_control)
}

fn is_hex_digest(value: &str, lengths: &[usize]) -> bool {
    lengths.contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// Validate SPDX expression syntax, without claiming the identifiers are current SPDX IDs.
fn valid_spdx_expression(value: &str) -> bool {
    if value.is_empty() || value.len() > 256 || value.trim() != value {
        return false;
    }
    let mut tokens = Vec::new();
    let mut current = String::new();
    for character in value.chars() {
        if character.is_control() {
            return false;
        }
        match character {
            '(' | ')' => {
                if !current.is_empty() {
                    tokens.push(std::mem::take(&mut current));
                }
                tokens.push(character.to_string());
            }
            character if character.is_whitespace() => {
                if !current.is_empty() {
                    tokens.push(std::mem::take(&mut current));
                }
            }
            character
                if character.is_ascii_alphanumeric()
                    || matches!(character, '.' | '+' | '-' | ':' | '_') =>
            {
                current.push(character)
            }
            _ => return false,
        }
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    let mut parser = SpdxParser {
        tokens: &tokens,
        position: 0,
    };
    !tokens.is_empty() && parser.parse_expression() && parser.position == tokens.len()
}

struct SpdxParser<'a> {
    tokens: &'a [String],
    position: usize,
}

impl<'a> SpdxParser<'a> {
    fn peek(&self) -> Option<&str> {
        self.tokens.get(self.position).map(String::as_str)
    }
    fn take(&mut self) -> Option<&'a str> {
        let token = self.tokens.get(self.position)?.as_str();
        self.position += 1;
        Some(token)
    }
    fn parse_expression(&mut self) -> bool {
        if !self.parse_conjunction() {
            return false;
        }
        while self.peek() == Some("OR") {
            self.take();
            if !self.parse_conjunction() {
                return false;
            }
        }
        true
    }
    fn parse_conjunction(&mut self) -> bool {
        if !self.parse_factor() {
            return false;
        }
        while self.peek() == Some("AND") {
            self.take();
            if !self.parse_factor() {
                return false;
            }
        }
        true
    }
    fn parse_factor(&mut self) -> bool {
        if self.peek() == Some("(") {
            self.take();
            if !self.parse_expression() || self.take() != Some(")") {
                return false;
            }
            return true;
        }
        let Some(identifier) = self.take() else {
            return false;
        };
        if !valid_spdx_identifier(identifier) || matches!(identifier, "AND" | "OR" | "WITH") {
            return false;
        }
        if self.peek() == Some("WITH") {
            self.take();
            let Some(exception) = self.take() else {
                return false;
            };
            if !valid_spdx_identifier(exception) || matches!(exception, "AND" | "OR" | "WITH") {
                return false;
            }
        }
        true
    }
}

fn valid_spdx_identifier(value: &str) -> bool {
    if value.is_empty() || value.len() > 128 {
        return false;
    }
    let valid_segment = |segment: &str| {
        !segment.is_empty()
            && segment
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b".+-_".contains(&byte))
    };
    if let Some((document, license)) = value.split_once(':') {
        if license.contains(':') {
            return false;
        }
        let Some(document_id) = document.strip_prefix("DocumentRef-") else {
            return false;
        };
        let Some(license_id) = license.strip_prefix("LicenseRef-") else {
            return false;
        };
        valid_segment(document_id) && valid_segment(license_id)
    } else if let Some(license_id) = value.strip_prefix("LicenseRef-") {
        valid_segment(license_id)
    } else {
        valid_segment(value) && value.bytes().any(|byte| byte.is_ascii_alphabetic())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn component() -> RuntimeComponent {
        RuntimeComponent {
            id: "wine".into(),
            version: "candidate-1".into(),
            kind: RuntimeComponentKind::Wine,
            architecture: RuntimeArchitecture::Amd64,
            upstream_url: "https://www.winehq.org/".into(),
            source_revision: "a".repeat(40),
            payload_sha256: "b".repeat(64),
            license_spdx: "LGPL-2.1-or-later".into(),
            redistribution: RedistributionDecision::ReviewRequired,
            license_review_ref: None,
            notices_included: false,
            build_provenance_ref: "build-record-001".into(),
            patch_refs: Vec::new(),
        }
    }

    #[test]
    fn validates_spdx_expression_operators_and_parentheses() {
        for expression in [
            "MIT",
            "LGPL-2.1-or-later",
            "MIT OR Apache-2.0",
            "GPL-2.0-only AND (MIT OR BSD-3-Clause)",
            "GPL-2.0-only WITH Classpath-exception-2.0",
            "LicenseRef-Commercial",
            "DocumentRef-vendor:LicenseRef-Restricted",
        ] {
            assert!(valid_spdx_expression(expression), "rejected {expression}");
        }
    }

    #[test]
    fn rejects_malformed_spdx_expressions() {
        for expression in [
            "",
            "MIT OR",
            "AND MIT",
            "MIT AND OR Apache-2.0",
            "(MIT OR Apache-2.0",
            "MIT)",
            "MIT WITH",
            "MIT WITH AND",
            "MIT OR OR Apache-2.0",
            "MIT;Apache-2.0",
            "LicenseRef-",
            "DocumentRef-:LicenseRef-X",
            "DocumentRef-vendor:LicenseRef-",
        ] {
            assert!(!valid_spdx_expression(expression), "accepted {expression}");
        }
    }

    #[test]
    fn review_required_component_is_valid_but_not_a_packaging_candidate() {
        let manifest = RuntimeManifest {
            schema_version: RUNTIME_MANIFEST_SCHEMA_VERSION,
            components: vec![component()],
        };
        assert!(manifest.validate().is_ok());
        assert!(manifest.packaging_candidates().unwrap().is_empty());
    }

    #[test]
    fn approved_component_requires_review_reference_and_notices() {
        let mut item = component();
        item.redistribution = RedistributionDecision::Approved;
        let manifest = RuntimeManifest {
            schema_version: RUNTIME_MANIFEST_SCHEMA_VERSION,
            components: vec![item.clone()],
        };
        assert!(matches!(
            manifest.validate(),
            Err(RuntimeManifestError::ApprovedWithoutReview(_))
        ));

        item.license_review_ref = Some("legal-review-001".into());
        item.notices_included = true;
        let manifest = RuntimeManifest {
            schema_version: RUNTIME_MANIFEST_SCHEMA_VERSION,
            components: vec![item],
        };
        assert_eq!(manifest.packaging_candidates().unwrap().len(), 1);
    }

    #[test]
    fn rejects_non_https_source_locations() {
        let mut item = component();
        item.upstream_url = "http://example.invalid/source".into();
        let manifest = RuntimeManifest {
            schema_version: RUNTIME_MANIFEST_SCHEMA_VERSION,
            components: vec![item],
        };
        assert!(matches!(
            manifest.validate(),
            Err(RuntimeManifestError::InvalidField("upstream_url"))
        ));
    }

    #[test]
    fn rejects_malformed_payload_digest() {
        let mut item = component();
        item.payload_sha256 = "not-a-sha256".into();
        let manifest = RuntimeManifest {
            schema_version: RUNTIME_MANIFEST_SCHEMA_VERSION,
            components: vec![item],
        };
        assert!(matches!(
            manifest.validate(),
            Err(RuntimeManifestError::InvalidField("payload_sha256"))
        ));
    }

    #[test]
    fn rejects_duplicate_component_versions_for_same_architecture() {
        let item = component();
        let manifest = RuntimeManifest {
            schema_version: RUNTIME_MANIFEST_SCHEMA_VERSION,
            components: vec![item.clone(), item],
        };
        assert!(matches!(
            manifest.validate(),
            Err(RuntimeManifestError::DuplicateComponent(_))
        ));
    }

    #[test]
    fn rejects_unknown_schema_versions() {
        let manifest = RuntimeManifest {
            schema_version: 2,
            components: Vec::new(),
        };
        assert!(matches!(
            manifest.validate(),
            Err(RuntimeManifestError::UnsupportedSchemaVersion(2))
        ));
    }

    #[test]
    fn parser_rejects_oversized_input_before_deserialization() {
        let input = " ".repeat(MAX_RUNTIME_MANIFEST_BYTES + 1);
        assert_eq!(
            parse_runtime_manifest_json(&input),
            Err(RuntimeManifestError::InputTooLarge)
        );
    }

    #[test]
    fn parser_rejects_unknown_fields() {
        let input = r#"{"schema_version":1,"components":[],"unexpected":true}"#;
        assert!(matches!(
            parse_runtime_manifest_json(input),
            Err(RuntimeManifestError::InvalidJson(_))
        ));
    }
}
