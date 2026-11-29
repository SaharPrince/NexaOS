//! Deterministic selection of locally packaged, redistribution-approved runtime parts.
//!
//! This is a packaging/planning decision only. It does not fetch, install,
//! authenticate, hash-check, load, or execute any component.

use crate::{
    RedistributionDecision, RuntimeArchitecture, RuntimeComponent, RuntimeComponentKind,
    RuntimeManifest, RuntimeManifestError,
};
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuntimeWorkload {
    DesktopApplication,
    Game,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeComponentRequirement {
    pub id: String,
    pub version: String,
    pub kind: RuntimeComponentKind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeSelectionRequest {
    pub workload: RuntimeWorkload,
    pub architecture: RuntimeArchitecture,
    /// Exact, pinned component identities. No latest-version or network fallback.
    pub required_components: Vec<RuntimeComponentRequirement>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuntimeSelectionError {
    InvalidManifest(RuntimeManifestError),
    MissingBackendComponent,
    WrongBackendComponent,
    DuplicateRequirement(String),
    MissingApprovedComponent { id: String, version: String },
    AmbiguousComponent { id: String, version: String },
}

impl fmt::Display for RuntimeSelectionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidManifest(error) => write!(f, "invalid runtime manifest: {error}"),
            Self::MissingBackendComponent => {
                write!(f, "required backend component is not specified")
            }
            Self::WrongBackendComponent => write!(f, "component backend does not match workload"),
            Self::DuplicateRequirement(id) => {
                write!(f, "duplicate runtime component requirement: {id}")
            }
            Self::MissingApprovedComponent { id, version } => {
                write!(f, "no approved local component matches {id}@{version}")
            }
            Self::AmbiguousComponent { id, version } => {
                write!(f, "multiple manifest entries match {id}@{version}")
            }
        }
    }
}
impl std::error::Error for RuntimeSelectionError {}

impl From<RuntimeManifestError> for RuntimeSelectionError {
    fn from(error: RuntimeManifestError) -> Self {
        Self::InvalidManifest(error)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeSelection<'a> {
    pub workload: RuntimeWorkload,
    pub architecture: RuntimeArchitecture,
    pub backend: RuntimeComponentKind,
    pub components: Vec<&'a RuntimeComponent>,
}

/// Selects exact, locally-described components that have passed redistribution
/// metadata review. Payload authenticity and hash verification remain separate
/// mandatory steps in the installer/update pipeline.
pub fn select_runtime_components<'a>(
    manifest: &'a RuntimeManifest,
    request: &RuntimeSelectionRequest,
) -> Result<RuntimeSelection<'a>, RuntimeSelectionError> {
    manifest.validate()?;

    let expected_backend = match request.workload {
        RuntimeWorkload::DesktopApplication => RuntimeComponentKind::Wine,
        RuntimeWorkload::Game => RuntimeComponentKind::Proton,
    };
    if request.required_components.iter().any(|item| {
        (item.kind == RuntimeComponentKind::Wine || item.kind == RuntimeComponentKind::Proton)
            && item.kind != expected_backend
    }) {
        return Err(RuntimeSelectionError::WrongBackendComponent);
    }
    if !request
        .required_components
        .iter()
        .any(|item| item.kind == expected_backend)
    {
        return Err(RuntimeSelectionError::MissingBackendComponent);
    }

    let mut selected = Vec::with_capacity(request.required_components.len());
    for (index, requirement) in request.required_components.iter().enumerate() {
        if request.required_components[..index].iter().any(|previous| {
            previous.id == requirement.id
                && previous.version == requirement.version
                && previous.kind == requirement.kind
        }) {
            return Err(RuntimeSelectionError::DuplicateRequirement(
                requirement.id.clone(),
            ));
        }
        let matches = manifest
            .components
            .iter()
            .filter(|component| {
                component.id == requirement.id
                    && component.version == requirement.version
                    && component.kind == requirement.kind
                    && component.architecture == request.architecture
                    && component.redistribution == RedistributionDecision::Approved
                    && component.license_review_ref.is_some()
                    && component.notices_included
            })
            .collect::<Vec<_>>();

        match matches.as_slice() {
            [component] => selected.push(*component),
            [] => {
                return Err(RuntimeSelectionError::MissingApprovedComponent {
                    id: requirement.id.clone(),
                    version: requirement.version.clone(),
                })
            }
            _ => {
                return Err(RuntimeSelectionError::AmbiguousComponent {
                    id: requirement.id.clone(),
                    version: requirement.version.clone(),
                })
            }
        }
    }

    Ok(RuntimeSelection {
        workload: request.workload,
        architecture: request.architecture,
        backend: expected_backend,
        components: selected,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn component(
        id: &str,
        kind: RuntimeComponentKind,
        redistribution: RedistributionDecision,
    ) -> RuntimeComponent {
        RuntimeComponent {
            id: id.into(),
            version: "10.0.1".into(),
            kind,
            architecture: RuntimeArchitecture::Amd64,
            upstream_url: "https://example.invalid/source".into(),
            source_revision: "a".repeat(40),
            payload_sha256: "b".repeat(64),
            license_spdx: "LGPL-2.1-or-later".into(),
            redistribution,
            license_review_ref: (redistribution == RedistributionDecision::Approved)
                .then(|| "review-123".into()),
            notices_included: redistribution == RedistributionDecision::Approved,
            build_provenance_ref: "build-123".into(),
            patch_refs: Vec::new(),
        }
    }

    fn request(workload: RuntimeWorkload) -> RuntimeSelectionRequest {
        RuntimeSelectionRequest {
            workload,
            architecture: RuntimeArchitecture::Amd64,
            required_components: vec![RuntimeComponentRequirement {
                id: match workload {
                    RuntimeWorkload::DesktopApplication => "wine",
                    RuntimeWorkload::Game => "proton",
                }
                .into(),
                version: "10.0.1".into(),
                kind: match workload {
                    RuntimeWorkload::DesktopApplication => RuntimeComponentKind::Wine,
                    RuntimeWorkload::Game => RuntimeComponentKind::Proton,
                },
            }],
        }
    }

    #[test]
    fn selects_only_exact_approved_desktop_runtime() {
        let manifest = RuntimeManifest {
            schema_version: 1,
            components: vec![
                component(
                    "wine",
                    RuntimeComponentKind::Wine,
                    RedistributionDecision::Approved,
                ),
                component(
                    "proton",
                    RuntimeComponentKind::Proton,
                    RedistributionDecision::Approved,
                ),
            ],
        };
        let result =
            select_runtime_components(&manifest, &request(RuntimeWorkload::DesktopApplication))
                .unwrap();
        assert_eq!(result.backend, RuntimeComponentKind::Wine);
        assert_eq!(result.components.len(), 1);
        assert_eq!(result.components[0].id, "wine");
    }

    #[test]
    fn selects_proton_only_for_game_workload() {
        let manifest = RuntimeManifest {
            schema_version: 1,
            components: vec![component(
                "proton",
                RuntimeComponentKind::Proton,
                RedistributionDecision::Approved,
            )],
        };
        let result = select_runtime_components(&manifest, &request(RuntimeWorkload::Game)).unwrap();
        assert_eq!(result.backend, RuntimeComponentKind::Proton);
    }

    #[test]
    fn refuses_unreviewed_components() {
        let manifest = RuntimeManifest {
            schema_version: 1,
            components: vec![component(
                "wine",
                RuntimeComponentKind::Wine,
                RedistributionDecision::ReviewRequired,
            )],
        };
        assert!(matches!(
            select_runtime_components(&manifest, &request(RuntimeWorkload::DesktopApplication)),
            Err(RuntimeSelectionError::MissingApprovedComponent { .. })
        ));
    }

    #[test]
    fn refuses_missing_backend_and_cross_workload_backend() {
        let mut value = request(RuntimeWorkload::DesktopApplication);
        value.required_components.clear();
        let manifest = RuntimeManifest {
            schema_version: 1,
            components: Vec::new(),
        };
        assert_eq!(
            select_runtime_components(&manifest, &value),
            Err(RuntimeSelectionError::MissingBackendComponent)
        );

        value.required_components.push(RuntimeComponentRequirement {
            id: "proton".into(),
            version: "10.0.1".into(),
            kind: RuntimeComponentKind::Proton,
        });
        assert_eq!(
            select_runtime_components(&manifest, &value),
            Err(RuntimeSelectionError::WrongBackendComponent)
        );
    }

    #[test]
    fn refuses_duplicate_requirements() {
        let mut value = request(RuntimeWorkload::DesktopApplication);
        value
            .required_components
            .push(value.required_components[0].clone());
        let manifest = RuntimeManifest {
            schema_version: 1,
            components: vec![component(
                "wine",
                RuntimeComponentKind::Wine,
                RedistributionDecision::Approved,
            )],
        };
        assert!(matches!(
            select_runtime_components(&manifest, &value),
            Err(RuntimeSelectionError::DuplicateRequirement(_))
        ));
    }

    #[test]
    fn refuses_architecture_mismatch_without_fallback() {
        let mut value = request(RuntimeWorkload::DesktopApplication);
        value.architecture = RuntimeArchitecture::X86;
        let manifest = RuntimeManifest {
            schema_version: 1,
            components: vec![component(
                "wine",
                RuntimeComponentKind::Wine,
                RedistributionDecision::Approved,
            )],
        };
        assert!(matches!(
            select_runtime_components(&manifest, &value),
            Err(RuntimeSelectionError::MissingApprovedComponent { .. })
        ));
    }
}
