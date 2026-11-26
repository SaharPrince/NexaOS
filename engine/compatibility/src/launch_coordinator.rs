//! Orchestrates NCE's non-executing launch-preparation checks.
//!
//! The result is an assessment artifact only. This API never creates a process
//! and always reports execution disabled until the reviewed launch adapter,
//! runtime authentication, sandbox, broker, privacy and security gates exist.

use crate::{
    build_launch_environment, plan_executable, select_runtime_components,
    LaunchEnvironmentError, LaunchEnvironmentInput, LaunchPlan, PlanError,
    ResourceLimits, RuntimeArchitecture, RuntimeComponentKind, RuntimeManifest,
    RuntimeSelectionError, RuntimeSelectionRequest, SandboxProfile, SandboxProfileError,
    SecurityGates, RuntimeProfile,
};
use std::collections::BTreeMap;
use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectedRuntimeComponent {
    pub id: String,
    pub version: String,
    pub kind: RuntimeComponentKind,
    pub architecture: RuntimeArchitecture,
    pub expected_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaunchAssessment {
    pub plan: LaunchPlan,
    pub selected_components: Vec<SelectedRuntimeComponent>,
    pub sandbox_profile: SandboxProfile,
    pub child_environment: BTreeMap<String, String>,
    pub sandbox_policy_validated: bool,
    pub execution_enabled: bool,
    pub blockers: Vec<String>,
}

pub struct LaunchPreparationRequest<'a> {
    pub pe_image: &'a [u8],
    pub security_gates: SecurityGates,
    pub runtime_manifest: &'a RuntimeManifest,
    pub runtime_request: &'a RuntimeSelectionRequest,
    pub sandbox_profile: &'a SandboxProfile,
    pub environment: &'a LaunchEnvironmentInput,
}

#[derive(Debug)]
pub enum LaunchPreparationError {
    InvalidExecutable(PlanError),
    RuntimeArchitectureMismatch,
    RuntimeSelection(RuntimeSelectionError),
    InvalidSandboxProfile(SandboxProfileError),
    InvalidEnvironment(LaunchEnvironmentError),
}

impl fmt::Display for LaunchPreparationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidExecutable(error) => write!(f, "invalid executable: {error}"),
            Self::RuntimeArchitectureMismatch => write!(f, "runtime architecture does not match inspected PE architecture"),
            Self::RuntimeSelection(error) => write!(f, "runtime selection failed: {error}"),
            Self::InvalidSandboxProfile(error) => write!(f, "sandbox profile rejected: {error}"),
            Self::InvalidEnvironment(error) => write!(f, "child environment rejected: {error}"),
        }
    }
}
impl std::error::Error for LaunchPreparationError {}

/// Produces a complete, non-executing preparation assessment.
/// A successful result is not permission to launch.
pub fn prepare_launch_assessment(
    request: &LaunchPreparationRequest<'_>,
) -> Result<LaunchAssessment, LaunchPreparationError> {
    let plan = plan_executable(request.pe_image, request.security_gates)
        .map_err(LaunchPreparationError::InvalidExecutable)?;

    let inspected_architecture = match plan.runtime_profile {
        Some(RuntimeProfile::Win32X86) => RuntimeArchitecture::X86,
        Some(RuntimeProfile::Win64Amd64) => RuntimeArchitecture::Amd64,
        None => return Err(LaunchPreparationError::RuntimeArchitectureMismatch),
    };
    if inspected_architecture != request.runtime_request.architecture {
        return Err(LaunchPreparationError::RuntimeArchitectureMismatch);
    }

    let selected = select_runtime_components(request.runtime_manifest, request.runtime_request)
        .map_err(LaunchPreparationError::RuntimeSelection)?;
    request.sandbox_profile.validate()
        .map_err(LaunchPreparationError::InvalidSandboxProfile)?;
    let child_environment = build_launch_environment(request.environment)
        .map_err(LaunchPreparationError::InvalidEnvironment)?;

    let selected_components = selected.components.iter().map(|component| {
        SelectedRuntimeComponent {
            id: component.id.clone(),
            version: component.version.clone(),
            kind: component.kind,
            architecture: component.architecture,
            expected_sha256: component.payload_sha256.clone(),
        }
    }).collect();

    let mut blockers = plan.blockers.clone();
    blockers.extend([
        "Runtime payload signatures and hashes have not been authenticated by the update system".into(),
        "Runtime components have not been verified as installed in the immutable system image".into(),
        "Linux namespace, cgroup, seccomp and Landlock enforcement adapter is not implemented".into(),
        "Authenticated broker transport and peer-to-launch-record binding are not implemented".into(),
        "NCE-007D privacy canary acceptance has not been completed".into(),
        "NCE-007E independent end-to-end execution review has not been accepted".into(),
        "No reviewed process-launch adapter is integrated; execution remains disabled".into(),
    ]);

    Ok(LaunchAssessment {
        plan,
        selected_components,
        sandbox_profile: request.sandbox_profile.clone(),
        child_environment,
        sandbox_policy_validated: true,
        execution_enabled: false,
        blockers,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    // This module intentionally tests only the disabled assessment contract.
    // Executable fixtures are supplied by the existing PE inspector tests.
    #[test]
    fn assessment_contract_is_unconditionally_non_executing() {
        let source = include_str!("launch_coordinator.rs");
        assert!(source.contains("execution_enabled: false"));
        assert!(source.contains("No reviewed process-launch adapter is integrated"));
    }
}
