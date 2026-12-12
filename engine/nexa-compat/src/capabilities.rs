//! Evidence-based Windows API family coverage assessment.
//!
//! This module deliberately separates API coverage from runtime selection:
//! having Wine/Proton installed does not prove that every API used by an
//! application is implemented or works on a particular runtime build.

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Coarse API families used to describe an application's declared requirements.
/// These are diagnostic categories, not a promise that every API in a family
/// is implemented.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WindowsApiFamily {
    Ntdll,
    Kernel32,
    KernelBase,
    User32,
    Gdi32,
    Shell,
    Com,
    DirectInput,
    RawInput,
    XInput,
    Direct3d9,
    Direct3d10,
    Direct3d11,
    Direct3d12,
    Dxgi,
    Crt,
    Winsock,
    WinHttp,
    WinInet,
    CryptoApi,
    Cng,
    Dpapi,
    Schannel,
    Installer,
    DotNet,
    Audio,
    Services,
    TaskScheduler,
    WindowsEventLog,
    WindowsManagementInstrumentation,
    PerformanceCounters,
    DeviceManagement,
    FirewallManagement,
    SecurityCenter,
    SecurityTokensAndPrivileges,
    GroupPolicy,
    PowerManagement,
    BootIntegrity,
    KernelDriverAndCodeIntegrity,
    JobObjects,
    Registry,
    FileSystem,
    Printing,
    Accessibility,
}

/// Evidence state for one API family on one specific runtime build.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CapabilityStatus {
    Available,
    Partial,
    Unavailable,
    Unknown,
}

/// A version-scoped observation. The caller is responsible for ensuring that
/// evidence_ref points to reproducible test output, not an unsupported claim.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApiCapabilityEvidence {
    pub family: WindowsApiFamily,
    pub status: CapabilityStatus,
    pub runtime: String,
    pub runtime_version: String,
    pub architecture: String,
    pub evidence_ref: Option<String>,
}

/// Exact runtime identity against which evidence must be evaluated.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApiRuntimeTarget {
    pub runtime: String,
    pub runtime_version: String,
    pub architecture: String,
}

/// A profile's declared API-family requirements for one exact runtime target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApiCompatibilityProfile {
    pub required: Vec<WindowsApiFamily>,
    pub target: ApiRuntimeTarget,
}

/// Evidence assessment for a profile. Only fully available evidence for every
/// required family produces FullyCovered; this is still not an application
/// compatibility certification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApiCoverageState {
    FullyCovered,
    PartiallyCovered,
    Blocked,
    Unverified,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApiCoverageAssessment {
    pub state: ApiCoverageState,
    pub covered: Vec<WindowsApiFamily>,
    pub partial: Vec<WindowsApiFamily>,
    pub unavailable: Vec<WindowsApiFamily>,
    pub unverified: Vec<WindowsApiFamily>,
}

impl ApiCompatibilityProfile {
    /// Assess required families against evidence for the selected runtime build.
    /// Missing or conflicting evidence never counts as support.
    pub fn assess(&self, evidence: &[ApiCapabilityEvidence]) -> ApiCoverageAssessment {
        let mut covered = Vec::new();
        let mut partial = Vec::new();
        let mut unavailable = Vec::new();
        let mut unverified = Vec::new();
        let mut seen = BTreeSet::new();

        for family in &self.required {
            if !seen.insert(*family) {
                // Duplicate requirements are a malformed profile, not extra
                // evidence of support for the same API family.
                unverified.push(*family);
                continue;
            }
            let mut matching = evidence.iter().filter(|item| {
                item.family == *family
                    && item.runtime == self.target.runtime
                    && item.runtime_version == self.target.runtime_version
                    && item
                        .architecture
                        .eq_ignore_ascii_case(&self.target.architecture)
            });
            let first = matching.next();
            // Multiple records for one family are ambiguous until a future
            // evidence resolver can reconcile runtime/version/architecture.
            if first.is_none() || matching.next().is_some() {
                unverified.push(*family);
                continue;
            }

            let item = first.expect("checked above");
            if self.target.runtime.trim().is_empty()
                || self.target.runtime_version.trim().is_empty()
                || self.target.architecture.trim().is_empty()
                || item.runtime.trim().is_empty()
                || item.runtime_version.trim().is_empty()
                || item.architecture.trim().is_empty()
                || item.evidence_ref.as_deref().is_none_or(str::is_empty)
            {
                unverified.push(*family);
                continue;
            }

            match item.status {
                CapabilityStatus::Available => covered.push(*family),
                CapabilityStatus::Partial => partial.push(*family),
                CapabilityStatus::Unavailable => unavailable.push(*family),
                CapabilityStatus::Unknown => unverified.push(*family),
            }
        }

        let state = if !unavailable.is_empty() {
            ApiCoverageState::Blocked
        } else if !unverified.is_empty() {
            ApiCoverageState::Unverified
        } else if !partial.is_empty() {
            ApiCoverageState::PartiallyCovered
        } else {
            ApiCoverageState::FullyCovered
        };

        ApiCoverageAssessment {
            state,
            covered,
            partial,
            unavailable,
            unverified,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target() -> ApiRuntimeTarget {
        ApiRuntimeTarget {
            runtime: "wine".into(),
            runtime_version: "11.0".into(),
            architecture: "x86_64".into(),
        }
    }

    fn profile(required: Vec<WindowsApiFamily>) -> ApiCompatibilityProfile {
        ApiCompatibilityProfile {
            required,
            target: target(),
        }
    }

    fn evidence(family: WindowsApiFamily, status: CapabilityStatus) -> ApiCapabilityEvidence {
        ApiCapabilityEvidence {
            family,
            status,
            runtime: "wine".into(),
            runtime_version: "11.0".into(),
            architecture: "x86_64".into(),
            evidence_ref: Some("ci://windows-compat/job/123".into()),
        }
    }

    #[test]
    fn every_required_family_needs_versioned_evidence_for_full_coverage() {
        let profile = profile(vec![WindowsApiFamily::Kernel32, WindowsApiFamily::User32]);
        let report = profile.assess(&[
            evidence(WindowsApiFamily::Kernel32, CapabilityStatus::Available),
            evidence(WindowsApiFamily::User32, CapabilityStatus::Available),
        ]);
        assert_eq!(report.state, ApiCoverageState::FullyCovered);
        assert_eq!(report.covered.len(), 2);
    }

    #[test]
    fn missing_or_unknown_evidence_never_counts_as_supported() {
        let profile = profile(vec![WindowsApiFamily::Kernel32, WindowsApiFamily::Cng]);
        let report = profile.assess(&[evidence(
            WindowsApiFamily::Kernel32,
            CapabilityStatus::Available,
        )]);
        assert_eq!(report.state, ApiCoverageState::Unverified);
        assert_eq!(report.unverified, vec![WindowsApiFamily::Cng]);
    }

    #[test]
    fn partial_implementation_is_not_reported_as_full_coverage() {
        let profile = profile(vec![WindowsApiFamily::Direct3d12]);
        let report = profile.assess(&[evidence(
            WindowsApiFamily::Direct3d12,
            CapabilityStatus::Partial,
        )]);
        assert_eq!(report.state, ApiCoverageState::PartiallyCovered);
        assert_eq!(report.partial, vec![WindowsApiFamily::Direct3d12]);
    }

    #[test]
    fn unavailable_required_family_blocks_the_profile() {
        let profile = profile(vec![WindowsApiFamily::Schannel]);
        let report = profile.assess(&[evidence(
            WindowsApiFamily::Schannel,
            CapabilityStatus::Unavailable,
        )]);
        assert_eq!(report.state, ApiCoverageState::Blocked);
    }

    #[test]
    fn duplicate_or_incomplete_evidence_is_unverified() {
        let profile = profile(vec![WindowsApiFamily::Cng]);
        let item = evidence(WindowsApiFamily::Cng, CapabilityStatus::Available);
        let duplicate = profile.assess(&[item.clone(), item]);
        assert_eq!(duplicate.state, ApiCoverageState::Unverified);

        let mut incomplete = evidence(WindowsApiFamily::Cng, CapabilityStatus::Available);
        incomplete.evidence_ref = None;
        let report = profile.assess(&[incomplete]);
        assert_eq!(report.state, ApiCoverageState::Unverified);
    }

    #[test]
    fn evidence_is_scoped_to_exact_runtime_version_and_architecture() {
        let profile = profile(vec![WindowsApiFamily::Cng]);
        let mut wine10 = evidence(WindowsApiFamily::Cng, CapabilityStatus::Unavailable);
        wine10.runtime_version = "10.0".into();
        let mut x86 = evidence(WindowsApiFamily::Cng, CapabilityStatus::Partial);
        x86.architecture = "x86".into();
        let selected = evidence(WindowsApiFamily::Cng, CapabilityStatus::Available);

        let report = profile.assess(&[wine10, x86, selected]);
        assert_eq!(report.state, ApiCoverageState::FullyCovered);
        assert_eq!(report.covered, vec![WindowsApiFamily::Cng]);
    }

    #[test]
    fn wrong_runtime_evidence_does_not_turn_unknown_into_supported() {
        let profile = profile(vec![WindowsApiFamily::Cng]);
        let mut proton = evidence(WindowsApiFamily::Cng, CapabilityStatus::Available);
        proton.runtime = "umu_proton".into();

        let report = profile.assess(&[proton]);
        assert_eq!(report.state, ApiCoverageState::Unverified);
        assert_eq!(report.unverified, vec![WindowsApiFamily::Cng]);
    }

    #[test]
    fn duplicate_required_families_cannot_inflate_the_coverage_result() {
        let profile = profile(vec![WindowsApiFamily::Cng, WindowsApiFamily::Cng]);
        let report =
            profile.assess(&[evidence(WindowsApiFamily::Cng, CapabilityStatus::Available)]);
        assert_eq!(report.state, ApiCoverageState::Unverified);
        assert_eq!(report.covered, vec![WindowsApiFamily::Cng]);
        assert_eq!(report.unverified, vec![WindowsApiFamily::Cng]);
    }

    #[test]
    fn empty_profile_is_vacuously_covered() {
        let report = profile(vec![]).assess(&[]);
        assert_eq!(report.state, ApiCoverageState::FullyCovered);
    }

    #[test]
    fn administrative_and_attestation_families_require_their_own_evidence() {
        let required = vec![
            WindowsApiFamily::Services,
            WindowsApiFamily::TaskScheduler,
            WindowsApiFamily::WindowsEventLog,
            WindowsApiFamily::WindowsManagementInstrumentation,
            WindowsApiFamily::PerformanceCounters,
            WindowsApiFamily::DeviceManagement,
            WindowsApiFamily::FirewallManagement,
            WindowsApiFamily::SecurityCenter,
            WindowsApiFamily::SecurityTokensAndPrivileges,
            WindowsApiFamily::GroupPolicy,
            WindowsApiFamily::PowerManagement,
            WindowsApiFamily::BootIntegrity,
            WindowsApiFamily::KernelDriverAndCodeIntegrity,
            WindowsApiFamily::DirectInput,
            WindowsApiFamily::RawInput,
            WindowsApiFamily::XInput,
        ];
        let report = profile(required.clone()).assess(&[]);
        assert_eq!(report.state, ApiCoverageState::Unverified);
        assert!(report.covered.is_empty());
        assert_eq!(report.unverified, required);
    }
}
