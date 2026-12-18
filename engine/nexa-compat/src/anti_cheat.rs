//! Evidence-gated planning for games using Easy Anti-Cheat Linux v2.
//!
//! This module models the vendor-published host requirements and the
//! title-specific publisher opt-in separately. A passing plan is permission to
//! attempt the official Proton path, not proof that the game or online services
//! work on a particular machine.

use serde::{Deserialize, Serialize};

use crate::{
    AntiCheatRequirement, BackendKind, CompatibilityRequest, PlanStatus, RuntimeInventory,
    RuntimePlan, RuntimeProfile,
};

/// A read-only observation made by a trusted NexaOS host capability detector.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceState {
    Pass,
    Fail,
    Unknown,
}

/// Host gates required by the currently documented EAC Linux v2 path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EacLinuxV2Gate {
    SecureBootEnabled,
    RecognizedSigningKey,
    KernelSignedByRecognizedKey,
    LoadedModulesSignedByRecognizedKey,
    Tpm2Enabled,
    MeasuredBootPresent,
    IommuEnabled,
    IommuPassthroughDisabled,
    KernelLockdownIntegrity,
    KexecDisabled,
    BpfLsmActive,
    SystemdAvailable,
    VendorServiceInstalled,
}

/// The host snapshot. Detectors must use Unknown when they cannot prove a gate;
/// they must not infer trust from a distro name or a Secure Boot-on indicator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EacLinuxV2HostReadiness {
    pub secure_boot_enabled: EvidenceState,
    pub recognized_signing_key: EvidenceState,
    pub kernel_signed_by_recognized_key: EvidenceState,
    pub loaded_modules_signed_by_recognized_key: EvidenceState,
    pub tpm2_enabled: EvidenceState,
    pub measured_boot_present: EvidenceState,
    pub iommu_enabled: EvidenceState,
    pub iommu_passthrough_disabled: EvidenceState,
    pub kernel_lockdown_integrity: EvidenceState,
    pub kexec_disabled: EvidenceState,
    pub bpf_lsm_active: EvidenceState,
    pub systemd_available: EvidenceState,
    /// Epic's service is vendor-owned and installed through its supported setup.
    /// Fail means setup is still required, not that NexaOS should replace it.
    pub vendor_service_installed: EvidenceState,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EacLinuxV2ReadinessStatus {
    ReadyForPublisherEnabledLaunchAttempt,
    BlockedByHostRequirement,
    NeedsHostVerification,
    NeedsVendorServiceSetup,
}

/// Auditable result with every failed or unverified gate listed explicitly.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EacLinuxV2Assessment {
    pub status: EacLinuxV2ReadinessStatus,
    pub failed: Vec<EacLinuxV2Gate>,
    pub unverified: Vec<EacLinuxV2Gate>,
    pub vendor_service_setup_required: bool,
}

impl EacLinuxV2HostReadiness {
    pub fn assess(self) -> EacLinuxV2Assessment {
        let observations = [
            (EacLinuxV2Gate::SecureBootEnabled, self.secure_boot_enabled),
            (
                EacLinuxV2Gate::RecognizedSigningKey,
                self.recognized_signing_key,
            ),
            (
                EacLinuxV2Gate::KernelSignedByRecognizedKey,
                self.kernel_signed_by_recognized_key,
            ),
            (
                EacLinuxV2Gate::LoadedModulesSignedByRecognizedKey,
                self.loaded_modules_signed_by_recognized_key,
            ),
            (EacLinuxV2Gate::Tpm2Enabled, self.tpm2_enabled),
            (
                EacLinuxV2Gate::MeasuredBootPresent,
                self.measured_boot_present,
            ),
            (EacLinuxV2Gate::IommuEnabled, self.iommu_enabled),
            (
                EacLinuxV2Gate::IommuPassthroughDisabled,
                self.iommu_passthrough_disabled,
            ),
            (
                EacLinuxV2Gate::KernelLockdownIntegrity,
                self.kernel_lockdown_integrity,
            ),
            (EacLinuxV2Gate::KexecDisabled, self.kexec_disabled),
            (EacLinuxV2Gate::BpfLsmActive, self.bpf_lsm_active),
            (EacLinuxV2Gate::SystemdAvailable, self.systemd_available),
            (
                EacLinuxV2Gate::VendorServiceInstalled,
                self.vendor_service_installed,
            ),
        ];

        let mut failed = Vec::new();
        let mut unverified = Vec::new();
        let mut vendor_service_setup_required = false;

        for (gate, state) in observations {
            match (gate, state) {
                (EacLinuxV2Gate::VendorServiceInstalled, EvidenceState::Fail) => {
                    vendor_service_setup_required = true;
                }
                (_, EvidenceState::Fail) => failed.push(gate),
                (_, EvidenceState::Unknown) => unverified.push(gate),
                (_, EvidenceState::Pass) => {}
            }
        }

        let status = if !failed.is_empty() {
            EacLinuxV2ReadinessStatus::BlockedByHostRequirement
        } else if !unverified.is_empty() {
            EacLinuxV2ReadinessStatus::NeedsHostVerification
        } else if vendor_service_setup_required {
            EacLinuxV2ReadinessStatus::NeedsVendorServiceSetup
        } else {
            EacLinuxV2ReadinessStatus::ReadyForPublisherEnabledLaunchAttempt
        };

        EacLinuxV2Assessment {
            status,
            failed,
            unverified,
            vendor_service_setup_required,
        }
    }
}

/// Publisher confirmation is specific to one title and one game build.
/// evidence_ref is an audit pointer; the profile importer must verify it
/// against official publisher/vendor information before creating this variant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PublisherEnablement {
    Confirmed {
        title_id: String,
        game_build: String,
        evidence_ref: String,
    },
    NotEnabled,
    Unknown,
}

impl PublisherEnablement {
    fn has_complete_evidence(&self) -> bool {
        match self {
            Self::Confirmed {
                title_id,
                game_build,
                evidence_ref,
            } => {
                !title_id.trim().is_empty()
                    && !game_build.trim().is_empty()
                    && evidence_ref
                        .trim()
                        .strip_prefix("https://")
                        .is_some_and(|remainder| !remainder.trim().is_empty())
            }
            Self::NotEnabled | Self::Unknown => false,
        }
    }
}

fn denied_plan(status: PlanStatus) -> RuntimePlan {
    RuntimePlan::blocked(status)
}

impl RuntimeInventory {
    /// Plan the official EAC Linux v2 path.
    ///
    /// All host gates and title-specific publisher evidence must pass before
    /// the existing shared Proton planner can authorize a launch attempt.
    /// This function never modifies firmware/kernel settings or installs
    /// vendor files.
    pub fn plan_eac_linux_v2(
        &self,
        request: CompatibilityRequest,
        host: EacLinuxV2HostReadiness,
        publisher: &PublisherEnablement,
    ) -> RuntimePlan {
        self.plan_eac_linux_v2_internal(request, host, publisher, None)
    }

    /// Profile-driven EAC v2 path. The profile must still select the single
    /// Proton/UMU runner; an app/Wine profile cannot be used to authorize EAC.
    pub fn plan_eac_linux_v2_with_profile(
        &self,
        request: CompatibilityRequest,
        host: EacLinuxV2HostReadiness,
        publisher: &PublisherEnablement,
        profile: &RuntimeProfile,
    ) -> RuntimePlan {
        self.plan_eac_linux_v2_internal(request, host, publisher, Some(profile))
    }

    fn plan_eac_linux_v2_internal(
        &self,
        request: CompatibilityRequest,
        host: EacLinuxV2HostReadiness,
        publisher: &PublisherEnablement,
        profile: Option<&RuntimeProfile>,
    ) -> RuntimePlan {
        if request.anti_cheat != AntiCheatRequirement::EasyAntiCheatLinuxV2 {
            return denied_plan(PlanStatus::NeedsAntiCheatVerification);
        }

        match publisher {
            PublisherEnablement::NotEnabled => {
                return denied_plan(PlanStatus::NeedsPublisherEnablement);
            }
            PublisherEnablement::Unknown => {
                return denied_plan(PlanStatus::NeedsAntiCheatVerification);
            }
            PublisherEnablement::Confirmed { .. } if !publisher.has_complete_evidence() => {
                return denied_plan(PlanStatus::NeedsAntiCheatVerification);
            }
            PublisherEnablement::Confirmed { .. } => {}
        }

        let assessment = host.assess();
        match assessment.status {
            EacLinuxV2ReadinessStatus::BlockedByHostRequirement => {
                return denied_plan(PlanStatus::BlockedEacLinuxV2Host);
            }
            EacLinuxV2ReadinessStatus::NeedsHostVerification => {
                return denied_plan(PlanStatus::NeedsEacLinuxV2Verification);
            }
            EacLinuxV2ReadinessStatus::NeedsVendorServiceSetup => {
                return denied_plan(PlanStatus::NeedsEacLinuxV2ServiceSetup);
            }
            EacLinuxV2ReadinessStatus::ReadyForPublisherEnabledLaunchAttempt => {}
        }

        // EAC Linux v2 is a vendor-supported Linux service/eBPF path, not a
        // Windows kernel-driver translation. Use the common Proton workload
        // planner only after every v2-specific gate above has passed.
        let proton_request = CompatibilityRequest {
            anti_cheat: AntiCheatRequirement::UserModeLinuxModuleEnabled,
            ..request
        };
        let plan = match profile {
            Some(profile)
                if profile.category == crate::WorkloadCategory::Game
                    && matches!(
                        profile.preferred,
                        crate::RuntimePreference::Auto | crate::RuntimePreference::ProtonUmu
                    ) =>
            {
                self.plan_with_profile(proton_request, profile)
            }
            Some(_) => return denied_plan(PlanStatus::NeedsAntiCheatVerification),
            None => self.plan(proton_request),
        };
        if plan.backend == Some(BackendKind::Wine) {
            return denied_plan(PlanStatus::NeedsAntiCheatVerification);
        }
        plan
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{BackendAvailability, GraphicsPath, GraphicsRequirement, WorkloadKind};

    fn ready_host() -> EacLinuxV2HostReadiness {
        EacLinuxV2HostReadiness {
            secure_boot_enabled: EvidenceState::Pass,
            recognized_signing_key: EvidenceState::Pass,
            kernel_signed_by_recognized_key: EvidenceState::Pass,
            loaded_modules_signed_by_recognized_key: EvidenceState::Pass,
            tpm2_enabled: EvidenceState::Pass,
            measured_boot_present: EvidenceState::Pass,
            iommu_enabled: EvidenceState::Pass,
            iommu_passthrough_disabled: EvidenceState::Pass,
            kernel_lockdown_integrity: EvidenceState::Pass,
            kexec_disabled: EvidenceState::Pass,
            bpf_lsm_active: EvidenceState::Pass,
            systemd_available: EvidenceState::Pass,
            vendor_service_installed: EvidenceState::Pass,
        }
    }

    fn publisher_enabled() -> PublisherEnablement {
        PublisherEnablement::Confirmed {
            title_id: "test-title-001".into(),
            game_build: "build-2026.12".into(),
            evidence_ref: "https://publisher.example/support/linux".into(),
        }
    }

    fn request() -> CompatibilityRequest {
        CompatibilityRequest {
            workload: WorkloadKind::WindowsApplication,
            graphics: GraphicsRequirement::Direct3d12,
            anti_cheat: AntiCheatRequirement::EasyAntiCheatLinuxV2,
        }
    }

    fn backend(kind: BackendKind) -> BackendAvailability {
        BackendAvailability::new(kind).with_graphics(true, true, true)
    }

    #[test]
    fn eac_v2_requires_all_host_gates_and_title_specific_publisher_evidence() {
        let inventory = RuntimeInventory::new(vec![backend(BackendKind::UmuProton)]);
        let plan = inventory.plan_eac_linux_v2(request(), ready_host(), &publisher_enabled());
        assert_eq!(plan.status, PlanStatus::Ready);
        assert_eq!(plan.backend, Some(BackendKind::UmuProton));
        assert_eq!(plan.graphics, Some(GraphicsPath::Vkd3dProton));
        assert!(plan.launch_permitted);
    }

    #[test]
    fn unverified_kernel_and_loaded_module_signatures_never_pass_eac_v2() {
        let mut host = ready_host();
        host.kernel_signed_by_recognized_key = EvidenceState::Unknown;
        host.loaded_modules_signed_by_recognized_key = EvidenceState::Unknown;
        let assessment = host.assess();
        assert_eq!(
            assessment.status,
            EacLinuxV2ReadinessStatus::NeedsHostVerification
        );
        assert_eq!(
            assessment.unverified,
            vec![
                EacLinuxV2Gate::KernelSignedByRecognizedKey,
                EacLinuxV2Gate::LoadedModulesSignedByRecognizedKey,
            ]
        );
    }

    #[test]
    fn unrecognized_or_unverified_signing_key_never_passes_eac_v2() {
        let inventory = RuntimeInventory::new(vec![backend(BackendKind::UmuProton)]);
        let mut host = ready_host();
        host.recognized_signing_key = EvidenceState::Unknown;
        let assessment = host.assess();
        assert_eq!(
            assessment.status,
            EacLinuxV2ReadinessStatus::NeedsHostVerification
        );
        assert_eq!(
            assessment.unverified,
            vec![EacLinuxV2Gate::RecognizedSigningKey]
        );
        let plan = inventory.plan_eac_linux_v2(request(), host, &publisher_enabled());
        assert_eq!(plan.status, PlanStatus::NeedsEacLinuxV2Verification);
        assert!(!plan.launch_permitted);
    }

    #[test]
    fn failed_secure_boot_or_tpm_blocks_eac_v2_without_mutating_the_host() {
        let inventory = RuntimeInventory::new(vec![backend(BackendKind::UmuProton)]);
        let mut host = ready_host();
        host.secure_boot_enabled = EvidenceState::Fail;
        host.tpm2_enabled = EvidenceState::Fail;
        let plan = inventory.plan_eac_linux_v2(request(), host, &publisher_enabled());
        assert_eq!(plan.status, PlanStatus::BlockedEacLinuxV2Host);
        assert!(!plan.launch_permitted);
    }

    #[test]
    fn vendor_service_installation_is_a_separate_setup_gate() {
        let inventory = RuntimeInventory::new(vec![backend(BackendKind::UmuProton)]);
        let mut host = ready_host();
        host.vendor_service_installed = EvidenceState::Fail;
        let assessment = host.assess();
        assert_eq!(
            assessment.status,
            EacLinuxV2ReadinessStatus::NeedsVendorServiceSetup
        );
        assert!(assessment.vendor_service_setup_required);
        let plan = inventory.plan_eac_linux_v2(request(), host, &publisher_enabled());
        assert_eq!(plan.status, PlanStatus::NeedsEacLinuxV2ServiceSetup);
        assert!(!plan.launch_permitted);
    }

    #[test]
    fn publisher_enablement_is_never_inferred_from_a_community_status() {
        let inventory = RuntimeInventory::new(vec![backend(BackendKind::UmuProton)]);
        let plan =
            inventory.plan_eac_linux_v2(request(), ready_host(), &PublisherEnablement::Unknown);
        assert_eq!(plan.status, PlanStatus::NeedsAntiCheatVerification);
        assert!(!plan.launch_permitted);
    }

    #[test]
    fn explicit_publisher_denial_blocks_even_when_host_is_ready() {
        let inventory = RuntimeInventory::new(vec![backend(BackendKind::UmuProton)]);
        let plan =
            inventory.plan_eac_linux_v2(request(), ready_host(), &PublisherEnablement::NotEnabled);
        assert_eq!(plan.status, PlanStatus::NeedsPublisherEnablement);
        assert!(!plan.launch_permitted);
    }

    #[test]
    fn incomplete_publisher_evidence_is_not_treated_as_enablement() {
        let inventory = RuntimeInventory::new(vec![backend(BackendKind::UmuProton)]);
        let publisher = PublisherEnablement::Confirmed {
            title_id: "test-title-001".into(),
            game_build: " ".into(),
            evidence_ref: "https://publisher.example/support/linux".into(),
        };
        let plan = inventory.plan_eac_linux_v2(request(), ready_host(), &publisher);
        assert_eq!(plan.status, PlanStatus::NeedsAntiCheatVerification);
        assert!(!plan.launch_permitted);
    }

    #[test]
    fn systemd_and_every_other_host_requirement_are_explicit_gates() {
        let inventory = RuntimeInventory::new(vec![backend(BackendKind::UmuProton)]);
        let mut host = ready_host();
        host.systemd_available = EvidenceState::Fail;
        let assessment = host.assess();
        assert_eq!(
            assessment.status,
            EacLinuxV2ReadinessStatus::BlockedByHostRequirement
        );
        assert_eq!(assessment.failed, vec![EacLinuxV2Gate::SystemdAvailable]);
        let plan = inventory.plan_eac_linux_v2(request(), host, &publisher_enabled());
        assert_eq!(plan.status, PlanStatus::BlockedEacLinuxV2Host);
    }

    #[test]
    fn wine_only_runtime_is_never_authorized_for_the_eac_v2_proton_path() {
        let inventory = RuntimeInventory::new(vec![backend(BackendKind::Wine)]);
        let plan = inventory.plan_eac_linux_v2(request(), ready_host(), &publisher_enabled());
        assert_eq!(plan.status, PlanStatus::NeedsAntiCheatVerification);
        assert!(!plan.launch_permitted);
    }

    #[test]
    fn ordinary_planner_never_authorizes_eac_v2_without_the_readiness_assessment() {
        let inventory = RuntimeInventory::new(vec![backend(BackendKind::UmuProton)]);
        let plan = inventory.plan(request());
        assert_eq!(plan.status, PlanStatus::NeedsEacLinuxV2Verification);
        assert!(!plan.launch_permitted);
    }
}
