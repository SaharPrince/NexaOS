//! NexaCompat is the unified compatibility control plane for NexaOS.
//!
//! This crate chooses an internal runtime adapter for a workload and checks
//! explicit graphics and anti-cheat prerequisites. It does not implement the
//! Windows API, install runtimes, or launch a process. Those operations are
//! delegated to separately reviewed adapters in later integration stages.
//!
//! A Ready plan means that the selected runtime components and declared
//! prerequisites are present. It is not proof that a particular title works.

pub mod anti_cheat;
pub mod capabilities;

use serde::{Deserialize, Serialize};

/// The one user-facing workload category. Backend details stay internal to NexaCompat.
///
/// Legacy request names deserialize to this same variant so saved profiles and
/// older desktop callers converge on one policy path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum WorkloadKind {
    #[serde(
        rename = "windows_application",
        alias = "desktop_application",
        alias = "steam_game",
        alias = "non_steam_game"
    )]
    WindowsApplication,
}

/// Internal execution adapters managed by the NexaCompat control plane.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackendKind {
    Wine,
    SteamProton,
    UmuProton,
    WindowsVm,
}

/// Graphics requirements declared by a trusted application profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GraphicsRequirement {
    None,
    Direct3d8To11,
    Direct3d9To11,
    Direct3d12,
}

/// Selected internal graphics implementation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GraphicsPath {
    None,
    WineD3d,
    Dxvk,
    Vkd3dProton,
}

/// Anti-cheat state must come from title-specific, publisher/vendor evidence.
/// Unknown is deliberately not treated as supported.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AntiCheatRequirement {
    NotRequired,
    UserModeLinuxModuleEnabled,
    EasyAntiCheatLinuxV2,
    PublisherEnablementRequired,
    KernelModeDriverRequired,
    Unknown,
}

/// Components known to be installed and usable for one internal adapter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackendAvailability {
    pub kind: BackendKind,
    pub wine_d3d_available: bool,
    pub dxvk_available: bool,
    pub vkd3d_proton_available: bool,
    /// Set only after a managed Windows guest has authenticated via NLA.
    #[serde(default)]
    pub windows_vm_session_authenticated: bool,
}

impl BackendAvailability {
    pub const fn new(kind: BackendKind) -> Self {
        Self {
            kind,
            wine_d3d_available: false,
            dxvk_available: false,
            vkd3d_proton_available: false,
            windows_vm_session_authenticated: false,
        }
    }

    pub const fn with_windows_vm_session(mut self, authenticated: bool) -> Self {
        self.windows_vm_session_authenticated = authenticated;
        self
    }

    pub const fn with_graphics(
        mut self,
        wine_d3d_available: bool,
        dxvk_available: bool,
        vkd3d_proton_available: bool,
    ) -> Self {
        self.wine_d3d_available = wine_d3d_available;
        self.dxvk_available = dxvk_available;
        self.vkd3d_proton_available = vkd3d_proton_available;
        self
    }
}

/// Snapshot produced by the future NexaCompat runtime detector.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeInventory {
    pub backends: Vec<BackendAvailability>,
}

impl RuntimeInventory {
    pub fn new(backends: Vec<BackendAvailability>) -> Self {
        Self { backends }
    }

    /// Select an internal backend and validate required graphics and anti-cheat
    /// prerequisites without starting any process.
    pub fn plan(&self, request: CompatibilityRequest) -> RuntimePlan {
        // Select the first adapter that can satisfy this workload's declared
        // graphics requirements. A Wine installation that lacks VKD3D must not
        // prevent a capable UMU/Proton adapter from being selected.
        let selected = self.select_backend(
            request.graphics,
            request.anti_cheat,
            request.prefer_windows_vm,
        );
        let backend = selected.map(|(kind, _)| kind);
        let graphics = selected.map(|(_, path)| path);

        let status = match request.anti_cheat {
            AntiCheatRequirement::KernelModeDriverRequired => {
                PlanStatus::BlockedKernelModeAntiCheat
            }
            AntiCheatRequirement::PublisherEnablementRequired => {
                PlanStatus::NeedsPublisherEnablement
            }
            AntiCheatRequirement::Unknown => PlanStatus::NeedsAntiCheatVerification,
            AntiCheatRequirement::EasyAntiCheatLinuxV2 => PlanStatus::NeedsEacLinuxV2Verification,
            AntiCheatRequirement::NotRequired => {
                if self.backends.is_empty()
                    || self.backends.iter().all(|candidate| {
                        candidate.kind == BackendKind::WindowsVm
                            && !candidate.windows_vm_session_authenticated
                    })
                {
                    PlanStatus::BackendUnavailable
                } else if backend.is_none() || graphics.is_none() {
                    PlanStatus::GraphicsRuntimeUnavailable
                } else {
                    PlanStatus::Ready
                }
            }
            AntiCheatRequirement::UserModeLinuxModuleEnabled => {
                if self.backends.is_empty() {
                    PlanStatus::BackendUnavailable
                } else if backend.is_none() || graphics.is_none() {
                    PlanStatus::GraphicsRuntimeUnavailable
                } else if backend != Some(BackendKind::UmuProton)
                    && backend != Some(BackendKind::SteamProton)
                {
                    // A generic Wine installation is not proof that the
                    // publisher-enabled Proton anti-cheat integration exists.
                    PlanStatus::NeedsAntiCheatVerification
                } else {
                    PlanStatus::Ready
                }
            }
        };

        RuntimePlan {
            status,
            backend,
            graphics,
            launch_permitted: status == PlanStatus::Ready,
        }
    }

    fn select_backend(
        &self,
        requirement: GraphicsRequirement,
        anti_cheat: AntiCheatRequirement,
        prefer_windows_vm: bool,
    ) -> Option<(BackendKind, GraphicsPath)> {
        // Every adapter serves the same Windows workload. For ordinary apps,
        // prefer the lighter direct Wine path. Publisher-enabled user-mode
        // anti-cheat profiles prefer the maintained Proton integrations first.
        // This is runtime selection only: title/vendor enablement is still
        // required, and no anti-cheat component is modified or bypassed.
        const GENERAL_PREFERRED: &[BackendKind] = &[
            BackendKind::Wine,
            BackendKind::UmuProton,
            BackendKind::SteamProton,
            BackendKind::WindowsVm,
        ];
        const WINDOWS_VM_PREFERRED: &[BackendKind] = &[
            BackendKind::WindowsVm,
            BackendKind::Wine,
            BackendKind::UmuProton,
            BackendKind::SteamProton,
        ];
        const ANTICHEAT_PREFERRED: &[BackendKind] = &[
            BackendKind::UmuProton,
            BackendKind::SteamProton,
            BackendKind::Wine,
        ];
        let preferred = if anti_cheat != AntiCheatRequirement::NotRequired {
            ANTICHEAT_PREFERRED
        } else if prefer_windows_vm {
            WINDOWS_VM_PREFERRED
        } else {
            GENERAL_PREFERRED
        };

        preferred.iter().find_map(|kind| {
            self.backends
                .iter()
                .find(|candidate| candidate.kind == *kind)
                .and_then(|candidate| {
                    if *kind == BackendKind::WindowsVm
                        && (anti_cheat != AntiCheatRequirement::NotRequired
                            || requirement != GraphicsRequirement::None
                            || !candidate.windows_vm_session_authenticated)
                    {
                        return None;
                    }
                    select_graphics(candidate, requirement).map(|path| (*kind, path))
                })
        })
    }
}

fn select_graphics(
    backend: &BackendAvailability,
    requirement: GraphicsRequirement,
) -> Option<GraphicsPath> {
    match requirement {
        GraphicsRequirement::None => Some(GraphicsPath::None),
        GraphicsRequirement::Direct3d8To11 if backend.dxvk_available => Some(GraphicsPath::Dxvk),
        GraphicsRequirement::Direct3d8To11 if backend.wine_d3d_available => {
            Some(GraphicsPath::WineD3d)
        }
        GraphicsRequirement::Direct3d8To11 => None,
        GraphicsRequirement::Direct3d9To11 if backend.dxvk_available => Some(GraphicsPath::Dxvk),
        GraphicsRequirement::Direct3d9To11 if backend.wine_d3d_available => {
            Some(GraphicsPath::WineD3d)
        }
        GraphicsRequirement::Direct3d9To11 => None,
        GraphicsRequirement::Direct3d12 if backend.vkd3d_proton_available => {
            Some(GraphicsPath::Vkd3dProton)
        }
        GraphicsRequirement::Direct3d12 => None,
    }
}

/// Minimal, serializable request from an application profile or UI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompatibilityRequest {
    pub workload: WorkloadKind,
    pub graphics: GraphicsRequirement,
    pub anti_cheat: AntiCheatRequirement,
    #[serde(default)]
    pub prefer_windows_vm: bool,
}

/// Why a plan may or may not be launched.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlanStatus {
    Ready,
    BackendUnavailable,
    GraphicsRuntimeUnavailable,
    NeedsPublisherEnablement,
    NeedsAntiCheatVerification,
    BlockedKernelModeAntiCheat,
    NeedsEacLinuxV2Verification,
    NeedsEacLinuxV2ServiceSetup,
    BlockedEacLinuxV2Host,
}

/// Result of planning. This is not a title compatibility certification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimePlan {
    pub status: PlanStatus,
    pub backend: Option<BackendKind>,
    pub graphics: Option<GraphicsPath>,
    pub launch_permitted: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ready_backend(kind: BackendKind) -> BackendAvailability {
        BackendAvailability::new(kind).with_graphics(true, true, true)
    }

    fn request(
        workload: WorkloadKind,
        graphics: GraphicsRequirement,
        anti_cheat: AntiCheatRequirement,
    ) -> CompatibilityRequest {
        CompatibilityRequest {
            workload,
            graphics,
            anti_cheat,
            prefer_windows_vm: false,
        }
    }

    #[test]
    fn windows_workloads_use_the_internal_policy_runtime() {
        let inventory = RuntimeInventory::new(vec![
            ready_backend(BackendKind::SteamProton),
            ready_backend(BackendKind::Wine),
        ]);
        let plan = inventory.plan(request(
            WorkloadKind::WindowsApplication,
            GraphicsRequirement::None,
            AntiCheatRequirement::NotRequired,
        ));
        assert_eq!(plan.status, PlanStatus::Ready);
        assert_eq!(plan.backend, Some(BackendKind::Wine));
        assert_eq!(plan.graphics, Some(GraphicsPath::None));
        assert!(plan.launch_permitted);
    }

    #[test]
    fn one_windows_workload_uses_the_first_available_general_adapter() {
        let inventory = RuntimeInventory::new(vec![
            ready_backend(BackendKind::UmuProton),
            ready_backend(BackendKind::Wine),
        ]);
        let plan = inventory.plan(request(
            WorkloadKind::WindowsApplication,
            GraphicsRequirement::None,
            AntiCheatRequirement::NotRequired,
        ));
        assert_eq!(plan.backend, Some(BackendKind::Wine));
        assert!(plan.launch_permitted);

        let umu_only = RuntimeInventory::new(vec![ready_backend(BackendKind::UmuProton)]);
        assert_eq!(
            umu_only
                .plan(request(
                    WorkloadKind::WindowsApplication,
                    GraphicsRequirement::None,
                    AntiCheatRequirement::NotRequired,
                ))
                .backend,
            Some(BackendKind::UmuProton)
        );
    }

    #[test]
    fn one_workload_uses_umu_when_wine_is_unavailable() {
        let request = request(
            WorkloadKind::WindowsApplication,
            GraphicsRequirement::None,
            AntiCheatRequirement::NotRequired,
        );
        let umu_only = RuntimeInventory::new(vec![ready_backend(BackendKind::UmuProton)]);
        let plan = umu_only.plan(request);
        assert_eq!(plan.backend, Some(BackendKind::UmuProton));
        assert!(plan.launch_permitted);

        let no_supported_direct_adapter = RuntimeInventory::new(vec![]);
        assert_eq!(
            no_supported_direct_adapter.plan(request).status,
            PlanStatus::BackendUnavailable
        );
    }

    #[test]
    fn direct3d_9_to_11_prefers_dxvk_and_falls_back_to_wined3d() {
        let dxvk = BackendAvailability::new(BackendKind::Wine).with_graphics(true, true, false);
        let plan = RuntimeInventory::new(vec![dxvk]).plan(request(
            WorkloadKind::WindowsApplication,
            GraphicsRequirement::Direct3d9To11,
            AntiCheatRequirement::NotRequired,
        ));
        assert_eq!(plan.graphics, Some(GraphicsPath::Dxvk));
        assert!(plan.launch_permitted);

        let wined3d = BackendAvailability::new(BackendKind::Wine).with_graphics(true, false, false);
        let plan = RuntimeInventory::new(vec![wined3d]).plan(request(
            WorkloadKind::WindowsApplication,
            GraphicsRequirement::Direct3d9To11,
            AntiCheatRequirement::NotRequired,
        ));
        assert_eq!(plan.graphics, Some(GraphicsPath::WineD3d));
        assert!(plan.launch_permitted);
    }

    #[test]
    fn direct3d8_uses_dxvk_or_wined3d_when_available() {
        let dxvk = BackendAvailability::new(BackendKind::Wine).with_graphics(true, true, false);
        let plan = RuntimeInventory::new(vec![dxvk]).plan(request(
            WorkloadKind::WindowsApplication,
            GraphicsRequirement::Direct3d8To11,
            AntiCheatRequirement::NotRequired,
        ));
        assert_eq!(plan.status, PlanStatus::Ready);
        assert_eq!(plan.graphics, Some(GraphicsPath::Dxvk));
        assert!(plan.launch_permitted);

        let wined3d = BackendAvailability::new(BackendKind::Wine).with_graphics(true, false, false);
        let plan = RuntimeInventory::new(vec![wined3d]).plan(request(
            WorkloadKind::WindowsApplication,
            GraphicsRequirement::Direct3d8To11,
            AntiCheatRequirement::NotRequired,
        ));
        assert_eq!(plan.status, PlanStatus::Ready);
        assert_eq!(plan.graphics, Some(GraphicsPath::WineD3d));
        assert!(plan.launch_permitted);
    }

    #[test]
    fn direct3d12_uses_umu_when_wine_lacks_vkd3d() {
        let wine = BackendAvailability::new(BackendKind::Wine).with_graphics(true, true, false);
        let umu = BackendAvailability::new(BackendKind::UmuProton).with_graphics(true, true, true);
        let plan = RuntimeInventory::new(vec![wine, umu]).plan(request(
            WorkloadKind::WindowsApplication,
            GraphicsRequirement::Direct3d12,
            AntiCheatRequirement::NotRequired,
        ));
        assert_eq!(plan.status, PlanStatus::Ready);
        assert_eq!(plan.backend, Some(BackendKind::UmuProton));
        assert_eq!(plan.graphics, Some(GraphicsPath::Vkd3dProton));
        assert!(plan.launch_permitted);
    }

    #[test]
    fn wine_remains_preferred_when_it_satisfies_graphics_requirements() {
        let wine = ready_backend(BackendKind::Wine);
        let umu = ready_backend(BackendKind::UmuProton);
        let plan = RuntimeInventory::new(vec![umu, wine]).plan(request(
            WorkloadKind::WindowsApplication,
            GraphicsRequirement::Direct3d12,
            AntiCheatRequirement::NotRequired,
        ));
        assert_eq!(plan.backend, Some(BackendKind::Wine));
    }

    #[test]
    fn direct3d_12_requires_vkd3d_proton() {
        let backend =
            BackendAvailability::new(BackendKind::SteamProton).with_graphics(true, true, false);
        let plan = RuntimeInventory::new(vec![backend]).plan(request(
            WorkloadKind::WindowsApplication,
            GraphicsRequirement::Direct3d12,
            AntiCheatRequirement::NotRequired,
        ));
        assert_eq!(plan.status, PlanStatus::GraphicsRuntimeUnavailable);
        assert!(!plan.launch_permitted);
    }

    #[test]
    fn publisher_enabled_user_mode_anti_cheat_prefers_umu_over_plain_wine() {
        let wine = ready_backend(BackendKind::Wine);
        let umu = ready_backend(BackendKind::UmuProton);
        let plan = RuntimeInventory::new(vec![wine, umu]).plan(request(
            WorkloadKind::WindowsApplication,
            GraphicsRequirement::None,
            AntiCheatRequirement::UserModeLinuxModuleEnabled,
        ));
        assert_eq!(plan.status, PlanStatus::Ready);
        assert_eq!(plan.backend, Some(BackendKind::UmuProton));
        assert!(plan.launch_permitted);
    }

    #[test]
    fn publisher_enabled_user_mode_anti_cheat_does_not_claim_plain_wine_support() {
        let wine = ready_backend(BackendKind::Wine);
        let plan = RuntimeInventory::new(vec![wine]).plan(request(
            WorkloadKind::WindowsApplication,
            GraphicsRequirement::None,
            AntiCheatRequirement::UserModeLinuxModuleEnabled,
        ));
        assert_eq!(plan.backend, Some(BackendKind::Wine));
        assert_eq!(plan.status, PlanStatus::NeedsAntiCheatVerification);
        assert!(!plan.launch_permitted);
    }

    #[test]
    fn publisher_enabled_user_mode_anti_cheat_can_be_planned() {
        let inventory = RuntimeInventory::new(vec![ready_backend(BackendKind::SteamProton)]);
        let plan = inventory.plan(request(
            WorkloadKind::WindowsApplication,
            GraphicsRequirement::None,
            AntiCheatRequirement::UserModeLinuxModuleEnabled,
        ));
        assert_eq!(plan.status, PlanStatus::Ready);
        assert!(plan.launch_permitted);
    }

    #[test]
    fn publisher_opt_in_is_never_assumed() {
        let inventory = RuntimeInventory::new(vec![ready_backend(BackendKind::SteamProton)]);
        let plan = inventory.plan(request(
            WorkloadKind::WindowsApplication,
            GraphicsRequirement::None,
            AntiCheatRequirement::PublisherEnablementRequired,
        ));
        assert_eq!(plan.status, PlanStatus::NeedsPublisherEnablement);
        assert!(!plan.launch_permitted);
    }

    #[test]
    fn unknown_anti_cheat_state_requires_title_verification() {
        let inventory = RuntimeInventory::new(vec![ready_backend(BackendKind::SteamProton)]);
        let plan = inventory.plan(request(
            WorkloadKind::WindowsApplication,
            GraphicsRequirement::None,
            AntiCheatRequirement::Unknown,
        ));
        assert_eq!(plan.status, PlanStatus::NeedsAntiCheatVerification);
        assert!(!plan.launch_permitted);
    }

    #[test]
    fn kernel_mode_anti_cheat_is_not_given_a_linux_compatibility_fallback() {
        let inventory = RuntimeInventory::new(vec![ready_backend(BackendKind::SteamProton)]);
        let plan = inventory.plan(request(
            WorkloadKind::WindowsApplication,
            GraphicsRequirement::None,
            AntiCheatRequirement::KernelModeDriverRequired,
        ));
        assert_eq!(plan.status, PlanStatus::BlockedKernelModeAntiCheat);
        assert!(!plan.launch_permitted);
    }

    #[test]
    fn windows_vm_is_selected_only_when_explicitly_preferred_and_authenticated() {
        let wine = ready_backend(BackendKind::Wine);
        let vm = BackendAvailability::new(BackendKind::WindowsVm)
            .with_windows_vm_session(true);
        let inventory = RuntimeInventory::new(vec![wine, vm]);
        let mut vm_request = request(
            WorkloadKind::WindowsApplication,
            GraphicsRequirement::None,
            AntiCheatRequirement::NotRequired,
        );
        vm_request.prefer_windows_vm = true;

        let vm_plan = inventory.plan(vm_request);
        assert_eq!(vm_plan.status, PlanStatus::Ready);
        assert_eq!(vm_plan.backend, Some(BackendKind::WindowsVm));
        assert!(vm_plan.launch_permitted);

        let default_plan = inventory.plan(request(
            WorkloadKind::WindowsApplication,
            GraphicsRequirement::None,
            AntiCheatRequirement::NotRequired,
        ));
        assert_eq!(default_plan.backend, Some(BackendKind::Wine));
    }

    #[test]
    fn windows_vm_is_never_selected_for_graphics_or_anti_cheat_workloads() {
        let vm = BackendAvailability::new(BackendKind::WindowsVm)
            .with_windows_vm_session(true);
        let inventory = RuntimeInventory::new(vec![vm]);

        let mut graphics_request = request(
            WorkloadKind::WindowsApplication,
            GraphicsRequirement::Direct3d12,
            AntiCheatRequirement::NotRequired,
        );
        graphics_request.prefer_windows_vm = true;
        let graphics_plan = inventory.plan(graphics_request);
        assert_eq!(graphics_plan.status, PlanStatus::GraphicsRuntimeUnavailable);
        assert!(!graphics_plan.launch_permitted);

        for anti_cheat in [
            AntiCheatRequirement::Unknown,
            AntiCheatRequirement::UserModeLinuxModuleEnabled,
            AntiCheatRequirement::EasyAntiCheatLinuxV2,
            AntiCheatRequirement::PublisherEnablementRequired,
            AntiCheatRequirement::KernelModeDriverRequired,
        ] {
            let mut request = request(
                WorkloadKind::WindowsApplication,
                GraphicsRequirement::None,
                anti_cheat,
            );
            request.prefer_windows_vm = true;
            let plan = inventory.plan(request);
            assert_ne!(plan.backend, Some(BackendKind::WindowsVm));
            assert!(!plan.launch_permitted);
        }
    }

    #[test]
    fn unverified_windows_vm_cannot_be_selected() {
        let vm = BackendAvailability::new(BackendKind::WindowsVm);
        let mut vm_request = request(
            WorkloadKind::WindowsApplication,
            GraphicsRequirement::None,
            AntiCheatRequirement::NotRequired,
        );
        vm_request.prefer_windows_vm = true;
        let plan = RuntimeInventory::new(vec![vm]).plan(vm_request);
        assert_eq!(plan.status, PlanStatus::BackendUnavailable);
        assert!(!plan.launch_permitted);
    }

    #[test]
    fn missing_backend_prevents_launch() {
        let plan = RuntimeInventory::default().plan(request(
            WorkloadKind::WindowsApplication,
            GraphicsRequirement::None,
            AntiCheatRequirement::NotRequired,
        ));
        assert_eq!(plan.status, PlanStatus::BackendUnavailable);
        assert!(!plan.launch_permitted);
    }

    #[test]
    fn legacy_workload_names_deserialize_to_the_single_windows_workload() {
        for legacy in ["desktop_application", "steam_game", "non_steam_game"] {
            let json = format!(
                r#"{{"workload":"{legacy}","graphics":"none","anti_cheat":"not_required"}}"#
            );
            let parsed: CompatibilityRequest = serde_json::from_str(&json).unwrap();
            assert_eq!(parsed.workload, WorkloadKind::WindowsApplication);
        }
    }

    #[test]
    fn serialized_requests_reject_unknown_fields() {
        let parsed: Result<CompatibilityRequest, _> = serde_json::from_str(
            r#"{"workload":"desktop_application","graphics":"none","anti_cheat":"not_required","unsafe":true}"#,
        );
        assert!(parsed.is_err());
    }
}
