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
pub mod windows_system;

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

/// User-facing workload class. Runtime implementation remains internal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkloadCategory {
    Application,
    Game,
}

/// Allowed runtime channel selection from a versioned application profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuntimePreference {
    Auto,
    Wine11,
    Wine12Rc,
    ProtonUmu,
}

/// Explicit, bounded fallbacks. This does not install or modify a graphics stack.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LowGpuFallback {
    Disabled,
    NoDescriptorHeap,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SoftwareFallback {
    WineD3d,
    LlvmPipe,
}

/// Normalized profile policy. The TOML parser lives in the desktop bridge;
/// this structure is revalidated here at the trusted policy boundary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeProfile {
    pub schema_version: u32,
    pub category: WorkloadCategory,
    pub preferred: RuntimePreference,
    pub wine_version: String,
    pub proton_version: String,
    pub wow64: bool,
    pub dxvk_version: String,
    pub vkd3d_proton_version: String,
    pub prefer_vulkan_1_3: bool,
    pub low_igpu_fallback: LowGpuFallback,
    pub software_fallback: SoftwareFallback,
    pub ntsync_preferred: bool,
}

impl RuntimeProfile {
    pub fn validate(&self) -> bool {
        let wine_version_valid = matches!(self.wine_version.as_str(), "11.0" | "12.0-rc2");
        self.schema_version == 1
            && wine_version_valid
            && self.proton_version == "11.0-3"
            && self.dxvk_version == "3.2.1"
            && self.vkd3d_proton_version == "3.2"
            && match (self.category, self.preferred) {
                (
                    WorkloadCategory::Application,
                    RuntimePreference::Auto
                    | RuntimePreference::Wine11
                    | RuntimePreference::Wine12Rc,
                ) => true,
                (
                    WorkloadCategory::Game,
                    RuntimePreference::Auto | RuntimePreference::ProtonUmu,
                ) => true,
                _ => false,
            }
    }
}

/// Internal execution adapters managed by the NexaCompat control plane.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackendKind {
    Wine,
    SteamProton,
    UmuProton,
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackendAvailability {
    pub kind: BackendKind,
    pub wine_d3d_available: bool,
    pub dxvk_available: bool,
    pub vkd3d_proton_available: bool,
    /// Exact version returned by the trusted package/runtime detector.
    #[serde(default)]
    pub runtime_version: Option<String>,
    /// Exact Proton version from the verified shared Proton bundle manifest.
    #[serde(default)]
    pub proton_version: Option<String>,
    /// Exact, integrity-checked graphics runtime versions.
    #[serde(default)]
    pub dxvk_version: Option<String>,
    #[serde(default)]
    pub vkd3d_proton_version: Option<String>,
    /// True only when the executable and its runtime package/bundle are verified.
    #[serde(default)]
    pub verified: bool,
    /// True only when this runtime has passed the x86 + x86-64 guest smoke gate.
    #[serde(default)]
    pub wow64_available: bool,
    /// True only when the Vulkan inventory proves a low-VRAM integrated adapter.
    #[serde(default)]
    pub low_vram_integrated_gpu: bool,
    /// Driver/runtime probe result, not inferred from the presence of Vulkan packages.
    #[serde(default)]
    pub vulkan_1_3: bool,
}

impl BackendAvailability {
    pub const fn new(kind: BackendKind) -> Self {
        Self {
            kind,
            wine_d3d_available: false,
            dxvk_available: false,
            vkd3d_proton_available: false,
            runtime_version: None,
            proton_version: None,
            dxvk_version: None,
            vkd3d_proton_version: None,
            verified: false,
            wow64_available: false,
            low_vram_integrated_gpu: false,
            vulkan_1_3: false,
        }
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
    #[serde(default)]
    pub ntsync_accessible: bool,
}

impl RuntimeInventory {
    pub fn new(backends: Vec<BackendAvailability>) -> Self {
        Self {
            backends,
            ntsync_accessible: false,
        }
    }

    /// Profile-driven selector. Unlike the legacy selector, this path requires
    /// exact verified runtime/graphics versions and explicit WoW64 evidence.
    pub fn plan_with_profile(
        &self,
        request: CompatibilityRequest,
        profile: &RuntimeProfile,
    ) -> RuntimePlan {
        if !profile.validate() {
            return RuntimePlan::blocked(PlanStatus::InvalidRuntimeProfile);
        }

        let preferred = match profile.preferred {
            RuntimePreference::Auto => match profile.category {
                WorkloadCategory::Application => RuntimePreference::Wine11,
                WorkloadCategory::Game => RuntimePreference::ProtonUmu,
            },
            selected => selected,
        };
        let expected_backend = match preferred {
            RuntimePreference::Wine11 | RuntimePreference::Wine12Rc => BackendKind::Wine,
            RuntimePreference::ProtonUmu => BackendKind::UmuProton,
            RuntimePreference::Auto => unreachable!("Auto is resolved above"),
        };

        let candidate = self.backends.iter().find(|backend| {
            if backend.kind != expected_backend || !backend.verified {
                return false;
            }
            if profile.wow64 && !backend.wow64_available {
                return false;
            }
            match preferred {
                RuntimePreference::Wine11 => {
                    backend.runtime_version.as_deref() == Some(profile.wine_version.as_str())
                        && profile.wine_version == "11.0"
                }
                RuntimePreference::Wine12Rc => {
                    backend.runtime_version.as_deref() == Some("12.0-rc2")
                        && profile.wine_version == "12.0-rc2"
                }
                RuntimePreference::ProtonUmu => {
                    backend.proton_version.as_deref() == Some(profile.proton_version.as_str())
                }
                RuntimePreference::Auto => false,
            }
        });

        let Some(candidate) = candidate else {
            return RuntimePlan::blocked(
                if profile.wow64
                    && self
                        .backends
                        .iter()
                        .any(|backend| backend.kind == expected_backend && backend.verified)
                {
                    PlanStatus::Wow64Unavailable
                } else {
                    PlanStatus::RuntimeVersionUnavailable
                },
            );
        };

        let graphics = match request.graphics {
            GraphicsRequirement::None => Some(GraphicsPath::None),
            GraphicsRequirement::Direct3d8To11 | GraphicsRequirement::Direct3d9To11 => {
                let dxvk_matches = candidate.dxvk_available
                    && candidate.vulkan_1_3
                    && candidate.dxvk_version.as_deref() == Some(profile.dxvk_version.as_str());
                if profile.prefer_vulkan_1_3 && dxvk_matches {
                    Some(GraphicsPath::Dxvk)
                } else if candidate.wine_d3d_available {
                    Some(GraphicsPath::WineD3d)
                } else {
                    None
                }
            }
            GraphicsRequirement::Direct3d12 => {
                let vkd3d_matches = candidate.vkd3d_proton_available
                    && candidate.vulkan_1_3
                    && candidate.vkd3d_proton_version.as_deref()
                        == Some(profile.vkd3d_proton_version.as_str());
                vkd3d_matches.then_some(GraphicsPath::Vkd3dProton)
            }
        };
        let Some(graphics) = graphics else {
            return RuntimePlan::blocked(PlanStatus::GraphicsRuntimeUnavailable);
        };

        let status = match request.anti_cheat {
            AntiCheatRequirement::KernelModeDriverRequired => {
                PlanStatus::BlockedKernelModeAntiCheat
            }
            AntiCheatRequirement::PublisherEnablementRequired => {
                PlanStatus::NeedsPublisherEnablement
            }
            AntiCheatRequirement::Unknown => PlanStatus::NeedsAntiCheatVerification,
            AntiCheatRequirement::EasyAntiCheatLinuxV2 => PlanStatus::NeedsEacLinuxV2Verification,
            AntiCheatRequirement::UserModeLinuxModuleEnabled
                if expected_backend != BackendKind::UmuProton =>
            {
                PlanStatus::NeedsAntiCheatVerification
            }
            AntiCheatRequirement::UserModeLinuxModuleEnabled
            | AntiCheatRequirement::NotRequired => PlanStatus::Ready,
        };

        RuntimePlan {
            status,
            backend: Some(expected_backend),
            graphics: Some(graphics),
            launch_permitted: status == PlanStatus::Ready,
            runtime_version: match expected_backend {
                BackendKind::Wine => candidate.runtime_version.clone(),
                BackendKind::UmuProton => candidate.proton_version.clone(),
                BackendKind::SteamProton => None,
            },
            vkd3d_no_descriptor_heap: graphics == GraphicsPath::Vkd3dProton
                && (profile.low_igpu_fallback == LowGpuFallback::NoDescriptorHeap
                    || candidate.low_vram_integrated_gpu),
            software_fallback_llvmpipe: graphics == GraphicsPath::WineD3d
                && profile.software_fallback == SoftwareFallback::LlvmPipe,
            ntsync_enabled: profile.ntsync_preferred && self.ntsync_accessible,
            wow64: profile.wow64,
        }
    }

    /// Select an internal backend and validate required graphics and anti-cheat
    /// prerequisites without starting any process.
    pub fn plan(&self, request: CompatibilityRequest) -> RuntimePlan {
        // Select the first adapter that can satisfy this workload's declared
        // graphics requirements. A Wine installation that lacks VKD3D must not
        // prevent a capable UMU/Proton adapter from being selected.
        let selected = self.select_backend(request.graphics, request.anti_cheat);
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
                if self.backends.is_empty() {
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
            runtime_version: None,
            vkd3d_no_descriptor_heap: false,
            software_fallback_llvmpipe: false,
            ntsync_enabled: false,
            wow64: false,
        }
    }

    fn select_backend(
        &self,
        requirement: GraphicsRequirement,
        anti_cheat: AntiCheatRequirement,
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
        ];
        const ANTICHEAT_PREFERRED: &[BackendKind] = &[
            BackendKind::UmuProton,
            BackendKind::SteamProton,
            BackendKind::Wine,
        ];
        let preferred = if matches!(
            anti_cheat,
            AntiCheatRequirement::UserModeLinuxModuleEnabled
                | AntiCheatRequirement::EasyAntiCheatLinuxV2
        ) {
            ANTICHEAT_PREFERRED
        } else {
            GENERAL_PREFERRED
        };

        preferred.iter().find_map(|kind| {
            self.backends
                .iter()
                .find(|candidate| candidate.kind == *kind)
                .and_then(|candidate| {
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
    InvalidRuntimeProfile,
    RuntimeVersionUnavailable,
    Wow64Unavailable,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimePlan {
    pub status: PlanStatus,
    pub backend: Option<BackendKind>,
    pub graphics: Option<GraphicsPath>,
    pub launch_permitted: bool,
    #[serde(default)]
    pub runtime_version: Option<String>,
    #[serde(default)]
    pub vkd3d_no_descriptor_heap: bool,
    #[serde(default)]
    pub software_fallback_llvmpipe: bool,
    #[serde(default)]
    pub ntsync_enabled: bool,
    #[serde(default)]
    pub wow64: bool,
}

impl RuntimePlan {
    fn blocked(status: PlanStatus) -> Self {
        Self {
            status,
            backend: None,
            graphics: None,
            launch_permitted: false,
            runtime_version: None,
            vkd3d_no_descriptor_heap: false,
            software_fallback_llvmpipe: false,
            ntsync_enabled: false,
            wow64: false,
        }
    }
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

    fn verified_wine(version: &str, vulkan_1_3: bool, low_vram: bool) -> BackendAvailability {
        let mut backend =
            BackendAvailability::new(BackendKind::Wine).with_graphics(true, vulkan_1_3, true);
        backend.runtime_version = Some(version.to_owned());
        backend.dxvk_version = Some("3.2.1".to_owned());
        backend.vkd3d_proton_version = Some("3.2".to_owned());
        backend.verified = true;
        backend.wow64_available = true;
        backend.vulkan_1_3 = vulkan_1_3;
        backend.low_vram_integrated_gpu = low_vram;
        backend
    }

    fn verified_umu(proton_version: &str, low_vram: bool) -> BackendAvailability {
        let mut backend =
            BackendAvailability::new(BackendKind::UmuProton).with_graphics(true, true, true);
        backend.proton_version = Some(proton_version.to_owned());
        backend.dxvk_version = Some("3.2.1".to_owned());
        backend.vkd3d_proton_version = Some("3.2".to_owned());
        backend.verified = true;
        backend.wow64_available = true;
        backend.vulkan_1_3 = true;
        backend.low_vram_integrated_gpu = low_vram;
        backend
    }

    fn runtime_profile(
        category: WorkloadCategory,
        preferred: RuntimePreference,
        low_gpu_fallback: LowGpuFallback,
        software_fallback: SoftwareFallback,
        ntsync_preferred: bool,
    ) -> RuntimeProfile {
        RuntimeProfile {
            schema_version: 1,
            category,
            preferred,
            wine_version: "11.0".to_owned(),
            proton_version: "11.0-3".to_owned(),
            wow64: true,
            dxvk_version: "3.2.1".to_owned(),
            vkd3d_proton_version: "3.2".to_owned(),
            prefer_vulkan_1_3: true,
            low_igpu_fallback: low_gpu_fallback,
            software_fallback,
            ntsync_preferred,
        }
    }

    #[test]
    fn profile_auto_selects_exact_verified_wine_11_for_desktop_apps() {
        let inventory = RuntimeInventory::new(vec![
            verified_umu("11.0-3", false),
            verified_wine("11.0", true, false),
        ]);
        let profile = runtime_profile(
            WorkloadCategory::Application,
            RuntimePreference::Auto,
            LowGpuFallback::Disabled,
            SoftwareFallback::WineD3d,
            true,
        );
        let plan = inventory.plan_with_profile(
            request(
                WorkloadKind::WindowsApplication,
                GraphicsRequirement::None,
                AntiCheatRequirement::NotRequired,
            ),
            &profile,
        );
        assert_eq!(plan.status, PlanStatus::Ready);
        assert_eq!(plan.backend, Some(BackendKind::Wine));
        assert_eq!(plan.runtime_version.as_deref(), Some("11.0"));
        assert!(plan.wow64);
        assert!(!plan.ntsync_enabled);
    }

    #[test]
    fn profile_auto_selects_proton_11_via_umu_for_games() {
        let inventory = RuntimeInventory::new(vec![
            verified_wine("11.0", true, false),
            verified_umu("11.0-3", false),
        ]);
        let profile = runtime_profile(
            WorkloadCategory::Game,
            RuntimePreference::Auto,
            LowGpuFallback::Disabled,
            SoftwareFallback::WineD3d,
            false,
        );
        let plan = inventory.plan_with_profile(
            request(
                WorkloadKind::WindowsApplication,
                GraphicsRequirement::Direct3d9To11,
                AntiCheatRequirement::NotRequired,
            ),
            &profile,
        );
        assert_eq!(plan.status, PlanStatus::Ready);
        assert_eq!(plan.backend, Some(BackendKind::UmuProton));
        assert_eq!(plan.runtime_version.as_deref(), Some("11.0-3"));
        assert_eq!(plan.graphics, Some(GraphicsPath::Dxvk));
        assert!(plan.launch_permitted);
    }

    #[test]
    fn profile_refuses_wrong_or_unverified_runtime_versions() {
        let profile = runtime_profile(
            WorkloadCategory::Application,
            RuntimePreference::Wine11,
            LowGpuFallback::Disabled,
            SoftwareFallback::WineD3d,
            false,
        );
        let old_wine = RuntimeInventory::new(vec![verified_wine("10.0", true, false)]);
        let plan = old_wine.plan_with_profile(
            request(
                WorkloadKind::WindowsApplication,
                GraphicsRequirement::None,
                AntiCheatRequirement::NotRequired,
            ),
            &profile,
        );
        assert_eq!(plan.status, PlanStatus::RuntimeVersionUnavailable);
        assert!(!plan.launch_permitted);

        let mut unverified = verified_wine("11.0", true, false);
        unverified.verified = false;
        let inventory = RuntimeInventory::new(vec![unverified]);
        let plan = inventory.plan_with_profile(
            request(
                WorkloadKind::WindowsApplication,
                GraphicsRequirement::None,
                AntiCheatRequirement::NotRequired,
            ),
            &profile,
        );
        assert_eq!(plan.status, PlanStatus::RuntimeVersionUnavailable);
        assert!(!plan.launch_permitted);
    }

    #[test]
    fn profile_requires_proven_wow64_support_for_32_and_64_bit_workloads() {
        let profile = runtime_profile(
            WorkloadCategory::Application,
            RuntimePreference::Wine11,
            LowGpuFallback::Disabled,
            SoftwareFallback::WineD3d,
            false,
        );
        let mut backend = verified_wine("11.0", true, false);
        backend.wow64_available = false;
        let inventory = RuntimeInventory::new(vec![backend]);
        let plan = inventory.plan_with_profile(
            request(
                WorkloadKind::WindowsApplication,
                GraphicsRequirement::None,
                AntiCheatRequirement::NotRequired,
            ),
            &profile,
        );
        assert_eq!(plan.status, PlanStatus::Wow64Unavailable);
        assert!(!plan.launch_permitted);
    }

    #[test]
    fn profile_uses_wined3d_and_optional_llvmpipe_without_vulkan_13() {
        let inventory = RuntimeInventory::new(vec![verified_wine("11.0", false, false)]);
        let profile = runtime_profile(
            WorkloadCategory::Application,
            RuntimePreference::Wine11,
            LowGpuFallback::Disabled,
            SoftwareFallback::LlvmPipe,
            false,
        );
        let plan = inventory.plan_with_profile(
            request(
                WorkloadKind::WindowsApplication,
                GraphicsRequirement::Direct3d9To11,
                AntiCheatRequirement::NotRequired,
            ),
            &profile,
        );
        assert_eq!(plan.status, PlanStatus::Ready);
        assert_eq!(plan.graphics, Some(GraphicsPath::WineD3d));
        assert!(plan.software_fallback_llvmpipe);
    }

    #[test]
    fn profile_applies_descriptor_heap_fallback_only_to_d3d12() {
        let inventory = RuntimeInventory::new(vec![verified_umu("11.0-3", true)]);
        let profile = runtime_profile(
            WorkloadCategory::Game,
            RuntimePreference::ProtonUmu,
            LowGpuFallback::NoDescriptorHeap,
            SoftwareFallback::WineD3d,
            false,
        );
        let plan = inventory.plan_with_profile(
            request(
                WorkloadKind::WindowsApplication,
                GraphicsRequirement::Direct3d12,
                AntiCheatRequirement::NotRequired,
            ),
            &profile,
        );
        assert_eq!(plan.status, PlanStatus::Ready);
        assert_eq!(plan.graphics, Some(GraphicsPath::Vkd3dProton));
        assert!(plan.vkd3d_no_descriptor_heap);
        assert!(!plan.software_fallback_llvmpipe);
    }

    #[test]
    fn profile_uses_ntsync_only_when_the_host_probe_succeeded() {
        let mut inventory = RuntimeInventory::new(vec![verified_wine("11.0", true, false)]);
        let profile = runtime_profile(
            WorkloadCategory::Application,
            RuntimePreference::Wine11,
            LowGpuFallback::Disabled,
            SoftwareFallback::WineD3d,
            true,
        );
        assert!(!inventory
            .plan_with_profile(
                request(
                    WorkloadKind::WindowsApplication,
                    GraphicsRequirement::None,
                    AntiCheatRequirement::NotRequired,
                ),
                &profile,
            )
            .ntsync_enabled);

        inventory.ntsync_accessible = true;
        assert!(inventory
            .plan_with_profile(
                request(
                    WorkloadKind::WindowsApplication,
                    GraphicsRequirement::None,
                    AntiCheatRequirement::NotRequired,
                ),
                &profile,
            )
            .ntsync_enabled);
    }

}
