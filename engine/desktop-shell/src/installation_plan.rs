//! Non-destructive model for a future NexaOS installation plan.
//!
//! This module is deliberately pure: it performs no host discovery, disk
//! enumeration, filesystem access, privilege escalation, or storage writes.
//! Callers must supply already-collected facts. The current plan can never
//! authorize or perform installation.

use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ArchitectureSupport {
    Amd64,
    Unsupported,
    Unknown,
}

impl ArchitectureSupport {
    pub fn from_machine(machine: &str) -> Self {
        if machine.eq_ignore_ascii_case("x86_64") || machine.eq_ignore_ascii_case("amd64") {
            Self::Amd64
        } else if machine.trim().is_empty() {
            Self::Unknown
        } else {
            Self::Unsupported
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FirmwareMode {
    Uefi,
    LegacyBios,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PlanStatus {
    PreviewOnly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetDiscoveryStatus {
    Unavailable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PlanBlocker {
    UnsupportedArchitecture,
    TargetDiscoveryUnavailable,
    InstallerBackendUnavailable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PlanWarning {
    ArchitectureUnknown,
    FirmwareModeUnknown,
    MemoryCapacityUnknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HostFacts {
    pub architecture: ArchitectureSupport,
    pub firmware_mode: FirmwareMode,
    pub memory_bytes: Option<u64>,
}

impl HostFacts {
    /// Construct facts from values collected by a separate, read-only layer.
    /// This constructor does not inspect the machine.
    pub fn supplied(machine: &str, firmware_mode: FirmwareMode, memory_bytes: Option<u64>) -> Self {
        Self {
            architecture: ArchitectureSupport::from_machine(machine),
            firmware_mode,
            memory_bytes: memory_bytes.filter(|capacity| *capacity > 0),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct InstallationPlan {
    pub schema_version: u32,
    pub status: PlanStatus,
    pub host: HostFacts,
    pub target_discovery: TargetDiscoveryStatus,
    pub selected_target: Option<String>,
    pub installer_available: bool,
    pub disk_operations_performed: bool,
    pub blockers: Vec<PlanBlocker>,
    pub warnings: Vec<PlanWarning>,
}

impl InstallationPlan {
    /// Build a deterministic preview from supplied facts only.
    ///
    /// There is intentionally no target-selection input: a trusted,
    /// read-only target-discovery service does not exist yet.
    pub fn preview(host: HostFacts) -> Self {
        let mut blockers = vec![
            PlanBlocker::TargetDiscoveryUnavailable,
            PlanBlocker::InstallerBackendUnavailable,
        ];
        let mut warnings = Vec::new();

        match host.architecture {
            ArchitectureSupport::Amd64 => {}
            ArchitectureSupport::Unsupported => blockers.push(PlanBlocker::UnsupportedArchitecture),
            ArchitectureSupport::Unknown => warnings.push(PlanWarning::ArchitectureUnknown),
        }
        if host.firmware_mode == FirmwareMode::Unknown {
            warnings.push(PlanWarning::FirmwareModeUnknown);
        }
        if host.memory_bytes.is_none() {
            warnings.push(PlanWarning::MemoryCapacityUnknown);
        }

        Self {
            schema_version: 1,
            status: PlanStatus::PreviewOnly,
            host,
            target_discovery: TargetDiscoveryStatus::Unavailable,
            selected_target: None,
            installer_available: false,
            disk_operations_performed: false,
            blockers,
            warnings,
        }
    }

    pub fn can_install(&self) -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn amd64_preview_is_blocked_until_target_discovery_and_installer_exist() {
        let host = HostFacts::supplied("x86_64", FirmwareMode::Uefi, Some(8 * 1024 * 1024 * 1024));
        let plan = InstallationPlan::preview(host);
        assert_eq!(plan.status, PlanStatus::PreviewOnly);
        assert_eq!(plan.target_discovery, TargetDiscoveryStatus::Unavailable);
        assert_eq!(plan.selected_target, None);
        assert!(!plan.installer_available);
        assert!(!plan.disk_operations_performed);
        assert!(!plan.can_install());
        assert!(plan
            .blockers
            .contains(&PlanBlocker::TargetDiscoveryUnavailable));
        assert!(plan
            .blockers
            .contains(&PlanBlocker::InstallerBackendUnavailable));
        assert!(!plan
            .blockers
            .contains(&PlanBlocker::UnsupportedArchitecture));
        assert!(plan.warnings.is_empty());
    }

    #[test]
    fn unsupported_architecture_is_a_blocker_and_unknown_facts_are_warnings() {
        let host = HostFacts::supplied("aarch64", FirmwareMode::Unknown, None);
        let plan = InstallationPlan::preview(host);
        assert!(plan
            .blockers
            .contains(&PlanBlocker::UnsupportedArchitecture));
        assert!(plan.warnings.contains(&PlanWarning::FirmwareModeUnknown));
        assert!(plan.warnings.contains(&PlanWarning::MemoryCapacityUnknown));
        assert!(!plan.can_install());
    }

    #[test]
    fn empty_machine_name_is_unknown_not_supported() {
        assert_eq!(
            ArchitectureSupport::from_machine("  "),
            ArchitectureSupport::Unknown
        );
    }

    #[test]
    fn zero_memory_is_treated_as_unknown() {
        let host = HostFacts::supplied("amd64", FirmwareMode::LegacyBios, Some(0));
        assert_eq!(host.memory_bytes, None);
        let plan = InstallationPlan::preview(host);
        assert!(plan.warnings.contains(&PlanWarning::MemoryCapacityUnknown));
    }

    #[test]
    fn serialized_preview_never_advertises_a_target_or_disk_operation() {
        let plan = InstallationPlan::preview(HostFacts::supplied(
            "x86_64",
            FirmwareMode::Uefi,
            Some(4_294_967_296),
        ));
        let value = serde_json::to_value(plan).unwrap();
        assert_eq!(value["installer_available"], false);
        assert_eq!(value["disk_operations_performed"], false);
        assert!(value["selected_target"].is_null());
        assert_eq!(value["status"], "preview_only");
        assert_eq!(value["target_discovery"], "unavailable");
    }
}
