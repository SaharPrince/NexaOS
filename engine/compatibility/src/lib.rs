//! NCE's non-executing compatibility planner.
//!
//! This crate deliberately does not create processes, map executable memory,
//! load DLLs, or transfer control to a PE entry point. It converts the existing
//! data-only PE inspection result into an explicit compatibility assessment.
//! Real execution remains blocked until the NCE-007 security gates and a
//! separately reviewed runtime implementation are complete.

use nexa_inspect::{inspect, PeError, PeReport};
use std::fmt;

mod catalogue;
pub use catalogue::{
    parse_catalogue_json, AppCompatibilityRecord, CatalogueError, CompatibilityCatalogue,
    CompatibilityStatus, ExecutionMode, RuntimeArchitecture, TestDimension, TestOutcome,
    TestResult,
};

/// Initial Windows user-mode profiles considered by the compatibility planner.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuntimeProfile {
    /// 32-bit x86 Windows user-mode application.
    Win32X86,
    /// 64-bit AMD64 Windows user-mode application.
    Win64Amd64,
}

/// Security gates required before a future runtime may be considered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SecurityGates {
    /// NCE-007B: unprivileged process and filesystem isolation is accepted.
    pub isolation_007b_accepted: bool,
    /// NCE-007C: authenticated, bounded broker protocol is accepted.
    pub broker_007c_accepted: bool,
    /// NCE-007D: credential and privacy boundaries are accepted.
    pub privacy_007d_accepted: bool,
    /// NCE-007E: the separate runtime-execution design review is accepted.
    pub execution_review_007e_accepted: bool,
}

impl SecurityGates {
    /// Returns the gates that have not yet been accepted.
    pub fn outstanding(&self) -> Vec<&'static str> {
        let mut outstanding = Vec::new();
        if !self.isolation_007b_accepted {
            outstanding.push("NCE-007B isolation acceptance is outstanding");
        }
        if !self.broker_007c_accepted {
            outstanding.push("NCE-007C broker protocol acceptance is outstanding");
        }
        if !self.privacy_007d_accepted {
            outstanding.push("NCE-007D privacy-boundary acceptance is outstanding");
        }
        if !self.execution_review_007e_accepted {
            outstanding.push("NCE-007E runtime execution review is outstanding");
        }
        outstanding
    }
}

/// The planner's result. InspectionOnly is not a promise that an app runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LaunchDisposition {
    /// A candidate profile can be described, but no backend is integrated or authorized.
    InspectionOnly,
    /// The image is outside the initial supported PE/user-mode profile.
    Unsupported,
}

/// A data-only plan for a selected Windows executable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaunchPlan {
    pub machine: String,
    pub pe_format: String,
    pub subsystem: String,
    pub runtime_profile: Option<RuntimeProfile>,
    pub disposition: LaunchDisposition,
    pub blockers: Vec<String>,
    /// Always false in this crate. No execution API is exposed.
    pub execution_attempted: bool,
}

/// Failure while inspecting an executable for a compatibility plan.
#[derive(Debug)]
pub enum PlanError {
    InvalidPe(PeError),
}

impl fmt::Display for PlanError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPe(error) => write!(formatter, "cannot plan invalid PE image: {error}"),
        }
    }
}

impl std::error::Error for PlanError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::InvalidPe(error) => Some(error),
        }
    }
}

impl From<PeError> for PlanError {
    fn from(error: PeError) -> Self {
        Self::InvalidPe(error)
    }
}

/// Inspect PE bytes and produce a non-executing compatibility assessment.
///
/// This function only parses bytes and returns metadata. It never launches the
/// input, creates executable memory, resolves host DLLs, or changes the system.
pub fn plan_executable(
    image: &[u8],
    security_gates: SecurityGates,
) -> Result<LaunchPlan, PlanError> {
    let report = inspect(image)?;
    Ok(plan_report(&report, security_gates))
}

fn plan_report(report: &PeReport, security_gates: SecurityGates) -> LaunchPlan {
    let runtime_profile = match (report.machine.as_str(), report.format.as_str()) {
        ("x86", "PE32") => Some(RuntimeProfile::Win32X86),
        ("AMD64", "PE32+") => Some(RuntimeProfile::Win64Amd64),
        _ => None,
    };
    let supported_subsystem = matches!(
        report.subsystem.as_str(),
        "Windows GUI" | "Windows Console"
    );

    let mut blockers = security_gates
        .outstanding()
        .into_iter()
        .map(str::to_owned)
        .collect::<Vec<_>>();

    if runtime_profile.is_none() {
        blockers.push(
            "PE machine/format combination is outside the initial x86 and AMD64 profiles".into(),
        );
    }
    if !supported_subsystem {
        blockers.push("PE subsystem is not a supported Windows user-mode subsystem".into());
    }

    // Unconditional until a lawful, reviewed runtime is integrated. Accepting
    // security gates alone must never enable execution.
    blockers.push(
        "Windows compatibility runtime is not integrated; execution is disabled".into(),
    );

    let disposition = if runtime_profile.is_some() && supported_subsystem {
        LaunchDisposition::InspectionOnly
    } else {
        LaunchDisposition::Unsupported
    };

    LaunchPlan {
        machine: report.machine.clone(),
        pe_format: report.format.clone(),
        subsystem: report.subsystem.clone(),
        runtime_profile,
        disposition,
        blockers,
        execution_attempted: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_report(machine: &str, format: &str, subsystem: &str) -> PeReport {
        PeReport {
            format: format.into(),
            execution: "NOT_ATTEMPTED",
            machine: machine.into(),
            machine_raw: 0,
            sections: Vec::new(),
            image_base: 0,
            size_of_image: 0,
            size_of_headers: 0,
            section_alignment: 0,
            file_alignment: 0,
            entry_point_rva: 0,
            subsystem: subsystem.into(),
            directories: Vec::new(),
            imports: Vec::new(),
            import_metadata: Vec::new(),
            exports: Vec::new(),
            export_metadata: None,
            relocation_blocks: 0,
            relocation_entries: 0,
            relocation_metadata: None,
            file_size: 0,
            overlay: None,
            debug_entries: Vec::new(),
        }
    }

    #[test]
    fn selects_x86_profile_without_enabling_execution() {
        let plan = plan_report(
            &make_report("x86", "PE32", "Windows GUI"),
            SecurityGates::default(),
        );
        assert_eq!(plan.runtime_profile, Some(RuntimeProfile::Win32X86));
        assert_eq!(plan.disposition, LaunchDisposition::InspectionOnly);
        assert!(!plan.execution_attempted);
        assert!(plan.blockers.iter().any(|item| item.contains("runtime is not integrated")));
    }

    #[test]
    fn selects_amd64_profile_without_enabling_execution() {
        let plan = plan_report(
            &make_report("AMD64", "PE32+", "Windows Console"),
            SecurityGates::default(),
        );
        assert_eq!(plan.runtime_profile, Some(RuntimeProfile::Win64Amd64));
        assert_eq!(plan.disposition, LaunchDisposition::InspectionOnly);
        assert!(!plan.execution_attempted);
    }

    #[test]
    fn rejects_unsupported_architecture_and_subsystem() {
        let plan = plan_report(
            &make_report("ARM64", "PE32+", "Native"),
            SecurityGates::default(),
        );
        assert_eq!(plan.runtime_profile, None);
        assert_eq!(plan.disposition, LaunchDisposition::Unsupported);
        assert!(plan.blockers.iter().any(|item| item.contains("machine/format")));
        assert!(plan.blockers.iter().any(|item| item.contains("subsystem")));
        assert!(!plan.execution_attempted);
    }

    #[test]
    fn malformed_pe_input_is_rejected_by_the_existing_inspector() {
        let result = plan_executable(b"not a PE image", SecurityGates::default());
        assert!(matches!(result, Err(PlanError::InvalidPe(_))));
    }

    #[test]
    fn accepted_design_gates_do_not_enable_missing_runtime() {
        let gates = SecurityGates {
            isolation_007b_accepted: true,
            broker_007c_accepted: true,
            privacy_007d_accepted: true,
            execution_review_007e_accepted: true,
        };
        let plan = plan_report(&make_report("AMD64", "PE32+", "Windows GUI"), gates);
        assert!(gates.outstanding().is_empty());
        assert_eq!(plan.disposition, LaunchDisposition::InspectionOnly);
        assert_eq!(plan.blockers.len(), 1);
        assert!(!plan.execution_attempted);
    }
}
