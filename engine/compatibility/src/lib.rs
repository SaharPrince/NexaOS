//! NCE's non-executing compatibility planner.
//!
//! This crate deliberately does not create processes, map executable memory,
//! load DLLs, or transfer control to a PE entry point. It converts the existing
//! data-only PE inspection result into an explicit compatibility assessment.
//! Real execution remains blocked until the NCE-007 security gates and a
//! separately reviewed runtime implementation are complete.

use nexa_inspect::{inspect, PeError, PeReport};
use std::fmt;

mod archive_policy;
mod broker_decision_log;
mod broker_peer_identity;
mod broker_policy;
mod broker_policy_audit;
mod broker_policy_store;
mod broker_policy_transaction;
mod broker_protocol;
mod broker_session;
mod catalogue;
mod cgroup_v2_adapter;
mod cgroup_v2_plan;
mod dependency_hints;
mod launch_coordinator;
mod launch_environment;
mod linux_host_preflight;
mod payload_stream;
mod release_manifest;
mod resource_budget;
mod runtime_admission;
mod runtime_invocation;
mod runtime_manifest;
mod runtime_selection;
mod sandbox_plan;
mod sandbox_policy;
mod supervised_admission;
mod supervisor_event_log;
mod supervisor_lifecycle;
mod update_journal;
mod update_recovery;
mod update_transaction;

pub use broker_decision_log::{
    BrokerDecisionLog, BrokerDecisionLogError, BrokerDecisionRecord,
    MAX_BROKER_DECISION_LOG_CAPACITY,
};
pub use broker_peer_identity::{
    BrokerLaunchIdentity, BrokerPeerBinding, BrokerPeerCredentials, BrokerPeerIdentityError,
};
pub use broker_protocol::{
    parse_broker_request, BrokerProtocolError, BrokerRequest, BROKER_PROTOCOL_VERSION,
    MAX_BROKER_FRAME_BYTES,
};
pub use broker_session::{BrokerSession, BrokerSessionError};
pub use supervised_admission::{
    SupervisedAdmissionController, SupervisedAdmissionError, SupervisedAdmissionEventError,
    SupervisedRuntimeAdmission,
};

#[derive(Debug, PartialEq, Eq)]
pub enum BrokerRecordedAuthorizationError {
    Session(BrokerSessionError),
    Log(BrokerDecisionLogError),
}
impl std::fmt::Display for BrokerRecordedAuthorizationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Session(error) => write!(f, "broker session rejected request: {error}"),
            Self::Log(error) => write!(f, "broker decision could not be recorded: {error}"),
        }
    }
}
impl std::error::Error for BrokerRecordedAuthorizationError {}
pub use archive_policy::{
    validate_archive_member_path, ArchiveMemberKind, ArchiveMemberStream, ArchivePathError,
    ArchivePathRegistry, ArchiveResourceError, ArchiveResourceLimits, ArchiveStreamBudget,
    ArchiveValidationState, MAX_ARCHIVE_MEMBER_PATH_BYTES, MAX_ARCHIVE_PATH_COMPONENTS,
};
pub use broker_policy::{
    AppId, BrokerDecision, BrokerOperation, BrokerPolicy, BrokerPolicyChange,
    BrokerPolicyChangeKind, BrokerPolicySnapshotError, Capability, DenyReason, NetworkEndpoint,
    PolicyInputError, MAX_BROKER_POLICY_BYTES, MAX_DOWNLOAD_PATH_GRANTS_PER_APP,
    MAX_POLICY_APPLICATIONS, MAX_POLICY_ENDPOINTS_PER_APP,
};
pub use broker_policy_audit::{
    PolicyAuditError, PolicyAuditLog, PolicyAuditRecord, MAX_POLICY_AUDIT_CHANGES_PER_RECORD,
    MAX_POLICY_AUDIT_RECORDS, MAX_POLICY_AUDIT_RETAINED_CHANGES,
};
pub use broker_policy_store::{
    commit_broker_policy, encode_versioned_broker_policy, load_broker_policy,
    parse_versioned_broker_policy, BrokerPolicyBackend, BrokerPolicyStoreError,
    VersionedBrokerPolicy, BROKER_POLICY_SCHEMA_VERSION, MAX_VERSIONED_BROKER_POLICY_BYTES,
};
pub use broker_policy_transaction::{BrokerPolicyTransaction, BrokerPolicyTransactionError};
pub use catalogue::{
    parse_catalogue_json, AppCompatibilityRecord, CatalogueError, CompatibilityCatalogue,
    CompatibilityStatus, ExecutionMode, RuntimeArchitecture, TestDimension, TestOutcome,
    TestResult,
};
pub use cgroup_v2_adapter::{
    attach_held_process, prepare_cgroup, AttachProcessError, CgroupIdentity, CgroupSetupError,
    CgroupV2Backend, PreparedCgroup, MAX_CGROUP_NAME_BYTES,
};
pub use cgroup_v2_plan::{
    CgroupV2Control, CgroupV2Plan, CgroupV2PlanError, CgroupV2Setting, ProcessResourceLimits,
};
pub use dependency_hints::{classify_import_hints, DependencyHint};
pub use launch_coordinator::{
    prepare_launch_assessment, prepare_launch_assessment_with_invocation, LaunchAssessment,
    LaunchBundleError, LaunchPreparationBundle, LaunchPreparationError, LaunchPreparationRequest,
    SelectedRuntimeComponent,
};
pub use launch_environment::{
    build_launch_environment, LaunchEnvironmentError, LaunchEnvironmentInput, MAX_ENVIRONMENT_BYTES,
};
pub use linux_host_preflight::{
    probe_current_linux_host, KernelRelease, KernelReleaseError, LinuxHostPreflight,
    MAX_PROC_VALUE_BYTES, MINIMUM_KERNEL_MAJOR, MINIMUM_KERNEL_MINOR,
};
pub use payload_stream::{
    stream_verify_and_stage, stream_verify_and_stage_sha256,
    stream_verify_and_stage_transactional_sha256, PayloadStreamError, Sha256Accumulator,
    Sha256DigestAccumulator, TransactionalPayloadSink, PAYLOAD_STREAM_BUFFER_BYTES,
};
pub use release_manifest::{
    parse_release_manifest_json, ReleaseArchitecture, ReleaseChannel, ReleaseManifest,
    ReleaseManifestError, ReleasePackage, ReleasePolicy, ReleaseSignatureEnvelope,
    MAX_RELEASE_MANIFEST_BYTES, RELEASE_MANIFEST_SCHEMA_VERSION,
};
pub use resource_budget::{
    ResourceBudget, ResourceBudgetError, ResourceBudgetLimits, ResourceBudgetUsage,
    ResourceDimension, ResourceReservation,
};
pub use runtime_admission::{RuntimeAdmission, RuntimeAdmissionController, RuntimeAdmissionError};
pub use runtime_invocation::{
    RuntimeInvocationError, RuntimeInvocationPlan, MAX_RUNTIME_ARGUMENTS,
    MAX_RUNTIME_ARGUMENTS_BYTES, MAX_RUNTIME_ARGUMENT_BYTES, MAX_RUNTIME_PATH_BYTES,
};
pub use runtime_manifest::{
    parse_runtime_manifest_json, RedistributionDecision, RuntimeComponent, RuntimeComponentKind,
    RuntimeManifest, RuntimeManifestError, MAX_RUNTIME_COMPONENTS, MAX_RUNTIME_MANIFEST_BYTES,
    RUNTIME_MANIFEST_SCHEMA_VERSION,
};
pub use runtime_selection::{
    select_runtime_components, RuntimeComponentRequirement, RuntimeSelection,
    RuntimeSelectionError, RuntimeSelectionRequest, RuntimeWorkload,
};
pub use sandbox_plan::{
    compile_sandbox_plan, DownloadsBrokerGrant, SandboxMount, SandboxPlan, SandboxPlanError,
};
pub use sandbox_policy::{
    FilesystemAccess, HostEnvironmentMode, NetworkMode, ResourceLimits, SandboxProfile,
    SandboxProfileError, SANDBOX_POLICY_VERSION,
};
pub use supervisor_event_log::{
    SupervisorEventLog, SupervisorEventLogError, SupervisorEventRecord,
    MAX_SUPERVISOR_EVENT_LOG_CAPACITY,
};
pub use supervisor_lifecycle::{
    SupervisorEvent, SupervisorLifecycle, SupervisorPhase, SupervisorRecordedTransitionError,
    SupervisorTransitionError,
};
pub use update_journal::{
    commit_update_journal, encode_update_journal_json, parse_update_journal_json,
    UpdateJournalBackend, UpdateJournalError, UpdateJournalSnapshot, MAX_SLOT_ID_BYTES,
    MAX_UPDATE_JOURNAL_BYTES, UPDATE_JOURNAL_SCHEMA_VERSION,
};
pub use update_recovery::{
    apply_update_recovery, plan_update_recovery, UpdateBootControl, UpdateRecoveryApplyError,
    UpdateRecoveryPlan, UpdateRecoveryReason,
};
pub use update_transaction::{
    UpdateEvent, UpdatePhase, UpdateTransaction, UpdateTransitionError, MAX_BOOT_ATTEMPTS,
    UPDATE_TRANSACTION_SCHEMA_VERSION,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuntimeProfile {
    Win32X86,
    Win64Amd64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SecurityGates {
    pub isolation_007b_accepted: bool,
    pub broker_007c_accepted: bool,
    pub privacy_007d_accepted: bool,
    pub execution_review_007e_accepted: bool,
}

impl SecurityGates {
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LaunchDisposition {
    InspectionOnly,
    Unsupported,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaunchPlan {
    pub machine: String,
    pub pe_format: String,
    pub subsystem: String,
    pub runtime_profile: Option<RuntimeProfile>,
    pub disposition: LaunchDisposition,
    /// PE/subsystem result before optional catalogue evidence is applied.
    pub base_disposition: LaunchDisposition,
    pub blockers: Vec<String>,
    pub catalogue_status: Option<CompatibilityStatus>,
    pub catalogue_evidence: Vec<String>,
    pub catalogue_limitations: Vec<String>,
    /// Conservative hints from the PE's static DLL import table; not proof of missing runtimes.
    pub dependency_hints: Vec<DependencyHint>,
    pub execution_attempted: bool,
}

/// Exact environment identity required for a compatibility-evidence lookup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompatibilityQuery<'a> {
    pub app_id: &'a str,
    pub app_version: &'a str,
    pub architecture: RuntimeArchitecture,
    pub runtime_backend: &'a str,
    pub tested_host: &'a str,
    pub execution_mode: ExecutionMode,
    pub graphics_driver: Option<&'a str>,
}

/// Attach exact catalogue evidence to a non-executing launch plan.
/// A supported catalogue record never overrides the unconditional runtime
/// execution blocker or any outstanding security gate.
pub fn apply_catalogue_evidence(
    plan: &mut LaunchPlan,
    catalogue: &CompatibilityCatalogue,
    query: &CompatibilityQuery<'_>,
) -> Result<(), CatalogueError> {
    // Re-applying evidence (or changing the query) must not accumulate stale
    // blockers or preserve an earlier catalogue-only Unsupported disposition.
    plan.blockers.retain(|blocker| {
        !blocker.starts_with("Catalogue query architecture")
            && !blocker.starts_with("No exact compatibility evidence")
            && !blocker.starts_with("Exact catalogue evidence is partial")
            && !blocker.starts_with("The exact app/runtime/host configuration is marked blocked")
            && !blocker
                .starts_with("The exact app/runtime/host configuration is recorded as untested")
    });
    plan.disposition = plan.base_disposition;
    plan.catalogue_status = None;
    plan.catalogue_evidence.clear();
    plan.catalogue_limitations.clear();

    let inspected_architecture = match plan.runtime_profile {
        Some(RuntimeProfile::Win32X86) => Some(RuntimeArchitecture::X86),
        Some(RuntimeProfile::Win64Amd64) => Some(RuntimeArchitecture::Amd64),
        None => None,
    };
    if inspected_architecture != Some(query.architecture) {
        plan.blockers.push(
            "Catalogue query architecture does not match the inspected PE architecture".into(),
        );
        return Ok(());
    }

    let record = catalogue.find_exact_record(
        query.app_id,
        query.app_version,
        query.architecture,
        query.runtime_backend,
        query.tested_host,
        query.execution_mode,
        query.graphics_driver,
    )?;

    let Some(record) = record else {
        plan.blockers.push(
            "No exact compatibility evidence matches this app version, runtime, host, and graphics configuration".into(),
        );
        return Ok(());
    };

    plan.catalogue_status = Some(record.status);
    plan.catalogue_evidence = record.evidence.clone();
    plan.catalogue_limitations = record.limitations.clone();

    match record.status {
        CompatibilityStatus::Supported => {}
        CompatibilityStatus::Partial => plan.blockers.push(
            "Exact catalogue evidence is partial; unverified dimensions are not supported".into(),
        ),
        CompatibilityStatus::Blocked => {
            plan.disposition = LaunchDisposition::Unsupported;
            plan.blockers.push(
                "The exact app/runtime/host configuration is marked blocked in the compatibility catalogue".into(),
            );
        }
        CompatibilityStatus::Untested => plan
            .blockers
            .push("The exact app/runtime/host configuration is recorded as untested".into()),
    }
    Ok(())
}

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
    let supported_subsystem =
        matches!(report.subsystem.as_str(), "Windows GUI" | "Windows Console");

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
    blockers.push("Windows compatibility runtime is not integrated; execution is disabled".into());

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
        base_disposition: disposition,
        blockers,
        catalogue_status: None,
        catalogue_evidence: Vec::new(),
        catalogue_limitations: Vec::new(),
        dependency_hints: classify_import_hints(&report.imports),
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

    fn supported_catalogue_record(status: CompatibilityStatus) -> AppCompatibilityRecord {
        AppCompatibilityRecord {
            app_id: "example.editor".into(),
            app_version: "4.2.1".into(),
            architecture: RuntimeArchitecture::Amd64,
            runtime_backend: "wine/10.0".into(),
            tested_host: "nexa/0.1-kernel/6.12".into(),
            graphics_driver: Some("mesa/24.0".into()),
            execution_mode: ExecutionMode::Offline,
            status,
            publisher_approved_anti_cheat: false,
            tests: vec![
                TestResult {
                    dimension: TestDimension::Installation,
                    outcome: TestOutcome::Passed,
                    evidence_id: "install-1".into(),
                },
                TestResult {
                    dimension: TestDimension::Launch,
                    outcome: TestOutcome::Passed,
                    evidence_id: "launch-1".into(),
                },
                TestResult {
                    dimension: TestDimension::CoreWorkflow,
                    outcome: TestOutcome::Passed,
                    evidence_id: "workflow-1".into(),
                },
                TestResult {
                    dimension: TestDimension::Stability,
                    outcome: TestOutcome::Passed,
                    evidence_id: "stability-1".into(),
                },
            ],
            evidence: vec!["report-1".into()],
            limitations: vec!["Offline workflow only".into()],
        }
    }

    fn sample_query() -> CompatibilityQuery<'static> {
        CompatibilityQuery {
            app_id: "example.editor",
            app_version: "4.2.1",
            architecture: RuntimeArchitecture::Amd64,
            runtime_backend: "wine/10.0",
            tested_host: "nexa/0.1-kernel/6.12",
            execution_mode: ExecutionMode::Offline,
            graphics_driver: Some("mesa/24.0"),
        }
    }

    #[test]
    fn catalogue_evidence_is_attached_without_enabling_execution() {
        let catalogue = CompatibilityCatalogue {
            schema_version: 1,
            records: vec![supported_catalogue_record(CompatibilityStatus::Supported)],
        };
        let mut plan = plan_report(
            &make_report("AMD64", "PE32+", "Windows GUI"),
            SecurityGates::default(),
        );
        apply_catalogue_evidence(&mut plan, &catalogue, &sample_query()).unwrap();

        assert_eq!(plan.catalogue_status, Some(CompatibilityStatus::Supported));
        assert_eq!(plan.catalogue_evidence, vec!["report-1"]);
        assert_eq!(plan.catalogue_limitations, vec!["Offline workflow only"]);
        assert_eq!(plan.disposition, LaunchDisposition::InspectionOnly);
        assert!(!plan.execution_attempted);
        assert!(plan
            .blockers
            .iter()
            .any(|item| item.contains("runtime is not integrated")));
    }

    #[test]
    fn catalogue_query_cannot_override_the_inspected_pe_architecture() {
        let catalogue = CompatibilityCatalogue {
            schema_version: 1,
            records: vec![supported_catalogue_record(CompatibilityStatus::Supported)],
        };
        let mut plan = plan_report(
            &make_report("AMD64", "PE32+", "Windows GUI"),
            SecurityGates::default(),
        );
        let mut query = sample_query();
        query.architecture = RuntimeArchitecture::X86;
        apply_catalogue_evidence(&mut plan, &catalogue, &query).unwrap();

        assert_eq!(plan.catalogue_status, None);
        assert!(plan
            .blockers
            .iter()
            .any(|item| item.contains("does not match the inspected PE architecture")));
        assert!(!plan.execution_attempted);
    }

    #[test]
    fn catalogue_mismatch_is_not_promoted_to_a_compatibility_claim() {
        let catalogue = CompatibilityCatalogue {
            schema_version: 1,
            records: vec![supported_catalogue_record(CompatibilityStatus::Supported)],
        };
        let mut plan = plan_report(
            &make_report("AMD64", "PE32+", "Windows GUI"),
            SecurityGates::default(),
        );
        let mut query = sample_query();
        query.app_version = "4.2.2";
        apply_catalogue_evidence(&mut plan, &catalogue, &query).unwrap();

        assert_eq!(plan.catalogue_status, None);
        assert!(plan
            .blockers
            .iter()
            .any(|item| item.contains("No exact compatibility evidence")));
        assert!(!plan.execution_attempted);
    }

    #[test]
    fn blocked_catalogue_record_marks_the_exact_configuration_unsupported() {
        let catalogue = CompatibilityCatalogue {
            schema_version: 1,
            records: vec![supported_catalogue_record(CompatibilityStatus::Blocked)],
        };
        let mut plan = plan_report(
            &make_report("AMD64", "PE32+", "Windows GUI"),
            SecurityGates::default(),
        );
        apply_catalogue_evidence(&mut plan, &catalogue, &sample_query()).unwrap();

        assert_eq!(plan.catalogue_status, Some(CompatibilityStatus::Blocked));
        assert_eq!(plan.disposition, LaunchDisposition::Unsupported);
        assert!(!plan.execution_attempted);
    }

    #[test]
    fn reapplying_catalogue_evidence_replaces_stale_status_and_blockers() {
        let mut plan = plan_report(
            &make_report("AMD64", "PE32+", "Windows GUI"),
            SecurityGates::default(),
        );
        let partial_catalogue = CompatibilityCatalogue {
            schema_version: 1,
            records: vec![supported_catalogue_record(CompatibilityStatus::Partial)],
        };
        let supported_catalogue = CompatibilityCatalogue {
            schema_version: 1,
            records: vec![supported_catalogue_record(CompatibilityStatus::Supported)],
        };

        apply_catalogue_evidence(&mut plan, &partial_catalogue, &sample_query()).unwrap();
        assert_eq!(plan.catalogue_status, Some(CompatibilityStatus::Partial));
        assert!(plan.blockers.iter().any(|item| item.contains("is partial")));

        apply_catalogue_evidence(&mut plan, &supported_catalogue, &sample_query()).unwrap();
        assert_eq!(plan.catalogue_status, Some(CompatibilityStatus::Supported));
        assert!(!plan.blockers.iter().any(|item| item.contains("is partial")));
        assert_eq!(plan.disposition, LaunchDisposition::InspectionOnly);
        assert!(!plan.execution_attempted);
    }

    #[test]
    fn changing_query_after_blocked_record_restores_base_disposition() {
        let mut plan = plan_report(
            &make_report("AMD64", "PE32+", "Windows GUI"),
            SecurityGates::default(),
        );
        let blocked = CompatibilityCatalogue {
            schema_version: 1,
            records: vec![supported_catalogue_record(CompatibilityStatus::Blocked)],
        };
        let supported = CompatibilityCatalogue {
            schema_version: 1,
            records: vec![supported_catalogue_record(CompatibilityStatus::Supported)],
        };
        apply_catalogue_evidence(&mut plan, &blocked, &sample_query()).unwrap();
        assert_eq!(plan.disposition, LaunchDisposition::Unsupported);

        apply_catalogue_evidence(&mut plan, &supported, &sample_query()).unwrap();
        assert_eq!(plan.disposition, LaunchDisposition::InspectionOnly);
        assert_eq!(plan.catalogue_status, Some(CompatibilityStatus::Supported));
        assert!(!plan.execution_attempted);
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
        assert!(plan
            .blockers
            .iter()
            .any(|item| item.contains("runtime is not integrated")));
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
        assert!(plan
            .blockers
            .iter()
            .any(|item| item.contains("machine/format")));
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
