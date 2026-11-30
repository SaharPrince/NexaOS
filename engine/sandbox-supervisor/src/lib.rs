//! Fail-closed launch authorization boundary for NexaOS.
//!
//! This crate intentionally does not spawn processes. A launch permit can only
//! be issued by an in-crate backend after it returns a complete enforcement
//! receipt. The current Linux backend is unavailable and always blocks launch.
//! This prevents callers from treating a validated policy or detected tool as
//! proof that kernel isolation is active.

use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaunchSpec {
    app_id: String,
    executable: PathBuf,
}

impl LaunchSpec {
    pub fn new(app_id: impl Into<String>, executable: PathBuf) -> Result<Self, GateError> {
        let app_id = app_id.into();
        if app_id.is_empty()
            || app_id.len() > 64
            || !app_id.bytes().all(|b| {
                b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_' || b == b'.'
            })
        {
            return Err(GateError::InvalidApplicationId);
        }
        // Validate Linux-rooted paths consistently on Linux and Windows CI.
        if !executable.as_os_str().to_string_lossy().starts_with("/") {
            return Err(GateError::ExecutablePathMustBeAbsolute);
        }
        if executable
            .components()
            .any(|component| matches!(component, std::path::Component::ParentDir))
        {
            return Err(GateError::ExecutablePathContainsTraversal);
        }
        if !executable
            .extension()
            .is_some_and(|extension| extension.eq_ignore_ascii_case(std::ffi::OsStr::new("exe")))
        {
            return Err(GateError::UnsupportedExecutableType);
        }
        Ok(Self { app_id, executable })
    }

    pub fn app_id(&self) -> &str {
        &self.app_id
    }

    /// Lexical request path only; a real backend must resolve and pin the file
    /// through trusted directory descriptors before authorizing execution.
    pub fn executable_path(&self) -> &Path {
        &self.executable
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RequiredControl {
    UserNamespace,
    MountNamespace,
    PidNamespace,
    IpcNamespace,
    NetworkNamespace,
    ReadOnlyRuntimeView,
    PrivateApplicationState,
    DescriptorHygiene,
    MinimalEnvironment,
    LandlockFilesystemPolicy,
    SeccompSyscallPolicy,
    ResourceLimits,
    NetworkDefaultDeny,
    ProcessTreeSupervision,
}

pub const REQUIRED_CONTROLS: [RequiredControl; 14] = [
    RequiredControl::UserNamespace,
    RequiredControl::MountNamespace,
    RequiredControl::PidNamespace,
    RequiredControl::IpcNamespace,
    RequiredControl::NetworkNamespace,
    RequiredControl::ReadOnlyRuntimeView,
    RequiredControl::PrivateApplicationState,
    RequiredControl::DescriptorHygiene,
    RequiredControl::MinimalEnvironment,
    RequiredControl::LandlockFilesystemPolicy,
    RequiredControl::SeccompSyscallPolicy,
    RequiredControl::ResourceLimits,
    RequiredControl::NetworkDefaultDeny,
    RequiredControl::ProcessTreeSupervision,
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GateError {
    InvalidApplicationId,
    ExecutablePathMustBeAbsolute,
    UnsupportedExecutableType,
    ExecutablePathContainsTraversal,
    BackendUnavailable,
    EnforcementIncomplete,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaunchPermit {
    app_id: String,
    controls: Vec<RequiredControl>,
}

impl LaunchPermit {
    pub fn app_id(&self) -> &str {
        &self.app_id
    }

    pub fn enforced_controls(&self) -> &[RequiredControl] {
        &self.controls
    }
}

/// Private construction prevents callers from manufacturing an enforcement
/// receipt from config, environment variables, or detected binaries.
#[derive(Debug)]
struct EnforcementReceipt {
    controls: Vec<RequiredControl>,
}

impl EnforcementReceipt {
    fn validate(self) -> Result<Vec<RequiredControl>, GateError> {
        let mut controls = self.controls;
        controls.sort_unstable();
        controls.dedup();
        if REQUIRED_CONTROLS
            .iter()
            .all(|required| controls.contains(required))
        {
            Ok(controls)
        } else {
            Err(GateError::EnforcementIncomplete)
        }
    }
}

trait EnforcementBackend {
    fn enforce(&self, spec: &LaunchSpec) -> Result<EnforcementReceipt, GateError>;
}

/// Placeholder until namespace, mount, Landlock, seccomp, cgroup/resource,
/// descriptor, and lifecycle enforcement is implemented and integration-tested.
#[derive(Debug, Default, Clone, Copy)]
pub struct LinuxBackend;

impl EnforcementBackend for LinuxBackend {
    fn enforce(&self, _spec: &LaunchSpec) -> Result<EnforcementReceipt, GateError> {
        Err(GateError::BackendUnavailable)
    }
}

/// Establish the complete sandbox before a permit can exist. No process is
/// created by this API; the current backend always fails closed.
pub fn authorize_launch(spec: &LaunchSpec) -> Result<LaunchPermit, GateError> {
    let receipt = LinuxBackend.enforce(spec)?;
    let controls = receipt.validate()?;
    Ok(LaunchPermit {
        app_id: spec.app_id.clone(),
        controls,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn spec() -> LaunchSpec {
        LaunchSpec::new("demo-app", PathBuf::from("/opt/nexa/apps/demo.exe")).unwrap()
    }

    #[test]
    fn validates_stable_application_ids() {
        assert!(LaunchSpec::new("demo-app", PathBuf::from("/tmp/a.exe")).is_ok());
        for invalid in ["", "../escape", "UPPER", "app/name", "app name"] {
            assert_eq!(
                LaunchSpec::new(invalid, PathBuf::from("/tmp/a.exe")).unwrap_err(),
                GateError::InvalidApplicationId
            );
        }
    }

    #[test]
    fn accepts_only_absolute_exe_paths() {
        assert_eq!(
            LaunchSpec::new("demo", PathBuf::from("relative.exe")).unwrap_err(),
            GateError::ExecutablePathMustBeAbsolute
        );
        assert_eq!(
            LaunchSpec::new("demo", PathBuf::from("/tmp/program.sh")).unwrap_err(),
            GateError::UnsupportedExecutableType
        );
        assert_eq!(
            LaunchSpec::new("demo", PathBuf::from("/tmp/../outside.exe")).unwrap_err(),
            GateError::ExecutablePathContainsTraversal
        );
        assert!(LaunchSpec::new("demo", PathBuf::from("/tmp/APP.EXE")).is_ok());
    }

    #[test]
    fn unavailable_linux_backend_blocks_every_launch() {
        assert_eq!(
            authorize_launch(&spec()),
            Err(GateError::BackendUnavailable)
        );
    }

    #[test]
    fn incomplete_receipts_cannot_authorize_launch() {
        let receipt = EnforcementReceipt {
            controls: vec![
                RequiredControl::UserNamespace,
                RequiredControl::MountNamespace,
                RequiredControl::NetworkDefaultDeny,
            ],
        };
        assert_eq!(receipt.validate(), Err(GateError::EnforcementIncomplete));
    }

    #[test]
    fn complete_receipt_is_deduplicated_and_validated() {
        let mut controls = REQUIRED_CONTROLS.to_vec();
        controls.push(RequiredControl::MountNamespace);
        let validated = EnforcementReceipt { controls }.validate().unwrap();
        assert_eq!(validated.len(), REQUIRED_CONTROLS.len());
        assert!(REQUIRED_CONTROLS
            .iter()
            .all(|control| validated.contains(control)));
    }
}
