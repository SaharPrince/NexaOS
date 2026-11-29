//! Transactional cgroup-v2 setup orchestration.
//!
//! This module defines the ordering and rollback contract for a future trusted
//! Linux backend. It does not access the filesystem or move operating-system
//! processes. A production backend must use trusted directory descriptors and
//! race-resistant descriptor-relative operations, never caller-built paths.

use crate::{CgroupV2Plan, CgroupV2Setting};
use std::fmt;

pub const MAX_CGROUP_NAME_BYTES: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CgroupIdentity {
    name: String,
}

impl CgroupIdentity {
    pub fn new(value: &str) -> Result<Self, CgroupSetupError> {
        let valid = !value.is_empty()
            && value.len() <= MAX_CGROUP_NAME_BYTES
            && value != "."
            && value != ".."
            && value.bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_' || byte == b'.'
            });
        if !valid {
            return Err(CgroupSetupError::InvalidIdentity);
        }
        Ok(Self {
            name: value.to_owned(),
        })
    }

    pub fn as_str(&self) -> &str {
        &self.name
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CgroupSetupError {
    InvalidIdentity,
    MissingController(&'static str),
    Backend(String),
    ReadbackMismatch {
        control: &'static str,
        expected: String,
        actual: String,
    },
    CleanupFailed {
        primary: String,
        cleanup: String,
    },
    InvalidProcessId,
    ProcessNotHeld,
}

impl fmt::Display for CgroupSetupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidIdentity => f.write_str("invalid cgroup identity"),
            Self::MissingController(name) => write!(
                f,
                "required delegated cgroup controller is unavailable: {name}"
            ),
            Self::Backend(message) => write!(f, "cgroup backend failed: {message}"),
            Self::ReadbackMismatch { control, .. } => {
                write!(f, "cgroup control readback mismatch: {control}")
            }
            Self::CleanupFailed { primary, cleanup } => write!(
                f,
                "cgroup setup failed ({primary}); cleanup also failed ({cleanup})"
            ),
            Self::InvalidProcessId => f.write_str("process ID must be non-zero"),
            Self::ProcessNotHeld => {
                f.write_str("process must remain held until cgroup setup is verified")
            }
        }
    }
}
impl std::error::Error for CgroupSetupError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AttachProcessError {
    NotHeld,
    Backend(String),
}

impl fmt::Display for AttachProcessError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotHeld => f.write_str("process is not held by the trusted supervisor"),
            Self::Backend(message) => write!(f, "cgroup backend failed: {message}"),
        }
    }
}

impl std::error::Error for AttachProcessError {}

/// Minimal capability boundary for a trusted cgroup-v2 backend.
///
/// Implementations must bind operations to a pre-opened delegated cgroup
/// directory, reject symlinks/mount escapes, and avoid changing parent
/// controller delegation. They must not resume a process during attachment.
pub trait CgroupV2Backend {
    /// Read controller availability from the trusted delegated parent cgroup,
    /// not from a caller-selected path or an unrelated hierarchy.
    fn available_controllers(&mut self) -> Result<Vec<String>, String>;

    /// Create a new group with exclusive creation. Never adopt or reconfigure
    /// a pre-existing group. On error, the backend must guarantee that no
    /// partially-created group remains.
    fn create_group(&mut self, identity: &CgroupIdentity) -> Result<(), String>;

    /// Write one validated control through the already-open trusted group
    /// directory; implementations must not resolve caller-built filesystem
    /// paths or follow symlinks.
    fn write_control(
        &mut self,
        identity: &CgroupIdentity,
        setting: &CgroupV2Setting,
    ) -> Result<(), String>;

    /// Read back the same control from the same trusted group identity after
    /// the write, rather than reopening a path in an ambient namespace.
    fn read_control(
        &mut self,
        identity: &CgroupIdentity,
        filename: &'static str,
    ) -> Result<String, String>;

    /// Verify supervisor ownership/held state and attach the process as one
    /// serialized backend operation. The supervisor must retain exclusive
    /// control of the child's stop/resume lifecycle across this call. A
    /// numeric PID alone is not a stable process identity: the backend must
    /// bind it to the supervisor-owned child handle (preferably a pidfd) and
    /// reject PID reuse or a child that is no longer held. Checking state in
    /// one call and attaching in another creates a resume/replacement race.
    fn attach_process_if_held(
        &mut self,
        identity: &CgroupIdentity,
        process_id: u32,
    ) -> Result<(), AttachProcessError>;

    /// Remove only the empty group created by this setup transaction. Refuse
    /// deletion if any process or child cgroup is present; never recursively
    /// remove a group that may have been populated by another actor.
    fn remove_empty_group(&mut self, identity: &CgroupIdentity) -> Result<(), String>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedCgroup {
    identity: CgroupIdentity,
    process_limits: crate::ProcessResourceLimits,
}

impl PreparedCgroup {
    pub fn identity(&self) -> &CgroupIdentity {
        &self.identity
    }

    pub fn process_limits(&self) -> &crate::ProcessResourceLimits {
        &self.process_limits
    }
}

/// Creates, configures and verifies an empty cgroup. No process is attached.
pub fn prepare_cgroup<B: CgroupV2Backend>(
    backend: &mut B,
    identity: CgroupIdentity,
    plan: &CgroupV2Plan,
) -> Result<PreparedCgroup, CgroupSetupError> {
    let available = backend
        .available_controllers()
        .map_err(CgroupSetupError::Backend)?;
    for required in plan.required_controllers {
        if !available.iter().any(|item| item == required) {
            return Err(CgroupSetupError::MissingController(required));
        }
    }

    backend
        .create_group(&identity)
        .map_err(CgroupSetupError::Backend)?;
    let setup_result = apply_and_verify(backend, &identity, plan);
    if let Err(error) = setup_result {
        let primary = error.to_string();
        return match backend.remove_empty_group(&identity) {
            Ok(()) => Err(error),
            Err(cleanup) => Err(CgroupSetupError::CleanupFailed { primary, cleanup }),
        };
    }

    Ok(PreparedCgroup {
        identity,
        process_limits: plan.process_limits.clone(),
    })
}

fn apply_and_verify<B: CgroupV2Backend>(
    backend: &mut B,
    identity: &CgroupIdentity,
    plan: &CgroupV2Plan,
) -> Result<(), CgroupSetupError> {
    for setting in &plan.settings {
        backend
            .write_control(identity, setting)
            .map_err(CgroupSetupError::Backend)?;
        let actual = backend
            .read_control(identity, setting.control.filename())
            .map_err(CgroupSetupError::Backend)?;
        // cgroup v2 control files expose one line terminated by a single
        // newline. Accept that kernel framing, but do not use trim(): accepting
        // arbitrary surrounding whitespace can hide malformed backend reads.
        // Require the kernel's single-line framing, not merely accept it when present.
        // A backend that silently truncates or normalizes the read must fail closed.
        let Some(observed) = actual.strip_suffix('\n') else {
            return Err(CgroupSetupError::ReadbackMismatch {
                control: setting.control.filename(),
                expected: setting.value.clone(),
                actual,
            });
        };
        if observed != setting.value || observed.contains('\n') || observed.contains('\r') {
            return Err(CgroupSetupError::ReadbackMismatch {
                control: setting.control.filename(),
                expected: setting.value.clone(),
                actual,
            });
        }
    }
    Ok(())
}

/// Requests attachment through one serialized backend operation. The trusted
/// supervisor must retain exclusive control of the child's stop/resume lifecycle
/// until this call returns. This function never releases or resumes the child.
pub fn attach_held_process<B: CgroupV2Backend>(
    backend: &mut B,
    prepared: &PreparedCgroup,
    process_id: u32,
) -> Result<(), CgroupSetupError> {
    if process_id == 0 {
        return Err(CgroupSetupError::InvalidProcessId);
    }
    backend
        .attach_process_if_held(&prepared.identity, process_id)
        .map_err(|error| match error {
            AttachProcessError::NotHeld => CgroupSetupError::ProcessNotHeld,
            AttachProcessError::Backend(message) => CgroupSetupError::Backend(message),
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        CgroupV2Control, CgroupV2Plan, CgroupV2Setting, FilesystemAccess, HostEnvironmentMode,
        NetworkMode, ProcessResourceLimits, ResourceLimits, SandboxProfile, SANDBOX_POLICY_VERSION,
    };
    use std::collections::BTreeMap;

    #[derive(Default)]
    struct FakeBackend {
        controllers: Vec<String>,
        values: BTreeMap<String, String>,
        writes: Vec<String>,
        removed: bool,
        created: bool,
        held: bool,
        attached: bool,
        mismatch: bool,
        fail_write: bool,
        fail_cleanup: bool,
    }

    impl CgroupV2Backend for FakeBackend {
        fn available_controllers(&mut self) -> Result<Vec<String>, String> {
            Ok(self.controllers.clone())
        }
        fn create_group(&mut self, _: &CgroupIdentity) -> Result<(), String> {
            self.created = true;
            Ok(())
        }
        fn write_control(
            &mut self,
            _: &CgroupIdentity,
            setting: &CgroupV2Setting,
        ) -> Result<(), String> {
            if self.fail_write {
                return Err("injected write failure".into());
            }
            self.writes.push(setting.control.filename().into());
            self.values
                .insert(setting.control.filename().into(), setting.value.clone());
            Ok(())
        }
        fn read_control(
            &mut self,
            _: &CgroupIdentity,
            filename: &'static str,
        ) -> Result<String, String> {
            let value = self.values.get(filename).cloned().unwrap_or_default();
            if self.mismatch && filename == "memory.max" {
                return Ok("1".into());
            }
            Ok(format!("{value}\n"))
        }
        fn attach_process_if_held(
            &mut self,
            _: &CgroupIdentity,
            _: u32,
        ) -> Result<(), AttachProcessError> {
            if !self.held {
                return Err(AttachProcessError::NotHeld);
            }
            self.attached = true;
            Ok(())
        }
        fn remove_empty_group(&mut self, _: &CgroupIdentity) -> Result<(), String> {
            if self.fail_cleanup {
                return Err("injected cleanup failure".into());
            }
            self.removed = true;
            Ok(())
        }
    }

    fn plan() -> CgroupV2Plan {
        let profile = SandboxProfile {
            version: SANDBOX_POLICY_VERSION,
            network: NetworkMode::None,
            environment: HostEnvironmentMode::EmptyAllowlist,
            filesystem: vec![
                FilesystemAccess::PrivateAppData,
                FilesystemAccess::ReadOnlyRuntime,
            ],
            limits: ResourceLimits {
                memory_bytes: 536_870_912,
                cpu_quota_micros: 50_000,
                cpu_period_micros: 100_000,
                process_count: 48,
                open_file_descriptors: 512,
            },
            app_data_directory: "/var/lib/nexa/apps/test".into(),
            runtime_directory: "/usr/lib/nexa/runtime/wine".into(),
        };
        CgroupV2Plan::from_profile(&profile).unwrap()
    }

    fn backend() -> FakeBackend {
        FakeBackend {
            controllers: vec!["cpu".into(), "memory".into(), "pids".into()],
            ..FakeBackend::default()
        }
    }

    #[test]
    fn identity_rejects_traversal_and_path_syntax() {
        for value in [
            "",
            ".",
            "..",
            "../escape",
            "a/b",
            "a\\\\b",
            "a:b",
            "bad\\nname",
        ] {
            assert!(matches!(
                CgroupIdentity::new(value),
                Err(CgroupSetupError::InvalidIdentity)
            ));
        }
        assert!(CgroupIdentity::new("nexa-app-123").is_ok());
    }

    #[test]
    fn setup_writes_then_reads_back_every_control() {
        let mut backend = backend();
        let prepared = prepare_cgroup(
            &mut backend,
            CgroupIdentity::new("nexa-app-123").unwrap(),
            &plan(),
        )
        .unwrap();
        assert!(backend.created);
        assert_eq!(backend.writes, ["memory.max", "cpu.max", "pids.max"]);
        assert!(!backend.attached);
        assert_eq!(prepared.process_limits().open_file_descriptors, 512);
    }

    #[test]
    fn missing_controller_fails_before_group_creation() {
        let mut backend = FakeBackend::default();
        let result = prepare_cgroup(
            &mut backend,
            CgroupIdentity::new("nexa-app-123").unwrap(),
            &plan(),
        );
        assert!(matches!(
            result,
            Err(CgroupSetupError::MissingController("cpu"))
        ));
        assert!(!backend.created);
    }

    #[test]
    fn readback_mismatch_rolls_back_empty_group() {
        let mut backend = backend();
        backend.mismatch = true;
        let result = prepare_cgroup(
            &mut backend,
            CgroupIdentity::new("nexa-app-123").unwrap(),
            &plan(),
        );
        assert!(matches!(
            result,
            Err(CgroupSetupError::ReadbackMismatch { .. })
        ));
        assert!(backend.removed);
        assert!(!backend.attached);
    }

    #[test]
    fn rejects_noncanonical_control_readback_whitespace() {
        struct WhitespaceBackend(FakeBackend, String);
        impl CgroupV2Backend for WhitespaceBackend {
            fn available_controllers(&mut self) -> Result<Vec<String>, String> {
                self.0.available_controllers()
            }
            fn create_group(&mut self, id: &CgroupIdentity) -> Result<(), String> {
                self.0.create_group(id)
            }
            fn write_control(
                &mut self,
                id: &CgroupIdentity,
                setting: &CgroupV2Setting,
            ) -> Result<(), String> {
                self.0.write_control(id, setting)
            }
            fn read_control(
                &mut self,
                id: &CgroupIdentity,
                filename: &'static str,
            ) -> Result<String, String> {
                if filename == "memory.max" {
                    return Ok(self.1.clone());
                }
                self.0.read_control(id, filename)
            }
            fn attach_process_if_held(
                &mut self,
                id: &CgroupIdentity,
                pid: u32,
            ) -> Result<(), AttachProcessError> {
                self.0.attach_process_if_held(id, pid)
            }
            fn remove_empty_group(&mut self, id: &CgroupIdentity) -> Result<(), String> {
                self.0.remove_empty_group(id)
            }
        }

        for malformed in [
            "536870912",
            "536870912  \n",
            " 536870912\n",
            "536870912\n\n",
            "536870912\r\n",
        ] {
            let mut backend = WhitespaceBackend(backend(), malformed.into());
            let result = prepare_cgroup(
                &mut backend,
                CgroupIdentity::new("nexa-app-123").unwrap(),
                &plan(),
            );
            assert!(matches!(
                result,
                Err(CgroupSetupError::ReadbackMismatch { .. })
            ));
            assert!(backend.0.removed);
        }
    }

    #[test]
    fn setup_and_cleanup_failures_are_both_reported() {
        let mut backend = backend();
        backend.fail_write = true;
        backend.fail_cleanup = true;
        let result = prepare_cgroup(
            &mut backend,
            CgroupIdentity::new("nexa-app-123").unwrap(),
            &plan(),
        );
        assert!(matches!(
            result,
            Err(CgroupSetupError::CleanupFailed { .. })
        ));
    }

    #[test]
    fn process_must_be_held_before_attachment() {
        let mut backend = backend();
        let prepared = prepare_cgroup(
            &mut backend,
            CgroupIdentity::new("nexa-app-123").unwrap(),
            &plan(),
        )
        .unwrap();
        assert!(matches!(
            attach_held_process(&mut backend, &prepared, 42),
            Err(CgroupSetupError::ProcessNotHeld)
        ));
        assert!(!backend.attached);

        backend.held = true;
        attach_held_process(&mut backend, &prepared, 42).unwrap();
        assert!(backend.attached);
    }

    #[test]
    fn zero_process_id_is_rejected_before_backend_access() {
        let mut backend = backend();
        let prepared = prepare_cgroup(
            &mut backend,
            CgroupIdentity::new("nexa-app-123").unwrap(),
            &plan(),
        )
        .unwrap();
        assert!(matches!(
            attach_held_process(&mut backend, &prepared, 0),
            Err(CgroupSetupError::InvalidProcessId)
        ));
        assert!(!backend.attached);
    }

    #[test]
    fn process_limits_are_not_misrepresented_as_cgroup_controls() {
        assert_eq!(
            plan().process_limits,
            ProcessResourceLimits {
                open_file_descriptors: 512
            }
        );
        assert_eq!(CgroupV2Control::MemoryMax.filename(), "memory.max");
    }
}
