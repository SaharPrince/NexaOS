//! Declarative, fail-closed resource and isolation requirements for NCE.
//!
//! This module validates policy input only. It does not create namespaces,
//! configure cgroups, install seccomp/Landlock rules, or launch processes.
//! Execution remains disabled until a separately reviewed Linux adapter
//! enforces and verifies every requested control.

use crate::broker_policy::{AppId, BrokerPolicy};
use std::fmt;

pub const SANDBOX_POLICY_VERSION: u16 = 1;
pub const MAX_SANDBOX_PATH_BYTES: usize = 1024;
pub const MAX_MEMORY_BYTES: u64 = 64 * 1024 * 1024 * 1024;
pub const MIN_CPU_PERIOD_MICROS: u64 = 1_000;
pub const MAX_CPU_PERIOD_MICROS: u64 = 1_000_000;
pub const MAX_CPU_QUOTA_MICROS: u64 = 1_000_000_000;
pub const MAX_PROCESS_COUNT: u32 = 4_096;
pub const MAX_OPEN_FILE_DESCRIPTORS: u32 = 65_536;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetworkMode {
    None,
    BrokerOnly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostEnvironmentMode {
    EmptyAllowlist,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilesystemAccess {
    PrivateAppData,
    ReadOnlyRuntime,
    UserGrantedDownloads,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceLimits {
    pub memory_bytes: u64,
    pub cpu_quota_micros: u64,
    pub cpu_period_micros: u64,
    pub process_count: u32,
    pub open_file_descriptors: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxProfile {
    pub version: u16,
    pub network: NetworkMode,
    pub environment: HostEnvironmentMode,
    pub filesystem: Vec<FilesystemAccess>,
    pub limits: ResourceLimits,
    pub app_data_directory: String,
    pub runtime_directory: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SandboxProfileError {
    UnsupportedVersion,
    InvalidResourceLimit(&'static str),
    InvalidDirectory(&'static str),
    OverlappingDirectories,
    DuplicateFilesystemAccess,
    MissingRequiredFilesystemAccess(&'static str),
    MissingDownloadCapability,
    MissingDownloadPathGrant,
}
impl fmt::Display for SandboxProfileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedVersion => write!(f, "unsupported sandbox profile version"),
            Self::InvalidResourceLimit(name) => write!(f, "invalid sandbox resource limit: {name}"),
            Self::InvalidDirectory(name) => write!(f, "invalid sandbox directory: {name}"),
            Self::OverlappingDirectories => {
                write!(f, "app-data and runtime directories must not overlap")
            }
            Self::DuplicateFilesystemAccess => write!(f, "duplicate filesystem access declaration"),
            Self::MissingRequiredFilesystemAccess(name) => {
                write!(f, "required filesystem access is missing: {name}")
            }
            Self::MissingDownloadCapability => write!(
                f,
                "Downloads access requires an explicit broker read or write capability"
            ),
            Self::MissingDownloadPathGrant => write!(
                f,
                "Downloads access requires at least one user-approved path scope"
            ),
        }
    }
}
impl std::error::Error for SandboxProfileError {}

impl SandboxProfile {
    /// Validate the profile together with the app's broker grants. A
    /// Downloads mount is not accepted unless the broker policy independently
    /// grants an operation and at least one user-approved directory scope.
    pub fn validate_for_application(
        &self,
        app: &AppId,
        broker_policy: &BrokerPolicy,
    ) -> Result<(), SandboxProfileError> {
        self.validate()?;
        if self
            .filesystem
            .contains(&FilesystemAccess::UserGrantedDownloads)
        {
            if !broker_policy.has_download_capability(app) {
                return Err(SandboxProfileError::MissingDownloadCapability);
            }
            if !broker_policy.has_download_path_grants(app) {
                return Err(SandboxProfileError::MissingDownloadPathGrant);
            }
        }
        Ok(())
    }

    pub fn validate(&self) -> Result<(), SandboxProfileError> {
        if self.version != SANDBOX_POLICY_VERSION {
            return Err(SandboxProfileError::UnsupportedVersion);
        }
        let limits = &self.limits;
        if limits.memory_bytes == 0 || limits.memory_bytes > MAX_MEMORY_BYTES {
            return Err(SandboxProfileError::InvalidResourceLimit("memory_bytes"));
        }
        if limits.cpu_period_micros < MIN_CPU_PERIOD_MICROS
            || limits.cpu_period_micros > MAX_CPU_PERIOD_MICROS
            || limits.cpu_quota_micros == 0
            || limits.cpu_quota_micros > MAX_CPU_QUOTA_MICROS
            || limits.cpu_quota_micros > limits.cpu_period_micros.saturating_mul(1_000)
        {
            return Err(SandboxProfileError::InvalidResourceLimit(
                "cpu quota/period",
            ));
        }
        if limits.process_count == 0 || limits.process_count > MAX_PROCESS_COUNT {
            return Err(SandboxProfileError::InvalidResourceLimit("process_count"));
        }
        if limits.open_file_descriptors < 3
            || limits.open_file_descriptors > MAX_OPEN_FILE_DESCRIPTORS
        {
            return Err(SandboxProfileError::InvalidResourceLimit(
                "open_file_descriptors",
            ));
        }
        if !valid_absolute_policy_path(&self.app_data_directory) {
            return Err(SandboxProfileError::InvalidDirectory("app_data_directory"));
        }
        if !valid_absolute_policy_path(&self.runtime_directory) {
            return Err(SandboxProfileError::InvalidDirectory("runtime_directory"));
        }
        if paths_overlap(&self.app_data_directory, &self.runtime_directory) {
            return Err(SandboxProfileError::OverlappingDirectories);
        }
        for (i, access) in self.filesystem.iter().enumerate() {
            if self.filesystem[..i].contains(access) {
                return Err(SandboxProfileError::DuplicateFilesystemAccess);
            }
        }
        if !self.filesystem.contains(&FilesystemAccess::PrivateAppData) {
            return Err(SandboxProfileError::MissingRequiredFilesystemAccess(
                "PrivateAppData",
            ));
        }
        if !self.filesystem.contains(&FilesystemAccess::ReadOnlyRuntime) {
            return Err(SandboxProfileError::MissingRequiredFilesystemAccess(
                "ReadOnlyRuntime",
            ));
        }
        Ok(())
    }
}

/// Lexical validation only; the enforcement adapter must use trusted directory
/// FDs and kernel-enforced resolution constraints for actual authorization.
fn valid_absolute_policy_path(path: &str) -> bool {
    path.len() <= MAX_SANDBOX_PATH_BYTES
        && path.starts_with('/')
        && path != "/"
        && !path.ends_with('/')
        && !path.contains('\\')
        && !path.contains(':')
        && !path.chars().any(char::is_control)
        && path
            .split('/')
            .skip(1)
            .all(|part| !part.is_empty() && part != "." && part != "..")
}

fn paths_overlap(left: &str, right: &str) -> bool {
    left == right
        || left
            .strip_prefix(right)
            .is_some_and(|tail| tail.starts_with('/'))
        || right
            .strip_prefix(left)
            .is_some_and(|tail| tail.starts_with('/'))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn profile() -> SandboxProfile {
        SandboxProfile {
            version: SANDBOX_POLICY_VERSION,
            network: NetworkMode::None,
            environment: HostEnvironmentMode::EmptyAllowlist,
            filesystem: vec![
                FilesystemAccess::PrivateAppData,
                FilesystemAccess::ReadOnlyRuntime,
            ],
            limits: ResourceLimits {
                memory_bytes: 512 * 1024 * 1024,
                cpu_quota_micros: 100_000,
                cpu_period_micros: 100_000,
                process_count: 64,
                open_file_descriptors: 256,
            },
            app_data_directory: "/var/lib/nexa/apps/example".into(),
            runtime_directory: "/usr/lib/nexa/runtime/wine".into(),
        }
    }

    #[test]
    fn downloads_mount_requires_broker_capability_and_user_path_scope() {
        let app = AppId::new("publisher.product").unwrap();
        let mut policy = BrokerPolicy::default();
        policy.register_application(app.clone());
        let mut p = profile();
        p.filesystem.push(FilesystemAccess::UserGrantedDownloads);
        assert_eq!(
            p.validate_for_application(&app, &policy),
            Err(SandboxProfileError::MissingDownloadCapability)
        );

        policy.grant_capability(&app, crate::broker_policy::Capability::ReadDownloads);
        assert_eq!(
            p.validate_for_application(&app, &policy),
            Err(SandboxProfileError::MissingDownloadPathGrant)
        );

        assert!(policy.grant_download_path(&app, "School"));
        assert!(p.validate_for_application(&app, &policy).is_ok());
    }

    #[test]
    fn downloads_mount_does_not_accept_grants_for_another_application() {
        let app = AppId::new("publisher.product").unwrap();
        let other = AppId::new("publisher.other").unwrap();
        let mut policy = BrokerPolicy::default();
        policy.register_application(app.clone());
        policy.register_application(other.clone());
        policy.grant_capability(&other, crate::broker_policy::Capability::ReadDownloads);
        policy.grant_download_path(&other, "School");
        let mut p = profile();
        p.filesystem.push(FilesystemAccess::UserGrantedDownloads);
        assert_eq!(
            p.validate_for_application(&app, &policy),
            Err(SandboxProfileError::MissingDownloadCapability)
        );
    }

    #[test]
    fn restrictive_profile_validates() {
        assert!(profile().validate().is_ok());
    }

    #[test]
    fn rejects_zero_and_excessive_resource_limits() {
        let mut p = profile();
        p.limits.memory_bytes = 0;
        assert_eq!(
            p.validate(),
            Err(SandboxProfileError::InvalidResourceLimit("memory_bytes"))
        );
        let mut p = profile();
        p.limits.memory_bytes = MAX_MEMORY_BYTES + 1;
        assert_eq!(
            p.validate(),
            Err(SandboxProfileError::InvalidResourceLimit("memory_bytes"))
        );
        let mut p = profile();
        p.limits.cpu_quota_micros = 0;
        assert_eq!(
            p.validate(),
            Err(SandboxProfileError::InvalidResourceLimit(
                "cpu quota/period"
            ))
        );
        let mut p = profile();
        p.limits.cpu_period_micros = MAX_CPU_PERIOD_MICROS + 1;
        assert_eq!(
            p.validate(),
            Err(SandboxProfileError::InvalidResourceLimit(
                "cpu quota/period"
            ))
        );
        let mut p = profile();
        p.limits.process_count = MAX_PROCESS_COUNT + 1;
        assert_eq!(
            p.validate(),
            Err(SandboxProfileError::InvalidResourceLimit("process_count"))
        );
        let mut p = profile();
        p.limits.open_file_descriptors = MAX_OPEN_FILE_DESCRIPTORS + 1;
        assert_eq!(
            p.validate(),
            Err(SandboxProfileError::InvalidResourceLimit(
                "open_file_descriptors"
            ))
        );
    }

    #[test]
    fn rejects_path_traversal_and_host_relative_paths() {
        for path in [
            "/",
            "/var/../etc",
            "/var//lib",
            "var/lib/nexa",
            "/var/lib/./nexa",
            "/var\\lib",
        ] {
            let mut p = profile();
            p.app_data_directory = path.into();
            assert!(
                matches!(p.validate(), Err(SandboxProfileError::InvalidDirectory(_))),
                "accepted {path}"
            );
        }
    }

    #[test]
    fn rejects_equal_or_nested_app_and_runtime_directories() {
        let mut p = profile();
        p.runtime_directory = p.app_data_directory.clone();
        assert_eq!(
            p.validate(),
            Err(SandboxProfileError::OverlappingDirectories)
        );
        let mut p = profile();
        p.runtime_directory = "/var/lib/nexa/apps/example/runtime".into();
        assert_eq!(
            p.validate(),
            Err(SandboxProfileError::OverlappingDirectories)
        );
    }

    #[test]
    fn rejects_duplicate_filesystem_permissions() {
        let mut p = profile();
        p.filesystem.push(FilesystemAccess::PrivateAppData);
        assert_eq!(
            p.validate(),
            Err(SandboxProfileError::DuplicateFilesystemAccess)
        );
    }

    #[test]
    fn rejects_profiles_missing_private_app_data_or_read_only_runtime() {
        let mut p = profile();
        p.filesystem
            .retain(|item| *item != FilesystemAccess::PrivateAppData);
        assert_eq!(
            p.validate(),
            Err(SandboxProfileError::MissingRequiredFilesystemAccess(
                "PrivateAppData"
            ))
        );

        let mut p = profile();
        p.filesystem
            .retain(|item| *item != FilesystemAccess::ReadOnlyRuntime);
        assert_eq!(
            p.validate(),
            Err(SandboxProfileError::MissingRequiredFilesystemAccess(
                "ReadOnlyRuntime"
            ))
        );
    }

    #[test]
    fn optional_user_granted_downloads_do_not_replace_required_isolation() {
        let mut p = profile();
        p.filesystem.push(FilesystemAccess::UserGrantedDownloads);
        assert!(p.validate().is_ok());

        p.filesystem
            .retain(|item| *item != FilesystemAccess::PrivateAppData);
        assert_eq!(
            p.validate(),
            Err(SandboxProfileError::MissingRequiredFilesystemAccess(
                "PrivateAppData"
            ))
        );
    }
}
