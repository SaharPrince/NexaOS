//! Non-executing isolation policy model for NexaOS.
//!
//! This crate validates a proposed per-application filesystem view and emits a
//! structured plan. It deliberately does NOT create processes, mount filesystems,
//! install Landlock rules, change credentials, or claim to enforce a sandbox.
//! A future Linux backend must consume this plan only after its kernel/API
//! requirements and adversarial integration tests have been reviewed.

use std::path::{Path, PathBuf};

const MAX_APP_ID_LEN: usize = 64;
const MAX_RUNTIME_ROOTS: usize = 16;
const MAX_USER_GRANTS: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyError {
    InvalidAppId,
    InvalidGrantId,
    RelativeHostPath,
    NonNormalizedHostPath,
    HostRootNotAllowed,
    TooManyRuntimeRoots,
    TooManyUserGrants,
    DuplicateGrantId,
    OverlappingHostPaths,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct AppId(String);

impl AppId {
    pub fn parse(value: impl Into<String>) -> Result<Self, PolicyError> {
        let value = value.into();
        let valid_start = value
            .as_bytes()
            .first()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
        if !valid_start
            || value.len() > MAX_APP_ID_LEN
            || !value.bytes().all(|b| {
                b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_' || b == b'.'
            })
            || value == "."
            || value == ".."
        {
            return Err(PolicyError::InvalidAppId);
        }
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct GrantId(String);

impl GrantId {
    pub fn parse(value: impl Into<String>) -> Result<Self, PolicyError> {
        let value = value.into();
        let valid_start = value
            .as_bytes()
            .first()
            .is_some_and(|b| b.is_ascii_lowercase());
        if !valid_start
            || value.len() > 48
            || !value
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(PolicyError::InvalidGrantId);
        }
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccessMode {
    ReadOnly,
    ReadWrite,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserFileGrant {
    id: GrantId,
    host_path: PathBuf,
    access: AccessMode,
}

impl UserFileGrant {
    /// Construct a grant for a path already selected by trusted NexaOS UI.
    ///
    /// This validates lexical path shape only. It does not resolve symlinks,
    /// pin an inode, or protect against TOCTOU races; a real backend must use
    /// file-descriptor-based resolution and kernel enforcement.
    pub fn new(id: GrantId, host_path: PathBuf, access: AccessMode) -> Result<Self, PolicyError> {
        validate_host_path(&host_path)?;
        Ok(Self {
            id,
            host_path,
            access,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IsolationProfile {
    app_id: AppId,
    private_state_root: PathBuf,
    scratch_root: PathBuf,
    runtime_roots: Vec<PathBuf>,
    user_grants: Vec<UserFileGrant>,
}

impl IsolationProfile {
    pub fn new(
        app_id: AppId,
        private_state_root: PathBuf,
        scratch_root: PathBuf,
        runtime_roots: Vec<PathBuf>,
        user_grants: Vec<UserFileGrant>,
    ) -> Result<Self, PolicyError> {
        if runtime_roots.len() > MAX_RUNTIME_ROOTS {
            return Err(PolicyError::TooManyRuntimeRoots);
        }
        if user_grants.len() > MAX_USER_GRANTS {
            return Err(PolicyError::TooManyUserGrants);
        }

        validate_host_path(&private_state_root)?;
        validate_host_path(&scratch_root)?;
        for root in &runtime_roots {
            validate_host_path(root)?;
        }

        let mut host_paths = vec![&private_state_root, &scratch_root];
        host_paths.extend(runtime_roots.iter());
        host_paths.extend(user_grants.iter().map(|grant| &grant.host_path));

        for (index, path) in host_paths.iter().enumerate() {
            for other in host_paths.iter().skip(index + 1) {
                if paths_overlap(path, other) {
                    return Err(PolicyError::OverlappingHostPaths);
                }
            }
        }

        for (index, grant) in user_grants.iter().enumerate() {
            if user_grants[..index]
                .iter()
                .any(|prior| prior.id == grant.id)
            {
                return Err(PolicyError::DuplicateGrantId);
            }
        }

        Ok(Self {
            app_id,
            private_state_root,
            scratch_root,
            runtime_roots,
            user_grants,
        })
    }

    /// Produce a deterministic plan. This is descriptive data, not enforcement.
    pub fn plan(&self) -> SandboxPlan {
        let mut mounts = Vec::with_capacity(2 + self.runtime_roots.len() + self.user_grants.len());
        mounts.push(MountSpec {
            host_path: self.private_state_root.clone(),
            guest_path: PathBuf::from("/home/nexa"),
            access: AccessMode::ReadWrite,
            purpose: MountPurpose::PrivateState,
        });
        mounts.push(MountSpec {
            host_path: self.scratch_root.clone(),
            guest_path: PathBuf::from("/tmp"),
            access: AccessMode::ReadWrite,
            purpose: MountPurpose::Scratch,
        });
        for (index, root) in self.runtime_roots.iter().enumerate() {
            mounts.push(MountSpec {
                host_path: root.clone(),
                guest_path: PathBuf::from(format!("/usr/runtime/{index}")),
                access: AccessMode::ReadOnly,
                purpose: MountPurpose::Runtime,
            });
        }
        for grant in &self.user_grants {
            mounts.push(MountSpec {
                host_path: grant.host_path.clone(),
                guest_path: PathBuf::from(format!("/run/nexa/grants/{}", grant.id.as_str())),
                access: grant.access,
                purpose: MountPurpose::UserGrant(grant.id.clone()),
            });
        }
        SandboxPlan {
            app_id: self.app_id.clone(),
            mounts,
            environment_policy: EnvironmentPolicy::ClearAndRebuild,
            network_policy: NetworkPolicy::Disabled,
            enforcement_status: EnforcementStatus::PlanOnly,
        }
    }
}

// NexaOS is a Linux target. Validate the serialized POSIX path syntax
// independently of the host running workspace tests (including Windows CI).
fn validate_host_path(path: &Path) -> Result<(), PolicyError> {
    let value = path
        .to_str()
        .ok_or(PolicyError::NonNormalizedHostPath)?;
    if !value.starts_with('/') {
        return Err(PolicyError::RelativeHostPath);
    }
    if value.contains('\0') {
        return Err(PolicyError::NonNormalizedHostPath);
    }
    if value == "/" {
        return Err(PolicyError::HostRootNotAllowed);
    }
    if value
        .split('/')
        .skip(1)
        .any(|component| component.is_empty() || component == "." || component == "..")
    {
        return Err(PolicyError::NonNormalizedHostPath);
    }
    Ok(())
}

fn paths_overlap(left: &Path, right: &Path) -> bool {
    // Both paths have already passed UTF-8 validation. Treat any unexpected
    // conversion failure as overlap so callers fail closed.
    let (Some(left), Some(right)) = (left.to_str(), right.to_str()) else {
        return true;
    };
    left == right
        || left
            .strip_prefix(right)
            .is_some_and(|suffix| suffix.starts_with('/'))
        || right
            .strip_prefix(left)
            .is_some_and(|suffix| suffix.starts_with('/'))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MountPurpose {
    PrivateState,
    Scratch,
    Runtime,
    UserGrant(GrantId),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountSpec {
    pub host_path: PathBuf,
    pub guest_path: PathBuf,
    pub access: AccessMode,
    pub purpose: MountPurpose,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnvironmentPolicy {
    ClearAndRebuild,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetworkPolicy {
    Disabled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnforcementStatus {
    /// No kernel controls have been applied. Never use this as launch approval.
    PlanOnly,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxPlan {
    pub app_id: AppId,
    pub mounts: Vec<MountSpec>,
    pub environment_policy: EnvironmentPolicy,
    pub network_policy: NetworkPolicy,
    pub enforcement_status: EnforcementStatus,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn app_id() -> AppId {
        AppId::parse("demo-app").unwrap()
    }

    fn profile() -> IsolationProfile {
        IsolationProfile::new(
            app_id(),
            PathBuf::from("/var/lib/nexa/apps/demo-app"),
            PathBuf::from("/var/tmp/nexa/demo-app"),
            vec![PathBuf::from("/usr/lib/nexa/runtime")],
            vec![],
        )
        .unwrap()
    }

    #[test]
    fn app_identity_is_restricted_to_a_stable_slug() {
        for invalid in [
            "",
            "../escape",
            "Uppercase",
            "two words",
            ".",
            "..",
            "app/name",
        ] {
            assert_eq!(AppId::parse(invalid), Err(PolicyError::InvalidAppId));
        }
        assert_eq!(AppId::parse("app_01.test").unwrap().as_str(), "app_01.test");
    }

    #[test]
    fn grant_ids_cannot_change_the_guest_mount_namespace() {
        for invalid in ["", "../host", "UPPER", "grant/name"] {
            assert_eq!(GrantId::parse(invalid), Err(PolicyError::InvalidGrantId));
        }
    }

    #[test]
    fn host_paths_must_be_absolute_normalized_and_not_root() {
        assert_eq!(
            UserFileGrant::new(
                GrantId::parse("documents").unwrap(),
                PathBuf::from("relative/file"),
                AccessMode::ReadOnly
            )
            .unwrap_err(),
            PolicyError::RelativeHostPath
        );
        assert_eq!(
            UserFileGrant::new(
                GrantId::parse("documents").unwrap(),
                PathBuf::from("/home/user/../secret"),
                AccessMode::ReadOnly
            )
            .unwrap_err(),
            PolicyError::NonNormalizedHostPath
        );
        assert_eq!(
            UserFileGrant::new(
                GrantId::parse("everything").unwrap(),
                PathBuf::from("/"),
                AccessMode::ReadOnly
            )
            .unwrap_err(),
            PolicyError::HostRootNotAllowed
        );
        assert_eq!(
            UserFileGrant::new(
                GrantId::parse("nul-path").unwrap(),
                PathBuf::from("/home/user/bad\0path"),
                AccessMode::ReadOnly
            )
            .unwrap_err(),
            PolicyError::NonNormalizedHostPath
        );
    }

    #[test]
    fn plan_has_private_state_and_scratch_but_no_ambient_home_mount() {
        let plan = profile().plan();
        assert_eq!(plan.enforcement_status, EnforcementStatus::PlanOnly);
        assert_eq!(plan.environment_policy, EnvironmentPolicy::ClearAndRebuild);
        assert_eq!(plan.network_policy, NetworkPolicy::Disabled);
        assert!(plan.mounts.iter().any(|mount| {
            mount.guest_path == Path::new("/home/nexa")
                && mount.access == AccessMode::ReadWrite
                && mount.purpose == MountPurpose::PrivateState
        }));
        assert!(!plan
            .mounts
            .iter()
            .any(|mount| mount.host_path == Path::new("/home")));
        assert!(!plan
            .mounts
            .iter()
            .any(|mount| mount.host_path == Path::new("/")));
    }

    #[test]
    fn runtime_roots_are_always_read_only() {
        let plan = profile().plan();
        let runtime = plan
            .mounts
            .iter()
            .find(|mount| mount.purpose == MountPurpose::Runtime)
            .unwrap();
        assert_eq!(runtime.access, AccessMode::ReadOnly);
    }

    #[test]
    fn user_grants_are_separate_and_keep_their_exact_access_mode() {
        let grant = UserFileGrant::new(
            GrantId::parse("selected-docs").unwrap(),
            PathBuf::from("/home/user/Documents"),
            AccessMode::ReadOnly,
        )
        .unwrap();
        let profile = IsolationProfile::new(
            app_id(),
            PathBuf::from("/var/lib/nexa/apps/demo-app"),
            PathBuf::from("/var/tmp/nexa/demo-app"),
            vec![PathBuf::from("/usr/lib/nexa/runtime")],
            vec![grant],
        )
        .unwrap();
        let plan = profile.plan();
        let selected = plan
            .mounts
            .iter()
            .find(|mount| {
                mount.purpose == MountPurpose::UserGrant(GrantId::parse("selected-docs").unwrap())
            })
            .unwrap();
        assert_eq!(
            selected.guest_path,
            Path::new("/run/nexa/grants/selected-docs")
        );
        assert_eq!(selected.access, AccessMode::ReadOnly);
    }

    #[test]
    fn overlapping_host_paths_are_rejected() {
        let result = IsolationProfile::new(
            app_id(),
            PathBuf::from("/var/lib/nexa/apps/demo-app"),
            PathBuf::from("/var/lib/nexa/apps/demo-app/tmp"),
            vec![],
            vec![],
        );
        assert_eq!(result.unwrap_err(), PolicyError::OverlappingHostPaths);
    }

    #[test]
    fn sibling_paths_with_shared_prefix_are_not_treated_as_overlapping() {
        let result = IsolationProfile::new(
            app_id(),
            PathBuf::from("/var/lib/nexa/apps/demo-app"),
            PathBuf::from("/var/tmp/nexa/demo-app"),
            vec![PathBuf::from("/usr/lib/nexa/runtime")],
            vec![
                UserFileGrant::new(
                    GrantId::parse("docs").unwrap(),
                    PathBuf::from("/home/user/Documents"),
                    AccessMode::ReadOnly,
                )
                .unwrap(),
                UserFileGrant::new(
                    GrantId::parse("docs-old").unwrap(),
                    PathBuf::from("/home/user/Documents-old"),
                    AccessMode::ReadOnly,
                )
                .unwrap(),
            ],
        );
        assert!(result.is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn non_utf8_host_paths_are_rejected() {
        use std::os::unix::ffi::OsStringExt;

        let path = PathBuf::from(std::ffi::OsString::from_vec(vec![
            b'/', b't', b'm', b'p', b'/', 0xff,
        ]));
        assert_eq!(
            UserFileGrant::new(
                GrantId::parse("non-utf8").unwrap(),
                path,
                AccessMode::ReadOnly,
            )
            .unwrap_err(),
            PolicyError::NonNormalizedHostPath
        );
    }

    #[test]
    fn duplicate_grant_ids_are_rejected() {
        let first = UserFileGrant::new(
            GrantId::parse("docs").unwrap(),
            PathBuf::from("/home/user/Documents"),
            AccessMode::ReadOnly,
        )
        .unwrap();
        let second = UserFileGrant::new(
            GrantId::parse("docs").unwrap(),
            PathBuf::from("/home/user/Downloads"),
            AccessMode::ReadOnly,
        )
        .unwrap();
        let result = IsolationProfile::new(
            app_id(),
            PathBuf::from("/var/lib/nexa/apps/demo-app"),
            PathBuf::from("/var/tmp/nexa/demo-app"),
            vec![],
            vec![first, second],
        );
        assert_eq!(result.unwrap_err(), PolicyError::DuplicateGrantId);
    }

    #[test]
    fn too_many_user_grants_are_rejected() {
        let grants = (0..=MAX_USER_GRANTS)
            .map(|index| {
                UserFileGrant::new(
                    GrantId::parse(format!("grant-{index}")).unwrap(),
                    PathBuf::from(format!("/home/user/grant-{index}")),
                    AccessMode::ReadOnly,
                )
                .unwrap()
            })
            .collect();
        let result = IsolationProfile::new(
            app_id(),
            PathBuf::from("/var/lib/nexa/apps/demo-app"),
            PathBuf::from("/var/tmp/nexa/demo-app"),
            vec![],
            grants,
        );
        assert_eq!(result.unwrap_err(), PolicyError::TooManyUserGrants);
    }

    #[test]
    fn too_many_runtime_roots_are_rejected() {
        let roots = (0..=MAX_RUNTIME_ROOTS)
            .map(|index| PathBuf::from(format!("/opt/nexa/runtime-{index}")))
            .collect();
        let result = IsolationProfile::new(
            app_id(),
            PathBuf::from("/var/lib/nexa/apps/demo-app"),
            PathBuf::from("/var/tmp/nexa/demo-app"),
            roots,
            vec![],
        );
        assert_eq!(result.unwrap_err(), PolicyError::TooManyRuntimeRoots);
    }
}
