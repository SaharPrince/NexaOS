//! Compile validated sandbox policy and broker grants into an immutable plan.
//!
//! The plan contains logical mount intents, not host paths or open descriptors.
//! It performs no mounts, cgroup writes, broker I/O, or process execution.

use crate::broker_policy::{AppId, BrokerPolicy, Capability, NetworkEndpoint};
use crate::cgroup_v2_plan::{CgroupV2Plan, CgroupV2PlanError};
use crate::sandbox_policy::{
    FilesystemAccess, HostEnvironmentMode, NetworkMode, ResourceLimits, SandboxProfile,
    SandboxProfileError,
};
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SandboxMount {
    PrivateAppDataReadWrite,
    RuntimeReadOnly,
}

/// Downloads permissions stay broker-mediated; they are not direct mounts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DownloadsBrokerGrant {
    pub relative_root: String,
    pub can_read: bool,
    pub can_write: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxPlan {
    pub app: AppId,
    pub network: NetworkMode,
    pub environment: HostEnvironmentMode,
    pub mounts: Vec<SandboxMount>,
    pub downloads: Vec<DownloadsBrokerGrant>,
    pub network_endpoints: Vec<NetworkEndpoint>,
    pub resources: ResourceLimits,
    pub cgroup: CgroupV2Plan,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SandboxPlanError {
    InvalidProfile(SandboxProfileError),
    InvalidCgroupPlan(CgroupV2PlanError),
}
impl fmt::Display for SandboxPlanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidProfile(error) => write!(f, "sandbox profile rejected: {error}"),
            Self::InvalidCgroupPlan(error) => write!(f, "resource plan rejected: {error}"),
        }
    }
}
impl std::error::Error for SandboxPlanError {}

/// Build one app-bound plan. The same AppId is used for sandbox validation
/// and broker grant lookup, preventing cross-app permission substitution.
pub fn compile_sandbox_plan(
    app: &AppId,
    profile: &SandboxProfile,
    broker: &BrokerPolicy,
) -> Result<SandboxPlan, SandboxPlanError> {
    profile
        .validate_for_application(app, broker)
        .map_err(SandboxPlanError::InvalidProfile)?;
    let cgroup =
        CgroupV2Plan::from_profile(profile).map_err(SandboxPlanError::InvalidCgroupPlan)?;

    let mut mounts = Vec::with_capacity(2);
    if profile
        .filesystem
        .contains(&FilesystemAccess::PrivateAppData)
    {
        mounts.push(SandboxMount::PrivateAppDataReadWrite);
    }
    if profile
        .filesystem
        .contains(&FilesystemAccess::ReadOnlyRuntime)
    {
        mounts.push(SandboxMount::RuntimeReadOnly);
    }

    let mut downloads = Vec::new();
    if profile
        .filesystem
        .contains(&FilesystemAccess::UserGrantedDownloads)
    {
        let can_read = broker.has_capability(app, Capability::ReadDownloads);
        let can_write = broker.has_capability(app, Capability::WriteDownloads);
        downloads = broker
            .approved_download_paths(app)
            .into_iter()
            .map(|root| DownloadsBrokerGrant {
                relative_root: root.to_owned(),
                can_read,
                can_write,
            })
            .collect();
    }

    let network_endpoints = match profile.network {
        NetworkMode::None => Vec::new(),
        NetworkMode::BrokerOnly => broker.approved_network_endpoints(app),
    };

    Ok(SandboxPlan {
        app: app.clone(),
        network: profile.network,
        environment: profile.environment,
        mounts,
        downloads,
        network_endpoints,
        resources: profile.limits.clone(),
        cgroup,
    })
}

impl SandboxPlan {
    /// This plan is declarative and never authorizes execution by itself.
    pub const fn grants_execution_authorization(&self) -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sandbox_policy::SANDBOX_POLICY_VERSION;

    fn profile() -> SandboxProfile {
        SandboxProfile {
            version: SANDBOX_POLICY_VERSION,
            network: NetworkMode::BrokerOnly,
            environment: HostEnvironmentMode::EmptyAllowlist,
            filesystem: vec![
                FilesystemAccess::PrivateAppData,
                FilesystemAccess::ReadOnlyRuntime,
            ],
            limits: ResourceLimits {
                memory_bytes: 512 * 1024 * 1024,
                cpu_quota_micros: 50_000,
                cpu_period_micros: 100_000,
                process_count: 48,
                open_file_descriptors: 512,
            },
            app_data_directory: "/var/lib/nexa/apps/test".into(),
            runtime_directory: "/usr/lib/nexa/runtime/wine".into(),
        }
    }

    fn app() -> AppId {
        AppId::new("publisher.product").unwrap()
    }

    #[test]
    fn compiles_minimal_mounts_and_exact_broker_network_allowlist() {
        let mut broker = BrokerPolicy::default();
        broker.register_application(app());
        broker.grant_network_endpoint(
            &app(),
            NetworkEndpoint::new("updates.example.com", 443).unwrap(),
        );
        let plan = compile_sandbox_plan(&app(), &profile(), &broker).unwrap();
        assert_eq!(
            plan.mounts,
            vec![
                SandboxMount::PrivateAppDataReadWrite,
                SandboxMount::RuntimeReadOnly,
            ]
        );
        assert_eq!(plan.network_endpoints.len(), 1);
        assert_eq!(plan.network_endpoints[0].host(), "updates.example.com");
        assert!(!plan.grants_execution_authorization());
    }

    #[test]
    fn downloads_are_broker_scopes_not_direct_mounts() {
        let mut broker = BrokerPolicy::default();
        broker.register_application(app());
        broker.grant_capability(&app(), Capability::ReadDownloads);
        broker.grant_download_path(&app(), "School/Assignments");
        let mut p = profile();
        p.filesystem.push(FilesystemAccess::UserGrantedDownloads);
        let plan = compile_sandbox_plan(&app(), &p, &broker).unwrap();
        assert_eq!(plan.mounts.len(), 2);
        assert_eq!(
            plan.downloads,
            vec![DownloadsBrokerGrant {
                relative_root: "School/Assignments".into(),
                can_read: true,
                can_write: false,
            }]
        );
    }

    #[test]
    fn another_apps_grants_never_enter_the_compiled_plan() {
        let other = AppId::new("publisher.other").unwrap();
        let mut broker = BrokerPolicy::default();
        broker.register_application(app());
        broker.register_application(other.clone());
        broker.grant_network_endpoint(
            &other,
            NetworkEndpoint::new("updates.example.com", 443).unwrap(),
        );
        let plan = compile_sandbox_plan(&app(), &profile(), &broker).unwrap();
        assert!(plan.network_endpoints.is_empty());
    }

    #[test]
    fn no_download_grant_is_emitted_without_profile_opt_in() {
        let mut broker = BrokerPolicy::default();
        broker.register_application(app());
        broker.grant_capability(&app(), Capability::ReadDownloads);
        broker.grant_download_path(&app(), "School");
        let plan = compile_sandbox_plan(&app(), &profile(), &broker).unwrap();
        assert!(plan.downloads.is_empty());
    }
}
