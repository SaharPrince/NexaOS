//! Pure, deny-by-default policy evaluation for the future NCE broker.
//! This module performs no host I/O and is not itself a sandbox. A Linux
//! enforcement adapter must authenticate peers and enforce decisions using
//! descriptor-relative, symlink-safe operations and kernel isolation controls.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

const MAX_APP_ID: usize = 96;
const MAX_PATH: usize = 1024;
const MAX_HOST: usize = 253;
pub const MAX_BROKER_POLICY_BYTES: usize = 64 * 1024;
pub const MAX_POLICY_APPLICATIONS: usize = 2_048;
pub const MAX_POLICY_ENDPOINTS_PER_APP: usize = 256;
pub const MAX_DOWNLOAD_PATH_GRANTS_PER_APP: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyInputError {
    InvalidAppId,
    InvalidNetworkHost,
    InvalidNetworkPort,
}
impl fmt::Display for PolicyInputError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidAppId => write!(f, "invalid application identifier"),
            Self::InvalidNetworkHost => write!(f, "invalid network host"),
            Self::InvalidNetworkPort => write!(f, "invalid network port"),
        }
    }
}
impl std::error::Error for PolicyInputError {}

/// Stable opaque app identity; never a PID, user name, or filesystem path.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct AppId(String);
impl AppId {
    pub fn new(value: impl Into<String>) -> Result<Self, PolicyInputError> {
        let value = value.into();
        if value.is_empty()
            || value.len() > MAX_APP_ID
            || !value
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b))
        {
            return Err(PolicyInputError::InvalidAppId);
        }
        Ok(Self(value))
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Capability {
    ReadAppData,
    WriteAppData,
    ReadDownloads,
    WriteDownloads,
    ReadClipboard,
    WriteClipboard,
    SendNotifications,
    NetworkClient,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkEndpoint {
    host: String,
    port: u16,
}
impl NetworkEndpoint {
    pub fn new(host: impl Into<String>, port: u16) -> Result<Self, PolicyInputError> {
        let host = host.into();
        if !valid_host(&host) {
            return Err(PolicyInputError::InvalidNetworkHost);
        }
        if port == 0 {
            return Err(PolicyInputError::InvalidNetworkPort);
        }
        Ok(Self { host, port })
    }
    pub fn host(&self) -> &str {
        &self.host
    }
    pub fn port(&self) -> u16 {
        self.port
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BrokerOperation {
    ReadAppData { relative_path: String },
    WriteAppData { relative_path: String },
    ReadDownloads { relative_path: String },
    WriteDownloads { relative_path: String },
    Connect { host: String, port: u16 },
    ReadClipboard,
    WriteClipboard,
    SendNotification,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DenyReason {
    UnknownApplication,
    CapabilityNotGranted,
    EndpointNotGranted,
    PathNotGranted,
    InvalidPath,
    InvalidEndpoint,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BrokerDecision {
    Allow(Capability),
    Deny(DenyReason),
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AppGrant {
    capabilities: BTreeSet<Capability>,
    endpoints: BTreeSet<NetworkEndpoint>,
    #[serde(default)]
    download_paths: BTreeSet<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum BrokerPolicyChangeKind {
    ApplicationRegistered,
    ApplicationRemoved,
    CapabilityGranted(Capability),
    CapabilityRevoked(Capability),
    NetworkEndpointGranted(NetworkEndpoint),
    NetworkEndpointRevoked(NetworkEndpoint),
    DownloadsPathGranted(String),
    DownloadsPathRevoked(String),
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct BrokerPolicyChange {
    pub app: AppId,
    pub kind: BrokerPolicyChangeKind,
}

/// Pure policy evaluator. All permissions are explicit and independently scoped.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrokerPolicy {
    applications: BTreeMap<AppId, AppGrant>,
}

/// Errors while encoding or loading a bounded broker permission snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BrokerPolicySnapshotError {
    TooLarge,
    InvalidJson,
    TooManyApplications,
    TooManyEndpoints,
    TooManyDownloadPathGrants,
    InvalidDownloadPathGrant,
    InvalidApplicationId,
    InvalidEndpoint,
    EndpointWithoutNetworkCapability,
}
impl fmt::Display for BrokerPolicySnapshotError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge => write!(f, "broker policy snapshot exceeds the size limit"),
            Self::InvalidJson => write!(f, "broker policy snapshot is invalid"),
            Self::TooManyApplications => write!(f, "broker policy contains too many applications"),
            Self::TooManyEndpoints => write!(f, "broker policy contains too many endpoints"),
            Self::TooManyDownloadPathGrants => {
                write!(f, "broker policy contains too many download path grants")
            }
            Self::InvalidDownloadPathGrant => {
                write!(f, "broker policy contains an invalid download path grant")
            }
            Self::InvalidApplicationId => write!(
                f,
                "broker policy contains an invalid application identifier"
            ),
            Self::InvalidEndpoint => {
                write!(f, "broker policy contains an invalid network endpoint")
            }
            Self::EndpointWithoutNetworkCapability => {
                write!(f, "network endpoint exists without the network capability")
            }
        }
    }
}
impl std::error::Error for BrokerPolicySnapshotError {}

impl BrokerPolicy {
    /// Produce a deterministic, exact diff suitable for a consent/review UI.
    /// The diff describes policy data only and does not apply any changes.
    pub fn changes_to(&self, candidate: &BrokerPolicy) -> Vec<BrokerPolicyChange> {
        let app_ids = self
            .applications
            .keys()
            .chain(candidate.applications.keys())
            .cloned()
            .collect::<BTreeSet<_>>();
        let mut changes = BTreeSet::new();
        for app in app_ids {
            match (
                self.applications.get(&app),
                candidate.applications.get(&app),
            ) {
                (None, Some(_)) => {
                    changes.insert(BrokerPolicyChange {
                        app,
                        kind: BrokerPolicyChangeKind::ApplicationRegistered,
                    });
                }
                (Some(_), None) => {
                    changes.insert(BrokerPolicyChange {
                        app,
                        kind: BrokerPolicyChangeKind::ApplicationRemoved,
                    });
                }
                (Some(before), Some(after)) => {
                    for capability in before.capabilities.difference(&after.capabilities) {
                        changes.insert(BrokerPolicyChange {
                            app: app.clone(),
                            kind: BrokerPolicyChangeKind::CapabilityRevoked(*capability),
                        });
                    }
                    for capability in after.capabilities.difference(&before.capabilities) {
                        changes.insert(BrokerPolicyChange {
                            app: app.clone(),
                            kind: BrokerPolicyChangeKind::CapabilityGranted(*capability),
                        });
                    }
                    for endpoint in before.endpoints.difference(&after.endpoints) {
                        changes.insert(BrokerPolicyChange {
                            app: app.clone(),
                            kind: BrokerPolicyChangeKind::NetworkEndpointRevoked(endpoint.clone()),
                        });
                    }
                    for endpoint in after.endpoints.difference(&before.endpoints) {
                        changes.insert(BrokerPolicyChange {
                            app: app.clone(),
                            kind: BrokerPolicyChangeKind::NetworkEndpointGranted(endpoint.clone()),
                        });
                    }
                    for path in before.download_paths.difference(&after.download_paths) {
                        changes.insert(BrokerPolicyChange {
                            app: app.clone(),
                            kind: BrokerPolicyChangeKind::DownloadsPathRevoked(path.clone()),
                        });
                    }
                    for path in after.download_paths.difference(&before.download_paths) {
                        changes.insert(BrokerPolicyChange {
                            app: app.clone(),
                            kind: BrokerPolicyChangeKind::DownloadsPathGranted(path.clone()),
                        });
                    }
                }
                (None, None) => {}
            }
        }
        changes.into_iter().collect()
    }

    /// Serialize the current grants as deterministic, bounded JSON.
    ///
    /// This is a data format only. The caller must store it using atomic,
    /// access-controlled persistence and must not treat JSON as authenticated.
    pub fn encode_snapshot(&self) -> Result<String, BrokerPolicySnapshotError> {
        self.validate_snapshot()?;
        let encoded =
            serde_json::to_string(self).map_err(|_| BrokerPolicySnapshotError::InvalidJson)?;
        if encoded.len() > MAX_BROKER_POLICY_BYTES {
            return Err(BrokerPolicySnapshotError::TooLarge);
        }
        Ok(encoded)
    }

    /// Parse an untrusted snapshot and revalidate all identifiers and grants.
    pub fn parse_snapshot(input: &str) -> Result<Self, BrokerPolicySnapshotError> {
        if input.len() > MAX_BROKER_POLICY_BYTES {
            return Err(BrokerPolicySnapshotError::TooLarge);
        }
        let policy: Self =
            serde_json::from_str(input).map_err(|_| BrokerPolicySnapshotError::InvalidJson)?;
        policy.validate_snapshot()?;
        Ok(policy)
    }

    pub(crate) fn validate_snapshot(&self) -> Result<(), BrokerPolicySnapshotError> {
        if self.applications.len() > MAX_POLICY_APPLICATIONS {
            return Err(BrokerPolicySnapshotError::TooManyApplications);
        }
        for (app, grant) in &self.applications {
            if AppId::new(app.0.clone()).is_err() {
                return Err(BrokerPolicySnapshotError::InvalidApplicationId);
            }
            if grant.download_paths.len() > MAX_DOWNLOAD_PATH_GRANTS_PER_APP {
                return Err(BrokerPolicySnapshotError::TooManyDownloadPathGrants);
            }
            if grant
                .download_paths
                .iter()
                .any(|path| !valid_relative_path(path))
            {
                return Err(BrokerPolicySnapshotError::InvalidDownloadPathGrant);
            }
            if grant.endpoints.len() > MAX_POLICY_ENDPOINTS_PER_APP {
                return Err(BrokerPolicySnapshotError::TooManyEndpoints);
            }
            for endpoint in &grant.endpoints {
                if NetworkEndpoint::new(endpoint.host.clone(), endpoint.port).is_err() {
                    return Err(BrokerPolicySnapshotError::InvalidEndpoint);
                }
            }
            if !grant.endpoints.is_empty()
                && !grant.capabilities.contains(&Capability::NetworkClient)
            {
                return Err(BrokerPolicySnapshotError::EndpointWithoutNetworkCapability);
            }
        }
        Ok(())
    }
}

impl BrokerPolicy {
    /// Return the exact user-approved Downloads roots in stable sorted order.
    /// An OS adapter must resolve these roots beneath a trusted Downloads
    /// directory descriptor; it must not concatenate them into host paths.
    pub fn approved_download_paths<'a>(&'a self, app: &AppId) -> Vec<&'a str> {
        self.applications
            .get(app)
            .map(|grant| grant.download_paths.iter().map(String::as_str).collect())
            .unwrap_or_default()
    }

    /// Check one explicit capability without exposing the internal grant map.
    pub fn has_capability(&self, app: &AppId, capability: Capability) -> bool {
        self.applications
            .get(app)
            .is_some_and(|grant| grant.capabilities.contains(&capability))
    }

    /// Return the exact host/port allowlist in deterministic order.
    pub fn approved_network_endpoints(&self, app: &AppId) -> Vec<NetworkEndpoint> {
        self.applications
            .get(app)
            .map(|grant| grant.endpoints.iter().cloned().collect())
            .unwrap_or_default()
    }

    pub(crate) fn has_download_path_grants(&self, app: &AppId) -> bool {
        self.applications
            .get(app)
            .is_some_and(|grant| !grant.download_paths.is_empty())
    }

    pub(crate) fn has_download_capability(&self, app: &AppId) -> bool {
        self.applications.get(app).is_some_and(|grant| {
            grant.capabilities.contains(&Capability::ReadDownloads)
                || grant.capabilities.contains(&Capability::WriteDownloads)
        })
    }

    pub fn register_application(&mut self, app: AppId) {
        self.applications.entry(app).or_default();
    }
    /// Grant one user-approved directory under the broker's Downloads root.
    /// This does not grant read or write capability by itself.
    pub fn grant_download_path(&mut self, app: &AppId, relative_root: impl Into<String>) -> bool {
        let relative_root = relative_root.into();
        if !valid_relative_path(&relative_root) {
            return false;
        }
        let Some(grant) = self.applications.get_mut(app) else {
            return false;
        };
        if grant.download_paths.len() >= MAX_DOWNLOAD_PATH_GRANTS_PER_APP
            && !grant.download_paths.contains(&relative_root)
        {
            return false;
        }
        grant.download_paths.insert(relative_root)
    }

    pub fn revoke_download_path(&mut self, app: &AppId, relative_root: &str) -> bool {
        self.applications
            .get_mut(app)
            .is_some_and(|grant| grant.download_paths.remove(relative_root))
    }

    /// Remove the application's complete grant set during uninstall or revocation.
    pub fn revoke_application(&mut self, app: &AppId) -> bool {
        self.applications.remove(app).is_some()
    }

    pub fn grant_capability(&mut self, app: &AppId, capability: Capability) -> bool {
        self.applications
            .get_mut(app)
            .is_some_and(|grant| grant.capabilities.insert(capability))
    }
    /// Grants exactly one host/port pair; no wildcard or implicit subdomain.
    pub fn grant_network_endpoint(&mut self, app: &AppId, endpoint: NetworkEndpoint) -> bool {
        let Some(grant) = self.applications.get_mut(app) else {
            return false;
        };
        let capability_added = grant.capabilities.insert(Capability::NetworkClient);
        let endpoint_added = grant.endpoints.insert(endpoint);
        capability_added || endpoint_added
    }
    pub fn revoke_capability(&mut self, app: &AppId, capability: Capability) -> bool {
        let Some(grant) = self.applications.get_mut(app) else {
            return false;
        };
        let removed = grant.capabilities.remove(&capability);
        if capability == Capability::NetworkClient {
            // Revoking the network capability must not leave dormant endpoint
            // grants that become active if the capability is granted again.
            grant.endpoints.clear();
        }
        if matches!(
            capability,
            Capability::ReadDownloads | Capability::WriteDownloads
        ) && !grant.capabilities.contains(&Capability::ReadDownloads)
            && !grant.capabilities.contains(&Capability::WriteDownloads)
        {
            // Drop path scopes when the app no longer has either Downloads
            // operation; regranting a capability then requires fresh consent.
            grant.download_paths.clear();
        }
        removed
    }
    pub fn revoke_network_endpoint(&mut self, app: &AppId, endpoint: &NetworkEndpoint) -> bool {
        let Some(grant) = self.applications.get_mut(app) else {
            return false;
        };
        let removed = grant.endpoints.remove(endpoint);
        if removed && grant.endpoints.is_empty() {
            grant.capabilities.remove(&Capability::NetworkClient);
        }
        removed
    }

    pub fn authorize(&self, app: &AppId, operation: &BrokerOperation) -> BrokerDecision {
        let Some(grant) = self.applications.get(app) else {
            return BrokerDecision::Deny(DenyReason::UnknownApplication);
        };
        let required = match operation {
            BrokerOperation::ReadAppData { relative_path } => {
                if !valid_relative_path(relative_path) {
                    return BrokerDecision::Deny(DenyReason::InvalidPath);
                }
                Capability::ReadAppData
            }
            BrokerOperation::WriteAppData { relative_path } => {
                if !valid_relative_path(relative_path) {
                    return BrokerDecision::Deny(DenyReason::InvalidPath);
                }
                Capability::WriteAppData
            }
            BrokerOperation::ReadDownloads { relative_path } => {
                if !valid_relative_path(relative_path) {
                    return BrokerDecision::Deny(DenyReason::InvalidPath);
                }
                if !download_path_granted(&grant.download_paths, relative_path) {
                    return BrokerDecision::Deny(DenyReason::PathNotGranted);
                }
                Capability::ReadDownloads
            }
            BrokerOperation::WriteDownloads { relative_path } => {
                if !valid_relative_path(relative_path) {
                    return BrokerDecision::Deny(DenyReason::InvalidPath);
                }
                if !download_path_granted(&grant.download_paths, relative_path) {
                    return BrokerDecision::Deny(DenyReason::PathNotGranted);
                }
                Capability::WriteDownloads
            }
            BrokerOperation::Connect { host, port } => {
                if !grant.capabilities.contains(&Capability::NetworkClient) {
                    return BrokerDecision::Deny(DenyReason::CapabilityNotGranted);
                }
                let Ok(endpoint) = NetworkEndpoint::new(host.clone(), *port) else {
                    return BrokerDecision::Deny(DenyReason::InvalidEndpoint);
                };
                return if grant.endpoints.contains(&endpoint) {
                    BrokerDecision::Allow(Capability::NetworkClient)
                } else {
                    BrokerDecision::Deny(DenyReason::EndpointNotGranted)
                };
            }
            BrokerOperation::ReadClipboard => Capability::ReadClipboard,
            BrokerOperation::WriteClipboard => Capability::WriteClipboard,
            BrokerOperation::SendNotification => Capability::SendNotifications,
        };
        if grant.capabilities.contains(&required) {
            BrokerDecision::Allow(required)
        } else {
            BrokerDecision::Deny(DenyReason::CapabilityNotGranted)
        }
    }
}

/// Lexical check only. The OS adapter must additionally prevent symlink and
/// mount escapes using pre-opened directory descriptors and kernel resolution.
fn download_path_granted(grants: &BTreeSet<String>, requested: &str) -> bool {
    grants.iter().any(|root| {
        requested == root
            || requested
                .strip_prefix(root)
                .is_some_and(|tail| tail.starts_with('/'))
    })
}

pub(crate) fn valid_relative_path(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= MAX_PATH
        && !path.starts_with('/')
        && !path.contains('\\')
        && !path.contains(':')
        && !path.chars().any(char::is_control)
        && path
            .split('/')
            .all(|part| !part.is_empty() && part != "." && part != "..")
}

fn valid_host(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= MAX_HOST
        && host.is_ascii()
        && !host.starts_with('.')
        && !host.ends_with('.')
        && !host.contains("..")
        && !host.bytes().any(|b| b.is_ascii_uppercase())
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                && label
                    .as_bytes()
                    .first()
                    .is_some_and(|b| b.is_ascii_alphanumeric())
                && label
                    .as_bytes()
                    .last()
                    .is_some_and(|b| b.is_ascii_alphanumeric())
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn app() -> AppId {
        AppId::new("publisher.product").unwrap()
    }

    #[test]
    fn approved_download_paths_are_returned_in_stable_order() {
        let mut policy = BrokerPolicy::default();
        let application = app();
        policy.register_application(application.clone());
        policy.grant_download_path(&application, "Zeta");
        policy.grant_download_path(&application, "Alpha");
        assert_eq!(
            policy.approved_download_paths(&application),
            vec!["Alpha", "Zeta"]
        );
        assert!(policy
            .approved_download_paths(&AppId::new("unknown.app").unwrap())
            .is_empty());
    }

    #[test]
    fn revoking_last_download_capability_clears_dormant_path_scopes() {
        let mut policy = BrokerPolicy::default();
        let application = app();
        policy.register_application(application.clone());
        policy.grant_capability(&application, Capability::ReadDownloads);
        policy.grant_capability(&application, Capability::WriteDownloads);
        policy.grant_download_path(&application, "School");

        assert!(policy.revoke_capability(&application, Capability::ReadDownloads));
        assert_eq!(
            policy.authorize(
                &application,
                &BrokerOperation::WriteDownloads {
                    relative_path: "School/notes.pdf".into()
                }
            ),
            BrokerDecision::Allow(Capability::WriteDownloads)
        );
        assert!(policy.revoke_capability(&application, Capability::WriteDownloads));
        assert!(policy.approved_download_paths(&application).is_empty());

        policy.grant_capability(&application, Capability::ReadDownloads);
        assert_eq!(
            policy.authorize(
                &application,
                &BrokerOperation::ReadDownloads {
                    relative_path: "School/notes.pdf".into()
                }
            ),
            BrokerDecision::Deny(DenyReason::PathNotGranted)
        );
    }

    #[test]
    fn downloads_require_an_explicit_directory_scope_and_separate_read_write_grants() {
        let mut policy = BrokerPolicy::default();
        let application = app();
        policy.register_application(application.clone());
        policy.grant_capability(&application, Capability::ReadDownloads);
        policy.grant_capability(&application, Capability::WriteDownloads);
        assert_eq!(
            policy.authorize(
                &application,
                &BrokerOperation::ReadDownloads {
                    relative_path: "School/notes.pdf".into()
                }
            ),
            BrokerDecision::Deny(DenyReason::PathNotGranted)
        );
        assert!(policy.grant_download_path(&application, "School"));
        assert_eq!(
            policy.authorize(
                &application,
                &BrokerOperation::ReadDownloads {
                    relative_path: "School/notes.pdf".into()
                }
            ),
            BrokerDecision::Allow(Capability::ReadDownloads)
        );
        assert_eq!(
            policy.authorize(
                &application,
                &BrokerOperation::WriteDownloads {
                    relative_path: "School/notes.pdf".into()
                }
            ),
            BrokerDecision::Allow(Capability::WriteDownloads)
        );
        assert_eq!(
            policy.authorize(
                &application,
                &BrokerOperation::ReadDownloads {
                    relative_path: "Schoolwork/notes.pdf".into()
                }
            ),
            BrokerDecision::Deny(DenyReason::PathNotGranted)
        );
        assert!(policy.revoke_download_path(&application, "School"));
        assert_eq!(
            policy.authorize(
                &application,
                &BrokerOperation::ReadDownloads {
                    relative_path: "School/notes.pdf".into()
                }
            ),
            BrokerDecision::Deny(DenyReason::PathNotGranted)
        );
    }

    #[test]
    fn download_path_grants_reject_traversal_and_unknown_applications() {
        let mut policy = BrokerPolicy::default();
        assert!(!policy.grant_download_path(&app(), "../outside"));
        policy.register_application(app());
        assert!(!policy.grant_download_path(&app(), "School/../outside"));
    }

    #[test]
    fn policy_snapshot_round_trip_preserves_exact_grants() {
        let mut policy = BrokerPolicy::default();
        policy.register_application(app());
        policy.grant_capability(&app(), Capability::ReadAppData);
        policy.grant_network_endpoint(
            &app(),
            NetworkEndpoint::new("updates.example.com", 443).unwrap(),
        );
        let encoded = policy.encode_snapshot().unwrap();
        let decoded = BrokerPolicy::parse_snapshot(&encoded).unwrap();
        assert_eq!(
            decoded.authorize(
                &app(),
                &BrokerOperation::ReadAppData {
                    relative_path: "prefs.json".into()
                }
            ),
            BrokerDecision::Allow(Capability::ReadAppData)
        );
        assert_eq!(
            decoded.authorize(
                &app(),
                &BrokerOperation::Connect {
                    host: "updates.example.com".into(),
                    port: 443
                }
            ),
            BrokerDecision::Allow(Capability::NetworkClient)
        );
        assert_eq!(
            decoded.authorize(
                &app(),
                &BrokerOperation::WriteAppData {
                    relative_path: "prefs.json".into()
                }
            ),
            BrokerDecision::Deny(DenyReason::CapabilityNotGranted)
        );
    }

    #[test]
    fn policy_snapshot_rejects_unknown_fields_and_malformed_json() {
        assert!(matches!(
            BrokerPolicy::parse_snapshot(r#"{"applications":{},"unexpected":true}"#),
            Err(BrokerPolicySnapshotError::InvalidJson)
        ));
        assert!(matches!(
            BrokerPolicy::parse_snapshot("{"),
            Err(BrokerPolicySnapshotError::InvalidJson)
        ));
    }

    #[test]
    fn policy_snapshot_rejects_oversized_input_before_parsing() {
        let input = " ".repeat(MAX_BROKER_POLICY_BYTES + 1);
        assert_eq!(
            BrokerPolicy::parse_snapshot(&input),
            Err(BrokerPolicySnapshotError::TooLarge)
        );
    }

    #[test]
    fn policy_snapshot_is_deterministic() {
        let mut policy = BrokerPolicy::default();
        policy.register_application(app());
        policy.grant_capability(&app(), Capability::ReadClipboard);
        assert_eq!(
            policy.encode_snapshot().unwrap(),
            policy.encode_snapshot().unwrap()
        );
    }

    #[test]
    fn unknown_apps_and_ungranted_capabilities_are_denied() {
        let mut policy = BrokerPolicy::default();
        assert_eq!(
            policy.authorize(&app(), &BrokerOperation::ReadClipboard),
            BrokerDecision::Deny(DenyReason::UnknownApplication)
        );
        policy.register_application(app());
        assert_eq!(
            policy.authorize(&app(), &BrokerOperation::ReadClipboard),
            BrokerDecision::Deny(DenyReason::CapabilityNotGranted)
        );
    }

    #[test]
    fn read_does_not_imply_write() {
        let mut policy = BrokerPolicy::default();
        policy.register_application(app());
        policy.grant_capability(&app(), Capability::ReadAppData);
        assert_eq!(
            policy.authorize(
                &app(),
                &BrokerOperation::ReadAppData {
                    relative_path: "prefs.json".into()
                }
            ),
            BrokerDecision::Allow(Capability::ReadAppData)
        );
        assert_eq!(
            policy.authorize(
                &app(),
                &BrokerOperation::WriteAppData {
                    relative_path: "prefs.json".into()
                }
            ),
            BrokerDecision::Deny(DenyReason::CapabilityNotGranted)
        );
    }

    #[test]
    fn traversal_and_host_paths_are_rejected() {
        for path in [
            "../secret",
            "a/../../secret",
            "/etc/passwd",
            "C:/secret",
            r"a\..\secret",
            "a//b",
            "a/./b",
        ] {
            assert!(!valid_relative_path(path), "accepted unsafe path: {path}");
        }
    }

    #[test]
    fn network_requires_capability_and_exact_endpoint() {
        let mut policy = BrokerPolicy::default();
        policy.register_application(app());
        let endpoint = NetworkEndpoint::new("updates.example.com", 443).unwrap();
        policy.grant_network_endpoint(&app(), endpoint.clone());
        assert_eq!(
            policy.authorize(
                &app(),
                &BrokerOperation::Connect {
                    host: "updates.example.com".into(),
                    port: 443
                }
            ),
            BrokerDecision::Allow(Capability::NetworkClient)
        );
        assert_eq!(
            policy.authorize(
                &app(),
                &BrokerOperation::Connect {
                    host: "api.example.com".into(),
                    port: 443
                }
            ),
            BrokerDecision::Deny(DenyReason::EndpointNotGranted)
        );
        policy.revoke_capability(&app(), Capability::NetworkClient);
        assert_eq!(
            policy.authorize(
                &app(),
                &BrokerOperation::Connect {
                    host: "updates.example.com".into(),
                    port: 443
                }
            ),
            BrokerDecision::Deny(DenyReason::CapabilityNotGranted)
        );
    }

    #[test]
    fn malformed_endpoints_fail_closed() {
        for host in [
            "EXAMPLE.com",
            ".example.com",
            "example.com.",
            "example..com",
            "example.com/path",
            "example.com:443",
        ] {
            assert!(NetworkEndpoint::new(host, 443).is_err());
        }
        assert!(NetworkEndpoint::new("example.com", 0).is_err());
    }

    #[test]
    fn application_revocation_removes_all_capabilities_and_endpoints() {
        let mut policy = BrokerPolicy::default();
        policy.register_application(app());
        policy.grant_capability(&app(), Capability::ReadAppData);
        policy.grant_network_endpoint(
            &app(),
            NetworkEndpoint::new("updates.example.com", 443).unwrap(),
        );

        assert!(policy.revoke_application(&app()));
        assert_eq!(
            policy.authorize(
                &app(),
                &BrokerOperation::ReadAppData {
                    relative_path: "settings.json".into()
                }
            ),
            BrokerDecision::Deny(DenyReason::UnknownApplication)
        );
        assert!(!policy.revoke_application(&app()));
    }

    #[test]
    fn revocation_blocks_later_requests() {
        let mut policy = BrokerPolicy::default();
        policy.register_application(app());
        policy.grant_capability(&app(), Capability::ReadClipboard);
        assert!(policy.revoke_capability(&app(), Capability::ReadClipboard));
        assert_eq!(
            policy.authorize(&app(), &BrokerOperation::ReadClipboard),
            BrokerDecision::Deny(DenyReason::CapabilityNotGranted)
        );
    }

    #[test]
    fn revoking_network_capability_also_discards_endpoint_grants() {
        let mut policy = BrokerPolicy::default();
        policy.register_application(app());
        let endpoint = NetworkEndpoint::new("updates.example.com", 443).unwrap();
        assert!(policy.grant_network_endpoint(&app(), endpoint));
        assert!(policy.revoke_capability(&app(), Capability::NetworkClient));
        assert_eq!(
            policy.authorize(
                &app(),
                &BrokerOperation::Connect {
                    host: "updates.example.com".into(),
                    port: 443,
                }
            ),
            BrokerDecision::Deny(DenyReason::CapabilityNotGranted)
        );
        policy.grant_capability(&app(), Capability::NetworkClient);
        assert_eq!(
            policy.authorize(
                &app(),
                &BrokerOperation::Connect {
                    host: "updates.example.com".into(),
                    port: 443,
                }
            ),
            BrokerDecision::Deny(DenyReason::EndpointNotGranted)
        );
    }

    #[test]
    fn removing_last_network_endpoint_removes_network_capability() {
        let mut policy = BrokerPolicy::default();
        policy.register_application(app());
        let endpoint = NetworkEndpoint::new("updates.example.com", 443).unwrap();
        assert!(policy.grant_network_endpoint(&app(), endpoint.clone()));
        assert!(policy.revoke_network_endpoint(&app(), &endpoint));
        assert_eq!(
            policy.authorize(
                &app(),
                &BrokerOperation::Connect {
                    host: "updates.example.com".into(),
                    port: 443,
                }
            ),
            BrokerDecision::Deny(DenyReason::CapabilityNotGranted)
        );
    }

    #[test]
    fn regranting_existing_endpoint_restores_capability_and_reports_change() {
        let mut policy = BrokerPolicy::default();
        policy.register_application(app());
        let endpoint = NetworkEndpoint::new("updates.example.com", 443).unwrap();
        assert!(policy.grant_network_endpoint(&app(), endpoint.clone()));
        assert!(policy.revoke_capability(&app(), Capability::NetworkClient));
        assert!(policy.grant_network_endpoint(&app(), endpoint));
    }

    #[test]
    fn revoking_one_endpoint_preserves_other_exact_endpoint_grants() {
        let mut policy = BrokerPolicy::default();
        policy.register_application(app());
        let updates = NetworkEndpoint::new("updates.example.com", 443).unwrap();
        let api = NetworkEndpoint::new("api.example.com", 443).unwrap();
        assert!(policy.grant_network_endpoint(&app(), updates.clone()));
        assert!(policy.grant_network_endpoint(&app(), api.clone()));

        assert!(policy.revoke_network_endpoint(&app(), &updates));
        assert_eq!(
            policy.authorize(
                &app(),
                &BrokerOperation::Connect {
                    host: "updates.example.com".into(),
                    port: 443,
                }
            ),
            BrokerDecision::Deny(DenyReason::EndpointNotGranted)
        );
        assert_eq!(
            policy.authorize(
                &app(),
                &BrokerOperation::Connect {
                    host: "api.example.com".into(),
                    port: 443,
                }
            ),
            BrokerDecision::Allow(Capability::NetworkClient)
        );
    }

    #[test]
    fn unknown_app_cannot_receive_or_revoke_network_permissions() {
        let mut policy = BrokerPolicy::default();
        let endpoint = NetworkEndpoint::new("updates.example.com", 443).unwrap();
        assert!(!policy.grant_network_endpoint(&app(), endpoint.clone()));
        assert!(!policy.revoke_network_endpoint(&app(), &endpoint));
        assert!(!policy.revoke_capability(&app(), Capability::NetworkClient));
    }

    #[test]
    fn revoking_an_ungranted_endpoint_does_not_change_other_policy_state() {
        let mut policy = BrokerPolicy::default();
        policy.register_application(app());
        policy.grant_capability(&app(), Capability::NetworkClient);
        let absent = NetworkEndpoint::new("absent.example.com", 443).unwrap();

        assert!(!policy.revoke_network_endpoint(&app(), &absent));
        assert_eq!(
            policy.authorize(
                &app(),
                &BrokerOperation::Connect {
                    host: "absent.example.com".into(),
                    port: 443,
                }
            ),
            BrokerDecision::Deny(DenyReason::EndpointNotGranted)
        );
    }
}
