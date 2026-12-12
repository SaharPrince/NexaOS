//! Minimal Windows system-policy and host-security contracts for NexaCompat.
//!
//! This module does not implement a second Windows registry or pretend that
//! Windows services/Defender binaries run on Linux. It compiles a reviewed,
//! local policy catalogue into registry mutations for the selected Wine prefix
//! and evaluates real host protection evidence for Windows-facing status APIs.

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Registry hive that receives a policy value in the selected Wine prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RegistryHive {
    LocalMachine,
    CurrentUser,
}

/// Windows policy scope. Machine and user settings remain separate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyScope {
    Machine,
    User,
}

impl PolicyScope {
    const fn hive(self) -> RegistryHive {
        match self {
            Self::Machine => RegistryHive::LocalMachine,
            Self::User => RegistryHive::CurrentUser,
        }
    }
}

/// Policy state with the familiar Windows three-state model.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyState {
    NotConfigured,
    Enabled,
    Disabled,
}

/// Typed registry data. Values are handed to the Wine registry adapter; this
/// planner never edits a prefix's registry files directly.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "data", rename_all = "snake_case")]
pub enum RegistryValue {
    String(String),
    ExpandString(String),
    MultiString(Vec<String>),
    Dword(u32),
    Qword(u64),
    Binary(Vec<u8>),
}

/// A trusted policy definition shipped by NexaCompat or a reviewed ADMX import.
/// Registry locations are deliberately restricted to Software\Policies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyDefinition {
    pub id: String,
    pub scope: PolicyScope,
    pub registry_key: String,
    pub value_name: String,
    pub enabled_value: Option<RegistryValue>,
    pub disabled_value: Option<RegistryValue>,
}

/// A requested local policy state. Unspecified policies are left untouched.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyAssignment {
    pub policy_id: String,
    pub state: PolicyState,
}

/// Registry operation to be applied by the selected runtime adapter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "operation", content = "value", rename_all = "snake_case")]
pub enum RegistryMutationKind {
    Set(RegistryValue),
    Delete,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegistryMutation {
    pub hive: RegistryHive,
    pub key: String,
    pub value_name: String,
    pub kind: RegistryMutationKind,
}

/// Policy compilation errors fail closed; invalid policy data is never passed
/// on as a registry path or value write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyError {
    InvalidPolicyId(String),
    InvalidRegistryPath(String),
    InvalidValueName(String),
    DuplicatePolicyDefinition(String),
    UnknownPolicy(String),
    DuplicateAssignment(String),
    MissingEnabledValue(String),
    MissingDisabledValue(String),
}

fn valid_policy_id(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_lowercase()
                || byte.is_ascii_digit()
                || matches!(byte, b'.' | b'_' | b'-'))
}

fn valid_policy_registry_path(value: &str) -> bool {
    let normalized = value.to_ascii_lowercase();
    normalized.starts_with("software\\policies\\")
        && !value.contains('/')
        && !value.contains('\0')
        && !value.ends_with('\\')
        && value
            .split('\\')
            .all(|segment| !segment.is_empty() && segment != "." && segment != "..")
}

fn valid_value_name(value: &str) -> bool {
    !value.contains('\\') && !value.contains('/') && !value.contains('\0')
}

/// Convert local policy assignments to typed registry mutations.
///
/// This intentionally implements the local machine/user policy-value layer,
/// not domain Group Policy processing, WMI filters, scripts, security CSEs,
/// MDM enrollment, or Resultant Set of Policy calculation. Policies omitted
/// from assignments are not changed. NotConfigured removes only the
/// catalogue-owned policy value; it does not delete unrelated application
/// preferences or entire registry keys.
pub fn compile_policy_overlay(
    definitions: &[PolicyDefinition],
    assignments: &[PolicyAssignment],
) -> Result<Vec<RegistryMutation>, PolicyError> {
    let mut definition_ids = BTreeSet::new();
    for definition in definitions {
        if !valid_policy_id(&definition.id) {
            return Err(PolicyError::InvalidPolicyId(definition.id.clone()));
        }
        if !valid_policy_registry_path(&definition.registry_key) {
            return Err(PolicyError::InvalidRegistryPath(
                definition.registry_key.clone(),
            ));
        }
        if !valid_value_name(&definition.value_name) {
            return Err(PolicyError::InvalidValueName(
                definition.value_name.clone(),
            ));
        }
        if !definition_ids.insert(definition.id.as_str()) {
            return Err(PolicyError::DuplicatePolicyDefinition(
                definition.id.clone(),
            ));
        }
    }

    let mut assigned_ids = BTreeSet::new();
    let mut mutations = Vec::with_capacity(assignments.len());
    for assignment in assignments {
        if !assigned_ids.insert(assignment.policy_id.as_str()) {
            return Err(PolicyError::DuplicateAssignment(
                assignment.policy_id.clone(),
            ));
        }
        let definition = definitions
            .iter()
            .find(|item| item.id == assignment.policy_id)
            .ok_or_else(|| PolicyError::UnknownPolicy(assignment.policy_id.clone()))?;

        let kind = match assignment.state {
            PolicyState::NotConfigured => RegistryMutationKind::Delete,
            PolicyState::Enabled => RegistryMutationKind::Set(
                definition
                    .enabled_value
                    .clone()
                    .ok_or_else(|| PolicyError::MissingEnabledValue(definition.id.clone()))?,
            ),
            PolicyState::Disabled => RegistryMutationKind::Set(
                definition
                    .disabled_value
                    .clone()
                    .ok_or_else(|| PolicyError::MissingDisabledValue(definition.id.clone()))?,
            ),
        };

        mutations.push(RegistryMutation {
            hive: definition.scope.hive(),
            key: definition.registry_key.clone(),
            value_name: definition.value_name.clone(),
            kind,
        });
    }

    mutations.sort_by(|left, right| {
        left.hive
            .cmp(&right.hive)
            .then_with(|| {
                left.key
                    .to_ascii_lowercase()
                    .cmp(&right.key.to_ascii_lowercase())
            })
            .then_with(|| {
                left.value_name
                    .to_ascii_lowercase()
                    .cmp(&right.value_name.to_ascii_lowercase())
            })
    });
    Ok(mutations)
}

/// Actual host-side provider identity. The Linux Defender for Endpoint agent,
/// when installed and enrolled, is a distinct Linux product and is not the
/// Windows Defender Antivirus service or its Windows kernel driver.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtectionProvider {
    None,
    NexaOsHostAgent,
    MicrosoftDefenderForEndpointLinux,
}

/// Provider health reported by the host security integration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderHealth {
    Unknown,
    Unavailable,
    Degraded,
    Healthy,
}

/// Capabilities verified from the active host provider, not inferred from its
/// product name. Unimplemented capabilities must remain false.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProtectionCapabilities {
    pub real_time_file_scanning: bool,
    pub on_demand_scanning: bool,
    pub threat_remediation: bool,
    pub security_intelligence_updates: bool,
    pub network_protection: bool,
    pub behavior_monitoring: bool,
    pub controlled_folder_access: bool,
    pub tamper_protection: bool,
}

/// Fresh host security evidence used when answering Windows-facing status
/// queries. This is a capability report, not a Windows Defender emulator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostProtectionSnapshot {
    pub provider: ProtectionProvider,
    pub health: ProviderHealth,
    pub capabilities: ProtectionCapabilities,
    pub security_intelligence_current: bool,
}

/// Truthful antivirus status exposed to compatibility clients.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AntivirusAvailability {
    Active,
    Inactive,
    Unavailable,
}

impl HostProtectionSnapshot {
    /// Report Active only when a real provider is healthy and provides
    /// real-time scanning, remediation, and current security intelligence.
    /// Missing/unhealthy provider state is never represented as protection.
    pub fn antivirus_availability(self) -> AntivirusAvailability {
        if self.provider == ProtectionProvider::None
            || self.health != ProviderHealth::Healthy
        {
            return AntivirusAvailability::Unavailable;
        }

        if self.capabilities.real_time_file_scanning
            && self.capabilities.threat_remediation
            && self.capabilities.security_intelligence_updates
            && self.security_intelligence_current
        {
            AntivirusAvailability::Active
        } else {
            AntivirusAvailability::Inactive
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn definitions() -> Vec<PolicyDefinition> {
        vec![
            PolicyDefinition {
                id: "machine.allow_legacy_app_mode".into(),
                scope: PolicyScope::Machine,
                registry_key: "Software\\Policies\\NexaOS\\Compatibility".into(),
                value_name: "AllowLegacyAppMode".into(),
                enabled_value: Some(RegistryValue::Dword(1)),
                disabled_value: Some(RegistryValue::Dword(0)),
            },
            PolicyDefinition {
                id: "user.preferred_language".into(),
                scope: PolicyScope::User,
                registry_key: "Software\\Policies\\NexaOS\\User".into(),
                value_name: "PreferredLanguage".into(),
                enabled_value: Some(RegistryValue::String("en-US".into())),
                disabled_value: None,
            },
        ]
    }

    #[test]
    fn policy_states_compile_to_typed_machine_and_user_registry_values() {
        let result = compile_policy_overlay(
            &definitions(),
            &[
                PolicyAssignment {
                    policy_id: "machine.allow_legacy_app_mode".into(),
                    state: PolicyState::Enabled,
                },
                PolicyAssignment {
                    policy_id: "user.preferred_language".into(),
                    state: PolicyState::Enabled,
                },
            ],
        )
        .expect("valid local policy assignments compile");

        assert_eq!(result.len(), 2);
        assert!(result.iter().any(|item| {
            item.hive == RegistryHive::LocalMachine
                && item.value_name == "AllowLegacyAppMode"
                && item.kind == RegistryMutationKind::Set(RegistryValue::Dword(1))
        }));
        assert!(result.iter().any(|item| {
            item.hive == RegistryHive::CurrentUser
                && item.value_name == "PreferredLanguage"
                && item.kind
                    == RegistryMutationKind::Set(RegistryValue::String("en-US".into()))
        }));
    }

    #[test]
    fn not_configured_deletes_only_the_owned_policy_value() {
        let result = compile_policy_overlay(
            &definitions(),
            &[PolicyAssignment {
                policy_id: "machine.allow_legacy_app_mode".into(),
                state: PolicyState::NotConfigured,
            }],
        )
        .expect("Not Configured is a valid state");

        assert_eq!(result.len(), 1);
        assert_eq!(result[0].kind, RegistryMutationKind::Delete);
        assert_eq!(
            result[0].key,
            "Software\\Policies\\NexaOS\\Compatibility"
        );
    }

    #[test]
    fn duplicate_and_unknown_assignments_fail_closed() {
        let duplicate = compile_policy_overlay(
            &definitions(),
            &[
                PolicyAssignment {
                    policy_id: "machine.allow_legacy_app_mode".into(),
                    state: PolicyState::Enabled,
                },
                PolicyAssignment {
                    policy_id: "machine.allow_legacy_app_mode".into(),
                    state: PolicyState::Disabled,
                },
            ],
        );
        assert_eq!(
            duplicate,
            Err(PolicyError::DuplicateAssignment(
                "machine.allow_legacy_app_mode".into()
            ))
        );

        let unknown = compile_policy_overlay(
            &definitions(),
            &[PolicyAssignment {
                policy_id: "unknown.policy".into(),
                state: PolicyState::Enabled,
            }],
        );
        assert_eq!(
            unknown,
            Err(PolicyError::UnknownPolicy("unknown.policy".into()))
        );
    }

    #[test]
    fn invalid_registry_roots_and_paths_are_rejected() {
        let mut invalid = definitions();
        invalid[0].registry_key = "Software\\NexaOS\\NotAPolicy".into();
        assert_eq!(
            compile_policy_overlay(&invalid, &[]),
            Err(PolicyError::InvalidRegistryPath(
                "Software\\NexaOS\\NotAPolicy".into()
            ))
        );

        let mut traversal = definitions();
        traversal[0].registry_key =
            "Software\\Policies\\NexaOS\\..\\Unsafe".into();
        assert!(matches!(
            compile_policy_overlay(&traversal, &[]),
            Err(PolicyError::InvalidRegistryPath(_))
        ));
    }

    #[test]
    fn enabled_or_disabled_state_requires_a_defined_value() {
        let mut catalogue = definitions();
        catalogue[1].disabled_value = None;
        assert_eq!(
            compile_policy_overlay(
                &catalogue,
                &[PolicyAssignment {
                    policy_id: "user.preferred_language".into(),
                    state: PolicyState::Disabled,
                }]
            ),
            Err(PolicyError::MissingDisabledValue(
                "user.preferred_language".into()
            ))
        );
    }

    fn healthy_host() -> HostProtectionSnapshot {
        HostProtectionSnapshot {
            provider: ProtectionProvider::NexaOsHostAgent,
            health: ProviderHealth::Healthy,
            capabilities: ProtectionCapabilities {
                real_time_file_scanning: true,
                threat_remediation: true,
                security_intelligence_updates: true,
                ..ProtectionCapabilities::default()
            },
            security_intelligence_current: true,
        }
    }

    #[test]
    fn antivirus_is_active_only_with_real_healthy_scanning_and_remediation() {
        assert_eq!(
            healthy_host().antivirus_availability(),
            AntivirusAvailability::Active
        );

        let mut no_realtime = healthy_host();
        no_realtime.capabilities.real_time_file_scanning = false;
        assert_eq!(
            no_realtime.antivirus_availability(),
            AntivirusAvailability::Inactive
        );

        let mut stale = healthy_host();
        stale.security_intelligence_current = false;
        assert_eq!(
            stale.antivirus_availability(),
            AntivirusAvailability::Inactive
        );
    }

    #[test]
    fn missing_or_unhealthy_protection_never_looks_active() {
        let mut absent = healthy_host();
        absent.provider = ProtectionProvider::None;
        assert_eq!(
            absent.antivirus_availability(),
            AntivirusAvailability::Unavailable
        );

        let mut degraded = healthy_host();
        degraded.health = ProviderHealth::Degraded;
        assert_eq!(
            degraded.antivirus_availability(),
            AntivirusAvailability::Unavailable
        );
    }

    #[test]
    fn linux_defender_endpoint_identity_is_not_windows_defender_identity() {
        let mut snapshot = healthy_host();
        snapshot.provider = ProtectionProvider::MicrosoftDefenderForEndpointLinux;
        assert_eq!(
            snapshot.antivirus_availability(),
            AntivirusAvailability::Active
        );
        assert_eq!(
            snapshot.provider,
            ProtectionProvider::MicrosoftDefenderForEndpointLinux
        );
    }
}
