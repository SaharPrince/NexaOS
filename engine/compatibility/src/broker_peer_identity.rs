//! Fail-closed comparison of kernel peer credentials with a trusted launch record.
//!
//! This is a pure validation boundary, not a Unix-socket adapter. A production
//! transport must obtain credentials from the kernel (for example, SO_PEERCRED),
//! retain a stable child handle such as a pidfd, and construct the launch record
//! from supervisor-owned state. Never deserialize either input from the client.

use crate::AppId;
use std::fmt;

/// Credentials reported by a trusted kernel transport adapter.
///
/// The fields are intentionally private so callers must use the constructor
/// that makes the trust boundary explicit. The constructor itself cannot prove
/// that its arguments came from the kernel; only the adapter can establish that.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BrokerPeerCredentials {
    process_id: u32,
    user_id: u32,
    group_id: u32,
}

impl BrokerPeerCredentials {
    pub fn from_kernel_report(
        process_id: u32,
        user_id: u32,
        group_id: u32,
    ) -> Result<Self, BrokerPeerIdentityError> {
        if process_id == 0 {
            return Err(BrokerPeerIdentityError::InvalidProcessId);
        }
        Ok(Self {
            process_id,
            user_id,
            group_id,
        })
    }

    pub fn process_id(&self) -> u32 {
        self.process_id
    }
    pub fn user_id(&self) -> u32 {
        self.user_id
    }
    pub fn group_id(&self) -> u32 {
        self.group_id
    }
}

/// Supervisor-owned identity captured for one held child before broker access.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrokerLaunchIdentity {
    app_id: AppId,
    process_id: u32,
    user_id: u32,
    group_id: u32,
}

impl BrokerLaunchIdentity {
    pub fn from_supervisor_record(
        app_id: AppId,
        process_id: u32,
        user_id: u32,
        group_id: u32,
    ) -> Result<Self, BrokerPeerIdentityError> {
        if process_id == 0 {
            return Err(BrokerPeerIdentityError::InvalidProcessId);
        }
        Ok(Self {
            app_id,
            process_id,
            user_id,
            group_id,
        })
    }

    pub fn app_id(&self) -> &AppId {
        &self.app_id
    }
}

/// Result of matching a kernel credential report to the supervisor launch record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrokerPeerBinding {
    app_id: AppId,
    process_id: u32,
    user_id: u32,
    group_id: u32,
}

impl BrokerPeerBinding {
    /// Match all credential fields exactly. The caller must still retain and
    /// validate a stable process handle; a numeric PID alone is vulnerable to
    /// reuse and does not prove process ancestry or executable identity.
    pub fn authenticate(
        credentials: BrokerPeerCredentials,
        launch: &BrokerLaunchIdentity,
    ) -> Result<Self, BrokerPeerIdentityError> {
        if credentials.process_id != launch.process_id {
            return Err(BrokerPeerIdentityError::ProcessIdMismatch);
        }
        if credentials.user_id != launch.user_id {
            return Err(BrokerPeerIdentityError::UserIdMismatch);
        }
        if credentials.group_id != launch.group_id {
            return Err(BrokerPeerIdentityError::GroupIdMismatch);
        }
        Ok(Self {
            app_id: launch.app_id.clone(),
            process_id: credentials.process_id,
            user_id: credentials.user_id,
            group_id: credentials.group_id,
        })
    }

    pub fn app_id(&self) -> &AppId {
        &self.app_id
    }
    pub fn process_id(&self) -> u32 {
        self.process_id
    }
    pub fn user_id(&self) -> u32 {
        self.user_id
    }
    pub fn group_id(&self) -> u32 {
        self.group_id
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BrokerPeerIdentityError {
    InvalidProcessId,
    ProcessIdMismatch,
    UserIdMismatch,
    GroupIdMismatch,
}

impl fmt::Display for BrokerPeerIdentityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidProcessId => f.write_str("broker peer process ID must be nonzero"),
            Self::ProcessIdMismatch => {
                f.write_str("kernel peer process ID does not match the supervisor launch record")
            }
            Self::UserIdMismatch => {
                f.write_str("kernel peer user ID does not match the supervisor launch record")
            }
            Self::GroupIdMismatch => {
                f.write_str("kernel peer group ID does not match the supervisor launch record")
            }
        }
    }
}
impl std::error::Error for BrokerPeerIdentityError {}

#[cfg(test)]
mod tests {
    use super::*;

    fn launch() -> BrokerLaunchIdentity {
        BrokerLaunchIdentity::from_supervisor_record(
            AppId::new("vendor.editor").unwrap(),
            4201,
            1000,
            1000,
        )
        .unwrap()
    }

    #[test]
    fn binds_only_when_pid_uid_and_gid_all_match() {
        let credentials = BrokerPeerCredentials::from_kernel_report(4201, 1000, 1000).unwrap();
        let binding = BrokerPeerBinding::authenticate(credentials, &launch()).unwrap();
        assert_eq!(binding.app_id().as_str(), "vendor.editor");
        assert_eq!(binding.process_id(), 4201);
        assert_eq!(binding.user_id(), 1000);
        assert_eq!(binding.group_id(), 1000);
    }

    #[test]
    fn rejects_process_user_and_group_substitution() {
        let record = launch();
        let pid = BrokerPeerCredentials::from_kernel_report(4202, 1000, 1000).unwrap();
        let uid = BrokerPeerCredentials::from_kernel_report(4201, 1001, 1000).unwrap();
        let gid = BrokerPeerCredentials::from_kernel_report(4201, 1000, 1001).unwrap();
        assert_eq!(
            BrokerPeerBinding::authenticate(pid, &record),
            Err(BrokerPeerIdentityError::ProcessIdMismatch)
        );
        assert_eq!(
            BrokerPeerBinding::authenticate(uid, &record),
            Err(BrokerPeerIdentityError::UserIdMismatch)
        );
        assert_eq!(
            BrokerPeerBinding::authenticate(gid, &record),
            Err(BrokerPeerIdentityError::GroupIdMismatch)
        );
    }

    #[test]
    fn rejects_zero_process_ids_at_both_boundaries() {
        assert_eq!(
            BrokerPeerCredentials::from_kernel_report(0, 1000, 1000),
            Err(BrokerPeerIdentityError::InvalidProcessId)
        );
        assert_eq!(
            BrokerLaunchIdentity::from_supervisor_record(
                AppId::new("vendor.editor").unwrap(),
                0,
                1000,
                1000
            ),
            Err(BrokerPeerIdentityError::InvalidProcessId)
        );
    }

    #[test]
    fn app_identity_is_taken_from_supervisor_record_not_client_request() {
        let credentials = BrokerPeerCredentials::from_kernel_report(4201, 1000, 1000).unwrap();
        let binding = BrokerPeerBinding::authenticate(credentials, &launch()).unwrap();
        assert_eq!(binding.app_id().as_str(), "vendor.editor");
    }
}
