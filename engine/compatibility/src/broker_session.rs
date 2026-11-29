//! Per-peer broker request sequencing.
//!
//! Construct a session only after a platform transport has authenticated the
//! connecting peer with kernel-provided credentials and bound that peer to an
//! application identity. This module does not authenticate sockets, users, PIDs,
//! or credentials. It prevents request replay and app-identity substitution
//! within an already authenticated session.

use crate::{
    AppId, BrokerDecision, BrokerLaunchIdentity, BrokerPeerBinding, BrokerPeerCredentials,
    BrokerPeerIdentityError, BrokerPolicy, BrokerRequest,
};
use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BrokerSessionError {
    PeerRevoked,
    ApplicationIdentityMismatch,
    ReplayedOrOutOfOrderRequest { previous: u64, received: u64 },
}

impl fmt::Display for BrokerSessionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PeerRevoked => f.write_str("broker peer session has been revoked"),
            Self::ApplicationIdentityMismatch => f.write_str(
                "broker request application identity does not match the authenticated peer binding",
            ),
            Self::ReplayedOrOutOfOrderRequest { previous, received } => write!(
                f,
                "broker request ID {received} is not greater than the last accepted ID {previous}"
            ),
        }
    }
}
impl std::error::Error for BrokerSessionError {}

/// Monotonic request guard for one authenticated transport session.
/// A new instance is required for each newly authenticated peer connection.
/// This type is intentionally not Clone: copying the sequence counter would
/// create two independent sessions capable of accepting the same request ID.
#[derive(Debug)]
pub struct BrokerSession {
    bound_app: AppId,
    peer_binding: BrokerPeerBinding,
    last_request_id: u64,
    revoked: bool,
}

impl BrokerSession {
    /// Test-only constructor for exercising sequencing independently of the
    /// transport boundary. Production callers must use from_peer_credentials.
    #[cfg(test)]
    fn new(bound_app: AppId) -> Self {
        // Unit tests still construct a complete binding so the session type
        // never represents an unauthenticated/unbound state.
        let launch = BrokerLaunchIdentity::from_supervisor_record(bound_app, 1, 0, 0)
            .expect("test launch identity is valid");
        let credentials = BrokerPeerCredentials::from_kernel_report(1, 0, 0)
            .expect("test peer credentials are valid");
        Self::from_peer_credentials(credentials, &launch)
            .expect("test peer credentials match the launch identity")
    }

    /// Build a session only after the trusted transport adapter has obtained
    /// kernel credentials and matched them to the supervisor launch record.
    /// The adapter must retain a stable process handle for the session lifetime.
    pub fn from_peer_credentials(
        credentials: BrokerPeerCredentials,
        launch: &BrokerLaunchIdentity,
    ) -> Result<Self, BrokerPeerIdentityError> {
        let binding = BrokerPeerBinding::authenticate(credentials, launch)?;
        Ok(Self {
            bound_app: binding.app_id().clone(),
            peer_binding: binding,
            last_request_id: 0,
            revoked: false,
        })
    }

    /// The validated peer binding required by every session instance.
    ///
    /// This value reflects the adapter's assertion at construction time; it
    /// does not itself prove kernel provenance or ongoing process liveness.
    pub fn peer_binding(&self) -> &BrokerPeerBinding {
        &self.peer_binding
    }

    pub fn bound_app(&self) -> &AppId {
        &self.bound_app
    }

    pub fn last_request_id(&self) -> u64 {
        self.last_request_id
    }

    /// Mark this session unusable after the trusted transport/supervisor
    /// observes peer exit, disconnect, or loss of its stable process handle.
    ///
    /// This is a local state transition only. The platform adapter is
    /// responsible for observing peer liveness and invoking revocation.
    pub fn revoke(&mut self) {
        self.revoked = true;
    }

    pub fn is_revoked(&self) -> bool {
        self.revoked
    }

    /// Revoke this peer after the trusted supervisor has confirmed a terminal
    /// lifecycle state. The adapter must first observe process exit and finish
    /// its platform-specific wait/reap operation before advancing the lifecycle.
    ///
    /// The lifecycle is a data-only model, not proof of process termination.
    /// This method closes the integration gap only when called by that trusted
    /// adapter; it does not poll a PID or monitor peer liveness itself.
    ///
    /// Returns true only when this call changes the session from active to
    /// revoked. Repeated notifications are harmless and return false.
    pub fn revoke_if_supervisor_terminal(
        &mut self,
        lifecycle: &crate::SupervisorLifecycle,
    ) -> bool {
        if !lifecycle.is_terminal() || self.revoked {
            return false;
        }
        self.revoke();
        true
    }

    /// Sequence and authorize one parsed request. The request ID is
    /// consumed before the policy decision, so denied operations cannot be
    /// replayed. Peer authentication and transport integrity remain external
    /// prerequisites; this method is not a substitute for them.
    pub fn authorize_next(
        &mut self,
        request: &BrokerRequest,
        policy: &BrokerPolicy,
    ) -> Result<BrokerDecision, BrokerSessionError> {
        self.accept(request)?;
        Ok(policy.authorize(&self.bound_app, &request.operation))
    }

    /// Sequence and authorize a request, then append the outcome to a bounded
    /// in-memory diagnostic log. If logging fails, the request ID remains
    /// consumed; callers must not execute the operation without a returned
    /// successful decision.
    pub fn authorize_next_recorded(
        &mut self,
        request: &BrokerRequest,
        policy: &BrokerPolicy,
        log: &mut crate::BrokerDecisionLog,
    ) -> Result<BrokerDecision, crate::BrokerRecordedAuthorizationError> {
        self.accept(request)
            .map_err(crate::BrokerRecordedAuthorizationError::Session)?;
        let decision = policy.authorize(&self.bound_app, &request.operation);
        log.record(self.bound_app.clone(), request.request_id, decision)
            .map_err(crate::BrokerRecordedAuthorizationError::Log)?;
        Ok(decision)
    }

    /// Accept a request identity once. IDs must increase strictly; gaps are
    /// allowed so clients can recover from requests lost before transmission.
    ///
    /// The ID is consumed before policy evaluation, including when a later
    /// authorization decision denies the operation. This prevents replay of a
    /// denied request with altered surrounding transport state.
    pub fn accept(&mut self, request: &BrokerRequest) -> Result<(), BrokerSessionError> {
        if self.revoked {
            return Err(BrokerSessionError::PeerRevoked);
        }
        if request.app_id != self.bound_app {
            return Err(BrokerSessionError::ApplicationIdentityMismatch);
        }
        if request.request_id <= self.last_request_id {
            return Err(BrokerSessionError::ReplayedOrOutOfOrderRequest {
                previous: self.last_request_id,
                received: request.request_id,
            });
        }
        self.last_request_id = request.request_id;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{parse_broker_request, BrokerOperation};

    fn request(id: u64, app: &str) -> BrokerRequest {
        BrokerRequest {
            request_id: id,
            app_id: AppId::new(app).unwrap(),
            operation: BrokerOperation::ReadClipboard,
        }
    }

    #[test]
    fn accepts_strictly_increasing_ids_and_allows_gaps() {
        let mut session = BrokerSession::new(AppId::new("vendor.editor").unwrap());
        assert_eq!(session.accept(&request(1, "vendor.editor")), Ok(()));
        assert_eq!(session.accept(&request(4, "vendor.editor")), Ok(()));
        assert_eq!(session.last_request_id(), 4);
    }

    #[test]
    fn rejects_replayed_and_out_of_order_ids_without_mutation() {
        let mut session = BrokerSession::new(AppId::new("vendor.editor").unwrap());
        session.accept(&request(8, "vendor.editor")).unwrap();
        assert_eq!(
            session.accept(&request(8, "vendor.editor")),
            Err(BrokerSessionError::ReplayedOrOutOfOrderRequest {
                previous: 8,
                received: 8
            })
        );
        assert_eq!(
            session.accept(&request(7, "vendor.editor")),
            Err(BrokerSessionError::ReplayedOrOutOfOrderRequest {
                previous: 8,
                received: 7
            })
        );
        assert_eq!(session.last_request_id(), 8);
    }

    #[test]
    fn rejects_request_app_identity_substitution() {
        let mut session = BrokerSession::new(AppId::new("vendor.editor").unwrap());
        assert_eq!(
            session.accept(&request(1, "vendor.other")),
            Err(BrokerSessionError::ApplicationIdentityMismatch)
        );
        assert_eq!(session.last_request_id(), 0);
    }

    #[test]
    fn denied_operation_still_consumes_its_request_id() {
        let app = AppId::new("vendor.editor").unwrap();
        let mut session = BrokerSession::new(app.clone());
        let mut policy = BrokerPolicy::default();
        policy.register_application(app.clone());
        let denied = request(12, "vendor.editor");
        assert_eq!(
            session.authorize_next(&denied, &policy),
            Ok(crate::BrokerDecision::Deny(
                crate::DenyReason::CapabilityNotGranted
            ))
        );
        assert_eq!(session.last_request_id(), 12);
        assert!(matches!(
            session.authorize_next(&denied, &policy),
            Err(BrokerSessionError::ReplayedOrOutOfOrderRequest { .. })
        ));
    }

    #[test]
    fn authorized_operation_requires_an_explicit_capability_grant() {
        let app = AppId::new("vendor.editor").unwrap();
        let mut session = BrokerSession::new(app.clone());
        let mut policy = BrokerPolicy::default();
        policy.register_application(app.clone());
        policy.grant_capability(&app, crate::Capability::ReadClipboard);
        let request = BrokerRequest {
            request_id: 1,
            app_id: app,
            operation: BrokerOperation::ReadClipboard,
        };
        assert_eq!(
            session.authorize_next(&request, &policy),
            Ok(crate::BrokerDecision::Allow(
                crate::Capability::ReadClipboard
            ))
        );
    }

    #[test]
    fn recorded_authorization_logs_both_allow_and_deny_outcomes() {
        let app = AppId::new("vendor.editor").unwrap();
        let mut session = BrokerSession::new(app.clone());
        let mut policy = BrokerPolicy::default();
        policy.register_application(app.clone());
        policy.grant_capability(&app, crate::Capability::ReadClipboard);
        let mut log = crate::BrokerDecisionLog::new(8).unwrap();

        let allowed = request(1, "vendor.editor");
        assert_eq!(
            session.authorize_next_recorded(&allowed, &policy, &mut log),
            Ok(crate::BrokerDecision::Allow(
                crate::Capability::ReadClipboard
            ))
        );
        let denied = BrokerRequest {
            request_id: 2,
            app_id: app.clone(),
            operation: BrokerOperation::WriteClipboard,
        };
        assert_eq!(
            session.authorize_next_recorded(&denied, &policy, &mut log),
            Ok(crate::BrokerDecision::Deny(
                crate::DenyReason::CapabilityNotGranted
            ))
        );
        assert_eq!(log.records().len(), 2);
        assert_eq!(log.records()[0].request_id, 1);
        assert_eq!(log.records()[1].request_id, 2);
        assert_eq!(
            log.records()[0].decision,
            crate::BrokerDecision::Allow(crate::Capability::ReadClipboard)
        );
        assert_eq!(
            log.records()[1].decision,
            crate::BrokerDecision::Deny(crate::DenyReason::CapabilityNotGranted)
        );
    }

    #[test]
    fn recorded_authorization_rejects_replay_without_creating_a_second_record() {
        let app = AppId::new("vendor.editor").unwrap();
        let mut session = BrokerSession::new(app.clone());
        let policy = BrokerPolicy::default();
        let mut log = crate::BrokerDecisionLog::new(4).unwrap();
        let req = request(5, "vendor.editor");
        assert!(session
            .authorize_next_recorded(&req, &policy, &mut log)
            .is_ok());
        assert!(matches!(
            session.authorize_next_recorded(&req, &policy, &mut log),
            Err(crate::BrokerRecordedAuthorizationError::Session(
                BrokerSessionError::ReplayedOrOutOfOrderRequest { .. }
            ))
        ));
        assert_eq!(log.records().len(), 1);
    }
    #[test]
    fn accepts_only_already_parsed_typed_requests() {
        let parsed = parse_broker_request(
            br#"{"protocol_version":1,"request_id":3,"app_id":"vendor.editor","operation":{"op":"read_clipboard"}}"#,
        ).unwrap();
        let mut session = BrokerSession::new(AppId::new("vendor.editor").unwrap());
        assert_eq!(session.accept(&parsed), Ok(()));
    }

    #[test]
    fn revoked_session_rejects_requests_without_advancing_sequence() {
        let mut session = BrokerSession::new(AppId::new("vendor.editor").unwrap());
        session.accept(&request(3, "vendor.editor")).unwrap();
        session.revoke();

        assert!(session.is_revoked());
        assert_eq!(session.last_request_id(), 3);
        assert_eq!(
            session.accept(&request(4, "vendor.editor")),
            Err(BrokerSessionError::PeerRevoked)
        );
        assert_eq!(session.last_request_id(), 3);
    }

    #[test]
    fn revoked_session_cannot_authorize_or_write_a_decision_record() {
        let app = AppId::new("vendor.editor").unwrap();
        let mut session = BrokerSession::new(app.clone());
        let policy = BrokerPolicy::default();
        let mut log = crate::BrokerDecisionLog::new(4).unwrap();
        session.revoke();

        assert_eq!(
            session.authorize_next(&request(1, "vendor.editor"), &policy),
            Err(BrokerSessionError::PeerRevoked)
        );
        assert!(matches!(
            session.authorize_next_recorded(&request(1, "vendor.editor"), &policy, &mut log),
            Err(crate::BrokerRecordedAuthorizationError::Session(
                BrokerSessionError::PeerRevoked
            ))
        ));
        assert!(log.records().is_empty());
        assert_eq!(session.last_request_id(), 0);
    }

    #[test]
    fn supervisor_terminal_state_revokes_peer_session_idempotently() {
        let mut lifecycle = crate::SupervisorLifecycle::new();
        lifecycle
            .apply(crate::SupervisorEvent::BindProcessIdentity)
            .unwrap();
        lifecycle
            .apply(crate::SupervisorEvent::IsolationEstablished)
            .unwrap();
        lifecycle
            .apply(crate::SupervisorEvent::RuntimeAuthenticated)
            .unwrap();
        lifecycle
            .apply(crate::SupervisorEvent::AuthorizeLaunch)
            .unwrap();
        lifecycle
            .apply(crate::SupervisorEvent::ProcessStarted)
            .unwrap();

        let mut session = BrokerSession::new(AppId::new("vendor.editor").unwrap());
        assert!(!session.revoke_if_supervisor_terminal(&lifecycle));
        assert!(!session.is_revoked());

        lifecycle
            .apply(crate::SupervisorEvent::ProcessExited)
            .unwrap();
        assert!(session.revoke_if_supervisor_terminal(&lifecycle));
        assert!(session.is_revoked());
        assert!(!session.revoke_if_supervisor_terminal(&lifecycle));
    }

    #[test]
    fn running_failure_does_not_revoke_until_supervisor_confirms_reap() {
        let mut lifecycle = crate::SupervisorLifecycle::new();
        for event in [
            crate::SupervisorEvent::BindProcessIdentity,
            crate::SupervisorEvent::IsolationEstablished,
            crate::SupervisorEvent::RuntimeAuthenticated,
            crate::SupervisorEvent::AuthorizeLaunch,
            crate::SupervisorEvent::ProcessStarted,
            crate::SupervisorEvent::Fail,
        ] {
            lifecycle.apply(event).unwrap();
        }

        let mut session = BrokerSession::new(AppId::new("vendor.editor").unwrap());
        assert!(!lifecycle.is_terminal());
        assert!(!session.revoke_if_supervisor_terminal(&lifecycle));
        assert!(!session.is_revoked());

        lifecycle
            .apply(crate::SupervisorEvent::ProcessExited)
            .unwrap();
        assert!(lifecycle.is_terminal());
        assert!(session.revoke_if_supervisor_terminal(&lifecycle));
        assert!(session.is_revoked());
    }

    #[test]
    fn authenticated_constructor_binds_session_to_supervisor_app_identity() {
        let credentials = BrokerPeerCredentials::from_kernel_report(4201, 1000, 1000).unwrap();
        let launch = BrokerLaunchIdentity::from_supervisor_record(
            AppId::new("vendor.editor").unwrap(),
            4201,
            1000,
            1000,
        )
        .unwrap();
        let session = BrokerSession::from_peer_credentials(credentials, &launch).unwrap();
        assert_eq!(session.bound_app().as_str(), "vendor.editor");
        assert_eq!(session.peer_binding().process_id(), 4201);
    }

    #[test]
    fn authenticated_constructor_rejects_mismatched_kernel_identity() {
        let credentials = BrokerPeerCredentials::from_kernel_report(4202, 1000, 1000).unwrap();
        let launch = BrokerLaunchIdentity::from_supervisor_record(
            AppId::new("vendor.editor").unwrap(),
            4201,
            1000,
            1000,
        )
        .unwrap();
        assert_eq!(
            BrokerSession::from_peer_credentials(credentials, &launch).unwrap_err(),
            crate::BrokerPeerIdentityError::ProcessIdMismatch,
        );
    }
}
